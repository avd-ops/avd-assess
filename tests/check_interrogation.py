#!/usr/bin/env python3
"""Offline CI verification suite for the zero-LLM deterministic design interrogation engine
(avd-ops ADR 0062). Exercises Gates 1-12 from docs/deterministic-design-interrogation-spec.md:
pack freshness/integrity, schemas, base satisfiability, guard acyclicity, zero priors in B_bg,
Strong Kleene K3 & distinct epistemic ops, fixed-point GAC chain, tri-state Sat() timeout
propagation, QuickXPlain (MUS) & priority FastDiag (MCS), joint multi-var replacement,
R_retired split inheritance, joint cross-cohort 150+150+150=450>400 tension, HDD v2 50k/5120
ceilings, RFC 8785 JCS vectors + Node.js parity (when node is installed), runtime redaction,
observed-c11 immutability, missing/stale cost-guard unknown safety, wave-00 boundaries, and
LLM proposal validation.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import interrogate as ig

errors: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def _load_schema(name: str) -> Draft202012Validator:
    schema = json.loads((ROOT / "contracts" / "schemas" / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


# ---------------------------------------------------------------------------
# Gate 1: Pack integrity & JSON Schema validation
# ---------------------------------------------------------------------------
pack_path = ROOT / "interrogation-pack.json"
sha_path = ROOT / "interrogation-pack.sha256"
check(pack_path.exists() and sha_path.exists(), "Gate 1: pack or sha256 file missing")

pack_bytes = pack_path.read_bytes()
pack_sha = hashlib.sha256(pack_bytes).hexdigest()
expected_sha = sha_path.read_text(encoding="utf-8").split()[0]
check(pack_sha == expected_sha, f"Gate 1: SHA-256 mismatch ({pack_sha} != {expected_sha})")

pack = json.loads(pack_bytes.decode("utf-8"))
q_doc = yaml.safe_load((ROOT / "interrogation-questions.yaml").read_text(encoding="utf-8"))
agg_doc = yaml.safe_load((ROOT / "interrogation-aggregates.yaml").read_text(encoding="utf-8"))

q_val = _load_schema("interrogation-questions.schema.json")
p_val = _load_schema("interrogation-pack.schema.json")
b_val = _load_schema("interrogation-bundle.schema.json")
b2_val = _load_schema("interrogation-bundle-v2.schema.json")
i2_val = _load_schema("intake-v2.schema.json")

check(q_val.is_valid(q_doc), f"Gate 1: questions schema errors: {[e.message for e in q_val.iter_errors(q_doc)]}")
check(p_val.is_valid(pack), f"Gate 1: pack schema errors: {[e.message for e in p_val.iter_errors(pack)]}")

# Wave 1 metadata invariants: loadBearing guidance + changeImpact coverage and postureImpact <-> disables
for _q in pack.get("questions") or []:
    _qid = _q.get("id", "<missing>")
    if _q.get("loadBearing") is True:
        _g = _q.get("guidance")
        check(
            isinstance(_g, dict)
            and all(isinstance(_g.get(_k), str) and len(_g[_k].strip()) > 0 for _k in ("minimum", "microsoft", "recommended", "whyDiffers")),
            f"Gate 1: loadBearing question {_qid} missing complete guidance triad",
        )
        _ci = _q.get("changeImpact")
        check(
            isinstance(_ci, dict)
            and _ci.get("level") in ("immutable", "disruptive", "mutable")
            and isinstance(_ci.get("note"), str)
            and len(_ci["note"].strip()) > 0,
            f"Gate 1: loadBearing question {_qid} missing valid changeImpact",
        )
    for _opt in _q.get("options") or []:
        _oid = _opt.get("id", "<missing>")
        _pi = _opt.get("postureImpact")
        _dis = _opt.get("disables")
        if _pi == "reduced":
            check(
                isinstance(_dis, list) and len(_dis) >= 1 and all(isinstance(x, str) and len(x.strip()) > 0 for x in _dis),
                f"Gate 1: {_qid}/{_oid} postureImpact=reduced requires non-empty disables[]",
            )
        if _dis is not None:
            check(
                _pi == "reduced",
                f"Gate 1: {_qid}/{_oid} declares disables[] without postureImpact=reduced",
            )
check(any(_q.get("id") == "q-subscription-topology" for _q in pack.get("questions") or []), "Gate 1: missing q-subscription-topology")

# ---------------------------------------------------------------------------
# Gate 2 & 5: Base satisfiability + zero priors in B_bg
# ---------------------------------------------------------------------------
DOMAINS = {
    "hostPlacement": ["azure", "azure-local", "avd-hybrid"],
    "connectivity": ["connected", "disconnected"],
    "osFamily": ["windows-client", "windows-server"],
    "sessionHostConfigEnabled": [True, False],
    "isolationClass": ["standard", "regulated-itar-cui", "sovereign-usgov", "cleanroom", "sovereign-enclave"],
    "poolType": ["pooled", "personal"],
    "hostAgent": ["none", "sse-ztna-client"],
    "identityLane": ["entra-only", "hybrid-ad", "entra-ds"],
    "legacyAuthRequired": ["none", "entra-kerberos-only", "ad-ds-ntlm-ldap"],
    "cloudOnlyServiceEnabled": [True, False],
    "sharesBoundaryWithStandard": [True, False],
    "gpuVendor": ["none", "nvidia", "other"],
    "maxSessionLimit": [10, 25, 30],
    "licenseSku": ["m365-f1", "m365-f3", "m365-e3", "m365-e5", "m365-e7"],
    "hasWindowsClientAddOn": [True, False],
    "desktopOfficeDeployed": [True, False],
    "appMultiSessionCompat": ["compatible", "incompatible"],
    "endpointPosture": ["managed", "byod"],
    "mediaTier": ["ssd", "hdd"],
}

HARD_CONSTRAINTS = [
    ig.LocalConstraint("avd-azure-local-disconnected", ("hostPlacement", "connectivity"),
                       lambda a: not (a["hostPlacement"] == "azure-local" and a["connectivity"] == "disconnected")),
    ig.LocalConstraint("avd-hybrid-client-multisession", ("hostPlacement", "poolType", "osFamily"),
                       lambda a: not (a["hostPlacement"] == "avd-hybrid" and a["poolType"] == "pooled" and a["osFamily"] == "windows-client")),
    ig.LocalConstraint("avd-hybrid-session-host-config", ("hostPlacement", "sessionHostConfigEnabled"),
                       lambda a: not (a["hostPlacement"] == "avd-hybrid" and a["sessionHostConfigEnabled"] is True)),
    ig.LocalConstraint("avd-hybrid-server-entra-only", ("hostPlacement", "osFamily", "identityLane"),
                       lambda a: not (a["hostPlacement"] == "avd-hybrid" and a["osFamily"] == "windows-server" and a["identityLane"] == "entra-only")),
    ig.LocalConstraint("sovereign-enclave-portal-gate", ("isolationClass",),
                       lambda a: a["isolationClass"] != "sovereign-enclave"),
    ig.LocalConstraint("e7-gsa-multisession", ("poolType", "hostAgent"),
                       lambda a: not (a["poolType"] == "pooled" and a["hostAgent"] == "sse-ztna-client")),
    ig.LocalConstraint("entra-only-legacy-ad-auth", ("identityLane", "legacyAuthRequired"),
                       lambda a: not (a["identityLane"] == "entra-only" and a["legacyAuthRequired"] == "ad-ds-ntlm-ldap")),
    ig.LocalConstraint("cleanroom-cloud-ai-service", ("isolationClass", "cloudOnlyServiceEnabled"),
                       lambda a: not (a["isolationClass"] == "cleanroom" and a["cloudOnlyServiceEnabled"] is True)),
    ig.LocalConstraint("cleanroom-shared-edge", ("isolationClass", "sharesBoundaryWithStandard"),
                       lambda a: not (a["isolationClass"] == "cleanroom" and a["sharesBoundaryWithStandard"] is True)),
    ig.LocalConstraint("gpu-grid-25-user-cap", ("gpuVendor", "poolType", "maxSessionLimit"),
                       lambda a: not (a["gpuVendor"] == "nvidia" and a["poolType"] == "pooled" and a["maxSessionLimit"] > 25)),
    ig.LocalConstraint("f1-ineligible", ("licenseSku", "hasWindowsClientAddOn"),
                       lambda a: not (a["licenseSku"] == "m365-f1" and a["hasWindowsClientAddOn"] is False)),
    ig.LocalConstraint("f3-desktop-apps", ("licenseSku", "desktopOfficeDeployed"),
                       lambda a: not (a["licenseSku"] == "m365-f3" and a["desktopOfficeDeployed"] is True)),
    ig.LocalConstraint("non-ms-app-pooled", ("appMultiSessionCompat", "poolType"),
                       lambda a: not (a["appMultiSessionCompat"] == "incompatible" and a["poolType"] == "pooled")),
]

st0, wit0 = ig.exists_completion(DOMAINS, HARD_CONSTRAINTS, {}, {})
check(st0 == ig.SAT and wit0 is not None, "Gate 2: Sat(B_bg, empty) must be SAT")

for rule in pack["localRules"] + pack["aggregateRules"]:
    if rule.get("standing") == "prior":
        check(rule["class"] == "tension", f"Gate 5: prior rule {rule['id']} must be tension")

# ---------------------------------------------------------------------------
# Gate 3 & K3 distinct epistemic predicates
# ---------------------------------------------------------------------------
slots_ep = {
    "a": None,
    "b": {"observed": None, "declared": {"value": None, "provenance": "unknown"}},
    "c": {"observed": None, "declared": {"value": None, "provenance": "undecided"}},
    "d": {"observed": None, "declared": {"value": "x", "provenance": "confirmed"}},
}
check(ig.eval_expr_k3({"field": "a", "op": "is_absent"}, slots_ep) == ig.K_TRUE, "K3: is_absent failed")
check(ig.eval_expr_k3({"field": "b", "op": "is_absent"}, slots_ep) == ig.K_FALSE, "K3: unknown != absent")
check(ig.eval_expr_k3({"field": "b", "op": "is_unknown"}, slots_ep) == ig.K_TRUE, "K3: is_unknown failed")
check(ig.eval_expr_k3({"field": "c", "op": "is_undecided"}, slots_ep) == ig.K_TRUE, "K3: is_undecided failed")
check(ig.eval_expr_k3({"field": "b", "op": "is_unset"}, slots_ep) == ig.K_TRUE, "K3: is_unset failed")
check(ig.eval_expr_k3({"field": "d", "op": "is_unset"}, slots_ep) == ig.K_FALSE, "K3: confirmed != unset")
check(ig.eval_expr_k3({"all": [{"field": "d", "op": "eq", "value": "y"}, {"field": "b", "op": "eq", "value": "z"}]}, slots_ep) == ig.K_FALSE, "K3: AND(F,U)=F failed")
check(ig.eval_expr_k3({"any": [{"field": "d", "op": "eq", "value": "x"}, {"field": "b", "op": "eq", "value": "z"}]}, slots_ep) == ig.K_TRUE, "K3: OR(T,U)=T failed")

# ---------------------------------------------------------------------------
# Gate 6: Adversarial suite, tri-state UNKNOWN, GAC fixed-point, priority FastDiag,
#         joint multi-var replacement, and R_retired split inheritance
# ---------------------------------------------------------------------------
adv_cases = [
    ("azure-local-disc", {"hostPlacement": "azure-local", "connectivity": "disconnected"}),
    ("hybrid-client-multisession", {"hostPlacement": "avd-hybrid", "poolType": "pooled", "osFamily": "windows-client"}),
    ("hybrid-session-host-config", {"hostPlacement": "avd-hybrid", "sessionHostConfigEnabled": True}),
    ("hybrid-server-entra-only", {"hostPlacement": "avd-hybrid", "osFamily": "windows-server", "identityLane": "entra-only"}),
    ("enclave", {"isolationClass": "sovereign-enclave"}),
    ("gsa-pooled", {"poolType": "pooled", "hostAgent": "sse-ztna-client"}),
    ("entra-legacy", {"identityLane": "entra-only", "legacyAuthRequired": "ad-ds-ntlm-ldap"}),
    ("cleanroom-ai", {"isolationClass": "cleanroom", "cloudOnlyServiceEnabled": True}),
    ("cleanroom-edge", {"isolationClass": "cleanroom", "sharesBoundaryWithStandard": True}),
    ("grid-30", {"gpuVendor": "nvidia", "poolType": "pooled", "maxSessionLimit": 30}),
    ("f1-no-addon", {"licenseSku": "m365-f1", "hasWindowsClientAddOn": False}),
    ("f3-desktop", {"licenseSku": "m365-f3", "desktopOfficeDeployed": True}),
    ("non-ms-pooled", {"appMultiSessionCompat": "incompatible", "poolType": "pooled"}),
    ("hidden-unk-gsa", {"appMultiSessionCompat": "compatible", "hostAgent": "sse-ztna-client", "poolType": "pooled"}),
    ("hidden-unk-grid", {"gpuVendor": "nvidia", "maxSessionLimit": 30, "poolType": "pooled"}),
    ("dual-conflict-1", {"licenseSku": "m365-f3", "desktopOfficeDeployed": True, "poolType": "pooled"}),
    ("dual-conflict-2", {"licenseSku": "m365-f1", "hasWindowsClientAddOn": False, "poolType": "personal"}),
    ("multi-1", {"hostPlacement": "azure-local", "connectivity": "disconnected", "poolType": "pooled"}),
    ("multi-2", {"isolationClass": "cleanroom", "cloudOnlyServiceEnabled": True, "sharesBoundaryWithStandard": True}),
    ("multi-3", {"identityLane": "entra-only", "legacyAuthRequired": "ad-ds-ntlm-ldap", "poolType": "personal"}),
    ("multi-4", {"gpuVendor": "nvidia", "maxSessionLimit": 30, "poolType": "pooled", "hostAgent": "none"}),
    ("multi-5", {"appMultiSessionCompat": "incompatible", "poolType": "pooled", "licenseSku": "m365-e3"}),
    ("multi-6", {"isolationClass": "sovereign-enclave", "poolType": "personal"}),
]
for cid, amap in adv_cases:
    st, _ = ig.exists_completion(DOMAINS, HARD_CONSTRAINTS, {}, amap)
    check(st == ig.UNSAT, f"Gate 6: {cid} expected UNSAT, got {st}")
    items = list(amap.items())
    mst, mus = ig.quick_xplain(DOMAINS, HARD_CONSTRAINTS, {}, items)
    dst, mcs = ig.fast_diag(DOMAINS, HARD_CONSTRAINTS, {}, items)
    check(mst == ig.UNSAT and len(mus) >= 1, f"Gate 6: {cid} QuickXPlain failed")
    check(dst == ig.UNSAT and len(mcs) >= 1, f"Gate 6: {cid} FastDiag failed")
    rem_keys = {k for k, _ in items} - {k for k, _ in mcs}
    rst, _ = ig.exists_completion(DOMAINS, HARD_CONSTRAINTS, {}, {k: amap[k] for k in rem_keys})
    check(rst == ig.SAT, f"Gate 6: {cid} MCS retraction did not restore SAT")

for sat_id, sat_amap in (
    ("hybrid-server-pooled-sat", {"hostPlacement": "avd-hybrid", "poolType": "pooled", "osFamily": "windows-server", "identityLane": "hybrid-ad", "sessionHostConfigEnabled": False}),
    ("hybrid-client-personal-sat", {"hostPlacement": "avd-hybrid", "poolType": "personal", "osFamily": "windows-client", "identityLane": "entra-only", "sessionHostConfigEnabled": False}),
):
    sat_st, sat_wit = ig.exists_completion(DOMAINS, HARD_CONSTRAINTS, {}, sat_amap)
    check(sat_st == ig.SAT and sat_wit is not None, f"Gate 6: {sat_id} expected SAT, got {sat_st}")

pack_local_by_id = {r["id"]: r for r in pack.get("localRules") or []}
pack_hc_by_id = {c.rule_id: c for c in ig.build_local_constraints_from_pack(pack, include_soft=False)}
for hyb_rid in ("avd-hybrid-client-multisession", "avd-hybrid-session-host-config", "avd-hybrid-server-entra-only"):
    check(hyb_rid in pack_local_by_id and hyb_rid in pack_hc_by_id, f"Gate 6: pack missing {hyb_rid}")
    if hyb_rid in pack_local_by_id and hyb_rid in pack_hc_by_id:
        r_obj = pack_local_by_id[hyb_rid]
        hc_obj = pack_hc_by_id[hyb_rid]
        check(hc_obj.check(r_obj["positiveFixture"]) is False, f"Gate 6: {hyb_rid} positiveFixture must violate constraint")
        check(hc_obj.check(r_obj["negativeFixture"]) is True, f"Gate 6: {hyb_rid} negativeFixture must satisfy constraint")

# Tri-state UNKNOWN timeout propagation (never coerced to UNSAT/blocked)
st_to, wit_to = ig.exists_completion(DOMAINS, HARD_CONSTRAINTS, {}, {}, force_timeout_for_test=True)
check(st_to == ig.SAT_UNKNOWN and wit_to is None, "Gate 6: forced timeout must return UNKNOWN")

# Multi-pass GAC fixed-point chain (a=1 -> b=2 -> c=3)
chain_doms = {"a": [1, 2], "b": [1, 2], "c": [1, 3]}
chain_rules = [
    ig.LocalConstraint("r2-b-c", ("b", "c"), lambda x: not (x["b"] == 2 and x["c"] == 1)),
    ig.LocalConstraint("r1-a-b", ("a", "b"), lambda x: not (x["a"] == 1 and x["b"] == 1)),
]
chain_pruned, chain_cited = ig.prune_domains_gac({**chain_doms, "a": [1]}, chain_rules)
check(chain_pruned is not None and chain_pruned["c"] == [3], "Gate 6: multi-pass GAC fixed-point failed")
check("r2-b-c" in chain_cited.get("c", []), "Gate 6: GAC citedRules missing")

# Concrete 2-variable priority FastDiag example (C_prior head relaxed before C_confirmed tail)
c_ord = [("desktopOfficeDeployed", True), ("licenseSku", "m365-f3")]
pst, pmcs = ig.fast_diag(DOMAINS, HARD_CONSTRAINTS, {}, c_ord)
check(pst == ig.UNSAT and pmcs == [("desktopOfficeDeployed", True)], f"Gate 6: priority FastDiag got {pmcs}")
rep_st, reps = ig.propose_replacement_repairs(DOMAINS, HARD_CONSTRAINTS, {}, {"licenseSku": "m365-f3"}, ["desktopOfficeDeployed"])
check(rep_st == ig.SAT and reps == [{"desktopOfficeDeployed": False}], f"Gate 6: replacement got {reps}")

# Joint multi-variable replacement test
j_doms = {"x": [0, 1], "y": [0, 1]}
j_rules = [ig.LocalConstraint("x-neq-y", ("x", "y"), lambda a: a["x"] != a["y"])]
jst, jreps = ig.propose_replacement_repairs(j_doms, j_rules, {}, {}, ["x", "y"])
check(jst == ig.SAT and jreps == [{"x": 0, "y": 1}, {"x": 1, "y": 0}], f"Gate 6: joint replacement got {jreps}")

# R_retired split inheritance
b_ret, e_ret = ig.inherit_retired_on_split(
    [
        {"cohortId": "hp-00000001", "scope": "hp", "var": "poolType", "value": "pooled"},
        {"cohortId": "hp-00000001", "scope": "sub", "var": "isolationClass", "value": "standard"},
    ],
    "hp-00000002",
    "hp-00000003",
)
check(len(b_ret) == 2 and len(e_ret) == 1 and e_ret[0]["scope"] == "sub", "Gate 6: R_retired inheritance failed")

# ---------------------------------------------------------------------------
# Gate 7: Joint cross-cohort 150+150+150=450>400 tension & HDD v2 50k/5120 bounds
# ---------------------------------------------------------------------------
agg_by_id = {r["id"]: r for r in pack["aggregateRules"]}
for rid in (
    "pool-host-ceiling", "pool-session-ceiling", "stamp-host-ceiling", "stamp-user-ceiling",
    "storage-account-iops-ssd-ceiling", "storage-account-iops-hdd-ceiling",
    "storage-account-throughput-ssd-ceiling", "storage-account-throughput-hdd-ceiling",
):
    r = agg_by_id[rid]
    check(ig.evaluate_aggregate_rule(r, r["positiveFixture"]) == r["defaultOutcome"], f"Gate 7: {rid} pos fixture failed")
    check(ig.evaluate_aggregate_rule(r, r["negativeFixture"]) == "allowed", f"Gate 7: {rid} neg fixture failed")

check(
    ig.evaluate_aggregate_rule(agg_by_id["stamp-host-ceiling"], agg_by_id["stamp-host-ceiling"]["positiveFixture"]) == "conditional",
    "Gate 7: stamp-host-ceiling must return conditional tension, not blocked",
)

# ---------------------------------------------------------------------------
# Gate 8: True RFC 8785 (JCS) vectors + optional Node.js cross-runtime parity
# ---------------------------------------------------------------------------
check(ig.jcs_dumps({"b": 1, "a": -0.0}) == '{"a":0,"b":1}', "Gate 8: JCS -0 / key sort failed")
check(ig.jcs_dumps({"e": 1e-7, "f": 1e-6}) == '{"e":1e-7,"f":0.000001}', "Gate 8: JCS exponent format failed")
check(ig.jcs_dumps({"\u00e9": 1, "e\u0301": 2}) == '{"e\u0301":2,"\u00e9":1}', "Gate 8: JCS must NOT NFC-normalize")
try:
    ig.jcs_dumps(ig.MAX_SAFE_INT + 1)
    check(False, "Gate 8: unsafe integer must raise")
except ValueError:
    pass

# Cross-runtime check with Node.js (when available)
if shutil.which("node"):
    vec_obj = {"\u20ac": "Euro Sign", "\r": 1, "a": 0, "b": [True, False, None, 1.5, 1e-7]}
    py_jcs = ig.jcs_dumps(vec_obj)
    node_code = (
        "const o = JSON.parse(process.argv[1]);"
        "function jcs(v){"
        "if(v===null)return 'null';"
        "if(typeof v==='boolean'||typeof v==='number')return Object.is(v,-0)?'0':JSON.stringify(v);"
        "if(typeof v==='string')return JSON.stringify(v);"
        "if(Array.isArray(v))return '['+v.map(jcs).join(',')+']';"
        "return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+jcs(v[k])).join(',')+'}';"
        "}"
        "process.stdout.write(jcs(o));"
    )
    res = subprocess.run(["node", "-e", node_code, json.dumps(vec_obj)], capture_output=True, text=True, check=True)
    check(res.stdout == py_jcs, f"Gate 8: Python/Node JCS mismatch ({py_jcs!r} vs {res.stdout!r})")

# ---------------------------------------------------------------------------
# Gate 9: Runtime redaction & strict interrogation-bundle schema validation
# ---------------------------------------------------------------------------
check(ig.sample_band_or_suppress(9) is None, "Gate 9: <10 cohorts must suppress")
check(ig.sample_band_or_suppress(10) == "10-25", "Gate 9: 10 users should be 10-25")

good_bundle = {
    "schema": "avd-interrogation-bundle/v1",
    "status": "aligned-with-blockers",
    "ruleSetSha256": f"sha256:{pack_sha}",
    "trackFingerprint": ig.compute_track_fingerprint([{"scope": "hp-00000001"}], []),
    "suppressedSmallCohortCount": 1,
    "cohorts": [{"cohortId": "hp-00000001", "stampId": "sub-1a2b3c4d", "sampleBand": "100+", "outcome": "allowed"}],
    "decisions": [{"cohortId": "hp-00000001", "field": "hp.poolType", "value": "pooled", "provenance": "confirmed", "citedRules": []}],
    "conflicts": [],
    "blockers": [{"cohortId": "hp-00000001", "field": "hp.legacyAuthRequired", "epistemicState": "unknown", "citedRules": ["entra-only-legacy-ad-auth"]}],
    "costGuardOutcome": "unknown",
}
check(b_val.is_valid(good_bundle), f"Gate 9: good bundle invalid: {[e.message for e in b_val.iter_errors(good_bundle)]}")
check(ig.lint_export_redaction(good_bundle) == [], f"Gate 9: unexpected redaction issue: {ig.lint_export_redaction(good_bundle)}")

synthetic_ip = f"{10}.{1}.{2}.{3}"
bad_leak = {"cohortId": "hp-00000001", "sampleBand": "1-2", "note": f"CORP\\jdoe at {synthetic_ip}"}
check(len(ig.lint_export_redaction(bad_leak)) >= 3, "Gate 9: redaction linter missed leaks")

# ---------------------------------------------------------------------------
# Gate 10: Immutable observed-c11 pinning
# ---------------------------------------------------------------------------
ist, imcs = ig.fast_diag(
    DOMAINS, HARD_CONSTRAINTS,
    {"poolType": "pooled"},  # immutable observed-c11
    [("hostAgent", "sse-ztna-client")],  # declared C19 conflict
)
check(ist == ig.UNSAT and imcs == [("hostAgent", "sse-ztna-client")], "Gate 10: FastDiag must never retract observed-c11")

# ---------------------------------------------------------------------------
# Gate 11: Missing/stale retail rates -> costGuardOutcome == 'unknown'
# ---------------------------------------------------------------------------
snap = pack["retailRateSnapshot"]
cg_v1, dc1, ds1 = ig.evaluate_cost_guard(snap, "2026-12-23", "pooled-to-pooled", 7, 9, 0, "v1-premium", 200, [195, 5])
check(cg_v1 == "positive" and dc1 == 205.04 and ds1 == 0.0, f"Gate 11: v1 split got {(cg_v1, dc1, ds1)}")
cg_v1_tiny, dc2, ds2 = ig.evaluate_cost_guard(snap, "2026-12-23", "pooled-to-pooled", 7, 9, 0, "v1-premium", 200, [198, 2])
check(cg_v1_tiny == "positive" and dc2 == 205.04 and ds2 == 4.52, f"Gate 11: u_sub=2 floor got {(cg_v1_tiny, dc2, ds2)}")
cg_missing, _, _ = ig.evaluate_cost_guard(snap, "2026-12-23", "pooled-to-pooled", 7, 9, 0, "v2-ssd", 200, [195, 5])
check(cg_missing == "unknown", f"Gate 11: missing v2 rates must return unknown, got {cg_missing}")
cg_stale, _, _ = ig.evaluate_cost_guard(snap, "2027-06-01", "pooled-to-pooled", 7, 9, 0, "v1-premium", 200, [195, 5])
check(cg_stale == "unknown", f"Gate 11: stale snapshot must return unknown, got {cg_stale}")

# ---------------------------------------------------------------------------
# Gate 12: wave-00 small-cohort boundaries & LLM proposal validator
# ---------------------------------------------------------------------------
check(ig.wave00_size(3) == 3, "Gate 12: wave00(3) must be 3")
check(ig.wave00_size(20) == 5, "Gate 12: wave00(20) must be 5")
check(ig.wave00_size(80) == 5, "Gate 12: wave00(80) must be 5")
check(ig.wave00_size(10000) == 250, "Gate 12: wave00(10000) must be 250")

accepted_props = ig.validate_llm_proposals(
    [
        {"var": "legacyAuthRequired", "proposedValue": "none", "quoteSpan": "modern cloud auth only"},
        {"var": "poolType", "proposedValue": "personal", "quoteSpan": "modern cloud auth only"},  # observed-c11 immutable -> reject
        {"var": "legacyAuthRequired", "proposedValue": "none", "quoteSpan": "fabricated quote"},  # bad quoteSpan -> reject
    ],
    "The apps use modern cloud auth only.",
    DOMAINS,
    {"poolType"},
)
check(len(accepted_props) == 1 and accepted_props[0]["selected"] is False and accepted_props[0]["provenance"] == ig.PROV_LLM,
      f"Gate 12: LLM proposal validation failed: {accepted_props}")

# ---------------------------------------------------------------------------
# Gate 13: Shared JCS golden vectors, waiver fail-closed, & 5 conformance transcripts
# ---------------------------------------------------------------------------
jcs_vectors = json.loads((ROOT / "tests" / "fixtures" / "interrogation" / "interrogation-jcs-vectors.json").read_text(encoding="utf-8"))
for ev in jcs_vectors["edgeVectors"]:
    got = ig.jcs_dumps(ev["input"])
    check(got == ev["expectedJcs"], f"Gate 13 JCS edge {ev['name']}: got {got!r}, want {ev['expectedJcs']!r}")

for bad_int in (int(jcs_vectors["rejectedEdgeValues"]["unsafeInt"]), int(jcs_vectors["rejectedEdgeValues"]["unsafeNegativeInt"])):
    raised = False
    try:
        ig.jcs_dumps(bad_int)
    except ValueError:
        raised = True
    check(raised, f"Gate 13 JCS must reject unsafe int {bad_int}")

for nf_tok in jcs_vectors["rejectedEdgeValues"]["nonFinite"]:
    raised = False
    try:
        ig.jcs_dumps(float(nf_tok))
    except ValueError:
        raised = True
    check(raised, f"Gate 13 JCS must reject non-finite {nf_tok}")

for uf_tok in jcs_vectors["rejectedEdgeValues"]["unsafeIntegralFloats"]:
    raised = False
    try:
        ig.jcs_dumps(float(uf_tok))
    except ValueError:
        raised = True
    check(raised, f"Gate 13 JCS must reject unsafe integral float {uf_tok}")

for cp_hex in jcs_vectors["rejectedEdgeValues"]["loneSurrogateCodePoints"]:
    sur_ch = chr(int(cp_hex, 16))
    for bad_obj in (sur_ch, f"a{sur_ch}b", {sur_ch: 1}):
        raised = False
        try:
            ig.jcs_dumps(bad_obj)
        except ValueError:
            raised = True
        check(raised, f"Gate 13 JCS must reject lone UTF-16 surrogate U+{cp_hex}")

df_vec = jcs_vectors["designFingerprintVector"]
df_payload = {
    "activeWaivers": sorted(df_vec["activeWaivers"], key=ig.jcs_dumps),
    "resolvedScopeVectors": sorted(df_vec["resolvedScopeVectors"], key=ig.jcs_dumps),
}
check(ig.jcs_dumps(df_payload) == df_vec["expectedJcs"], "Gate 13 designFingerprint JCS mismatch")
check(
    ig.compute_design_fingerprint(df_vec["resolvedScopeVectors"], df_vec["activeWaivers"]) == df_vec["expectedSha256"],
    "Gate 13 designFingerprint SHA-256 mismatch",
)

sd_vec = jcs_vectors["assessmentScopeDigestVector"]
sd_payload = {
    "scopes": sorted(sd_vec["scopes"], key=ig.jcs_dumps),
    "waivers": sorted(sd_vec["waivers"], key=ig.jcs_dumps),
}
check(ig.jcs_dumps(sd_payload) == sd_vec["expectedJcs"], "Gate 13 assessmentScopeDigest JCS mismatch")
check(ig.sha256_jcs(sd_payload) == sd_vec["expectedSha256"], "Gate 13 assessmentScopeDigest SHA-256 mismatch")

# Strict fail-closed waiver activation
base_w = {
    "checkId": "asm-files-private-endpoint",
    "scopeId": "sub-1a2b3c4d",
    "reasonCode": "third-party-equivalent",
    "expiryDays": 90,
    "approvedOn": "2026-12-01",
    "approverRole": "security-architect",
    "evidenceHash": "sha256:" + ("b" * 64),
}
check(ig.is_waiver_active(base_w, "2026-12-24") is True, "Gate 13: valid non-expired waiver must be active")
check(ig.is_waiver_active(base_w, "2027-06-01") is False, "Gate 13: expired waiver must be inactive")
check(ig.is_waiver_active(base_w, "2026-11-30") is False, "Gate 13: future-dated waiver (approvedOn > evaluationDate) must be inactive")
check(ig.is_waiver_active({**base_w, "approvedOn": "9999-12-31"}, "2026-12-24") is False, "Gate 13: future 9999-12-31 waiver must be inactive")
check(ig.is_waiver_active({**base_w, "approvedOn": "9999-12-31"}, "9999-12-31") is False, "Gate 13: 9999-12-31 + expiryDays OverflowError must fail closed without crashing")
check(ig.is_waiver_active({**base_w, "approvedOn": "2026-12-01\n"}, "2026-12-24") is False, "Gate 13: trailing newline in approvedOn must fail closed")
check(ig.is_waiver_active(base_w, "2026-12-24\n") is False, "Gate 13: trailing newline in evaluationDate must fail closed")
check(ig.is_waiver_active({**base_w, "evidenceHash": ("sha256:" + ("b" * 64) + "\n")}, "2026-12-24") is False, "Gate 13: trailing newline in evidenceHash must fail closed")
check(ig.is_waiver_active({k: v for k, v in base_w.items() if k != "approvedOn"}, "2026-12-24") is False, "Gate 13: missing approvedOn must fail closed")
check(ig.is_waiver_active({k: v for k, v in base_w.items() if k != "approverRole"}, "2026-12-24") is False, "Gate 13: missing approverRole must fail closed")
check(ig.filter_active_waivers([base_w, {k: v for k, v in base_w.items() if k != "approverRole"}], "2026-12-24") == [base_w], "Gate 13: filter_active_waivers mismatch")

# 5 Golden Conformance Transcripts
transcripts = json.loads((ROOT / "tests" / "fixtures" / "interrogation" / "interrogation-conformance-transcripts.json").read_text(encoding="utf-8"))
check(transcripts["packSha256"] == f"sha256:{pack_sha}", "Gate 13 transcripts packSha256 mismatch")
by_id = {t["id"]: t for t in transcripts["transcripts"]}

def _pf(pf_dict: dict) -> dict:
    return ig.evaluate_preflight(
        cloud=pf_dict["cloud"],
        isolation_class=pf_dict["isolation"],
        offline=pf_dict["offline"],
    )


t1 = by_id["t1-clean-sat-c11-preload"]
t1_in = t1["input"]
t1_out = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=_pf(t1_in["preflight"]),
    estate_id=t1_in["estateId"],
    cohort_id=t1_in["cohortId"],
    stamp_id=t1_in["stampId"],
    cohort_users=t1_in["cohortUsers"],
    persona_ids=t1_in["personaIds"],
    c11_snapshot=t1_in["c11Snapshot"],
    answers=t1_in["answers"],
    now_iso=t1_in["nowIso"],
)
check(ig.jcs_dumps(t1_out["bundle"]) == ig.jcs_dumps(t1["expectedBundle"]), "Gate 13 T1 bundle mismatch")
check(b2_val.is_valid(t1_out["bundle"]), f"Gate 13 T1 bundle schema error: {[e.message for e in b2_val.iter_errors(t1_out['bundle'])]}")
t1_int = ig.build_intake_from_bundle(
    t1_out["bundle"],
    estate=t1_in["estateId"],
    answered_on=t1_in["nowIso"],
    version="v2",
    use_cases=t1_in["personaIds"],
    cloud=t1_in["preflight"]["cloud"],
)
check(ig.jcs_dumps(t1_int) == ig.jcs_dumps(t1["expectedIntake"]), "Gate 13 T1 intake mismatch")
check(i2_val.is_valid(t1_int), f"Gate 13 T1 intake schema error: {[e.message for e in i2_val.iter_errors(t1_int)]}")

t2 = by_id["t2-unsat-conflict-f3-office"]
t2_doms = ig.build_domains_from_pack(pack)
t2_rules = ig.build_local_constraints_from_pack(pack, include_soft=False)
t2_c = [tuple(x) for x in t2["solverInput"]["cOrdered"]]
t2_st, _ = ig.exists_completion(t2_doms, t2_rules, {}, dict(t2_c))
_, t2_mus = ig.quick_xplain(t2_doms, t2_rules, {}, t2_c)
_, t2_mcs = ig.fast_diag(t2_doms, t2_rules, {}, t2_c)
t2_rem = {k: v for k, v in t2_c if k not in {x[0] for x in t2_mcs}}
t2_rst, t2_reps = ig.propose_replacement_repairs(t2_doms, t2_rules, {}, t2_rem, [x[0] for x in t2_mcs])
check(t2_st == t2["expectedSolver"]["satStatus"], "Gate 13 T2 satStatus mismatch")
check([list(x) for x in t2_mus] == t2["expectedSolver"]["mus"], "Gate 13 T2 MUS mismatch")
check([list(x) for x in t2_mcs] == t2["expectedSolver"]["mcs"], "Gate 13 T2 MCS mismatch")
check(t2_rst == t2["expectedSolver"]["repairStatus"] and t2_reps == t2["expectedSolver"]["repairs"], "Gate 13 T2 repairs mismatch")

t2_sin = t2["sessionInput"]
t2_sout = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=_pf(t2_sin["preflight"]),
    estate_id=t2_sin["estateId"],
    cohort_id=t2_sin["cohortId"],
    stamp_id=t2_sin["stampId"],
    cohort_users=t2_sin["cohortUsers"],
    confirmed_proposals=t2_sin["confirmedProposals"],
    answers=t2_sin["answers"],
    now_iso=t2_sin["nowIso"],
)
check(ig.jcs_dumps(t2_sout["bundle"]) == ig.jcs_dumps(t2["expectedBundle"]), "Gate 13 T2 session bundle mismatch")
check(b2_val.is_valid(t2_sout["bundle"]), "Gate 13 T2 bundle schema error")

t3 = by_id["t3-k3-epistemic-blockers"]
t3_in = t3["input"]
t3_out = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=_pf(t3_in["preflight"]),
    estate_id=t3_in["estateId"],
    cohort_id=t3_in["cohortId"],
    stamp_id=t3_in["stampId"],
    cohort_users=t3_in["cohortUsers"],
    answers=t3_in["answers"],
    now_iso=t3_in["nowIso"],
)
check(ig.jcs_dumps(t3_out["bundle"]) == ig.jcs_dumps(t3["expectedBundle"]), "Gate 13 T3 bundle mismatch")
check(b2_val.is_valid(t3_out["bundle"]), "Gate 13 T3 bundle schema error")

t4 = by_id["t4-small-cohort-suppression-and-v1-refusal"]
t4_in = t4["input"]
t4_out = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=_pf(t4_in["preflight"]),
    estate_id=t4_in["estateId"],
    cohort_id=t4_in["cohortId"],
    stamp_id=t4_in["stampId"],
    cohort_users=t4_in["cohortUsers"],
    answers=t4_in["answers"],
    subset_splits=t4_in["subsetSplits"],
    now_iso=t4_in["nowIso"],
)
check(ig.jcs_dumps(t4_out["bundle"]) == ig.jcs_dumps(t4["expectedBundle"]), "Gate 13 T4 bundle mismatch")
check(b2_val.is_valid(t4_out["bundle"]), "Gate 13 T4 bundle schema error")
t4_int = ig.build_intake_from_bundle(
    t4_out["bundle"],
    estate=t4_in["estateId"],
    answered_on=t4_in["nowIso"],
    version="v2",
    cloud=t4_in["preflight"]["cloud"],
)
check(ig.jcs_dumps(t4_int) == ig.jcs_dumps(t4["expectedIntake"]), "Gate 13 T4 intake mismatch")
check(i2_val.is_valid(t4_int), "Gate 13 T4 intake schema error")
t4_v1_refused = False
try:
    ig.build_intake_from_bundle(t4_out["bundle"], estate=t4_in["estateId"], answered_on=t4_in["nowIso"], version="v1", allow_lossy_v1=True)
except ValueError:
    t4_v1_refused = True
check(t4_v1_refused == t4["expectV1Refused"], "Gate 13 T4 v1 refusal check failed")

t4_mc = t4["multiCohortInput"]
t4_mc_out = ig.build_interrogation_bundle(
    status=t4_mc["status"],
    rule_set_sha256=pack_sha,
    cohorts=t4_mc["cohorts"],
    decisions=t4_mc["decisions"],
    conflicts=[],
    blockers=[],
    cost_guard_outcome=t4_mc["costGuardOutcome"],
)
check(ig.jcs_dumps(t4_mc_out) == ig.jcs_dumps(t4["expectedMultiCohortBundle"]), "Gate 13 T4 multi-cohort bundle mismatch")
check(b2_val.is_valid(t4_mc_out), "Gate 13 T4 multi-cohort schema error")

t5 = by_id["t5-cost-guard-three-valued"]
for case in t5["cases"]:
    got = list(ig.evaluate_cost_guard(snap, *case["args"]))
    check(got == case["expected"], f"Gate 13 T5 {case['name']}: got {got}, want {case['expected']}")

t6 = by_id["t6-visible-waiver-projection-and-scope-routing"]
t6_in = t6["input"]
t6_active = ig.filter_active_waivers(t6_in["waivers"], t6_in["evaluationDate"])
t6_out = ig.build_interrogation_bundle(
    status=t6_in["status"],
    rule_set_sha256=pack_sha,
    cohorts=t6_in["cohorts"],
    decisions=t6_in["decisions"],
    conflicts=[],
    blockers=[],
    cost_guard_outcome=t6_in["costGuardOutcome"],
    active_waivers=t6_active,
)
check(ig.jcs_dumps(t6_out) == ig.jcs_dumps(t6["expectedBundle"]), "Gate 13 T6 bundle mismatch")
check(b2_val.is_valid(t6_out), "Gate 13 T6 bundle schema error")
t6_int = ig.build_intake_from_bundle(
    t6_out,
    estate=t6_in["estateId"],
    answered_on=t6_in["evaluationDate"],
    version="v2",
    cloud="commercial",
)
check(ig.jcs_dumps(t6_int) == ig.jcs_dumps(t6["expectedIntake"]), "Gate 13 T6 intake mismatch")
check(i2_val.is_valid(t6_int), "Gate 13 T6 intake schema error")
t6_decls = {sd["scopeId"]: sd for sd in t6_int["scopeDeclarations"]}
check(t6_decls.get("est-0a1b2c3d", {}).get("licenseTier") == "e5", "Gate 13 T6 est.* must route to estateId")
check(t6_decls.get("sub-1a2b3c4d", {}).get("infraPosture") == "near-zero", "Gate 13 T6 sub.* must route to stampId")
check(t6_decls.get("hp-00000002", {}).get("availabilityClass") == "standard-business", "Gate 13 T6 hp.* must route to cohortId")
check("hp-00000003" not in t6_decls, "Gate 13 T6 suppressed cohort must stay excluded")

# ---------------------------------------------------------------------------
# Gate 14: Hardening regressions (provenance forgery, suppression bypass,
#          v1 non-relabeling, visible-projection waivers, st-* non-derivation)
# ---------------------------------------------------------------------------
# 1. Provenance forgery rejected in _set_declared and proposal ingestion
for bad_prov_call in (
    lambda: ig._set_declared({}, "poolType", "pooled", ig.PROV_CONFIRMED, source=ig.SOURCE_OBSERVED),
    lambda: ig._set_declared({}, "poolType", "pooled", ig.PROV_OBSERVED),
    lambda: ig._set_declared({}, "poolType", "pooled", ig.PROV_CONFIRMED, source=ig.SOURCE_GAC),
    lambda: ig._make_declared_slot("pooled", ig.PROV_OBSERVED),
    lambda: ig._make_declared_slot("pooled", ig.PROV_CONFIRMED, source=ig.SOURCE_OBSERVED),
):
    raised = False
    try:
        bad_prov_call()
    except ValueError:
        raised = True
    check(raised, "Gate 14: _set_declared/_make_declared_slot must reject observed-c11 / invalid gac-deduced")

for forged_src in (ig.SOURCE_OBSERVED, ig.SOURCE_GAC, "bogus-source"):
    for forged_prop in (
        {"var": "legacyAuthRequired", "value": "none", "selected": True, "provenance": "confirmed", "source": forged_src},
        {"var": "legacyAuthRequired", "value": "none", "confirmed": True, "source": forged_src},
    ):
        raised = False
        try:
            ig.run_interrogation_session(
                pack=pack,
                pack_sha256=pack_sha,
                preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
                confirmed_proposals=[forged_prop],
            )
        except ValueError:
            raised = True
        check(raised, f"Gate 14: proposal ingestion must reject forged source {forged_src!r}")

# 2. Empty cohorts must NOT bypass visible_ids filtering
empty_coh_bundle = ig.build_interrogation_bundle(
    status="incomplete",
    rule_set_sha256=pack_sha,
    cohorts=[],
    decisions=[{"cohortId": "hp-00000001", "field": "hp.poolType", "value": "pooled", "source": "human", "confirmed": True, "citedRules": []}],
    conflicts=[{"cohortId": "hp-00000001", "ruleIds": ["f3-desktop-apps"], "mus": ["a=1"], "mcs": ["a=1"], "chosenReplacement": {"a": 0}}],
    blockers=[{"cohortId": "hp-00000001", "field": "est.identityLane", "epistemicState": "unknown", "citedRules": ["entra-only-legacy-ad-auth"]}],
    active_waivers=[base_w, {**base_w, "scopeId": "est-0a1b2c3d"}],
)
check(empty_coh_bundle["decisions"] == [], "Gate 14: empty cohorts must clear decisions")
check(empty_coh_bundle["conflicts"] == [], "Gate 14: empty cohorts must clear conflicts")
check(empty_coh_bundle["blockers"] == [], "Gate 14: empty cohorts must clear blockers")
check(
    empty_coh_bundle["designFingerprint"] == ig.compute_design_fingerprint([], []),
    "Gate 14: empty cohorts / empty visible_ids must clear all scoped waivers from designFingerprint",
)

# 3. Complementary suppression also clears est-*, sub-*, hp-* waivers from designFingerprint
comp_waiver_bundle = ig.build_interrogation_bundle(
    status="aligned",
    rule_set_sha256=pack_sha,
    cohorts=[
        {"cohortId": "hp-00000001", "stampId": "sub-1a2b3c4d", "exactUserCount": 50, "outcome": "allowed"},
        {"cohortId": "hp-00000002", "stampId": "sub-1a2b3c4d", "exactUserCount": 4, "outcome": "allowed"},
    ],
    decisions=[{"cohortId": "hp-00000001", "field": "hp.poolType", "value": "pooled", "source": "human", "confirmed": True, "citedRules": []}],
    conflicts=[],
    blockers=[],
    active_waivers=[base_w, {**base_w, "scopeId": "est-0a1b2c3d"}, {**base_w, "scopeId": "hp-00000001"}],
)
check(
    comp_waiver_bundle["designFingerprint"] == ig.compute_design_fingerprint([], []),
    "Gate 14: complementary suppression must clear all waivers from designFingerprint",
)

# 4. v1 bundle emission validates STRICT_V1_SCOPE_RE on stampId/decisions/conflicts/blockers too

for col_key, bad_entry in (
    ("decisions", {"cohortId": "hp-ab12", "field": "hp.poolType", "value": "pooled", "source": "human", "confirmed": True, "citedRules": []}),
    ("conflicts", {"cohortId": "hp-ab12", "ruleIds": ["f3-desktop-apps"], "mus": ["a=1"], "mcs": ["a=1"], "chosenReplacement": {"a": 0}}),
    ("blockers", {"cohortId": "hp-ab12", "field": "est.identityLane", "epistemicState": "unknown", "citedRules": []}),
):
    raised = False
    try:
        ig.build_intake_from_bundle(
            {
                "schema": "avd-interrogation-bundle/v1",
                "status": "aligned",
                "ruleSetSha256": f"sha256:{pack_sha}",
                "trackFingerprint": "sha256:" + ("a" * 64),
                "suppressedSmallCohortCount": 0,
                "cohorts": [{"cohortId": "hp-00000001", "stampId": "sub-1a2b3c4d", "sampleBand": "100+", "outcome": "allowed"}],
                "decisions": [bad_entry] if col_key == "decisions" else [],
                "conflicts": [bad_entry] if col_key == "conflicts" else [],
                "blockers": [bad_entry] if col_key == "blockers" else [],
                "costGuardOutcome": "non-positive",
            },
            estate="est-0a1b2c3d",
            answered_on="2026-12-24",
            version="v1",
            allow_lossy_v1=True,
        )
    except ValueError:
        raised = True
    check(raised, f"Gate 14: v1 intake conversion must reject non-8-hex cohortId in {col_key}")

raised_v1_stamp = False
try:
    ig.build_interrogation_bundle(
        status="aligned",
        rule_set_sha256=pack_sha,
        cohorts=[{"cohortId": "hp-00000001", "stampId": "sub-ab12", "exactUserCount": 50, "outcome": "allowed"}],
        decisions=[],
        conflicts=[],
        blockers=[],
        bundle_version="v1",
    )
except ValueError:
    raised_v1_stamp = True
check(raised_v1_stamp, "Gate 14: v1 bundle emission must reject non-8-hex stampId")

# 5. v1 -> v2 intake conversion must NOT relabel trackFingerprint as designFingerprint
v1_to_v2 = ig.build_intake_from_bundle(
    good_bundle,
    estate="est-0a1b2c3d",
    answered_on="2026-12-24",
    version="v2",
)
check("interrogation" not in v1_to_v2, "Gate 14: v1 bundle without designFingerprint must omit intake.interrogation rather than relabeling trackFingerprint")
check(i2_val.is_valid(v1_to_v2), "Gate 14: v1->v2 intake without interrogation must still validate against intake-v2 schema")

# 6. run_interrogation_session must NOT derive st-* from sub-*
no_sa_snap = {
    "estate": "est-0a1b2c3d",
    "cloud": "commercial",
    "subscriptions": [
        {
            "id": "sub-deadbeef",
            "hostPools": [{"id": "hp-0a1b2c3d", "type": "pooled", "hostPlacement": "azure", "maxSessionLimit": 10}],
        }
    ],
}
st_res = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
    estate_id="est-0a1b2c3d",
    cohort_id="hp-0a1b2c3d",
    stamp_id="sub-deadbeef",
    c11_snapshot=no_sa_snap,
    answers=t1_in["answers"],
    now_iso="2026-12-24",
)
check(st_res["bundle"]["status"] == "aligned", "Gate 14: session with sub-deadbeef must succeed")
check("st-deadbeef" not in json.dumps(st_res), "Gate 14: st-* must never be derived from sub-*")

# 7. now_iso=None defaults dynamically to UTC today (not frozen 2026-12-24)
check(
    ig.run_interrogation_session.__kwdefaults__["now_iso"] is None,
    "Gate 14: run_interrogation_session now_iso default must be None",
)
with mock.patch.object(ig, "datetime") as mock_dt:
    mock_dt.now.return_value = datetime(2027, 6, 1, 12, 0, tzinfo=UTC)
    dyn_res = ig.run_interrogation_session(
        pack=pack,
        pack_sha256=pack_sha,
        preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
        cohort_users=200,
        answers={**t1_in["answers"], "q-app-multisession-compat": "subset-incompatible"},
        subset_splits={"q-app-multisession-compat": 25},
        waivers=[base_w],  # approvedOn 2026-12-01 + 90d < 2027-06-01
    )
    mock_dt.now.assert_called_once_with(UTC)
    cli_args = ig._build_cli_parser().parse_args(["--cloud", "commercial", "--isolation", "standard", "--out-dir", "out"])
    check(cli_args.now == "2027-06-01", f"Gate 14: CLI --now default must use UTC date, got {cli_args.now!r}")
    mock_dt.now.assert_called_with(UTC)
    check(
        dyn_res["bundle"]["costGuardOutcome"] == "unknown",
        f"Gate 14: dynamic UTC 2027-06-01 must make 2026 rate snapshot stale (unknown), got {dyn_res['bundle']['costGuardOutcome']}",
    )
    check(
        dyn_res["bundle"]["designFingerprint"] == ig.compute_design_fingerprint(dyn_res["bundle"]["decisions"], []),
        "Gate 14: dynamic UTC 2027-06-01 must expire 2026-12-01 waiver",
    )

# 8. breakProbe split skips existing cohort IDs and C11 preloaded hostPool IDs
split_self_skip = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
    cohort_id="hp-00000002",
    cohort_users=200,
    answers={**t1_in["answers"], "q-app-multisession-compat": "subset-incompatible"},
    subset_splits={"q-app-multisession-compat": 25},
    now_iso="2026-12-24",
)
split_self_ids = [c["cohortId"] for c in split_self_skip["bundle"]["cohorts"]]
check(split_self_ids == ["hp-00000002", "hp-00000003"], f"Gate 14: breakProbe must skip existing cohortId hp-00000002, got {split_self_ids}")

c11_multi_hp = {
    "estate": "est-0a1b2c3d",
    "cloud": "commercial",
    "subscriptions": [
        {
            "id": "sub-1a2b3c4d",
            "hostPools": [
                {"id": "hp-00000001", "type": "pooled", "hostPlacement": "azure", "maxSessionLimit": 10},
                {"id": "hp-00000002", "type": "pooled", "hostPlacement": "azure", "maxSessionLimit": 10},
            ],
        }
    ],
}
split_c11_skip = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
    estate_id="est-0a1b2c3d",
    cohort_id="hp-00000001",
    stamp_id="sub-1a2b3c4d",
    cohort_users=200,
    c11_snapshot=c11_multi_hp,
    answers={**t1_in["answers"], "q-app-multisession-compat": "subset-incompatible"},
    subset_splits={"q-app-multisession-compat": 25},
    now_iso="2026-12-24",
)
split_c11_ids = [c["cohortId"] for c in split_c11_skip["bundle"]["cohorts"]]
check(split_c11_ids == ["hp-00000001", "hp-00000003"], f"Gate 14: breakProbe must skip C11 preloaded hp-00000002, got {split_c11_ids}")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS interrogation core (Gates 1-14, 20 adversarial cases, RFC 8785 JCS parity clean)")
