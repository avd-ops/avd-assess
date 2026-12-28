#!/usr/bin/env python3
"""Offline tests for the Mode A interrogation CLI (tools/interrogate.py) and optional
out-of-core LLM pre-filler (tools/interrogate_llm_prefill.py).

All sensitive test tokens (IPv4, IPv6, UUID, email, NetBIOS user, secret prefixes) are
assembled dynamically at runtime so repo leak checks stay clean.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import ast
import json
import re
import sys
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import interrogate as ig
import interrogate_llm_prefill as llm

errors: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def _schema(name: str) -> Draft202012Validator:
    s = json.loads((ROOT / "contracts" / "schemas" / name).read_text(encoding="utf-8"))
    return Draft202012Validator(s)


def _ipv4(*parts: int) -> str:
    return ".".join(str(p) for p in parts)


# ---------------------------------------------------------------------------
# 1. Zero network / LLM imports inside tools/interrogate.py
# ---------------------------------------------------------------------------
forbidden_imports = {"urllib", "http", "socket", "ssl", "requests", "httpx", "openai", "anthropic"}
tree = ast.parse((ROOT / "tools" / "interrogate.py").read_text(encoding="utf-8"))
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        for alias in node.names:
            top = alias.name.split(".")[0]
            check(top not in forbidden_imports, f"interrogate.py imported forbidden module {alias.name!r}")
    elif isinstance(node, ast.ImportFrom) and node.module:
        top = node.module.split(".")[0]
        check(top not in forbidden_imports, f"interrogate.py imported from forbidden module {node.module!r}")

# ---------------------------------------------------------------------------
# 2. Pack integrity verification (good & 1-byte tampered fail-closed)
# ---------------------------------------------------------------------------
pack_path = ROOT / "interrogation-pack.json"
sha_path = ROOT / "interrogation-pack.sha256"
pack, pack_sha = ig.verify_and_load_pack(pack_path, sha_path)
check(len(pack_sha) == 64, "verify_and_load_pack returned invalid SHA-256")

with tempfile.TemporaryDirectory() as tmp:
    tampered = Path(tmp) / "tampered-pack.json"
    raw = bytearray(pack_path.read_bytes())
    raw[0] = ord(" ") if raw[0] != ord(" ") else ord("{")
    tampered.write_bytes(bytes(raw))
    tampered_failed = False
    try:
        ig.verify_and_load_pack(tampered, sha_path)
    except ValueError:
        tampered_failed = True
    check(tampered_failed, "verify_and_load_pack must reject tampered pack bytes")

# ---------------------------------------------------------------------------
# 3. Preflight gate parity & C11 preload
# ---------------------------------------------------------------------------
pf_ok = ig.evaluate_preflight("commercial", "standard", offline=False)
check(pf_ok["allowed"] is True and pf_ok["llmAllowed"] is True, f"expected allowed+llmAllowed, got {pf_ok}")

for cloud, iso, offline, want_status in (
    ("commercial", "standard", True, None),
    ("usgov", "standard", False, None),
    ("commercial", "cleanroom", False, None),
    ("commercial", "sovereign-usgov", False, None),
    ("commercial", "sovereign-enclave", False, "unsupported-environment"),
    ("air-gapped", "standard", False, "unsupported-environment"),
    ("commercial", "unknown", False, "incomplete"),
    ("", "standard", False, "incomplete"),
):
    pf = ig.evaluate_preflight(cloud, iso, offline)
    check(pf["llmAllowed"] is False, f"llmAllowed must be False for {(cloud, iso, offline)}")
    if want_status is not None:
        check(pf["allowed"] is False and pf["exitStatus"] == want_status, f"bad preflight for {(cloud, iso)}: {pf}")

c11_snap = {
    "estate": "est-0a1b2c3d",
    "cloud": "commercial",
    "entra": {"subscribedSkus": {"SPE_E5": 100}},
    "m365": {"m365AppsSharedComputerActivation": False},
    "subscriptions": [
        {
            "id": "sub-1a2b3c4d",
            "logAnalytics": {"sentinelEnabled": True, "sentinelDataLakeAttached": False, "uncappedWorkspaces": 0},
            "storageAccounts": [{"sku": "Premium_LRS"}],
            "hostPools": [
                {"id": "hp-0a1b2c3d", "type": "pooled", "hostPlacement": "azure", "maxSessionLimit": 10, "sessionHosts": {"gpuHosts": 0, "total": 4}}
            ],
        }
    ],
}
preload = ig.preload_c11_facts(c11_snap)
check(preload["estateSlots"]["est.licenseTier"]["observed"]["value"] == "e5", "C11 preload missed licenseTier=e5")
check(preload["hostPools"]["hp-0a1b2c3d"]["hp.poolType"]["observed"]["value"] == "pooled", "C11 preload missed poolType=pooled")
check(preload["hostPools"]["hp-0a1b2c3d"]["hp.gpuVendor"]["observed"]["value"] == "none", "C11 preload missed gpuVendor=none")

c11_hybrid_snap = {
    "estate": "est-0a1b2c3d",
    "cloud": "commercial",
    "entra": {"subscribedSkus": {"SPE_E5": 100}},
    "m365": {"m365AppsSharedComputerActivation": False},
    "subscriptions": [
        {
            "id": "sub-1a2b3c4d",
            "logAnalytics": {"sentinelEnabled": True, "sentinelDataLakeAttached": False, "uncappedWorkspaces": 0},
            "storageAccounts": [{"sku": "Premium_LRS"}],
            "hostPools": [
                {
                    "id": "hp-0b1c2d3e",
                    "type": "pooled",
                    "hostPlacement": "avd-hybrid",
                    "arcResourceGroupReaderAssigned": True,
                    "maxSessionLimit": 10,
                    "sessionHosts": {
                        "gpuHosts": 0,
                        "total": 4,
                        "arcConnected": 4,
                        "arcAgentDisconnected": 0,
                        "cloudDeviceExtensionFailed": 0,
                        "clientMultisessionOnHybrid": 0,
                        "windowsServerEntraOnlyOnHybrid": 0,
                    },
                }
            ],
        }
    ],
}
preload_hybrid = ig.preload_c11_facts(c11_hybrid_snap)
check(
    preload_hybrid["hostPools"]["hp-0b1c2d3e"]["hp.hostPlacement"]["observed"]["value"] == "avd-hybrid",
    "C11 preload missed hostPlacement=avd-hybrid",
)

# ---------------------------------------------------------------------------
# 4. End-to-end CLI Mode A runs (v2 & v1 intake, bundle v2 JCS, redaction, salt isolation)
# ---------------------------------------------------------------------------
bundle_v1_val = _schema("interrogation-bundle.schema.json")
bundle_val = _schema("interrogation-bundle-v2.schema.json")
v1_val = _schema("intake.schema.json")
v2_val = _schema("intake-v2.schema.json")

good_answers = {
    "q-isolation-class": "standard",
    "q-host-placement": "azure",
    "q-identity-lane": "entra-only",
    "q-legacy-auth-required": "none",
    "q-license-sku": "m365-e5",
    "q-license-tier": "e5",
    "q-infra-posture": "near-zero",
    "q-availability-class": "standard-business",
    "q-host-agent-gsa": "no-gsa",
    "q-sentinel-grant-misuse": "no-misuse",
    "q-app-multisession-compat": "compatible",
    "q-endpoint-posture": "managed",
    "q-storage-media-tier": "ssd",
}

with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    ans_path = tdir / "answers.json"
    ans_path.write_text(json.dumps(good_answers), encoding="utf-8")
    snap_path = tdir / "c11.json"
    snap_path.write_text(json.dumps(c11_snap), encoding="utf-8")
    out_v2 = tdir / "out-v2"
    sess_path = tdir / "local-session.json"

    rc = ig.main([
        "--cloud", "commercial",
        "--isolation", "standard",
        "--offline",
        "--c11-snapshot", str(snap_path),
        "--estate", "est-0a1b2c3d",
        "--cohort-id", "hp-0a1b2c3d",
        "--stamp-id", "sub-1a2b3c4d",
        "--cohort-users", "120",
        "--persona", "knowledge-worker",
        "--answers", str(ans_path),
        "--intake-version", "v2",
        "--out-dir", str(out_v2),
        "--session-out", str(sess_path),
        "--now", "2026-12-24",
    ])
    check(rc == 0, f"CLI v2 exited {rc}")
    bundle_text = (out_v2 / "interrogation-bundle.json").read_text(encoding="utf-8")
    bundle = json.loads(bundle_text)
    intake_v2 = json.loads((out_v2 / "intake.json").read_text(encoding="utf-8"))
    md_text = (out_v2 / "decision-register.md").read_text(encoding="utf-8")
    sess_doc = json.loads(sess_path.read_text(encoding="utf-8"))

    check(bundle_text == ig.jcs_dumps(bundle) + "\n", "CLI bundle output is not canonical RFC 8785 JCS")
    check(bundle["schema"] == "avd-interrogation-bundle/v2", f"expected v2 bundle schema, got {bundle.get('schema')}")
    check(bundle_val.is_valid(bundle), f"CLI bundle schema errors: {[e.message for e in bundle_val.iter_errors(bundle)]}")
    check(bundle["status"] == "aligned", f"expected aligned status, got {bundle['status']}")
    check(ig.lint_export_redaction(bundle) == [], f"CLI bundle redaction errors: {ig.lint_export_redaction(bundle)}")
    check(v2_val.is_valid(intake_v2), f"CLI intake v2 schema errors: {[e.message for e in v2_val.iter_errors(intake_v2)]}")
    check(intake_v2["useCases"] == ["knowledge-worker"], "intake v2 missing useCases")
    check(intake_v2["interrogation"]["designFingerprint"] == bundle["designFingerprint"], "designFingerprint mismatch")
    check(intake_v2["hasSuppressedSmallCohorts"] is False, "expected hasSuppressedSmallCohorts=False")
    check("Personal project, not for production" in md_text, "decision register missing disclaimer")
    check(bundle["designFingerprint"] in md_text, "decision register missing designFingerprint")

    # Verify scope prefixes on decisions[] (est.*, sub.*, hp.*)
    fields_by_leaf = {d["field"].split(".")[-1]: d for d in bundle["decisions"]}
    check(fields_by_leaf["licenseTier"]["field"] == "est.licenseTier", f"expected est.licenseTier, got {fields_by_leaf['licenseTier']['field']}")
    check(fields_by_leaf["licenseTier"]["source"] == "observed-c11" and fields_by_leaf["licenseTier"]["confirmed"] is True, "expected observed-c11 confirmed=True")
    check(fields_by_leaf["mediaTier"]["field"] == "sub.mediaTier", f"expected sub.mediaTier, got {fields_by_leaf['mediaTier']['field']}")
    check(fields_by_leaf["poolType"]["field"] == "hp.poolType", f"expected hp.poolType, got {fields_by_leaf['poolType']['field']}")

    # Verify scope declarations map est.* -> estateId
    scope_decls = {sd["scopeId"]: sd for sd in intake_v2.get("scopeDeclarations") or []}
    check("est-0a1b2c3d" in scope_decls and scope_decls["est-0a1b2c3d"].get("licenseTier") == "e5", f"expected est-0a1b2c3d in scopeDeclarations, got {scope_decls}")
    check("hp-0a1b2c3d" not in scope_decls, f"est.* fields must not attach to hp-0a1b2c3d: {scope_decls}")

    # --waivers CLI flag: active waiver enters designFingerprint, approverRole/approvedOn stripped from intake.json
    waivers_path = tdir / "waivers.json"
    waivers_path.write_text(json.dumps([
        {
            "checkId": "asm-files-private-endpoint",
            "scopeId": "sub-1a2b3c4d",
            "reasonCode": "third-party-equivalent",
            "compensatingControlClass": "service-endpoints-default-deny",
            "approverRole": "security-architect",
            "expiryDays": 90,
            "approvedOn": "2026-12-01",
            "evidenceHash": "sha256:" + ("b" * 64),
        },
        {
            "checkId": "asm-future-waiver",
            "scopeId": "est-0a1b2c3d",
            "reasonCode": "accepted-risk",
            "approverRole": "risk-owner",
            "expiryDays": 90,
            "approvedOn": "2026-12-30",
            "evidenceHash": "sha256:" + ("c" * 64),
        },
    ]), encoding="utf-8")
    out_waivers = tdir / "out-waivers"
    rc_w = ig.main([
        "--cloud", "commercial",
        "--isolation", "standard",
        "--offline",
        "--c11-snapshot", str(snap_path),
        "--estate", "est-0a1b2c3d",
        "--cohort-id", "hp-0a1b2c3d",
        "--stamp-id", "sub-1a2b3c4d",
        "--cohort-users", "120",
        "--persona", "knowledge-worker",
        "--answers", str(ans_path),
        "--waivers", str(waivers_path),
        "--intake-version", "v2",
        "--out-dir", str(out_waivers),
        "--now", "2026-12-24",
    ])
    check(rc_w == 0, f"CLI --waivers exited {rc_w}")
    bundle_w = json.loads((out_waivers / "interrogation-bundle.json").read_text(encoding="utf-8"))
    intake_w = json.loads((out_waivers / "intake.json").read_text(encoding="utf-8"))
    check(bundle_w["designFingerprint"] != bundle["designFingerprint"], "--waivers active waiver must affect designFingerprint")
    check(ig.lint_export_redaction(intake_w) == [], f"CLI --waivers intake redaction failed: {ig.lint_export_redaction(intake_w)}")
    check(v2_val.is_valid(intake_w), f"CLI --waivers intake v2 schema invalid: {[e.message for e in v2_val.iter_errors(intake_w)]}")
    check(
        all("approverRole" not in w and "approvedOn" not in w for w in (intake_w.get("waivers") or [])),
        "CLI --waivers must strip approverRole and approvedOn in intake.json",
    )

    salt = sess_doc["evidenceSaltHex"]
    check(bool(re.fullmatch(r"[0-9a-f]{32}", salt)), "session evidenceSaltHex must be 128-bit hex")
    for exported in (bundle_text, json.dumps(intake_v2), md_text):
        check(salt not in exported, "evidenceSaltHex leaked into exported artifact")

    # v1 lossy conversion must refuse without --allow-lossy-v1, and succeed with --allow-lossy-v1 when clean + 8-hex
    v1_no_flag_refused = False
    try:
        ig.build_intake_from_bundle(bundle, estate="est-0a1b2c3d", answered_on="2026-12-24", version="v1")
    except ValueError:
        v1_no_flag_refused = True
    check(v1_no_flag_refused, "build_intake_from_bundle v1 must refuse without allow_lossy_v1=True")

    # Non-8-hex cohortId must be refused even with allow_lossy_v1=True (while v2 accepts 4..12 alnum)
    short_bundle = ig.build_interrogation_bundle(
        status="aligned",
        rule_set_sha256=pack_sha,
        cohorts=[{"cohortId": "hp-ab12", "stampId": "sub-1a2b3c4d", "exactUserCount": 50, "outcome": "allowed"}],
        decisions=[{"cohortId": "hp-ab12", "field": "hp.poolType", "value": "pooled", "source": "human", "confirmed": True, "citedRules": []}],
        conflicts=[],
        blockers=[],
        cost_guard_outcome="non-positive",
    )
    check(bundle_val.is_valid(short_bundle), "v2 bundle must accept 4..12 alnum cohortId hp-ab12")
    short_intake = ig.build_intake_from_bundle(short_bundle, estate="est-ab12", answered_on="2026-12-24", version="v2")
    check(v2_val.is_valid(short_intake), "v2 intake must accept 4..12 alnum estate est-ab12")
    nonhex_v1_refused = False
    try:
        ig.build_intake_from_bundle(short_bundle, estate="est-0a1b2c3d", answered_on="2026-12-24", version="v1", allow_lossy_v1=True)
    except ValueError:
        nonhex_v1_refused = True
    check(nonhex_v1_refused, "v1 intake must refuse non-8-hex cohortId hp-ab12")

    # v1 fallback mode with explicit --allow-lossy-v1 and --bundle-version v1
    out_v1 = tdir / "out-v1"
    rc1 = ig.main([
        "--cloud", "commercial",
        "--isolation", "standard",
        "--offline",
        "--estate", "est-0a1b2c3d",
        "--cohort-id", "hp-0a1b2c3d",
        "--stamp-id", "sub-1a2b3c4d",
        "--cohort-users", "120",
        "--answers", str(ans_path),
        "--bundle-version", "v1",
        "--intake-version", "v1",
        "--allow-lossy-v1",
        "--out-dir", str(out_v1),
        "--now", "2026-12-24",
    ])
    check(rc1 == 0, f"CLI v1 exited {rc1}")
    bundle_v1 = json.loads((out_v1 / "interrogation-bundle.json").read_text(encoding="utf-8"))
    check(bundle_v1_val.is_valid(bundle_v1), f"CLI bundle v1 schema errors: {[e.message for e in bundle_v1_val.iter_errors(bundle_v1)]}")
    intake_v1 = json.loads((out_v1 / "intake.json").read_text(encoding="utf-8"))
    check(v1_val.is_valid(intake_v1), f"CLI intake v1 schema errors: {[e.message for e in v1_val.iter_errors(intake_v1)]}")

    # Sovereign enclave unsupported-environment exit
    out_unsup = tdir / "out-unsup"
    rc_u = ig.main([
        "--cloud", "usgov",
        "--isolation", "sovereign-enclave",
        "--offline",
        "--out-dir", str(out_unsup),
        "--non-interactive",
    ])
    check(rc_u == 0, f"unsupported-environment CLI exited {rc_u}")
    unsup_bundle = json.loads((out_unsup / "interrogation-bundle.json").read_text(encoding="utf-8"))
    check(unsup_bundle["status"] == "unsupported-environment", f"expected unsupported-environment, got {unsup_bundle['status']}")

    # C11 avd-hybrid preload + CLI Mode A run
    snap_hybrid_path = tdir / "c11-hybrid.json"
    snap_hybrid_path.write_text(json.dumps(c11_hybrid_snap), encoding="utf-8")
    hybrid_answers = {
        **good_answers,
        "q-host-placement": "avd-hybrid",
        "q-identity-lane": "hybrid-ad",
        "q-legacy-auth-required": "none",
    }
    ans_hybrid_path = tdir / "answers-hybrid.json"
    ans_hybrid_path.write_text(json.dumps(hybrid_answers), encoding="utf-8")
    out_hybrid = tdir / "out-hybrid"
    rc_h = ig.main([
        "--cloud", "commercial",
        "--isolation", "standard",
        "--offline",
        "--c11-snapshot", str(snap_hybrid_path),
        "--estate", "est-0a1b2c3d",
        "--cohort-id", "hp-0b1c2d3e",
        "--stamp-id", "sub-1a2b3c4d",
        "--cohort-users", "120",
        "--persona", "knowledge-worker",
        "--answers", str(ans_hybrid_path),
        "--intake-version", "v2",
        "--out-dir", str(out_hybrid),
        "--now", "2026-12-27",
    ])
    check(rc_h == 0, f"CLI avd-hybrid exited {rc_h}")
    bundle_h = json.loads((out_hybrid / "interrogation-bundle.json").read_text(encoding="utf-8"))
    intake_h = json.loads((out_hybrid / "intake.json").read_text(encoding="utf-8"))
    check(bundle_val.is_valid(bundle_h), f"CLI avd-hybrid bundle schema errors: {[e.message for e in bundle_val.iter_errors(bundle_h)]}")
    check(bundle_h["status"] == "aligned", f"expected aligned avd-hybrid status, got {bundle_h['status']}")
    check(ig.lint_export_redaction(bundle_h) == [], f"CLI avd-hybrid bundle redaction errors: {ig.lint_export_redaction(bundle_h)}")
    check(v2_val.is_valid(intake_h), f"CLI avd-hybrid intake v2 schema errors: {[e.message for e in v2_val.iter_errors(intake_h)]}")
    check(intake_h["identityConstraints"] == "hybrid-ad", f"expected hybrid-ad identityConstraints, got {intake_h.get('identityConstraints')}")
    decs_h = {d["field"]: d for d in bundle_h["decisions"]}
    check(
        decs_h.get("hp.hostPlacement", {}).get("value") == "avd-hybrid"
        and decs_h.get("hp.hostPlacement", {}).get("source") == "observed-c11"
        and decs_h.get("hp.hostPlacement", {}).get("confirmed") is True,
        f"expected observed-c11 avd-hybrid hostPlacement, got {decs_h.get('hp.hostPlacement')}",
    )

# Conflict repair (FastDiag prefers prior over confirmed) + R_retired
conflict_res = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
    cohort_users=100,
    persona_ids=["knowledge-worker"],
    confirmed_proposals=[
        {"var": "licenseSku", "value": "m365-f3", "provenance": "confirmed", "selected": True},
        {"var": "desktopOfficeDeployed", "value": True, "provenance": "confirmed", "selected": True},
    ],
    answers={**good_answers, "q-pool-type": "pooled", "q-gpu-vendor": "none", "q-app-multisession-compat": "subset-incompatible"},
    subset_splits={"q-app-multisession-compat": 20},
    now_iso="2026-12-24",
)
check(len(conflict_res["bundle"]["conflicts"]) >= 1, "expected conflict repair log for f3 + desktop office")
check(conflict_res["session"]["loopCounters"]["repairCount"] >= 1, "expected repairCount >= 1")
check(len(conflict_res["session"]["retiredAssignments"]) >= 1, "expected R_retired entry")
check(len(conflict_res["bundle"]["cohorts"]) == 2, "expected conflict + sigma split to yield 2 cohorts")

# Unconfirmed llm-proposed item or quoteSpan-carrying item must be rejected
for bad_prop in (
    {"var": "legacyAuthRequired", "value": "none", "provenance": "llm-proposed", "selected": False},
    {"var": "legacyAuthRequired", "value": "none", "source": "llm-proposed", "confirmed": False},
    {"var": "legacyAuthRequired", "value": "none", "source": "llm-proposed", "confirmed": True, "quoteSpan": "leaked"},
):
    unconfirmed_rejected = False
    try:
        ig.run_interrogation_session(
            pack=pack,
            pack_sha256=pack_sha,
            preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
            confirmed_proposals=[bad_prop],
        )
    except ValueError:
        unconfirmed_rejected = True
    check(unconfirmed_rejected, f"session runner must reject invalid proposal {bad_prop}")

# sigma-bifurcation: <10 hard break suppressed + complementary single-cell suppression;
# >=10 split retained and cost-guarded
small_split = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
    cohort_users=200,
    answers={**good_answers, "q-app-multisession-compat": "subset-incompatible"},
    subset_splits={"q-app-multisession-compat": 5},
    now_iso="2026-12-24",
)
check(small_split["bundle"]["hasSuppressedSmallCohorts"] is True, "expected hasSuppressedSmallCohorts=True")
check(small_split["bundle"]["cohorts"] == [], "complementary single-remaining-cell must withhold cohorts")
check(small_split["bundle"]["decisions"] == [], "complementary suppression must withhold decisions")
check(small_split["bundle"]["conflicts"] == [], "complementary suppression must withhold conflicts")
check(small_split["bundle"]["blockers"] == [], "complementary suppression must withhold blockers")
check(small_split["bundle"]["costGuardOutcome"] == "positive", f"expected positive cost guard, got {small_split['bundle']['costGuardOutcome']}")
small_intake_v2 = ig.build_intake_from_bundle(small_split["bundle"], estate="est-0a1b2c3d", answered_on="2026-12-24", version="v2")
check(small_intake_v2["hasSuppressedSmallCohorts"] is True and "sampleBand" not in small_intake_v2, "intake-v2 must omit sampleBand on complementary suppression")
small_v1_refused = False
try:
    ig.build_intake_from_bundle(small_split["bundle"], estate="est-0a1b2c3d", answered_on="2026-12-24", version="v1", allow_lossy_v1=True)
except ValueError:
    small_v1_refused = True
check(small_v1_refused, "v1 conversion must refuse when hasSuppressedSmallCohorts is True")

large_split = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
    cohort_users=200,
    answers={**good_answers, "q-app-multisession-compat": "subset-incompatible"},
    subset_splits={"q-app-multisession-compat": 25},
    now_iso="2026-12-24",
)
check(large_split["bundle"]["hasSuppressedSmallCohorts"] is False, "25-user cohort should not be suppressed")
check(len(large_split["bundle"]["cohorts"]) == 2, f"expected 2 exported cohorts after split, got {len(large_split['bundle']['cohorts'])}")

# ---------------------------------------------------------------------------
# 5. Out-of-core LLM pre-filler tests (mock transport, zero network calls)
# ---------------------------------------------------------------------------
imds = _ipv4(169, 254, 169, 254)
sample_ip = _ipv4(10, 2, 3, 4)
sample_email = "alice" + "@" + "example.org"
sample_uuid = "-".join(["11111111", "2222", "3333", "4444", "555555555555"])  # noqa: FLY002
sample_netbios = "CORP" + "\\" + "alice"
sample_resid = "/subscriptions/" + sample_uuid + "/resourceGroups/rg-avd-prod"
sample_fqdn = "app01.internal.corp"
sample_bearer = "Bearer " + ("A" * 24)
sample_sk = "sk-" + ("B" * 24)
sample_ghp = "ghp_" + ("C" * 24)
sample_akia = "AKIA" + ("1" * 16)

raw_note = (
    f"Contact {sample_email} ({sample_netbios}) on {sample_ip} / {sample_fqdn} "
    f"res {sample_resid} token {sample_bearer} {sample_sk} {sample_ghp} {sample_akia}. "
    "The apps use modern cloud auth only and no GPU."
)
scrubbed, counts = llm.scrub_narrative(raw_note)
for secret in (sample_email, sample_uuid, sample_netbios, sample_ip, sample_resid, sample_fqdn, "A" * 24, "B" * 24, "C" * 24, sample_akia):
    check(secret not in scrubbed, f"scrubber leaked {secret!r}")
check(sum(counts.values()) >= 8, f"expected >=8 redactions, got {counts}")

loopback_url = f"http://{_ipv4(127, 0, 0, 1)}:11434/v1/chat/completions"
check(llm.validate_llm_endpoint(loopback_url).startswith("http://"), "loopback http must be allowed")
check(llm.validate_llm_endpoint("https://zdr.example.org/v1/chat/completions").startswith("https://"), "remote https must be allowed")
for bad_ep in (
    "http://remote.example.org/v1/chat/completions",
    "https://user:pass" + "@" + "remote.example.org/v1/chat/completions",
    f"http://{imds}/latest/meta-data/",
    "file:///etc/passwd",
):
    bad_ok = False
    try:
        llm.validate_llm_endpoint(bad_ep)
    except ValueError:
        bad_ok = True
    check(bad_ok, f"endpoint validator must reject {bad_ep!r}")

transport_calls = 0


def _mock_transport(url: str, body: bytes, headers: dict[str, str], timeout: int) -> bytes:
    del url, body, headers, timeout
    global transport_calls
    transport_calls += 1
    payload = {
        "usage": {"total_tokens": 120},
        "choices": [
            {
                "message": {
                    "content": json.dumps({
                        "proposals": [
                            {"var": "legacyAuthRequired", "proposedValue": "none", "quoteSpan": "modern cloud auth only"},
                            {"var": "poolType", "proposedValue": "personal", "quoteSpan": "modern cloud auth only"},
                            {"var": "gpuVendor", "proposedValue": "quantum-gpu", "quoteSpan": "no GPU"},
                            {"var": "endpointPosture", "proposedValue": "byod", "quoteSpan": "quote not in text"},
                        ]
                    })
                }
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


# Preflight blocks without calling transport
for b_cloud, b_iso, b_off in (
    ("usgov", "standard", False),
    ("commercial", "cleanroom", False),
    ("commercial", "sovereign-enclave", False),
    ("commercial", "standard", True),
    ("commercial", "unknown", False),
):
    code, res = llm.run_prefill(
        cloud=b_cloud,
        isolation=b_iso,
        offline=b_off,
        raw_text=raw_note,
        pack=pack,
        endpoint=loopback_url,
        model="local-test",
        transport=_mock_transport,
    )
    check(code == 2 and res["status"] == "blocked-by-preflight", f"prefill should block {(b_cloud, b_iso, b_off)}")
check(transport_calls == 0, "blocked preflight invoked transport")

# Dry-run makes zero transport calls
d_code, d_res = llm.run_prefill(
    cloud="commercial",
    isolation="standard",
    offline=False,
    raw_text=raw_note,
    pack=pack,
    endpoint=loopback_url,
    model="local-test",
    dry_run=True,
    transport=_mock_transport,
)
check(d_code == 0 and d_res["status"] == "dry-run" and transport_calls == 0, "dry-run must not call transport")

# Token / spend cap failure
cap_failed = False
try:
    llm.request_llm_proposals(
        endpoint=loopback_url,
        model="local-test",
        messages=[{"role": "user", "content": "hi"}],
        max_tokens=1000,
        max_session_tokens=500,
        transport=_mock_transport,
    )
except ValueError:
    cap_failed = True
check(cap_failed, "token cap should fail closed")

spend_failed = False
try:
    llm.request_llm_proposals(
        endpoint="https://zdr.example.org/v1/chat/completions",
        model="zdr-test",
        messages=[{"role": "user", "content": "hi"}],
        max_tokens=1000,
        max_session_tokens=2000,
        max_spend_usd=0.01,
        usd_per_1k_tokens=0.05,
        transport=_mock_transport,
    )
except ValueError:
    spend_failed = True
check(spend_failed, "spend cap should fail closed")

# Decline confirmation -> 0 confirmed proposals
decl_code, decl_res = llm.run_prefill(
    cloud="commercial",
    isolation="standard",
    offline=False,
    raw_text=raw_note,
    pack=pack,
    endpoint=loopback_url,
    model="local-test",
    observed_c11_vars={"poolType"},
    approve_egress_fn=lambda s, c: True,
    confirm_fn=lambda prop: False,
    transport=_mock_transport,
)
check(decl_code == 0 and decl_res["validatedCount"] == 1 and decl_res["proposals"] == [], f"decline mismatch: {decl_res}")

# Accept confirmation -> 1 confirmed proposal with zero quoteSpan leaked
acc_code, acc_res = llm.run_prefill(
    cloud="commercial",
    isolation="standard",
    offline=False,
    raw_text=raw_note,
    pack=pack,
    endpoint=loopback_url,
    model="local-test",
    observed_c11_vars={"poolType"},
    approve_egress_fn=lambda s, c: True,
    confirm_fn=lambda prop: prop["selected"] is False,
    transport=_mock_transport,
)
check(acc_code == 0 and len(acc_res["proposals"]) == 1, f"accept mismatch: {acc_res}")
check(acc_res["proposals"][0] == {"var": "legacyAuthRequired", "value": "none", "provenance": "confirmed", "selected": True}, "confirmed proposal shape mismatch")
check("quoteSpan" not in json.dumps(acc_res["proposals"]), "quoteSpan leaked into confirmed proposals")

# Confirmed proposal flows cleanly into interrogate.py session runner
fed_res = ig.run_interrogation_session(
    pack=pack,
    pack_sha256=pack_sha,
    preflight=ig.evaluate_preflight("commercial", "standard", offline=True),
    c11_snapshot=c11_snap,
    confirmed_proposals=acc_res["proposals"],
    answers=good_answers,
    now_iso="2026-12-24",
)
check(fed_res["bundle"]["status"] == "aligned", f"confirmed proposal session failed: {fed_res['bundle']['status']}")
fed_decs = {d["field"]: d for d in fed_res["bundle"]["decisions"]}
check(
    fed_decs.get("est.legacyAuthRequired", {}).get("source") == "llm-proposed"
    and fed_decs.get("est.legacyAuthRequired", {}).get("confirmed") is True,
    f"confirmed LLM proposal did not preserve source=llm-proposed, confirmed=True: {fed_decs.get('est.legacyAuthRequired')}",
)

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS interrogation CLI + out-of-core LLM pre-filler (AST isolation, C19 v1/v2, sigma split, redaction, mock LLM)")
