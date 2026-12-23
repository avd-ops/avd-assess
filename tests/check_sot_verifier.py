#!/usr/bin/env python3
"""Offline section 5 fixture suite for tools/verify_sot_claims.py (zero network, zero YAML).

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import copy
import hashlib
import json
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import ingest_pin_status
import verify_sot_claims as vsc

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


# Load real corpus documents.
real_index = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
real_ce = json.loads((ROOT / "contracts" / "cloud-environments.json").read_text(encoding="utf-8"))
real_cb = json.loads((ROOT / "contracts" / "c26-bindings.json").read_text(encoding="utf-8"))

# 1. Full-corpus regex round-trip over every ref, obs, gap, and c26 token.
token_count = 0
for r in real_index["references"]:
    for c in r["claims"]:
        tok = f"ref:{r['id']}#{c['id']}"
        expect(vsc.classify_citation(tok)[0] == "ref", f"corpus ref token failed regex: {tok}")
        token_count += 1
for o in real_index["observations"]:
    tok = f"obs:{o['id']}"
    expect(vsc.classify_citation(tok)[0] == "obs", f"corpus obs token failed regex: {tok}")
    token_count += 1
for g in real_index["gaps"]:
    tok = f"gap:{g['id']}"
    expect(vsc.classify_citation(tok)[0] == "gap", f"corpus gap token failed regex: {tok}")
    token_count += 1
for cloud_id in ("commercial", "usgov"):
    for cap in real_ce["clouds"][cloud_id]["capabilities"]:
        tok = f"c26:{cloud_id}.{cap}"
        expect(vsc.classify_citation(tok)[0] == "c26", f"c26 token failed regex: {tok}")
        token_count += 1

# 2. Invalid token masking.
expect(vsc.sanitize_citation_token("ref:BAD!#x") == "<invalid-id>", "invalid token must mask to <invalid-id>")
expect(vsc.sanitize_citation_token("http://evil.example") == "<invalid-id>", "URL must mask to <invalid-id>")

# 3. Resource bounds.
def _expect_value_error(label, fn):
    try:
        fn()
    except ValueError:
        return
    errors.append(f"{label}: expected ValueError")

_expect_value_error("26 claims", lambda: vsc.parse_bounded_input({"claims": [{} for _ in range(26)]}))
_expect_value_error("11 citations", lambda: vsc.parse_bounded_input({"claims": [{"sot_citations": ["gap:a"] * 11}]}))
_expect_value_error(">64KB payload", lambda: vsc.parse_bounded_input(b"{" + b" " * (65 * 1024) + b"}"))
deep = {"claims": []}
cur = deep
for _ in range(10):
    nxt = {}
    cur["x"] = nxt
    cur = nxt
_expect_value_error("depth > 8", lambda: vsc.parse_bounded_input(deep))

# Synthetic minimal corpus for deterministic scenario tests.
SHA = "a" * 40
COMMIT = "c" * 40
NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)

syn_index = {
    "schema": "avd-assess-index/v1",
    "references": [
        {
            "id": "pub-ref",
            "url": "https://learn.microsoft.com/azure/virtual-desktop/overview",
            "pin": f"Learn git_commit_id {SHA}, updated_at 2026-10-20",
            "clouds": ["commercial", "usgov"],
            "claims": [
                {"id": "c-pub", "says": "Canonical published fact.", "kind": "published"},
                {"id": "c-prior", "says": "Canonical prior estimate.", "kind": "prior"},
            ],
        },
        {
            "id": "comm-only",
            "url": "https://learn.microsoft.com/azure/virtual-desktop/comm",
            "pin": f"Learn git_commit_id {SHA}, updated_at 2026-10-20",
            "claims": [{"id": "c1", "says": "Commercial-only default.", "kind": "published"}],
        },
        {
            "id": "dep-ref",
            "url": "https://learn.microsoft.com/azure/virtual-desktop/old",
            "pin": f"Learn git_commit_id {SHA}, updated_at 2026-10-20",
            "deprecated": {"since": "1.0.0", "replacedBy": "pub-ref"},
            "claims": [{"id": "c-old", "says": "Old claim.", "kind": "published"}],
        },
    ],
    "observations": [
        {
            "id": "obs-disagrees-usgov",
            "claim": "ref:pub-ref#c-pub",
            "verdict": "disagrees",
            "observed": "In US Gov this behavior differs.",
            "clouds": ["usgov"],
        },
        {
            "id": "obs-extends-comm",
            "claim": "ref:pub-ref#c-pub",
            "verdict": "extends",
            "observed": "Additional commercial measurement.",
            "clouds": ["commercial"],
        },
    ],
    "gaps": [{"id": "sample-gap", "title": "Sample gap"}],
}
syn_ce = copy.deepcopy(real_ce)
syn_ce["clouds"]["usgov"]["capabilities"]["win365RequiresAnc"] = "unknown"
syn_cb = {
    "schema": "avd-c26-bindings/v1",
    "version": 1,
    "bindings": {
        "commercial": {
            "win365RequiresAnc": ["ref:pub-ref#c-pub"],
            "win365CrossCloudAnc": ["ref:pub-ref#c-pub"],
        },
        "usgov": {
            "win365RequiresAnc": ["ref:pub-ref#c-pub"],
            "win365Frontline": ["ref:pub-ref#c-pub"],
        },
    },
}
fresh_ok = {
    "schema": "avd-assess-pin-status/v1",
    "checkedAtUtc": "2026-12-22T06:00:00Z",
    "sourceCommit": COMMIT,
    "eligibleRefCount": 3,
    "references": {
        "pub-ref": {"status": "ok"},
        "comm-only": {"status": "ok"},
        "dep-ref": {"status": "drifted"},
    },
}

# 4. verify_pins SHA-256 mismatch -> unsupported: sot-bundle-hash-mismatch.
with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    (tdir / "index.json").write_text("{}", encoding="utf-8")
    good_pins = {"files": {"index.json": hashlib.sha256(b"{}").hexdigest()}}
    ok, bad = vsc.verify_pins(good_pins, tdir)
    expect(ok and not bad, f"verify_pins failed on matching hash: {bad}")
    bad_pins = {"files": {"index.json": "0" * 64}}
    res = vsc.verify_turn(
        {"claims": [{"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub"]}]},
        "commercial", syn_index, syn_ce, syn_cb, bundle_dir=tdir, pins_doc=bad_pins,
    )
    expect(res["verdicts"][0]["verdict"] == "unsupported" and "sot-bundle-hash-mismatch" in res["verdicts"][0]["reasons"],
           f"hash mismatch did not fail closed: {res}")

# 5. Unconditional C26 polarity, cloud mismatch, multiple c26:, 3-state unknown, ignored caller ref_id.
v_pol = vsc.verify_claim(
    {
        "claim_type": "sot_citation", "consequence": "write_precondition",
        "sot_citations": ["c26:commercial.win365RequiresAnc"],
        "c26_assertion": {"cloud": "commercial", "capability": "win365RequiresAnc", "asserted_bool": True, "ref_id": "ref:comm-only#c1"},
    },
    "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_pol["verdict"] == "unsupported" and "c26-polarity-mismatch" in v_pol["reasons"], f"expected c26-polarity-mismatch: {v_pol}")
expect(all(e["id"] != "ref:comm-only#c1" for e in v_pol["renderedEvidence"]), "caller ref_id must be ignored")

v_unk = vsc.verify_claim(
    {
        "claim_type": "sot_citation", "consequence": "write_precondition",
        "sot_citations": ["c26:usgov.win365RequiresAnc", "obs:obs-disagrees-usgov"],
        "c26_assertion": {"cloud": "usgov", "capability": "win365RequiresAnc", "asserted_bool": False},
    },
    "usgov", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_unk["verdict"] == "unchecked" and "c26-unknown" in v_unk["reasons"], f"unknown capability must yield unchecked c26-unknown: {v_unk}")

v_multi = vsc.verify_claim(
    {
        "claim_type": "sot_citation", "consequence": "advisory",
        "sot_citations": ["c26:commercial.win365RequiresAnc", "c26:commercial.win365CrossCloudAnc"],
        "c26_assertion": {"cloud": "commercial", "capability": "win365RequiresAnc", "asserted_bool": False},
    },
    "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect("multiple-c26-citations" in v_multi["reasons"], f"expected multiple-c26-citations: {v_multi}")

# 6. Cloud-scoped observation discovery (disagrees blocks unqualified; extends emits both verbatim).
v_dis = vsc.verify_claim(
    {"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub"]},
    "usgov", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_dis["verdict"] == "unsupported" and "overridden-by-disagrees-obs" in v_dis["reasons"],
       f"uncited disagrees obs on usgov should fail: {v_dis}")
expect("obs:obs-extends-comm" not in v_dis["attachedObservations"], "commercial-only obs leaked into usgov")

v_dis_cited = vsc.verify_claim(
    {"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub", "obs:obs-disagrees-usgov"]},
    "usgov", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_dis_cited["verdict"] == "citation_verified", f"explicitly cited disagrees obs should verify: {v_dis_cited}")

v_ext = vsc.verify_claim(
    {"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub"]},
    "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_ext["verdict"] == "citation_verified" and "obs:obs-extends-comm" in v_ext["attachedObservations"],
       f"extends obs should auto-attach on commercial: {v_ext}")
expect(any(e.get("says") == "Canonical published fact." for e in v_ext["renderedEvidence"])
       and any(e.get("observed") == "Additional commercial measurement." for e in v_ext["renderedEvidence"]),
       "extends must render ref.says and obs.observed verbatim")

# 7. Per-proposition standing (unrelated published citation cannot elevate prior/gap/assumption).
for label, claim_obj in (
    ("prior+pub", {"claim_type": "sot_citation", "consequence": "write_precondition", "sot_citations": ["ref:pub-ref#c-pub", "ref:pub-ref#c-prior"]}),
    ("gap+pub", {"claim_type": "sot_citation", "consequence": "blocking", "sot_citations": ["ref:pub-ref#c-pub", "gap:sample-gap"]}),
    ("assumption+pub", {"claim_type": "assumption", "consequence": "write_precondition", "sot_citations": ["ref:pub-ref#c-pub"]}),
):
    vr = vsc.verify_claim(claim_obj, "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok)
    expect(vr["verdict"] == "unsupported" and "standing-violation" in vr["reasons"], f"standing check failed for {label}: {vr}")

# 8. Fail-closed cloud scope.
v_cloud = vsc.verify_claim(
    {"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:comm-only#c1"]},
    "usgov", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_cloud["verdict"] == "unchecked" and "cloud-unverified" in v_cloud["reasons"], f"commercial-only ref on usgov must be cloud-unverified: {v_cloud}")

# 9. Freshness from trusted store only + deprecated ref still scanned.
v_dep = vsc.verify_claim(
    {"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:dep-ref#c-old"]},
    "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_dep["verdict"] == "unchecked" and "drifted-pin-unverified" in v_dep["reasons"] and "deprecated-sot-ref" in v_dep["reasons"],
       f"deprecated drifted ref must remain unchecked + warn deprecated-sot-ref: {v_dep}")

fresh_unavail = copy.deepcopy(fresh_ok)
fresh_unavail["references"]["pub-ref"] = {"status": "unavailable", "failureCategory": "rate_limit"}
v_unav = vsc.verify_claim(
    {"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub"]},
    "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_unavail,
)
expect("pin-check-unavailable" in v_unav["reasons"] and v_unav["failureCategories"].get("pub-ref") == "rate_limit",
       f"unavailable ref must report failureCategory: {v_unav}")

with tempfile.TemporaryDirectory() as tmp:
    store = Path(tmp) / "store"
    ps_file = Path(tmp) / "ps.json"
    ps_file.write_text(json.dumps(fresh_ok), encoding="utf-8")
    good_att = [{
        "verificationResult": {
            "statement": {"predicateType": ingest_pin_status.EXPECTED_PREDICATE},
            "signature": {"certificate": {
                "sourceRepositoryURI": f"https://github.com/{ingest_pin_status.EXPECTED_REPO}",
                "buildSignerURI": f"{ingest_pin_status.EXPECTED_WORKFLOW}@refs/heads/main",
                "sourceRepositoryRef": ingest_pin_status.EXPECTED_REF,
            }},
        }
    }]
    def _runner(cmd):
        return "gh version 2.50.0" if cmd[:2] == ["gh", "--version"] else json.dumps(good_att)
    ingest_pin_status.ingest_pin_status(ps_file, store, COMMIT, index_doc=syn_index, now_utc=NOW, runner=_runner)
    r_exp = vsc.verify_turn(
        {"claims": [{"claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub"]}]},
        "commercial", syn_index, syn_ce, syn_cb, store_dir=store, expected_commit=COMMIT, now_utc=NOW + timedelta(days=15),
    )
    expect("pin-status-unavailable" in r_exp["verdicts"][0]["reasons"], f"expired store must emit pin-status-unavailable: {r_exp}")

# 10. Negative claim rule.
v_neg_bad = vsc.verify_claim(
    {"claim_type": "negative_claim", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub"]},
    "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_neg_bad["verdict"] == "unchecked" and "negative-claim-unverified" in v_neg_bad["reasons"], f"unbacked negative claim should fail closed: {v_neg_bad}")

v_neg_ok = vsc.verify_claim(
    {
        "claim_type": "negative_claim", "consequence": "advisory",
        "sot_citations": ["c26:usgov.win365Frontline", "obs:obs-disagrees-usgov"],
        "c26_assertion": {"cloud": "usgov", "capability": "win365Frontline", "asserted_bool": False},
    },
    "usgov", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect(v_neg_ok["verdict"] == "supported", f"canonical C26=false negative claim should be supported: {v_neg_ok}")

# 11. Order-independent verdict precedence.
cites_fwd = ["ref:pub-ref#c-pub", "ref:comm-only#c1", "ref:pub-ref#c-prior"]
cites_rev = list(reversed(cites_fwd))
vf = vsc.verify_claim({"claim_type": "sot_citation", "consequence": "write_precondition", "sot_citations": cites_fwd}, "usgov", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok)
vr = vsc.verify_claim({"claim_type": "sot_citation", "consequence": "write_precondition", "sot_citations": cites_rev}, "usgov", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok)
expect(vf["verdict"] == vr["verdict"] == "unsupported" and vf["reasons"] == vr["reasons"], "verdict/reasons must be order-independent")

# 12. Verbatim rendering drops free-form prose completely.
v_prose = vsc.verify_claim(
    {"claim": "UNTRUSTED HALLUCINATED PROSE", "claim_type": "sot_citation", "consequence": "advisory", "sot_citations": ["ref:pub-ref#c-pub"]},
    "commercial", syn_index, syn_ce, syn_cb, fresh_status=fresh_ok,
)
expect("UNTRUSTED HALLUCINATED PROSE" not in json.dumps(v_prose), "free-form claim prose leaked into output")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print(f"RESULT PASS (sot verifier: {token_count} corpus tokens, 12 deterministic fixture groups passed)")
