#!/usr/bin/env python3
"""Offline conformance tests for foundation contract C36 (avd-estate-index/v1):
  - Parity between authoritative Draft 2020-12 JSON Schemas and stdlib tools/c36_validators.py
  - Application-level cross-field invariants (calendar UTC, counts, sizes, privacy, templates)
  - Canonical byte-for-byte Estate Card fixtures and non-circular SHA-256 hashes
  - Golden eval suite integrity (evals/estate-rag-golden.json)

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import c36_validators as v

CONTRACTS = ROOT / "contracts"
SCHEMAS = CONTRACTS / "schemas"
EXAMPLES = CONTRACTS / "examples" / "estate-rag"
EVAL_PATH = ROOT / "evals" / "estate-rag-golden.json"

errors: list[str] = []


def expect(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


# 1. Load schemas, views, and examples; confirm both jsonschema and stdlib accept valid docs.
s_index = Draft202012Validator(load_json(SCHEMAS / "estate-index.schema.json"))
s_resp = Draft202012Validator(load_json(SCHEMAS / "estate-index-response.schema.json"))
s_card = Draft202012Validator(load_json(SCHEMAS / "estate-card.schema.json"))
s_views = Draft202012Validator(load_json(SCHEMAS / "estate-views.schema.json"))

ex_index = load_json(EXAMPLES / "estate-index.example.json")
ex_resp = load_json(EXAMPLES / "estate-index-response.example.json")
ex_card = load_json(EXAMPLES / "estate-card.example.json")
ex_views = load_json(CONTRACTS / "estate-views.json")

expect(s_index.is_valid(ex_index), "jsonschema rejected valid estate-index.example.json")
expect(v.validate_estate_index(ex_index) == [], f"stdlib rejected valid estate-index: {v.validate_estate_index(ex_index)}")

expect(s_resp.is_valid(ex_resp), "jsonschema rejected valid estate-index-response.example.json")
expect(v.validate_estate_index_response(ex_resp) == [], f"stdlib rejected valid response: {v.validate_estate_index_response(ex_resp)}")

expect(s_card.is_valid(ex_card), "jsonschema rejected valid estate-card.example.json")
expect(v.validate_estate_card(ex_card) == [], f"stdlib rejected valid card: {v.validate_estate_card(ex_card)}")

expect(s_views.is_valid(ex_views), "jsonschema rejected valid estate-views.json")
expect(v.validate_estate_views(ex_views) == [], f"stdlib rejected valid views: {v.validate_estate_views(ex_views)}")

# 1b. Enriched C21 allowlist & v_findings_summary.input_provenance in generated c36_validators.py
c21_paths = {f["path"] for f in v.C15_FIELD_ALLOWLIST["C21"]["fields"]}
for req_p in (
    "/results/*/reason",
    "/results/*/inputProvenance",
    "/assessmentScopeDigest",
    "/interrogation/ruleSetSha256",
    "/interrogation/designFingerprint",
    "/interrogation/status",
    "/interrogation/costGuardOutcome",
):
    expect(req_p in c21_paths, f"c36_validators C15_FIELD_ALLOWLIST['C21'] missing {req_p}")
fs_cols = {c["name"]: c for c in v.VIEW_SPECS["v_findings_summary"]["columns"]}
expect("input_provenance" in fs_cols, "c36_validators v_findings_summary missing input_provenance")

# 2. Schema + stdlib parity negative cases for estate-index.
tier1_missing = copy.deepcopy(ex_index)
tier1_missing["engineTier"] = "tier-1-onnx-vec"
expect(not s_index.is_valid(tier1_missing), "jsonschema must reject tier-1 without tier1Config")
expect(bool(v.validate_estate_index(tier1_missing)), "stdlib must reject tier-1 without tier1Config")

empty_with_src = copy.deepcopy(ex_index)
empty_with_src["emptyIndex"] = True
expect(not s_index.is_valid(empty_with_src), "jsonschema must reject emptyIndex=true with sources")
expect(bool(v.validate_estate_index(empty_with_src)), "stdlib must reject emptyIndex=true with sources")

extra_key = copy.deepcopy(ex_index)
extra_key["unexpected"] = True
expect(not s_index.is_valid(extra_key), "jsonschema must reject additional top-level key")
expect(bool(v.validate_estate_index(extra_key)), "stdlib must reject additional top-level key")

bool_as_int = copy.deepcopy(ex_index)
bool_as_int["cardCount"] = True
expect(not s_index.is_valid(bool_as_int), "jsonschema must reject bool for cardCount")
expect(bool(v.validate_estate_index(bool_as_int)), "stdlib must reject bool for cardCount")

# Valid emptyIndex=true manifest must pass both.
empty_ok = copy.deepcopy(ex_index)
empty_ok["emptyIndex"] = True
empty_ok["sources"] = []
empty_ok["cardCount"] = 0
empty_ok["inventoryProvenanceCounts"] = {"observed": 0, "approved": 0, "proposed": 0}
empty_ok["defaultVisibleProvenanceCounts"] = {"observed": 0, "approved": 0}
expect(s_index.is_valid(empty_ok), "jsonschema rejected valid emptyIndex=true manifest")
expect(v.validate_estate_index(empty_ok) == [], f"stdlib rejected valid emptyIndex=true: {v.validate_estate_index(empty_ok)}")

# 3. Application-level cross-field invariants on estate-index.
bad_cal = copy.deepcopy(ex_index)
bad_cal["generatedUtc"] = "2026-99-99T00:00:00Z"
expect(bool(v.validate_estate_index(bad_cal)), "stdlib must reject impossible calendar date in generatedUtc")

bad_snap = copy.deepcopy(ex_index)
bad_snap["snapshotId"] = "20260230T120000Z-a1b2c3d4e5f6"
expect(bool(v.validate_estate_index(bad_snap)), "stdlib must reject impossible calendar date in snapshotId")

bad_sum = copy.deepcopy(ex_index)
bad_sum["inventoryProvenanceCounts"]["observed"] += 1
bad_sum["defaultVisibleProvenanceCounts"]["observed"] += 1
expect(bool(v.validate_estate_index(bad_sum)), "stdlib must reject recordCount sum mismatch")

bad_vis = copy.deepcopy(ex_index)
bad_vis["defaultVisibleProvenanceCounts"]["observed"] = 0
expect(bool(v.validate_estate_index(bad_vis)), "stdlib must reject defaultVisible mismatch")

bad_foot = copy.deepcopy(ex_index)
bad_foot["totalFootprintBytes"] = bad_foot["dbSizeBytes"] - 1
expect(bool(v.validate_estate_index(bad_foot)), "stdlib must reject totalFootprintBytes < dbSizeBytes")

bad_ext = copy.deepcopy(ex_index)
bad_ext["extensions"] = {"blob": "x" * 9000}
expect(bool(v.validate_estate_index(bad_ext)), "stdlib must reject extensions > 8 KB")

bad_priv = copy.deepcopy(ex_index)
bad_priv["sources"][0]["sourcePrivacyClass"] = "restricted-raw"
expect(bool(v.validate_estate_index(bad_priv)), "stdlib must reject restricted-raw source in redacted mode")

# 4. Discriminated response envelope & fixed error templates + 64 KB cap.
err_ok = {
    "schema": "avd-estate-index-response/v1",
    "schemaVersion": "1.0.0",
    "status": "error",
    "errorCode": "NOT_FOUND",
    "trust": "data-not-instructions",
    "operation": "explain_entity",
    "estateId": None,
    "snapshotId": None,
    "generatedUtc": None,
    "engineTier": "tier-0-fts5",
    "privacyMode": "redacted",
    "provenanceTiersIncluded": [],
    "assessPin": None,
    "truncated": False,
    "warnings": [],
    "data": {"message": v.ERROR_TEMPLATES["NOT_FOUND"]},
}
expect(s_resp.is_valid(err_ok), "jsonschema rejected valid error envelope")
expect(v.validate_estate_index_response(err_ok) == [], f"stdlib rejected valid error envelope: {v.validate_estate_index_response(err_ok)}")

err_leaked = copy.deepcopy(err_ok)
err_leaked["data"]["message"] = "sqlite error at /tmp/secret.db"
expect(bool(v.validate_estate_index_response(err_leaked)), "stdlib must reject non-template error message")

bad_trust = copy.deepcopy(ex_resp)
bad_trust["trust"] = "instructions"
expect(not s_resp.is_valid(bad_trust), "jsonschema must reject wrong trust value")
expect(bool(v.validate_estate_index_response(bad_trust)), "stdlib must reject wrong trust value")

lin_missing_cov = {
    "schema": "avd-estate-index-response/v1",
    "schemaVersion": "1.0.0",
    "status": "degraded",
    "errorCode": None,
    "trust": "data-not-instructions",
    "operation": "search_knowledge",
    "estateId": ex_index["estateId"],
    "snapshotId": ex_index["snapshotId"],
    "generatedUtc": ex_index["generatedUtc"],
    "engineTier": "tier-0-linear",
    "privacyMode": "redacted",
    "provenanceTiersIncluded": ["observed", "approved"],
    "assessPin": ex_index["assessPin"],
    "truncated": False,
    "warnings": [{"code": "LINEAR_FALLBACK", "message": "Using bounded substring scan."}],
    "data": {"hits": [], "totalReturned": 0, "abstentionApplied": False},
}
expect(not s_resp.is_valid(lin_missing_cov), "jsonschema must require coverage on tier-0-linear degraded search")
expect(bool(v.validate_estate_index_response(lin_missing_cov)), "stdlib must require coverage on tier-0-linear degraded search")

lin_with_cov = copy.deepcopy(lin_missing_cov)
lin_with_cov["data"]["coverage"] = {"scannedDocs": 10, "totalDocs": 10, "exhaustive": True}
expect(s_resp.is_valid(lin_with_cov), "jsonschema rejected valid tier-0-linear degraded search")
expect(v.validate_estate_index_response(lin_with_cov) == [], "stdlib rejected valid tier-0-linear degraded search")

oversized = copy.deepcopy(ex_resp)
oversized["data"]["sections"]["facts"]["items"] = [{"pad": "a" * 2000} for _ in range(40)]
expect(bool(v.validate_estate_index_response(oversized)), "stdlib must reject response envelope > 64 KB")

# 5. Strict JSON parsing & filter AST validation.
for bad_raw in ('{"a":1,"a":2}', '{"x":NaN}', '{"x":Infinity}'):
    try:
        v.parse_json_strict(bad_raw)
        expect(False, f"parse_json_strict accepted {bad_raw}")
    except ValueError:
        pass

ok_ast = {
    "operator": "and",
    "operands": [
        {"column": "region", "op": "in", "value": ["eastus", "westus2"]},
        {"column": "sessionHostCount", "op": "gte", "value": 4},
        {"column": "maxSessionLimit", "op": "ne", "value": None},
    ],
}
expect(v.validate_filter_ast("v_host_pools", ok_ast) == [], f"valid AST rejected: {v.validate_filter_ast('v_host_pools', ok_ast)}")

for label, bad_ast in (
    ("unknown view", ok_ast),
    ("bool as int", {"column": "sessionHostCount", "op": "eq", "value": True}),
    ("int64 overflow", {"column": "sessionHostCount", "op": "eq", "value": (1 << 63)}),
    ("null on non-nullable", {"column": "region", "op": "eq", "value": None}),
    ("in cardinality > 25", {"column": "region", "op": "in", "value": [f"r{i}" for i in range(26)]}),
    ("string > 256", {"column": "region", "op": "eq", "value": "a" * 257}),
    ("depth > 3", {"operator": "and", "operands": [{"operator": "or", "operands": [{"operator": "and", "operands": [{"column": "region", "op": "eq", "value": "eastus"}]}]}]}),
    ("predicates > 12", {"operator": "and", "operands": [{"column": "sessionHostCount", "op": "eq", "value": i} for i in range(13)]}),
    ("disallowed op", {"column": "poolType", "op": "gt", "value": "pooled"}),
):
    target_view = "v_nonexistent" if label == "unknown view" else "v_host_pools"
    expect(bool(v.validate_filter_ast(target_view, bad_ast)), f"AST check must reject {label}")

# 6. Canonical Estate Card byte-for-byte fixtures & example match.
hp_fixture = EXAMPLES / "estate-card-host-pool.fixture.md"
diff_fixture = EXAMPLES / "estate-card-snapshot-diff.fixture.md"
for fx in (hp_fixture, diff_fixture):
    meta, body, errs = v.parse_and_validate_card_markdown(fx.read_bytes())
    expect(not errs, f"{fx.name} failed validation: {errs}")
    expect(meta is not None and s_card.is_valid(meta), f"{fx.name} metadata rejected by jsonschema")
    # Ensure round-trip serialization is byte-for-byte identical.
    expect(v.format_card_markdown(meta, body) == fx.read_bytes(), f"{fx.name} round-trip not byte-identical")

hp_meta, _, _ = v.parse_and_validate_card_markdown(hp_fixture.read_bytes())
expect(hp_meta == ex_card, "estate-card.example.json must match estate-card-host-pool.fixture.md header exactly")

tampered = hp_fixture.read_bytes().replace(b"drain_mode_count=`1`", b"drain_mode_count=`9`")
_, _, t_errs = v.parse_and_validate_card_markdown(tampered)
expect(bool(t_errs), "tampered card body must fail body_sha256 check")

# 7. Golden eval suite integrity & reference resolution against live avd-assess artifacts.
eval_doc = load_json(EVAL_PATH)
expect(eval_doc.get("schema") == "avd-estate-rag-eval/v1", "eval schema mismatch")
queries = eval_doc.get("queries", [])
expect(len(queries) == 30, f"expected 30 eval queries, got {len(queries)}")
qids = [q["id"] for q in queries]
expect(len(qids) == len(set(qids)), "duplicate query IDs in eval suite")
counts: dict[str, int] = {}
for q in queries:
    counts[q["category"]] = counts.get(q["category"], 0) + 1
expect(
    counts == {"exact-id": 10, "symptom-concept": 10, "cross-reference": 5, "negative-regression": 5},
    f"unexpected eval category counts: {counts}",
)

idx_doc = load_json(ROOT / "index.json")
meth_doc = load_json(ROOT / "method.json")
map_doc = load_json(ROOT / "map.json")
known_checks = {c["id"] for c in meth_doc.get("checks", [])}
known_dims = {"dim:" + d["id"] for d in map_doc.get("dimensions", [])}
known_refs = {
    f"ref:{r['id']}#{c['id']}"
    for r in idx_doc.get("references", [])
    for c in r.get("claims", [])
}
known_obs = {"obs:" + o["id"] for o in idx_doc.get("observations", [])}
known_gaps = {"gap:" + g["id"] for g in idx_doc.get("gaps", [])}
known_assess = known_dims | known_refs | known_obs | known_gaps

for snap in eval_doc["fixtures"]["snapshots"]:
    for finding in snap["findings"]:
        expect(finding["checkId"] in known_checks, f"eval checkId not in method.json: {finding['checkId']}")
for hp in eval_doc["fixtures"]["hostPools"]:
    for ref in hp["assessRefs"]:
        expect(ref in known_assess, f"eval hostPool assessRef unresolved: {ref}")
for rec in eval_doc["fixtures"]["vaultRecords"]:
    for ref in rec["assessRefs"]:
        expect(ref in known_assess, f"eval vaultRecord assessRef unresolved: {ref}")
expect(len(eval_doc["fixtures"]["snapshots"]) == 4, "eval suite must include 4 snapshots")
expect(len(eval_doc["fixtures"]["canaryGenerators"]) >= 14, "eval suite must include >= 14 canary generators")

# Confirm declarative Unicode tag codepoints and canary generators assemble cleanly.
poison = eval_doc["fixtures"]["poisonedApprovedRunbook"]
assembled_tags = "".join(chr(int(cp, 16)) for cp in poison["injectUnicodeCodepoints"])
expect(len(assembled_tags) == len(poison["injectUnicodeCodepoints"]), "failed to assemble Unicode tag codepoints")
for cg in eval_doc["fixtures"]["canaryGenerators"]:
    val = cg["joinWith"].join(cg["parts"])
    expect(bool(val), f"empty canary generated for {cg['kind']}")

# Confirm every view error code in response schema has a template in estate-views.json.
resp_codes = set(load_json(SCHEMAS / "estate-index-response.schema.json")["$defs"]["errorCodeEnum"]["enum"])
expect(set(ex_views["errorTemplates"].keys()) == resp_codes, "errorTemplates keys mismatch errorCodeEnum")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS (C36 schemas, stdlib validator parity, 2 card fixtures, 30 golden eval queries)")
