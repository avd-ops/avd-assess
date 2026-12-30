#!/usr/bin/env python3
"""Checks the foundation contracts held in contracts/: schemas, examples and the fact register.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import json
import re
import sys
import tempfile
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator, SchemaError

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "bundle"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import build_bundle
import check_evidence
import check_threat_register
import clouds_scope
import interrogate as ig

CONTRACTS = ROOT / "contracts"
SCHEMAS = CONTRACTS / "schemas"

# Each example and the schema it must pass. A .jsonl example is checked line by line.
EXAMPLES = {
    "examples/assess/index.example.json": "assess-index.schema.json",
    "examples/assess/pin-status.example.json": "pin-status.schema.json",
    "examples/assess/method.example.json": "assess-method.schema.json",
    "examples/assess/map.example.json": "assess-map.schema.json",
    "examples/assess/predicates.example.json": "assess-predicates.schema.json",
    "examples/assess/endpoints.example.json": "assess-endpoints.schema.json",
    "examples/assess/routing.example.json": "assess-routing.schema.json",
    "examples/assess/intake.example.json": "intake.schema.json",
    "examples/assess/intake-v2.example.json": "intake-v2.schema.json",
    "examples/assess/design-philosophy.example.json": "design-philosophy.schema.json",
    "examples/assess/caf-binding-org.example.json": "caf-binding.schema.json",
    "examples/assess/caf-binding-stamp.example.json": "caf-binding.schema.json",
    "examples/assess/assessment.example.json": "assessment.schema.json",
    "examples/assess/review.example.json": "assessment-review.schema.json",
    "examples/assess/plan.example.json": "remediation-plan.schema.json",
    "examples/assess/benchmark-result.example.json": "benchmark-result.schema.json",
    "examples/assess/measured-usage.example.json": "measured-usage.schema.json",
    "examples/assess/source-inventory.example.json": "source-inventory.schema.json",
    "examples/assess/wave-plan.example.json": "wave-plan.schema.json",
    "examples/assess/verify-report.example.json": "verify-report.schema.json",
    "examples/assess/networking-outputs.example.json": "networking-outputs.schema.json",
    "examples/assess/gcp-outputs.example.json": "gcp-outputs.schema.json",
    "examples/assess/fitness-outcome.example.json": "fitness-outcome.schema.json",
    "examples/assess/security-outputs.example.json": "security-outputs.schema.json",
    "examples/assess/security-posture.example.json": "security-posture.schema.json",
    "examples/assess/federalavd-handoff-local.example.json": "federalavd-handoff.schema.json",
    "examples/assess/federalavd-handoff-public.example.json": "federalavd-handoff.schema.json",
    "examples/assess/migration-scenarios.example.json": "migration-scenarios.schema.json",
    "examples/assess/pricing-catalog.example.json": "pricing-catalog.schema.json",
    "examples/assess/pricing-catalog-lock.example.json": "pricing-catalog-lock.schema.json",
    "examples/assess/pricing-overrides.example.json": "pricing-overrides.schema.json",
    "examples/assess/win365-handoff.example.json": "win365-handoff.schema.json",
    "examples/assess/workload-plan.example.json": "workload-plan.schema.json",
    "examples/assess/threat-register.example.json": "threat-register.schema.json",
    "examples/assess/threat-triage.example.json": "threat-triage.schema.json",
    "examples/assess/deploy-config.example.json": "deploy-config.schema.json",
    "examples/estate-rag/estate-index.example.json": "estate-index.schema.json",
    "examples/estate-rag/estate-index-response.example.json": "estate-index-response.schema.json",
    "examples/estate-rag/estate-card.example.json": "estate-card.schema.json",
    "examples/checks/catalog.example.json": "check-catalog.schema.json",
    "examples/run-record/run.example.json": "run-record.schema.json",
    "examples/run-record/cost.example.json": "run-cost.schema.json",
    "examples/run-record/journal.example.jsonl": "run-journal.schema.json",
}
# The contract each built fact's path resolves in.
SCHEMA_BY_CONTRACT = {"C11": "current-state-facts.schema.json", "C19": "intake.schema.json"}
# Tiers the foundation produces, and the ID prefix each needs. Upstream tiers are optional:
# their facts may sit in the register, and a foundation tool ignores what it doesn't produce.
PREFIX = {"azure": "c11.", "forensic": "c12.", "intake": "intake.", "liquidware": "liquidware."}

errors = []


def err(path, msg):
    errors.append(f"{path.relative_to(ROOT)}: {msg}")


def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        err(path, f"not readable JSON ({e})")
        return None


def report(path, validator, doc, where=""):
    for e in sorted(validator.iter_errors(doc), key=lambda e: list(e.path))[:5]:
        err(path, f"{where}{'/'.join(map(str, e.path))}: {e.message[:120]}")


schemas = {}
for path in sorted(SCHEMAS.glob("*.schema.json")):
    schema = load(path)
    if schema is None:
        continue
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as e:
        err(path, f"not a valid JSON Schema 2020-12 ({str(e).splitlines()[0][:120]})")
        continue
    schemas[path.name] = schema

for rel, schema_name in EXAMPLES.items():
    path = CONTRACTS / rel
    if schema_name not in schemas:
        err(path, f"its schema {schema_name} is missing")
        continue
    validator = Draft202012Validator(schemas[schema_name])
    if path.suffix == ".jsonl":
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                report(path, validator, json.loads(line), f"line {n}: ")
    else:
        doc = load(path)
        if doc is not None:
            report(path, validator, doc)
for path in sorted((CONTRACTS / "examples").rglob("*.json*")):
    if path.relative_to(CONTRACTS).as_posix() not in EXAMPLES:
        err(path, "example isn't listed in tests/check_contracts.py, so nothing checks it")

# C22: the shared definitions equal C20's, unique check IDs, what the example cites exists, and the
# shapes the schema must refuse (one body, asm- for method checks only, a rule reads facts).
catalog_schema = schemas.get("check-catalog.schema.json")
method_schema = schemas.get("assess-method.schema.json")
if catalog_schema and method_schema:
    catalog_schema_path = SCHEMAS / "check-catalog.schema.json"
    for name in ("deprecated", "remediation", "publicValue", "factId", "claimRef", "gapRef", "pointer", "property", "scalar", "test", "line"):
        if catalog_schema["$defs"].get(name) != method_schema["$defs"].get(name):
            err(catalog_schema_path, f"$defs/{name} differs from the C20 method schema's")
    if catalog_schema["$defs"].get("rule") != method_schema["properties"]["checks"]["items"]["properties"]["rule"]:
        err(catalog_schema_path, "$defs/rule differs from the C20 method schema's check rule")
    cv = Draft202012Validator(catalog_schema)
    catalog_path = CONTRACTS / "examples/checks/catalog.example.json"
    catalog = load(catalog_path)
    if catalog is not None:
        ids = [c["id"] for c in catalog.get("checks", [])]
        if len(ids) != len(set(ids)):
            err(catalog_path, "a check ID appears more than once")
        register_facts = {f["id"] for f in (load(CONTRACTS / "fact-register.json") or {}).get("facts", [])}
        method_ids = {c["id"] for c in (load(ROOT / "method.json") or {}).get("checks", [])}
        known_claims = {f"gap:{p.stem}" for p in (ROOT / "gaps").glob("*.md") if p.stem != "README"}
        for ref_path in (ROOT / "references").glob("*.yaml"):
            ref = yaml.safe_load(ref_path.read_text(encoding="utf-8")) or {}
            known_claims.update(f"ref:{ref.get('id')}#{c['id']}" for c in ref.get("claims") or [] if c.get("id"))
        for check in catalog.get("checks", []):
            for fact in check.get("facts", []):
                if fact not in register_facts:
                    err(catalog_path, f"{check['id']}: fact {fact} isn't in the register")
            for claim in check.get("claims", []):
                if claim not in known_claims:
                    err(catalog_path, f"{check['id']}: claim {claim} doesn't resolve")
            if check.get("source") == "method" and check["id"] not in method_ids:
                err(catalog_path, f"{check['id']}: no method check with that ID in method.json")
        base = {"id": "sample-check", "title": "A sample check", "phase": ["drift"], "gate": "advise",
                "pillar": "operations", "severity": "low", "claims": ["gap:governance-scope"]}
        rule = {"each": "/subscriptions/*", "expect": {"policy/assignments": {"min": 1}}}
        for bad in ({"reads": ["arm"]},
                    {"facts": ["c11.policy.assignments"], "impl": "Get-SampleResult", "rule": rule},
                    {"impl": "Get-SampleResult"},
                    {"rule": rule, "reads": ["arm"]},
                    {"source": "method"},
                    {"id": "asm-sample-check", "impl": "Get-SampleResult", "reads": ["arm"]},
                    {"id": "asm-sample-check", "source": "method", "facts": ["c11.hostPool.count"]},
                    {"id": "asm-sample-check", "source": "method", "fixable": True}):
            doc = json.loads(json.dumps(catalog))
            doc["checks"][0] = {**base, **bad}
            if cv.is_valid(doc):
                err(catalog_path, f"the C22 schema accepts a check it must refuse: {bad}")


# C19: userSentiment and userNetworks reject unbanded counts, out-of-range ratings, unknown symptoms and free text.
intake_schema = schemas.get("intake.schema.json")
if intake_schema:
    iv = Draft202012Validator(intake_schema)
    intake_path = CONTRACTS / "examples/assess/intake.example.json"
    intake_doc = load(intake_path)
    if intake_doc is not None:
        for bad_sentiment in (
            {"sampleBand": "5", "ratingMedian": 3},
            {"sampleBand": "3-9", "ratingMedian": 6},
            {"sampleBand": "3-9", "ratingMedian": 0},
            {"sampleBand": "3-9", "lowRatingShare": 1.5},
            {"sampleBand": "3-9", "symptoms": ["free-text-symptom"]},
            {"sampleBand": "3-9", "comment": "free text must be refused"},
        ):
            doc = json.loads(json.dumps(intake_doc))
            doc["userSentiment"] = bad_sentiment
            if iv.is_valid(doc):
                err(intake_path, f"the C19 schema accepts a userSentiment it must refuse: {bad_sentiment}")
        for bad_net in (
            {"kind": "hq-building-1", "allowsClientEndpoints": "yes", "outboundUdpAllowed": "yes", "proxyInPath": "no"},
            {"kind": "office", "allowsClientEndpoints": "yes", "outboundUdpAllowed": "yes", "proxyInPath": "no", "note": "free text"},
        ):
            doc = json.loads(json.dumps(intake_doc))
            doc["userNetworks"] = [bad_net]
            if iv.is_valid(doc):
                err(intake_path, f"the C19 schema accepts a userNetworks entry it must refuse: {bad_net}")


# C23: one decision per check, and a reason that fits its disposition (the schema's allOf).
review_schema = schemas.get("assessment-review.schema.json")
if review_schema:
    rv = Draft202012Validator(review_schema)
    review_path = CONTRACTS / "examples/assess/review.example.json"
    review = load(review_path)
    if review is not None:
        seen = [d["check"] for d in review.get("decisions", [])]
        if len(seen) != len(set(seen)):
            err(review_path, "a check has more than one decision")
        for bad in ({"disposition": "fix", "reason": "cost"}, {"disposition": "accept", "reason": "later-phase"},
                    {"disposition": "defer", "reason": "fix-planned"}, {"disposition": "fix", "reason": "fix-planned", "reviewBy": "2027-01-01"},
                    {"disposition": "accept", "reason": "cost", "note": "free text"}):
            doc = json.loads(json.dumps(review))
            doc["decisions"][0] = {"check": "asm-sample-check", "outcome": "warn", **bad}
            if rv.is_valid(doc):
                err(review_path, f"the C23 schema accepts a decision it must refuse: {bad}")


# C24: one item per check, orders 1..n, and a change shaped by its kind (the schema's allOf).
plan_schema = schemas.get("remediation-plan.schema.json")
if plan_schema:
    pv = Draft202012Validator(plan_schema)
    plan_path = CONTRACTS / "examples/assess/plan.example.json"
    plan = load(plan_path)
    if plan is not None:
        items = plan.get("items", [])
        checks = [i["check"] for i in items]
        if len(checks) != len(set(checks)):
            err(plan_path, "a check has more than one item")
        if sorted(i["order"] for i in items) != list(range(1, len(items) + 1)):
            err(plan_path, "orders must run 1, 2, 3 ... with no gaps or repeats")
        # The order rule (methods/remediation.md step 6): outcome, then severity, then check ID.
        rank = {"gap": 0, "warn": 1, "unknown": 2, "high": 0, "medium": 1, "low": 2}
        by_rule = sorted(items, key=lambda i: (rank[i["outcome"]], rank[i["severity"]], i["check"]))
        if [i["check"] for i in by_rule] != [i["check"] for i in sorted(items, key=lambda i: i["order"])]:
            err(plan_path, "items aren't in rule order: gap, warn, unknown; then high, medium, low; then check ID")
        for bad in ({"kind": "manual"}, {"kind": "manual", "code": "process", "name": "startVmOnConnect"},
                    {"kind": "lz-parameter", "to": True}, {"kind": "lz-parameter", "name": "x", "code": "process"},
                    {"kind": "lz-setting", "name": "trusted-launch", "to": True},
                    {"kind": "lz-parameter", "name": "spokeAddressPrefix", "to": "subnet/22"},
                    {"kind": "lz-parameter", "name": "dnsServer", "to": ".".join(["10", "20", "30", "4"])},  # noqa: FLY002
                    {"kind": "lz-parameter", "name": "resourceGroup", "to": "contoso-avd-rg"},
                    {"kind": "manual", "code": "process", "note": "free text"}):
            doc = json.loads(json.dumps(plan))
            doc["items"][0]["change"] = bad
            if pv.is_valid(doc):
                err(plan_path, f"the C24 schema accepts a change it must refuse: {bad}")
        doc = json.loads(json.dumps(plan))
        doc["items"][0]["outcome"] = "pass"
        if pv.is_valid(doc):
            err(plan_path, "the C24 schema accepts an item for a passing check")
        doc = json.loads(json.dumps(plan))
        doc["items"][0]["outcome"] = "unknown"
        if pv.is_valid(doc):
            err(plan_path, "the C24 schema accepts a fix for an unknown outcome (it must plan collect-evidence)")
    # C20's remediation hint and C24's change share their values and codes; keep the copies equal.
    method_schema = schemas.get("assess-method.schema.json", {})
    hint = method_schema.get("$defs", {}).get("remediation", {}).get("properties", {})
    change = plan_schema["properties"]["items"]["items"]["properties"]["change"]["properties"]
    for key in ("kind", "plane", "name", "code"):
        if hint.get(key) != change.get(key):
            err(SCHEMAS / "remediation-plan.schema.json", f"change.{key} differs from assess-method's remediation.{key}")
    if method_schema.get("$defs", {}).get("publicValue") != plan_schema["$defs"]["publicValue"]:
        err(SCHEMAS / "remediation-plan.schema.json", "publicValue differs from assess-method's")


def schema_has(schema, pointer):
    """True when a JSON pointer (with * for every array item) names a property the schema
    defines. Follows local $ref and steps into allOf branches (same rule as the brain's
    Test-SchemaPath)."""
    node = schema
    for seg in pointer.strip("/").split("/"):
        for _ in range(10):
            ref = node.get("$ref") if isinstance(node, dict) else None
            if not ref:
                break
            node = schema
            for r in ref.lstrip("#/").split("/"):
                node = node.get(r, {}) if isinstance(node, dict) else {}
        if not isinstance(node, dict):
            return False
        if seg == "*":
            node = node.get("items")
        else:
            nxt = (node.get("properties") or {}).get(seg)
            if nxt is None:
                for branch in node.get("allOf") or []:
                    nxt = (branch.get("properties") or {}).get(seg)
                    if nxt is not None:
                        break
            node = nxt
        if node is None:
            return False
    return True


# Contract C26: cloud-environments.json passes its schema, carries additive 3-state fields, and
# matches c26-bindings.json 1-to-1 against resolvable index.json claims.
ce_path = CONTRACTS / "cloud-environments.json"
ce_doc = load(ce_path)
if ce_doc is not None and "cloud-environments.schema.json" in schemas:
    report(ce_path, Draft202012Validator(schemas["cloud-environments.schema.json"]), ce_doc)
    env_by_id = {e["id"]: e for e in ce_doc.get("environments", []) if isinstance(e, dict) and "id" in e}
    for cloud_id in ("commercial", "usgov"):
        cloud_caps = (ce_doc.get("clouds", {}).get(cloud_id) or {}).get("capabilities", {})
        env_caps = (env_by_id.get(cloud_id) or {}).get("capabilities", {})
        if cloud_caps != env_caps:
            err(ce_path, f"{cloud_id}: environments[].capabilities differs from clouds.{cloud_id}.capabilities")
        cloud_dns = (ce_doc.get("clouds", {}).get(cloud_id) or {}).get("privateDnsZones", {})
        env_dns = (env_by_id.get(cloud_id) or {}).get("privateDnsZones", {})
        if cloud_dns != env_dns:
            err(ce_path, f"{cloud_id}: environments[].privateDnsZones differs from clouds.{cloud_id}.privateDnsZones")
        cloud_pp = (ce_doc.get("clouds", {}).get(cloud_id) or {}).get("powerPlatform", {})
        env_pp = (env_by_id.get(cloud_id) or {}).get("powerPlatform", {})
        if cloud_pp != env_pp:
            err(ce_path, f"{cloud_id}: environments[].powerPlatform differs from clouds.{cloud_id}.powerPlatform")
        if cloud_id == "usgov":
            for key in ("avdConnection", "avdDiscovery"):
                if cloud_dns.get(key) != "privatelink.wvd.azure.us":
                    err(ce_path, f"usgov.privateDnsZones.{key}: expected 'privatelink.wvd.azure.us', got {cloud_dns.get(key)!r}")
            if cloud_pp.get("powerPlatformSuffix") != "high.powerplatform.microsoft.us":
                err(ce_path, f"usgov.powerPlatform.powerPlatformSuffix: expected 'high.powerplatform.microsoft.us', got {cloud_pp.get('powerPlatformSuffix')!r}")
        for req_cap in ("win365Supported", "win365RequiresAnc", "win365FrontlineShared", "powerPlatformVnetInjectionRegions"):
            if req_cap not in cloud_caps:
                err(ce_path, f"{cloud_id}: missing additive capability {req_cap!r}")
        for cap_name, cap_val in cloud_caps.items():
            if cap_name == "powerPlatformVnetInjectionRegions":
                if (
                    not isinstance(cap_val, list)
                    or len(cap_val) == 0
                    or len(set(cap_val)) != len(cap_val)
                    or not all(isinstance(r, str) and re.fullmatch(r"[a-z0-9]{2,40}", r) for r in cap_val)
                ):
                    err(ce_path, f"{cloud_id}.capabilities.{cap_name}: must be a non-empty unique list of region slugs, got {cap_val!r}")
                elif cloud_id == "usgov":
                    if cap_val != ["usgovtexas", "usgovvirginia"] or "usgovarizona" in cap_val:
                        err(ce_path, f"usgov.capabilities.{cap_name}: expected ['usgovtexas', 'usgovvirginia'] without 'usgovarizona', got {cap_val!r}")
                elif cloud_id == "commercial":
                    if "eastus" not in cap_val or "westus" not in cap_val or "eastus2" in cap_val or "westus3" in cap_val:
                        err(ce_path, f"commercial.capabilities.{cap_name}: must include 'eastus'/'westus' and exclude 'eastus2'/'westus3', got {cap_val!r}")
            elif not isinstance(cap_val, bool) and cap_val != "unknown":
                err(ce_path, f"{cloud_id}.capabilities.{cap_name}: must be bool or 'unknown', got {cap_val!r}")
    ce_validator = Draft202012Validator(schemas["cloud-environments.schema.json"])
    ce_without_pp_vnet = copy.deepcopy(ce_doc)
    for cid in ("commercial", "usgov"):
        ce_without_pp_vnet["clouds"][cid]["capabilities"].pop("powerPlatformVnetInjectionRegions", None)
    for env_entry in ce_without_pp_vnet.get("environments", []):
        if isinstance(env_entry, dict) and isinstance(env_entry.get("capabilities"), dict):
            env_entry["capabilities"].pop("powerPlatformVnetInjectionRegions", None)
    if not ce_validator.is_valid(ce_without_pp_vnet):
        err(ce_path, "schema backward compatibility failed: removing powerPlatformVnetInjectionRegions must still validate")
    for label, bad_regions in (
        ("empty list", []),
        ("duplicate slug", ["eastus", "eastus"]),
        ("invalid region case/format", ["East US"]),
    ):
        ce_bad_pp_vnet = copy.deepcopy(ce_doc)
        ce_bad_pp_vnet["clouds"]["commercial"]["capabilities"]["powerPlatformVnetInjectionRegions"] = bad_regions
        if ce_validator.is_valid(ce_bad_pp_vnet):
            err(ce_path, f"schema must reject {label} in powerPlatformVnetInjectionRegions")

cb_path = CONTRACTS / "c26-bindings.json"
cb_doc = load(cb_path)
if cb_doc is not None and "c26-bindings.schema.json" in schemas:
    report(cb_path, Draft202012Validator(schemas["c26-bindings.schema.json"]), cb_doc)
    idx_doc = load(ROOT / "index.json") or {}
    known_ref_claims = {}
    for r in idx_doc.get("references", []):
        if isinstance(r, dict) and r.get("id"):
            for c in r.get("claims", []):
                if isinstance(c, dict) and c.get("id"):
                    known_ref_claims[f"ref:{r['id']}#{c['id']}"] = (r, c)
    for cloud_id in ("commercial", "usgov"):
        bound_map = (cb_doc.get("bindings", {}).get(cloud_id) or {})
        ce_caps = set(((ce_doc or {}).get("clouds", {}).get(cloud_id) or {}).get("capabilities", {}).keys())
        if set(bound_map.keys()) != ce_caps:
            err(cb_path, f"{cloud_id}: binding keys mismatch C26 capabilities (missing={sorted(ce_caps - set(bound_map))}, extra={sorted(set(bound_map) - ce_caps)})")
        for cap_name, ref_ids in bound_map.items():
            for rid in ref_ids:
                if rid not in known_ref_claims:
                    err(cb_path, f"{cloud_id}.{cap_name}: bound claim {rid!r} does not resolve in index.json")
                else:
                    ref_obj, claim_obj = known_ref_claims[rid]
                    resolved = clouds_scope.resolve_claim_clouds(ref_obj, claim_obj)
                    if cloud_id not in resolved:
                        err(cb_path, f"{cloud_id}.{cap_name}: bound claim {rid!r} resolves to clouds {list(resolved)!r}, missing {cloud_id!r}")


# Contract C36: estate-views.json passes its schema and includes enriched C21/v_findings_summary fields.
ev_path = CONTRACTS / "estate-views.json"
ev_doc = load(ev_path)
if ev_doc is not None and "estate-views.schema.json" in schemas:
    report(ev_path, Draft202012Validator(schemas["estate-views.schema.json"]), ev_doc)
    v_fs = next((v for v in ev_doc.get("views", []) if v.get("id") == "v_findings_summary"), None)
    v_fs_cols = {c["name"]: c for c in (v_fs or {}).get("columns", [])}
    if "input_provenance" not in v_fs_cols:
        err(ev_path, "v_findings_summary missing input_provenance column")
    elif v_fs_cols["input_provenance"].get("enum") != ["observed", "declared-confirmed", "declared-prior", "mixed"]:
        err(ev_path, "v_findings_summary.input_provenance enum mismatch")
    c21_allow = next((c for c in ev_doc.get("c15FieldAllowlist", []) if c.get("contract") == "C21"), None)
    c21_paths = {f["path"] for f in (c21_allow or {}).get("fields", [])}
    for req_p in (
        "/results/*/reason",
        "/results/*/inputProvenance",
        "/assessmentScopeDigest",
        "/interrogation/ruleSetSha256",
        "/interrogation/designFingerprint",
        "/interrogation/status",
        "/interrogation/costGuardOutcome",
    ):
        if req_p not in c21_paths:
            err(ev_path, f"C15_FIELD_ALLOWLIST['C21'] missing {req_p!r}")


# Contract C15: the fact register (the brain's Test-FactRegister rules, ported).
rpath = CONTRACTS / "fact-register.json"
register = load(rpath)
if register is not None and "fact-register.schema.json" in schemas:
    report(rpath, Draft202012Validator(schemas["fact-register.schema.json"]), register)
    decisions = [d["id"] for d in register.get("decisions", [])]
    for d in {d for d in decisions if decisions.count(d) > 1}:
        err(rpath, f"decision {d!r} is listed twice")
    ids = [f["id"] for f in register.get("facts", [])]
    for f in {f for f in ids if ids.count(f) > 1}:
        err(rpath, f"fact {f!r} is listed twice")
    for f in register.get("facts", []):
        prefix = PREFIX.get(f.get("tier"))
        if prefix and not f["id"].startswith(prefix):
            err(rpath, f"fact {f['id']!r} is tier {f['tier']}; its ID must start with {prefix!r}")
        for e in f.get("evidences") or []:
            if e not in decisions:
                err(rpath, f"fact {f['id']!r} evidences {e!r}, which isn't a decision in the register")
        if f.get("status") == "proposed" and f.get("evidences"):
            err(rpath, f"fact {f['id']!r} is proposed; it can't evidence a decision until it is specified")
        if f.get("status") != "built":
            continue
        schema_name = SCHEMA_BY_CONTRACT.get(f.get("contract"))
        if not f.get("contract") or not f.get("path"):
            err(rpath, f"fact {f['id']!r} is built but names no contract and path")
        elif not schema_name or schema_name not in schemas:
            err(rpath, f"fact {f['id']!r} is built, but there is no schema here for {f['contract']}")
        elif not schema_has(schemas[schema_name], f["path"]):
            err(rpath, f"fact {f['id']!r}: {f['path']} isn't in the {f['contract']} schema")
    facts_by_id = {f["id"]: f for f in register.get("facts", [])}
    for az_fid, az_path in (
        ("c11.azureLocal.clusters", "/azureLocal/clusters"),
        ("c11.azureLocal.clustersRegistered23h2Plus", "/azureLocal/clustersRegistered23h2Plus"),
        ("c11.azureLocal.customLocations", "/azureLocal/customLocations"),
    ):
        az_fact = facts_by_id.get(az_fid)
        if not az_fact:
            err(rpath, f"missing estate-grain fact {az_fid!r}")
        elif az_fact.get("grain") != "estate" or az_fact.get("path") != az_path or az_fact.get("status") != "built":
            err(rpath, f"fact {az_fid!r} must have grain='estate', path={az_path!r}, status='built'")
    for hyb_fid in (
        "c11.hostPool.hostPlacement",
        "c11.hostPool.arcResourceGroupReaderAssigned",
        "c11.hostPool.sessionHosts.clientMultisessionOnHybrid",
        "c11.hostPool.sessionHosts.windowsServerEntraOnlyOnHybrid",
    ):
        if (facts_by_id.get(hyb_fid) or {}).get("status") != "built":
            err(rpath, f"hybrid fact {hyb_fid!r} must have status='built'")

# C20: SOT Phase 1 -- author-time kind check (v1 unchanged), clouds scope resolver and subset rule,
# optional anchor validation, and strict-consumer compatibility check.
index_schema = schemas.get("assess-index.schema.json")
if index_schema is not None:
    index_schema_path = SCHEMAS / "assess-index.schema.json"
    schema_const = index_schema["properties"]["schema"].get("const")
    if schema_const != "avd-assess-index/v1":
        err(index_schema_path, f"expected avd-assess-index/v1, got {schema_const!r}")
    claim_required = index_schema["properties"]["references"]["items"]["properties"]["claims"]["items"].get("required", [])
    if "kind" in claim_required:
        err(index_schema_path, "claims[].kind must stay optional in schema v1 (author-time check enforces it)")

    valid_kinds = {"published", "prior", "guidance"}
    refs_by_id = {}
    claims_by_key = {}
    for ref_path in sorted((ROOT / "references").glob("*.yaml")):
        ref_doc = yaml.safe_load(ref_path.read_text(encoding="utf-8")) or {}
        rid = ref_doc.get("id")
        if rid:
            refs_by_id[rid] = ref_doc
        if "clouds" in ref_doc:
            msg = clouds_scope.validate_clouds_value(ref_doc["clouds"])
            if msg:
                err(ref_path, msg)
        for claim in ref_doc.get("claims") or []:
            cid = claim.get("id", "?")
            if claim.get("kind") not in valid_kinds:
                err(ref_path, f"claim {cid}: kind {claim.get('kind')!r} must be one of {sorted(valid_kinds)}")
            if "clouds" in claim:
                msg = clouds_scope.validate_clouds_value(claim["clouds"])
                if msg:
                    err(ref_path, f"claim {cid}: {msg}")
            if "anchor" in claim:
                anc = claim["anchor"]
                if not isinstance(anc, str) or not clouds_scope.ANCHOR_RE.fullmatch(anc):
                    err(ref_path, f"claim {cid}: invalid anchor {anc!r}")
            if rid and claim.get("id"):
                claims_by_key[f"ref:{rid}#{claim['id']}"] = (ref_doc, claim)

    for obs_path in sorted((ROOT / "observations").glob("*.yaml")):
        obs_doc = yaml.safe_load(obs_path.read_text(encoding="utf-8")) or {}
        parent = claims_by_key.get(obs_doc.get("claim"))
        if parent is None:
            continue
        try:
            clouds_scope.resolve_obs_clouds(obs_doc, parent[0], parent[1])
        except ValueError as e:
            err(obs_path, str(e))

    # Deterministic schema fixtures for clouds and anchor on index.example.json.
    iv = Draft202012Validator(index_schema)
    idx_ex_path = CONTRACTS / "examples/assess/index.example.json"
    idx_ex = load(idx_ex_path)
    if idx_ex is not None:
        for good_clouds in (["commercial"], ["usgov"], ["commercial", "usgov"]):
            doc = copy.deepcopy(idx_ex)
            doc["references"][0]["clouds"] = good_clouds
            doc["references"][0]["claims"][0]["clouds"] = good_clouds
            doc["observations"][0]["clouds"] = good_clouds
            if not iv.is_valid(doc):
                err(idx_ex_path, f"the C20 schema refuses valid clouds {good_clouds!r}")
        for good_anchor in ("#prerequisites", "#step-1.2_a"):
            doc = copy.deepcopy(idx_ex)
            doc["references"][0]["claims"][0]["anchor"] = good_anchor
            if not iv.is_valid(doc):
                err(idx_ex_path, f"the C20 schema refuses valid anchor {good_anchor!r}")
        for bad_clouds in (None, [], ["dod"], ["commercial", "commercial"], "commercial"):
            for target in ("ref", "claim", "obs"):
                doc = copy.deepcopy(idx_ex)
                if target == "ref":
                    doc["references"][0]["clouds"] = bad_clouds
                elif target == "claim":
                    doc["references"][0]["claims"][0]["clouds"] = bad_clouds
                else:
                    doc["observations"][0]["clouds"] = bad_clouds
                if iv.is_valid(doc):
                    err(idx_ex_path, f"the C20 schema accepts invalid {target}.clouds {bad_clouds!r}")
        for bad_anchor in ("", "no-hash", "#-bad", "#has space", "#" + "a" * 129, None):
            doc = copy.deepcopy(idx_ex)
            doc["references"][0]["claims"][0]["anchor"] = bad_anchor
            if iv.is_valid(doc):
                err(idx_ex_path, f"the C20 schema accepts invalid claim.anchor {bad_anchor!r}")

    # Resolver presence-based and subset-rule unit checks.
    def _expect_eq(label, got, want):
        if got != want:
            err(index_schema_path, f"clouds_scope {label}: got {got!r}, want {want!r}")

    def _expect_raises(label, fn):
        try:
            fn()
        except ValueError:
            return
        err(index_schema_path, f"clouds_scope {label}: expected ValueError")

    _expect_eq("default ref", clouds_scope.resolve_ref_clouds({"id": "r"}), ("commercial",))
    _expect_eq(
        "claim inherits ref",
        clouds_scope.resolve_claim_clouds({"id": "r", "clouds": ["commercial", "usgov"]}, {"id": "c"}),
        ("commercial", "usgov"),
    )
    _expect_eq(
        "claim overrides ref",
        clouds_scope.resolve_claim_clouds({"id": "r", "clouds": ["commercial", "usgov"]}, {"id": "c", "clouds": ["usgov"]}),
        ("usgov",),
    )
    _expect_raises("claim empty list", lambda: clouds_scope.resolve_claim_clouds({"id": "r", "clouds": ["usgov"]}, {"id": "c", "clouds": []}))
    _expect_raises("claim null", lambda: clouds_scope.resolve_claim_clouds({"id": "r", "clouds": ["usgov"]}, {"id": "c", "clouds": None}))
    _expect_eq(
        "obs inherits claim override",
        clouds_scope.resolve_obs_clouds({"id": "o", "claim": "ref:r#c"}, {"id": "r", "clouds": ["commercial", "usgov"]}, {"id": "c", "clouds": ["usgov"]}),
        ("usgov",),
    )
    _expect_eq(
        "obs strict subset",
        clouds_scope.resolve_obs_clouds({"id": "o", "claim": "ref:r#c", "clouds": ["usgov"]}, {"id": "r", "clouds": ["commercial", "usgov"]}, {"id": "c"}),
        ("usgov",),
    )
    _expect_raises(
        "obs expands default parent",
        lambda: clouds_scope.resolve_obs_clouds({"id": "o", "claim": "ref:r#c", "clouds": ["usgov"]}, {"id": "r"}, {"id": "c"}),
    )
    _expect_raises(
        "obs expands explicit parent",
        lambda: clouds_scope.resolve_obs_clouds({"id": "o", "claim": "ref:r#c", "clouds": ["usgov"]}, {"id": "r", "clouds": ["commercial"]}, {"id": "c"}),
    )
    _expect_raises(
        "obs empty list",
        lambda: clouds_scope.resolve_obs_clouds({"id": "o", "claim": "ref:r#c", "clouds": []}, {"id": "r"}, {"id": "c"}),
    )
    _expect_raises(
        "obs null",
        lambda: clouds_scope.resolve_obs_clouds({"id": "o", "claim": "ref:r#c", "clouds": None}, {"id": "r"}, {"id": "c"}),
    )

    # Strict-consumer compatibility check: pre-Phase-1 schema without clouds/anchor.
    strict_v1_schema = copy.deepcopy(index_schema)
    strict_v1_schema["properties"]["references"]["items"]["properties"].pop("clouds", None)
    strict_claim_props = strict_v1_schema["properties"]["references"]["items"]["properties"]["claims"]["items"]["properties"]
    strict_claim_props.pop("clouds", None)
    strict_claim_props.pop("anchor", None)
    strict_v1_schema["properties"]["observations"]["items"]["properties"].pop("clouds", None)
    strict_v1 = Draft202012Validator(strict_v1_schema)

    live_index_path = ROOT / "index.json"
    live_index = load(live_index_path)
    if live_index is not None:
        report(live_index_path, iv, live_index)
        report(live_index_path, strict_v1, clouds_scope.project_index_v1_compat(live_index))
        if idx_ex is not None:
            annotated = copy.deepcopy(idx_ex)
            annotated["references"][0]["clouds"] = ["commercial", "usgov"]
            annotated["references"][0]["claims"][0]["clouds"] = ["usgov"]
            annotated["references"][0]["claims"][0]["anchor"] = "#prerequisites"
            annotated["observations"][0]["clouds"] = ["usgov"]
            if not iv.is_valid(annotated):
                err(idx_ex_path, "annotated sample fails new C20 schema")
            if strict_v1.is_valid(annotated):
                err(idx_ex_path, "strict pre-Phase-1 v1 schema unexpectedly accepts clouds/anchor")
            if not strict_v1.is_valid(clouds_scope.project_index_v1_compat(annotated)):
                err(idx_ex_path, "v1-compat projection of annotated sample fails strict pre-Phase-1 v1 schema")

# ADR 0061 additive C11/C19/C21 scoped design-analysis & waiver schema checks.
if "current-state-facts.schema.json" in schemas:
    c11v = Draft202012Validator(schemas["current-state-facts.schema.json"])
    c11_base = {
        "schema": "avd-current-state-facts/v1",
        "estate": "est-0a1b2c3d",
        "generatedUtc": "2026-12-22T12:00:00Z",
        "producer": {"name": "avd_current_state_facts.ps1", "version": "1.4.0"},
        "sources": [{"kind": "collector", "generatedUtc": "2026-12-22T12:00:00Z", "manifestSha256": "a" * 64}],
        "subscriptions": [],
        "validations": [],
        "redactedValues": 0,
        "entra": {"subscribedSkus": {"SPE_E5": 100}},
        "isolationEdges": [{"scopeId": "hp-00000001", "sharedWithScopeId": "hp-00000002", "surface": "storage"}],
    }
    report(SCHEMAS / "current-state-facts.schema.json", c11v, c11_base, "adr0061 ")
    c11_gov = copy.deepcopy(c11_base)
    c11_gov["governance"] = {
        "requiredTagKeysChecked": 3,
        "resourcesMissingRequiredTags": 1,
        "resourcesTotalForTagging": 4,
        "tagCompliancePercent": 75.0,
    }
    report(SCHEMAS / "current-state-facts.schema.json", c11v, c11_gov, "adr0067-gov ")
    for bad_label, bad_gov in (
        ("extra raw tag field", {"requiredTagKeysChecked": 1, "resourcesMissingRequiredTags": 0, "resourcesTotalForTagging": 2, "tagCompliancePercent": 100.0, "rawTagKeys": ["Owner"]}),
        ("negative resourcesMissingRequiredTags", {"requiredTagKeysChecked": 1, "resourcesMissingRequiredTags": -1, "resourcesTotalForTagging": 2, "tagCompliancePercent": 100.0}),
        ("float resourcesTotalForTagging", {"requiredTagKeysChecked": 1, "resourcesMissingRequiredTags": 0, "resourcesTotalForTagging": 2.5, "tagCompliancePercent": 100.0}),
        ("bool requiredTagKeysChecked", {"requiredTagKeysChecked": True, "resourcesMissingRequiredTags": 0, "resourcesTotalForTagging": 2, "tagCompliancePercent": 100.0}),
        ("tagCompliancePercent over 100", {"requiredTagKeysChecked": 1, "resourcesMissingRequiredTags": 0, "resourcesTotalForTagging": 2, "tagCompliancePercent": 100.1}),
        ("tagCompliancePercent negative", {"requiredTagKeysChecked": 1, "resourcesMissingRequiredTags": 0, "resourcesTotalForTagging": 2, "tagCompliancePercent": -0.1}),
    ):
        bad_doc = copy.deepcopy(c11_base)
        bad_doc["governance"] = bad_gov
        if c11v.is_valid(bad_doc):
            err(SCHEMAS / "current-state-facts.schema.json", f"C11 schema accepted invalid governance ({bad_label})")

    # Wave 1B: C11 hostPlacement (azure-local, avd-hybrid, mixed), arcResourceGroupReaderAssigned,
    # hybrid OS/join violation counts, and /azureLocal estate grain.
    def _c11_with_hp(**hp_overrides):
        doc = copy.deepcopy(c11_base)
        hp = {
            "id": "hp-00000001",
            "region": "eastus2",
            "type": "Pooled",
            "loadBalancer": "BreadthFirst",
            "maxSessionLimit": 10,
            "sessionHosts": {"total": 2, "status": {"Available": 2}},
        }
        hp.update(hp_overrides)
        doc["subscriptions"] = [{
            "id": "sub-1a2b3c4d",
            "collectedUtc": "2026-12-27T12:00:00Z",
            "regions": ["eastus2"],
            "counts": {"hostPools": 1},
            "hostPools": [hp],
            "virtualMachines": {"total": 0},
            "storageAccounts": [],
            "network": {},
            "keyVaults": {},
            "logAnalytics": {},
            "policy": {},
            "roleAssignments": {},
        }]
        return doc

    for placement in ("azure", "azure-local", "avd-hybrid", "mixed"):
        report(SCHEMAS / "current-state-facts.schema.json", c11v, _c11_with_hp(hostPlacement=placement), f"c11-{placement} ")
    if c11v.is_valid(_c11_with_hp(hostPlacement="on-prem")):
        err(SCHEMAS / "current-state-facts.schema.json", "C11 schema accepted invalid hostPlacement 'on-prem'")

    for reader_val in (True, False):
        report(
            SCHEMAS / "current-state-facts.schema.json",
            c11v,
            _c11_with_hp(hostPlacement="avd-hybrid", arcResourceGroupReaderAssigned=reader_val),
            f"c11-reader-{reader_val} ",
        )
    report(SCHEMAS / "current-state-facts.schema.json", c11v, _c11_with_hp(hostPlacement="avd-hybrid"), "c11-reader-omitted ")
    for bad_reader in (None, "true", "yes", 1):
        if c11v.is_valid(_c11_with_hp(hostPlacement="avd-hybrid", arcResourceGroupReaderAssigned=bad_reader)):
            err(SCHEMAS / "current-state-facts.schema.json", f"C11 schema accepted invalid arcResourceGroupReaderAssigned {bad_reader!r}")

    ok_hybrid_counts = _c11_with_hp(
        hostPlacement="avd-hybrid",
        arcResourceGroupReaderAssigned=True,
        sessionHosts={
            "total": 4,
            "status": {"Available": 4},
            "arcConnected": 4,
            "arcAgentDisconnected": 0,
            "cloudDeviceExtensionFailed": 0,
            "clientMultisessionOnHybrid": 1,
            "windowsServerEntraOnlyOnHybrid": 0,
        },
    )
    report(SCHEMAS / "current-state-facts.schema.json", c11v, ok_hybrid_counts, "c11-hybrid-counts ")
    for count_field in ("clientMultisessionOnHybrid", "windowsServerEntraOnlyOnHybrid"):
        for bad_count in (-1, 1.5, True, "free text host"):
            bad_doc = copy.deepcopy(ok_hybrid_counts)
            bad_doc["subscriptions"][0]["hostPools"][0]["sessionHosts"][count_field] = bad_count
            if c11v.is_valid(bad_doc):
                err(SCHEMAS / "current-state-facts.schema.json", f"C11 schema accepted invalid {count_field}={bad_count!r}")

    ok_azure_local = _c11_with_hp(
        hostPlacement="azure-local",
        sessionHosts={"total": 2, "status": {"Available": 2}, "azureLocalHosts": 2},
    )
    ok_azure_local["azureLocal"] = {
        "clusters": 2,
        "clustersRegistered23h2Plus": 2,
        "customLocations": 2,
        "vmInstances": 8,
        "connectedMachineAgentConnected": 8,
    }
    report(SCHEMAS / "current-state-facts.schema.json", c11v, ok_azure_local, "c11-azure-local-estate ")
    for bad_az_field, bad_az_val in (("clusters", -1), ("clustersRegistered23h2Plus", "23h2"), ("customLocations", True)):
        bad_az_doc = copy.deepcopy(ok_azure_local)
        bad_az_doc["azureLocal"][bad_az_field] = bad_az_val
        if c11v.is_valid(bad_az_doc):
            err(SCHEMAS / "current-state-facts.schema.json", f"C11 schema accepted invalid azureLocal.{bad_az_field}={bad_az_val!r}")

if "intake.schema.json" in schemas:
    c19v = Draft202012Validator(schemas["intake.schema.json"])
    c19_ex = load(CONTRACTS / "examples/assess/intake.example.json")
    if c19_ex is not None:
        scoped_c19 = copy.deepcopy(c19_ex)
        scoped_c19["isolationClass"] = "cleanroom"
        scoped_c19["availabilityClass"] = "standard-business"
        scoped_c19["legacyAuthRequired"] = "entra-kerberos-only"
        scoped_c19["scopeDeclarations"] = [{"scopeId": "hp-00000001", "isolationClass": "cleanroom", "infraPosture": "near-zero"}]
        scoped_c19["waivers"] = [{
            "checkId": "asm-files-private-endpoint",
            "scopeId": "sub-1a2b3c4d",
            "reasonCode": "third-party-equivalent",
            "compensatingControlClass": "service-endpoints-default-deny",
            "approverRole": "security-architect",
            "expiryDays": 90,
            "approvedOn": "2026-12-22",
            "evidenceHash": "sha256:" + ("b" * 64),
        }]
        report(SCHEMAS / "intake.schema.json", c19v, scoped_c19, "adr0061 ")
        for bad_label, mutate in (
            ("bad expiryDays", lambda d: d["waivers"][0].__setitem__("expiryDays", 45)),
            ("free-text evidenceHash", lambda d: d["waivers"][0].__setitem__("evidenceHash", "approved by Bob")),
        ):
            bad_doc = copy.deepcopy(scoped_c19)
            mutate(bad_doc)
            if c19v.is_valid(bad_doc):
                err(SCHEMAS / "intake.schema.json", f"C19 schema accepted invalid waiver ({bad_label})")
        for placement in ("azure-local", "avd-hybrid", "mixed"):
            ok_p = copy.deepcopy(c19_ex)
            ok_p["hostPlacement"] = placement
            report(SCHEMAS / "intake.schema.json", c19v, ok_p, f"c19-{placement} ")
        bad_p = copy.deepcopy(c19_ex)
        bad_p["hostPlacement"] = "on-prem"
        if c19v.is_valid(bad_p):
            err(SCHEMAS / "intake.schema.json", "C19 schema accepted invalid hostPlacement 'on-prem'")

if "intake-v2.schema.json" in schemas:
    c19v2_schema = schemas["intake-v2.schema.json"]
    c19v2 = Draft202012Validator(c19v2_schema)
    uc_doc = yaml.safe_load((ROOT / "use-cases.yaml").read_text(encoding="utf-8")) or {}
    uc_ids = sorted({e["id"] for e in (uc_doc.get("entries") or []) if e.get("id")})
    schema_uc_ids = sorted(c19v2_schema["$defs"]["useCaseId"]["enum"])
    if uc_ids != schema_uc_ids:
        err(SCHEMAS / "intake-v2.schema.json", f"$defs/useCaseId mismatch vs use-cases.yaml ({schema_uc_ids} vs {uc_ids})")
    c19v2_ex = load(CONTRACTS / "examples/assess/intake-v2.example.json")
    if c19v2_ex is not None:
        report(SCHEMAS / "intake-v2.schema.json", c19v2, c19v2_ex, "v2 ")
        for bad_label, mutate in (
            ("small sampleBand 1-2", lambda d: d.__setitem__("sampleBand", "1-2")),
            ("small sampleBand 3-9", lambda d: d["scopeDeclarations"][0].__setitem__("sampleBand", "3-9")),
            ("unknown useCase", lambda d: d.__setitem__("useCases", ["not-a-persona"])),
            ("additional property", lambda d: d.__setitem__("freeTextNote", "nope")),
            ("legacy suppressedSmallCohortCount", lambda d: d.__setitem__("suppressedSmallCohortCount", 1)),
            ("legacy interrogation.trackFingerprint", lambda d: d["interrogation"].__setitem__("trackFingerprint", "sha256:" + ("c" * 64))),
            ("unsigned waiver expired bool", lambda d: d["waivers"][0].__setitem__("expired", False)),
            ("bad controlSubstitute", lambda d: d["controlSubstitutes"][0].__setitem__("extra", True)),
            ("bad interrogation status", lambda d: d["interrogation"].__setitem__("status", "guess")),
            ("complianceFrameworks none with cis", lambda d: d.__setitem__("complianceFrameworks", ["none", "cis"])),
            ("auditRetentionDays negative", lambda d: d.__setitem__("auditRetentionDays", -1)),
            ("auditRetentionDays over 4383", lambda d: d.__setitem__("auditRetentionDays", 4384)),
            ("bad platformGovernance", lambda d: d.__setitem__("platformGovernance", "custom")),
            ("bad resourceGroupStrategy", lambda d: d.__setitem__("resourceGroupStrategy", "single-rg")),
            ("bad changeControl", lambda d: d.__setitem__("changeControl", "manual")),
        ):
            bad_doc = copy.deepcopy(c19v2_ex)
            mutate(bad_doc)
            if c19v2.is_valid(bad_doc):
                err(SCHEMAS / "intake-v2.schema.json", f"C19 v2 schema accepted invalid doc ({bad_label})")

        gov_c19v2 = copy.deepcopy(c19v2_ex)
        gov_c19v2["platformGovernance"] = "avd-self-contained"
        gov_c19v2["resourceGroupStrategy"] = "layered"
        gov_c19v2["complianceFrameworks"] = ["cis", "nist-800-53"]
        gov_c19v2["auditRetentionDays"] = 365
        gov_c19v2["changeControl"] = "pipeline-only"
        report(SCHEMAS / "intake-v2.schema.json", c19v2, gov_c19v2, "v2-gov ")

        # designFingerprint invariance: omitting the 5 optional governance fields keeps golden transcripts byte-identical.
        pack_path = ROOT / "interrogation-pack.json"
        sha_path = ROOT / "interrogation-pack.sha256"
        tx_path = ROOT / "tests/fixtures/interrogation/interrogation-conformance-transcripts.json"
        if pack_path.exists() and sha_path.exists() and tx_path.exists():
            pack, pack_sha = ig.verify_and_load_pack(pack_path, sha_path)
            tx_doc = load(tx_path) or {}
            t1 = next((t for t in tx_doc.get("transcripts", []) if t.get("id") == "t1-clean-sat-c11-preload"), None)
            if t1 is not None:
                t1_in = t1["input"]
                t1_pf = ig.evaluate_preflight(
                    t1_in["preflight"]["cloud"],
                    t1_in["preflight"]["isolation"],
                    t1_in["preflight"]["offline"],
                )
                t1_res = ig.run_interrogation_session(
                    pack=pack,
                    pack_sha256=pack_sha,
                    preflight=t1_pf,
                    estate_id=t1_in["estateId"],
                    cohort_id=t1_in["cohortId"],
                    stamp_id=t1_in["stampId"],
                    cohort_users=t1_in["cohortUsers"],
                    persona_ids=t1_in["personaIds"],
                    c11_snapshot=t1_in["c11Snapshot"],
                    answers=t1_in["answers"],
                    now_iso=t1_in["nowIso"],
                )
                if t1_res["bundle"]["designFingerprint"] != t1["expectedBundle"]["designFingerprint"]:
                    err(SCHEMAS / "intake-v2.schema.json", "t1 designFingerprint drifted after C19 v2 governance update")
                t1_int = ig.build_intake_from_bundle(
                    t1_res["bundle"],
                    estate=t1_in["estateId"],
                    answered_on=t1_in["nowIso"],
                    version="v2",
                    use_cases=t1_in["personaIds"],
                    cloud=t1_in["preflight"]["cloud"],
                )
                report(SCHEMAS / "intake-v2.schema.json", c19v2, t1_int, "v2-t1-invariance ")
                for gov_key in ("platformGovernance", "resourceGroupStrategy", "complianceFrameworks", "auditRetentionDays", "changeControl"):
                    if gov_key in t1_int:
                        err(SCHEMAS / "intake-v2.schema.json", f"t1 intake unexpectedly emitted optional {gov_key}")
        for placement in ("azure-local", "avd-hybrid", "mixed"):
            ok_p2 = copy.deepcopy(c19v2_ex)
            ok_p2["hostPlacement"] = placement
            report(SCHEMAS / "intake-v2.schema.json", c19v2, ok_p2, f"c19v2-{placement} ")
        bad_p2 = copy.deepcopy(c19v2_ex)
        bad_p2["hostPlacement"] = "on-prem"
        if c19v2.is_valid(bad_p2):
            err(SCHEMAS / "intake-v2.schema.json", "C19 v2 schema accepted invalid hostPlacement 'on-prem'")

if "caf-binding.schema.json" in schemas:
    caf_schema_path = SCHEMAS / "caf-binding.schema.json"
    caf_schema = schemas["caf-binding.schema.json"]
    caf_v = Draft202012Validator(caf_schema)

    supported_schema_keywords = {
        "type", "const", "enum", "required", "properties", "propertyNames",
        "items", "uniqueItems", "minItems", "maxItems", "maxProperties",
        "minLength", "maxLength", "minimum", "exclusiveMinimum", "maximum",
        "pattern", "format", "additionalProperties", "not", "$defs", "$ref",
        "allOf", "if", "then", "else",
        "$schema", "$id", "title", "description", "default", "$comment",
    }

    def _walk_schema_keywords(node, node_path="#", target_path=caf_schema_path):
        if not isinstance(node, dict):
            return
        for k in node:
            if k not in supported_schema_keywords:
                err(target_path, f"unsupported schema keyword {k!r} at {node_path} (must stay in SupportedSchemaKeywords)")
            if k in ("contains", "anyOf"):
                err(target_path, f"forbidden schema keyword {k!r} at {node_path}")
        if "$ref" in node:
            ref_val = node["$ref"]
            if not isinstance(ref_val, str) or not ref_val.startswith("#/$defs/"):
                err(target_path, f"$ref {ref_val!r} at {node_path} must start with '#/$defs/'")
        if isinstance(node.get("$defs"), dict):
            for d_name, d_sub in node["$defs"].items():
                _walk_schema_keywords(d_sub, f"{node_path}/$defs/{d_name}", target_path)
        if isinstance(node.get("properties"), dict):
            for p_name, p_sub in node["properties"].items():
                _walk_schema_keywords(p_sub, f"{node_path}/properties/{p_name}", target_path)
        for sub_key in ("items", "propertyNames", "not", "if", "then", "else"):
            if isinstance(node.get(sub_key), dict):
                _walk_schema_keywords(node[sub_key], f"{node_path}/{sub_key}", target_path)
        if isinstance(node.get("additionalProperties"), dict):
            _walk_schema_keywords(node["additionalProperties"], f"{node_path}/additionalProperties", target_path)
        if isinstance(node.get("allOf"), list):
            for idx, branch in enumerate(node["allOf"]):
                _walk_schema_keywords(branch, f"{node_path}/allOf[{idx}]", target_path)

    _walk_schema_keywords(caf_schema, "#", caf_schema_path)
    if "deploy-config.schema.json" in schemas:
        dc_schema_path = SCHEMAS / "deploy-config.schema.json"
        dc_schema = schemas["deploy-config.schema.json"]
        _walk_schema_keywords(dc_schema, "#", dc_schema_path)
        if dc_schema.get("maxProperties") != 80:
            err(dc_schema_path, f"expected maxProperties=80, got {dc_schema.get('maxProperties')!r}")
        dc_props = dc_schema.get("properties") or {}
        if len(dc_props) != 76:
            err(dc_schema_path, f"expected exact 76 top-level properties (75 reference + securityWaivers), got {len(dc_props)}")
        if "securityWaivers" not in dc_props:
            err(dc_schema_path, "missing required top-level property 'securityWaivers'")

    caf_org = load(CONTRACTS / "examples/assess/caf-binding-org.example.json")
    caf_stamp = load(CONTRACTS / "examples/assess/caf-binding-stamp.example.json")
    if caf_org is not None and caf_stamp is not None:
        # Runtime-assembled synthetic GUIDs for Fix #2 disjointness validation without triggering static leak checks.
        guid_a = "-".join(["a" * 8, "b" * 4, "c" * 4, "d" * 4, "e" * 12])
        guid_b = "-".join(["f" * 8, "1" * 4, "2" * 4, "3" * 4, "4" * 12])

        def _check_sub_disjointness(doc):
            approved = {s.lower() for s in doc.get("approvedSubscriptions", [])}
            ro_subs = set()
            for field in ("monitoringSubscription", "privateDnsZonesSubscription", "connectivitySubscription"):
                sub_ref = doc.get(field)
                if isinstance(sub_ref, dict) and sub_ref.get("readOnlyPlatformSubscription"):
                    ro_subs.add(str(sub_ref.get("subscriptionId", "")).lower())
            return not bool(approved & ro_subs)

        if not _check_sub_disjointness(caf_org):
            err(CONTRACTS / "examples/assess/caf-binding-org.example.json", "approvedSubscriptions overlaps readOnlyPlatformSubscriptions")

        disjoint_org = copy.deepcopy(caf_org)
        disjoint_org["approvedSubscriptions"] = [guid_a]
        disjoint_org["connectivitySubscription"] = {"subscriptionId": guid_b, "readOnlyPlatformSubscription": True}
        report(caf_schema_path, caf_v, disjoint_org, "caf-disjoint ")
        if not _check_sub_disjointness(disjoint_org):
            err(caf_schema_path, "disjoint runtime GUID fixture unexpectedly flagged")

        overlap_org = copy.deepcopy(caf_org)
        overlap_org["approvedSubscriptions"] = [guid_a]
        overlap_org["connectivitySubscription"] = {"subscriptionId": guid_a.upper(), "readOnlyPlatformSubscription": True}
        if _check_sub_disjointness(overlap_org):
            err(caf_schema_path, "Fix #2 disjointness check failed to detect case-insensitive overlap")

        for bad_label, base_doc, mutate in (
            ("org missing tenantId", caf_org, lambda d: d.pop("tenantId", None)),
            ("org missing approvedSubscriptions", caf_org, lambda d: d.pop("approvedSubscriptions", None)),
            ("stamp missing identifier", caf_stamp, lambda d: d.pop("identifier", None)),
            ("stamp missing virtualMachineNamePrefix", caf_stamp, lambda d: d.pop("virtualMachineNamePrefix", None)),
            ("stamp missing targetSubscriptionId", caf_stamp, lambda d: d.pop("targetSubscriptionId", None)),
            ("autoShutdownBudgetPercent without budgetActionGroupId", caf_org, lambda d: d["subscriptionGovernance"].pop("budgetActionGroupId", None)),
            ("tagKeyAscii rejects <", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad<key"])),
            ("tagKeyAscii rejects >", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad>key"])),
            ("tagKeyAscii rejects %", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad%key"])),
            ("tagKeyAscii rejects &", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad&key"])),
            ("tagKeyAscii rejects \\", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad\\key"])),
            ("tagKeyAscii rejects ?", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad?key"])),
            ("tagKeyAscii rejects /", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad/key"])),
            ("tagKeyAscii rejects control char", caf_org, lambda d: d["tagging"].__setitem__("requiredTagKeys", ["bad\x01key"])),
            ("rgName rejects .", caf_stamp, lambda d: d["resourceGroups"]["overrides"].__setitem__("vnetResourceGroupName", ".")),
            ("rgName rejects ..", caf_stamp, lambda d: d["resourceGroups"]["overrides"].__setitem__("vnetResourceGroupName", "..")),
            ("rgName rejects trailing .", caf_stamp, lambda d: d["resourceGroups"]["overrides"].__setitem__("vnetResourceGroupName", "rg-test.")),
            ("vmNameConv missing SHNAME", caf_stamp, lambda d: d["naming"].__setitem__("virtualMachineNameConvOverride", "avd-host01")),
            ("vmNameConv over 15 chars", caf_stamp, lambda d: d["naming"].__setitem__("virtualMachineNameConvOverride", "avdlong-SHNAME01")),
            ("vmNameConv trailing -", caf_stamp, lambda d: d["naming"].__setitem__("virtualMachineNameConvOverride", "avd-SHNAME-")),
            ("unknown top-level key", caf_org, lambda d: d.__setitem__("unknownKey", True)),
        ):
            bad_doc = copy.deepcopy(base_doc)
            mutate(bad_doc)
            if caf_v.is_valid(bad_doc):
                err(caf_schema_path, f"C37 schema accepted invalid doc ({bad_label})")

        ok_budget_org = copy.deepcopy(caf_org)
        if not caf_v.is_valid(ok_budget_org):
            err(caf_schema_path, "C37 org example with budgetActionGroupId failed validation")

        ok_vm_stamp = copy.deepcopy(caf_stamp)
        ok_vm_stamp["naming"]["virtualMachineNameConvOverride"] = "avd-SHNAME"
        if not caf_v.is_valid(ok_vm_stamp):
            err(caf_schema_path, "C37 stamp with virtualMachineNameConvOverride='avd-SHNAME' failed validation")

        # Additive hub/platform references, bindingOrigin, and isLab (backwards-compatible extension).
        nva_ip = ".".join(["10", "10", "0", "4"])
        dns_ip_2 = ".".join(["10", "10", "0", "5"])
        bad_ip = ".".join(["999", "0", "0", "1"])
        fw_pol_id = f"/subscriptions/{guid_b}/resourceGroups/rg-hub/providers/Microsoft.Network/firewallPolicies/fwpol-hub"
        ampls_id = f"/subscriptions/{guid_b}/resourceGroups/rg-hub/providers/Microsoft.Insights/privateLinkScopes/ampls-hub"
        wrong_provider_id = f"/subscriptions/{guid_b}/resourceGroups/rg-hub/providers/Microsoft.Compute/virtualMachines/vm-not-valid"
        dns_zones = {
            "agentSvc": "privatelink.agentsvc.azure-automation.us",
            "azureAutomation": "privatelink.azure-automation.us",
            "websites": "privatelink.azurewebsites.us",
            "websitesScm": "scm.privatelink.azurewebsites.us",
            "avdFeed": "privatelink.wvd.azure.us",
            "avdGlobalFeed": "privatelink-global.wvd.azure.us",
            "file": "privatelink.file.core.usgovcloudapi.net",
            "queue": "privatelink.queue.core.usgovcloudapi.net",
            "table": "privatelink.table.core.usgovcloudapi.net",
            "blob": "privatelink.blob.core.usgovcloudapi.net",
            "vault": "privatelink.vaultcore.usgovcloudapi.net",
            "monitor": "privatelink.monitor.azure.us",
            "ods": "privatelink.ods.opinsights.azure.us",
            "oms": "privatelink.oms.opinsights.azure.us",
            "sql": "privatelink.database.usgovcloudapi.net",
            "backup": "privatelink.backup.windowsazure.us",
        }
        dns_zone_ids = {
            key: f"/subscriptions/{guid_b}/resourceGroups/rg-dns/providers/Microsoft.Network/privateDnsZones/{zone}"
            for key, zone in dns_zones.items()
        }
        hub_org = copy.deepcopy(caf_org)
        hub_org["bindingOrigin"] = "missionlz"
        hub_org["isLab"] = True
        hub_org["platformReferences"] = {
            "nvaIpAddress": nva_ip,
            "hubDnsServers": [nva_ip, dns_ip_2],
            "virtualNetworkGatewayOnHub": False,
            "firewallPolicyResourceId": fw_pol_id,
            "privateLinkScopeResourceId": ampls_id,
            "privateDnsZoneResourceIds": dns_zone_ids,
        }
        report(caf_schema_path, caf_v, hub_org, "caf-hub-platform ")

        for bad_label, mutate in (
            ("invalid nvaIpAddress", lambda d: d["platformReferences"].__setitem__("nvaIpAddress", bad_ip)),
            ("invalid hubDnsServers ip", lambda d: d["platformReferences"].__setitem__("hubDnsServers", [bad_ip])),
            ("empty hubDnsServers", lambda d: d["platformReferences"].__setitem__("hubDnsServers", [])),
            ("duplicate hubDnsServers", lambda d: d["platformReferences"].__setitem__("hubDnsServers", [nva_ip, nva_ip])),
            ("wrong provider on firewallPolicyResourceId", lambda d: d["platformReferences"].__setitem__("firewallPolicyResourceId", wrong_provider_id)),
            ("wrong provider on privateLinkScopeResourceId", lambda d: d["platformReferences"].__setitem__("privateLinkScopeResourceId", wrong_provider_id)),
            ("wrong provider on privateDnsZoneResourceIds", lambda d: d["platformReferences"]["privateDnsZoneResourceIds"].__setitem__("file", wrong_provider_id)),
            ("unknown DNS zone key", lambda d: d["platformReferences"]["privateDnsZoneResourceIds"].__setitem__("unknownZone", dns_zone_ids["file"])),
            ("invalid bindingOrigin", lambda d: d.__setitem__("bindingOrigin", "invalid-origin")),
            ("non-boolean isLab", lambda d: d.__setitem__("isLab", "true")),
        ):
            bad_doc = copy.deepcopy(hub_org)
            mutate(bad_doc)
            if caf_v.is_valid(bad_doc):
                err(caf_schema_path, f"C37 schema accepted invalid hub/platform doc ({bad_label})")

if "interrogation-bundle-v2.schema.json" in schemas:
    ibv2 = Draft202012Validator(schemas["interrogation-bundle-v2.schema.json"])
    base_ib2 = {
        "schema": "avd-interrogation-bundle/v2",
        "status": "aligned",
        "ruleSetSha256": "sha256:" + ("a" * 64),
        "designFingerprint": "sha256:" + ("b" * 64),
        "hasSuppressedSmallCohorts": False,
        "cohorts": [{"cohortId": "hp-ab12", "stampId": "sub-1a2b3c4d", "sampleBand": "100+", "outcome": "allowed"}],
        "decisions": [
            {"cohortId": "hp-ab12", "field": "hp.poolType", "value": "pooled", "source": "observed-c11", "confirmed": True, "citedRules": []},
            {"cohortId": "hp-ab12", "field": "est.licenseTier", "value": "e5", "source": "prior", "confirmed": False, "citedRules": []},
            {"cohortId": "hp-ab12", "field": "est.identityLane", "value": "entra-only", "source": "llm-proposed", "confirmed": True, "citedRules": []},
        ],
        "conflicts": [],
        "blockers": [],
        "costGuardOutcome": "non-positive",
    }
    report(SCHEMAS / "interrogation-bundle-v2.schema.json", ibv2, base_ib2, "ibv2 ")
    for bad_label, mutate in (
        ("observed-c11 unconfirmed", lambda d: d["decisions"][0].__setitem__("confirmed", False)),
        ("gac-deduced unconfirmed", lambda d: (d["decisions"][0].__setitem__("source", "gac-deduced"), d["decisions"][0].__setitem__("confirmed", False))),
        ("llm-proposed unconfirmed", lambda d: d["decisions"][2].__setitem__("confirmed", False)),
        ("unknown source in decisions", lambda d: d["decisions"][0].__setitem__("source", "unknown")),
        ("legacy trackFingerprint", lambda d: d.__setitem__("trackFingerprint", "sha256:" + ("b" * 64))),
        ("legacy suppressedSmallCohortCount", lambda d: d.__setitem__("suppressedSmallCohortCount", 0)),
        ("free-text decision value", lambda d: d["decisions"][0].__setitem__("value", "free text note")),
        ("null decision value", lambda d: d["decisions"][0].__setitem__("value", None)),
        ("negative decision value", lambda d: d["decisions"][0].__setitem__("value", -1)),
        ("unsafe integer decision value", lambda d: d["decisions"][0].__setitem__("value", 9007199254740992)),
        ("free-text chosenReplacement value", lambda d: d.__setitem__("conflicts", [{"cohortId": "hp-ab12", "ruleIds": ["f3-desktop-apps"], "mus": ["desktopOfficeDeployed=True"], "mcs": ["desktopOfficeDeployed=True"], "chosenReplacement": {"desktopOfficeDeployed": "free text value"}}])),
        ("bad chosenReplacement key", lambda d: d.__setitem__("conflicts", [{"cohortId": "hp-ab12", "ruleIds": ["f3-desktop-apps"], "mus": ["desktopOfficeDeployed=True"], "mcs": ["desktopOfficeDeployed=True"], "chosenReplacement": {"bad key!": False}}])),
        ("nested chosenReplacement value", lambda d: d.__setitem__("conflicts", [{"cohortId": "hp-ab12", "ruleIds": ["f3-desktop-apps"], "mus": ["desktopOfficeDeployed=True"], "mcs": ["desktopOfficeDeployed=True"], "chosenReplacement": {"desktopOfficeDeployed": {"nested": True}}}])),
        ("too many chosenReplacement keys", lambda d: d.__setitem__("conflicts", [{"cohortId": "hp-ab12", "ruleIds": ["f3-desktop-apps"], "mus": ["desktopOfficeDeployed=True"], "mcs": ["desktopOfficeDeployed=True"], "chosenReplacement": {f"k{i}": i for i in range(17)}}])),
        ("oversized $schema", lambda d: d.__setitem__("$schema", "https://example.org/" + ("a" * 250))),
    ):
        bad_doc = copy.deepcopy(base_ib2)
        mutate(bad_doc)
        if ibv2.is_valid(bad_doc):
            err(SCHEMAS / "interrogation-bundle-v2.schema.json", f"bundle v2 schema accepted invalid doc ({bad_label})")

if "assessment.schema.json" in schemas:
    c21v = Draft202012Validator(schemas["assessment.schema.json"])
    c21_ex = load(CONTRACTS / "examples/assess/assessment.example.json")
    if c21_ex is not None:
        scoped_c21 = copy.deepcopy(c21_ex)
        scoped_c21["schema"] = "avd-assessment/v2"
        scoped_c21["results"][0]["reason"] = "satisfied-by-alternate"
        scoped_c21["results"][0]["inputProvenance"] = "declared-confirmed"
        scoped_c21["assessmentScopeDigest"] = "sha256:" + ("d" * 64)
        scoped_c21["interrogation"] = {
            "ruleSetSha256": "sha256:" + ("a" * 64),
            "designFingerprint": "sha256:" + ("c" * 64),
            "status": "aligned",
            "costGuardOutcome": "non-positive",
        }
        scoped_c21["trackFingerprint"] = "sha256:" + ("c" * 64)
        scoped_c21["provisional"] = False
        scoped_c21["designScopes"] = [{
            "scopeId": "sub-1a2b3c4d",
            "scopeKind": "sub",
            "presetLabel": "q2-e5-near-zero",
            "isolationClass": "standard",
            "fixedOverheadRatio": {"ratio": 0.02, "idleMonthlyUsd": 0.5, "standing": "prior"},
        }]
        scoped_c21["constraintResults"] = [{
            "ruleId": "q3-cost-risk-inversion",
            "scopeId": "sub-1a2b3c4d",
            "class": "tension",
            "outcome": "conditional",
            "waivable": True,
            "resolutions": ["attest-waiver"],
        }]
        report(SCHEMAS / "assessment.schema.json", c21v, scoped_c21, "adr0061 ")
        bad_prov = copy.deepcopy(scoped_c21)
        bad_prov["results"][0]["inputProvenance"] = "inferred-llm"
        if c21v.is_valid(bad_prov):
            err(SCHEMAS / "assessment.schema.json", "C21 schema accepted invalid inputProvenance")

if "wave-plan.schema.json" in schemas:
    c29v = Draft202012Validator(schemas["wave-plan.schema.json"])
    c29_ex = load(CONTRACTS / "examples/assess/wave-plan.example.json")
    if c29_ex is not None:
        for path_val in ("path-4-cross-cloud-smb-sync", "path-5-cloudpc-intune-reset"):
            ok_wp = copy.deepcopy(c29_ex)
            ok_wp["waves"][0]["profilePath"] = path_val
            report(SCHEMAS / "wave-plan.schema.json", c29v, ok_wp, f"c29-{path_val} ")
        bad_wp = copy.deepcopy(c29_ex)
        bad_wp["waivers"][0]["reasonCode"] = "not-a-reason"
        if c29v.is_valid(bad_wp):
            err(SCHEMAS / "wave-plan.schema.json", "C29 schema accepted invalid waiver reasonCode")

if "design-philosophy.schema.json" in schemas:
    dpv = Draft202012Validator(schemas["design-philosophy.schema.json"])
    dp_path = CONTRACTS / "examples/assess/design-philosophy.example.json"
    dp_doc = load(dp_path)
    if dp_doc is not None:
        ext_doc = copy.deepcopy(dp_doc)
        ext_doc["extensions"]["futureDimension"] = {"enabled": True, "claim": "gap:example"}
        report(dp_path, dpv, ext_doc, "extensions ")
        for bad_label, mutate in (
            ("unknown infraPosture stance", lambda d: d["stances"].__setitem__("infraPosture", "unmanaged")),
            ("missing resiliencyStance", lambda d: d["stances"].pop("resiliencyStance", None)),
            ("disallowed top-level property", lambda d: d.__setitem__("unexpected", True)),
            ("declaredSubstitutes missing substituteTool", lambda d: d["declaredSubstitutes"][0].pop("substituteTool", None)),
        ):
            bad_doc = copy.deepcopy(dp_doc)
            mutate(bad_doc)
            if dpv.is_valid(bad_doc):
                err(SCHEMAS / "design-philosophy.schema.json", f"design-philosophy schema accepted invalid doc ({bad_label})")

if "federalavd-handoff.schema.json" in schemas:
    fv = Draft202012Validator(schemas["federalavd-handoff.schema.json"])
    flocal = load(CONTRACTS / "examples/assess/federalavd-handoff-local.example.json")
    fpublic = load(CONTRACTS / "examples/assess/federalavd-handoff-public.example.json")
    if flocal is not None and fpublic is not None:
        for bad_label, base_doc, mutate in (
            ("missing exportMode", flocal, lambda d: d.pop("exportMode", None)),
            ("invalid exportMode", flocal, lambda d: d.__setitem__("exportMode", "raw")),
            ("short federalAvdRef", flocal, lambda d: d.__setitem__("federalAvdRef", "83fd7b29")),
            ("public-redacted raw GUID in subscriptionIds", fpublic, lambda d: d["outputs"].__setitem__("subscriptionIds", ["00000000-0000-0000-0000-000000000000"])),
            ("public-redacted raw GUID in hostPoolResourceId", fpublic, lambda d: d["outputs"].__setitem__("hostPoolResourceId", "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.DesktopVirtualization/hostPools/hp")),
            ("automated with EntraId", flocal, lambda d: (d.__setitem__("path", "automated"), d.__setitem__("identitySolution", "EntraId"))),
            ("automated with usgov", flocal, lambda d: (d.__setitem__("path", "automated"), d.__setitem__("cloud", "usgov"))),
            ("non-lab externalAttachEligible", flocal, lambda d: (d.__setitem__("isLab", False), d.__setitem__("externalAttachEligible", True))),
            ("unknown top-level key", flocal, lambda d: d.__setitem__("unexpected", True)),
        ):
            bad_doc = copy.deepcopy(base_doc)
            mutate(bad_doc)
            if fv.is_valid(bad_doc):
                err(SCHEMAS / "federalavd-handoff.schema.json", f"federalavd-handoff schema accepted invalid doc ({bad_label})")

# Wave 1B: Strict C25 (/v2) freeze (ADR 0059 Stage 0) and source=estate quarantine.
c25_schema = schemas.get("benchmark-result.schema.json")
if c25_schema is not None:
    c25_path = SCHEMAS / "benchmark-result.schema.json"
    c25_env = (c25_schema.get("properties") or {}).get("environment", {}).get("properties", {})
    if (c25_env.get("vmSku") or {}).get("pattern") != "^Standard_[A-Za-z0-9_]{1,40}$":
        err(c25_path, "C25 /v2 freeze violated: vmSku pattern changed")
    want_disks = ["Premium_LRS", "Premium_ZRS", "PremiumV2_LRS", "StandardSSD_LRS", "StandardSSD_ZRS", "Standard_LRS", "Ephemeral"]
    if (c25_env.get("osDiskType") or {}).get("enum") != want_disks:
        err(c25_path, "C25 /v2 freeze violated: osDiskType enum changed")
    if ((c25_schema.get("properties") or {}).get("source") or {}).get("enum") != ["sandbox", "lab", "estate", "fixture"]:
        err(c25_path, "C25 /v2 freeze violated: source enum changed")
    if check_evidence.ESTATE_QUARANTINE_ACTIVE is not True:
        err(ROOT / "scripts/check_evidence.py", "ESTATE_QUARANTINE_ACTIVE must remain True")
    bm_ex = load(CONTRACTS / "examples/assess/benchmark-result.example.json")
    if bm_ex is not None:
        estate_doc = copy.deepcopy(bm_ex)
        estate_doc["id"] = "bm-20261228-estate-quarantine"
        estate_doc["source"] = "estate"
        estate_doc["consent"] = True
        estate_doc["environment"]["sampleHostsBand"] = "10-25"
        estate_doc["environment"]["sampleSessionsBand"] = "26-100"
        estate_doc["environment"].pop("sampleHostsCount", None)
        estate_doc["environment"].pop("sampleSessionsCount", None)
        report(c25_path, Draft202012Validator(c25_schema), estate_doc, "c25-estate ")
        with tempfile.TemporaryDirectory() as tmpdir:
            epath = Path(tmpdir) / "bm-20261228-estate-quarantine.json"
            ebytes = json.dumps(estate_doc).encode("utf-8")
            epath.write_bytes(ebytes)
            ev_probs = check_evidence.check(epath)
            if not any("quarantined" in p for p in ev_probs):
                err(ROOT / "scripts/check_evidence.py", f"expected estate quarantine rejection, got {ev_probs!r}")
            pkg_probs = build_bundle.validate_packaged_evidence({f"evidence/{epath.name}": ebytes})
            if not any("quarantined" in p for p in pkg_probs):
                err(ROOT / "scripts/bundle/build_bundle.py", f"expected validate_packaged_evidence quarantine rejection, got {pkg_probs!r}")

# ADR 0074 Wave 1: vm-skus.json <-> gpu-skus.json cross-check, additive C11/C27 checks, and pricing/plan negative tests.
vm_path = CONTRACTS / "vm-skus.json"
vm_doc = load(vm_path)
gpu_doc = load(CONTRACTS / "gpu-skus.json")
if vm_doc is not None and "vm-skus.schema.json" in schemas:
    report(vm_path, Draft202012Validator(schemas["vm-skus.schema.json"]), vm_doc)
    vm_names = [s.get("vmSize") for s in vm_doc.get("skus", [])]
    if len(vm_names) != len(set(vm_names)):
        err(vm_path, "duplicate vmSize in vm-skus.json")
    if gpu_doc is not None:
        gpu_by_name = {g["vmSize"]: g for g in gpu_doc.get("supported", []) if isinstance(g, dict) and g.get("vmSize")}
        for sku_entry in vm_doc.get("skus", []):
            sname = sku_entry.get("vmSize")
            if (sku_entry.get("gpuCount") or 0) > 0:
                if sname not in gpu_by_name:
                    err(vm_path, f"GPU SKU {sname!r} missing from contracts/gpu-skus.json")
                else:
                    expected_grid = gpu_by_name[sname].get("gridLicenseMaxUsers") or 0
                    if sku_entry.get("gridIncludedMaxUsers") != expected_grid:
                        err(vm_path, f"{sname}: gridIncludedMaxUsers {sku_entry.get('gridIncludedMaxUsers')!r} != gpu-skus.json {expected_grid!r}")
            elif sku_entry.get("gridIncludedMaxUsers", 0) != 0:
                err(vm_path, f"non-GPU SKU {sname!r} must have gridIncludedMaxUsers=0")

if "current-state-facts.schema.json" in schemas:
    c11v_w1 = Draft202012Validator(schemas["current-state-facts.schema.json"])
    c11_w1_base = {
        "schema": "avd-current-state-facts/v1",
        "estate": "est-0a1b2c3d",
        "generatedUtc": "2026-12-29T00:00:00Z",
        "producer": {"name": "avd_current_state_facts.ps1", "version": "1.4.0"},
        "sources": [{"kind": "collector", "generatedUtc": "2026-12-29T00:00:00Z", "manifestSha256": "a" * 64}],
        "subscriptions": [{
            "id": "sub-1a2b3c4d",
            "collectedUtc": "2026-12-29T00:00:00Z",
            "regions": ["eastus2"],
            "counts": {"hostPools": 1},
            "hostPools": [{
                "id": "hp-00000001",
                "region": "eastus2",
                "type": "Pooled",
                "loadBalancer": "BreadthFirst",
                "maxSessionLimit": 12,
                "sizing": {
                    "vmSize": "Standard_D8as_v6",
                    "osDiskSku": "Premium_LRS",
                    "osDiskGiB": 128,
                    "maxSessionLimit": 12,
                    "currentHostCount": 4,
                    "deallocatedHostCount": 1,
                    "sessionHostConfigEnabled": False,
                },
                "regionalCapacityStatus": "available",
                "sessionHosts": {"total": 4, "status": {"Available": 3, "Unavailable": 1}},
            }],
            "virtualMachines": {"total": 4},
            "storageAccounts": [],
            "network": {},
            "keyVaults": {},
            "logAnalytics": {},
            "policy": {},
            "roleAssignments": {},
        }],
        "validations": [],
        "redactedValues": 0,
    }
    report(SCHEMAS / "current-state-facts.schema.json", c11v_w1, c11_w1_base, "c11-sizing ")
    for cap_status in ("available", "constrained", "quota-exceeded", "unknown"):
        ok_cap = copy.deepcopy(c11_w1_base)
        ok_cap["subscriptions"][0]["hostPools"][0]["regionalCapacityStatus"] = cap_status
        report(SCHEMAS / "current-state-facts.schema.json", c11v_w1, ok_cap, f"c11-cap-{cap_status} ")
    for bad_label, mutate in (
        ("bad sizing vmSize", lambda d: d["subscriptions"][0]["hostPools"][0]["sizing"].__setitem__("vmSize", "invalid-vm")),
        ("sizing osDiskGiB zero", lambda d: d["subscriptions"][0]["hostPools"][0]["sizing"].__setitem__("osDiskGiB", 0)),
        ("sizing extra key", lambda d: d["subscriptions"][0]["hostPools"][0]["sizing"].__setitem__("hostNames", ["vm1"])),
        ("bad regionalCapacityStatus", lambda d: d["subscriptions"][0]["hostPools"][0].__setitem__("regionalCapacityStatus", "full")),
    ):
        bad_doc = copy.deepcopy(c11_w1_base)
        mutate(bad_doc)
        if c11v_w1.is_valid(bad_doc):
            err(SCHEMAS / "current-state-facts.schema.json", f"C11 schema accepted invalid sizing/capacity ({bad_label})")

if "measured-usage.schema.json" in schemas:
    c27v = Draft202012Validator(schemas["measured-usage.schema.json"])
    c27_ex = load(CONTRACTS / "examples/assess/measured-usage.example.json")
    if c27_ex is not None:
        c27_legacy = copy.deepcopy(c27_ex)
        c27_legacy.pop("hasSuppressedSmallCohorts", None)
        for k in ("n", "quantileMethod", "windowDays", "windowStartUtc", "windowEndUtc"):
            c27_legacy["measurementGate"].pop(k, None)
        for k in ("n", "quantileMethod"):
            c27_legacy["groups"][0]["cpuPerUserCores"].pop(k, None)
            c27_legacy["groups"][0]["memoryPerUserGiB"].pop(k, None)
        c27_legacy["groups"][0]["memoryPerUserGiB"].pop("p99", None)
        report(SCHEMAS / "measured-usage.schema.json", c27v, c27_legacy, "c27-legacy-compat ")
        for bad_label, mutate in (
            ("integer hasSuppressedSmallCohorts", lambda d: d.__setitem__("hasSuppressedSmallCohorts", 1)),
            ("suppressedSmallCohortCount forbidden", lambda d: d.__setitem__("suppressedSmallCohortCount", 1)),
            ("bad quantileMethod", lambda d: d["measurementGate"].__setitem__("quantileMethod", "median")),
            ("percentiles n zero", lambda d: d["groups"][0]["cpuPerUserCores"].__setitem__("n", 0)),
            ("userCount under 10", lambda d: d["groups"][0].__setitem__("userCount", 9)),
        ):
            bad_doc = copy.deepcopy(c27_ex)
            mutate(bad_doc)
            if c27v.is_valid(bad_doc):
                err(SCHEMAS / "measured-usage.schema.json", f"C27 schema accepted invalid doc ({bad_label})")

if "pricing-catalog.schema.json" in schemas:
    pcv = Draft202012Validator(schemas["pricing-catalog.schema.json"])
    pc_ex = load(CONTRACTS / "examples/assess/pricing-catalog.example.json")
    if pc_ex is not None:
        for bad_label, mutate in (
            ("embedded rawLfSha256", lambda d: d.__setitem__("rawLfSha256", "sha256:" + ("a" * 64))),
            ("mixed value and status in meterOneOf", lambda d: d["regions"]["commercial:centralus"]["vms"]["Standard_D8as_v6"].__setitem__("ahbHourly", {"value": 0, "billingUnit": "perHour", "priceSemantics": "hourly", "status": "unavailable"})),
            ("invalid region prefix", lambda d: d["regions"].__setitem__("gov:eastus", {})),
            ("unknown top-level key", lambda d: d.__setitem__("extraKey", True)),
        ):
            bad_doc = copy.deepcopy(pc_ex)
            mutate(bad_doc)
            if pcv.is_valid(bad_doc):
                err(SCHEMAS / "pricing-catalog.schema.json", f"pricing-catalog schema accepted invalid doc ({bad_label})")

if "pricing-catalog-lock.schema.json" in schemas:
    pclv = Draft202012Validator(schemas["pricing-catalog-lock.schema.json"])
    pcl_ex = load(CONTRACTS / "examples/assess/pricing-catalog-lock.example.json")
    if pcl_ex is not None:
        for bad_label, mutate in (
            ("non-sha256 rawLfSha256", lambda d: d.__setitem__("rawLfSha256", "md5:1234")),
            ("zero bytes", lambda d: d.__setitem__("bytes", 0)),
        ):
            bad_doc = copy.deepcopy(pcl_ex)
            mutate(bad_doc)
            if pclv.is_valid(bad_doc):
                err(SCHEMAS / "pricing-catalog-lock.schema.json", f"pricing-catalog-lock schema accepted invalid doc ({bad_label})")

if "pricing-overrides.schema.json" in schemas:
    pov = Draft202012Validator(schemas["pricing-overrides.schema.json"])
    po_ex = load(CONTRACTS / "examples/assess/pricing-overrides.example.json")
    if po_ex is not None:
        for bad_label, mutate in (
            ("exportable true", lambda d: d.__setitem__("exportable", True)),
            ("missing exportable", lambda d: d.pop("exportable", None)),
        ):
            bad_doc = copy.deepcopy(po_ex)
            mutate(bad_doc)
            if pov.is_valid(bad_doc):
                err(SCHEMAS / "pricing-overrides.schema.json", f"pricing-overrides schema accepted invalid doc ({bad_label})")

if "win365-handoff.schema.json" in schemas:
    whv = Draft202012Validator(schemas["win365-handoff.schema.json"])
    wh_ex = load(CONTRACTS / "examples/assess/win365-handoff.example.json")
    if wh_ex is not None:
        for bad_label, mutate in (
            ("non-learn guidanceLink", lambda d: d.__setitem__("guidanceLinks", ["https://example.org/installer.exe"])),
            ("extra policyStarter property", lambda d: d["policyStarter"].__setitem__("tenantId", "-".join(["a" * 8, "b" * 4, "c" * 4, "d" * 4, "e" * 12]))),
        ):
            bad_doc = copy.deepcopy(wh_ex)
            mutate(bad_doc)
            if whv.is_valid(bad_doc):
                err(SCHEMAS / "win365-handoff.schema.json", f"win365-handoff schema accepted invalid doc ({bad_label})")

if "workload-plan.schema.json" in schemas:
    wpv = Draft202012Validator(schemas["workload-plan.schema.json"])
    wp_ex = load(CONTRACTS / "examples/assess/workload-plan.example.json")
    if wp_ex is not None:
        for bad_label, mutate in (
            ("customOverridesApplied with exportable true", lambda d: (d.__setitem__("customOverridesApplied", True), d.__setitem__("exportable", True))),
            ("excluded dev-box candidate", lambda d: d["cohorts"][0]["candidates"][0].__setitem__("target", "dev-box")),
            ("excluded avd-classic candidate", lambda d: d["cohorts"][0]["candidates"][0].__setitem__("target", "avd-classic")),
            ("integer suppressedSmallCohortCount", lambda d: d.__setitem__("suppressedSmallCohortCount", 1)),
            ("extra subscriptionId in handoff", lambda d: d["cohorts"][0]["handoff"].__setitem__("subscriptionId", "-".join(["1" * 8, "2" * 4, "3" * 4, "4" * 4, "5" * 12]))),
        ):
            bad_doc = copy.deepcopy(wp_ex)
            mutate(bad_doc)
            if wpv.is_valid(bad_doc):
                err(SCHEMAS / "workload-plan.schema.json", f"workload-plan schema accepted invalid doc ({bad_label})")

tr_path = ROOT / "threat-register.json"
tr_doc = load(tr_path)
if tr_doc is not None and "threat-register.schema.json" in schemas:
    report(tr_path, Draft202012Validator(schemas["threat-register.schema.json"]), tr_doc)

if "threat-observation.schema.json" in schemas:
    obs_schema = schemas["threat-observation.schema.json"]
    obs_template_path = ROOT / "observations" / "templates" / "class-b-observation.template.yaml"
    if not obs_template_path.is_file():
        err(obs_template_path, "missing Class B observation template")
    else:
        obs_tpl = yaml.safe_load(obs_template_path.read_text(encoding="utf-8"))
        for msg in check_threat_register.validate_class_b_observation(
            obs_tpl,
            expected_threat_id=obs_tpl.get("threatId") if isinstance(obs_tpl, dict) else None,
            expected_cloud=obs_tpl.get("cloud") if isinstance(obs_tpl, dict) else None,
            now_utc="2026-12-30T00:00:00Z",
            obs_schema=obs_schema,
            require_lab_verified=True,
        ):
            err(obs_template_path, msg)
    if tr_doc is not None and "threat-register.schema.json" in schemas:
        for msg in check_threat_register.run_class_b_conformance_tests(
            schemas["threat-register.schema.json"],
            obs_schema,
            tr_doc,
        ):
            err(ROOT / "tests" / "fixtures" / "threat-register" / "class-b-conformance.json", msg)

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print(f"RESULT PASS ({len(schemas)} schemas, {len(EXAMPLES)} examples, {len(register['facts'])} facts)")
