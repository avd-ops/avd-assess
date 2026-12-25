#!/usr/bin/env python3
"""Checks migration-scenarios.yaml against migration-scenarios.schema.json, index.json, and map.json.

Verifies:
- Draft 2020-12 schema conformance for migration-scenarios.yaml.
- Strict ASCII-only contents in migration-scenarios.yaml and its schema.
- Unique rule and archetype IDs.
- Every ref:/obs:/gap: claim resolves against index.json.
- Every infeasible/ineligible rule has waivable: false and at least one ref: claim.
- Every rule predicate references a valid axis and valid axis values.
- Deterministic predicate evaluation: positiveFixture MUST match, negativeFixture MUST NOT match.
- Every archetype coordinate/defaultDisposition/allowedProfilePaths/matchingRuleIds is consistent
  and every listed matchingRuleId can fire over the archetype's coordinate slice.
- map.json['migrationScenarios'] matches migration-scenarios.yaml when map.json exists.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
YAML_PATH = ROOT / "migration-scenarios.yaml"
SCHEMA_PATH = ROOT / "contracts" / "schemas" / "migration-scenarios.schema.json"
INDEX_PATH = ROOT / "index.json"
MAP_PATH = ROOT / "map.json"

errors: list[str] = []


def err(msg: str) -> None:
    errors.append(msg)


def eval_predicate(pred: dict[str, Any], state: dict[str, str]) -> bool:
    field = pred["field"]
    op = pred["op"]
    expected = pred["value"]
    actual = state.get(field)
    if actual is None:
        return False
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        return isinstance(expected, list) and actual in expected
    return False


def eval_rule(rule: dict[str, Any], state: dict[str, str]) -> bool:
    return all(eval_predicate(p, state) for p in rule["when"])


def rule_can_fire_on_slice(rule: dict[str, Any], coords: dict[str, list[str]]) -> bool:
    for pred in rule["when"]:
        field = pred["field"]
        allowed = coords.get(field)
        if not allowed:
            return False
        op = pred["op"]
        expected = pred["value"]
        if op == "eq" and expected not in allowed:
            return False
        if op == "ne" and all(v == expected for v in allowed):
            return False
        if op == "in" and not any(v in expected for v in allowed):
            return False
    return True


def main() -> int:
    # 1. Strict ASCII check
    for path in (YAML_PATH, SCHEMA_PATH):
        raw = path.read_bytes()
        bad = [b for b in raw if b > 127]
        if bad:
            err(f"{path.relative_to(ROOT)}: contains non-ASCII bytes ({len(bad)} bytes)")

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    doc = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8")) or {}
    for e in sorted(validator.iter_errors(doc), key=lambda x: list(x.path)):
        err(f"schema {'/'.join(map(str, e.path))}: {e.message}")

    if errors:
        for e in errors:
            print(f"RESULT FAIL {e}")
        return 1

    # 2. Load known claims from index.json
    index_doc = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    claims: set[str] = set()
    for ref in index_doc.get("references") or []:
        rid = ref["id"]
        claims.add(f"ref:{rid}")
        for c in ref.get("claims") or []:
            claims.add(f"ref:{rid}#{c['id']}")
    for obs in index_doc.get("observations") or []:
        claims.add(f"obs:{obs['id']}")
    for gap in index_doc.get("gaps") or []:
        claims.add(f"gap:{gap['id']}")

    axes: dict[str, list[str]] = doc["axes"]
    axis_sets = {k: set(v) for k, v in axes.items()}

    # 3. Validate rules
    rules_by_id: dict[str, dict[str, Any]] = {}
    for rule in doc["rules"]:
        rid = rule["id"]
        if rid in rules_by_id:
            err(f"rule {rid}: duplicate id")
            continue
        rules_by_id[rid] = rule

        if rule["kind"] in ("infeasible", "ineligible"):
            if rule["waivable"] is not False:
                err(f"rule {rid}: {rule['kind']} must have waivable: false")
            if not any(c.startswith("ref:") for c in rule["claims"]):
                err(f"rule {rid}: {rule['kind']} must cite at least one ref: claim")

        for c in rule["claims"]:
            if c not in claims:
                err(f"rule {rid}: unknown claim {c!r}")

        for pred in rule["when"]:
            field = pred["field"]
            val = pred["value"]
            op = pred["op"]
            if op == "in" and not isinstance(val, list):
                err(f"rule {rid}: op 'in' requires list value for {field}")
                continue
            if op in ("eq", "ne") and not isinstance(val, str):
                err(f"rule {rid}: op {op!r} requires string value for {field}")
                continue
            vals = val if isinstance(val, list) else [val]
            unknown = [v for v in vals if v not in axis_sets[field]]
            if unknown:
                err(f"rule {rid}: unknown {field} value(s) {unknown}")

        forced = rule["effect"].get("forcedDisposition")
        if forced and forced not in axis_sets["disposition"]:
            err(f"rule {rid}: unknown forcedDisposition {forced!r}")

        pos = rule["positiveFixture"]
        neg = rule["negativeFixture"]
        for label, fx in (("positiveFixture", pos), ("negativeFixture", neg)):
            for k, v in fx.items():
                if k not in axis_sets:
                    err(f"rule {rid}: {label} unknown axis {k!r}")
                elif v not in axis_sets[k]:
                    err(f"rule {rid}: {label} unknown {k} value {v!r}")
        if not eval_rule(rule, pos):
            err(f"rule {rid}: positiveFixture did not match rule predicates")
        if eval_rule(rule, neg):
            err(f"rule {rid}: negativeFixture unexpectedly matched rule predicates")

    # 4. Validate archetypes
    arch_ids: set[str] = set()
    for arch in doc["archetypes"]:
        aid = arch["id"]
        if aid in arch_ids:
            err(f"archetype {aid}: duplicate id")
            continue
        arch_ids.add(aid)

        coords = arch["coordinates"]
        for field, vals in coords.items():
            unknown = [v for v in vals if v not in axis_sets[field]]
            if unknown:
                err(f"archetype {aid}: unknown {field} value(s) {unknown}")

        dd = arch["defaultDisposition"]
        if dd not in axis_sets["disposition"]:
            err(f"archetype {aid}: unknown defaultDisposition {dd!r}")
        elif "disposition" in coords and dd not in coords["disposition"]:
            err(f"archetype {aid}: defaultDisposition {dd!r} not in coordinates.disposition")

        for pp in arch["allowedProfilePaths"]:
            if pp not in axis_sets["profileTransition"]:
                err(f"archetype {aid}: unknown allowedProfilePaths entry {pp!r}")
            elif "profileTransition" in coords and pp not in coords["profileTransition"]:
                err(f"archetype {aid}: allowedProfilePaths entry {pp!r} not in coordinates.profileTransition")

        for mrid in arch["matchingRuleIds"]:
            if mrid not in rules_by_id:
                err(f"archetype {aid}: unknown matchingRuleId {mrid!r}")
            elif not rule_can_fire_on_slice(rules_by_id[mrid], coords):
                err(f"archetype {aid}: matchingRuleId {mrid!r} cannot fire over archetype coordinates")

        for c in arch["claims"]:
            if c not in claims:
                err(f"archetype {aid}: unknown claim {c!r}")

    # 5. Check map.json parity
    if MAP_PATH.exists():
        map_doc = json.loads(MAP_PATH.read_text(encoding="utf-8"))
        expected = {k: v for k, v in doc.items() if k != "schema"}
        actual = map_doc.get("migrationScenarios")
        if actual != expected:
            err("map.json: migrationScenarios does not match migration-scenarios.yaml; run scripts/build_index.py")

    if errors:
        for e in errors:
            print(f"RESULT FAIL {e}")
        return 1

    print(
        f"RESULT PASS migration-scenarios "
        f"({len(axes)} axes, {len(rules_by_id)} rules, {len(arch_ids)} archetypes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
