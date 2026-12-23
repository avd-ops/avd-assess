#!/usr/bin/env python3
"""Validates constraints.yaml (methods/design-tracks.md, gap:design-tracks, avd-ops ADR 0061):
schema version, closed vocabularies, unique IDs, arity 1..3 predicates, pinned ref: citations on
infeasible/ineligible rules, unreachable/duplicate rule linting, and deterministic evaluation of
every rule's positiveFixture, negativeFixture, and empty-facts unresolved case.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PATH = ROOT / "constraints.yaml"
SCOPES = {"est", "sub", "hp", "cross-scope"}
CLASSES = {"infeasible", "ineligible", "tension"}
OUTCOMES = {"blocked", "conditional", "unresolved", "allowed"}
NA_TAXONOMY = {
    "not-applicable-structural",
    "not-applicable-declared",
    "satisfied-by-alternate",
    "waived",
}
OPS = {"eq", "ne", "in", "gt", "gte", "lt", "lte"}
RESOLUTIONS = {
    "raise-license-tier",
    "lower-availability-goal",
    "switch-identity-lane",
    "enable-alternate-control",
    "isolate-shared-dependency",
    "migrate-off-multisession",
    "remove-desktop-apps",
    "attest-waiver",
    "unsupported-environment",
}

errors = []


def err(msg):
    errors.append(f"constraints.yaml: {msg}")


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def eval_predicate(pred, facts):
    field = pred["field"]
    op = pred["op"]
    expected = pred["value"]
    if field not in facts or facts[field] is None:
        return None
    actual = facts[field]
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        return actual in expected
    if op in {"gt", "gte", "lt", "lte"}:
        if not isinstance(actual, (int, float)) or isinstance(actual, bool):
            return None
        if not isinstance(expected, (int, float)) or isinstance(expected, bool):
            return None
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        return actual <= expected
    raise ValueError(f"unsupported op {op!r}")


def evaluate_rule(rule, facts):
    """Deterministic evaluator: defaultOutcome if all match, allowed if any false, else unresolved."""
    has_unknown = False
    for pred in rule["when"]:
        res = eval_predicate(pred, facts)
        if res is False:
            return "allowed"
        if res is None:
            has_unknown = True
    if has_unknown:
        return "unresolved"
    return rule["defaultOutcome"]


known = set()
for p in (ROOT / "references").glob("*.yaml"):
    ref = load(p)
    known.add(f"ref:{ref.get('id')}")
    known.update(f"ref:{ref.get('id')}#{c['id']}" for c in ref.get("claims") or [] if c.get("id"))
known.update(f"obs:{p.stem}" for p in (ROOT / "observations").glob("*.yaml"))
known.update(f"gap:{p.stem}" for p in (ROOT / "gaps").glob("*.md") if p.stem != "README")

doc = load(PATH)
if doc.get("schema") != "avd-assess-constraints/v1":
    err("schema must be avd-assess-constraints/v1")
if set(doc.get("scopes") or []) != SCOPES:
    err(f"scopes must equal {sorted(SCOPES)}")
if set(doc.get("classes") or []) != CLASSES:
    err(f"classes must equal {sorted(CLASSES)}")
if set(doc.get("outcomes") or []) != OUTCOMES:
    err(f"outcomes must equal {sorted(OUTCOMES)}")
if set(doc.get("naTaxonomy") or []) != NA_TAXONOMY:
    err(f"naTaxonomy must equal {sorted(NA_TAXONOMY)}")

rules = doc.get("rules") or []
if len(rules) < 12:
    err(f"expected at least 12 rules, found {len(rules)}")

seen_ids = set()
seen_sigs = {}
for rule in rules:
    rid = rule.get("id")
    where = f"rule {rid!r}"
    if not rid:
        err("rule missing id")
        continue
    if rid in seen_ids:
        err(f"duplicate rule id {rid!r}")
    seen_ids.add(rid)

    scope = rule.get("scope")
    if scope not in SCOPES:
        err(f"{where}: invalid scope {scope!r}")

    rclass = rule.get("class")
    outcome = rule.get("defaultOutcome")
    waivable = rule.get("waivable")
    if rclass not in CLASSES:
        err(f"{where}: invalid class {rclass!r}")
    if outcome not in {"blocked", "conditional"}:
        err(f"{where}: defaultOutcome must be blocked or conditional")
    if not isinstance(waivable, bool):
        err(f"{where}: waivable must be boolean")

    if rclass in {"infeasible", "ineligible"}:
        if waivable is not False:
            err(f"{where}: {rclass} rule must have waivable: false")
        if outcome != "blocked":
            err(f"{where}: {rclass} rule must have defaultOutcome: blocked")
    elif rclass == "tension":
        if waivable is not True:
            err(f"{where}: tension rule must have waivable: true")
        if outcome != "conditional":
            err(f"{where}: tension rule must have defaultOutcome: conditional")

    resolutions = rule.get("resolutions") or []
    if not resolutions:
        err(f"{where}: resolutions must be non-empty")
    for res in resolutions:
        if res not in RESOLUTIONS:
            err(f"{where}: invalid resolution {res!r}")

    claims = rule.get("claims") or []
    if not claims:
        err(f"{where}: cites nothing")
    for c in claims:
        if c not in known:
            err(f"{where}: cites {c}, which does not exist")
    if rclass in {"infeasible", "ineligible"} and not any(str(c).startswith("ref:") for c in claims):
        err(f"{where}: {rclass} rule requires at least one pinned ref: claim")

    if not rule.get("summary"):
        err(f"{where}: missing summary")

    when = rule.get("when") or []
    if not (1 <= len(when) <= 3):
        err(f"{where}: when predicate arity must be 1..3, found {len(when)}")
        continue

    eq_map = {}
    pred_ok = True
    for idx, pred in enumerate(when):
        if not isinstance(pred, dict) or not {"field", "op", "value"} <= set(pred.keys()):
            err(f"{where}: when[{idx}] must define field, op, value")
            pred_ok = False
            continue
        if pred["op"] not in OPS:
            err(f"{where}: when[{idx}] invalid op {pred['op']!r}")
            pred_ok = False
            continue
        if pred["op"] == "in" and (not isinstance(pred["value"], list) or not pred["value"]):
            err(f"{where}: when[{idx}] op 'in' requires a non-empty list")
            pred_ok = False
            continue
        if pred["op"] == "eq":
            f = pred["field"]
            if f in eq_map and eq_map[f] != pred["value"]:
                err(f"{where}: unreachable rule with contradictory eq predicates on {f!r}")
            eq_map[f] = pred["value"]

    if not pred_ok:
        continue

    sig = (scope, json.dumps(sorted(when, key=lambda p: (p["field"], p["op"])), sort_keys=True))
    if sig in seen_sigs:
        err(f"{where}: duplicate predicate signature matches {seen_sigs[sig]!r}")
    seen_sigs[sig] = rid

    pos = rule.get("positiveFixture")
    neg = rule.get("negativeFixture")
    if not isinstance(pos, dict) or not isinstance(neg, dict):
        err(f"{where}: missing positiveFixture or negativeFixture")
        continue
    if evaluate_rule(rule, pos) != outcome:
        err(f"{where}: positiveFixture evaluated to {evaluate_rule(rule, pos)!r}, expected {outcome!r}")
    if evaluate_rule(rule, neg) != "allowed":
        err(f"{where}: negativeFixture evaluated to {evaluate_rule(rule, neg)!r}, expected 'allowed'")
    if evaluate_rule(rule, {}) != "unresolved":
        err(f"{where}: empty facts evaluated to {evaluate_rule(rule, {})!r}, expected 'unresolved'")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print(f"RESULT PASS constraints.yaml ({len(rules)} rules, fixtures and lint clean)")
