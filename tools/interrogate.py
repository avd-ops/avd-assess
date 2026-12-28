#!/usr/bin/env python3
"""Zero-LLM deterministic design interrogation core for avd-assess (avd-ops ADR 0062).

Pure Python 3 standard library only. Makes zero network, Azure, or LLM calls.
Implements:
- True RFC 8785 (JCS) canonical JSON serialization (no Unicode pre-normalization;
  ECMAScript IEEE-754 number formatting; UTF-16 code-unit key sort; safe-integer guard).
- Pure Strong Kleene (K3) expression evaluator with distinct epistemic predicates
  (is_absent, is_unknown, is_undecided, is_unset).
- Fixed-point bounded-arity GAC domain filter (exact rule fallback inside Sat()).
- Tri-state existential Sat() oracle (SAT | UNSAT | UNKNOWN) pinning observed-c11 facts
  into immutable B_bg and enforcing per-call + global runtime budgets.
- QuickXPlain (MUS) and priority-ordered FastDiag (MCS: C_prior first, C_confirmed last)
  with joint multi-variable replacement verification and R_retired inheritance on sigma split.
- Three-valued cost guard (positive | non-positive | unknown) for missing/stale rate safety.
- Exact wave-00 pilot formula min(N, min(250, max(5, ceil(0.03 * N)))).
- Runtime export redaction linter and optional subordinated LLM proposal validator.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import re
import secrets
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

# Safe IEEE-754 integer range shared identically with JavaScript Number
MAX_SAFE_INT = 9007199254740991  # 2^53 - 1
MIN_SAFE_INT = -MAX_SAFE_INT

# Strong Kleene K3 truth values
K_TRUE = "T"
K_FALSE = "F"
K_UNKNOWN = "U"

# Tri-state SAT oracle return values
SAT = "SAT"
UNSAT = "UNSAT"
SAT_UNKNOWN = "UNKNOWN"

# Epistemic provenance tags (v1 compatibility + internal tags)
PROV_OBSERVED = "observed-c11"
PROV_CONFIRMED = "confirmed"
PROV_PRIOR = "prior"
PROV_GAC = "gac-deduced"
PROV_LLM = "llm-proposed"
PROV_UNKNOWN = "unknown"
PROV_UNDECIDED = "undecided"
META_PROVENANCES = {PROV_UNKNOWN, PROV_UNDECIDED}

# Closed decision source taxonomy for avd-interrogation-bundle/v2
SOURCE_OBSERVED = "observed-c11"
SOURCE_HUMAN = "human"
SOURCE_PRIOR = "prior"
SOURCE_GAC = "gac-deduced"
SOURCE_LLM = "llm-proposed"
VALID_DECISION_SOURCES = {SOURCE_OBSERVED, SOURCE_HUMAN, SOURCE_PRIOR, SOURCE_GAC, SOURCE_LLM}

VALID_WAIVER_ROLES = {"security-architect", "cloud-platform-lead", "compliance-officer", "risk-owner"}
VALID_WAIVER_EXPIRY_DAYS = {30, 90, 180, 365}
ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
STRICT_V1_ESTATE_RE = re.compile(r"^est-[0-9a-f]{8}\Z")
STRICT_V1_SCOPE_RE = re.compile(r"^(est|sub|hp)-[0-9a-f]{8}\Z")

# Variable-level scope prefix registry for decisions[] and blockers[]
VAR_SCOPE_PREFIX: dict[str, str] = {
    "cloud": "est",
    "identityLane": "est",
    "licenseTier": "est",
    "licenseSku": "est",
    "infraPosture": "est",
    "availabilityClass": "est",
    "isolationClass": "est",
    "legacyAuthRequired": "est",
    "desktopOfficeDeployed": "est",
    "hasWindowsClientAddOn": "est",
    "isolationEdges": "est",
    "sentinelEnabled": "sub",
    "sentinelDataLakeAttached": "sub",
    "sentinelGrantMisuseDetected": "sub",
    "mediaTier": "sub",
    "cloudOnlyServiceEnabled": "sub",
    "sharesBoundaryWithStandard": "sub",
    "endpointPosture": "sub",
    "subscriptionTopology": "sub",
    "poolType": "hp",
    "hostPlacement": "hp",
    "osFamily": "hp",
    "sessionHostConfigEnabled": "hp",
    "maxSessionLimit": "hp",
    "gpuVendor": "hp",
    "estimatedHosts": "hp",
    "hostCount": "hp",
    "hostAgent": "hp",
    "appMultiSessionCompat": "hp",
    "connectivity": "hp",
}

# Pseudonym and redaction patterns (disclosure-risk reduction, not a zero-PII proof)
PSEUDONYM_RE = re.compile(r"^(est|sub|hp|st)-[0-9a-z]{4,12}\Z")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
NETBIOS_USER_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_-]{1,15}\\[A-Za-z0-9._-]{1,64}\b")
AZURE_RES_ID_RE = re.compile(r"/subscriptions/[^/\s]+/resourceGroups/[^/\s]+", re.IGNORECASE)
INTERNAL_FQDN_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|internal|corp|lan|home\.arpa)\b", re.IGNORECASE)

EXPORT_ALLOWED_BANDS = {"10-25", "26-100", "100+"}


# ---------------------------------------------------------------------------
# 1. True RFC 8785 (JSON Canonicalization Scheme) Serializer
# ---------------------------------------------------------------------------

def _jcs_utf16_key(s: str) -> bytes:
    """UTF-16BE code-unit sort key matching RFC 8785 section 3.2.3 (no Unicode normalization)."""
    return s.encode("utf-16-be")


def _jcs_format_number(val: float) -> str:
    """ECMAScript/RFC 8785 section 3.2.2 (number serialization) with safe-integer guard."""
    if isinstance(val, bool):
        raise TypeError("bool is not a JSON number")
    if isinstance(val, int):
        if val < MIN_SAFE_INT or val > MAX_SAFE_INT:
            raise ValueError(f"integer {val} exceeds JS safe integer range [-(2^53-1), +(2^53-1)]")
        return "0" if val == 0 else str(val)
    if not math.isfinite(val):
        raise ValueError(f"non-finite float {val!r} invalid in RFC 8785 JCS")
    if val == 0.0:
        return "0"  # handles -0.0 -> "0"
    if val.is_integer():
        if abs(val) > MAX_SAFE_INT:
            raise ValueError(f"integer {val} exceeds JS safe integer range [-(2^53-1), +(2^53-1)]")
        if abs(val) < 1e21:
            return str(int(val))
    s = repr(float(val))
    # ECMAScript notation: fixed decimal for 1e-6 <= |x| < 1e21, exponent otherwise
    if "e" in s or "E" in s:
        mant, exp_str = s.lower().split("e")
        exp = int(exp_str)
        if "." in mant:
            mant = mant.rstrip("0").rstrip(".")
        if -6 <= exp < 21:
            sign = "-" if mant.startswith("-") else ""
            digits = mant.lstrip("-").replace(".", "")
            dot_pos = (mant.lstrip("-").index(".") if "." in mant.lstrip("-") else len(digits)) + exp
            if dot_pos <= 0:
                return f"{sign}0.{'0' * (-dot_pos)}{digits}"
            if dot_pos >= len(digits):
                return f"{sign}{digits}{'0' * (dot_pos - len(digits))}"
            return f"{sign}{digits[:dot_pos]}.{digits[dot_pos:]}"
        return f"{mant}e{'+' if exp >= 0 else ''}{exp}"
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s


def _jcs_escape_string(s: str) -> str:
    """RFC 8785 section 3.2.2 (string escaping) with NO Unicode normalization (NFC/NFD untouched)."""
    out = ['"']
    for ch in s:
        code = ord(ch)
        if code == 0x08:
            out.append(r"\b")
        elif code == 0x09:
            out.append(r"\t")
        elif code == 0x0A:
            out.append(r"\n")
        elif code == 0x0C:
            out.append(r"\f")
        elif code == 0x0D:
            out.append(r"\r")
        elif code == 0x22:
            out.append(r"\"")
        elif code == 0x5C:
            out.append(r"\\")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        elif 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"lone UTF-16 surrogate U+{code:04X} invalid in RFC 8785 JCS")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_dumps(obj: Any) -> str:
    """Serialize obj to canonical RFC 8785 (JCS) JSON string."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _jcs_format_number(obj)
    if isinstance(obj, str):
        return _jcs_escape_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_dumps(item) for item in obj) + "]"
    if isinstance(obj, Mapping):
        for k in obj:
            if not isinstance(k, str):
                raise TypeError(f"JSON object key must be str, got {type(k).__name__}")
        sorted_keys = sorted(obj.keys(), key=_jcs_utf16_key)
        parts = [f"{_jcs_escape_string(k)}:{jcs_dumps(obj[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"unsupported type for JCS serialization: {type(obj).__name__}")


def sha256_jcs(obj: Any) -> str:
    """Return 'sha256:<64-hex>' digest over UTF-8 RFC 8785 JCS bytes."""
    digest = hashlib.sha256(jcs_dumps(obj).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def compute_evidence_hash(salt_hex: str, local_note: str) -> str:
    """Local non-repudiation & cross-export drift digest (salt stays local)."""
    if len(salt_hex) < 32:
        raise ValueError("evidenceSaltHex must carry at least 128 bits (32 hex chars)")
    payload = f"{salt_hex}:{local_note}".encode()
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def compute_design_fingerprint(resolved_scope_vectors: Sequence[Any], active_waivers: Sequence[Any]) -> str:
    """Deterministic SHA-256 over JCS-canonicalized scope vectors and active waivers."""
    vec_sorted = sorted(resolved_scope_vectors, key=jcs_dumps)
    waiv_sorted = sorted(active_waivers, key=jcs_dumps)
    return sha256_jcs({"activeWaivers": waiv_sorted, "resolvedScopeVectors": vec_sorted})


def compute_track_fingerprint(resolved_scope_vectors: Sequence[Any], active_waivers: Sequence[Any]) -> str:
    """Legacy alias for compute_design_fingerprint."""
    return compute_design_fingerprint(resolved_scope_vectors, active_waivers)


def is_waiver_active(waiver: Mapping[str, Any], evaluation_date: str) -> bool:
    """Fail-closed C19 waiver activation check.

    A waiver is active if and only if approvedOn, approverRole, expiryDays, and evidenceHash
    are all present and valid, and approvedOn + expiryDays >= evaluation_date.
    """
    approved_on = waiver.get("approvedOn")
    approver_role = waiver.get("approverRole")
    expiry_days = waiver.get("expiryDays")
    evidence_hash = waiver.get("evidenceHash")
    if not isinstance(approved_on, str) or not ISO_DATE_RE.fullmatch(approved_on):
        return False
    if not isinstance(approver_role, str) or approver_role not in VALID_WAIVER_ROLES:
        return False
    if isinstance(expiry_days, bool) or not isinstance(expiry_days, int) or expiry_days not in VALID_WAIVER_EXPIRY_DAYS:
        return False
    if not isinstance(evidence_hash, str) or not SHA256_PREFIXED_RE.fullmatch(evidence_hash):
        return False
    if not isinstance(evaluation_date, str) or not ISO_DATE_RE.fullmatch(evaluation_date):
        return False
    try:
        app_date = date.fromisoformat(approved_on)
        eval_date = date.fromisoformat(evaluation_date)
        if app_date > eval_date:
            return False
        return (app_date + timedelta(days=expiry_days)) >= eval_date
    except (ValueError, OverflowError):
        return False


def filter_active_waivers(waivers: Sequence[Mapping[str, Any]], evaluation_date: str) -> list[dict[str, Any]]:
    """Return only fail-closed active waivers for evaluation_date."""
    return [dict(w) for w in waivers if isinstance(w, Mapping) and is_waiver_active(w, evaluation_date)]


# ---------------------------------------------------------------------------
# 2. Pure Strong Kleene (K3) Expression Evaluator
# ---------------------------------------------------------------------------

def _k3_not(x: str) -> str:
    if x == K_TRUE:
        return K_FALSE
    if x == K_FALSE:
        return K_TRUE
    return K_UNKNOWN


def _k3_and(values: Sequence[str]) -> str:
    has_unknown = False
    for v in values:
        if v == K_FALSE:
            return K_FALSE
        if v == K_UNKNOWN:
            has_unknown = True
    return K_UNKNOWN if has_unknown else K_TRUE


def _k3_or(values: Sequence[str]) -> str:
    has_unknown = False
    for v in values:
        if v == K_TRUE:
            return K_TRUE
        if v == K_UNKNOWN:
            has_unknown = True
    return K_UNKNOWN if has_unknown else K_FALSE


def _k3_implies(a: str, b: str) -> str:
    return _k3_or((_k3_not(a), b))


def _resolve_slot(assignments: Mapping[str, Mapping[str, Any]], field_name: str) -> tuple[Any | None, str]:
    """Return (effective_value, epistemic_tag) honoring observed-c11 precedence."""
    slot = assignments.get(field_name)
    if not slot:
        return None, "absent"
    obs = slot.get("observed")
    if isinstance(obs, Mapping) and obs.get("value") is not None:
        return obs["value"], PROV_OBSERVED
    decl = slot.get("declared")
    if isinstance(decl, Mapping):
        prov = str(decl.get("provenance") or "absent")
        if prov in META_PROVENANCES:
            return None, prov
        if decl.get("value") is not None:
            return decl["value"], prov
    return None, "absent"


def eval_expr_k3(expr: Mapping[str, Any], assignments: Mapping[str, Mapping[str, Any]]) -> str:
    """Evaluate canonical expr AST using pure Strong Kleene (K3) semantics."""
    if "all" in expr:
        return _k3_and([eval_expr_k3(sub, assignments) for sub in expr["all"]])
    if "any" in expr:
        return _k3_or([eval_expr_k3(sub, assignments) for sub in expr["any"]])
    if "not" in expr:
        return _k3_not(eval_expr_k3(expr["not"], assignments))
    if "implies" in expr:
        ant, cons = expr["implies"]
        return _k3_implies(eval_expr_k3(ant, assignments), eval_expr_k3(cons, assignments))

    field_name = expr["field"]
    op = expr["op"]
    actual, tag = _resolve_slot(assignments, field_name)

    if op == "is_absent":
        return K_TRUE if tag == "absent" else K_FALSE
    if op == "is_unknown":
        return K_TRUE if tag == PROV_UNKNOWN else K_FALSE
    if op == "is_undecided":
        return K_TRUE if tag == PROV_UNDECIDED else K_FALSE
    if op == "is_unset":
        return K_TRUE if tag in ("absent", PROV_UNKNOWN, PROV_UNDECIDED) else K_FALSE

    # Strict relational lifting: any missing/meta operand yields K3 U
    if actual is None or tag in ("absent", PROV_UNKNOWN, PROV_UNDECIDED):
        return K_UNKNOWN
    expected = expr["value"]
    if op == "eq":
        return K_TRUE if (type(actual) is type(expected) and actual == expected) else K_FALSE
    if op == "ne":
        return K_TRUE if not (type(actual) is type(expected) and actual == expected) else K_FALSE
    if op == "in":
        return K_TRUE if any(type(actual) is type(e) and actual == e for e in expected) else K_FALSE
    if op in ("gt", "gte", "lt", "lte"):
        if isinstance(actual, bool) or isinstance(expected, bool):
            return K_UNKNOWN
        if not isinstance(actual, (int, float)) or not isinstance(expected, (int, float)):
            return K_UNKNOWN
        if op == "gt":
            return K_TRUE if actual > expected else K_FALSE
        if op == "gte":
            return K_TRUE if actual >= expected else K_FALSE
        if op == "lt":
            return K_TRUE if actual < expected else K_FALSE
        return K_TRUE if actual <= expected else K_FALSE
    raise ValueError(f"unsupported operator {op!r}")


def eval_local_rule_k3(rule: Mapping[str, Any], assignments: Mapping[str, Mapping[str, Any]]) -> str:
    """Evaluate a constraints.yaml v1 rule (when list = conjunction) under K3."""
    when = rule["when"]
    if isinstance(when, list):
        expr = {"all": when}
    else:
        expr = when
    return eval_expr_k3(expr, assignments)


# ---------------------------------------------------------------------------
# 3. Fixed-Point GAC, Tri-State Existential Sat(), QuickXPlain & FastDiag
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LocalConstraint:
    rule_id: str
    vars_used: tuple[str, ...]
    check: Callable[[dict[str, Any]], bool]


def _value_key(val: Any) -> tuple[str, str]:
    return (type(val).__name__, jcs_dumps(val))


def prune_domains_gac(
    domains: dict[str, list[Any]],
    constraints: Sequence[LocalConstraint],
    max_cartesian: int = 256,
) -> tuple[dict[str, list[Any]] | None, dict[str, list[str]]]:
    """Fixed-point GAC filter sorted by rule_id (repeats until zero domain changes).

    Returns (pruned_domains_or_None_if_wipeout, cited_rules_by_var).
    """
    ordered = sorted(constraints, key=lambda c: c.rule_id)
    cur = {k: list(v) for k, v in domains.items()}
    cited: dict[str, set[str]] = defaultdict(set)

    while True:
        changed = False
        for rule in ordered:
            prod = 1
            for vn in rule.vars_used:
                prod *= len(cur.get(vn, ()))
            if prod == 0:
                return None, {k: sorted(v) for k, v in cited.items()}
            if len(rule.vars_used) > 3 or prod > max_cartesian:
                continue  # exact fallback runs inside exists_completion
            supported: dict[str, set[tuple[str, str]]] = {vn: set() for vn in rule.vars_used}
            var_list = rule.vars_used
            val_lists = [cur[vn] for vn in var_list]
            for combo in itertools.product(*val_lists):
                assign = dict(zip(var_list, combo))
                if rule.check(assign):
                    for vn, val in assign.items():
                        supported[vn].add(_value_key(val))
            for vn in var_list:
                new_vals = [val for val in cur[vn] if _value_key(val) in supported[vn]]
                if not new_vals:
                    cited[vn].add(rule.rule_id)
                    return None, {k: sorted(v) for k, v in cited.items()}
                if len(new_vals) < len(cur[vn]):
                    cur[vn] = new_vals
                    cited[vn].add(rule.rule_id)
                    changed = True
        if not changed:
            break
    return cur, {k: sorted(v) for k, v in cited.items()}


@dataclass
class SatBudget:
    per_call_ms: int = 2000
    total_budget_ms: int = 15000
    total_elapsed_ms: float = 0.0

    def remaining_ms(self, call_start: float) -> float:
        call_elapsed = (time.monotonic() - call_start) * 1000.0
        return min(self.per_call_ms - call_elapsed, self.total_budget_ms - self.total_elapsed_ms - call_elapsed)


def exists_completion(
    base_domains: Mapping[str, Sequence[Any]],
    constraints: Sequence[LocalConstraint],
    pinned_bg: Mapping[str, Any],
    assertions: Mapping[str, Any],
    retired: Sequence[tuple[str, Any]] = (),
    budget: SatBudget | None = None,
    force_timeout_for_test: bool = False,
) -> tuple[str, dict[str, Any] | None]:
    """Tri-state existential CSP satisfiability oracle returning (SAT|UNSAT|UNKNOWN, witness).

    - pinned_bg: immutable observed-c11 facts (never relaxed by FastDiag).
    - assertions: non-meta declared values; missing/unknown/undecided variables remain
      unconstrained over base_domains[v] (existentially quantified).
    - retired: (var, val) pairs excluded from candidate completions.
    """
    if force_timeout_for_test:
        return SAT_UNKNOWN, None

    active_budget = budget if budget is not None else SatBudget()
    start = time.monotonic()

    retired_set = {(vn, _value_key(val)) for vn, val in retired}
    domains: dict[str, list[Any]] = {}
    for vn, vals in base_domains.items():
        if vn in pinned_bg and vn in assertions and _value_key(pinned_bg[vn]) != _value_key(assertions[vn]):
            return UNSAT, None
        if vn in pinned_bg:
            val = pinned_bg[vn]
            if not any(_value_key(val) == _value_key(x) for x in vals):
                return UNSAT, None
            domains[vn] = [val]
        elif vn in assertions:
            val = assertions[vn]
            if (vn, _value_key(val)) in retired_set:
                return UNSAT, None
            if not any(_value_key(val) == _value_key(x) for x in vals):
                return UNSAT, None
            domains[vn] = [val]
        else:
            avail = [x for x in vals if (vn, _value_key(x)) not in retired_set]
            if not avail:
                return UNSAT, None
            domains[vn] = avail

    pruned, _ = prune_domains_gac(domains, constraints)
    if pruned is None:
        active_budget.total_elapsed_ms += (time.monotonic() - start) * 1000.0
        return UNSAT, None

    ordered_rules = sorted(constraints, key=lambda c: c.rule_id)

    def _backtrack(doms: dict[str, list[Any]]) -> tuple[str, dict[str, Any] | None]:
        if active_budget.remaining_ms(start) <= 0:
            return SAT_UNKNOWN, None
        unassigned = [vn for vn, vals in doms.items() if len(vals) > 1]
        if not unassigned:
            cand = {vn: vals[0] for vn, vals in doms.items()}
            for rule in ordered_rules:
                if not rule.check(cand):
                    return UNSAT, None
            return SAT, cand
        # Classic MRV (smallest remaining domain) for backtracking search
        vn = min(unassigned, key=lambda x: (len(doms[x]), x))
        for val in doms[vn]:
            if active_budget.remaining_ms(start) <= 0:
                return SAT_UNKNOWN, None
            nxt = {k: list(v) for k, v in doms.items()}
            nxt[vn] = [val]
            nxt_pruned, _ = prune_domains_gac(nxt, ordered_rules)
            if nxt_pruned is None:
                continue
            # Check fully bound rules early (handles >256 or numeric rules skipped by GAC)
            partial = {k: v[0] for k, v in nxt_pruned.items() if len(v) == 1}
            early_fail = False
            for rule in ordered_rules:
                if all(u in partial for u in rule.vars_used) and not rule.check(partial):
                    early_fail = True
                    break
            if early_fail:
                continue
            status, witness = _backtrack(nxt_pruned)
            if status in (SAT, SAT_UNKNOWN):
                return status, witness
        return UNSAT, None

    status, witness = _backtrack(pruned)
    active_budget.total_elapsed_ms += (time.monotonic() - start) * 1000.0
    return status, witness


def _list_to_map(items: Sequence[tuple[str, Any]]) -> tuple[dict[str, Any] | None, bool]:
    out: dict[str, Any] = {}
    for vn, val in items:
        if vn in out and _value_key(out[vn]) != _value_key(val):
            return None, False
        out[vn] = val
    return out, True


def quick_xplain(
    base_domains: Mapping[str, Sequence[Any]],
    bg_constraints: Sequence[LocalConstraint],
    pinned_bg: Mapping[str, Any],
    c_user: Sequence[tuple[str, Any]],
    retired: Sequence[tuple[str, Any]] = (),
    budget: SatBudget | None = None,
) -> tuple[str, list[tuple[str, Any]]]:
    """Junker (2004) divide-and-conquer MUS over c_user given immutable bg_constraints + pinned_bg.

    Returns (SAT|UNSAT|UNKNOWN, mus_list). Only returns MUS when oracle proved UNSAT.
    """
    items = list(c_user)

    def _check(sub: Sequence[tuple[str, Any]]) -> str:
        m, ok = _list_to_map(sub)
        if not ok or m is None:
            return UNSAT
        st, _ = exists_completion(base_domains, bg_constraints, pinned_bg, m, retired, budget)
        return st

    root = _check(items)
    if root != UNSAT:
        return root, []
    if len(items) == 1:
        return UNSAT, items

    def _qx(b: list[tuple[str, Any]], d: list[tuple[str, Any]], c: list[tuple[str, Any]]) -> tuple[str, list[tuple[str, Any]]]:
        if d:
            st = _check(b)
            if st == SAT_UNKNOWN:
                return SAT_UNKNOWN, []
            if st == UNSAT:
                return UNSAT, []
        if len(c) == 1:
            return UNSAT, list(c)
        k = len(c) // 2
        c1, c2 = c[:k], c[k:]
        st2, d2 = _qx(b + c1, c1, c2)
        if st2 == SAT_UNKNOWN:
            return SAT_UNKNOWN, []
        st1, d1 = _qx(b + d2, d2, c1)
        if st1 == SAT_UNKNOWN:
            return SAT_UNKNOWN, []
        return UNSAT, d1 + d2

    return _qx([], [], items)


def fast_diag(
    base_domains: Mapping[str, Sequence[Any]],
    bg_constraints: Sequence[LocalConstraint],
    pinned_bg: Mapping[str, Any],
    c_ordered: Sequence[tuple[str, Any]],
    retired: Sequence[tuple[str, Any]] = (),
    budget: SatBudget | None = None,
) -> tuple[str, list[tuple[str, Any]]]:
    """Felfernig et al. (2012) direct preferred MCS over flat c_ordered = C_prior + C_confirmed.

    Head elements (C_prior) are preferred for retraction; tail elements (C_confirmed) are
    protected whenever possible. Never includes pinned_bg (observed-c11) in c_ordered.
    """
    items = list(c_ordered)

    def _check(sub: Sequence[tuple[str, Any]]) -> str:
        m, ok = _list_to_map(sub)
        if not ok or m is None:
            return UNSAT
        st, _ = exists_completion(base_domains, bg_constraints, pinned_bg, m, retired, budget)
        return st

    root = _check(items)
    if root != UNSAT:
        return root, []

    def _fd(d: list[tuple[str, Any]], c: list[tuple[str, Any]], ac: list[tuple[str, Any]]) -> tuple[str, list[tuple[str, Any]]]:
        if d:
            st = _check(ac)
            if st == SAT_UNKNOWN:
                return SAT_UNKNOWN, []
            if st == SAT:
                return UNSAT, []
        if len(c) == 1:
            return UNSAT, list(c)
        k = len(c) // 2
        c1, c2 = c[:k], c[k:]
        c1_keys = {(vn, _value_key(val)) for vn, val in c1}
        ac_minus_c1 = [x for x in ac if (x[0], _value_key(x[1])) not in c1_keys]
        st1, d1 = _fd(c1, c2, ac_minus_c1)
        if st1 == SAT_UNKNOWN:
            return SAT_UNKNOWN, []
        d1_keys = {(vn, _value_key(val)) for vn, val in d1}
        ac_minus_d1 = [x for x in ac if (x[0], _value_key(x[1])) not in d1_keys]
        st2, d2 = _fd(d1, c1, ac_minus_d1)
        if st2 == SAT_UNKNOWN:
            return SAT_UNKNOWN, []
        return UNSAT, d1 + d2

    return _fd([], items, items)


def propose_replacement_repairs(
    base_domains: Mapping[str, Sequence[Any]],
    bg_constraints: Sequence[LocalConstraint],
    pinned_bg: Mapping[str, Any],
    remaining_assertions: Mapping[str, Any],
    retracted_vars: Sequence[str],
    retired: Sequence[tuple[str, Any]] = (),
    budget: SatBudget | None = None,
    max_tuples: int = 256,
) -> tuple[str, list[dict[str, Any]]]:
    """Verify concrete joint replacement tuples from D_std (never unknown/undecided).

    Returns (SAT|UNSAT|UNKNOWN, valid_replacement_dicts).
    """
    retired_set = {(vn, _value_key(val)) for vn, val in retired}
    cand_lists: list[list[Any]] = []
    for vn in retracted_vars:
        opts = [x for x in base_domains[vn] if (vn, _value_key(x)) not in retired_set]
        if not opts:
            return UNSAT, []
        cand_lists.append(opts)

    repairs: list[dict[str, Any]] = []
    for checked, combo in enumerate(itertools.product(*cand_lists)):
        if checked >= max_tuples:
            break
        candidate_map = dict(remaining_assertions)
        repl: dict[str, Any] = {}
        for vn, val in zip(retracted_vars, combo):
            candidate_map[vn] = val
            repl[vn] = val
        st, _ = exists_completion(base_domains, bg_constraints, pinned_bg, candidate_map, retired, budget)
        if st == SAT_UNKNOWN:
            return SAT_UNKNOWN, []
        if st == SAT:
            repairs.append(repl)
    repairs.sort(key=jcs_dumps)
    return (SAT if repairs else UNSAT), repairs


def inherit_retired_on_split(
    parent_retired: Sequence[dict[str, Any]],
    base_cohort_id: str,
    exc_cohort_id: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Inherit all retirements onto cohort_base; keep only est/sub split-invariant ones on cohort_exc."""
    base_out = [{**item, "cohortId": base_cohort_id} for item in parent_retired]
    exc_out = [
        {**item, "cohortId": exc_cohort_id}
        for item in parent_retired
        if item.get("scope") in ("est", "sub")
    ]
    return base_out, exc_out


# ---------------------------------------------------------------------------
# 4. Global-Aggregate Checker, Wave-00 Formula & Three-Valued Cost Guard
# ---------------------------------------------------------------------------

def wave00_size(total_users: int) -> int:
    """Exact contradiction-free pilot sizing formula: min(N, min(250, max(5, ceil(0.03 * N))))."""
    if total_users <= 0:
        return 0
    return min(total_users, min(250, max(5, math.ceil(0.03 * total_users))))


def sample_band_or_suppress(exact_users: int) -> str | None:
    """Return exported band, or None when cohort <10 users (suppressed on all export paths)."""
    if exact_users < 10:
        return None
    if exact_users <= 25:
        return "10-25"
    if exact_users <= 100:
        return "26-100"
    return "100+"


def evaluate_aggregate_rule(rule: Mapping[str, Any], cohorts: Sequence[Mapping[str, Any]]) -> str:
    """Evaluate a constraintKind: global-aggregate rule across leaf cohorts."""
    where = rule.get("where")
    filtered: list[Mapping[str, Any]] = []
    for ch in cohorts:
        if where is None:
            filtered.append(ch)
        else:
            wrapped = {k: {"observed": {"value": v, "source": "c11"}, "declared": None} for k, v in ch.items()}
            res = eval_expr_k3(where, wrapped)
            if res == K_TRUE:
                filtered.append(ch)
            elif res == K_UNKNOWN:
                return "unresolved"

    agg = rule["jointAggregator"]
    group_key = agg["groupBy"]
    groups: dict[Any, list[Mapping[str, Any]]] = defaultdict(list)
    for ch in filtered:
        if group_key not in ch or ch[group_key] is None:
            continue
        groups[ch[group_key]].append(ch)

    for grp_items in groups.values():
        vals = [it.get(agg["field"]) for it in grp_items]
        if any(v is None for v in vals):
            return "unresolved"
        fn = agg["fn"]
        if fn == "sum":
            total = sum(vals)
        elif fn == "max":
            total = max(vals)
        else:
            raise ValueError(f"unsupported aggregate fn {fn!r}")
        op = agg["op"]
        thr = agg["threshold"]
        ok = (
            (total <= thr) if op == "lte"
            else (total < thr) if op == "lt"
            else (total >= thr) if op == "gte"
            else (total > thr) if op == "gt"
            else (total == thr) if op == "eq"
            else (total != thr)
        )
        if not ok:
            return rule["defaultOutcome"]
    return "allowed"


def evaluate_cost_guard(
    rate_snapshot: Mapping[str, Any],
    as_of_iso_date: str,
    split_kind: str,
    single_pooled_hosts: int,
    split_pooled_hosts: int,
    personal_users_added: int,
    storage_tier: str,
    total_users: int,
    split_user_counts: Sequence[int],
    share_placement: str = "new-share-in-shared-account",
    profile_gib_per_user: float = 30.0,
) -> tuple[str, float | None, float | None]:
    """Three-valued cost guard returning (positive|non-positive|unknown, deltaCompMo, deltaStorMo).

    Missing or stale required rates NEVER default to 0; they return ('unknown', None, None).
    """
    try:
        retrieved = date.fromisoformat(str(rate_snapshot["retrievedOn"]))
        as_of = date.fromisoformat(as_of_iso_date)
        max_age = int(rate_snapshot.get("freshnessDays", 30))
        if (as_of - retrieved).days > max_age:
            return "unknown", None, None
    except (KeyError, ValueError):
        return "unknown", None, None

    rates = rate_snapshot.get("rates") or {}
    duty = rate_snapshot.get("dutyCycle") or {}
    active_hrs = duty.get("activeHoursPerMonth")
    d8_hr = rates.get("d8adsV5HourlyUsd")
    d4_hr = rates.get("d4adsV5ProxyHourlyUsd")
    p10_mo = rates.get("p10OsDiskMonthlyUsd")
    if any(x is None for x in (active_hrs, d8_hr, d4_hr, p10_mo)):
        return "unknown", None, None

    delta_comp = (
        (split_pooled_hosts - single_pooled_hosts) * d8_hr * active_hrs
        + personal_users_added * (d4_hr * active_hrs + p10_mo)
    )

    if share_placement == "same-share":
        delta_stor = 0.0
    elif storage_tier == "v1-premium":
        v1_rate = rates.get("premiumFilesV1PerGibMonthlyUsd")
        if v1_rate is None:
            return "unknown", None, None
        single_gib = max(100.0, total_users * profile_gib_per_user * 1.25)
        split_gib = sum(max(100.0, u * profile_gib_per_user * 1.25) for u in split_user_counts if u > 0)
        delta_stor = (split_gib - single_gib) * v1_rate
    elif storage_tier in ("v2-ssd", "v2-hdd"):
        prefix = "ssdV2" if storage_tier == "v2-ssd" else "hddV2"
        if any(rates.get(f"{prefix}{k}") is None for k in ("PerGibMonthlyUsd", "PerIopsMonthlyUsd", "PerMibpsMonthlyUsd")):
            return "unknown", None, None
        return "unknown", None, None  # explicit IOPS/throughput inputs required in Phase 4
    else:
        return "unknown", None, None

    if share_placement == "new-isolated-account":
        pe = rates.get("privateEndpointMonthlyUsd")
        dns = rates.get("privateDnsZoneMonthlyUsd")
        if pe is None or dns is None:
            return "unknown", None, None
        delta_stor += pe + dns

    total_delta = round(delta_comp + delta_stor, 2)
    return ("positive" if total_delta > 0 else "non-positive"), round(delta_comp, 2), round(delta_stor, 2)


# ---------------------------------------------------------------------------
# 5. Runtime Export Redaction Linter & LLM Proposal Validator
# ---------------------------------------------------------------------------

def lint_export_redaction(doc: Any) -> list[str]:
    """Runtime redaction scan over exported JSON objects (disclosure-risk reduction)."""
    issues: list[str] = []

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, str):
            for label, rx in (
                ("email", EMAIL_RE),
                ("uuid", UUID_RE),
                ("ipv4", IPV4_RE),
                ("ipv6", IPV6_RE),
                ("netbios-user", NETBIOS_USER_RE),
                ("azure-resource-id", AZURE_RES_ID_RE),
                ("internal-fqdn", INTERNAL_FQDN_RE),
            ):
                if rx.search(node):
                    issues.append(f"{path}: matched {label}")
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if k in ("evidenceSaltHex", "approverRole", "approvedOn", "quoteSpan", "sourcePoolId", "groupIds", "exactUserCount"):
                    issues.append(f"{path}.{k}: forbidden private field in export")
                if (
                    k in ("cohortId", "stampId", "scopeId", "storageAccountId")
                    and isinstance(v, str)
                    and not PSEUDONYM_RE.fullmatch(v)
                ):
                    issues.append(f"{path}.{k}: invalid pseudonym {v!r}")
                if k == "sampleBand" and v not in EXPORT_ALLOWED_BANDS:
                    issues.append(f"{path}.{k}: disallowed sampleBand {v!r} (must suppress <10)")
                _walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, item in enumerate(node):
                _walk(item, f"{path}[{i}]")

    _walk(doc, "$")
    return issues


def validate_llm_proposals(
    proposals: Sequence[Mapping[str, Any]],
    scrubbed_input: str,
    mutable_domains: Mapping[str, Sequence[Any]],
    observed_c11_vars: set[str],
) -> list[dict[str, Any]]:
    """Validate untrusted LLM proposals: mutable var, in D_std, exact quoteSpan substring.

    All accepted proposals remain unselected by default (provenance=llm-proposed).
    """
    accepted: list[dict[str, Any]] = []
    for prop in proposals:
        vn = prop.get("var")
        val = prop.get("proposedValue")
        quote = prop.get("quoteSpan")
        if not isinstance(vn, str) or vn in observed_c11_vars or vn not in mutable_domains:
            continue
        if val is None or not any(_value_key(val) == _value_key(x) for x in mutable_domains[vn]):
            continue
        if not isinstance(quote, str) or not quote or quote not in scrubbed_input:
            continue
        accepted.append({
            "var": vn,
            "proposedValue": val,
            "provenance": PROV_LLM,
            "selected": False,
        })
    return accepted


# ---------------------------------------------------------------------------
# 6. Active Question Selector (Info-Gain Default vs. MRV Optional)
# ---------------------------------------------------------------------------

def select_next_question(
    questions: Sequence[Mapping[str, Any]],
    assignments: Mapping[str, Mapping[str, Any]],
    domains: Mapping[str, Sequence[Any]],
    local_constraints: Sequence[LocalConstraint],
    ordering_mode: str = "active-info-gain",
) -> Mapping[str, Any] | None:
    """Select the next eligible behavioral probe deterministically."""
    if ordering_mode not in ("active-info-gain", "active-mrv"):
        raise ValueError(f"unsupported orderingMode {ordering_mode!r}")

    eligible: list[Mapping[str, Any]] = []
    for q in questions:
        # Skip if all bound variables are already observed-c11, confirmed, or gac-deduced
        all_resolved = True
        for vn in q["binds"]:
            _, tag = _resolve_slot(assignments, vn)
            if tag not in (PROV_OBSERVED, PROV_CONFIRMED, PROV_GAC):
                all_resolved = False
                break
        if all_resolved:
            continue
        guard = q.get("guard")
        if guard is not None and eval_expr_k3(guard, assignments) == K_FALSE:
            continue
        eligible.append(q)

    if not eligible:
        return None

    def _score(q: Mapping[str, Any]) -> tuple[int, int, str]:
        qvars = set(q["binds"])
        active_deg = sum(
            1
            for c in local_constraints
            if (qvars & set(c.vars_used)) and any(len(domains.get(u, ())) > 1 for u in c.vars_used if u not in qvars)
        )
        max_dom = max(len(domains.get(vn, ())) for vn in q["binds"])
        dom_key = -max_dom if ordering_mode == "active-info-gain" else max_dom
        return (-active_deg, dom_key, q["id"])

    return min(eligible, key=_score)


# ---------------------------------------------------------------------------
# 7. Mode A Pack Loader, Preflight, C11 Preload, Session Runner & CLI
# ---------------------------------------------------------------------------

UNSUPPORTED_ISOLATIONS = {"sovereign-enclave", "air-gapped", "secret", "top-secret"}
UNSUPPORTED_CLOUDS = {"air-gapped", "secret", "top-secret"}
LLM_BLOCKED_ISOLATIONS = {"sovereign-usgov", "cleanroom", "sovereign-enclave", "air-gapped", "secret", "top-secret"}

VALID_SCOPE_FIELDS = (
    "isolationClass",
    "availabilityClass",
    "legacyAuthRequired",
    "infraPosture",
    "licenseTier",
    "licenseSku",
)
VALID_IDENTITY_LANES = {"entra-only", "hybrid-ad", "entra-ds", "undecided"}
VALID_USE_CASE_PRIORS: dict[str, dict[str, Any]] = {
    "task-worker": {"poolType": "pooled", "gpuVendor": "none"},
    "knowledge-worker": {"poolType": "pooled", "gpuVendor": "none"},
    "developer": {"poolType": "personal", "gpuVendor": "none"},
    "graphics-power": {"gpuVendor": "nvidia"},
    "contact-center": {"poolType": "pooled", "gpuVendor": "none"},
    "external-contractor": {"poolType": "pooled", "gpuVendor": "none"},
    "external-customer": {"poolType": "pooled", "gpuVendor": "none"},
    "legacy-app": {"poolType": "personal", "appMultiSessionCompat": "incompatible"},
    "regulated-data": {"isolationClass": "regulated-itar-cui"},
}


def verify_and_load_pack(
    pack_path: Path,
    sha_path: Path | None = None,
    expected_sha256: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Verify raw interrogation-pack.json bytes against external SHA-256 BEFORE JSON parsing."""
    raw = pack_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    want_sha = ""
    if expected_sha256:
        want_sha = expected_sha256.strip().lower().removeprefix("sha256:")
    else:
        target_sha = sha_path if sha_path is not None else pack_path.with_suffix(".sha256")
        if not target_sha.exists():
            raise ValueError(f"pack SHA-256 file not found: {target_sha}")
        want_sha = target_sha.read_text(encoding="utf-8").strip().split()[0].lower().removeprefix("sha256:")
    if not re.fullmatch(r"[0-9a-f]{64}", want_sha):
        raise ValueError("invalid expected SHA-256 digest format")
    if actual_sha != want_sha:
        raise ValueError(f"pack SHA-256 mismatch: expected {want_sha}, got {actual_sha}")
    pack = json.loads(raw.decode("utf-8"))
    if pack.get("schema") != "avd-interrogation-pack/v1":
        raise ValueError(f"unexpected pack schema: {pack.get('schema')!r}")
    return pack, actual_sha


def evaluate_preflight(
    cloud: str = "",
    isolation_class: str = "",
    offline: bool = True,
) -> dict[str, Any]:
    """Fail-closed external bootstrap preflight gate (parity with AvdInterrogation.psm1 / JS)."""
    c = (cloud or "").strip().lower()
    iso = (isolation_class or "").strip().lower()
    if not c or c == "unknown" or not iso or iso == "unknown":
        return {
            "allowed": False,
            "exitStatus": "incomplete",
            "llmAllowed": False,
            "reason": "Preflight cloud and isolationClass must be explicitly declared (not blank or unknown).",
        }
    if c in UNSUPPORTED_CLOUDS or iso in UNSUPPORTED_ISOLATIONS:
        return {
            "allowed": False,
            "exitStatus": "unsupported-environment",
            "llmAllowed": False,
            "reason": f"Environment ({c}/{iso}) is unsupported in the standard interrogation path.",
        }
    if c not in ("commercial", "usgov"):
        return {
            "allowed": False,
            "exitStatus": "unsupported-environment",
            "llmAllowed": False,
            "reason": f"Unsupported cloud value {c!r}.",
        }
    if iso not in ("standard", "regulated-itar-cui", "sovereign-usgov", "cleanroom"):
        return {
            "allowed": False,
            "exitStatus": "unsupported-environment",
            "llmAllowed": False,
            "reason": f"Unsupported isolationClass value {iso!r}.",
        }
    llm_allowed = (not offline) and (c == "commercial") and (iso not in LLM_BLOCKED_ISOLATIONS)
    return {
        "allowed": True,
        "exitStatus": None,
        "llmAllowed": llm_allowed,
        "cloud": c,
        "isolationClass": iso,
        "offline": bool(offline),
        "reason": "ok" if llm_allowed else "LLM pre-filler blocked by sovereign, cleanroom, or offline preflight.",
    }


def build_domains_from_pack(pack: Mapping[str, Any]) -> dict[str, list[Any]]:
    """Build closed finite standard domains D_std from pack questions and local rules."""
    domains: dict[str, list[Any]] = {}

    def _add(var_name: str, val: Any) -> None:
        if val is None:
            return
        bucket = domains.setdefault(var_name, [])
        vk = _value_key(val)
        if not any(_value_key(existing) == vk for existing in bucket):
            bucket.append(val)

    for q in pack.get("questions") or []:
        for opt in q.get("options") or []:
            for vn, val in (opt.get("sets") or {}).items():
                _add(str(vn), val)

    for r in pack.get("localRules") or []:
        for clause in r.get("when") or []:
            vn = str(clause["field"])
            val = clause["value"]
            if clause["op"] == "in" and isinstance(val, list):
                for item in val:
                    _add(vn, item)
            else:
                _add(vn, val)
        for fix_key in ("positiveFixture", "negativeFixture"):
            for vn, val in (r.get(fix_key) or {}).items():
                _add(str(vn), val)
    return domains


def build_local_constraints_from_pack(
    pack: Mapping[str, Any],
    include_soft: bool = False,
) -> list[LocalConstraint]:
    """Compile pack localRules into LocalConstraint objects (hard only by default)."""
    allowed_classes = {"infeasible", "ineligible", "tension"} if include_soft else {"infeasible", "ineligible"}
    out: list[LocalConstraint] = []
    for r in pack.get("localRules") or []:
        if r.get("class") not in allowed_classes:
            continue
        vars_used = tuple(dict.fromkeys(str(c["field"]) for c in (r.get("when") or [])))
        rule_copy = r

        def _pred(assign: Mapping[str, Any], _rule: Mapping[str, Any] = rule_copy) -> bool:
            wrapped = {k: _make_confirmed_slot(v) for k, v in assign.items()}
            return eval_local_rule_k3(_rule, wrapped) == K_FALSE

        out.append(LocalConstraint(rule_id=str(r["id"]), vars_used=vars_used, check=_pred))
    return out


def _make_observed_slot(value: Any) -> dict[str, Any]:
    return {"observed": {"value": value, "source": "c11", "immutable": True}, "declared": None}


def _make_declared_slot(
    value: Any,
    provenance: str,
    cited_rules: Sequence[str] = (),
    source: str | None = None,
    confirmed: bool | None = None,
) -> dict[str, Any]:
    if provenance == PROV_OBSERVED or source == SOURCE_OBSERVED:
        raise ValueError("observed-c11 provenance/source cannot be set via declared slot")
    if source == SOURCE_GAC and provenance != PROV_GAC:
        raise ValueError("gac-deduced source requires gac-deduced provenance")
    if source is not None and source not in VALID_DECISION_SOURCES:
        raise ValueError(f"invalid decision source {source!r}")
    if provenance in META_PROVENANCES:
        eff_source = source
        eff_confirmed = False
    elif provenance == PROV_PRIOR:
        eff_source = source or SOURCE_PRIOR
        eff_confirmed = bool(confirmed) if confirmed is not None else False
    elif provenance == PROV_GAC:
        eff_source = SOURCE_GAC
        eff_confirmed = True
    elif provenance == PROV_LLM:
        eff_source = source or SOURCE_LLM
        eff_confirmed = bool(confirmed) if confirmed is not None else False
    else:
        eff_source = source or SOURCE_HUMAN
        eff_confirmed = True if confirmed is None else bool(confirmed)
    return {
        "observed": None,
        "declared": {
            "value": value,
            "provenance": provenance,
            "source": eff_source,
            "confirmed": eff_confirmed,
            "citedRules": list(cited_rules),
        },
    }


def _make_confirmed_slot(value: Any) -> dict[str, Any]:
    return _make_declared_slot(value, PROV_CONFIRMED)


def _derive_license_tier(entra: Mapping[str, Any] | None) -> str | None:
    skus = (entra or {}).get("subscribedSkus")
    if not isinstance(skus, Mapping):
        return None
    tier: str | None = None
    for k, v in skus.items():
        if not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0:
            continue
        upper = str(k).upper()
        if "E7" in upper or "FRONTIER" in upper:
            return "e7"
        if "E5" in upper:
            tier = "e5"
        elif tier is None and any(tok in upper for tok in ("E3", "F3", "SPB", "BUSINESS_PREMIUM")):
            tier = "floor"
    return tier


def preload_c11_facts(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Extract immutable observed-c11 slots from a C11 snapshot (parity with JS/PowerShell)."""
    estate_id = str(snapshot.get("estate") or "")
    estate_slots: dict[str, dict[str, Any]] = {}
    if snapshot.get("cloud"):
        estate_slots["est.cloud"] = _make_observed_slot(str(snapshot["cloud"]))
    lic_tier = _derive_license_tier(snapshot.get("entra") if isinstance(snapshot.get("entra"), Mapping) else None)
    if lic_tier:
        estate_slots["est.licenseTier"] = _make_observed_slot(lic_tier)
    m365 = snapshot.get("m365")
    if isinstance(m365, Mapping) and isinstance(m365.get("m365AppsSharedComputerActivation"), bool):
        estate_slots["est.desktopOfficeDeployed"] = _make_observed_slot(m365["m365AppsSharedComputerActivation"])
    edges = snapshot.get("isolationEdges")
    if isinstance(edges, list) and edges:
        estate_slots["est.isolationEdges"] = _make_observed_slot(edges)

    subscriptions: dict[str, dict[str, dict[str, Any]]] = {}
    host_pools: dict[str, dict[str, dict[str, Any]]] = {}
    for sub in snapshot.get("subscriptions") or []:
        if not isinstance(sub, Mapping) or not sub.get("id"):
            continue
        sub_id = str(sub["id"])
        s_slots: dict[str, dict[str, Any]] = {}
        la = sub.get("logAnalytics")
        if isinstance(la, Mapping):
            if isinstance(la.get("sentinelEnabled"), bool):
                s_slots["sub.sentinelEnabled"] = _make_observed_slot(la["sentinelEnabled"])
            if isinstance(la.get("sentinelDataLakeAttached"), bool):
                s_slots["sub.sentinelDataLakeAttached"] = _make_observed_slot(la["sentinelDataLakeAttached"])
            uncapped = la.get("uncappedWorkspaces")
            misuse = (la.get("sentinelDataLakeAttached") is True) or (
                la.get("sentinelEnabled") is False
                and lic_tier in ("e5", "e7")
                and isinstance(uncapped, (int, float))
                and not isinstance(uncapped, bool)
                and uncapped > 0
            )
            if isinstance(la.get("sentinelEnabled"), bool) or isinstance(la.get("sentinelDataLakeAttached"), bool):
                s_slots["sub.sentinelGrantMisuseDetected"] = _make_observed_slot(misuse)
        for sa in sub.get("storageAccounts") or []:
            if isinstance(sa, Mapping) and sa.get("sku"):
                sku = str(sa["sku"]).lower()
                if "hdd" in sku or "standard" in sku:
                    s_slots["sub.mediaTier"] = _make_observed_slot("hdd")
                elif "premium" in sku or "ssd" in sku:
                    s_slots["sub.mediaTier"] = _make_observed_slot("ssd")
                break
        subscriptions[sub_id] = s_slots

        for hp in sub.get("hostPools") or []:
            if not isinstance(hp, Mapping) or not hp.get("id"):
                continue
            hp_id = str(hp["id"])
            h_slots: dict[str, dict[str, Any]] = {}
            hp_type = str(hp.get("type") or "").lower()
            if hp_type in ("pooled", "personal"):
                h_slots["hp.poolType"] = _make_observed_slot(hp_type)
            placement = str(hp.get("hostPlacement") or "").lower()
            if placement in ("azure", "azure-local", "avd-hybrid"):
                h_slots["hp.hostPlacement"] = _make_observed_slot(placement)
            max_sess = hp.get("maxSessionLimit")
            if isinstance(max_sess, (int, float)) and not isinstance(max_sess, bool):
                h_slots["hp.maxSessionLimit"] = _make_observed_slot(int(max_sess))
            sh = hp.get("sessionHosts")
            if isinstance(sh, Mapping):
                gpu_cnt = sh.get("gpuHosts")
                if isinstance(gpu_cnt, (int, float)) and not isinstance(gpu_cnt, bool) and gpu_cnt == 0:
                    h_slots["hp.gpuVendor"] = _make_observed_slot("none")
                total_h = sh.get("total")
                if isinstance(total_h, (int, float)) and not isinstance(total_h, bool):
                    h_slots["hp.hostCount"] = _make_observed_slot(int(total_h))
            host_pools[hp_id] = h_slots

    return {
        "schema": "avd-interrogation-preload/v1",
        "estate": estate_id,
        "estateSlots": estate_slots,
        "subscriptions": subscriptions,
        "hostPools": host_pools,
    }


def _flatten_preload_to_assignments(
    preload: Mapping[str, Any] | None,
    domains: Mapping[str, Sequence[Any]],
    cohort_id: str,
    stamp_id: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Map preload scoped slots onto solver variable names for one cohort."""
    assignments: dict[str, dict[str, Any]] = {}
    pinned_bg: dict[str, Any] = {}
    if not preload:
        return assignments, pinned_bg

    def _apply(slot_map: Mapping[str, Any] | None) -> None:
        if not isinstance(slot_map, Mapping):
            return
        for full_key, slot in slot_map.items():
            obs = (slot or {}).get("observed") if isinstance(slot, Mapping) else None
            if not isinstance(obs, Mapping) or "value" not in obs:
                continue
            leaf = str(full_key).split(".")[-1]
            if leaf not in domains:
                continue
            val = obs["value"]
            if not any(_value_key(val) == _value_key(d) for d in domains[leaf]):
                continue
            assignments[leaf] = _make_observed_slot(val)
            pinned_bg[leaf] = val

    _apply(preload.get("estateSlots"))
    subs = preload.get("subscriptions") or {}
    if stamp_id in subs:
        _apply(subs[stamp_id])
    elif len(subs) == 1:
        _apply(next(iter(subs.values())))
    hps = preload.get("hostPools") or {}
    if cohort_id in hps:
        _apply(hps[cohort_id])
    elif len(hps) == 1:
        _apply(next(iter(hps.values())))
    return assignments, pinned_bg


def apply_persona_priors(
    persona_ids: Sequence[str],
    assignments: dict[str, dict[str, Any]],
    domains: Mapping[str, Sequence[Any]],
) -> None:
    """Seed defeasible prior slots from selected use-case personas without overriding observed/confirmed."""
    for pid in persona_ids:
        for vn, val in VALID_USE_CASE_PRIORS.get(pid, {}).items():
            if vn not in domains:
                continue
            existing = assignments.get(vn)
            if existing and (existing.get("observed") is not None or (existing.get("declared") or {}).get("provenance") == PROV_CONFIRMED):
                continue
            assignments[vn] = _make_declared_slot(val, PROV_PRIOR)


def _resolve_slot_provenance(
    assignments: Mapping[str, Mapping[str, Any]],
    field_name: str,
) -> tuple[Any | None, str, str | None, bool]:
    """Return (value, provenance_tag, source, confirmed) honoring observed-c11 precedence."""
    slot = assignments.get(field_name)
    if not slot:
        return None, "absent", None, False
    obs = slot.get("observed")
    if isinstance(obs, Mapping) and obs.get("value") is not None:
        return obs["value"], PROV_OBSERVED, SOURCE_OBSERVED, True
    decl = slot.get("declared")
    if isinstance(decl, Mapping):
        prov = str(decl.get("provenance") or "absent")
        if prov in META_PROVENANCES:
            return None, prov, None, False
        src = decl.get("source")
        conf = decl.get("confirmed")
        if prov == PROV_PRIOR:
            eff_src = str(src or SOURCE_PRIOR)
            eff_conf = bool(conf) if conf is not None else False
        elif prov == PROV_GAC:
            eff_src = str(src or SOURCE_GAC)
            eff_conf = True
        elif prov == PROV_LLM:
            eff_src = str(src or SOURCE_LLM)
            eff_conf = bool(conf) if conf is not None else False
        else:
            eff_src = str(src or SOURCE_HUMAN)
            eff_conf = True if conf is None else bool(conf)
        if decl.get("value") is not None:
            return decl["value"], prov, eff_src, eff_conf
    return None, "absent", None, False


def _scope_prefix_for_var(var_name: str, var_scope: Mapping[str, str] | None = None) -> str:
    if var_name in VAR_SCOPE_PREFIX:
        return VAR_SCOPE_PREFIX[var_name]
    if var_scope and var_scope.get(var_name) in ("est", "sub", "hp"):
        return var_scope[var_name]
    return "hp"


def _set_declared(
    assignments: dict[str, dict[str, Any]],
    var_name: str,
    value: Any,
    epistemic_meta: str,
    cited_rules: Sequence[str] = (),
    source: str | None = None,
    confirmed: bool | None = None,
) -> None:
    if epistemic_meta == PROV_OBSERVED or source == SOURCE_OBSERVED:
        raise ValueError("observed-c11 provenance/source cannot be set via _set_declared")
    if source == SOURCE_GAC and epistemic_meta != PROV_GAC:
        raise ValueError("gac-deduced source requires gac-deduced provenance")
    existing = assignments.get(var_name)
    obs = existing.get("observed") if existing else None
    if obs is not None:
        return  # observed-c11 is immutable
    assignments[var_name] = _make_declared_slot(
        value,
        epistemic_meta,
        cited_rules,
        source=source,
        confirmed=confirmed,
    )


def _assignments_to_scope_vectors(
    cohort_id: str,
    assignments: Mapping[str, Mapping[str, Any]],
    var_scope: Mapping[str, str] | None = None,
    bundle_version: str = "v2",
) -> list[dict[str, Any]]:
    decisions: list[dict[str, Any]] = []
    for vn in sorted(assignments):
        val, tag, src, conf = _resolve_slot_provenance(assignments, vn)
        if tag == "absent":
            continue
        if bundle_version == "v2" and tag in META_PROVENANCES:
            continue
        if src == SOURCE_LLM and not conf:
            raise ValueError(f"unconfirmed llm-proposed value for {vn!r} cannot be exported")
        cited = []
        decl = assignments[vn].get("declared")
        if isinstance(decl, Mapping):
            cited = list(decl.get("citedRules") or [])
        prefix = _scope_prefix_for_var(vn, var_scope)
        if bundle_version == "v1":
            decisions.append({
                "cohortId": cohort_id,
                "field": f"{prefix}.{vn}",
                "value": val,
                "provenance": tag,
                "citedRules": cited,
            })
        else:
            decisions.append({
                "cohortId": cohort_id,
                "field": f"{prefix}.{vn}",
                "value": val,
                "source": src,
                "confirmed": conf,
                "citedRules": cited,
            })
    return decisions


def _default_prompter(question: Mapping[str, Any]) -> tuple[dict[str, Any], int | None]:
    """Interactive terminal prompt for one behavioral question."""
    print(f"\n[{question['id']}] ({question['scope']} / {question['tier']})")
    print(question["prompt"])
    if question.get("disambiguationNote"):
        print(f"  Note: {question['disambiguationNote']}")
    options = list(question.get("options") or [])
    for idx, opt in enumerate(options, 1):
        print(f"  {idx}. {opt['id']} - {opt['label']}")
    while True:
        raw = input(f"Select option [1-{len(options)} or option id, 'q' to quit]: ").strip()
        if raw.lower() in ("q", "quit", "exit"):
            raise KeyboardInterrupt("operator canceled session")
        chosen = None
        if raw.isdigit():
            i = int(raw)
            if 1 <= i <= len(options):
                chosen = options[i - 1]
        else:
            chosen = next((o for o in options if o["id"] == raw), None)
        if chosen is not None:
            subset_users: int | None = None
            bp = question.get("breakProbe")
            if chosen.get("triggersBreakProbe") and isinstance(bp, Mapping) and bp.get("supportsSubsetSplit"):
                sub_raw = input(f"  {bp.get('subsetPrompt', 'How many users need this exception?')} [integer]: ").strip()
                if sub_raw.isdigit():
                    subset_users = int(sub_raw)
            return chosen, subset_users
        print("  Invalid selection; enter a number or option id.")


def _default_repair_prompter(
    mus: Sequence[tuple[str, Any]],
    mcs: Sequence[tuple[str, Any]],
    replacements: Sequence[Mapping[str, Any]],
    explanation: str,
) -> dict[str, Any] | None:
    print("\nCONFLICT DETECTED:")
    print(explanation)
    print(f"  MUS: {[f'{k}={v}' for k, v in mus]}")
    print(f"  MCS (preferred retraction): {[f'{k}={v}' for k, v in mcs]}")
    if not replacements:
        return None
    for idx, rep in enumerate(replacements, 1):
        print(f"  {idx}. Replace with {rep}")
    while True:
        raw = input(f"Select repair [1-{len(replacements)}, or 'q' to abort as incomplete]: ").strip()
        if raw.lower() in ("q", "quit", "exit"):
            return None
        if raw.isdigit() and 1 <= int(raw) <= len(replacements):
            return dict(replacements[int(raw) - 1])
        print("  Invalid selection.")


def render_conflict_explanation(conflict: Mapping[str, Any], pack: Mapping[str, Any] | None = None) -> str:
    """Pure deterministic template explanation for a conflict (zero LLM)."""
    rule_map = {str(r["id"]): r for r in ((pack or {}).get("localRules") or [])}
    lines: list[str] = []
    for rid in conflict.get("ruleIds") or []:
        rule = rule_map.get(str(rid))
        if rule:
            claims = ", ".join(rule.get("claims") or [])
            resolutions = ", ".join(rule.get("resolutions") or [])
            lines.append(f"Rule {rid} ({rule.get('class')}): {rule.get('summary', '')} [resolutions: {resolutions}; claims: {claims}]")
        else:
            lines.append(f"Rule {rid}")
    if conflict.get("chosenReplacement"):
        lines.append(f"Chosen repair replacement: {conflict['chosenReplacement']}")
    return "\n".join(lines)


def _cohort_load_bearing_vars(pack: Mapping[str, Any]) -> set[str]:
    lb: set[str] = set()
    for q in pack.get("questions") or []:
        if q.get("loadBearing"):
            lb.update(str(v) for v in (q.get("binds") or []))
    for r in pack.get("localRules") or []:
        if r.get("class") in ("infeasible", "ineligible"):
            lb.update(str(c["field"]) for c in (r.get("when") or []))
    return lb


def _resolve_option(question: Mapping[str, Any], answer: Any) -> dict[str, Any]:
    options = list(question.get("options") or [])
    if isinstance(answer, str):
        for opt in options:
            if opt["id"] == answer:
                return opt
    raise ValueError(f"answer {answer!r} is not a valid option id for {question['id']}")


def run_interrogation_session(
    *,
    pack: Mapping[str, Any],
    pack_sha256: str,
    preflight: Mapping[str, Any],
    estate_id: str = "est-00000001",
    cohort_id: str = "hp-00000001",
    stamp_id: str = "sub-00000001",
    cohort_users: int = 100,
    persona_ids: Sequence[str] = (),
    c11_snapshot: Mapping[str, Any] | None = None,
    confirmed_proposals: Sequence[Mapping[str, Any]] = (),
    answers: Mapping[str, Any] | None = None,
    subset_splits: Mapping[str, int] | None = None,
    ordering_mode: str = "active-info-gain",
    now_iso: str | None = None,
    interactive: bool = False,
    prompter: Callable[[Mapping[str, Any]], tuple[dict[str, Any], int | None]] | None = None,
    repair_prompter: Callable[[Sequence[tuple[str, Any]], Sequence[tuple[str, Any]], Sequence[Mapping[str, Any]], str], dict[str, Any] | None] | None = None,
    max_leaf_cohorts: int = 16,
    max_repair_iterations: int = 25,
    max_sat_per_call_ms: float = 2000.0,
    total_sat_budget_ms: float = 15000.0,
    accept_soft_tensions: bool = True,
    bundle_version: str = "v2",
    waivers: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Run one Mode A deterministic interrogation session and return bundle + local session state."""
    if not PSEUDONYM_RE.fullmatch(estate_id) or not estate_id.startswith("est-"):
        raise ValueError(f"invalid estate pseudonym {estate_id!r}")
    if not PSEUDONYM_RE.fullmatch(cohort_id) or not cohort_id.startswith("hp-"):
        raise ValueError(f"invalid cohort pseudonym {cohort_id!r}")
    if not PSEUDONYM_RE.fullmatch(stamp_id) or not stamp_id.startswith("sub-"):
        raise ValueError(f"invalid stamp pseudonym {stamp_id!r}")
    if bundle_version not in ("v1", "v2"):
        raise ValueError(f"unsupported bundle_version {bundle_version!r}")
    now_iso = now_iso or datetime.now(UTC).date().isoformat()

    salt_hex = secrets.token_hex(16)
    base_domains = build_domains_from_pack(pack)
    hard_constraints = build_local_constraints_from_pack(pack, include_soft=False)
    lb_vars = _cohort_load_bearing_vars(pack)
    questions = list(pack.get("questions") or [])
    local_rules = list(pack.get("localRules") or [])
    agg_rules = list(pack.get("aggregateRules") or [])
    snap = pack.get("retailRateSnapshot") or {}
    active_waivers = filter_active_waivers(waivers, now_iso)
    var_scope = {str(v): str(q.get("scope") or "hp") for q in questions for v in (q.get("binds") or [])}

    session_state: dict[str, Any] = {
        "schema": "avd-interrogation-session/v1",
        "recordedBootstrapPreflight": dict(preflight),
        "evidenceSaltHex": salt_hex,
        "estate": estate_id,
        "useCases": list(persona_ids),
        "cohortTree": [],
        "retiredAssignments": [],
        "resolvedConflicts": [],
        "softAcknowledgments": [],
        "loopCounters": {
            "repairCount": 0,
            "leafCohortCount": 0,
            "satElapsedMs": 0.0,
            "status": "incomplete",
        },
    }

    if not preflight.get("allowed"):
        exit_status = str(preflight.get("exitStatus") or "incomplete")
        session_state["loopCounters"]["status"] = exit_status
        bundle = build_interrogation_bundle(
            status=exit_status,
            rule_set_sha256=pack_sha256,
            cohorts=[],
            decisions=[],
            conflicts=[],
            blockers=[],
            cost_guard_outcome="unknown",
            active_waivers=active_waivers,
            bundle_version=bundle_version,
        )
        return {"bundle": bundle, "session": session_state}

    preload = preload_c11_facts(c11_snapshot) if c11_snapshot else None
    init_assignments, pinned_bg = _flatten_preload_to_assignments(preload, base_domains, cohort_id, stamp_id)
    apply_persona_priors(persona_ids, init_assignments, base_domains)

    # Strictly accept ONLY explicitly human-confirmed proposals (never unconfirmed llm-proposed)
    for prop in confirmed_proposals:
        if not isinstance(prop, Mapping):
            raise TypeError("invalid proposal entry")
        if "quoteSpan" in prop:
            raise ValueError("proposal quoteSpan must be stripped before entering interrogation session")
        is_v2_ok = prop.get("confirmed") is True and prop.get("source") in (SOURCE_LLM, SOURCE_HUMAN)
        is_v1_ok = (
            prop.get("selected") is True
            and prop.get("provenance") == PROV_CONFIRMED
            and prop.get("source", SOURCE_LLM) in (SOURCE_LLM, SOURCE_HUMAN)
        )
        if not (is_v2_ok or is_v1_ok):
            raise ValueError(
                "unconfirmed or invalid-source proposal rejected: proposals require confirmed=true (or selected=true and provenance='confirmed') with source in ('llm-proposed', 'human')"
            )
        vn = str(prop.get("var") or "")
        val = prop.get("value")
        if vn not in base_domains or vn in pinned_bg:
            continue
        if not any(_value_key(val) == _value_key(d) for d in base_domains[vn]):
            raise ValueError(f"proposal value {val!r} out of standard domain for {vn!r}")
        src = prop.get("source", SOURCE_LLM)
        if not isinstance(src, str) or src not in (SOURCE_LLM, SOURCE_HUMAN):
            raise ValueError(f"invalid proposal source {src!r}")
        _set_declared(init_assignments, vn, val, PROV_CONFIRMED, source=src, confirmed=True)

    # Pre-check immutable C11 facts
    budget = SatBudget(per_call_ms=max_sat_per_call_ms, total_budget_ms=total_sat_budget_ms)
    c11_status, _ = exists_completion(base_domains, hard_constraints, pinned_bg, {}, budget=budget)
    if c11_status != SAT:
        exit_status = "incomplete" if c11_status == SAT_UNKNOWN else "blocked"
        session_state["loopCounters"]["status"] = exit_status
        bundle = build_interrogation_bundle(
            status=exit_status,
            rule_set_sha256=pack_sha256,
            cohorts=[{"cohortId": cohort_id, "stampId": stamp_id, "exactUserCount": cohort_users, "outcome": "blocked" if exit_status == "blocked" else "unresolved"}],
            decisions=_assignments_to_scope_vectors(cohort_id, init_assignments, var_scope=var_scope, bundle_version=bundle_version),
            conflicts=[],
            blockers=[],
            cost_guard_outcome="unknown",
            active_waivers=active_waivers,
            bundle_version=bundle_version,
        )
        return {"bundle": bundle, "session": session_state}

    cohorts: list[dict[str, Any]] = [
        {
            "cohortId": cohort_id,
            "stampId": stamp_id,
            "exactUserCount": int(cohort_users),
            "assignments": init_assignments,
            "retired": [],
            "consumedBreaks": set(),
            "askedQuestions": set(),
            "outcome": "allowed",
            "splitFrom": None,
        }
    ]
    resolved_conflicts: list[dict[str, Any]] = []
    soft_acks: list[dict[str, Any]] = []
    cost_guard_outcome = "non-positive"
    cost_guard_used = False
    repair_count = 0
    overall_status: str | None = None

    def _run_gac(cohort: dict[str, Any]) -> dict[str, list[Any]]:
        cur_domains = {k: list(v) for k, v in base_domains.items()}
        for vn in cohort["assignments"]:
            val, tag = _resolve_slot(cohort["assignments"], vn)
            if tag in (PROV_OBSERVED, PROV_CONFIRMED, PROV_PRIOR, PROV_GAC) and val is not None and vn in cur_domains:
                cur_domains[vn] = [val]
        pruned, cited_by_var = prune_domains_gac(cur_domains, hard_constraints)
        if pruned is None:
            return cur_domains
        for vn, vals in pruned.items():
            if len(vals) == 1 and vn not in cohort["assignments"]:
                citing = list(cited_by_var.get(vn) or [])
                if not citing:
                    citing = sorted(c.rule_id for c in hard_constraints if vn in c.vars_used)
                _set_declared(cohort["assignments"], vn, vals[0], PROV_GAC, citing)
        return pruned

    def _ordered_user_assertions(cohort: dict[str, Any]) -> list[tuple[str, Any]]:
        priors: list[tuple[str, Any]] = []
        confirmed: list[tuple[str, Any]] = []
        for vn in sorted(cohort["assignments"]):
            val, tag = _resolve_slot(cohort["assignments"], vn)
            if val is None:
                continue
            if tag == PROV_PRIOR:
                priors.append((vn, val))
            elif tag == PROV_CONFIRMED:
                confirmed.append((vn, val))
        return priors + confirmed

    def _resolve_conflicts(cohort: dict[str, Any]) -> str | None:
        nonlocal repair_count
        while True:
            c_ordered = _ordered_user_assertions(cohort)
            st, _ = exists_completion(base_domains, hard_constraints, pinned_bg, dict(c_ordered), retired=cohort["retired"], budget=budget)
            if st == SAT:
                return None
            if st == SAT_UNKNOWN:
                return "incomplete"
            if repair_count >= max_repair_iterations:
                return "incomplete"
            mus_st, mus = quick_xplain(base_domains, hard_constraints, pinned_bg, c_ordered, retired=cohort["retired"], budget=budget)
            if mus_st == SAT_UNKNOWN:
                return "incomplete"
            mcs_st, mcs = fast_diag(base_domains, hard_constraints, pinned_bg, c_ordered, retired=cohort["retired"], budget=budget)
            if mcs_st == SAT_UNKNOWN:
                return "incomplete"
            if not mcs:
                return "blocked"
            mcs_keys = {k for k, _ in mcs}
            remaining_assertions = {k: v for k, v in c_ordered if k not in mcs_keys}
            retracted_vars = list(dict.fromkeys(k for k, _ in mcs))
            prospective_retired = list(cohort["retired"])
            for pair in mcs:
                if pair not in prospective_retired:
                    prospective_retired.append(pair)
            repl_st, replacements = propose_replacement_repairs(
                base_domains,
                hard_constraints,
                pinned_bg,
                remaining_assertions,
                retracted_vars,
                retired=prospective_retired,
                budget=budget,
            )
            if repl_st == SAT_UNKNOWN:
                return "incomplete"
            if not replacements:
                cohort["outcome"] = "blocked"
                return "blocked"
            mus_vars = {k for k, _ in mus}
            matched_rules = sorted(
                str(r["id"])
                for r in local_rules
                if r.get("class") in ("infeasible", "ineligible")
                and (mus_vars & {str(c["field"]) for c in (r.get("when") or [])})
            )
            if not matched_rules:
                matched_rules = sorted(str(c.rule_id) for c in hard_constraints if mus_vars & set(c.vars_used))
            conflict_preview = {
                "cohortId": cohort["cohortId"],
                "ruleIds": matched_rules or ["unspecified-rule"],
                "mus": [f"{k}={v}" for k, v in mus],
                "mcs": [f"{k}={v}" for k, v in mcs],
                "chosenReplacement": {},
            }
            if interactive:
                rp = repair_prompter or _default_repair_prompter
                chosen = rp(mus, mcs, replacements, render_conflict_explanation(conflict_preview, pack))
                if chosen is None:
                    return "incomplete"
            else:
                chosen = dict(replacements[0])
            for k, old_val in mcs:
                pair = (k, old_val)
                if pair not in cohort["retired"]:
                    cohort["retired"].append(pair)
                if pair not in session_state["retiredAssignments"]:
                    session_state["retiredAssignments"].append({"cohortId": cohort["cohortId"], "var": k, "value": old_val})
            for k, new_val in chosen.items():
                _set_declared(cohort["assignments"], k, new_val, PROV_CONFIRMED, matched_rules, source=SOURCE_HUMAN, confirmed=True)
            conflict_preview["chosenReplacement"] = chosen
            resolved_conflicts.append(conflict_preview)
            repair_count += 1

    ask_fn = prompter or _default_prompter
    idx = 0
    while idx < len(cohorts) and overall_status is None:
        cohort = cohorts[idx]
        while True:
            err_st = _resolve_conflicts(cohort)
            if err_st is not None:
                overall_status = err_st
                break
            cur_domains = _run_gac(cohort)
            remaining_questions = [q for q in questions if q["id"] not in cohort["askedQuestions"]]
            next_q = select_next_question(remaining_questions, cohort["assignments"], cur_domains, hard_constraints, ordering_mode=ordering_mode)
            if next_q is None:
                break
            cohort["askedQuestions"].add(next_q["id"])
            subset_users: int | None = None
            if interactive:
                try:
                    opt, subset_users = ask_fn(next_q)
                except KeyboardInterrupt:
                    overall_status = "incomplete"
                    break
            else:
                if answers is not None and next_q["id"] in answers:
                    opt = _resolve_option(next_q, answers[next_q["id"]])
                    if subset_splits and next_q["id"] in subset_splits:
                        subset_users = int(subset_splits[next_q["id"]])
                else:
                    # Non-interactive missing answer stays explicitly unknown/undecided (never silently defaulted)
                    meta_opt = next((o for o in next_q.get("options") or [] if o.get("epistemicMeta") in META_PROVENANCES), None)
                    if meta_opt is None:
                        break
                    opt = meta_opt
            meta = str(opt.get("epistemicMeta") or PROV_CONFIRMED)
            for vn, val in (opt.get("sets") or {}).items():
                if meta in META_PROVENANCES:
                    _set_declared(cohort["assignments"], str(vn), None, meta)
                else:
                    _set_declared(cohort["assignments"], str(vn), val, meta, source=SOURCE_HUMAN, confirmed=True)

            bp = next_q.get("breakProbe")
            if (
                opt.get("triggersBreakProbe")
                and isinstance(bp, Mapping)
                and bp.get("supportsSubsetSplit")
                and bp.get("predicateId") not in cohort["consumedBreaks"]
                and subset_users is not None
                and 0 < subset_users < cohort["exactUserCount"]
            ):
                if len(cohorts) >= max_leaf_cohorts:
                    overall_status = "incomplete"
                    break
                cohort["consumedBreaks"].add(bp["predicateId"])
                base_users = cohort["exactUserCount"] - subset_users
                existing_ids = {ch["cohortId"] for ch in cohorts}
                if preload and isinstance(preload.get("hostPools"), Mapping):
                    existing_ids.update(str(k) for k in preload["hostPools"])
                exc_idx = len(cohorts) + 1
                while f"hp-{exc_idx:08x}" in existing_ids:
                    exc_idx += 1
                exc_id = f"hp-{exc_idx:08x}"
                cohort["exactUserCount"] = base_users
                _set_declared(cohort["assignments"], "appMultiSessionCompat", "compatible", PROV_CONFIRMED, source=SOURCE_HUMAN, confirmed=True)
                ret_dicts = [
                    {"cohortId": cohort["cohortId"], "var": rk, "value": rv, "scope": var_scope.get(rk, "hp")}
                    for rk, rv in cohort["retired"]
                ]
                base_ret_d, exc_ret_d = inherit_retired_on_split(ret_dicts, cohort["cohortId"], exc_id)
                cohort["retired"] = [(d["var"], d["value"]) for d in base_ret_d]
                exc_assign = {k: json.loads(json.dumps(v)) for k, v in cohort["assignments"].items()}
                _set_declared(exc_assign, "poolType", "personal", PROV_CONFIRMED, source=SOURCE_HUMAN, confirmed=True)
                _set_declared(exc_assign, "appMultiSessionCompat", "incompatible", PROV_CONFIRMED, source=SOURCE_HUMAN, confirmed=True)
                cohorts.append({
                    "cohortId": exc_id,
                    "stampId": cohort["stampId"],
                    "exactUserCount": int(subset_users),
                    "assignments": exc_assign,
                    "retired": [(d["var"], d["value"]) for d in exc_ret_d],
                    "consumedBreaks": set(cohort["consumedBreaks"]),
                    "askedQuestions": set(cohort["askedQuestions"]),
                    "outcome": "conditional",
                    "splitFrom": cohort["cohortId"],
                })
                cg_out, _, _ = evaluate_cost_guard(
                    snap,
                    now_iso,
                    "pooled-to-personal",
                    max(2, math.ceil((base_users + subset_users) / 28)),
                    max(2, math.ceil(base_users / 28)),
                    subset_users,
                    "v1-premium",
                    base_users + subset_users,
                    [base_users, subset_users],
                )
                cost_guard_used = True
                if cg_out == "unknown":
                    cost_guard_outcome = "unknown"
                elif cg_out == "positive" and cost_guard_outcome != "unknown":
                    cost_guard_outcome = "positive"
        idx += 1

    # Joint estate aggregate check and soft-tension evaluation
    storage_by_stamp: dict[str, str] = {}
    if isinstance(c11_snapshot, Mapping):
        for sub in c11_snapshot.get("subscriptions") or []:
            if isinstance(sub, Mapping) and sub.get("id"):
                for sa in sub.get("storageAccounts") or []:
                    if isinstance(sa, Mapping) and sa.get("id") and PSEUDONYM_RE.fullmatch(str(sa["id"])):
                        storage_by_stamp[str(sub["id"])] = str(sa["id"])
                        break
    agg_records: list[dict[str, Any]] = []
    for ch in cohorts:
        media, _ = _resolve_slot(ch["assignments"], "mediaTier")
        host_est = max(2, math.ceil(ch["exactUserCount"] / 28))
        agg_records.append({
            "cohortId": ch["cohortId"],
            "poolId": ch["cohortId"],
            "stampId": ch["stampId"],
            "storageAccountId": ch.get("storageAccountId") or storage_by_stamp.get(ch["stampId"]) or "st-00000001",
            "estimatedHosts": host_est,
            "estimatedSessions": ch["exactUserCount"],
            "estimatedUsers": ch["exactUserCount"],
            "mediaTier": media or "ssd",
        })
    for arule in agg_rules:
        out = evaluate_aggregate_rule(arule, agg_records)
        if out in ("blocked", "conditional"):
            soft_acks.append({"ruleId": arule["id"], "outcome": out, "acknowledged": accept_soft_tensions})
            if out == "blocked":
                overall_status = overall_status or "blocked"
            else:
                for ch in cohorts:
                    if ch["outcome"] == "allowed":
                        ch["outcome"] = "conditional"

    all_decisions: list[dict[str, Any]] = []
    all_blockers: list[dict[str, Any]] = []
    for ch in cohorts:
        all_decisions.extend(
            _assignments_to_scope_vectors(
                ch["cohortId"],
                ch["assignments"],
                var_scope=var_scope,
                bundle_version=bundle_version,
            )
        )
        for vn in sorted(ch["assignments"]):
            _, tag = _resolve_slot(ch["assignments"], vn)
            if tag in META_PROVENANCES and vn in lb_vars:
                citing = sorted(str(c.rule_id) for c in hard_constraints if vn in c.vars_used)
                all_blockers.append({
                    "cohortId": ch["cohortId"],
                    "field": f"{_scope_prefix_for_var(vn, var_scope)}.{vn}",
                    "epistemicState": tag,
                    "citedRules": citing,
                })
                if ch["outcome"] == "allowed":
                    ch["outcome"] = "unresolved"
        for rule in local_rules:
            if rule.get("class") == "tension":
                res = eval_local_rule_k3(rule, ch["assignments"])
                if res == K_TRUE:
                    soft_acks.append({"cohortId": ch["cohortId"], "ruleId": rule["id"], "outcome": "conditional", "acknowledged": accept_soft_tensions})
                    if ch["outcome"] == "allowed":
                        ch["outcome"] = "conditional"

    if overall_status is None:
        overall_status = "aligned-with-blockers" if all_blockers else "aligned"
    if not cost_guard_used:
        cost_guard_outcome = "non-positive"

    session_state["cohortTree"] = [
        {
            "cohortId": ch["cohortId"],
            "stampId": ch["stampId"],
            "exactUserCount": ch["exactUserCount"],
            "splitFrom": ch["splitFrom"],
            "outcome": ch["outcome"],
            "assignments": ch["assignments"],
        }
        for ch in cohorts
    ]
    session_state["resolvedConflicts"] = resolved_conflicts
    session_state["softAcknowledgments"] = soft_acks
    session_state["loopCounters"] = {
        "repairCount": repair_count,
        "leafCohortCount": len(cohorts),
        "satElapsedMs": round(budget.total_elapsed_ms, 2),
        "status": overall_status,
    }

    bundle = build_interrogation_bundle(
        status=overall_status,
        rule_set_sha256=pack_sha256,
        cohorts=cohorts,
        decisions=all_decisions,
        conflicts=resolved_conflicts,
        blockers=all_blockers,
        cost_guard_outcome=cost_guard_outcome,
        active_waivers=active_waivers,
        bundle_version=bundle_version,
    )
    return {"bundle": bundle, "session": session_state}


def _normalize_decision_for_bundle(dec: Mapping[str, Any], bundle_version: str) -> dict[str, Any]:
    out = dict(dec)
    if bundle_version == "v2":
        if "source" in out and "confirmed" in out:
            out.pop("provenance", None)
        else:
            prov = str(out.pop("provenance", PROV_CONFIRMED))
            if prov in META_PROVENANCES:
                raise ValueError(f"decision {out.get('field')!r} with epistemic state {prov!r} belongs in blockers[], not decisions[]")
            if prov == PROV_OBSERVED:
                out["source"], out["confirmed"] = SOURCE_OBSERVED, True
            elif prov == PROV_GAC:
                out["source"], out["confirmed"] = SOURCE_GAC, True
            elif prov == PROV_PRIOR:
                out["source"], out["confirmed"] = SOURCE_PRIOR, False
            elif prov == PROV_LLM:
                raise ValueError("unconfirmed llm-proposed decision cannot be exported")
            else:
                out["source"], out["confirmed"] = SOURCE_HUMAN, True
        if out["source"] not in VALID_DECISION_SOURCES:
            raise ValueError(f"invalid decision source {out['source']!r}")
        if out["source"] in (SOURCE_OBSERVED, SOURCE_GAC, SOURCE_LLM) and out["confirmed"] is not True:
            raise ValueError(f"decision source {out['source']!r} requires confirmed=true")
        return {
            "cohortId": out["cohortId"],
            "field": out["field"],
            "value": out["value"],
            "source": out["source"],
            "confirmed": bool(out["confirmed"]),
            "citedRules": list(out.get("citedRules") or []),
        }
    # v1 shape
    if "provenance" not in out and "source" in out:
        src = str(out.pop("source"))
        conf = bool(out.pop("confirmed", False))
        if src == SOURCE_OBSERVED:
            prov = PROV_OBSERVED
        elif src == SOURCE_GAC:
            prov = PROV_GAC
        elif src == SOURCE_PRIOR:
            prov = PROV_CONFIRMED if conf else PROV_PRIOR
        else:
            prov = PROV_CONFIRMED
        out["provenance"] = prov
    else:
        out.pop("source", None)
        out.pop("confirmed", None)
    return {
        "cohortId": out["cohortId"],
        "field": out["field"],
        "value": out["value"],
        "provenance": out["provenance"],
        "citedRules": list(out.get("citedRules") or []),
    }


def build_interrogation_bundle(
    *,
    status: str,
    rule_set_sha256: str,
    cohorts: Sequence[Mapping[str, Any]],
    decisions: Sequence[Mapping[str, Any]],
    conflicts: Sequence[Mapping[str, Any]],
    blockers: Sequence[Mapping[str, Any]],
    cost_guard_outcome: str = "unknown",
    active_waivers: Sequence[Mapping[str, Any]] = (),
    bundle_version: str = "v2",
) -> dict[str, Any]:
    """Build a redacted, small-cohort-suppressed avd-interrogation-bundle/v2 (default) or v1 dict."""
    if bundle_version not in ("v1", "v2"):
        raise ValueError(f"unsupported bundle_version {bundle_version!r}")

    suppressed = 0
    exported_cohorts: list[dict[str, Any]] = []
    visible_ids: set[str] = set()
    for ch in cohorts:
        band = sample_band_or_suppress(int(ch["exactUserCount"])) if "exactUserCount" in ch else ch.get("sampleBand")
        if band not in EXPORT_ALLOWED_BANDS:
            suppressed += 1
            continue
        cid = str(ch["cohortId"])
        visible_ids.add(cid)
        exported_cohorts.append({
            "cohortId": cid,
            "stampId": str(ch["stampId"]),
            "sampleBand": band,
            "outcome": str(ch.get("outcome") or "allowed"),
        })

    has_suppressed = suppressed > 0
    if bundle_version == "v1" and has_suppressed:
        raise ValueError("Refusing lossy avd-interrogation-bundle/v1 emission when hasSuppressedSmallCohorts is true")

    # Complementary single-remaining-cell suppression: if any <10 cohort was suppressed
    # and only 1 visible (>=10) cohort remains, suppress that remaining cell as well.
    if has_suppressed and len(exported_cohorts) == 1:
        exported_cohorts = []
        visible_ids = set()

    filtered_decisions = [dict(d) for d in decisions if str(d.get("cohortId")) in visible_ids]
    filtered_conflicts = [dict(c) for c in conflicts if str(c.get("cohortId")) in visible_ids]
    filtered_blockers = [dict(b) for b in blockers if str(b.get("cohortId")) in visible_ids]

    visible_stamp_ids = {ch["stampId"] for ch in exported_cohorts}
    if not visible_ids:
        visible_waivers: list[Mapping[str, Any]] = []
    else:
        visible_waivers = [
            w
            for w in active_waivers
            if (
                str(w.get("scopeId") or "").startswith("est-")
                or (str(w.get("scopeId") or "").startswith("sub-") and str(w.get("scopeId")) in visible_stamp_ids)
                or (str(w.get("scopeId") or "").startswith("hp-") and str(w.get("scopeId")) in visible_ids)
            )
        ]

    normalized_decisions = [_normalize_decision_for_bundle(d, bundle_version) for d in filtered_decisions]
    prefixed_sha = rule_set_sha256 if rule_set_sha256.startswith("sha256:") else f"sha256:{rule_set_sha256}"

    if bundle_version == "v1":
        for ch in exported_cohorts:
            if not STRICT_V1_SCOPE_RE.fullmatch(ch["cohortId"]):
                raise ValueError(f"Refusing lossy v1 bundle: cohortId {ch['cohortId']!r} is incompatible with 8-hex scopeId")
            if not STRICT_V1_SCOPE_RE.fullmatch(ch["stampId"]):
                raise ValueError(f"Refusing lossy v1 bundle: stampId {ch['stampId']!r} is incompatible with 8-hex scopeId")
        for col_name, items in (
            ("decisions", normalized_decisions),
            ("conflicts", filtered_conflicts),
            ("blockers", filtered_blockers),
        ):
            for item in items:
                cid = str(item.get("cohortId") or "")
                if not STRICT_V1_SCOPE_RE.fullmatch(cid):
                    raise ValueError(
                        f"Refusing lossy v1 bundle: {col_name}[].cohortId {cid!r} is incompatible with 8-hex scopeId"
                    )
        bundle: dict[str, Any] = {
            "schema": "avd-interrogation-bundle/v1",
            "status": status,
            "ruleSetSha256": prefixed_sha,
            "trackFingerprint": compute_track_fingerprint(normalized_decisions, visible_waivers),
            "suppressedSmallCohortCount": 0,
            "cohorts": exported_cohorts,
            "decisions": normalized_decisions,
            "conflicts": filtered_conflicts,
            "blockers": filtered_blockers,
            "costGuardOutcome": cost_guard_outcome,
        }
    else:
        bundle = {
            "schema": "avd-interrogation-bundle/v2",
            "status": status,
            "ruleSetSha256": prefixed_sha,
            "designFingerprint": compute_design_fingerprint(normalized_decisions, visible_waivers),
            "hasSuppressedSmallCohorts": has_suppressed,
            "cohorts": exported_cohorts,
            "decisions": normalized_decisions,
            "conflicts": filtered_conflicts,
            "blockers": filtered_blockers,
            "costGuardOutcome": cost_guard_outcome,
        }
    issues = lint_export_redaction(bundle)
    if issues:
        raise ValueError("export redaction failed: " + "; ".join(issues))
    return bundle


def build_intake_from_bundle(
    bundle: Mapping[str, Any],
    *,
    estate: str,
    answered_on: str,
    version: str = "v2",
    allow_lossy_v1: bool = False,
    residency_required: bool = False,
    residency_regions: Sequence[str] = (),
    preferred_regions: Sequence[str] = (),
    existing_hub: str = "none",
    working_hours: Mapping[str, Any] | None = None,
    use_cases: Sequence[str] = (),
    identity_constraints: str = "undecided",
    cloud: str = "",
    waivers: Sequence[Mapping[str, Any]] = (),
    control_substitutes: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Convert a redacted interrogation bundle (v1 or v2) into C19 avd-intake/v2 (default) or avd-intake/v1."""
    issues = lint_export_redaction(bundle)
    if issues:
        raise ValueError("bundle rejected by redaction check: " + "; ".join(issues))
    if version not in ("v1", "v2"):
        raise ValueError(f"unsupported intake version {version!r}")

    bundle_schema = str(bundle.get("schema") or "")
    if bundle_schema not in ("avd-interrogation-bundle/v1", "avd-interrogation-bundle/v2"):
        raise ValueError(f"unsupported bundle schema {bundle_schema!r}")

    has_suppressed = (
        bool(bundle.get("hasSuppressedSmallCohorts"))
        if bundle_schema == "avd-interrogation-bundle/v2"
        else int(bundle.get("suppressedSmallCohortCount") or 0) > 0
    )

    if bundle_schema == "avd-interrogation-bundle/v2":
        for d in bundle.get("decisions") or []:
            if d.get("source") == SOURCE_LLM and d.get("confirmed") is not True:
                raise ValueError("bundle contains unconfirmed llm-proposed decision")

    if version == "v1":
        if has_suppressed:
            raise ValueError("Refusing lossy avd-intake/v1 conversion when hasSuppressedSmallCohorts is true")
        if not STRICT_V1_ESTATE_RE.fullmatch(estate):
            raise ValueError(f"Refusing lossy v1 conversion: estate {estate!r} is incompatible with avd-intake/v1 8-hex estateId")
        for col_name in ("cohorts", "decisions", "conflicts", "blockers"):
            for item in bundle.get(col_name) or []:
                cid = str(item.get("cohortId") or "")
                if cid and not STRICT_V1_SCOPE_RE.fullmatch(cid):
                    raise ValueError(
                        f"Refusing lossy v1 conversion: cohortId {cid!r} is incompatible with avd-intake/v1 8-hex scopeId"
                    )
        if not allow_lossy_v1 and (bundle_schema == "avd-interrogation-bundle/v2" or use_cases or control_substitutes):
            raise ValueError("Refusing lossy v2 -> v1 conversion without allow_lossy_v1=True (--allow-lossy-v1)")

    cohorts_list = list(bundle.get("cohorts") or [])
    stamp_by_cohort: dict[str, str] = {}
    distinct_stamps: list[str] = []
    for ch in cohorts_list:
        if isinstance(ch, Mapping) and ch.get("cohortId") and ch.get("stampId"):
            cid_s = str(ch["cohortId"])
            sid_s = str(ch["stampId"])
            stamp_by_cohort[cid_s] = sid_s
            if sid_s not in distinct_stamps:
                distinct_stamps.append(sid_s)

    scope_decls: dict[str, dict[str, Any]] = {}
    top: dict[str, Any] = {}
    host_agents: list[str] = []
    valid_scope_set = set(VALID_SCOPE_FIELDS)
    scope_re = STRICT_V1_SCOPE_RE if version == "v1" else re.compile(r"^(est|sub|hp)-[0-9a-z]{4,12}\Z")

    for d in bundle.get("decisions") or []:
        val = d.get("value")
        if val is None:
            continue
        field_str = str(d.get("field") or "")
        parts = field_str.split(".")
        prefix = parts[0] if len(parts) > 1 else "hp"
        leaf = parts[-1]
        cid = str(d.get("cohortId") or "")
        if leaf == "identityLane" and val in VALID_IDENTITY_LANES:
            identity_constraints = str(val)
            continue
        if leaf == "cloud" and val in ("commercial", "usgov"):
            cloud = str(val)
            continue
        if leaf == "hostAgent" and val and str(val) not in host_agents:
            host_agents.append(str(val))
            continue
        if leaf in valid_scope_set:
            if prefix == "est":
                target_scope_id = estate
                if not (target_scope_id.startswith("est-") and scope_re.fullmatch(target_scope_id)):
                    continue
            elif prefix == "sub":
                if cid in stamp_by_cohort:
                    target_scope_id = stamp_by_cohort[cid]
                elif cid.startswith("sub-") and scope_re.fullmatch(cid):
                    target_scope_id = cid
                elif len(distinct_stamps) == 1:
                    target_scope_id = distinct_stamps[0]
                else:
                    continue
                if not (target_scope_id.startswith("sub-") and scope_re.fullmatch(target_scope_id)):
                    continue
            elif prefix == "hp":
                target_scope_id = cid
                if not (target_scope_id.startswith("hp-") and scope_re.fullmatch(target_scope_id)):
                    continue
            else:
                continue
            scope_decls.setdefault(target_scope_id, {"scopeId": target_scope_id})[leaf] = val
            top.setdefault(leaf, val)

    wh = dict(working_hours) if working_hours else {
        "start": "08:00",
        "end": "17:00",
        "days": ["Mon", "Tue", "Wed", "Thu", "Fri"],
        "timeZone": "UTC",
    }
    intake: dict[str, Any] = {
        "schema": "avd-intake/v2" if version == "v2" else "avd-intake/v1",
        "estate": estate,
        "answeredOn": answered_on,
        "residency": {
            "required": bool(residency_required),
            "regions": list(residency_regions) if residency_required else [],
        },
        "preferredRegions": list(preferred_regions),
        "existingHub": existing_hub,
        "identityConstraints": identity_constraints,
        "workingHours": wh,
    }
    if cloud in ("commercial", "usgov"):
        intake["cloud"] = cloud
    for k in VALID_SCOPE_FIELDS:
        if k in top:
            intake[k] = top[k]
    if host_agents:
        intake["hostAgents"] = host_agents
    if scope_decls:
        intake["scopeDeclarations"] = list(scope_decls.values())
    if waivers:
        if has_suppressed:
            vis_cohorts = {str(ch.get("cohortId") or "") for ch in cohorts_list}
            vis_stamps = {str(ch.get("stampId") or "") for ch in cohorts_list}
            if not vis_cohorts:
                filtered_waivers = []
            else:
                filtered_waivers = [
                    dict(w)
                    for w in waivers
                    if (
                        str(w.get("scopeId") or "").startswith("est-")
                        or (str(w.get("scopeId") or "").startswith("sub-") and str(w.get("scopeId")) in vis_stamps)
                        or (str(w.get("scopeId") or "").startswith("hp-") and str(w.get("scopeId")) in vis_cohorts)
                    )
                ]
            if filtered_waivers:
                intake["waivers"] = filtered_waivers
        else:
            intake["waivers"] = [dict(w) for w in waivers]
    if version == "v2":
        if use_cases:
            intake["useCases"] = list(dict.fromkeys(use_cases))
        if cohorts_list:
            intake["sampleBand"] = str(cohorts_list[0]["sampleBand"])
        intake["hasSuppressedSmallCohorts"] = has_suppressed
        if control_substitutes:
            intake["controlSubstitutes"] = [dict(cs) for cs in control_substitutes]
        design_fp = bundle.get("designFingerprint")
        if isinstance(design_fp, str) and SHA256_PREFIXED_RE.fullmatch(design_fp):
            intake["interrogation"] = {
                "ruleSetSha256": str(bundle["ruleSetSha256"]),
                "designFingerprint": design_fp,
                "status": str(bundle["status"]),
                "costGuardOutcome": str(bundle["costGuardOutcome"]),
            }
    out_issues = lint_export_redaction(intake)
    if out_issues:
        raise ValueError("intake export redaction failed: " + "; ".join(out_issues))
    return intake


def render_decision_register_markdown(
    bundle: Mapping[str, Any],
    pack: Mapping[str, Any] | None = None,
) -> str:
    """Render deterministic Markdown Decision Register, Conflict Log, and Blocker Register."""
    is_v2 = bundle.get("schema") == "avd-interrogation-bundle/v2"
    fp_label = "Design fingerprint" if is_v2 else "Track fingerprint"
    fp_val = bundle.get("designFingerprint") if is_v2 else bundle.get("trackFingerprint")
    sup_val = bundle.get("hasSuppressedSmallCohorts") if is_v2 else bundle.get("suppressedSmallCohortCount")
    lines = [
        "# Deterministic Design Interrogation Decision Register",
        "",
        f"- Schema: {bundle['schema']}",
        f"- Status: {bundle['status']}",
        f"- Rule set: {bundle['ruleSetSha256']}",
        f"- {fp_label}: {fp_val}",
        f"- Cost guard outcome: {bundle['costGuardOutcome']}",
        f"- Suppressed small cohorts (<10 users): {sup_val}",
        "",
        "## Cohorts",
        "",
    ]
    cohorts = list(bundle.get("cohorts") or [])
    if not cohorts:
        lines.append("- None exported.")
    else:
        for ch in cohorts:
            lines.append(f"- {ch['cohortId']} (stamp {ch['stampId']}): band {ch['sampleBand']}, outcome {ch['outcome']}")

    lines.extend(["", "## Decisions", ""])
    decisions = list(bundle.get("decisions") or [])
    if not decisions:
        lines.append("- None.")
    else:
        for d in decisions:
            cited = ", ".join(d.get("citedRules") or [])
            suffix = f" [rules: {cited}]" if cited else ""
            if "source" in d:
                prov_str = f"{d['source']}, confirmed={str(bool(d.get('confirmed'))).lower()}"
            else:
                prov_str = str(d.get("provenance"))
            lines.append(f"- {d['cohortId']} / {d['field']}: {d['value']} ({prov_str}){suffix}")

    lines.extend(["", "## Discovery Blockers", ""])
    blockers = list(bundle.get("blockers") or [])
    if not blockers:
        lines.append("- None.")
    else:
        for b in blockers:
            cited = ", ".join(b.get("citedRules") or [])
            suffix = f" [rules: {cited}]" if cited else ""
            lines.append(f"- {b['cohortId']} / {b['field']}: {b['epistemicState']}{suffix}")

    lines.extend(["", "## Conflicts", ""])
    conflicts = list(bundle.get("conflicts") or [])
    if not conflicts:
        lines.append("- None.")
    else:
        for c in conflicts:
            lines.append(f"- {c['cohortId']}: MUS [{', '.join(c.get('mus') or [])}] -> MCS [{', '.join(c.get('mcs') or [])}]")
            exp = render_conflict_explanation(c, pack)
            for eline in exp.splitlines():
                lines.append(f"  - {eline}")

    lines.extend(["", "Personal project, not for production, as is; not affiliated with the author's employer or Microsoft."])
    return "\n".join(lines) + "\n"


def _build_cli_parser() -> argparse.ArgumentParser:
    root = Path(__file__).resolve().parent.parent
    p = argparse.ArgumentParser(description="Zero-LLM deterministic AVD design interrogation CLI (ADR 0062).")
    p.add_argument("--pack", type=Path, default=root / "interrogation-pack.json")
    p.add_argument("--pack-sha256", type=Path, default=root / "interrogation-pack.sha256")
    p.add_argument("--cloud", choices=["commercial", "usgov", "air-gapped", "secret"], required=True)
    p.add_argument(
        "--isolation",
        choices=["standard", "regulated-itar-cui", "sovereign-usgov", "cleanroom", "sovereign-enclave"],
        required=True,
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", default=True)
    mode.add_argument("--online", action="store_false", dest="offline")
    p.add_argument("--c11-snapshot", type=Path, default=None)
    p.add_argument("--estate", default="est-00000001")
    p.add_argument("--cohort-id", default="hp-00000001")
    p.add_argument("--stamp-id", default="sub-00000001")
    p.add_argument("--cohort-users", type=int, default=100)
    p.add_argument("--persona", action="append", default=[])
    p.add_argument("--ordering", choices=["active-info-gain", "active-mrv"], default="active-info-gain")
    p.add_argument("--answers", type=Path, default=None)
    p.add_argument("--confirmed-proposals", type=Path, default=None)
    p.add_argument("--waivers", type=Path, default=None)
    p.add_argument("--bundle-version", choices=["v2", "v1"], default="v2")
    p.add_argument("--intake-version", choices=["v2", "v1"], default="v2")
    p.add_argument("--allow-lossy-v1", action="store_true")
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--session-out", type=Path, default=None)
    p.add_argument("--now", default=datetime.now(UTC).date().isoformat())
    p.add_argument("--non-interactive", action="store_true")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli_parser().parse_args(argv)
    preflight = evaluate_preflight(args.cloud, args.isolation, args.offline)
    pack, pack_sha = verify_and_load_pack(args.pack, args.pack_sha256)

    c11_doc = json.loads(args.c11_snapshot.read_text(encoding="utf-8")) if args.c11_snapshot else None
    answers_doc: dict[str, Any] | None = None
    subset_splits: dict[str, int] | None = None
    if args.answers:
        raw_ans = json.loads(args.answers.read_text(encoding="utf-8"))
        if isinstance(raw_ans, Mapping) and "answers" in raw_ans:
            answers_doc = dict(raw_ans["answers"])
            subset_splits = {k: int(v) for k, v in (raw_ans.get("subsetSplits") or {}).items()}
        elif isinstance(raw_ans, Mapping):
            answers_doc = dict(raw_ans)
    confirmed_props: list[Mapping[str, Any]] = []
    if args.confirmed_proposals:
        cp_doc = json.loads(args.confirmed_proposals.read_text(encoding="utf-8"))
        confirmed_props = list(cp_doc.get("proposals") or []) if isinstance(cp_doc, Mapping) else list(cp_doc)
    waivers_doc: list[Mapping[str, Any]] = []
    if args.waivers:
        raw_w = json.loads(args.waivers.read_text(encoding="utf-8"))
        if isinstance(raw_w, Mapping) and "waivers" in raw_w:
            waivers_doc = list(raw_w.get("waivers") or [])
        elif isinstance(raw_w, list):
            waivers_doc = list(raw_w)
        else:
            raise ValueError("--waivers JSON must be a list or an object with a 'waivers' array")
    redacted_waivers = [
        {k: v for k, v in w.items() if k not in ("approverRole", "approvedOn")}
        for w in waivers_doc
        if isinstance(w, Mapping)
    ]

    result = run_interrogation_session(
        pack=pack,
        pack_sha256=pack_sha,
        preflight=preflight,
        estate_id=args.estate,
        cohort_id=args.cohort_id,
        stamp_id=args.stamp_id,
        cohort_users=args.cohort_users,
        persona_ids=args.persona,
        c11_snapshot=c11_doc,
        confirmed_proposals=confirmed_props,
        answers=answers_doc,
        subset_splits=subset_splits,
        ordering_mode=args.ordering,
        now_iso=args.now,
        interactive=(not args.non_interactive and args.answers is None),
        bundle_version=args.bundle_version,
        waivers=waivers_doc,
    )
    bundle = result["bundle"]
    intake = build_intake_from_bundle(
        bundle,
        estate=args.estate,
        answered_on=args.now,
        version=args.intake_version,
        allow_lossy_v1=args.allow_lossy_v1,
        use_cases=args.persona,
        cloud=args.cloud if args.cloud in ("commercial", "usgov") else "",
        waivers=redacted_waivers,
    )
    md = render_decision_register_markdown(bundle, pack)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "interrogation-bundle.json").write_text(jcs_dumps(bundle) + "\n", encoding="utf-8")
    (args.out_dir / "intake.json").write_text(json.dumps(intake, indent=2) + "\n", encoding="utf-8")
    (args.out_dir / "decision-register.md").write_text(md, encoding="utf-8")
    if args.session_out is not None:
        args.session_out.parent.mkdir(parents=True, exist_ok=True)
        args.session_out.write_text(json.dumps(result["session"], indent=2) + "\n", encoding="utf-8")
    print(f"RESULT {bundle['status']} bundle={args.out_dir / 'interrogation-bundle.json'} intake={args.intake_version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
