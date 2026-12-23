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

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
from __future__ import annotations

import hashlib
import itertools
import math
import re
import time
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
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

# Epistemic provenance tags
PROV_OBSERVED = "observed-c11"
PROV_CONFIRMED = "confirmed"
PROV_PRIOR = "prior"
PROV_GAC = "gac-deduced"
PROV_LLM = "llm-proposed"
PROV_UNKNOWN = "unknown"
PROV_UNDECIDED = "undecided"
META_PROVENANCES = {PROV_UNKNOWN, PROV_UNDECIDED}

# Pseudonym and redaction patterns (disclosure-risk reduction, not a zero-PII proof)
PSEUDONYM_RE = re.compile(r"^(est|sub|hp|st)-[0-9a-z]{4,12}$")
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
    if val.is_integer() and abs(val) < 1e21:
        iv = int(val)
        if abs(iv) <= MAX_SAFE_INT:
            return str(iv)
        # Fallback to shortest repr matching ECMAScript for 2^53 <= |val| < 1e21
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


def compute_track_fingerprint(resolved_scope_vectors: Sequence[Any], active_waivers: Sequence[Any]) -> str:
    """Deterministic SHA-256 over JCS-canonicalized scope vectors and active waivers."""
    vec_sorted = sorted(resolved_scope_vectors, key=jcs_dumps)
    waiv_sorted = sorted(active_waivers, key=jcs_dumps)
    return sha256_jcs({"activeWaivers": waiv_sorted, "resolvedScopeVectors": vec_sorted})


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
                    and not PSEUDONYM_RE.match(v)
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
