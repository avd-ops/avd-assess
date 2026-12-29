#!/usr/bin/env python3
"""Offline, pure-stdlib mathematical verification tool for avd-assess (Phase 2 / v2).

Implements canonical M1-M5 formulas and predicate checks from docs/math-spec.md with zero
third-party dependencies and zero network access:
  python3 tools/verify_math.py --self-test [--vectors tests/fixtures/math/golden-vectors.json]
  python3 tools/verify_math.py --corpus benchmarks/corpus.json --evidence evidence/ [--predicates predicates.json]

Exit codes:
  0: pass
  2: pass with descriptive-only / pilot / SKU feasibility warnings
  1: arithmetic, invariant, pairing, predicate, maturity, or resource-bound failure

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import hashlib
import json
import math
import statistics
import sys
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS = ROOT / "tests" / "fixtures" / "math" / "golden-vectors.json"
DEFAULT_PREDICATES = ROOT / "predicates.json"
LIFECYCLE_KEYS = ("tornDownClean", "residualMetersZero", "goBatchApproved", "tPlus3Reconciled")
INTEGRITY_KEYS = ("dailyCapTruncated", "ingestionFlushComplete", "allLogsUsed")
MAX_EVIDENCE_FILES = 1000
MAX_EVIDENCE_BYTES = 256 * 1024
MAX_EXACT_PAIRS = 12
MAX_JSON_DEPTH = 8
QUANTILE_ORDER = ("min", "p10", "p25", "p50", "p75", "p90", "p95", "p99", "max")
UNIT_DECIMALS = {
    "ms": 1,
    "iops": 0,
    "mib": 0,
    "s": 2,
    "percent": 2,
    "ratio": 2,
    "users-per-vcpu": 2,
    "minutes": 2,
    "bool": 0,
}
MIN_MULTISESSION_VCPU = 4


def unit_tolerance(unit):
    dec = UNIT_DECIMALS.get(unit, 2)
    return 10.0 ** (-dec)


def round_for_unit(val, unit):
    if val is None:
        return None
    dec = UNIT_DECIMALS.get(unit, 2)
    r = round(float(val), dec)
    return int(r) if dec == 0 and r.is_integer() else r


def quantile_hf7(sorted_vals, q_num):
    """Hyndman-Fan Type 7 quantile with exact integer short-circuit (avoids 0 * +inf = NaN)."""
    if not sorted_vals:
        raise ValueError("empty sample")
    if not isinstance(q_num, int) or q_num < 0 or q_num > 100:
        raise ValueError(f"q_num must be integer in 0..100, got {q_num!r}")
    n = len(sorted_vals)
    h_num = (n - 1) * q_num
    k = h_num // 100
    r = h_num % 100
    if r == 0:
        return sorted_vals[k]
    lo = sorted_vals[k]
    hi = sorted_vals[k + 1]
    if not (math.isfinite(lo) and math.isfinite(hi)):
        raise ValueError("quantile touches non-finite censored value")
    return lo + (r / 100.0) * (hi - lo)


def iqr_hf7(vals):
    """Interquartile range under Hyndman-Fan Type 7 (Q7(75) - Q7(25))."""
    if not vals:
        return None
    if len(vals) == 1:
        return 0.0
    s = sorted(vals)
    return quantile_hf7(s, 75) - quantile_hf7(s, 25)


def popoviciu_sample_sd_bound(data_range, n):
    """Exact parity-tight upper bound for Bessel-corrected sample SD (n >= 2)."""
    if n < 2:
        raise ValueError("Popoviciu sample SD bound requires n >= 2")
    if data_range < 0:
        raise ValueError("range must be non-negative")
    factor = math.sqrt(n / (n - 1)) if n % 2 == 0 else math.sqrt((n + 1) / n)
    return (data_range / 2.0) * factor


def is_quantile_identifiable(n, m_censored, q_num):
    """Exact integer right-censoring identifiability check under exact-hf7."""
    if n < 1 or m_censored < 0 or m_censored > n:
        raise ValueError("invalid n or m_censored")
    if not isinstance(q_num, int) or q_num < 0 or q_num > 100:
        raise ValueError(f"q_num must be integer in 0..100, got {q_num!r}")
    highest_idx = ((n - 1) * q_num + 99) // 100
    return highest_idx < (n - m_censored)


def check_distribution_invariants(dist, unit=None, raw=False):
    """Check M1.3 algebraic distribution invariants; returns list of error strings."""
    errors = []
    tau = 0.0 if raw else unit_tolerance(unit)
    present = [(q, dist[q]) for q in QUANTILE_ORDER if q in dist]
    for i in range(len(present) - 1):
        q1, v1 = present[i]
        q2, v2 = present[i + 1]
        if v1 > v2:
            errors.append(f"non-monotonic quantiles ({q1}={v1} > {q2}={v2})")
            break
    if "p25" in dist and "p75" in dist and "iqr" in dist:
        expected_iqr = dist["p75"] - dist["p25"]
        if abs(dist["iqr"] - expected_iqr) > max(tau, 1e-2):
            errors.append(f"iqr ({dist['iqr']}) does not match p75 - p25 ({expected_iqr:.4g})")
    if "ci95" in dist and dist["ci95"]["low"] > dist["ci95"]["high"]:
        errors.append(f"ci95.low ({dist['ci95']['low']}) > ci95.high ({dist['ci95']['high']})")
    if "mean" in dist:
        if "min" in dist and dist["mean"] + tau < dist["min"]:
            errors.append(f"mean ({dist['mean']}) < min ({dist['min']})")
        if "max" in dist and dist["mean"] - tau > dist["max"]:
            errors.append(f"mean ({dist['mean']}) > max ({dist['max']})")
    if "min" in dist and "max" in dist and "stddev" in dist:
        sd = dist["stddev"]
        if dist["min"] == dist["max"]:
            if raw and sd != 0:
                errors.append(f"min == max requires stddev == 0 on raw input, got {sd}")
            elif not raw and sd > tau + 1e-12:
                errors.append(f"min == max requires stddev <= {tau} on rounded input, got {sd}")
        elif isinstance(dist.get("n"), int) and dist["n"] >= 2:
            bound = popoviciu_sample_sd_bound(dist["max"] - dist["min"], dist["n"])
            if sd > bound + tau + 1e-9:
                errors.append(f"stddev ({sd}) exceeds Bessel-Popoviciu bound ({bound:.6g})")
    if dist.get("n") == 1 and "min" in dist and "max" in dist and dist["min"] != dist["max"]:
        errors.append(f"n == 1 requires min == max, got min={dist['min']}, max={dist['max']}")
    censored = dist.get("censoredCount", 0)
    if isinstance(censored, int) and censored > 0:
        if "mean" in dist or "stddev" in dist:
            errors.append("censoredCount > 0 requires omitting mean and stddev (M1.5)")
    return errors


def predicates_file_sha256(path=DEFAULT_PREDICATES):
    """Canonical LF-normalized SHA-256 hex digest of the immutable bundled predicates.json file."""
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_predicates(path=DEFAULT_PREDICATES):
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    return doc.get("predicates") or []


def has_clean_lifecycle(doc):
    """True iff all four redacted C17 lifecycle/spend-gate attestation flags are True."""
    att = (doc.get("experiment") or {}).get("lifecycleAttestation")
    return isinstance(att, dict) and all(att.get(k) is True for k in LIFECYCLE_KEYS)


def uses_kql_tdigest(doc):
    return any(
        isinstance(v, dict) and v.get("quantileMethod") == "kql-tdigest"
        for v in (doc.get("metrics") or {}).values()
    )


def is_telemetry_integrity_valid(doc):
    """True if record does not use kql-tdigest, or has passing telemetryIntegrity attestation."""
    if not uses_kql_tdigest(doc):
        return True
    ti = doc.get("telemetryIntegrity")
    if not isinstance(ti, dict):
        return False
    return (
        ti.get("dailyCapTruncated") is False
        and ti.get("ingestionFlushComplete") is True
        and ti.get("allLogsUsed") is False
    )


def has_complete_stats(doc):
    dists = [v for v in (doc.get("metrics") or {}).values() if isinstance(v, dict)]
    return bool(dists) and all(
        isinstance(d.get("n"), int)
        and not isinstance(d.get("n"), bool)
        and d["n"] >= 1
        and (any(k in d for k in ("stddev", "iqr", "ci95")) or ("p25" in d and "p75" in d))
        for d in dists
    )


def max_holm_endpoints(pair_count, zero_ties=0):
    """Maximum Holm-Bonferroni family size m attainable at alpha=0.05 (two-sided, M3.3)."""
    if pair_count <= 5:
        return 0
    if pair_count == 6:
        return 1 if zero_ties == 0 else 0
    if pair_count == 7:
        return 3 if zero_ties == 0 else 1
    if pair_count == 8:
        return 6 if zero_ties == 0 else 3
    if pair_count == 9:
        return 12 if zero_ties == 0 else 6
    return 25 if zero_ties == 0 else 12


def _compare_op(val, op, threshold):
    if op == "eq":
        return val == threshold
    if op == "lt":
        return val < threshold
    if op == "lte":
        return val <= threshold
    if op == "gt":
        return val > threshold
    if op == "gte":
        return val >= threshold
    if op == "between":
        lo, hi = threshold
        return lo <= val <= hi
    raise ValueError(f"unknown predicate op {op!r}")


def _stat_to_qnum(stat):
    if stat.startswith("p") and stat[1:].isdigit():
        return int(stat[1:])
    return None


def _is_degenerate_dist(dist):
    if "min" in dist and "max" in dist:
        return dist["min"] == dist["max"]
    qs = [dist[q] for q in QUANTILE_ORDER if q in dist]
    return len(qs) >= 2 and len(set(qs)) == 1 and dist.get("stddev", 0) == 0


def _predicate_applies_to_profile(pred, profile_id):
    profs = pred.get("profiles")
    return not profs or profile_id in profs


def evaluate_run_predicate(pred, doc):
    """Evaluate one scope='run' predicate against a C25 v2 record: agrees | disagrees | insufficient."""
    if not is_telemetry_integrity_valid(doc):
        return "insufficient"
    metrics = doc.get("metrics") or {}
    mname = pred["metric"]
    if mname not in metrics:
        return "insufficient"
    tier = doc.get("tier")
    source = doc.get("source")
    wmap = pred.get("minWindowHoursByTier") or {}
    min_hours = wmap.get(tier, wmap.get(source))
    win_hours = (doc.get("environment") or {}).get("windowHours")
    if min_hours is not None and (not isinstance(win_hours, (int, float)) or win_hours < min_hours):
        return "insufficient"
    mval = metrics[mname]
    stat = pred["statistic"]
    if isinstance(mval, dict):
        if stat not in mval:
            return "insufficient"
        n_val = mval.get("n")
        if not isinstance(n_val, int) or isinstance(n_val, bool) or n_val < pred["minN"]:
            return "insufficient"
        censored = mval.get("censoredCount", 0)
        q_num = _stat_to_qnum(stat)
        if q_num is not None and isinstance(censored, int) and censored > 0:
            if not is_quantile_identifiable(n_val, censored, q_num):
                return "insufficient"
        if pred.get("requireNonDegenerate") and _is_degenerate_dist(mval):
            return "insufficient"
        observed = mval[stat]
    else:
        if stat != "value":
            return "insufficient"
        observed = mval
    return "agrees" if _compare_op(observed, pred["op"], pred["threshold"]) else "disagrees"


def aggregate_predicates(verdicts, combinator="all"):
    """M4.2 compound-claim aggregation over three-state predicate verdicts."""
    if not verdicts:
        return "insufficient"
    vset = set(verdicts)
    if combinator == "all":
        if "disagrees" in vset:
            return "disagrees"
        if "insufficient" in vset:
            return "insufficient"
        return "agrees"
    if combinator == "any":
        if "agrees" in vset:
            return "agrees"
        if "insufficient" in vset:
            return "insufficient"
        return "disagrees"
    raise ValueError(f"unknown combinator {combinator!r}")


def compute_experience_gate(doc, predicates):
    """Deterministic M4.2 experienceGate: fail > insufficient > warn > pass."""
    pid = (doc.get("profile") or {}).get("id")
    metrics = doc.get("metrics") or {}
    gate_verdicts = []
    ideal_verdicts = []
    if pid == "bcdr-profile-recovery":
        rto = metrics.get("measuredRtoMinutes")
        bkp = metrics.get("backupJobSuccess")
        if rto is None or bkp is None:
            gate_verdicts.append("insufficient")
        else:
            gate_verdicts.append("agrees" if rto <= 60 else "disagrees")
            gate_verdicts.append("agrees" if bkp is True else "disagrees")
    else:
        for pred in predicates:
            if pred.get("scope") != "run" or not _predicate_applies_to_profile(pred, pid):
                continue
            if pred["metric"] not in metrics:
                continue
            if pred.get("role") == "gate":
                gate_verdicts.append(evaluate_run_predicate(pred, doc))
            elif pred.get("role") == "ideal":
                ideal_verdicts.append(evaluate_run_predicate(pred, doc))
        if pid == "rpa-ui-responsiveness" and "stepSuccessRatePct" in metrics:
            gate_verdicts.append("agrees" if metrics["stepSuccessRatePct"] >= 95.0 else "disagrees")
    if "disagrees" in gate_verdicts:
        return "fail"
    if not gate_verdicts or "insufficient" in gate_verdicts:
        return "insufficient"
    if any(v != "agrees" for v in ideal_verdicts):
        return "warn"
    return "pass"


def evaluate_group_predicate(pred, records, group_maturity):
    """Evaluate one scope='group' predicate over a corpus cell."""
    min_runs = pred.get("minRuns", 5)
    run_verdicts = [evaluate_run_predicate(pred, r) for r in records]
    if (
        len(records) < min_runs
        or group_maturity != "replicated"
        or any(v == "insufficient" for v in run_verdicts)
    ):
        return {
            "predicateId": pred["id"],
            "claimRef": pred["claimRef"],
            "verdict": "insufficient",
            "passCount": sum(1 for v in run_verdicts if v == "agrees"),
            "runCount": len(records),
            "clopperPearsonLb95": None,
        }
    pass_count = sum(1 for v in run_verdicts if v == "agrees")
    lb = round(clopper_pearson_lower_bound(pass_count, len(records), 0.05), 4)
    return {
        "predicateId": pred["id"],
        "claimRef": pred["claimRef"],
        "verdict": "agrees" if pass_count == len(records) else "disagrees",
        "passCount": pass_count,
        "runCount": len(records),
        "clopperPearsonLb95": lb,
    }


def _to_fraction(val):
    return Fraction(str(val))


def _sign_flip_p_from_diffs(diffs, shift=Fraction(0)):
    n = len(diffs)
    adj = [d - shift for d in diffs]
    obs_abs = abs(sum(adj, Fraction(0)))
    total = 1 << n
    hits = 0
    for mask in range(total):
        s = Fraction(0)
        for i, a in enumerate(adj):
            s += a if (mask >> i) & 1 else -a
        if abs(s) >= obs_abs:
            hits += 1
    return hits / total


def paired_sign_flip_exact(b_vals, t_vals):
    """Exact two-sided paired sign-flip permutation p-value using Fraction arithmetic."""
    if len(b_vals) != len(t_vals):
        raise ValueError("paired arrays must have equal length")
    n = len(b_vals)
    if n < 1:
        raise ValueError("at least one pair is required")
    if n > MAX_EXACT_PAIRS:
        raise ValueError(f"unsupported-sample-size: N={n} exceeds exact enumeration limit {MAX_EXACT_PAIRS}")
    diffs = [_to_fraction(t) - _to_fraction(b) for b, t in zip(b_vals, t_vals)]
    p_val = _sign_flip_p_from_diffs(diffs, Fraction(0))
    mean_diff = sum(diffs, Fraction(0)) / n
    float_diffs = sorted(float(d) for d in diffs)
    median_diff = quantile_hf7(float_diffs, 50)
    zero_ties = sum(1 for d in diffs if d == 0)
    return {
        "pairCount": n,
        "pValue": p_val,
        "meanDiff": float(mean_diff),
        "medianDiff": median_diff,
        "zeroTies": zero_ties,
    }


def paired_sign_flip_inversion_ci(b_vals, t_vals, alpha=0.05):
    """Exact constant-additive-shift sign-flip permutation inversion CI (6 <= N <= 12)."""
    if len(b_vals) != len(t_vals):
        raise ValueError("paired arrays must have equal length")
    n = len(b_vals)
    if n > MAX_EXACT_PAIRS:
        raise ValueError(f"unsupported-sample-size: N={n} exceeds exact enumeration limit {MAX_EXACT_PAIRS}")
    if n < 6:
        return None
    diffs = [_to_fraction(t) - _to_fraction(b) for b, t in zip(b_vals, t_vals)]
    # Critical breakpoints where |sum s_i (d_i - delta)| == |sum (d_i - delta)|
    # are exactly the means of all non-empty subsets of diffs.
    breakpoints = set()
    for mask in range(1, 1 << n):
        total = Fraction(0)
        count = 0
        for i, d in enumerate(diffs):
            if (mask >> i) & 1:
                total += d
                count += 1
        breakpoints.add(total / count)
    pts = sorted(breakpoints)
    accepted_segments = []
    for i, p in enumerate(pts):
        if _sign_flip_p_from_diffs(diffs, p) > alpha:
            accepted_segments.append(("pt", p, p))
        if i + 1 < len(pts):
            mid = (p + pts[i + 1]) / 2
            if _sign_flip_p_from_diffs(diffs, mid) > alpha:
                accepted_segments.append(("open", p, pts[i + 1]))
    if not accepted_segments:
        return None
    lo = min(seg[1] for seg in accepted_segments)
    hi = max(seg[2] for seg in accepted_segments)
    # Check contiguity: adjacent accepted open/point segments must touch with no rejected gap.
    contiguous = True
    cur_end = accepted_segments[0][2]
    for seg in accepted_segments[1:]:
        if seg[1] > cur_end:
            contiguous = False
            break
        if seg[2] > cur_end:
            cur_end = seg[2]
    return {"low": float(lo), "high": float(hi), "contiguous": contiguous}


def holm_bonferroni(p_values):
    """Step-down Holm-Bonferroni adjusted p-values (preserves input order)."""
    m = len(p_values)
    if m == 0:
        return []
    order = sorted(range(m), key=lambda i: p_values[i])
    adj = [0.0] * m
    running_max = 0.0
    for rank, idx in enumerate(order):
        val = (m - rank) * p_values[idx]
        running_max = min(1.0, max(running_max, val))
        adj[idx] = running_max
    return adj


def _betacf(a, b, x):
    """Modified Lentz continued fraction for regularized incomplete beta."""
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def regularized_incomplete_beta(x, a, b):
    """Regularized incomplete beta function I_x(a, b) in pure stdlib."""
    if x < 0.0 or x > 1.0:
        raise ValueError("x must be in [0, 1]")
    if x == 0.0 or x == 1.0:
        return x
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def clopper_pearson_lower_bound(k, n, alpha=0.05):
    """Exact one-sided (1 - alpha) Clopper-Pearson lower bound for k passes out of n trials."""
    if n < 1 or k < 0 or k > n:
        raise ValueError("invalid k or n")
    if k == 0:
        return 0.0
    if k == n:
        return alpha ** (1.0 / n)
    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if regularized_incomplete_beta(mid, k, n - k + 1) < alpha:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def welch_t_and_p(b_vals, t_vals):
    """Exploratory unpaired Welch's t, Welch-Satterthwaite df, and exact two-sided t p-value."""
    nb, nt = len(b_vals), len(t_vals)
    if nb < 2 or nt < 2:
        return None
    vb = statistics.variance(b_vals)
    vt = statistics.variance(t_vals)
    se2 = vb / nb + vt / nt
    if se2 <= 0:
        return None
    t_stat = (statistics.mean(t_vals) - statistics.mean(b_vals)) / math.sqrt(se2)
    denom = ((vb / nb) ** 2) / (nb - 1) + ((vt / nt) ** 2) / (nt - 1)
    df = (se2 ** 2) / denom if denom > 0 else float(nb + nt - 2)
    p_val = regularized_incomplete_beta(df / (df + t_stat * t_stat), df / 2.0, 0.5)
    return {"welchT": t_stat, "df": df, "pValue": p_val}


def spearman_rank(xs, ys):
    """Spearman rank correlation; returns None when either vector has zero variance."""
    if len(xs) != len(ys) or len(xs) < 2:
        return None

    def ranks(vals):
        order = sorted(range(len(vals)), key=vals.__getitem__)
        out = [0.0] * len(vals)
        i = 0
        while i < len(vals):
            j = i
            while j + 1 < len(vals) and vals[order[j + 1]] == vals[order[i]]:
                j += 1
            avg_rank = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                out[order[k]] = avg_rank
            i = j + 1
        return out

    rx, ry = ranks(xs), ranks(ys)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    if den == 0.0:
        return None
    return num / den


def krippendorff_alpha_ordinal(ratings_matrix):
    """Ordinal Krippendorff's alpha; rows are raters, columns are units, None is missing."""
    if not ratings_matrix or not ratings_matrix[0]:
        return None
    n_units = len(ratings_matrix[0])
    unit_vals = []
    freq = {}
    total_pairs_n = 0
    for u in range(n_units):
        vals = [row[u] for row in ratings_matrix if row[u] is not None]
        if len(vals) >= 2:
            unit_vals.append(vals)
            total_pairs_n += len(vals)
            for v in vals:
                freq[v] = freq.get(v, 0) + 1
    if total_pairs_n < 2 or len(freq) < 2:
        return None
    cats = sorted(freq)
    cat_idx = {c: i for i, c in enumerate(cats)}

    def delta_sq(c1, c2):
        i, j = cat_idx[c1], cat_idx[c2]
        if i == j:
            return 0.0
        lo, hi = (i, j) if i < j else (j, i)
        mid_sum = sum(freq[cats[k]] for k in range(lo, hi + 1))
        d = mid_sum - (freq[cats[lo]] + freq[cats[hi]]) / 2.0
        return d * d

    do_num = 0.0
    for vals in unit_vals:
        m = len(vals)
        unit_sum = 0.0
        for a in range(m):
            for b in range(m):
                if a != b:
                    unit_sum += delta_sq(vals[a], vals[b])
        do_num += unit_sum / (m - 1)
    d_obs = do_num / total_pairs_n

    de_num = 0.0
    for c1 in cats:
        for c2 in cats:
            if c1 != c2:
                de_num += freq[c1] * freq[c2] * delta_sq(c1, c2)
    d_exp = de_num / (total_pairs_n * (total_pairs_n - 1))
    if d_exp == 0.0:
        return None
    return 1.0 - d_obs / d_exp


def _json_depth(obj, depth=1):
    if depth > MAX_JSON_DEPTH:
        return depth
    if isinstance(obj, dict):
        return max((_json_depth(v, depth + 1) for v in obj.values()), default=depth)
    if isinstance(obj, list):
        return max((_json_depth(v, depth + 1) for v in obj), default=depth)
    return depth


def _group_key(rec):
    prof = rec["profile"]
    env = rec["environment"]
    major = int(str(prof["version"]).split(".")[0])
    profile_storage_sku = (
        (env.get("profileStorageSku") or "unspecified")
        if prof["id"] == "storage-fslogix-io"
        else "unspecified"
    )
    return (
        prof["id"],
        major,
        env.get("vmSku"),
        env.get("osDiskType"),
        env.get("wdotProfile") or "unspecified",
        env.get("joinType"),
        prof.get("workloadClass") or "unspecified",
        profile_storage_sku,
    )


def run_self_test(vectors_path=DEFAULT_VECTORS):
    """Run all M1-M5 implementations against golden textbook test vectors."""
    doc = json.loads(Path(vectors_path).read_text(encoding="utf-8"))
    errors = []
    tol = doc.get("tolerance", 1e-6)

    for case in doc.get("quantileHf7", []):
        vals = [math.inf if x == "inf" else x for x in case["values"]]
        got = quantile_hf7(sorted(vals), case["qNum"])
        if abs(got - case["expected"]) > tol:
            errors.append(f"quantileHf7 {case['name']}: got {got}, expected {case['expected']}")

    for case in doc.get("iqrHf7", []):
        got = iqr_hf7(case["values"])
        if abs(got - case["expected"]) > tol:
            errors.append(f"iqrHf7 {case['name']}: got {got}, expected {case['expected']}")

    for case in doc.get("popoviciu", []):
        got = popoviciu_sample_sd_bound(case["range"], case["n"])
        if abs(got - case["expected"]) > tol:
            errors.append(f"popoviciu {case['name']}: got {got}, expected {case['expected']}")

    for case in doc.get("censoring", []):
        got = is_quantile_identifiable(case["n"], case["mCensored"], case["qNum"])
        if got is not case["expected"]:
            errors.append(f"censoring {case['name']}: got {got}, expected {case['expected']}")

    for case in doc.get("pairedSignFlip", []):
        res = paired_sign_flip_exact(case["baseline"], case["treatment"])
        if abs(res["pValue"] - case["expectedP"]) > tol:
            errors.append(f"pairedSignFlip {case['name']}: p={res['pValue']}, expected {case['expectedP']}")
        if res["zeroTies"] != case["expectedZeroTies"]:
            errors.append(f"pairedSignFlip {case['name']}: zeroTies={res['zeroTies']}, expected {case['expectedZeroTies']}")
        ci = paired_sign_flip_inversion_ci(case["baseline"], case["treatment"])
        if case["expectedCi"] is None:
            if ci is not None:
                errors.append(f"pairedSignFlip {case['name']}: expected None CI, got {ci}")
        elif ci is None:
            errors.append(f"pairedSignFlip {case['name']}: expected CI {case['expectedCi']}, got None")
        else:
            if abs(ci["low"] - case["expectedCi"]["low"]) > tol or abs(ci["high"] - case["expectedCi"]["high"]) > tol:
                errors.append(f"pairedSignFlip {case['name']}: CI={ci}, expected {case['expectedCi']}")

    for case in doc.get("holm", []):
        got = holm_bonferroni(case["pValues"])
        for a, b in zip(got, case["expected"]):
            if abs(a - b) > tol:
                errors.append(f"holm {case['name']}: got {got}, expected {case['expected']}")
                break

    for case in doc.get("clopperPearson", []):
        got = clopper_pearson_lower_bound(case["k"], case["n"], case.get("alpha", 0.05))
        if abs(got - case["expected"]) > tol:
            errors.append(f"clopperPearson {case['name']}: got {got}, expected {case['expected']}")

    for case in doc.get("spearman", []):
        got = spearman_rank(case["x"], case["y"])
        if case["expected"] is None:
            if got is not None:
                errors.append(f"spearman {case['name']}: expected None, got {got}")
        elif got is None or abs(got - case["expected"]) > tol:
            errors.append(f"spearman {case['name']}: got {got}, expected {case['expected']}")

    for case in doc.get("krippendorffOrdinal", []):
        got = krippendorff_alpha_ordinal(case["matrix"])
        if case["expected"] is None:
            if got is not None:
                errors.append(f"krippendorffOrdinal {case['name']}: expected None, got {got}")
        elif got is None or abs(got - case["expected"]) > tol:
            errors.append(f"krippendorffOrdinal {case['name']}: got {got}, expected {case['expected']}")

    if errors:
        print("\n".join(f"RESULT FAIL {e}" for e in errors))
        return 1
    print("RESULT PASS verify_math --self-test (all golden vectors matched)")
    return 0


def canonical_metrics_digest(doc):
    """Return a stable SHA-256 hex digest of doc['metrics'], or None if absent."""
    metrics = doc.get("metrics") if isinstance(doc, dict) else None
    if metrics is None:
        return None
    canonical = json.dumps(metrics, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def find_duplicate_metrics(records):
    """Return neutral review flags for records with identical metrics under different provenance."""
    seen_metrics = {}
    flags = []
    for r in sorted(records, key=lambda rec: rec.get("id", "")):
        rid = r.get("id", "<unknown>")
        exp = r.get("experiment") or {}
        ref = exp.get("runRecordRef")
        rhash = exp.get("rawArtifactSha256")
        mdigest = canonical_metrics_digest(r)
        if mdigest is None:
            continue
        pid = (r.get("profile") or {}).get("id") if isinstance(r.get("profile"), dict) else None
        mkey = (r.get("schema"), pid, mdigest)
        if mkey in seen_metrics:
            prior_id, prior_ref, prior_hash = seen_metrics[mkey]
            same_ref = bool(ref and prior_ref and ref == prior_ref)
            same_hash = bool(rhash and prior_hash and rhash == prior_hash)
            if not (same_ref or same_hash):
                flags.append(
                    f"{rid}: identical metrics block matches {prior_id} under different provenance "
                    "(needs review; coarse or rounded metrics can match legitimately)"
                )
        else:
            seen_metrics[mkey] = (rid, ref, rhash)
    return flags


def verify_corpus(corpus_path, evidence_dir, predicates_path=None):
    """Independently recompute corpus summaries, invariants, predicates, pairing, and maturity."""
    print("Scope: internal verification and recomputation over packaged run summaries; raw guest/KQL telemetry not bundled.")
    corpus_path = Path(corpus_path)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    ev_dir = Path(evidence_dir)
    paths = sorted(ev_dir.rglob("bm-*.json")) if ev_dir.exists() else []
    if len(paths) > MAX_EVIDENCE_FILES:
        print(f"RESULT FAIL evidence file count {len(paths)} exceeds bound {MAX_EVIDENCE_FILES}")
        return 1

    if predicates_path is None:
        sibling = corpus_path.resolve().parent.parent / "predicates.json"
        predicates_path = sibling if sibling.exists() else DEFAULT_PREDICATES
    predicates_path = Path(predicates_path)
    predicates = load_predicates(predicates_path) if predicates_path.exists() else []
    expected_pred_sha = predicates_file_sha256(predicates_path) if predicates_path.exists() else None
    run_preds_by_claim = {}
    for pred in predicates:
        if pred.get("scope") == "run":
            run_preds_by_claim.setdefault(pred["claimRef"], []).append(pred)
    group_preds = [p for p in predicates if p.get("scope") == "group"]

    errors = []
    warnings = []
    records = []
    for p in paths:
        raw = p.read_bytes()
        if len(raw) > MAX_EVIDENCE_BYTES:
            errors.append(f"{p.name}: exceeds {MAX_EVIDENCE_BYTES} byte limit")
            continue
        doc = json.loads(raw.decode("utf-8"))
        if _json_depth(doc) > MAX_JSON_DEPTH:
            errors.append(f"{p.name}: JSON nesting exceeds depth {MAX_JSON_DEPTH}")
            continue
        if doc.get("schema") != "avd-benchmark-result/v2":
            continue
        records.append(doc)
        rid = doc["id"]
        if expected_pred_sha is not None:
            got_sha = (doc.get("profile") or {}).get("predicatesSha256")
            if got_sha != expected_pred_sha:
                errors.append(f"{rid}: profile.predicatesSha256 ({got_sha}) != bundled predicates.json ({expected_pred_sha})")
        if doc.get("environment", {}).get("vcpu", 4) < MIN_MULTISESSION_VCPU:
            warnings.append(f"{rid}: vcpu ({doc['environment']['vcpu']}) < {MIN_MULTISESSION_VCPU} multi-session floor")
        if uses_kql_tdigest(doc):
            if not isinstance(doc.get("telemetryIntegrity"), dict):
                errors.append(f"{rid}: kql-tdigest record requires telemetryIntegrity")
            elif not is_telemetry_integrity_valid(doc):
                warnings.append(f"{rid}: telemetryIntegrity failed (truncated/incomplete/allLogs)")
        if not has_clean_lifecycle(doc):
            warnings.append(f"{rid}: incomplete lifecycleAttestation (stays pilot)")
        for mname, mval in (doc.get("metrics") or {}).items():
            if not isinstance(mval, dict):
                continue
            unit = "ms" if mname.endswith("Ms") else "percent" if mname.endswith("Pct") else "mib" if mname.endswith("MiB") else None
            for inv_err in check_distribution_invariants(mval, unit=unit, raw=False):
                errors.append(f"{rid}.metrics.{mname}: {inv_err}")
            if mval.get("n") is None:
                warnings.append(f"{rid}.metrics.{mname}: sample count n is null (pre-amendment kql-tdigest pilot)")
        if predicates:
            want_gate = compute_experience_gate(doc, predicates)
            got_gate = (doc.get("verdict") or {}).get("experienceGate")
            if got_gate != want_gate:
                errors.append(f"{rid}: verdict.experienceGate {got_gate!r} != computed {want_gate!r}")
            pid = (doc.get("profile") or {}).get("id")
            for c_item in (doc.get("verdict") or {}).get("claims", []):
                claim = c_item["claim"]
                verdict = c_item["verdict"]
                if claim.startswith("gap:") and verdict in ("agrees", "disagrees"):
                    errors.append(f"{rid}: gap claim {claim!r} cannot carry verdict {verdict!r}")
                if verdict == "extends":
                    continue
                matching = [pr for pr in run_preds_by_claim.get(claim, []) if _predicate_applies_to_profile(pr, pid)]
                if matching:
                    expected_v = aggregate_predicates([evaluate_run_predicate(pr, doc) for pr in matching], "all")
                    if verdict != expected_v:
                        errors.append(f"{rid}: claim {claim!r} verdict {verdict!r} != computed {expected_v!r}")

    records.sort(key=lambda r: r["id"])
    declared_count = sum(
        1
        for r in records
        if (r.get("experiment") or {}).get("runRecordRef") or (r.get("experiment") or {}).get("rawArtifactSha256")
    )
    print(
        f"Provenance: {declared_count} declared, 0 verified "
        "(offline recomputation checks format and distinctness only; declared is not proof)."
    )
    seen_refs, seen_hashes = {}, {}
    for r in records:
        exp = r.get("experiment") or {}
        ref = exp.get("runRecordRef")
        rhash = exp.get("rawArtifactSha256")
        if ref and ref in seen_refs:
            errors.append(f"{r['id']}: duplicate experiment.runRecordRef {ref!r} (already in {seen_refs[ref]})")
        elif ref:
            seen_refs[ref] = r["id"]
        if rhash and rhash in seen_hashes:
            errors.append(f"{r['id']}: duplicate experiment.rawArtifactSha256 {rhash[:12]}... (already in {seen_hashes[rhash]})")
        elif rhash:
            seen_hashes[rhash] = r["id"]
    for flag in find_duplicate_metrics(records):
        print(f"REVIEW {flag}")
    by_id = {r["id"]: r for r in records}
    seen_baselines = {}
    for r in records:
        exp = r.get("experiment") or {}
        if exp.get("role") == "treatment":
            bid = exp.get("pairedBaselineId")
            if not bid or bid not in by_id:
                warnings.append(f"{r['id']}: missing pairedBaselineId target {bid!r}")
                continue
            if bid in seen_baselines:
                errors.append(f"{r['id']}: duplicate pairedBaselineId {bid!r} (already paired with {seen_baselines[bid]})")
            seen_baselines[bid] = r["id"]
            base = by_id[bid]
            if (base.get("experiment") or {}).get("role") != "baseline":
                errors.append(f"{r['id']}: pairedBaselineId {bid!r} does not have role 'baseline'")
            if base["profile"]["id"] != r["profile"]["id"]:
                errors.append(f"{r['id']}: paired profile mismatch ({r['profile']['id']} vs {base['profile']['id']})")

    groups_map = {}
    for r in records:
        groups_map.setdefault(_group_key(r), []).append(r)

    corpus_groups = corpus.get("groups", [])
    if len(corpus_groups) != len(groups_map):
        errors.append(f"group count mismatch: corpus has {len(corpus_groups)}, recomputed {len(groups_map)}")
    else:
        for cg in corpus_groups:
            key = (
                cg["profileId"],
                cg["profileMajorVersion"],
                cg["vmSku"],
                cg["osDiskType"],
                cg["wdotProfile"],
                cg["joinType"],
                cg["workloadClass"],
                cg["profileStorageSku"],
            )
            recs = groups_map.get(key)
            if recs is None:
                errors.append(f"missing recomputed group for {key}")
                continue
            if cg["recordCount"] != len(recs):
                errors.append(f"group {key}: recordCount mismatch ({cg['recordCount']} vs {len(recs)})")
            refs = {(r.get("experiment") or {}).get("runRecordRef") for r in recs if (r.get("experiment") or {}).get("runRecordRef")}
            hashes = {(r.get("experiment") or {}).get("rawArtifactSha256") for r in recs if (r.get("experiment") or {}).get("rawArtifactSha256")}
            batches = {(r.get("experiment") or {}).get("batchId") for r in recs if (r.get("experiment") or {}).get("batchId")}
            all_clean = all(
                has_clean_lifecycle(r) and has_complete_stats(r) and is_telemetry_integrity_valid(r)
                for r in recs
            )
            expected_mat = (
                "replicated"
                if (len(recs) >= 5 and len(refs) == len(recs) and len(hashes) == len(recs) and len(batches) >= 3 and all_clean)
                else "pilot"
            )
            if cg["maturity"] != expected_mat:
                errors.append(f"group {key}: maturity {cg['maturity']!r} != recomputed {expected_mat!r}")
            if predicates:
                expected_pv = [
                    evaluate_group_predicate(pr, recs, expected_mat)
                    for pr in group_preds
                    if _predicate_applies_to_profile(pr, cg["profileId"])
                ]
                expected_pv.sort(key=lambda item: item["predicateId"])
                got_pv = sorted(cg.get("predicateVerdicts", []), key=lambda item: item["predicateId"])
                if got_pv != expected_pv:
                    errors.append(f"group {key}: predicateVerdicts mismatch")

    prof_by_id = {p["id"]: p for p in corpus.get("profiles", [])}
    for pc in corpus.get("pairedComparisons", []):
        pair_count = pc.get("pairCount", 0)
        if pair_count > MAX_EXACT_PAIRS:
            errors.append(f"paired comparison exceeds MAX_EXACT_PAIRS={MAX_EXACT_PAIRS}")
        pid = (pc.get("baselineGroup") or {}).get("profileId")
        prof = prof_by_id.get(pid)
        if prof and pair_count == 6 and pc.get("statisticalStatus") == "replicated-comparison":
            primary = prof.get("primaryEndpoint")
            if primary:
                for mname, qmap in (pc.get("comparisons") or {}).items():
                    for qname, stats in qmap.items():
                        is_prim = mname == primary["metric"] and qname == primary["statistic"]
                        if stats.get("confirmatory") is True and not is_prim:
                            errors.append(f"paired comparison N=6 marks non-primary {mname}.{qname} confirmatory")

    if errors:
        print("\n".join(f"RESULT FAIL {e}" for e in errors))
        return 1
    if warnings:
        print("\n".join(f"RESULT WARN {w}" for w in warnings))
        print(f"RESULT WARN verify_math --corpus passed with {len(warnings)} warning(s) ({len(records)} records, {len(groups_map)} groups)")
        return 2
    print(f"RESULT PASS verify_math --corpus ({len(records)} records, {len(groups_map)} groups)")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline mathematical verification for avd-assess.")
    parser.add_argument("--self-test", action="store_true", help="Validate formulas against golden vectors")
    parser.add_argument("--vectors", type=Path, default=DEFAULT_VECTORS, help="Path to golden-vectors.json")
    parser.add_argument("--corpus", type=Path, default=None, help="Path to benchmarks/corpus.json")
    parser.add_argument("--evidence", type=Path, default=None, help="Path to evidence/ directory")
    parser.add_argument("--predicates", type=Path, default=None, help="Path to predicates.json")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test(args.vectors)
    if args.corpus and args.evidence:
        return verify_corpus(args.corpus, args.evidence, args.predicates)
    parser.error("specify --self-test or both --corpus and --evidence")
    return 1


if __name__ == "__main__":
    sys.exit(main())
