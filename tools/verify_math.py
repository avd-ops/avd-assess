#!/usr/bin/env python3
"""Offline, pure-stdlib mathematical verification tool for avd-assess (Phase 1).

Implements canonical M1-M5 formulas from docs/math-spec.md with zero third-party
dependencies and zero network access:
  python3 tools/verify_math.py --self-test [--vectors tests/fixtures/math/golden-vectors.json]
  python3 tools/verify_math.py --corpus benchmarks/corpus.json --evidence evidence/

Exit codes:
  0: pass
  2: pass with descriptive-only / pilot / SKU feasibility warnings
  1: arithmetic, invariant, pairing, maturity, or resource-bound failure

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import argparse
import json
import math
import statistics
import sys
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS = ROOT / "tests" / "fixtures" / "math" / "golden-vectors.json"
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
        elif "n" in dist and dist["n"] >= 2:
            bound = popoviciu_sample_sd_bound(dist["max"] - dist["min"], dist["n"])
            if sd > bound + tau + 1e-9:
                errors.append(f"stddev ({sd}) exceeds Bessel-Popoviciu bound ({bound:.6g})")
    return errors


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
    return (
        prof["id"],
        major,
        env.get("vmSku"),
        env.get("osDiskType"),
        env.get("wdotProfile") or "unspecified",
        env.get("joinType"),
        prof.get("workloadClass") or "unspecified",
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


def verify_corpus(corpus_path, evidence_dir):
    """Independently recompute corpus summaries, invariants, pairing, and maturity."""
    print("Scope: internal verification and recomputation over packaged run summaries; raw guest/KQL telemetry not bundled.")
    corpus = json.loads(Path(corpus_path).read_text(encoding="utf-8"))
    ev_dir = Path(evidence_dir)
    paths = sorted(ev_dir.rglob("bm-*.json")) if ev_dir.exists() else []
    if len(paths) > MAX_EVIDENCE_FILES:
        print(f"RESULT FAIL evidence file count {len(paths)} exceeds bound {MAX_EVIDENCE_FILES}")
        return 1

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
        if doc.get("schema") != "avd-benchmark-result/v1":
            continue
        records.append(doc)
        if doc.get("environment", {}).get("vcpu", 4) < MIN_MULTISESSION_VCPU:
            warnings.append(f"{doc['id']}: vcpu ({doc['environment']['vcpu']}) < {MIN_MULTISESSION_VCPU} multi-session floor")
        for mname, mval in (doc.get("metrics") or {}).items():
            if not isinstance(mval, dict):
                continue
            unit = "ms" if mname.endswith("Ms") else "percent" if mname.endswith("Pct") else "mib" if mname.endswith("MiB") else None
            for inv_err in check_distribution_invariants(mval, unit=unit, raw=False):
                errors.append(f"{doc['id']}.metrics.{mname}: {inv_err}")
            if "n" not in mval:
                warnings.append(f"{doc['id']}.metrics.{mname}: missing sample count n (pre-v2 pilot)")

    records.sort(key=lambda r: r["id"])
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
            has_stats = all(
                all("n" in d and (any(k in d for k in ("stddev", "iqr", "ci95")) or ("p25" in d and "p75" in d)) for d in [v for v in (r.get("metrics") or {}).values() if isinstance(v, dict)])
                for r in recs
            )
            expected_mat = (
                "replicated"
                if (len(recs) >= 5 and len(refs) == len(recs) and len(hashes) == len(recs) and len(batches) >= 3 and has_stats)
                else "pilot"
            )
            if cg["maturity"] != expected_mat:
                errors.append(f"group {key}: maturity {cg['maturity']!r} != recomputed {expected_mat!r}")
            for pc in corpus.get("pairedComparisons", []):
                if pc.get("pairCount", 0) > MAX_EXACT_PAIRS:
                    errors.append(f"paired comparison exceeds MAX_EXACT_PAIRS={MAX_EXACT_PAIRS}")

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
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test(args.vectors)
    if args.corpus and args.evidence:
        return verify_corpus(args.corpus, args.evidence)
    parser.error("specify --self-test or both --corpus and --evidence")
    return 1


if __name__ == "__main__":
    sys.exit(main())
