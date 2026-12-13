#!/usr/bin/env python3
"""Aggregates validated C25 benchmark records (evidence/*/*.json) and benchmark profiles
(benchmarks/profiles.yaml) into benchmarks/corpus.json using the run (one C25 record with
a distinct runRecordRef) as the unit of analysis.

  python3 scripts/build_benchmarks.py           # write benchmarks/corpus.json
  python3 scripts/build_benchmarks.py --check   # fail if benchmarks/corpus.json is stale

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import json
import math
import random
import statistics
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PROFILES_PATH = ROOT / "benchmarks" / "profiles.yaml"
EVIDENCE_DIR = ROOT / "evidence"
OUT = ROOT / "benchmarks" / "corpus.json"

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


def _round_for_unit(val, unit):
    if val is None:
        return None
    dec = UNIT_DECIMALS.get(unit, 2)
    r = round(val, dec)
    return int(r) if dec == 0 and isinstance(r, float) and r.is_integer() else r


def _median(vals, unit=None):
    if not vals:
        return None
    m = statistics.median(vals)
    return _round_for_unit(m, unit) if unit else round(m, 2)


def _iqr(vals, unit=None):
    if len(vals) < 2:
        return 0 if (unit and UNIT_DECIMALS.get(unit, 2) == 0) else (0.0 if vals else None)
    s = sorted(vals)
    mid = len(s) // 2
    lower = s[:mid]
    upper = s[mid:] if len(s) % 2 == 0 else s[mid + 1 :]
    diff = statistics.median(upper) - statistics.median(lower)
    return _round_for_unit(diff, unit) if unit else round(diff, 2)


def _has_stats(rec):
    dists = [v for v in (rec.get("metrics") or {}).values() if isinstance(v, dict)]
    return bool(dists) and all(
        "n" in d and (any(k in d for k in ("stddev", "iqr", "ci95")) or ("p25" in d and "p75" in d))
        for d in dists
    )


def _run_ref(rec):
    return (rec.get("experiment") or {}).get("runRecordRef")


def _raw_hash(rec):
    return (rec.get("experiment") or {}).get("rawArtifactSha256")


def _distinct_run_count(records):
    refs = {_run_ref(r) for r in records if _run_ref(r)}
    return len(refs)


def _group_maturity(records):
    # field-validated is never inferred from public record counts (Decision 0035 section 2 / C1);
    # replicated requires >= 5 runs with distinct runRecordRef, distinct rawArtifactSha256, and stats.
    valid = [r for r in records if _run_ref(r) and _raw_hash(r) and _has_stats(r)]
    refs = {_run_ref(r) for r in valid}
    hashes = {_raw_hash(r) for r in valid}
    if len(valid) >= 5 and len(refs) == len(valid) and len(hashes) == len(valid):
        return "replicated"
    return "pilot"


def _summarize_metrics(records, metric_units):
    keys = sorted({k for r in records for k in (r.get("metrics") or {})})
    out = {}
    for k in keys:
        unit = metric_units.get(k)
        vals = [r["metrics"][k] for r in records if k in (r.get("metrics") or {})]
        if all(isinstance(v, dict) for v in vals):
            p50s = [v["p50"] for v in vals if "p50" in v]
            p95s = [v["p95"] for v in vals if "p95" in v]
            entry = {"runs": len(vals)}
            if p50s:
                entry["p50Median"] = _median(p50s, unit)
                entry["p50Iqr"] = _iqr(p50s, unit)
            if p95s:
                entry["p95Median"] = _median(p95s, unit)
                entry["p95Iqr"] = _iqr(p95s, unit)
                entry["p95Min"] = _round_for_unit(min(p95s), unit)
                entry["p95Max"] = _round_for_unit(max(p95s), unit)
            out[k] = entry
        elif all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals):
            out[k] = {
                "runs": len(vals),
                "median": _median(vals, unit),
                "min": _round_for_unit(min(vals), unit),
                "max": _round_for_unit(max(vals), unit),
            }
        elif all(isinstance(v, bool) for v in vals):
            out[k] = {
                "runs": len(vals),
                "trueCount": sum(1 for v in vals if v),
            }
    return out


def _welch_t_runs(b_vals, t_vals):
    """Run-level Welch's t and Welch-Satterthwaite df over independent per-run summaries."""
    nb, nt = len(b_vals), len(t_vals)
    if nb < 2 or nt < 2:
        return None, None
    vb = statistics.variance(b_vals)
    vt = statistics.variance(t_vals)
    se2 = vb / nb + vt / nt
    if se2 <= 0:
        return None, None
    t_stat = (statistics.mean(t_vals) - statistics.mean(b_vals)) / math.sqrt(se2)
    denom = ((vb / nb) ** 2) / (nb - 1) + ((vt / nt) ** 2) / (nt - 1)
    df = (se2 ** 2) / denom if denom > 0 else float(nb + nt - 2)
    return round(t_stat, 3), round(df, 2)


def _bootstrap_diff_ci95(b_vals, t_vals, seed=42, resamples=2000):
    """Deterministic percentile bootstrap 95% CI on (median(t) - median(b)) across runs."""
    if len(b_vals) < 2 or len(t_vals) < 2:
        return None
    rng = random.Random(seed)
    diffs = []
    nb, nt = len(b_vals), len(t_vals)
    for _ in range(resamples):
        bs_b = [b_vals[rng.randrange(nb)] for _ in range(nb)]
        bs_t = [t_vals[rng.randrange(nt)] for _ in range(nt)]
        diffs.append(statistics.median(bs_t) - statistics.median(bs_b))
    diffs.sort()
    lo = diffs[int(0.025 * resamples)]
    hi = diffs[min(resamples - 1, int(0.975 * resamples))]
    return {"low": round(lo, 3), "high": round(hi, 3)}


def _hedges_g(b_vals, t_vals):
    """Small-sample bias-corrected standardized mean difference across runs."""
    nb, nt = len(b_vals), len(t_vals)
    if nb < 2 or nt < 2:
        return None
    vb = statistics.variance(b_vals)
    vt = statistics.variance(t_vals)
    pooled_var = (((nb - 1) * vb) + ((nt - 1) * vt)) / (nb + nt - 2)
    if pooled_var <= 0:
        return None
    d = (statistics.mean(t_vals) - statistics.mean(b_vals)) / math.sqrt(pooled_var)
    j = 1.0 - (3.0 / (4.0 * (nb + nt) - 9.0))
    return round(d * j, 3)


def _cliffs_delta(b_vals, t_vals):
    """Non-parametric Cliff's delta effect size across runs."""
    if not b_vals or not t_vals:
        return None
    gt = sum(1 for t in t_vals for b in b_vals if t > b)
    lt = sum(1 for t in t_vals for b in b_vals if t < b)
    return round((gt - lt) / (len(b_vals) * len(t_vals)), 3)


def _group_key(r):
    prof = r["profile"]
    env = r["environment"]
    major = str(prof["version"]).split(".")[0]
    return (
        prof["id"],
        int(major),
        env.get("vmSku"),
        env.get("osDiskType"),
        env.get("wdotProfile") or "unspecified",
        env.get("joinType"),
        prof.get("workloadClass") or "unspecified",
    )


def build_corpus(evidence_dir=EVIDENCE_DIR, profiles_path=PROFILES_PATH):
    profiles_doc = yaml.safe_load(profiles_path.read_text(encoding="utf-8")) or {}
    profiles = profiles_doc.get("profiles") or []
    metric_units = {
        m["metric"]: m.get("unit")
        for p in profiles
        for m in (p.get("metrics") or [])
        if m.get("metric")
    }

    records = []
    if evidence_dir.exists():
        for p in sorted(evidence_dir.rglob("bm-*.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            if doc.get("schema") != "avd-benchmark-result/v1":
                continue
            records.append(doc)
    records.sort(key=lambda r: r["id"])
    by_id = {r["id"]: r for r in records}

    groups_map = {}
    for r in records:
        groups_map.setdefault(_group_key(r), []).append(r)

    groups = []
    for key in sorted(groups_map):
        recs = groups_map[key]
        pid, major, sku, disk, wdot, join, wclass = key
        src_counts = {}
        for r in recs:
            s = r["source"]
            src_counts[s] = src_counts.get(s, 0) + 1
        groups.append({
            "profileId": pid,
            "profileMajorVersion": major,
            "vmSku": sku,
            "osDiskType": disk,
            "wdotProfile": wdot,
            "joinType": join,
            "workloadClass": wclass,
            "recordIds": [r["id"] for r in recs],
            "recordCount": len(recs),
            "distinctRunCount": _distinct_run_count(recs),
            "sources": dict(sorted(src_counts.items())),
            "maturity": _group_maturity(recs),
            "metrics": _summarize_metrics(recs, metric_units),
        })

    # Arm-level paired comparisons: group treatment runs by (treatment_group_key, baseline_group_key, factor)
    arm_pairs = {}
    missing_baselines = []
    for r in records:
        exp = r.get("experiment") or {}
        base_id = exp.get("pairedBaselineId")
        if not base_id:
            continue
        base_rec = by_id.get(base_id)
        if not base_rec:
            missing_baselines.append({
                "treatmentIds": [r["id"]],
                "baselineIds": [base_id],
                "factor": exp.get("factor"),
                "statisticalStatus": "missing-baseline",
                "comparisons": {},
            })
            continue
        pair_key = (_group_key(base_rec), _group_key(r), exp.get("factor") or "unspecified")
        arm_pairs.setdefault(pair_key, {"base_key": _group_key(base_rec), "treat_recs": []})["treat_recs"].append(r)

    paired = list(missing_baselines)
    for pair_key in sorted(arm_pairs):
        bkey, tkey, factor = pair_key
        base_recs = groups_map[bkey]
        treat_recs = arm_pairs[pair_key]["treat_recs"]
        nb_runs = _distinct_run_count(base_recs)
        nt_runs = _distinct_run_count(treat_recs)
        nb_hashes = len({_raw_hash(x) for x in base_recs if _raw_hash(x)})
        nt_hashes = len({_raw_hash(x) for x in treat_recs if _raw_hash(x)})
        replicated_pair = (
            nb_runs >= 5
            and nt_runs >= 5
            and nb_hashes == len(base_recs)
            and nt_hashes == len(treat_recs)
            and nb_runs == len(base_recs)
            and nt_runs == len(treat_recs)
            and all(_has_stats(x) for x in base_recs)
            and all(_has_stats(x) for x in treat_recs)
        )

        comparisons = {}
        shared_metrics = sorted(
            {k for r in base_recs for k in (r.get("metrics") or {})}
            & {k for r in treat_recs for k in (r.get("metrics") or {})}
        )
        for mname in shared_metrics:
            unit = metric_units.get(mname)
            m_out = {}
            for q in ("p95", "p50"):
                b_vals = [r["metrics"][mname][q] for r in base_recs if isinstance(r["metrics"].get(mname), dict) and q in r["metrics"][mname]]
                t_vals = [r["metrics"][mname][q] for r in treat_recs if isinstance(r["metrics"].get(mname), dict) and q in r["metrics"][mname]]
                if not b_vals or not t_vals:
                    continue
                b_med = statistics.median(b_vals)
                t_med = statistics.median(t_vals)
                entry = {
                    "baselineRuns": len(b_vals),
                    "treatmentRuns": len(t_vals),
                    "baselineMedian": _round_for_unit(b_med, unit),
                    "treatmentMedian": _round_for_unit(t_med, unit),
                    "diffMedian": _round_for_unit(t_med - b_med, unit),
                }
                if len(b_vals) >= 2 and len(t_vals) >= 2:
                    t_stat, df = _welch_t_runs(b_vals, t_vals)
                    if t_stat is not None:
                        entry["welchT"] = t_stat
                        entry["df"] = df
                    ci = _bootstrap_diff_ci95(b_vals, t_vals)
                    if ci is not None:
                        entry["bootstrapDiffCi95"] = ci
                    g = _hedges_g(b_vals, t_vals)
                    if g is not None:
                        entry["hedgesG"] = g
                    cd = _cliffs_delta(b_vals, t_vals)
                    if cd is not None:
                        entry["cliffsDelta"] = cd
                m_out[q] = entry
            if m_out:
                comparisons[mname] = m_out

        paired.append({
            "factor": factor,
            "baselineGroup": {"profileId": bkey[0], "vmSku": bkey[2], "osDiskType": bkey[3], "wdotProfile": bkey[4]},
            "treatmentGroup": {"profileId": tkey[0], "vmSku": tkey[2], "osDiskType": tkey[3], "wdotProfile": tkey[4]},
            "baselineRecordIds": [r["id"] for r in base_recs],
            "treatmentRecordIds": [r["id"] for r in treat_recs],
            "baselineDistinctRuns": nb_runs,
            "treatmentDistinctRuns": nt_runs,
            "statisticalStatus": "replicated-comparison" if replicated_pair else "insufficient-replications",
            "comparisons": comparisons,
        })

    prof_summaries = []
    for prof in profiles:
        pid = prof["id"]
        precs = [r for r in records if r["profile"]["id"] == pid]
        pgroups = [g for g in groups if g["profileId"] == pid]
        ranks = {"untested": 0, "pilot": 1, "replicated": 2, "field-validated": 3}
        best_mat = max((g["maturity"] for g in pgroups), key=lambda m: ranks[m], default="untested")
        prof_summaries.append({
            "id": pid,
            "version": prof["version"],
            "tier": prof["tier"],
            "title": prof["title"],
            "recordCount": len(precs),
            "distinctRunCount": _distinct_run_count(precs),
            "estateCount": sum(1 for r in precs if r["source"] == "estate"),
            "maturity": best_mat,
        })

    corpus = {
        "schema": "avd-benchmark-corpus/v1",
        "profiles": prof_summaries,
        "groups": groups,
        "pairedComparisons": paired,
        "records": [
            {
                "id": r["id"],
                "date": r["date"],
                "source": r["source"],
                "tier": r["tier"],
                "runRecordRef": _run_ref(r),
                "hasStatisticalDispersion": _has_stats(r),
                "profile": r["profile"],
                "environment": r["environment"],
                "experiment": r.get("experiment"),
                "metrics": r["metrics"],
                "verdict": r["verdict"],
            }
            for r in records
        ],
    }
    return json.dumps(corpus, indent=2, ensure_ascii=True) + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    text = build_corpus()
    if "--check" in argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print("RESULT FAIL benchmarks/corpus.json stale; run python3 scripts/build_benchmarks.py")
            return 1
        doc = json.loads(text)
        print(f"RESULT PASS benchmarks/corpus.json current ({len(doc['records'])} records, {len(doc['groups'])} groups)")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
