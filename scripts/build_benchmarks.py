#!/usr/bin/env python3
"""Aggregates validated C25 benchmark records (evidence/*/*.json) and benchmark profiles
(benchmarks/profiles.yaml) into benchmarks/corpus.json using the run (one C25 record with
a distinct runRecordRef) as the unit of analysis.

  python3 scripts/build_benchmarks.py           # write benchmarks/corpus.json
  python3 scripts/build_benchmarks.py --check   # fail if benchmarks/corpus.json is stale

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import json
import statistics
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import verify_math  # noqa: E402

PROFILES_PATH = ROOT / "benchmarks" / "profiles.yaml"
PREDICATES_PATH = ROOT / "predicates.json"
EVIDENCE_DIR = ROOT / "evidence"
OUT = ROOT / "benchmarks" / "corpus.json"

UNIT_DECIMALS = verify_math.UNIT_DECIMALS
_round_for_unit = verify_math.round_for_unit


def _median(vals, unit=None):
    if not vals:
        return None
    m = statistics.median(vals)
    return _round_for_unit(m, unit) if unit else round(m, 2)


def _iqr(vals, unit=None):
    if not vals:
        return None
    diff = verify_math.iqr_hf7(vals)
    return _round_for_unit(diff, unit) if unit else round(diff, 2)


def _has_stats(rec):
    return verify_math.has_complete_stats(rec)


def _run_ref(rec):
    return (rec.get("experiment") or {}).get("runRecordRef")


def _raw_hash(rec):
    return (rec.get("experiment") or {}).get("rawArtifactSha256")


def _batch_id(rec):
    return (rec.get("experiment") or {}).get("batchId")


def _distinct_run_count(records):
    refs = {_run_ref(r) for r in records if _run_ref(r)}
    return len(refs)


def _distinct_batch_count(records):
    batches = {_batch_id(r) for r in records if _batch_id(r)}
    return len(batches)


def _group_maturity(records):
    # field-validated is never inferred from public record counts (Decision 0035 section 2 / C1);
    # replicated requires >= 5 runs with distinct runRecordRef, distinct rawArtifactSha256,
    # >= 3 distinct explicit C17 batchId values, clean lifecycleAttestation, valid telemetryIntegrity,
    # and complete statistical dispersion (docs/math-spec.md M3.1).
    valid = [
        r for r in records
        if _run_ref(r)
        and _raw_hash(r)
        and _has_stats(r)
        and verify_math.has_clean_lifecycle(r)
        and verify_math.is_telemetry_integrity_valid(r)
    ]
    refs = {_run_ref(r) for r in valid}
    hashes = {_raw_hash(r) for r in valid}
    batches = {_batch_id(r) for r in valid if _batch_id(r)}
    if (
        len(records) >= 5
        and len(valid) == len(records)
        and len(refs) == len(valid)
        and len(hashes) == len(valid)
        and len(batches) >= 3
    ):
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


def _paired_stats(b_vals, t_vals):
    """Exact Fraction paired sign-flip permutation test + matched constant-shift inversion CI."""
    res = verify_math.paired_sign_flip_exact(b_vals, t_vals)
    ci = verify_math.paired_sign_flip_inversion_ci(b_vals, t_vals)
    out = {
        "pairCount": res["pairCount"],
        "signFlipP": round(res["pValue"], 6),
        "meanDiff": round(res["meanDiff"], 4),
        "medianDiff": round(res["medianDiff"], 4),
        "zeroTies": res["zeroTies"],
        "inversionCi95": (
            {"low": round(ci["low"], 4), "high": round(ci["high"], 4)}
            if ci is not None
            else None
        ),
        "ciContiguous": ci["contiguous"] if ci is not None else None,
        "ciReason": None if ci is not None else "unbounded-insufficient-N",
    }
    return out


def _group_key(r):
    prof = r["profile"]
    env = r["environment"]
    major = str(prof["version"]).split(".")[0]
    profile_storage_sku = (
        (env.get("profileStorageSku") or "unspecified")
        if prof["id"] == "storage-fslogix-io"
        else "unspecified"
    )
    return (
        prof["id"],
        int(major),
        env.get("vmSku"),
        env.get("osDiskType"),
        env.get("wdotProfile") or "unspecified",
        env.get("joinType"),
        prof.get("workloadClass") or "unspecified",
        profile_storage_sku,
    )


def build_corpus(evidence_dir=EVIDENCE_DIR, profiles_path=PROFILES_PATH, predicates_path=PREDICATES_PATH):
    profiles_doc = yaml.safe_load(profiles_path.read_text(encoding="utf-8")) or {}
    profiles = profiles_doc.get("profiles") or []
    profile_by_id = {p["id"]: p for p in profiles if p.get("id")}
    predicates = verify_math.load_predicates(predicates_path) if predicates_path and Path(predicates_path).exists() else []
    group_preds = [pr for pr in predicates if pr.get("scope") == "group"]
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
            if doc.get("schema") != "avd-benchmark-result/v2":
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
        pid, major, sku, disk, wdot, join, wclass, psku = key
        src_counts = {}
        for r in recs:
            s = r["source"]
            src_counts[s] = src_counts.get(s, 0) + 1
        maturity = _group_maturity(recs)
        pverdicts = [
            verify_math.evaluate_group_predicate(pr, recs, maturity)
            for pr in group_preds
            if not pr.get("profiles") or pid in pr["profiles"]
        ]
        pverdicts.sort(key=lambda item: item["predicateId"])
        groups.append({
            "profileId": pid,
            "profileMajorVersion": major,
            "vmSku": sku,
            "osDiskType": disk,
            "wdotProfile": wdot,
            "joinType": join,
            "workloadClass": wclass,
            "profileStorageSku": psku,
            "recordIds": [r["id"] for r in recs],
            "recordCount": len(recs),
            "distinctRunCount": _distinct_run_count(recs),
            "sources": dict(sorted(src_counts.items())),
            "maturity": maturity,
            "predicateVerdicts": pverdicts,
            "metrics": _summarize_metrics(recs, metric_units),
        })

    # Strict 1-to-1 paired comparisons (docs/math-spec.md M3.1-M3.3):
    # every treatment record must reference a unique baseline record of matching profile and factor.
    arm_pairs = {}
    missing_baselines = []
    invalid_pairings = []
    seen_baseline_ids = {}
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
        base_exp = base_rec.get("experiment") or {}
        if base_id in seen_baseline_ids:
            invalid_pairings.append({
                "treatmentIds": [seen_baseline_ids[base_id], r["id"]],
                "baselineIds": [base_id],
                "factor": exp.get("factor"),
                "statisticalStatus": "invalid-pairing",
                "reason": "duplicate-pairedBaselineId",
                "comparisons": {},
            })
            continue
        if base_exp.get("role") != "baseline" or base_rec["profile"]["id"] != r["profile"]["id"]:
            invalid_pairings.append({
                "treatmentIds": [r["id"]],
                "baselineIds": [base_id],
                "factor": exp.get("factor"),
                "statisticalStatus": "invalid-pairing",
                "reason": "role-or-profile-mismatch",
                "comparisons": {},
            })
            continue
        seen_baseline_ids[base_id] = r["id"]
        pair_key = (_group_key(base_rec), _group_key(r), exp.get("factor") or "unspecified")
        arm_pairs.setdefault(pair_key, {"pairs": []})["pairs"].append((base_rec, r))

    paired = list(missing_baselines) + list(invalid_pairings)
    for pair_key in sorted(arm_pairs):
        bkey, tkey, factor = pair_key
        pairs = sorted(arm_pairs[pair_key]["pairs"], key=lambda pr: pr[1]["id"])
        base_recs = [pr[0] for pr in pairs]
        treat_recs = [pr[1] for pr in pairs]
        n_pairs = len(pairs)
        all_recs = base_recs + treat_recs
        nb_runs = _distinct_run_count(base_recs)
        nt_runs = _distinct_run_count(treat_recs)
        n_batches = _distinct_batch_count(all_recs)
        replicated_pair = (
            n_pairs >= 6
            and nb_runs == n_pairs
            and nt_runs == n_pairs
            and len({_raw_hash(x) for x in all_recs if _raw_hash(x)}) == len(all_recs)
            and n_batches >= 3
            and all(
                _has_stats(x) and verify_math.has_clean_lifecycle(x) and verify_math.is_telemetry_integrity_valid(x)
                for x in all_recs
            )
        )

        prof_cfg = profile_by_id.get(bkey[0]) or {}
        primary_ep = prof_cfg.get("primaryEndpoint")
        secondary_eps = prof_cfg.get("secondaryEndpoints") or []
        ordered_eps = ([primary_ep] if primary_ep else []) + list(secondary_eps)

        comparisons = {}
        shared_metrics = sorted(
            {k for r in base_recs for k in (r.get("metrics") or {})}
            & {k for r in treat_recs for k in (r.get("metrics") or {})}
        )
        for mname in shared_metrics:
            unit = metric_units.get(mname)
            m_out = {}
            for q in ("p95", "p50"):
                q_pairs = [
                    (b["metrics"][mname][q], t["metrics"][mname][q])
                    for b, t in pairs
                    if isinstance(b["metrics"].get(mname), dict)
                    and isinstance(t["metrics"].get(mname), dict)
                    and q in b["metrics"][mname]
                    and q in t["metrics"][mname]
                ]
                if not q_pairs:
                    continue
                b_vals = [x[0] for x in q_pairs]
                t_vals = [x[1] for x in q_pairs]
                b_med = statistics.median(b_vals)
                t_med = statistics.median(t_vals)
                entry = {
                    "pairCount": len(q_pairs),
                    "baselineMedian": _round_for_unit(b_med, unit),
                    "treatmentMedian": _round_for_unit(t_med, unit),
                    "diffMedian": _round_for_unit(t_med - b_med, unit),
                    "confirmatory": False,
                    "holmAdjustedP": None,
                }
                entry.update(_paired_stats(b_vals, t_vals))
                m_out[q] = entry
            if m_out:
                comparisons[mname] = m_out

        if replicated_pair and ordered_eps:
            max_m = verify_math.max_holm_endpoints(n_pairs, zero_ties=0)
            family = []
            for ep in ordered_eps[:max_m]:
                mname, stat = ep["metric"], ep["statistic"]
                slot = (comparisons.get(mname) or {}).get(stat)
                if slot is not None:
                    family.append(slot)
            if family:
                adj = verify_math.holm_bonferroni([s["signFlipP"] for s in family])
                for slot, ap in zip(family, adj):
                    slot["confirmatory"] = True
                    slot["holmAdjustedP"] = round(ap, 6)

        paired.append({
            "factor": factor,
            "baselineGroup": {"profileId": bkey[0], "vmSku": bkey[2], "osDiskType": bkey[3], "wdotProfile": bkey[4]},
            "treatmentGroup": {"profileId": tkey[0], "vmSku": tkey[2], "osDiskType": tkey[3], "wdotProfile": tkey[4]},
            "baselineRecordIds": [r["id"] for r in base_recs],
            "treatmentRecordIds": [r["id"] for r in treat_recs],
            "pairCount": n_pairs,
            "distinctBatchCount": n_batches,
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
            "primaryEndpoint": prof.get("primaryEndpoint"),
            "secondaryEndpoints": prof.get("secondaryEndpoints") or [],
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
                "provenanceStatus": "declared",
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
