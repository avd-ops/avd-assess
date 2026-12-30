#!/usr/bin/env python3
"""Compare two completed SME replication scoring sheets (pure stdlib).

Reuses tools/verify_math.py::krippendorff_alpha_ordinal to report exact verdict
agreement, ordinal Krippendorff's alpha, C21 pillar score deltas, practitioner
agreement counts, doc ambiguity counts, and row-level mismatches.

This script reports descriptive statistics only. A model never decides a verdict.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import verify_math  # noqa: E402

DEFAULT_TEMPLATE = ROOT / "evals" / "sme-replication" / "packet" / "scoring-sheet.csv"
DEFAULT_REFERENCE = ROOT / "evals" / "sme-replication" / "reference-key.json"
DEFAULT_METHOD = ROOT / "method.json"

REQUIRED_COLUMNS = [
    "check_id",
    "pillar",
    "plane",
    "title",
    "public_doc_refs",
    "method_verdict",
    "practitioner_agreement",
    "doc_ambiguity",
    "notes",
]

VALID_VERDICTS = ("pass", "warn", "gap", "unknown", "not-applicable")
VALID_PRACTITIONER = (
    "agree",
    "disagree-too-strict",
    "disagree-too-lenient",
    "disagree-wrong-rule",
    "unsure",
)
VALID_AMBIGUITY = ("none", "minor", "blocking")
ORDINAL_MAP = {"gap": 1, "warn": 2, "pass": 3}


def load_template_checks(template_path):
    with Path(template_path).open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != REQUIRED_COLUMNS:
            raise ValueError(
                f"template {template_path} columns mismatch: expected {REQUIRED_COLUMNS}, got {reader.fieldnames}"
            )
        rows = list(reader)
    if not rows:
        raise ValueError(f"template {template_path} has no check rows")
    seen = set()
    ordered = []
    for row in rows:
        cid = row["check_id"].strip()
        if not cid or cid in seen:
            raise ValueError(f"template {template_path} has duplicate or empty check_id: {cid!r}")
        seen.add(cid)
        ordered.append(row)
    return ordered


def load_rater_sheet(path, expected_ids, label):
    with Path(path).open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != REQUIRED_COLUMNS:
            raise ValueError(
                f"{label} ({path}) columns mismatch: expected {REQUIRED_COLUMNS}, got {reader.fieldnames}"
            )
        rows = {}
        for lineno, row in enumerate(reader, start=2):
            cid = row["check_id"].strip()
            if cid in rows:
                raise ValueError(f"{label} line {lineno}: duplicate check_id {cid!r}")
            verdict = row["method_verdict"].strip()
            if verdict not in VALID_VERDICTS:
                raise ValueError(
                    f"{label} line {lineno} ({cid}): invalid method_verdict {verdict!r}; "
                    f"expected one of {', '.join(VALID_VERDICTS)}"
                )
            prac = row["practitioner_agreement"].strip()
            if prac and prac not in VALID_PRACTITIONER:
                raise ValueError(
                    f"{label} line {lineno} ({cid}): invalid practitioner_agreement {prac!r}; "
                    f"expected one of {', '.join(VALID_PRACTITIONER)}"
                )
            amb = row["doc_ambiguity"].strip()
            if amb and amb not in VALID_AMBIGUITY:
                raise ValueError(
                    f"{label} line {lineno} ({cid}): invalid doc_ambiguity {amb!r}; "
                    f"expected one of {', '.join(VALID_AMBIGUITY)}"
                )
            rows[cid] = {
                "check_id": cid,
                "pillar": row["pillar"].strip(),
                "plane": row["plane"].strip(),
                "title": row["title"].strip(),
                "method_verdict": verdict,
                "practitioner_agreement": prac,
                "doc_ambiguity": amb,
                "notes": row["notes"].strip(),
            }
    expected_set = set(expected_ids)
    actual_set = set(rows)
    if actual_set != expected_set:
        missing = sorted(expected_set - actual_set)
        extra = sorted(actual_set - expected_set)
        raise ValueError(f"{label} check_id set mismatch: missing={missing}, extra={extra}")
    return rows


def load_scoring_config(method_path=DEFAULT_METHOD):
    data = json.loads(Path(method_path).read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in data["checks"]}
    return by_id, data["scoring"]["weights"], data["scoring"]["warnFactor"]


def compute_pillar_scores(verdicts_by_id, template_rows, check_meta, weights, warn_factor):
    pillars = sorted({r["pillar"].strip() for r in template_rows})
    scores = {}
    for p in pillars:
        ids = [r["check_id"].strip() for r in template_rows if r["pillar"].strip() == p]
        applicable = [cid for cid in ids if verdicts_by_id[cid] != "not-applicable"]
        assessed = [cid for cid in applicable if verdicts_by_id[cid] != "unknown"]
        total_w = sum(weights[check_meta[cid]["severity"]] for cid in assessed)
        pass_w = sum(
            weights[check_meta[cid]["severity"]]
            * (1.0 if verdicts_by_id[cid] == "pass" else warn_factor if verdicts_by_id[cid] == "warn" else 0.0)
            for cid in assessed
        )
        scores[p] = {
            "applicable": len(applicable),
            "assessed": len(assessed),
            "notApplicable": len(ids) - len(applicable),
            "score": round(pass_w / total_w, 4) if total_w > 0 else None,
            "coverage": round(len(assessed) / len(applicable), 4) if applicable else None,
        }
    return scores


def compare_sheets(
    rater_a_path,
    rater_b_path,
    template_path=DEFAULT_TEMPLATE,
    reference_path=None,
    method_path=DEFAULT_METHOD,
):
    template_rows = load_template_checks(template_path)
    expected_ids = [r["check_id"].strip() for r in template_rows]
    rater_a = load_rater_sheet(rater_a_path, expected_ids, "rater_a")
    rater_b = load_rater_sheet(rater_b_path, expected_ids, "rater_b")
    check_meta, weights, warn_factor = load_scoring_config(method_path)

    ref_by_id = None
    ref_meta = None
    if reference_path is not None:
        ref_data = json.loads(Path(reference_path).read_text(encoding="utf-8"))
        ref_meta = {
            "frozenRelease": ref_data.get("frozenRelease"),
            "estate": ref_data.get("estate"),
        }
        ref_by_id = {c["check_id"]: c["expected_outcome"] for c in ref_data["checks"]}
        if set(ref_by_id) != set(expected_ids):
            raise ValueError("reference-key check_id set does not match template")

    total = len(expected_ids)
    matched = sum(1 for cid in expected_ids if rater_a[cid]["method_verdict"] == rater_b[cid]["method_verdict"])
    exact_agreement = round(matched / total, 4)

    # Ordinal Krippendorff's alpha on {gap: 1, warn: 2, pass: 3}; unknown/not-applicable -> None.
    ord_a = [ORDINAL_MAP.get(rater_a[cid]["method_verdict"]) for cid in expected_ids]
    ord_b = [ORDINAL_MAP.get(rater_b[cid]["method_verdict"]) for cid in expected_ids]
    n_ordinal = sum(1 for a, b in zip(ord_a, ord_b, strict=True) if a is not None and b is not None)
    alpha_raw = verify_math.krippendorff_alpha_ordinal([ord_a, ord_b])
    ordinal_alpha = round(alpha_raw, 4) if alpha_raw is not None else None

    pillars = sorted({r["pillar"].strip() for r in template_rows})
    per_pillar_agreement = {}
    for p in pillars:
        ids = [r["check_id"].strip() for r in template_rows if r["pillar"].strip() == p]
        p_match = sum(1 for cid in ids if rater_a[cid]["method_verdict"] == rater_b[cid]["method_verdict"])
        per_pillar_agreement[p] = {
            "matched": p_match,
            "total": len(ids),
            "agreement": round(p_match / len(ids), 4),
        }

    va = {cid: rater_a[cid]["method_verdict"] for cid in expected_ids}
    vb = {cid: rater_b[cid]["method_verdict"] for cid in expected_ids}
    scores_a = compute_pillar_scores(va, template_rows, check_meta, weights, warn_factor)
    scores_b = compute_pillar_scores(vb, template_rows, check_meta, weights, warn_factor)
    scores_ref = (
        compute_pillar_scores(ref_by_id, template_rows, check_meta, weights, warn_factor)
        if ref_by_id is not None
        else None
    )

    pillar_deltas = {}
    for p in pillars:
        sa, sb = scores_a[p]["score"], scores_b[p]["score"]
        pillar_deltas[p] = round(abs(sa - sb), 4) if sa is not None and sb is not None else None
    numeric_deltas = [d for d in pillar_deltas.values() if d is not None]
    max_pillar_score_delta = max(numeric_deltas) if numeric_deltas else None

    ref_agreement = None
    if ref_by_id is not None:
        ma = sum(1 for cid in expected_ids if va[cid] == ref_by_id[cid])
        mb = sum(1 for cid in expected_ids if vb[cid] == ref_by_id[cid])
        ref_agreement = {
            "rater_a_matched": ma,
            "rater_a_agreement": round(ma / total, 4),
            "rater_b_matched": mb,
            "rater_b_agreement": round(mb / total, 4),
        }

    def summarize_tags(rater_rows, field):
        counts = Counter(r[field] or "blank" for r in rater_rows.values())
        return dict(sorted(counts.items()))

    mismatches = []
    for cid in expected_ids:
        ra, rb = rater_a[cid], rater_b[cid]
        ref_v = ref_by_id[cid] if ref_by_id is not None else None
        differs_ab = ra["method_verdict"] != rb["method_verdict"]
        differs_ref = ref_v is not None and (ra["method_verdict"] != ref_v or rb["method_verdict"] != ref_v)
        if differs_ab or differs_ref:
            mismatches.append(
                {
                    "check_id": cid,
                    "pillar": ra["pillar"],
                    "rater_a": ra["method_verdict"],
                    "rater_b": rb["method_verdict"],
                    "reference": ref_v,
                    "rater_a_practitioner": ra["practitioner_agreement"] or "blank",
                    "rater_b_practitioner": rb["practitioner_agreement"] or "blank",
                    "rater_a_ambiguity": ra["doc_ambiguity"] or "blank",
                    "rater_b_ambiguity": rb["doc_ambiguity"] or "blank",
                    "rater_a_notes": ra["notes"],
                    "rater_b_notes": rb["notes"],
                }
            )

    return {
        "schema": "avd-assess-sme-replication-report/v1",
        "referenceMeta": ref_meta,
        "totalChecks": total,
        "matchedChecks": matched,
        "exactAgreement": exact_agreement,
        "ordinalUnitsPaired": n_ordinal,
        "ordinalMapping": ORDINAL_MAP,
        "krippendorffAlphaOrdinal": ordinal_alpha,
        "referenceAgreement": ref_agreement,
        "perPillarAgreement": per_pillar_agreement,
        "pillarScores": {
            "rater_a": scores_a,
            "rater_b": scores_b,
            "reference": scores_ref,
            "absDeltaAB": pillar_deltas,
            "maxPillarScoreDelta": max_pillar_score_delta,
        },
        "practitionerAgreement": {
            "rater_a": summarize_tags(rater_a, "practitioner_agreement"),
            "rater_b": summarize_tags(rater_b, "practitioner_agreement"),
        },
        "docAmbiguity": {
            "rater_a": summarize_tags(rater_a, "doc_ambiguity"),
            "rater_b": summarize_tags(rater_b, "doc_ambiguity"),
        },
        "mismatches": mismatches,
    }


def _fmt_score(val):
    return "n/a" if val is None else f"{val:.4f}"


def render_markdown(report):
    lines = [
        "# SME Replication Comparison Report",
        "",
        "Descriptive statistics only; a model never decides a verdict.",
        "",
        "## Summary",
        "",
        f"- **Exact agreement (all 5 outcomes):** {report['matchedChecks']}/{report['totalChecks']} ({report['exactAgreement']:.4f})",
        f"- **Ordinal Krippendorff's alpha (`gap=1, warn=2, pass=3`):** {_fmt_score(report['krippendorffAlphaOrdinal'])} (paired ordinal units: {report['ordinalUnitsPaired']}/{report['totalChecks']}; `unknown` and `not-applicable` excluded from ordinal alpha)",
        f"- **Max pillar C21 score delta (|A - B|):** {_fmt_score(report['pillarScores']['maxPillarScoreDelta'])}",
    ]
    ra_ref = report["referenceAgreement"]
    if ra_ref is not None:
        lines.append(
            f"- **Agreement vs reference key:** rater A {ra_ref['rater_a_matched']}/{report['totalChecks']} ({ra_ref['rater_a_agreement']:.4f}), "
            f"rater B {ra_ref['rater_b_matched']}/{report['totalChecks']} ({ra_ref['rater_b_agreement']:.4f})"
        )
    lines.extend(["", "## Per-pillar agreement and C21 scores", ""])
    lines.append("| Pillar | Verdict match | Score A | Score B | Ref | |A - B| | Cov A | Cov B |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for p, ag in sorted(report["perPillarAgreement"].items()):
        sa = report["pillarScores"]["rater_a"][p]
        sb = report["pillarScores"]["rater_b"][p]
        sr = report["pillarScores"]["reference"][p] if report["pillarScores"]["reference"] else None
        delta = report["pillarScores"]["absDeltaAB"][p]
        lines.append(
            f"| {p} | {ag['matched']}/{ag['total']} ({ag['agreement']:.2f}) | {_fmt_score(sa['score'])} | "
            f"{_fmt_score(sb['score'])} | {_fmt_score(sr['score'] if sr else None)} | {_fmt_score(delta)} | "
            f"{_fmt_score(sa['coverage'])} | {_fmt_score(sb['coverage'])} |"
        )
    lines.extend(["", "## Practitioner agreement counts", ""])
    lines.append(f"- Rater A: `{json.dumps(report['practitionerAgreement']['rater_a'], sort_keys=True)}`")
    lines.append(f"- Rater B: `{json.dumps(report['practitionerAgreement']['rater_b'], sort_keys=True)}`")
    lines.extend(["", "## Doc ambiguity counts", ""])
    lines.append(f"- Rater A: `{json.dumps(report['docAmbiguity']['rater_a'], sort_keys=True)}`")
    lines.append(f"- Rater B: `{json.dumps(report['docAmbiguity']['rater_b'], sort_keys=True)}`")
    lines.extend(["", f"## Mismatches ({len(report['mismatches'])})", ""])
    if not report["mismatches"]:
        lines.append("None.")
    else:
        lines.append("| Check | Pillar | Rater A | Rater B | Ref | Ambiguity (A / B) | Notes (A / B) |")
        lines.append("|---|---|---|---|---|---|---|")
        for m in report["mismatches"]:
            ref_txt = m["reference"] if m["reference"] is not None else "n/a"
            notes = f"{m['rater_a_notes']} / {m['rater_b_notes']}".replace("|", "/")
            lines.append(
                f"| `{m['check_id']}` | {m['pillar']} | {m['rater_a']} | {m['rater_b']} | {ref_txt} | "
                f"{m['rater_a_ambiguity']} / {m['rater_b_ambiguity']} | {notes} |"
            )
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Compare two completed SME replication scoring sheets.")
    ap.add_argument("--rater-a", required=True, help="Path to rater A completed scoring-sheet CSV")
    ap.add_argument("--rater-b", required=True, help="Path to rater B completed scoring-sheet CSV")
    ap.add_argument("--template", default=str(DEFAULT_TEMPLATE), help="Path to blank scoring-sheet.csv template")
    ap.add_argument("--reference", default=None, help="Optional path to reference-key.json")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    ap.add_argument("--out", default=None, help="Optional output file path (stdout if omitted)")
    args = ap.parse_args(argv)

    ref_path = args.reference
    if ref_path is None and DEFAULT_REFERENCE.is_file():
        ref_path = str(DEFAULT_REFERENCE)

    try:
        report = compare_sheets(args.rater_a, args.rater_b, args.template, ref_path)
    except (OSError, ValueError, json.JSONDecodeError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    output = (
        json.dumps(report, indent=2) + "\n"
        if args.format == "json"
        else render_markdown(report)
    )
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
