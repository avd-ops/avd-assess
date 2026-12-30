#!/usr/bin/env python3
"""Validates the zero-spend SME scoring replication packet and comparison CLI.

Checks:
1. evals/sme-replication/packet/estate-facts.json matches C11 schema.
2. packet/ contains no spoiler files, and packet/scoring-sheet.csv is blank with
   20 checks (4 per pillar), exact method.json metadata, and valid public doc paths.
3. Evaluating method.json rules over packet/estate-facts.json reproduces
   reference-key.json outcomes and C21 pillar scores, covering all 5 outcomes.
4. scripts/compare_sme_replication.py handles identical raters, partial
   disagreement, and invalid verdict rejection.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import csv
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "evals" / "sme-replication" / "packet"
FACTS_PATH = PACKET_DIR / "estate-facts.json"
SHEET_PATH = PACKET_DIR / "scoring-sheet.csv"
REF_PATH = ROOT / "evals" / "sme-replication" / "reference-key.json"
SCHEMA_PATH = ROOT / "contracts" / "schemas" / "current-state-facts.schema.json"
METHOD_PATH = ROOT / "method.json"
COMPARE_SCRIPT = ROOT / "scripts" / "compare_sme_replication.py"

sys.path.insert(0, str(ROOT / "scripts"))
import compare_sme_replication  # noqa: E402

RANK = {"gap": 3, "warn": 2, "unknown": 1, "pass": 0}


def _resolve_targets(node, parts):
    if not parts:
        return [node]
    head, *rest = parts
    if head == "*":
        if isinstance(node, list):
            out = []
            for item in node:
                out.extend(_resolve_targets(item, rest))
            return out
        if isinstance(node, dict):
            out = []
            for item in node.values():
                out.extend(_resolve_targets(item, rest))
            return out
        return []
    if isinstance(node, dict) and head in node:
        return _resolve_targets(node[head], rest)
    return []


def _get_field(obj, path):
    cur = obj
    for part in path.split("/"):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _eval_predicate(actual, pred):
    if actual is None:
        return None
    if "eq" in pred:
        return actual == pred["eq"]
    if "in" in pred:
        return actual in pred["in"]
    if "min" in pred:
        return actual >= pred["min"]
    if "max" in pred:
        return actual <= pred["max"]
    raise ValueError(f"unsupported predicate: {pred}")


def eval_rule(rule, facts):
    parts = [p for p in rule["each"].split("/") if p]
    targets = _resolve_targets(facts, parts)
    where = rule.get("where", {})
    matched = []
    where_unknown = False
    for target in targets:
        if not where:
            matched.append(target)
            continue
        ok = True
        saw_none = False
        for field, pred in where.items():
            res = _eval_predicate(_get_field(target, field), pred)
            if res is None:
                saw_none = True
                ok = False
            elif not res:
                ok = False
                break
        if ok:
            matched.append(target)
        elif saw_none:
            where_unknown = True

    if not matched:
        return "unknown" if where_unknown else "not-applicable"

    outcomes = []
    on_fail = rule["onFail"]
    for target in matched:
        t_outcome = "pass"
        for field, pred in rule["expect"].items():
            res = _eval_predicate(_get_field(target, field), pred)
            if res is None:
                cur = "unknown"
            elif res:
                cur = "pass"
            else:
                cur = on_fail
            if RANK[cur] > RANK[t_outcome]:
                t_outcome = cur
        outcomes.append(t_outcome)
    return max(outcomes, key=lambda o: RANK[o])


def _write_csv(path, rows):
    with Path(path).open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=compare_sme_replication.REQUIRED_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def main():
    errors = []

    # 1. Validate estate-facts.json against C11 schema.
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    facts = json.loads(FACTS_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for err in validator.iter_errors(facts):
        errors.append(f"C11 schema error at {list(err.path)}: {err.message}")

    # 2. Spoiler isolation and scoring-sheet.csv template validation.
    packet_files = sorted(p.name for p in PACKET_DIR.iterdir())
    expected_packet_files = ["README.md", "estate-facts.json", "estate-profile.md", "scoring-sheet.csv"]
    if packet_files != expected_packet_files:
        errors.append(f"packet/ files mismatch: expected {expected_packet_files}, got {packet_files}")

    method = json.loads(METHOD_PATH.read_text(encoding="utf-8"))
    check_by_id = {c["id"]: c for c in method["checks"]}
    template_rows = compare_sme_replication.load_template_checks(SHEET_PATH)
    if len(template_rows) != 20:
        errors.append(f"expected 20 checks in scoring-sheet.csv, got {len(template_rows)}")

    pillar_counts = Counter(r["pillar"] for r in template_rows)
    expected_pillars = {"cost": 4, "operations": 4, "performance": 4, "reliability": 4, "security": 4}
    if dict(pillar_counts) != expected_pillars:
        errors.append(f"pillar distribution mismatch: expected {expected_pillars}, got {dict(pillar_counts)}")

    for row in template_rows:
        cid = row["check_id"]
        if cid not in check_by_id:
            errors.append(f"unknown check_id in template: {cid}")
            continue
        mc = check_by_id[cid]
        for col, key in (("pillar", "pillar"), ("plane", "plane"), ("title", "title")):
            if row[col] != mc[key]:
                errors.append(f"{cid}: template {col} {row[col]!r} != method.json {mc[key]!r}")
        for col in ("method_verdict", "practitioner_agreement", "doc_ambiguity", "notes"):
            if row[col] != "":
                errors.append(f"{cid}: template column {col} must be blank, got {row[col]!r}")
        doc_refs = [x.strip() for x in row["public_doc_refs"].split(";") if x.strip()]
        if not doc_refs:
            errors.append(f"{cid}: public_doc_refs is empty")
        for ref in doc_refs:
            if not (ROOT / ref).is_file():
                errors.append(f"{cid}: public_doc_ref does not exist: {ref}")
            if ref == "method.json" or "reference-key" in ref:
                errors.append(f"{cid}: forbidden spoiler ref in public_doc_refs: {ref}")

    # 3. Deterministic rule evaluation matches reference-key.json and covers all 5 outcomes.
    ref = json.loads(REF_PATH.read_text(encoding="utf-8"))
    ref_ids = [c["check_id"] for c in ref["checks"]]
    tpl_ids = [r["check_id"] for r in template_rows]
    if ref_ids != tpl_ids:
        errors.append("reference-key.json check order/set does not match scoring-sheet.csv")

    eval_outcomes = {}
    for entry in ref["checks"]:
        cid = entry["check_id"]
        actual = eval_rule(check_by_id[cid]["rule"], facts)
        eval_outcomes[cid] = actual
        if actual != entry["expected_outcome"]:
            errors.append(
                f"{cid}: evaluated outcome {actual!r} != reference-key {entry['expected_outcome']!r}"
            )

    seen_outcomes = set(eval_outcomes.values())
    required_outcomes = set(compare_sme_replication.VALID_VERDICTS)
    if seen_outcomes != required_outcomes:
        errors.append(f"expected all 5 outcomes {sorted(required_outcomes)}, got {sorted(seen_outcomes)}")

    computed_pillars = compare_sme_replication.compute_pillar_scores(
        eval_outcomes,
        template_rows,
        check_by_id,
        method["scoring"]["weights"],
        method["scoring"]["warnFactor"],
    )
    if computed_pillars != ref["pillarScores"]:
        errors.append(f"pillarScores mismatch: computed {computed_pillars} != reference {ref['pillarScores']}")

    # 4. Test scripts/compare_sme_replication.py on synthetic rater CSVs.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        ref_map = {c["check_id"]: c["expected_outcome"] for c in ref["checks"]}

        def make_rows(overrides=None):
            overrides = overrides or {}
            out = []
            for r in template_rows:
                cid = r["check_id"]
                item = dict(r)
                verdict, prac, amb, notes = overrides.get(cid, (ref_map[cid], "agree", "none", ""))
                item["method_verdict"] = verdict
                item["practitioner_agreement"] = prac
                item["doc_ambiguity"] = amb
                item["notes"] = notes
                out.append(item)
            return out

        rater_a_path = tmp_dir / "rater_a.csv"
        rater_b_same = tmp_dir / "rater_b_same.csv"
        rater_b_diff = tmp_dir / "rater_b_diff.csv"
        rater_bad = tmp_dir / "rater_bad.csv"

        _write_csv(rater_a_path, make_rows())
        _write_csv(rater_b_same, make_rows())
        _write_csv(
            rater_b_diff,
            make_rows(
                {
                    "asm-files-smb-gcm": ("warn", "disagree-too-strict", "minor", "pref treat AES-256 only as warn"),
                    "asm-m365-teams-vdi-optimization": ("pass", "unsure", "blocking", "assumed enabled"),
                    "asm-drive-usb-redirection-off": ("gap", "disagree-too-lenient", "none", "default should be gap"),
                }
            ),
        )
        _write_csv(rater_bad, make_rows({"asm-files-smb-gcm": ("bad-verdict", "agree", "none", "")}))

        rep_same = compare_sme_replication.compare_sheets(rater_a_path, rater_b_same, SHEET_PATH, REF_PATH)
        if rep_same["exactAgreement"] != 1.0:
            errors.append(f"identical raters exactAgreement expected 1.0, got {rep_same['exactAgreement']}")
        if rep_same["krippendorffAlphaOrdinal"] != 1.0:
            errors.append(f"identical raters alpha expected 1.0, got {rep_same['krippendorffAlphaOrdinal']}")
        if rep_same["mismatches"]:
            errors.append(f"identical raters expected 0 mismatches, got {len(rep_same['mismatches'])}")
        if rep_same["pillarScores"]["maxPillarScoreDelta"] != 0.0:
            errors.append("identical raters expected maxPillarScoreDelta 0.0")

        rep_diff = compare_sme_replication.compare_sheets(rater_a_path, rater_b_diff, SHEET_PATH, REF_PATH)
        if rep_diff["exactAgreement"] != 0.85:
            errors.append(f"partial disagreement exactAgreement expected 0.85, got {rep_diff['exactAgreement']}")
        alpha_diff = rep_diff["krippendorffAlphaOrdinal"]
        if alpha_diff is None or not (alpha_diff < 1.0):
            errors.append(f"partial disagreement alpha expected < 1.0, got {alpha_diff}")
        if len(rep_diff["mismatches"]) != 3:
            errors.append(f"partial disagreement expected 3 mismatches, got {len(rep_diff['mismatches'])}")
        if rep_diff["docAmbiguity"]["rater_b"].get("blocking") != 1:
            errors.append("partial disagreement expected 1 blocking doc_ambiguity for rater_b")
        if rep_diff["practitionerAgreement"]["rater_b"].get("disagree-too-strict") != 1:
            errors.append("partial disagreement expected 1 disagree-too-strict for rater_b")
        if rep_diff["pillarScores"]["maxPillarScoreDelta"] <= 0.0:
            errors.append("partial disagreement expected maxPillarScoreDelta > 0.0")

        proc_ok = subprocess.run(
            [sys.executable, str(COMPARE_SCRIPT), "--rater-a", str(rater_a_path), "--rater-b", str(rater_b_diff)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc_ok.returncode != 0 or "SME Replication Comparison Report" not in proc_ok.stdout:
            errors.append(f"compare CLI markdown run failed: rc={proc_ok.returncode}, stderr={proc_ok.stderr}")

        proc_bad = subprocess.run(
            [sys.executable, str(COMPARE_SCRIPT), "--rater-a", str(rater_a_path), "--rater-b", str(rater_bad)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc_bad.returncode == 0:
            errors.append("compare CLI must reject invalid verdict with non-zero exit code")

    if errors:
        print("\n".join(f"RESULT FAIL {e}" for e in errors))
        return 1
    print(
        f"RESULT PASS (SME replication packet: 20 checks, 5 pillars, "
        f"outcomes {dict(sorted(Counter(eval_outcomes.values()).items()))}, "
        f"compare CLI verified)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
