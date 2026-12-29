#!/usr/bin/env python3
"""Turns an accepted "Baseline evidence" issue into a pull request (gap:evidence-intake, step 4). When a
maintainer adds the accepted label to an evidence issue, .github/workflows/evidence-intake.yml runs this:
it takes the JSON file from the issue form, refuses anything scripts/check_evidence.py refuses, and writes
evidence/<id>.json for the workflow to commit. Issue text is untrusted: it is only parsed as JSON and
written under a name the schema's id pattern allows; nothing merges without a person reviewing the PR.

  python3 scripts/evidence_issue.py --event "$GITHUB_EVENT_PATH" --body-file pr-body.md

Writes branch= and title= to $GITHUB_OUTPUT. On a refusal it writes the reason to evidence-error.txt
and exits 1, so the workflow can tell the submitter what to fix.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_evidence  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FILE_HEADING = "The checked evidence file"
SOURCE_HEADING = "Source"
ID = re.compile(check_evidence.SCHEMA["properties"]["id"]["pattern"])  # also the file name
C25_ID = re.compile(check_evidence.BENCHMARK_SCHEMA["properties"]["id"]["pattern"])
UNMAPPED_METRIC = re.compile(
    r"^metric '([a-z0-9-]{3,48})' isn't in the gold-standard registry or the checker's list$"
)


class Refused(Exception):
    pass


def section(body, heading):
    """The text under one '### heading' of a GitHub issue form, or None."""
    m = re.search(rf"^###\s+{re.escape(heading)}\s*$(.*?)(?=^###\s|\Z)", body or "", re.M | re.S)
    return m.group(1).strip() if m else None


def evidence_from_issue(body):
    """The submitted document and the form's Source answer; Refused when the form isn't usable."""
    text = section(body, FILE_HEADING)
    if not text:
        raise Refused(f'the issue has no "{FILE_HEADING}" section')
    fenced = re.fullmatch(r"```(?:json)?\s*\n(.*?)\n?```", text, re.S)
    raw = fenced.group(1) if fenced else text
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise Refused(f"the evidence file isn't valid JSON ({e.msg}, line {e.lineno})") from None
    if not isinstance(doc, dict):
        raise Refused("the evidence file must be one JSON object")
    return doc, (section(body, SOURCE_HEADING) or "").strip()


def write_evidence(doc, source, evidence_dir, review_flags_out=None):
    """Checks the document and writes it to evidence_dir/<id>.json; returns the path."""
    eid = doc.get("id")
    schema_str = doc.get("schema")
    is_c25 = isinstance(schema_str, str) and schema_str.startswith("avd-benchmark-result/")
    id_pat = C25_ID if is_c25 else ID
    if not isinstance(eid, str) or not id_pat.fullmatch(eid):
        if is_c25:
            raise Refused("the file's id must match bm-YYYYMMDD-<slug>")
        raise Refused("the file's id must be the submission date plus a short slug, like 2026-10-21-sandbox-light")
    if source and doc.get("source") != source:
        raise Refused(f"the form says source {source!r} but the file says {doc.get('source')!r}")
    path = evidence_dir / f"{eid}.json"
    if path.exists():
        raise Refused(f"evidence/{eid}.json already exists; give the submission a new id")
    # ensure_ascii=False keeps any non-ASCII text visible to the check instead of escaping it.
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    problems = check_evidence.check(path)
    if problems:
        path.unlink()
        unmapped = [m.group(1) for p in problems for m in [UNMAPPED_METRIC.fullmatch(p)] if m]
        hint = ""
        if unmapped:
            names = ", ".join(unmapped)
            hint = f" (unmapped metric: {names}; see gaps/evidence-intake.md to propose a gap or registry entry)"
        raise Refused("scripts/check_evidence.py refused it: " + "; ".join(problems) + hint)
    dup_errors, review_flags = check_evidence.check_corpus([path], baseline_dir=evidence_dir)
    if dup_errors.get(path):
        path.unlink()
        raise Refused("scripts/check_evidence.py refused it: " + "; ".join(dup_errors[path]))
    if review_flags_out is not None:
        review_flags_out.extend(review_flags)
    return path


def pr_body(issue, path, review_flags=None):
    login = (issue.get("user") or {}).get("login", "unknown")
    lines = [
        f"Adds `{path.name}` from the Baseline evidence issue #{issue['number']}, submitted by `{login}`.",
        "",
        "Opened by the evidence-intake workflow after a maintainer labeled the issue `accepted`. The file",
        "passed `scripts/check_evidence.py`; a person still reviews the numbers and merges",
        "(gap:evidence-intake). PRs opened by the workflow token don't start other workflows: close and",
        "reopen this PR to run CI.",
        "",
        "Provenance status: declared (offline check verifies format and distinctness only; declared is not proof).",
        "",
    ]
    if review_flags:
        lines.append("## Automated review flags")
        lines.append("")
        for flag in review_flags:
            lines.append(f"- {flag}")
        lines.append("")
    lines.extend([
        "## Reviewer checklist (human only)",
        "",
        "- [ ] Raw artifact seen and `rawArtifactSha256` recomputed (or N/A for estate aggregates)",
        "- [ ] Run reference (`runRecordRef`) opened and confirmed to match configuration and metrics",
        "- [ ] Placeholder, fixture, or unintended generated values ruled out",
        "- [ ] Any duplicate or matching-metric flags reviewed and explained",
        "- [ ] Conflicts of interest and collection scope stated",
        "",
        "A person completes this checklist before merge. A model never ticks these items or decides a verdict.",
        "",
        f"Closes #{issue['number']}",
        "",
    ])
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--event", required=True)
    ap.add_argument("--body-file", required=True)
    ap.add_argument("--evidence-dir", default=str(ROOT / "evidence"))
    args = ap.parse_args(argv)
    issue = json.loads(Path(args.event).read_text(encoding="utf-8"))["issue"]
    review_flags = []
    try:
        doc, source = evidence_from_issue(issue.get("body"))
        path = write_evidence(doc, source, Path(args.evidence_dir), review_flags_out=review_flags)
    except Refused as e:
        Path("evidence-error.txt").write_text(str(e), encoding="utf-8")
        print(f"RESULT REFUSED {e}")
        return 1
    Path(args.body_file).write_text(pr_body(issue, path, review_flags=review_flags), encoding="utf-8")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"branch=evidence/issue-{issue['number']}\ntitle=Evidence: {doc['id']} (#{issue['number']})\n")
    print(f"RESULT WROTE {path.relative_to(path.parent.parent)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
