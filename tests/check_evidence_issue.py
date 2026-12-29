#!/usr/bin/env python3
"""Proves the evidence intake (scripts/evidence_issue.py) turns a good "Baseline evidence" issue into
evidence/<id>.json with a PR body that closes the issue, and refuses a broken form, a file the evidence
check refuses, a mismatched source, an unsafe id and a duplicate.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import evidence_issue  # noqa: E402

GOOD = json.loads((ROOT / "tests" / "fixtures" / "evidence" / "good" / "2026-10-21-sandbox-light-example.json").read_text(encoding="utf-8"))
GOOD_C25 = json.loads((ROOT / "evidence" / "bm-20261226-storage-fslogix-io-d2asv6.json").read_text(encoding="utf-8"))
BAD = json.loads((ROOT / "tests" / "fixtures" / "evidence" / "bad" / "2026-10-21-domain-in-note.json").read_text(encoding="utf-8"))
errors = []


def form(doc, source="sandbox", fence="```json"):
    """An issue body the way GitHub renders the Baseline evidence form."""
    text = doc if isinstance(doc, str) else json.dumps(doc, indent=2)
    return (f"### Source\n\n{source}\n\n### The checked evidence file\n\n{fence}\n{text}\n```\n\n"
            "### Before you submit\n\n- [X] The file passed scripts/check_evidence.py.\n")


def run(body, evidence_dir, number=7):
    event = Path(evidence_dir).parent / "event.json"
    event.write_text(json.dumps({"issue": {"number": number, "body": body, "user": {"login": "someone"}}}), encoding="utf-8")
    pr = Path(evidence_dir).parent / "pr-body.md"
    out = Path(evidence_dir).parent / "output.txt"
    out.write_text("", encoding="utf-8")
    os.environ["GITHUB_OUTPUT"] = str(out)
    code = evidence_issue.main(["--event", str(event), "--body-file", str(pr), "--evidence-dir", str(evidence_dir)])
    return code, pr, out


def expect_refused(name, body, evidence_dir, words):
    before = set(Path(evidence_dir).glob("*.json"))
    cwd = os.getcwd()
    os.chdir(Path(evidence_dir).parent)
    try:
        code, _, _ = run(body, evidence_dir)
        reason = Path("evidence-error.txt").read_text(encoding="utf-8") if code else ""
    finally:
        os.chdir(cwd)
    if code != 1:
        errors.append(f"{name}: should be refused")
    elif words not in reason:
        errors.append(f"{name}: reason {reason!r} should mention {words!r}")
    left = set(Path(evidence_dir).glob("*.json")) - before
    if left:
        errors.append(f"{name}: a refused submission left {sorted(p.name for p in left)} behind")
        for p in left:
            p.unlink()


with tempfile.TemporaryDirectory() as tmp:
    evidence_dir = Path(tmp) / "evidence"
    evidence_dir.mkdir()
    cwd = os.getcwd()
    os.chdir(tmp)
    try:
        code, pr, out = run(form(GOOD), evidence_dir)
    finally:
        os.chdir(cwd)
    written = evidence_dir / f"{GOOD['id']}.json"
    if code != 0 or not written.exists():
        errors.append("a good submission should be written to evidence/<id>.json")
    else:
        if json.loads(written.read_text(encoding="utf-8")) != GOOD:
            errors.append("the written file should equal the submitted document")
        if "Closes #7" not in pr.read_text(encoding="utf-8"):
            errors.append("the PR body should close the issue")
        if "branch=evidence/issue-7" not in out.read_text(encoding="utf-8"):
            errors.append("the branch should be named after the issue")
    expect_refused("duplicate id", form(GOOD), evidence_dir, "already exists")
    written.unlink()

    expect_refused("no file section", "### Source\n\nsandbox\n", evidence_dir, "no \"The checked evidence file\"")
    expect_refused("not JSON", form("{ not json"), evidence_dir, "isn't valid JSON")
    expect_refused("not an object", form("[1, 2]"), evidence_dir, "one JSON object")
    expect_refused("evidence check refuses it", form(BAD, source=BAD["source"]), evidence_dir, "check_evidence.py refused it")
    expect_refused("source mismatch", form(GOOD, source="estate"), evidence_dir, "the form says source")
    expect_refused("unsafe id", form({**GOOD, "id": "../../scripts/x"}), evidence_dir, "id must be")
    expect_refused("non-ASCII", form({**GOOD, "metrics": [{**GOOD["metrics"][0], "note": "caf" + chr(233)}]}), evidence_dir, "non-ASCII")
    unmapped = {**GOOD, "metrics": [{**GOOD["metrics"][0], "metric": "custom-unmapped-metric"}]}
    expect_refused("unmapped metric", form(unmapped), evidence_dir, "unmapped metric: custom-unmapped-metric")
    if evidence_issue.evidence_from_issue(form(GOOD, fence="```"))[0] != GOOD:
        errors.append("a fence without a language should still parse")

    # Control C: human review checklist, neutral wording, provenance honesty
    cwd = os.getcwd()
    os.chdir(tmp)
    try:
        code, pr, _ = run(form(GOOD), evidence_dir, number=12)
        pr_text = pr.read_text(encoding="utf-8") if code == 0 else ""
    finally:
        os.chdir(cwd)
    if code != 0:
        errors.append("Control C: good submission should succeed")
    else:
        for required in (
            "## Reviewer checklist (human only)",
            "Provenance status: declared",
            "rawArtifactSha256",
            "runRecordRef",
            "Placeholder, fixture, or unintended generated values",
            "duplicate or matching-metric flags",
            "Conflicts of interest",
            "A model never ticks these items or decides a verdict",
        ):
            if required not in pr_text:
                errors.append(f"Control C: PR body missing {required!r}")
        if pr_text.count("- [ ]") != 5:
            errors.append(f"Control C: expected 5 unchecked human checklist items, got {pr_text.count('- [ ]')}")
        for bad_word in ("fraud", "fake"):
            if bad_word in pr_text.lower():
                errors.append(f"Control C: PR body must use neutral wording (found {bad_word!r})")
    (evidence_dir / f"{GOOD['id']}.json").unlink(missing_ok=True)

    # Control C + A integration: C25 duplicate runRecordRef/rawArtifactSha256 refused cleanly;
    # distinct provenance with identical metrics accepted AND surfaced under Automated review flags.
    c25_existing = json.loads(json.dumps(GOOD_C25))
    c25_existing["id"] = "bm-20261229-existing-c25"
    c25_existing["experiment"]["runRecordRef"] = "avd-benchmark@" + ("a" * 40) + "#existing-1"
    c25_existing["experiment"]["rawArtifactSha256"] = "a" * 64
    (evidence_dir / f"{c25_existing['id']}.json").write_text(json.dumps(c25_existing, indent=2) + "\n", encoding="utf-8")

    c25_dup = json.loads(json.dumps(c25_existing))
    c25_dup["id"] = "bm-20261229-dup-c25"
    expect_refused("c25 duplicate provenance", form(c25_dup, source=c25_dup["source"]), evidence_dir, "duplicate experiment.runRecordRef")

    c25_same_metrics = json.loads(json.dumps(c25_existing))
    c25_same_metrics["id"] = "bm-20261229-same-metrics-c25"
    c25_same_metrics["experiment"]["runRecordRef"] = "avd-benchmark@" + ("b" * 40) + "#new-1"
    c25_same_metrics["experiment"]["rawArtifactSha256"] = "b" * 64
    cwd = os.getcwd()
    os.chdir(tmp)
    try:
        code, pr, _ = run(form(c25_same_metrics, source=c25_same_metrics["source"]), evidence_dir, number=13)
        pr_text = pr.read_text(encoding="utf-8") if code == 0 else ""
    finally:
        os.chdir(cwd)
    if code != 0:
        errors.append("Control C+A: C25 with distinct provenance and identical metrics should be accepted for review")
    elif "## Automated review flags" not in pr_text or "needs review" not in pr_text:
        errors.append(f"Control C+A: PR body should surface neutral identical-metrics review flag: {pr_text!r}")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print("RESULT PASS (evidence intake: 1 written, 9 refused, human checklist + review flags)")
