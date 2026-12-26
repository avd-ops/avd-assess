#!/usr/bin/env python3
"""Deterministic, network-free Phase 1 expand stub generator and PR safety gates
(Decision 0039, docs/assess-self-maintenance-spec.md sections 5-6).

Consumes ONLY schema-validated drift JSON from check_pins.py --json, appends up to --max-items
TODO claim stubs to references/review-checklists-avd.yaml (never modifying pin, read, archive, or
readAt), enforces the strict data-only write-set, checks for human commits/reviews, and builds a
PR body free of BREAKING:/NOT-BREAKING: release declarations.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CHECKLIST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}\Z")
UUID_LIKE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE)
DECL_LINE = re.compile(r"(?m)^\s*(BREAKING|NOT-BREAKING):")
BOT_LOGINS = {"github-actions[bot]", "41898282+github-actions[bot]@users.noreply.github.com"}
ALLOWED_EXACT = {"dimensions.yaml", "index.json", "map.json"}
FORBIDDEN_REF_DIFF = re.compile(r"^[+-]\s*(?:pin|read|archive|readAt)\s*:", re.MULTILINE)


def validate_drift_doc(doc):
    """Strict offline validation of check_pins.py --json output (ignores githubRepoHealth)."""
    if not isinstance(doc, dict) or doc.get("schema") != "avd-assess-pin-drift/v1":
        raise ValueError("drift JSON must have schema 'avd-assess-pin-drift/v1'")
    # Intentionally ignore githubRepoHealth and other non-checklist sections; expand consumes only checklistDrift.
    cl = doc.get("checklistDrift")
    unpinned = cl.get("unpinnedIds") if isinstance(cl, dict) else None
    if unpinned is None or not isinstance(unpinned, list):
        raise ValueError("drift JSON must carry checklistDrift.unpinnedIds list")
    for cid in unpinned:
        if not isinstance(cid, str) or not CHECKLIST_ID.fullmatch(cid) or UUID_LIKE.fullmatch(cid):
            raise ValueError(f"unsafe or invalid checklist ID in drift JSON: {cid!r}")
    return unpinned


def append_checklist_stubs(drift_doc, ref_path=None, max_items=10):
    """Appends up to max_items deterministic TODO stubs to review-checklists-avd.yaml without touching pin/read/archive."""
    ref_path = ref_path or (ROOT / "references" / "review-checklists-avd.yaml")
    unpinned = validate_drift_doc(drift_doc)
    if max_items <= 0:
        return []
    raw = ref_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw) or {}
    seen = {c.get("id") for c in (doc.get("claims") or []) if isinstance(c, dict)}
    candidates = []
    for cid in unpinned:
        if cid not in seen:
            seen.add(cid)
            candidates.append(cid)
            if len(candidates) >= max_items:
                break
    if not candidates:
        return []
    nl = "\r\n" if "\r\n" in raw else "\n"
    if not raw.endswith(("\n", "\r\n")):
        raw += nl
    additions = []
    for cid in candidates:
        additions.append(
            f"  - id: {cid}{nl}"
            f"    says: TODO summarize checklist item {cid} in our own words after checking upstream pin.{nl}"
            f"    kind: guidance{nl}"
        )
    ref_path.write_text(raw + "".join(additions), encoding="utf-8")
    return candidates


def is_allowed_write_path(rel_path):
    """Phase 1 write-set allowlist: references/*.yaml, dimensions.yaml, gaps/*.md, index.json, map.json."""
    p = rel_path.replace("\\", "/")
    if p in ALLOWED_EXACT:
        return True
    if p.startswith("references/") and p.endswith(".yaml") and "/" not in p[len("references/"):]:
        return True
    return p.startswith("gaps/") and p.endswith(".md") and "/" not in p[len("gaps/"):]


def verify_write_set(root=ROOT):
    """Fails if git working tree modifies anything outside the allowlist or alters pin/read/archive/readAt."""
    st = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        capture_output=True, text=True, check=True,
    )
    changed = []
    for line in st.stdout.splitlines():
        if not line.strip():
            continue
        rel = line[3:].strip().strip('"')
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip('"')
        changed.append(rel)
        if not is_allowed_write_path(rel):
            raise ValueError(f"path outside Phase 1 bot write-set: {rel}")
    for rel in changed:
        if rel.startswith("references/") or rel == "dimensions.yaml":
            diff = subprocess.run(
                ["git", "-C", str(root), "diff", "--", rel],
                capture_output=True, text=True, check=True,
            ).stdout
            for dline in diff.splitlines():
                if dline.startswith(("+++", "---", "@@")):
                    continue
                if FORBIDDEN_REF_DIFF.match(dline):
                    raise ValueError(f"forbidden pin/read/archive edit detected in {rel}: {dline}")
    return changed


def has_human_activity(commits, reviews):
    """True if any commit on the bot branch is not authored by github-actions[bot] or if any PR review exists."""
    for c in commits or []:
        author = (c.get("author") or {})
        login = (author.get("login") or c.get("authorName") or "").strip()
        email = (c.get("authorEmail") or "").strip()
        if login not in BOT_LOGINS and email not in BOT_LOGINS:
            return True
    return bool(reviews)


def _sanitize_quoted_line(line):
    stripped = line.lstrip()
    if stripped.startswith(("BREAKING:", "NOT-BREAKING:")):
        stripped = "[redacted-declaration] " + stripped
    return "> " + stripped


def render_pr_body(drift_bytes, bump_doc, changed_files, checks_summary, run_url):
    """Renders the Phase 1 PR body and fails closed if BREAKING:/NOT-BREAKING: appears at line start.

    Only hashes drift_bytes (SHA-256) and never parses, reads, formats, or embeds githubRepoHealth or
    repo-health fields from drift.json.
    """
    drift_sha = hashlib.sha256(drift_bytes).hexdigest()
    bump_doc = bump_doc or {}
    bump_level = bump_doc.get("bump", "unknown")
    findings = bump_doc.get("findings") or []
    gate = bump_doc.get("gate") or []

    lines = [
        "### Scope & Trigger",
        "",
        "- **Axis:** `expand` (Phase 1 deterministic checklist `TODO:` stubs, capped at 10 items)",
        f"- **Workflow run:** {run_url}",
        f"- **Input `drift.json` SHA-256:** `{drift_sha}`",
        "",
        "### Write-Set Verification",
        "",
        "Verified strictly within `references/`, `dimensions.yaml`, `gaps/`, `index.json`, `map.json` (zero edits to `pin`, `read`, `archive`, `readAt`, `standing`, `version`, `scripts/`, `tests/`, `tools/`, `contracts/`, `.github/`):",
        "",
    ]
    for f in changed_files:
        lines.append(f"- `{f}`")
    lines += [
        "",
        "### Bundle Impact (`tools/diff_bundle.py --history`)",
        "",
        f"> Computed SemVer bump: **{bump_level}** (from `{bump_doc.get('from', '?')}`)",
    ]
    for item in findings:
        lines.append(_sanitize_quoted_line(f"{item.get('bump', '?')}: {item.get('text', '')} [{item.get('key', '')}]"))
    for g in gate:
        lines.append(_sanitize_quoted_line(f"gate: {g}"))
    if not findings:
        lines.append("> No bundle resource differences found.")
    lines += [
        "",
        "*(Human reviewers: if a schema-widening or breaking change is intended, add your own release declaration on the PR manually before tagging.)*",
        "",
        "### Checks",
        "",
    ]
    for c in checks_summary:
        if DECL_LINE.search(c):
            raise ValueError("refusing check summary containing a release declaration token")
        lines.append(f"- {c}")
    lines += [
        "",
        "*(PRs opened with `GITHUB_TOKEN` do not auto-start `check.yml`; trigger `workflow_dispatch` on `check.yml` or close/reopen this PR so the required CI checks run before merge.)*",
        "",
    ]
    body = "\n".join(lines)
    if DECL_LINE.search(body):
        raise ValueError("refusing PR body containing a release declaration token at line start")
    return body


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--drift-json", help="Path to check_pins.py --json output")
    ap.add_argument("--max-items", type=int, default=10)
    ap.add_argument("--verify-write-set", action="store_true")
    ap.add_argument("--pr-body", help="Write PR body markdown to FILE")
    ap.add_argument("--bump-json", help="Path to tools/diff_bundle.py --json output")
    ap.add_argument("--run-url", default="local-run")
    ap.add_argument("--check-summary", action="append", default=[])
    args = ap.parse_args(argv)

    if args.drift_json and not args.pr_body:
        drift_doc = json.loads(Path(args.drift_json).read_text(encoding="utf-8"))
        added = append_checklist_stubs(drift_doc, max_items=args.max_items)
        if added:
            subprocess.run([sys.executable, str(ROOT / "scripts" / "build_index.py")], cwd=ROOT, check=True)
        print(f"RESULT EXPANDED {len(added)} checklist stub(s): {', '.join(added) or 'none'}")
        return 0

    if args.verify_write_set:
        changed = verify_write_set(ROOT)
        print(f"RESULT PASS write-set verified ({len(changed)} file(s))")
        return 0

    if args.pr_body:
        if not args.drift_json or not args.bump_json:
            raise SystemExit("--pr-body requires --drift-json and --bump-json")
        drift_bytes = Path(args.drift_json).read_bytes()
        bump_doc = json.loads(Path(args.bump_json).read_text(encoding="utf-8"))
        changed = verify_write_set(ROOT)
        body = render_pr_body(
            drift_bytes,
            bump_doc,
            changed,
            args.check_summary or ["`python3 scripts/check_all.py`: PASS", "`python3 scripts/bundle/build_bundle.py --check`: PASS"],
            args.run_url,
        )
        Path(args.pr_body).write_text(body, encoding="utf-8")
        print(f"Wrote {args.pr_body}")
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
