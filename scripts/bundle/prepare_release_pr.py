#!/usr/bin/env python3
"""Prepare rolling release PR state and metadata for avd-assess.

Standard library only; no network calls. Consumes output from tools/diff_bundle.py
and writes .github/release-state.json (outside the published bundle) plus PR metadata JSON.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

SEMVER_TAG_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
VALID_BUMPS = {"none", "patch", "minor", "major"}


def compute_next_tag(prev_tag: str, bump: str) -> str | None:
    m = SEMVER_TAG_RE.match(prev_tag.strip())
    if not m:
        raise ValueError(f"Invalid previous semver tag: {prev_tag!r}")
    norm_bump = bump.strip().lower()
    if norm_bump not in VALID_BUMPS:
        raise ValueError(f"Invalid bump kind: {bump!r}")
    if norm_bump == "none":
        return None
    major, minor, patch = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if norm_bump == "major":
        return f"v{major + 1}.0.0"
    if norm_bump == "minor":
        return f"v{major}.{minor + 1}.0"
    return f"v{major}.{minor}.{patch + 1}"


def build_release_pr_payload(
    *,
    prev_tag: str,
    bump_data: dict,
    notes_text: str,
    source_commit: str,
) -> dict:
    bump = str(bump_data.get("bump", "none")).strip().lower()
    next_tag = compute_next_tag(prev_tag, bump)
    breaking = bump_data.get("breaking") or []
    breaking_count = len(breaking) if isinstance(breaking, list) else int(breaking)
    if next_tag is None:
        return {
            "needed": False,
            "previousTag": prev_tag,
            "nextTag": None,
            "bump": "none",
            "breakingCount": breaking_count,
            "sourceCommit": source_commit,
            "prTitle": "",
            "prBody": "",
        }

    notes_clean = notes_text.replace("\r\n", "\n").strip() or "No bundle diff notes generated."
    pr_title = f"chore(release): prepare avd-assess {next_tag}"
    pr_body = (
        f"Automated rolling release preparation PR generated from `tools/diff_bundle.py`.\n\n"
        f"- **Previous release:** `{prev_tag}`\n"
        f"- **Next release:** `{next_tag}`\n"
        f"- **Computed bump:** `{bump.upper()}`\n"
        f"- **Source commit:** `{source_commit}`\n"
        f"- **Breaking changes:** `{breaking_count}`\n\n"
        f"### Diff Notes\n\n"
        f"{notes_clean}\n\n"
        f"### Publish After Merge\n\n"
        f"If `RELEASE_APP_ID` / `RELEASE_APP_PRIVATE_KEY` are configured, merging this PR pushes `{next_tag}` "
        f"automatically to trigger `release.yml`. Otherwise (zero-secret default respecting the owner-only `v*` tag ruleset), run:\n\n"
        f"```bash\n"
        f"git fetch origin main\n"
        f"git tag -s {next_tag} <merge-sha> -m \"avd-assess {next_tag}\"\n"
        f"git push origin {next_tag}\n"
        f"```\n\n"
        f"No KB entry: automated rolling release preparation PR.\n"
    )
    return {
        "needed": True,
        "previousTag": prev_tag,
        "nextTag": next_tag,
        "bump": bump,
        "breakingCount": breaking_count,
        "sourceCommit": source_commit,
        "prTitle": pr_title,
        "prBody": pr_body,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare rolling release PR state and metadata.")
    parser.add_argument("--prev-tag", required=True, help="Previous published tag (vMAJOR.MINOR.PATCH)")
    parser.add_argument("--bump-json", type=Path, required=True, help="JSON file written by tools/diff_bundle.py --json")
    parser.add_argument("--notes", type=Path, required=True, help="Markdown notes file written by tools/diff_bundle.py --notes")
    parser.add_argument("--commit", required=True, help="Full commit SHA of the evaluated candidate")
    parser.add_argument(
        "--state-file",
        type=Path,
        default=Path(".github/release-state.json"),
        help="Deterministic state file written outside the bundle",
    )
    parser.add_argument(
        "--pr-meta-out",
        type=Path,
        required=True,
        help="Output JSON containing needed/nextTag/prTitle/prBody",
    )
    args = parser.parse_args(argv)

    bump_data = json.loads(args.bump_json.read_text(encoding="utf-8"))
    notes_text = args.notes.read_text(encoding="utf-8") if args.notes.is_file() else ""
    payload = build_release_pr_payload(
        prev_tag=args.prev_tag,
        bump_data=bump_data,
        notes_text=notes_text,
        source_commit=args.commit.strip(),
    )

    if payload["needed"]:
        state = {
            "previousTag": payload["previousTag"],
            "nextTag": payload["nextTag"],
            "bump": payload["bump"],
            "breakingCount": payload["breakingCount"],
            "sourceCommit": payload["sourceCommit"],
        }
        args.state_file.parent.mkdir(parents=True, exist_ok=True)
        args.state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8", newline="\n")

    args.pr_meta_out.parent.mkdir(parents=True, exist_ok=True)
    args.pr_meta_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"RESULT PASS needed={payload['needed']} nextTag={payload['nextTag']} bump={payload['bump']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
