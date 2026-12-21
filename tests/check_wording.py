#!/usr/bin/env python3
"""Checks tracked text files against tests/wording.json: optional banned names and prohibited
endorsement/SLA claim phrases (avd-ops Decision 0036 allows neutral technical naming of released
third-party VDI/AVD products with no implied endorsement, affiliation, or SLA).

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "tests" / "wording.json"
TEXT = {".md", ".yaml", ".yml", ".json", ".jsonl", ".py", ".txt"}


def compile_terms(terms):
    if not terms:
        return None
    return re.compile(r"(?<![\w-])(" + "|".join(re.escape(t) for t in terms) + r")(?![\w-])", re.IGNORECASE)


rules = json.loads(RULES.read_text(encoding="utf-8"))
banned_terms = rules.get("banned") or []
claim_terms = rules.get("prohibitedClaims") or []
banned_re = compile_terms(banned_terms)
claims_re = compile_terms(claim_terms)
files = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--cached", "--others", "--exclude-standard"],
                       capture_output=True, text=True, check=True).stdout.split()

errors = []
for rel in files:
    path = ROOT / rel
    if path.suffix not in TEXT or path == RULES or not path.exists():
        continue
    for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if banned_re:
            m = banned_re.search(line)
            if m:
                errors.append(f"{rel}:{n}: names {m.group(1)!r}; use the category instead (tests/wording.json)")
        if claims_re:
            m = claims_re.search(line)
            if m:
                errors.append(f"{rel}:{n}: prohibited endorsement/SLA phrase {m.group(1)!r} (tests/wording.json)")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} lines)")
    sys.exit(1)
print(f"RESULT PASS ({len(files)} files, {len(banned_terms)} banned, {len(claim_terms)} prohibited claims)")
