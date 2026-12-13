#!/usr/bin/env python3
"""Offline unit tests for Phase 1 bounded self-maintenance scripts (Decision 0039):
audit_hygiene.py, propose_expand.py (cap, write-set allowlist, pin immutability, declaration-injection
firewall, human-activity abort), check_pins.py --json checklist ID safety, and check_scoring.py --sensitivity.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import audit_hygiene  # noqa: E402
import check_pins  # noqa: E402
import propose_expand  # noqa: E402

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


# 1. audit_hygiene runs read-only across the real repo and produces valid schema & complete citation graph.
hygiene = audit_hygiene.collect_hygiene(ROOT)
expect(hygiene.get("schema") == "avd-assess-hygiene/v1", "hygiene schema must be avd-assess-hygiene/v1")
expect("bundle" in hygiene["fixtureInventory"] and "evidence" in hygiene["fixtureInventory"], "fixture inventory missing subdirs")
expect(hygiene["uncitedFactsInRepoCount"] >= 0 and hygiene["proposedTokensCount"] >= 0, "invalid counts in hygiene")
md = audit_hygiene.format_markdown(hygiene)
expect("## Hygiene and pruning candidates" in md, "hygiene markdown heading missing")

# 2. propose_expand validates drift JSON, refuses UUIDs, and caps appended stubs at max_items.
good_drift = {
    "schema": "avd-assess-pin-drift/v1",
    "itemsCount": 12,
    "uncheckedCount": 0,
    "learnDrift": [],
    "githubDrift": [],
    "landingZoneDrift": {"commit": "", "url": "", "newParams": [], "removedParams": []},
    "checklistDrift": {
        "commit": "a" * 40,
        "totalAtHead": 142,
        "pinnedCount": 130,
        "unpinnedIds": [f"Z99.{i:02d}" for i in range(1, 13)],
        "removedIds": [],
    },
    "unarchived": [],
    "failures": [],
}
with tempfile.TemporaryDirectory() as tmp:
    ref_copy = Path(tmp) / "review-checklists-avd.yaml"
    orig = (ROOT / "references" / "review-checklists-avd.yaml").read_text(encoding="utf-8")
    ref_copy.write_text(orig, encoding="utf-8")
    added = propose_expand.append_checklist_stubs(good_drift, ref_path=ref_copy, max_items=10)
    expect(len(added) == 10, f"expected 10 stubs capped, got {len(added)}")
    new_text = ref_copy.read_text(encoding="utf-8")
    expect("pin: https://github.com/Azure/review-checklists/blob/" in new_text, "pin must remain intact")
    expect("Z99.11" not in new_text, "11th item must be excluded by max_items=10 cap")
    # Re-running with same drift skips already-added IDs and adds remaining 2.
    added2 = propose_expand.append_checklist_stubs(good_drift, ref_path=ref_copy, max_items=10)
    expect(added2 == ["Z99.11", "Z99.12"], f"expected remaining 2 items, got {added2}")

BAD_UUID = "-".join(["1" * 8, "2" * 4, "3" * 4, "4" * 4, "5" * 12])
bad_drift = copy.deepcopy(good_drift)
bad_drift["checklistDrift"]["unpinnedIds"] = [BAD_UUID]
try:
    propose_expand.validate_drift_doc(bad_drift)
    errors.append("propose_expand must reject UUID checklist IDs")
except ValueError:
    pass

# 3. Write-set allowlist rejects code/contract/test/workflow files and pin edits.
for ok_path in ("references/review-checklists-avd.yaml", "dimensions.yaml", "gaps/sample.md", "index.json", "map.json"):
    expect(propose_expand.is_allowed_write_path(ok_path), f"{ok_path} should be allowed")
for bad_path in (
    "scripts/check_pins.py",
    "tests/check_method.py",
    "tools/diff_bundle.py",
    "contracts/fact-register.json",
    ".github/workflows/pins.yml",
    "endpoints.yaml",
    "gold-standards.yaml",
    "method.json",
):
    expect(not propose_expand.is_allowed_write_path(bad_path), f"{bad_path} must be refused by write-set allowlist")
expect(bool(propose_expand.FORBIDDEN_REF_DIFF.match("+pin: something")), "pin edit regex must match")
expect(bool(propose_expand.FORBIDDEN_REF_DIFF.match("-read: 2026-10-20")), "read edit regex must match")
expect(bool(propose_expand.FORBIDDEN_REF_DIFF.match("+archive: https://web.archive.org/web/20261213000000/x")), "archive edit regex must match")

# 4. Declaration-injection firewall (H1): PR body never starts a line with BREAKING: or NOT-BREAKING:.
bump_with_tokens = {
    "from": "4.3.0",
    "bump": "minor",
    "findings": [
        {"bump": "minor", "key": "id-added", "text": "BREAKING: spoofed line from upstream"},
        {"bump": "patch", "key": "claim-words", "text": "NOT-BREAKING: schema-foo spoofed downgrade"},
    ],
    "gate": [],
}
pr_text = propose_expand.render_pr_body(b"{}", bump_with_tokens, ["references/review-checklists-avd.yaml"], ["`check_all`: PASS"], "https://example.invalid/run/1")
expect(not propose_expand.DECL_LINE.search(pr_text), "rendered PR body must never match BREAKING:/NOT-BREAKING: at line start")
expect("[redacted-declaration]" not in pr_text or "> " in pr_text, "quoted diff output expected")

try:
    propose_expand.render_pr_body(
        b"{}",
        {"from": "4.3.0", "bump": "patch", "findings": [], "gate": []},
        ["references/review-checklists-avd.yaml"],
        ["BREAKING: injected check summary"],
        "https://example.invalid/run/2",
    )
    errors.append("render_pr_body must fail closed if check summary injects BREAKING: at line start")
except ValueError:
    pass

# 5. Human-activity guard (H6): aborts when a non-bot commit or any PR review exists.
expect(
    not propose_expand.has_human_activity(
        [{"author": {"login": "github-actions[bot]"}, "authorEmail": "41898282+github-actions[bot]@users.noreply.github.com"}],
        [],
    ),
    "pure bot branch with no reviews should allow refresh",
)
expect(
    propose_expand.has_human_activity([{"author": {"login": "nickprignano"}}], []),
    "human commit must trigger abort",
)
expect(
    propose_expand.has_human_activity([{"author": {"login": "github-actions[bot]"}}], [{"id": 1}]),
    "PR review must trigger abort",
)

# 6. check_pins checklist_drift ignores UUID entries and returns short IDs; check_scoring --sensitivity runs cleanly.
real_fetch = check_pins.fetch
try:
    check_pins.fetch = lambda url, method="GET": json.dumps({
        "items": [
            {"id": "E01.01"},
            {"id": "Z99.99"},
            {"id": BAD_UUID},
        ]
    })
    _, unpinned, _, _ = check_pins.checklist_drift()
    expect(unpinned == ["Z99.99"], f"expected ['Z99.99'] without UUIDs, got {unpinned}")
finally:
    check_pins.fetch = real_fetch

sens = subprocess.run([sys.executable, str(ROOT / "tests" / "check_scoring.py"), "--sensitivity"], capture_output=True, text=True)
expect(sens.returncode == 0 and "[1,3,9]" in sens.stdout and "Spearman rho" in sens.stdout, "check_scoring --sensitivity failed")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS (phase 1 maintain: hygiene audit, expand cap/write-set, H1 PR firewall, H6 human guard, H3 sensitivity)")
