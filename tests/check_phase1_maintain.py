#!/usr/bin/env python3
"""Offline unit tests for Phase 1 bounded self-maintenance scripts (Decision 0039):
audit_hygiene.py, propose_expand.py (cap, write-set allowlist, pin immutability, declaration-injection
firewall, human-activity abort), check_pins.py --json checklist ID safety, and check_scoring.py --sensitivity.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import audit_hygiene
import check_pins
import diff_pin_transitions
import propose_expand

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

sens = subprocess.run([sys.executable, str(ROOT / "tests" / "check_scoring.py"), "--sensitivity"], check=False, capture_output=True, text=True)
expect(sens.returncode == 0 and "[1,3,9]" in sens.stdout and "Spearman rho" in sens.stdout, "check_scoring --sensitivity failed")

# 7. Hostile string sanitization and propose_expand githubRepoHealth exclusion.
hostile = "\x1b[31m" + "\u202e" + "evil\r\n<!--hide--> ::error:: @octocat #123"
san = diff_pin_transitions.sanitize_plain_text(hostile, max_len=200)
expect(
    "\x1b" not in san
    and "\u202e" not in san
    and "\r" not in san
    and "\n" not in san
    and "<!--" not in san
    and "-->" not in san
    and "::" not in san
    and "@" not in san
    and "#" not in san,
    f"sanitize_plain_text failed to neutralize hostile chars: {san!r}",
)

hostile_drift = copy.deepcopy(good_drift)
hostile_drift["githubRepoHealth"] = {
    "totalReferencedRepos": 1,
    "checkedRepos": 1,
    "coverageRatio": 1.0,
    "circuitBreakerTripped": False,
    "repositories": {
        "azure/review-checklists": {
            "id": 1,
            "fullName": "Azure/review-checklists",
            "defaultBranch": "main",
            "status": "ok",
            "redirectDetected": False,
            "failureCategory": None,
            "archived": False,
            "disabled": False,
            "pushedAt": "2026-12-20T00:00:00Z",
            "spdx": "MIT",
            "allRefsDeprecated": False,
            "refLicenses": ["MIT"],
            "refIds": ["review-checklists-avd"],
        }
    },
}
expect(propose_expand.validate_drift_doc(hostile_drift) == good_drift["checklistDrift"]["unpinnedIds"], "propose_expand must ignore githubRepoHealth")
pr_with_rh = propose_expand.render_pr_body(
    json.dumps(hostile_drift).encode("utf-8"),
    bump_with_tokens,
    ["references/review-checklists-avd.yaml"],
    ["`check_all`: PASS"],
    "https://example.invalid/run/3",
)
expect("githubRepoHealth" not in pr_with_rh and "circuitBreakerTripped" not in pr_with_rh, "PR body must exclude githubRepoHealth")
expect(not propose_expand.DECL_LINE.search(pr_with_rh), "BREAKING:/NOT-BREAKING: firewall must hold with githubRepoHealth present")

hostile_tr = {
    "schema": "avd-assess-pin-transitions/v1",
    "checkedAtUtc": "2026-12-26T00:00:00Z",
    "sourceCommit": "a" * 40,
    "baselineStatus": "ok",
    "baselineReason": "none",
    "securityAlert": False,
    "substantiveCount": 1,
    "standingCount": 0,
    "resolvedCount": 0,
    "shouldComment": True,
    "findingsSha256": "b" * 64,
    "watchdog": {
        "alert": False,
        "reason": "none",
        "maxAgeDays": 14,
        "priorCheckedAtUtc": "2026-12-19T00:00:00Z",
        "priorSourceCommit": "a" * 40,
        "ageSeconds": 604800,
        "ageDays": 7,
        "lowCoverageAlert": False,
        "consecutiveLowCoverageRuns": 0,
        "coverageRatio": 1.0,
    },
    "transitions": {
        k: ([{"kind": "repo", "target": "azure/review-checklists", "detail": diff_pin_transitions.sanitize_plain_text(hostile, max_len=240)}] if k == "repoRenamed" else [])
        for k in diff_pin_transitions.ALL_TRANSITION_KEYS
    },
}
rep_md = diff_pin_transitions.render_drift_report(hostile_drift, hostile_tr, run_url="https://example.invalid/run/3")
expect(
    "\x1b" not in rep_md and "\u202e" not in rep_md and "\r" not in rep_md and "<!--" not in rep_md and "::" not in rep_md,
    "render_drift_report leaked hostile characters",
)

# 8. Issue body truncation > 65,536 chars.
big_items = [
    {"kind": "ref", "target": f"ref-{i:04d}", "detail": "x" * 200}
    for i in range(400)
]
big_tr = copy.deepcopy(hostile_tr)
big_tr["substantiveCount"] = len(big_items)
big_tr["transitions"]["newlyDrifted"] = big_items
big_rep = diff_pin_transitions.render_drift_report(hostile_drift, big_tr, run_url="https://example.invalid/run/99")
expect(
    len(big_rep) <= diff_pin_transitions.ISSUE_BODY_MAX_CHARS and "truncated" in big_rep and "https://example.invalid/run/99" in big_rep,
    f"render_drift_report truncation failed: len={len(big_rep)}",
)

# 9. comment-receipt gating & identical findingsSha256 dedup.
c1 = "1" * 40
d_ok = "2" * 64
d_move = "3" * 64
curr_ds_dedup = {
    "schema": "avd-assess-pin-drift-state/v1",
    "checkedAtUtc": "2026-12-26T00:00:00Z",
    "sourceCommit": c1,
    "references": {"ref-a": {"status": "drifted", "lastKnownStatus": "drifted", "firstDriftedUtc": "2026-12-19T00:00:00Z", "liveDigest": d_move}},
    "repositories": {},
    "unpinnedChecklistIds": [],
    "landingZoneParamsDigest": "0" * 64,
    "repoHealthCoverageRatio": 1.0,
    "consecutiveLowCoverageRuns": 0,
    "lastPostedFindingsSha256": None,
}
prior_ds_dedup = {
    "schema": "avd-assess-pin-drift-state/v1",
    "checkedAtUtc": "2026-12-19T00:00:00Z",
    "sourceCommit": c1,
    "references": {"ref-a": {"status": "ok", "lastKnownStatus": "ok", "liveDigest": d_ok}},
    "repositories": {},
    "unpinnedChecklistIds": [],
    "landingZoneParamsDigest": "0" * 64,
    "repoHealthCoverageRatio": 1.0,
    "consecutiveLowCoverageRuns": 0,
    "lastPostedFindingsSha256": None,
}
pb_dedup = {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": {}, "pinDriftState": prior_ds_dedup}
tr_d1 = diff_pin_transitions.compute_transitions({"githubDrift": [], "githubRepoHealth": {"repositories": {}}, "landingZoneDrift": {}}, {}, curr_ds_dedup, pb_dedup, {})
expect(tr_d1["shouldComment"] is True, "first drift run should set shouldComment=True")

# When commentPosted=False, lastPostedFindingsSha256 must NOT advance.
fin_no_post = diff_pin_transitions.finalize_pin_drift_state(
    curr_ds_dedup, pb_dedup, tr_d1, diff_pin_transitions.build_comment_receipt(False, tr_d1["findingsSha256"])
)
expect(fin_no_post["lastPostedFindingsSha256"] is None, "commentPosted=False must not advance lastPostedFindingsSha256")

# When commentPosted=True, lastPostedFindingsSha256 advances and suppresses repeat comment on identical findings.
fin_posted = diff_pin_transitions.finalize_pin_drift_state(
    curr_ds_dedup, pb_dedup, tr_d1, diff_pin_transitions.build_comment_receipt(True, tr_d1["findingsSha256"])
)
expect(fin_posted["lastPostedFindingsSha256"] == tr_d1["findingsSha256"], "commentPosted=True must advance lastPostedFindingsSha256")
pb_dedup_2 = {
    "baselineStatus": "missing",
    "baselineReason": "no_prior_run",
    "securityAlert": False,
    "pinStatus": {},
    "pinDriftState": {
        **fin_posted,
        "checkedAtUtc": "2026-12-26T00:00:00Z",
    },
}
# Simulate identical persistent findings where prior baseline already posted the same findingsSha256.
pb_same = {
    "baselineStatus": "ok",
    "baselineReason": "none",
    "securityAlert": False,
    "pinStatus": {},
    "pinDriftState": {
        "schema": "avd-assess-pin-drift-state/v1",
        "checkedAtUtc": "2026-12-19T00:00:00Z",
        "sourceCommit": c1,
        "references": {"ref-a": {"status": "ok", "lastKnownStatus": "ok", "liveDigest": d_ok}},
        "repositories": {},
        "unpinnedChecklistIds": [],
        "landingZoneParamsDigest": "0" * 64,
        "repoHealthCoverageRatio": 1.0,
        "consecutiveLowCoverageRuns": 0,
        "lastPostedFindingsSha256": tr_d1["findingsSha256"],
    },
}
tr_d2 = diff_pin_transitions.compute_transitions(
    {"githubDrift": [], "githubRepoHealth": {"repositories": {}}, "landingZoneDrift": {}},
    {},
    {**curr_ds_dedup, "checkedAtUtc": "2026-12-27T00:00:00Z"},
    pb_same,
    {},
)
expect(
    tr_d2["findingsSha256"] == tr_d1["findingsSha256"] and tr_d2["shouldComment"] is False,
    f"identical findingsSha256 must suppress repeat comment: {tr_d2}",
)

# 10. Phase 1B.3 stop-commands, newline pr_url injection guard, and gh pr create policy-403 fallback.
sc_block = diff_pin_transitions.format_stop_commands_block(
    "\x1b[31m\u202eerr\r\n::error::bad\n::mytoken123::escape", "mytoken123"
)
expect(
    sc_block.startswith("::stop-commands::mytoken123\n")
    and sc_block.endswith("\n::mytoken123::")
    and sc_block.count("::mytoken123::") == 1
    and "\x1b" not in sc_block
    and "\u202e" not in sc_block
    and "\r" not in sc_block,
    f"format_stop_commands_block unsafe output: {sc_block!r}",
)
for bad_val in ("https://example.invalid/pull/1\nevil=1", "https://example.invalid/pull/1\revil", "val\u202ex"):
    try:
        diff_pin_transitions.format_github_output_line("pr_url", bad_val)
        errors.append(f"format_github_output_line accepted unsafe value {bad_val!r}")
    except ValueError:
        pass

orig_subproc_run = diff_pin_transitions.subprocess.run
try:
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        pr_body_f = tdir / "pr.md"
        pr_body_f.write_text("PR body\n", encoding="utf-8")
        gh_out_f = tdir / "gh_output.txt"
        gh_calls = []

        # 10a. Policy 403 -> warning + fixed-text comment (zero raw stderr) + exit 0.
        def _run_policy_403(cmd, **_kw):
            gh_calls.append(cmd)
            if cmd[:3] == ["gh", "pr", "create"]:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr=f"\x1b[31m{diff_pin_transitions.POLICY_403_SUBSTRING} RAW_STDERR_SECRET"
                )
            if cmd[:2] == ["gh", "api"] and "comments" in cmd[2]:
                return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
            if cmd[:3] == ["gh", "issue", "comment"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

        diff_pin_transitions.subprocess.run = _run_policy_403
        rc_403 = diff_pin_transitions.main([
            "pr-create-or-fallback",
            "--repo", "avd-ops/avd-assess",
            "--branch", "maintain/expand-rollup",
            "--title", "Expand checklist",
            "--body-file", str(pr_body_f),
            "--issue-number", "12",
            "--commit-sha", c1,
            "--run-url", "https://example.invalid/run/10",
            "--github-output", str(gh_out_f),
        ])
        comment_cmds = [c for c in gh_calls if c[:3] == ["gh", "issue", "comment"]]
        comment_body_arg = comment_cmds[0][comment_cmds[0].index("--body") + 1] if comment_cmds else ""
        expect(rc_403 == 0, f"policy 403 fallback should exit 0, got {rc_403}")
        expect(
            len(comment_cmds) == 1
            and diff_pin_transitions.PR_POLICY_NOTICE_MARKER in comment_body_arg
            and "maintain/expand-rollup" in comment_body_arg
            and "RAW_STDERR_SECRET" not in comment_body_arg,
            f"policy 403 comment must be fixed-text without raw stderr: {comment_body_arg!r}",
        )
        expect("pr_url=\n" in gh_out_f.read_text(encoding="utf-8"), "policy 403 must write empty pr_url=")

        # 10b. Non-policy gh pr create error -> fails closed (exit 1) with no fallback comment.
        gh_calls.clear()
        diff_pin_transitions.subprocess.run = lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="HTTP 500 push conflict")
        rc_non_pol = diff_pin_transitions.main([
            "pr-create-or-fallback",
            "--repo", "avd-ops/avd-assess",
            "--branch", "maintain/expand-rollup",
            "--title", "Expand checklist",
            "--body-file", str(pr_body_f),
            "--issue-number", "12",
            "--commit-sha", c1,
            "--run-url", "https://example.invalid/run/11",
        ])
        expect(rc_non_pol == 1, f"non-policy error must fail closed (exit 1), got {rc_non_pol}")

        # 10c. Policy 403 + fallback comment failure -> fails closed (exit 1).
        def _run_comment_fail(cmd, **_kw):
            if cmd[:3] == ["gh", "pr", "create"]:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=diff_pin_transitions.POLICY_403_SUBSTRING)
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="comment API failed")

        diff_pin_transitions.subprocess.run = _run_comment_fail
        rc_cfail = diff_pin_transitions.main([
            "pr-create-or-fallback",
            "--repo", "avd-ops/avd-assess",
            "--branch", "maintain/expand-rollup",
            "--title", "Expand checklist",
            "--body-file", str(pr_body_f),
            "--issue-number", "12",
            "--commit-sha", c1,
            "--run-url", "https://example.invalid/run/12",
        ])
        expect(rc_cfail == 1, f"failed fallback comment must fail closed (exit 1), got {rc_cfail}")

        # 11. Bot-only maintain/expand-rollup orphan branch cleanup.
        drift_zero_unpinned = tdir / "drift-zero.json"
        drift_zero_unpinned.write_text(json.dumps({"checklistDrift": {"unpinnedIds": []}}), encoding="utf-8")

        del_calls = []

        def _run_cleanup(human_commit=False, has_review=False):
            def _fn(cmd, **_kw):
                if "git/ref/heads/" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")
                if "compare/" in " ".join(cmd):
                    login = "nickprignano" if human_commit else "github-actions[bot]"
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"commits": [{"author": {"login": login}}]}), stderr="")
                if cmd[:3] == ["gh", "pr", "list"]:
                    revs = [{"id": 1}] if has_review else []
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([{"number": 9, "reviews": revs}]), stderr="")
                if "-X" in cmd and "DELETE" in cmd:
                    del_calls.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")
            return _fn

        diff_pin_transitions.subprocess.run = _run_cleanup(human_commit=False, has_review=False)
        rc_del = diff_pin_transitions.main(["cleanup-orphan-branch", "--drift-json", str(drift_zero_unpinned)])
        expect(rc_del == 0 and len(del_calls) == 1, f"bot-only branch should be deleted when unpinnedIds==0: rc={rc_del}, del={del_calls}")

        del_calls.clear()
        diff_pin_transitions.subprocess.run = _run_cleanup(human_commit=True, has_review=False)
        rc_keep = diff_pin_transitions.main(["cleanup-orphan-branch", "--drift-json", str(drift_zero_unpinned)])
        expect(rc_keep == 0 and not del_calls, f"branch with human commits must be retained: del={del_calls}")

        # Fail-closed cleanup cases: compare/pr-list failure or invalid/wrong-type JSON must exit non-zero with 0 DELETEs.
        for label, cmp_rc, cmp_out, pr_rc, pr_out in (
            ("compare-nonzero", 1, "", 0, "[]"),
            ("compare-bad-json", 0, "{not-json", 0, "[]"),
            ("compare-non-dict", 0, "[]", 0, "[]"),
            ("pr-list-nonzero", 0, json.dumps({"commits": []}), 1, ""),
            ("pr-list-bad-json", 0, json.dumps({"commits": []}), 0, "{not-json"),
            ("pr-list-non-list", 0, json.dumps({"commits": []}), 0, "{}"),
        ):
            del_calls.clear()

            def _run_fail_closed(cmd, _crc=cmp_rc, _cout=cmp_out, _prc=pr_rc, _pout=pr_out, dels=del_calls, **_kw):
                if "git/ref/heads/" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")
                if "compare/" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, _crc, stdout=_cout, stderr="compare err")
                if cmd[:3] == ["gh", "pr", "list"]:
                    return subprocess.CompletedProcess(cmd, _prc, stdout=_pout, stderr="pr list err")
                if "-X" in cmd and "DELETE" in cmd:
                    dels.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

            diff_pin_transitions.subprocess.run = _run_fail_closed
            rc_fc = diff_pin_transitions.main(["cleanup-orphan-branch", "--drift-json", str(drift_zero_unpinned)])
            expect(
                rc_fc != 0 and not del_calls,
                f"cleanup-orphan-branch {label} must fail closed without DELETE: rc={rc_fc}, del={del_calls}",
            )
finally:
    diff_pin_transitions.subprocess.run = orig_subproc_run

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS (phase 1 maintain: hygiene audit, expand cap/write-set, H1 PR firewall, H6 human guard, H3 sensitivity)")
