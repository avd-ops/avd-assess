#!/usr/bin/env python3
"""Offline contract tests for .github/workflows/pins.yml (Phase 1B four-job privilege separation).

Verifies job permissions, branch/cancellation guards, 40-char SHA pins with version comments,
persist-credentials hygiene, explicit timeouts, zero ${{ ... }} injection in run blocks,
artifact retention days, and exact CLI invocations of check_pins.py, pin_baseline.py, and
diff_pin_transitions.py.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "pins.yml"
SHA_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\Z")
RAW_USES_COMMENT_RE = re.compile(r"uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+")

errors: list[str] = []


def expect(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


raw_text = WORKFLOW_PATH.read_text(encoding="utf-8")
wf = yaml.safe_load(raw_text) or {}

expect(wf.get("permissions") == {}, f"top-level permissions must be empty {{}}, got {wf.get('permissions')!r}")

jobs = wf.get("jobs") or {}
expected_jobs = {"analyze", "fetch-baseline", "report-and-propose", "attest-pin-status"}
expect(set(jobs.keys()) == expected_jobs, f"expected jobs {sorted(expected_jobs)}, got {sorted(jobs.keys())}")

# Verify every `uses:` has a 40-char SHA pin and `# vX.Y.Z` comment in raw YAML, and zero ${{ }} in run blocks.
uses_lines = [line.strip() for line in raw_text.splitlines() if re.match(r"^\s*-?\s*uses:\s*", line)]
expect(len(uses_lines) >= 12, f"expected >= 12 uses: steps, found {len(uses_lines)}")
for line in uses_lines:
    expect(bool(RAW_USES_COMMENT_RE.search(line)), f"uses line missing 40-char SHA pin or '# vX.Y.Z' comment: {line}")

for job_name, job in jobs.items():
    expect(isinstance(job.get("timeout-minutes"), int) and job["timeout-minutes"] > 0, f"{job_name}: missing timeout-minutes")
    for idx, step in enumerate(job.get("steps") or []):
        uses = step.get("uses")
        if uses is not None:
            expect(bool(SHA_USES_USES := SHA_USES_RE.fullmatch(str(uses))), f"{job_name}.steps[{idx}] invalid uses pin: {uses!r}")
            _ = SHA_USES_USES
        run_cmd = step.get("run")
        if isinstance(run_cmd, str):
            expect("${{" not in run_cmd, f"{job_name}.steps[{idx}] run block must not contain '${{{{ ... }}}}' interpolation")
            expect(
                not re.search(r"\|\s*[^\n]*python3?\s+-\s*<<", run_cmd),
                f"{job_name}.steps[{idx}] must not pipe stdin into a python heredoc (stdin is overridden by <<)",
            )

# 1. analyze
j_an = jobs.get("analyze") or {}
expect(j_an.get("permissions") == {}, f"analyze permissions must be {{}}, got {j_an.get('permissions')!r}")
expect(j_an.get("timeout-minutes") == 20, f"analyze timeout-minutes must be 20, got {j_an.get('timeout-minutes')!r}")
expect("secrets" not in json_dump_an if (json_dump_an := repr(j_an)) else False, "analyze must not reference secrets")
expect("GH_TOKEN" not in json_dump_an and "github.token" not in json_dump_an, "analyze must not carry GH_TOKEN")
an_steps = j_an.get("steps") or []
an_checkout = next((s for s in an_steps if str(s.get("uses", "")).startswith("actions/checkout@")), {})
expect((an_checkout.get("with") or {}).get("persist-credentials") is False, "analyze checkout must set persist-credentials: false")
an_runs = "\n".join(str(s.get("run") or "") for s in an_steps)
expect("scripts/check_pins.py" in an_runs and "--write-pin-drift-state out/pin-drift-state.json" in an_runs, "analyze must run check_pins.py --write-pin-drift-state")
expect("--write-pin-status out/pin-status.json" in an_runs and "--json out/drift.json" in an_runs, "analyze must emit pin-status.json and drift.json")
expect("scripts/audit_hygiene.py" in an_runs, "analyze must run audit_hygiene.py")
an_upload = next((s for s in an_steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")), {})
expect((an_upload.get("with") or {}).get("name") == "maintain-report", "analyze must upload maintain-report")
expect((an_upload.get("with") or {}).get("retention-days") == 7, "maintain-report retention-days must be 7")

# 2. fetch-baseline
j_fb = jobs.get("fetch-baseline") or {}
expect(j_fb.get("needs") == ["analyze"], f"fetch-baseline needs must be ['analyze'], got {j_fb.get('needs')!r}")
expect(j_fb.get("if") == "github.ref == 'refs/heads/main'", f"fetch-baseline if guard mismatch: {j_fb.get('if')!r}")
expect(
    j_fb.get("permissions") == {"actions": "read", "attestations": "read", "contents": "read"},
    f"fetch-baseline permissions mismatch: {j_fb.get('permissions')!r}",
)
expect(j_fb.get("timeout-minutes") == 5, f"fetch-baseline timeout-minutes must be 5, got {j_fb.get('timeout-minutes')!r}")
fb_steps = j_fb.get("steps") or []
fb_checkout = next((s for s in fb_steps if str(s.get("uses", "")).startswith("actions/checkout@")), {})
expect((fb_checkout.get("with") or {}).get("fetch-depth") == 0, "fetch-baseline checkout must set fetch-depth: 0")
expect((fb_checkout.get("with") or {}).get("persist-credentials") is False, "fetch-baseline checkout must set persist-credentials: false")
fb_runs = "\n".join(str(s.get("run") or "") for s in fb_steps)
expect("scripts/pin_baseline.py fetch-baseline" in fb_runs, "fetch-baseline must call pin_baseline.py fetch-baseline")
fb_upload = next((s for s in fb_steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")), {})
expect((fb_upload.get("with") or {}).get("name") == "prior-baseline", "fetch-baseline must upload prior-baseline")
expect((fb_upload.get("with") or {}).get("retention-days") == 7, "prior-baseline retention-days must be 7")

# 3. report-and-propose
j_rp = jobs.get("report-and-propose") or {}
expect(j_rp.get("needs") == ["analyze", "fetch-baseline"], f"report-and-propose needs mismatch: {j_rp.get('needs')!r}")
expect(j_rp.get("if") == "github.ref == 'refs/heads/main'", f"report-and-propose if guard mismatch: {j_rp.get('if')!r}")
rp_perms = j_rp.get("permissions") or {}
expect(
    rp_perms == {"contents": "write", "issues": "write", "pull-requests": "write", "attestations": "read"},
    f"report-and-propose permissions mismatch: {rp_perms!r}",
)
expect("actions" not in rp_perms and "id-token" not in rp_perms, "report-and-propose must not hold actions or id-token permissions")
expect(j_rp.get("timeout-minutes") == 10, f"report-and-propose timeout-minutes must be 10, got {j_rp.get('timeout-minutes')!r}")
rp_steps = j_rp.get("steps") or []
rp_checkout = next((s for s in rp_steps if str(s.get("uses", "")).startswith("actions/checkout@")), {})
expect((rp_checkout.get("with") or {}).get("fetch-depth") == 0, "report-and-propose checkout must set fetch-depth: 0")
expect((rp_checkout.get("with") or {}).get("persist-credentials") is True, "report-and-propose checkout must set persist-credentials: true")
expect("# hygiene: allow-persist-credentials" in raw_text, "report-and-propose checkout must include '# hygiene: allow-persist-credentials'")
for idx, step in enumerate(rp_steps):
    uses = str(step.get("uses") or "")
    if uses.startswith(("actions/download-artifact@", "actions/upload-artifact@")):
        art_path = str((step.get("with") or {}).get("path") or "")
        expect(
            art_path.startswith("${{ runner.temp }}/"),
            f"report-and-propose.steps[{idx}] artifact path must live under '${{{{ runner.temp }}}}/', got {art_path!r}",
        )
rp_runs = "\n".join(str(s.get("run") or "") for s in rp_steps)
expect(
    not re.search(r"(?<![A-Za-z0-9_$/.-])(?:in|out|history)/", rp_runs),
    "report-and-propose run blocks must not read/write workspace-relative in/, out/, or history/ (use $RUNNER_TEMP)",
)
expect(
    'build_bundle.py --out "$RUNNER_TEMP/bundle-out"' in rp_runs
    and '"$RUNNER_TEMP/bundle-out/bundle"' in rp_runs,
    "report-and-propose must isolate build_bundle.py --out into $RUNNER_TEMP/bundle-out separate from $RUNNER_TEMP/out",
)
expect(
    'COMMITS_FILE="$RUNNER_TEMP/commits.jsonl"' in rp_runs,
    "report-and-propose has_human_activity check must pass commits via COMMITS_FILE under $RUNNER_TEMP",
)
for cmd_tok in (
    "scripts/diff_pin_transitions.py compute",
    "--index index.json",
    "scripts/diff_pin_transitions.py cleanup-orphan-branch",
    "scripts/propose_expand.py",
    "scripts/check_all.py",
    "scripts/bundle/build_bundle.py --check",
    "scripts/bounded_history.py",
    "tools/diff_bundle.py",
    "scripts/diff_pin_transitions.py pr-create-or-fallback",
):
    expect(cmd_tok in rp_runs, f"report-and-propose missing expected command {cmd_tok!r}")
rp_upload = next((s for s in rp_steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")), {})
expect((rp_upload.get("with") or {}).get("name") == "comment-receipt", "report-and-propose must upload comment-receipt")
expect((rp_upload.get("with") or {}).get("retention-days") == 7, "comment-receipt retention-days must be 7")

# 4. attest-pin-status
j_at = jobs.get("attest-pin-status") or {}
expect(
    j_at.get("needs") == ["analyze", "fetch-baseline", "report-and-propose"],
    f"attest-pin-status needs mismatch: {j_at.get('needs')!r}",
)
expect(
    j_at.get("if") == "github.ref == 'refs/heads/main' && !cancelled() && needs.analyze.result == 'success' && needs.fetch-baseline.result == 'success'",
    f"attest-pin-status if guard mismatch: {j_at.get('if')!r}",
)
expect(
    j_at.get("permissions") == {"contents": "read", "id-token": "write", "attestations": "write"},
    f"attest-pin-status permissions mismatch: {j_at.get('permissions')!r}",
)
expect(j_at.get("timeout-minutes") == 10, f"attest-pin-status timeout-minutes must be 10, got {j_at.get('timeout-minutes')!r}")
at_steps = j_at.get("steps") or []
at_checkout = next((s for s in at_steps if str(s.get("uses", "")).startswith("actions/checkout@")), {})
expect((at_checkout.get("with") or {}).get("persist-credentials") is False, "attest-pin-status checkout must set persist-credentials: false")
at_dl_receipt = next(
    (s for s in at_steps if str(s.get("uses", "")).startswith("actions/download-artifact@") and (s.get("with") or {}).get("name") == "comment-receipt"),
    {},
)
expect(at_dl_receipt.get("continue-on-error") is True, "attest-pin-status comment-receipt download must have continue-on-error: true")
at_runs = "\n".join(str(s.get("run") or "") for s in at_steps)
expect("scripts/diff_pin_transitions.py finalize-state" in at_runs, "attest-pin-status must call diff_pin_transitions.py finalize-state")
expect("--index index.json" in at_runs, "attest-pin-status compute call must pass --index index.json")
attest_subjects = {
    (s.get("with") or {}).get("subject-path")
    for s in at_steps
    if str(s.get("uses", "")).startswith("actions/attest-build-provenance@")
}
expect(
    attest_subjects == {"out/pin-status/*.json", "out/pin-drift-state/*.json"},
    f"attest-pin-status must attest both pin-status and pin-drift-state, got {attest_subjects!r}",
)
at_uploads = {
    (s.get("with") or {}).get("name"): (s.get("with") or {}).get("retention-days")
    for s in at_steps
    if str(s.get("uses", "")).startswith("actions/upload-artifact@")
}
expect(
    at_uploads == {"pin-status": 30, "pin-drift-state": 30},
    f"attest-pin-status artifact retention mismatch: {at_uploads!r}",
)

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print("RESULT PASS (pins.yml workflow contract: 4-job privilege separation, pins, injection guards, retention, CLI wiring)")
