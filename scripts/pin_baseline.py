#!/usr/bin/env python3
"""Pure-stdlib baseline fetch, zip extraction, SLSA attestation verification, and watchdog helpers
for .github/workflows/pins.yml (Phase 1B).

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

EXPECTED_REPO = "avd-ops/avd-assess"
EXPECTED_WORKFLOW = "avd-ops/avd-assess/.github/workflows/pins.yml"
EXPECTED_REF = "refs/heads/main"
EXPECTED_PREDICATE = "https://slsa.dev/provenance/v1"
EXPECTED_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
MAX_ARTIFACT_BYTES = 512 * 1024
ATTESTATION_TIMEOUT_SECONDS = 30
WATCHDOG_MAX_AGE_DAYS = 14
FAIL_OPEN_MAX_AGE_DAYS = 30
MIN_GH_VERSION = (2, 50, 0)

PRIOR_BASELINE_SCHEMA = "avd-assess-prior-baseline/v1"
PIN_STATUS_SCHEMA = "avd-assess-pin-status/v1"
PIN_DRIFT_STATE_SCHEMA = "avd-assess-pin-drift-state/v1"

SHA40_RE = re.compile(r"^[0-9a-f]{40}\Z")
SHA64_RE = re.compile(r"^[0-9a-f]{64}\Z")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}\Z")
REPO_KEY_RE = re.compile(r"^[a-z0-9._-]+/[a-z0-9._-]+\Z")
FULL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
CHECKLIST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}\Z")
SPDX_TOKEN_RE = re.compile(r"^[A-Za-z0-9.+-]{1,64}\Z")
UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
COMMIT_JSON_RE = re.compile(r"^[0-9a-f]{40}\.json\Z")
LEARN_PIN_RE = re.compile(r"^Learn git_commit_id ([0-9a-f]{40}), updated_at \d{4}-\d{2}-\d{2}$")
GITHUB_PIN_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/(blob|tree)/[0-9a-f]{40}(?:/.*)?$")
GH_VERSION_RE = re.compile(r"\bgh version (\d+)\.(\d+)\.(\d+)")

VALID_REF_STATUSES = {"ok", "drifted", "unavailable"}
VALID_FAILURE_CATEGORIES = {"timeout", "rate_limit", "unavailable_source", "invalid_response"}
VALID_REPO_STATUSES = {"ok", "gone", "blocked", "renamed", "unavailable"}

_TRANSIENT_ATTEST_MARKERS = (
    "timeout",
    "timed out",
    "connection",
    "network",
    "dns",
    "tls",
    "eof",
    "500",
    "502",
    "503",
    "504",
    "rate limit",
    "too many requests",
    "service unavailable",
    "temporary failure",
    "could not resolve",
)


def parse_utc(ts_str: str) -> datetime:
    """Parse strict YYYY-MM-DDTHH:MM:SSZ timestamp into a timezone-aware UTC datetime."""
    if not isinstance(ts_str, str) or not UTC_TS_RE.fullmatch(ts_str):
        raise ValueError(f"invalid ISO-8601 UTC timestamp: {ts_str!r}")
    return datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def parse_gh_version(text: str) -> tuple[int, int, int]:
    """Extract (major, minor, patch) from `gh --version` output."""
    m = GH_VERSION_RE.search(text or "")
    if not m:
        raise ValueError(f"unable to parse gh version from {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def eligible_ref_ids(index_doc: dict | None) -> set[str]:
    """Return every eligible pinned reference ID in index_doc, including usable deprecated refs."""
    ids: set[str] = set()
    for ref in (index_doc or {}).get("references") or []:
        if not isinstance(ref, dict):
            continue
        rid = ref.get("id")
        pin = str(ref.get("pin", ""))
        if isinstance(rid, str) and (LEARN_PIN_RE.match(pin) or GITHUB_PIN_RE.match(pin)):
            ids.add(rid)
    return ids


def select_qualifying_run_and_artifacts(
    runs: list[dict],
    artifacts_by_run: dict,
    current_run_id: int | str | None,
) -> tuple[dict | None, dict | None, str]:
    """Select the newest qualifying pins.yml run on main with valid pin-status & pin-drift-state artifacts."""
    qualifying = []
    curr_str = str(current_run_id) if current_run_id is not None else ""
    for run in runs or []:
        if not isinstance(run, dict):
            continue
        if run.get("path") != ".github/workflows/pins.yml":
            continue
        head_repo = (run.get("head_repository") or {}).get("full_name")
        if head_repo != EXPECTED_REPO:
            continue
        if run.get("head_branch") != "main":
            continue
        if run.get("event") not in {"schedule", "workflow_dispatch"}:
            continue
        rid = run.get("id")
        if rid is None or (curr_str and str(rid) == curr_str):
            continue
        qualifying.append(run)

    if not qualifying:
        return None, None, "no_prior_run"

    qualifying.sort(
        key=lambda r: (
            str(r.get("created_at") or ""),
            int(r.get("run_number") or 0),
            int(r.get("id") or 0),
        ),
        reverse=True,
    )

    for run in qualifying:
        rid = run["id"]
        arts = artifacts_by_run.get(rid)
        if arts is None:
            arts = artifacts_by_run.get(str(rid), [])
        by_name: dict[str, dict] = {}
        for art in arts or []:
            if not isinstance(art, dict) or art.get("expired", False):
                continue
            name = art.get("name")
            if name in ("pin-status", "pin-drift-state"):
                prev = by_name.get(name)
                if prev is None or int(art.get("id") or 0) > int(prev.get("id") or 0):
                    by_name[name] = art
        if "pin-status" in by_name and "pin-drift-state" in by_name:
            ps_size = int(by_name["pin-status"].get("size_in_bytes") or 0)
            ds_size = int(by_name["pin-drift-state"].get("size_in_bytes") or 0)
            if ps_size > MAX_ARTIFACT_BYTES or ds_size > MAX_ARTIFACT_BYTES:
                return None, None, "artifact_too_large"
            return run, {"pin-status": by_name["pin-status"], "pin-drift-state": by_name["pin-drift-state"]}, "ok"

    return None, None, "missing_artifact"


def safe_extract_single_commit_json(
    zip_path: Path,
    dest_dir: Path,
    expected_head_sha: str,
) -> tuple[Path, dict, bytes]:
    """Safely extract a single <40-hex>.json entry from zip_path and verify size and sourceCommit."""
    zip_path = Path(zip_path)
    dest_dir = Path(dest_dir)
    if not isinstance(expected_head_sha, str) or not SHA40_RE.fullmatch(expected_head_sha):
        raise ValueError(f"expected_head_sha must be a 40-char lowercase hex SHA, got {expected_head_sha!r}")

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) != 1:
            raise ValueError(f"expected 1 zip entry in {zip_path.name}, found {len(infos)}")
        info = infos[0]
        name = info.filename
        if info.is_dir():
            raise ValueError(f"refusing directory entry {name!r}")
        mode_type = (info.external_attr >> 16) & 0o170000
        if mode_type not in (0, 0o100000):
            raise ValueError(f"refusing non-regular zip entry {name!r} (mode {oct(mode_type)})")
        if ".." in name or "/" in name or "\\" in name or ":" in name:
            raise ValueError(f"refusing unsafe zip entry path {name!r}")
        if not COMMIT_JSON_RE.fullmatch(name):
            raise ValueError(f"unexpected artifact entry filename {name!r}")
        if info.compress_size > MAX_ARTIFACT_BYTES or info.file_size > MAX_ARTIFACT_BYTES:
            raise ValueError(f"artifact {name!r} exceeds MAX_ARTIFACT_BYTES ({MAX_ARTIFACT_BYTES})")
        with zf.open(info, "r") as fp:
            raw_bytes = fp.read(MAX_ARTIFACT_BYTES + 1)
        if len(raw_bytes) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"decompressed artifact {name!r} exceeds MAX_ARTIFACT_BYTES ({MAX_ARTIFACT_BYTES})")

    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"corrupt JSON in {name}: {e}") from e
    if not isinstance(doc, dict):
        raise ValueError(f"artifact {name} root must be a JSON object")  # noqa: TRY004
    if Path(name).stem != expected_head_sha or doc.get("sourceCommit") != expected_head_sha:
        raise ValueError(
            f"commit mismatch in {name}: stem={Path(name).stem!r}, "
            f"sourceCommit={doc.get('sourceCommit')!r}, expected={expected_head_sha!r}"
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    out_path = dest_dir / name
    if out_path.resolve().parent != dest_dir.resolve():
        raise ValueError(f"resolved output path escaped dest_dir: {out_path}")
    out_path.write_bytes(raw_bytes)
    return out_path, doc, raw_bytes


def build_attestation_verify_cmd(artifact_path: Path) -> list[str]:
    """Return the exact pinned `gh attestation verify` command for avd-ops/avd-assess pins.yml."""
    return [
        "gh",
        "attestation",
        "verify",
        str(artifact_path),
        "-R",
        EXPECTED_REPO,
        "--signer-workflow",
        EXPECTED_WORKFLOW,
        "--source-ref",
        EXPECTED_REF,
        "--predicate-type",
        EXPECTED_PREDICATE,
        "--cert-oidc-issuer",
        EXPECTED_OIDC_ISSUER,
        "--deny-self-hosted-runners",
        "--format",
        "json",
    ]


def _invoke_runner(runner, cmd: list[str], timeout: int) -> tuple[int, str, str]:
    if runner is None:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    res = runner(cmd)
    if isinstance(res, tuple) and len(res) == 3:
        return int(res[0]), str(res[1] or ""), str(res[2] or "")
    if hasattr(res, "returncode"):
        return int(res.returncode), str(getattr(res, "stdout", "") or ""), str(getattr(res, "stderr", "") or "")
    return 0, str(res or ""), ""


def _is_transient_attest_error(stderr_text: str) -> bool:
    low = (stderr_text or "").lower()
    return any(marker in low for marker in _TRANSIENT_ATTEST_MARKERS)


def verify_extracted_artifact_attestation(
    artifact_path: Path,
    raw_bytes: bytes,
    runner=None,
) -> tuple[bool, str, str]:
    """Verify SLSA provenance attestation for an extracted JSON artifact via gh CLI."""
    try:
        rc, out, err = _invoke_runner(runner, ["gh", "--version"], timeout=ATTESTATION_TIMEOUT_SECONDS)
    except (TimeoutError, subprocess.TimeoutExpired, OSError) as e:
        return False, "attestation_unavailable", f"gh --version failed: {e}"
    if rc != 0:
        return False, "attestation_unavailable", f"gh --version exited {rc}: {err.strip()}"
    try:
        ver = parse_gh_version(out)
    except ValueError as e:
        return False, "attestation_unavailable", str(e)
    if ver < MIN_GH_VERSION:
        return False, "attestation_unavailable", f"gh >= {'.'.join(map(str, MIN_GH_VERSION))} required, found {ver}"

    cmd = build_attestation_verify_cmd(Path(artifact_path))
    try:
        rc, out, err = _invoke_runner(runner, cmd, timeout=ATTESTATION_TIMEOUT_SECONDS)
    except (TimeoutError, subprocess.TimeoutExpired) as e:
        return False, "attestation_unavailable", f"gh attestation verify timed out: {e}"
    except OSError as e:
        return False, "attestation_unavailable", f"gh attestation verify OS error: {e}"

    if rc != 0:
        if _is_transient_attest_error(err):
            return False, "attestation_unavailable", err.strip() or f"gh exited {rc}"
        return False, "attestation_failed", err.strip() or f"gh exited {rc}"

    try:
        attestations = json.loads(out)
    except ValueError as e:
        return False, "attestation_failed", f"invalid attestation JSON: {e}"

    if not isinstance(attestations, list) or not attestations:
        return False, "attestation_failed", "empty or non-list attestation response"

    expected_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    for item in attestations:
        if not isinstance(item, dict):
            continue
        vr = item.get("verificationResult") or {}
        stmt = vr.get("statement") or {}
        if stmt.get("predicateType") != EXPECTED_PREDICATE:
            continue
        subjects = stmt.get("subject") or []
        if not any(
            isinstance(subj, dict)
            and isinstance(subj.get("digest"), dict)
            and subj["digest"].get("sha256") == expected_sha256
            for subj in subjects
        ):
            continue
        cert = (vr.get("signature") or {}).get("certificate") or {}
        source_repo = cert.get("sourceRepositoryURI") or ""
        signer_workflow = cert.get("buildSignerURI") or ""
        source_ref = cert.get("sourceRepositoryRef") or ""
        issuer = cert.get("issuer") or cert.get("oidcIssuer")
        runner_type = cert.get("runnerType")
        if issuer is not None and issuer != EXPECTED_OIDC_ISSUER:
            continue
        if runner_type is not None and str(runner_type).lower() == "self-hosted":
            continue
        if (
            source_repo.rstrip("/") in (EXPECTED_REPO, f"https://github.com/{EXPECTED_REPO}")
            and signer_workflow.startswith((f"https://github.com/{EXPECTED_WORKFLOW}@", f"{EXPECTED_WORKFLOW}@"))
            and source_ref == EXPECTED_REF
        ):
            return True, "none", "verified"

    return False, "attestation_failed", "no attestation matched pinned provenance and subject sha256"


def _validate_pin_status_doc(doc: dict) -> bool:
    if not isinstance(doc, dict):
        return False
    allowed = {"$schema", "schema", "checkedAtUtc", "sourceCommit", "eligibleRefCount", "references"}
    required = {"schema", "checkedAtUtc", "sourceCommit", "eligibleRefCount", "references"}
    if not required.issubset(doc.keys()) or not set(doc.keys()).issubset(allowed):
        return False
    if doc.get("schema") != PIN_STATUS_SCHEMA:
        return False
    try:
        parse_utc(doc.get("checkedAtUtc", ""))
    except ValueError:
        return False
    if not isinstance(doc.get("sourceCommit"), str) or not SHA40_RE.fullmatch(doc["sourceCommit"]):
        return False
    refs = doc.get("references")
    count = doc.get("eligibleRefCount")
    if not isinstance(refs, dict) or not isinstance(count, int) or isinstance(count, bool) or count != len(refs):
        return False
    for slug, entry in refs.items():
        if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug) or not isinstance(entry, dict):
            return False
        st = entry.get("status")
        if st not in VALID_REF_STATUSES:
            return False
        if st == "unavailable":
            if set(entry.keys()) != {"status", "failureCategory"}:
                return False
            if entry.get("failureCategory") not in VALID_FAILURE_CATEGORIES:
                return False
        elif set(entry.keys()) != {"status"}:
            return False
    return True


def _validate_drift_state_doc(doc: dict) -> bool:
    if not isinstance(doc, dict):
        return False
    required = {
        "schema",
        "checkedAtUtc",
        "sourceCommit",
        "references",
        "repositories",
        "unpinnedChecklistIds",
        "landingZoneParamsDigest",
        "repoHealthCoverageRatio",
        "consecutiveLowCoverageRuns",
        "lastPostedFindingsSha256",
    }
    allowed = required | {"$schema"}
    if not required.issubset(doc.keys()) or not set(doc.keys()).issubset(allowed):
        return False
    if doc.get("schema") != PIN_DRIFT_STATE_SCHEMA:
        return False
    try:
        parse_utc(doc.get("checkedAtUtc", ""))
    except ValueError:
        return False
    if not isinstance(doc.get("sourceCommit"), str) or not SHA40_RE.fullmatch(doc["sourceCommit"]):
        return False
    refs = doc.get("references")
    if not isinstance(refs, dict):
        return False
    ref_allowed = {
        "status",
        "failureCategory",
        "lastKnownStatus",
        "liveDigest",
        "firstDriftedUtc",
        "consecutiveUnavailableRuns",
    }
    for slug, entry in refs.items():
        if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug) or not isinstance(entry, dict):
            return False
        if not {"status", "lastKnownStatus"}.issubset(entry.keys()) or not set(entry.keys()).issubset(ref_allowed):
            return False
        st = entry.get("status")
        if st not in VALID_REF_STATUSES or entry.get("lastKnownStatus") not in {"ok", "drifted"}:
            return False
        if st == "unavailable":
            if entry.get("failureCategory") not in VALID_FAILURE_CATEGORIES:
                return False
        elif "failureCategory" in entry:
            return False
        if "liveDigest" in entry and (
            not isinstance(entry["liveDigest"], str) or not SHA64_RE.fullmatch(entry["liveDigest"])
        ):
            return False
        if "firstDriftedUtc" in entry:
            try:
                parse_utc(entry["firstDriftedUtc"])
            except ValueError:
                return False
        if "consecutiveUnavailableRuns" in entry:
            cur_u = entry["consecutiveUnavailableRuns"]
            if not isinstance(cur_u, int) or isinstance(cur_u, bool) or cur_u < 1:
                return False

    repos = doc.get("repositories")
    if not isinstance(repos, dict):
        return False
    repo_req = {"id", "fullName", "status", "archived", "disabled", "spdx"}
    for rkey, rentry in repos.items():
        if not isinstance(rkey, str) or not REPO_KEY_RE.fullmatch(rkey) or not isinstance(rentry, dict):
            return False
        if set(rentry.keys()) != repo_req:
            return False
        if rentry["status"] not in VALID_REPO_STATUSES:
            return False
        rid = rentry["id"]
        if rid is not None and (not isinstance(rid, int) or isinstance(rid, bool) or rid < 1):
            return False
        fn = rentry["fullName"]
        if fn is not None and (not isinstance(fn, str) or len(fn) > 140 or not FULL_NAME_RE.fullmatch(fn)):
            return False
        if rentry["archived"] is not None and not isinstance(rentry["archived"], bool):
            return False
        if rentry["disabled"] is not None and not isinstance(rentry["disabled"], bool):
            return False
        spdx = rentry["spdx"]
        if spdx is not None and (not isinstance(spdx, str) or not SPDX_TOKEN_RE.fullmatch(spdx)):
            return False

    unpinned = doc.get("unpinnedChecklistIds")
    if not isinstance(unpinned, list) or len(unpinned) > 500 or len(set(unpinned)) != len(unpinned):
        return False
    if any(not isinstance(cid, str) or not CHECKLIST_ID_RE.fullmatch(cid) for cid in unpinned):
        return False
    lz_digest = doc.get("landingZoneParamsDigest")
    if not isinstance(lz_digest, str) or not SHA64_RE.fullmatch(lz_digest):
        return False
    cov = doc.get("repoHealthCoverageRatio")
    if not isinstance(cov, (int, float)) or isinstance(cov, bool) or not (0.0 <= float(cov) <= 1.0):
        return False
    low_cov = doc.get("consecutiveLowCoverageRuns")
    if not isinstance(low_cov, int) or isinstance(low_cov, bool) or low_cov < 0:
        return False
    last_sha = doc.get("lastPostedFindingsSha256")
    return last_sha is None or (isinstance(last_sha, str) and bool(SHA64_RE.fullmatch(last_sha)))


def validate_baseline_corpus_integrity(
    pin_status_doc: dict,
    drift_state_doc: dict,
    index_doc: dict,
    curr_checked_at_utc: str,
    min_replay_floor_utc: str | None = None,
) -> tuple[bool, str]:
    """Validate structural integrity, cross-document consistency, index.json coverage, and replay safety."""
    if not _validate_pin_status_doc(pin_status_doc) or not _validate_drift_state_doc(drift_state_doc):
        return False, "schema_invalid"
    if pin_status_doc["sourceCommit"] != drift_state_doc["sourceCommit"]:
        return False, "schema_invalid"
    if pin_status_doc["checkedAtUtc"] != drift_state_doc["checkedAtUtc"]:
        return False, "schema_invalid"

    expected_ids = eligible_ref_ids(index_doc)
    ps_ids = set(pin_status_doc["references"].keys())
    ds_ids = set(drift_state_doc["references"].keys())
    if ps_ids != expected_ids or ds_ids != expected_ids:
        return False, "schema_invalid"

    try:
        prev_dt = parse_utc(pin_status_doc["checkedAtUtc"])
        curr_dt = parse_utc(curr_checked_at_utc)
    except ValueError:
        return False, "schema_invalid"

    if prev_dt > curr_dt:
        return False, "clock_skew"
    if min_replay_floor_utc is not None:
        try:
            floor_dt = parse_utc(min_replay_floor_utc)
        except ValueError:
            return False, "schema_invalid"
        if prev_dt < floor_dt:
            return False, "clock_skew"

    return True, "none"


def evaluate_watchdog_age(
    prev_checked_at_utc: str,
    curr_checked_at_utc: str,
) -> tuple[str, str, int | None, int | None]:
    """Compute continuous age between baseline and current checkedAtUtc and classify watchdog status."""
    prev_dt = parse_utc(prev_checked_at_utc)
    curr_dt = parse_utc(curr_checked_at_utc)
    age_seconds = int((curr_dt - prev_dt).total_seconds())
    if age_seconds < 0:
        return "invalid", "clock_skew", age_seconds, None
    age_days = int(age_seconds // 86400)
    if age_seconds <= WATCHDOG_MAX_AGE_DAYS * 86400:
        return "ok", "none", age_seconds, age_days
    if age_seconds <= FAIL_OPEN_MAX_AGE_DAYS * 86400:
        return "stale", "gap_over_14d", age_seconds, age_days
    return "stale", "stale_over_30d", age_seconds, age_days


def _gh_api_json(endpoint: str) -> dict:
    proc = subprocess.run(
        ["gh", "api", endpoint],
        capture_output=True,
        text=True,
        timeout=ATTESTATION_TIMEOUT_SECONDS,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"gh api {endpoint} exited {proc.returncode}")
    return json.loads(proc.stdout)


def _gh_api_bytes(endpoint: str) -> bytes:
    proc = subprocess.run(
        ["gh", "api", endpoint],
        capture_output=True,
        timeout=ATTESTATION_TIMEOUT_SECONDS,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(err or f"gh api {endpoint} exited {proc.returncode}")
    return proc.stdout


def _load_index_at_commit(commit_sha: str, repo_root: Path) -> dict:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "show", f"{commit_sha}:index.json"],
        capture_output=True,
        text=True,
        timeout=ATTESTATION_TIMEOUT_SECONDS,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git show {commit_sha}:index.json failed")
    return json.loads(proc.stdout)


def _prior_baseline_payload(
    status: str,
    reason: str,
    *,
    security_alert: bool = False,
    pin_status: dict | None = None,
    pin_drift_state: dict | None = None,
) -> dict:
    return {
        "schema": PRIOR_BASELINE_SCHEMA,
        "baselineStatus": status,
        "baselineReason": reason,
        "securityAlert": security_alert,
        "pinStatus": pin_status,
        "pinDriftState": pin_drift_state,
    }


def fetch_baseline_cli(args) -> int:
    repo = args.repo
    curr_checked_at = args.curr_checked_at
    if not curr_checked_at and args.pin_status:
        ps_curr = json.loads(Path(args.pin_status).read_text(encoding="utf-8"))
        curr_checked_at = ps_curr["checkedAtUtc"]
    if not curr_checked_at:
        curr_checked_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    current_run_id = args.current_run_id or os.environ.get("GITHUB_RUN_ID")
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    def _write_result(payload: dict) -> int:
        out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        print(f"Baseline: status={payload['baselineStatus']} reason={payload['baselineReason']}")
        return 0

    try:
        runs_doc = _gh_api_json(f"repos/{repo}/actions/workflows/pins.yml/runs?branch=main&per_page=20")
        runs = runs_doc.get("workflow_runs") or []
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        print(f"Baseline API listing failed: {e}", file=sys.stderr)
        return _write_result(_prior_baseline_payload("missing", "api_error"))

    # Inspect artifacts for qualifying runs newest-first.
    artifacts_by_run: dict[int, list[dict]] = {}
    qualifying_ids = [
        r["id"]
        for r in runs
        if isinstance(r, dict)
        and r.get("path") == ".github/workflows/pins.yml"
        and (r.get("head_repository") or {}).get("full_name") == EXPECTED_REPO
        and r.get("head_branch") == "main"
        and r.get("event") in {"schedule", "workflow_dispatch"}
        and r.get("id") is not None
        and (not current_run_id or str(r.get("id")) != str(current_run_id))
    ]
    for rid in qualifying_ids:
        try:
            arts_doc = _gh_api_json(f"repos/{repo}/actions/runs/{rid}/artifacts?per_page=20")
            artifacts_by_run[rid] = arts_doc.get("artifacts") or []
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            print(f"Baseline artifact listing failed for run {rid}: {e}", file=sys.stderr)
            return _write_result(_prior_baseline_payload("missing", "api_error"))

    run_obj, arts, sel_reason = select_qualifying_run_and_artifacts(runs, artifacts_by_run, current_run_id)
    if sel_reason != "ok" or run_obj is None or arts is None:
        status = "invalid" if sel_reason == "artifact_too_large" else "missing"
        return _write_result(_prior_baseline_payload(status, sel_reason))

    head_sha = run_obj.get("head_sha") or ""
    if not SHA40_RE.fullmatch(head_sha):
        return _write_result(_prior_baseline_payload("invalid", "schema_invalid"))

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        try:
            ps_zip = tdir / "pin-status.zip"
            ds_zip = tdir / "pin-drift-state.zip"
            ps_zip.write_bytes(_gh_api_bytes(f"repos/{repo}/actions/artifacts/{arts['pin-status']['id']}/zip"))
            ds_zip.write_bytes(_gh_api_bytes(f"repos/{repo}/actions/artifacts/{arts['pin-drift-state']['id']}/zip"))
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as e:
            print(f"Baseline artifact download failed: {e}", file=sys.stderr)
            return _write_result(_prior_baseline_payload("missing", "api_error"))

        try:
            ps_path, ps_doc, ps_raw = safe_extract_single_commit_json(ps_zip, tdir / "ps", head_sha)
            ds_path, ds_doc, ds_raw = safe_extract_single_commit_json(ds_zip, tdir / "ds", head_sha)
        except (OSError, ValueError, zipfile.BadZipFile) as e:
            print(f"Baseline extraction failed: {e}", file=sys.stderr)
            return _write_result(_prior_baseline_payload("invalid", "schema_invalid"))

        for art_path, art_raw in ((ps_path, ps_raw), (ds_path, ds_raw)):
            ok, reason, detail = verify_extracted_artifact_attestation(art_path, art_raw)
            if not ok:
                print(f"Baseline attestation {reason}: {detail}", file=sys.stderr)
                status = "missing" if reason == "attestation_unavailable" else "invalid"
                return _write_result(
                    _prior_baseline_payload(status, reason, security_alert=(reason == "attestation_failed"))
                )

    repo_root = Path(args.repo_root) if args.repo_root else Path(__file__).resolve().parent.parent
    try:
        index_doc = _load_index_at_commit(head_sha, repo_root)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        print(f"Failed loading index.json at {head_sha}: {e}", file=sys.stderr)
        return _write_result(_prior_baseline_payload("invalid", "schema_invalid"))

    valid, val_reason = validate_baseline_corpus_integrity(
        ps_doc,
        ds_doc,
        index_doc,
        curr_checked_at,
        min_replay_floor_utc=args.min_replay_floor,
    )
    if not valid:
        return _write_result(_prior_baseline_payload("invalid", val_reason))

    age_status, age_reason, _, _ = evaluate_watchdog_age(ps_doc["checkedAtUtc"], curr_checked_at)
    return _write_result(
        _prior_baseline_payload(
            age_status,
            age_reason,
            security_alert=False,
            pin_status=ps_doc,
            pin_drift_state=ds_doc,
        )
    )


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_fb = sub.add_parser("fetch-baseline", help="Fetch and verify the latest attested baseline artifacts.")
    p_fb.add_argument("--repo", default=EXPECTED_REPO)
    p_fb.add_argument("--current-run-id", default=None)
    p_fb.add_argument("--curr-checked-at", default=None)
    p_fb.add_argument("--pin-status", default=None)
    p_fb.add_argument("--min-replay-floor", default=None)
    p_fb.add_argument("--repo-root", default=None)
    p_fb.add_argument("--out", default="out/prior-baseline.json")
    args = ap.parse_args(argv)

    if args.cmd == "fetch-baseline":
        return fetch_baseline_cli(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
