#!/usr/bin/env python3
"""Reports pin drift: a Learn page whose git_commit_id no longer matches a reference's pin, a GitHub
source whose pinned path no longer exists at its default branch, new or removed landing zone parameters
against dimensions.yaml, and new or removed AVD review checklist items against the pinned claims. It only
reports; nothing moves a pin except a reviewed pull request. Run by .github/workflows/pins.yml weekly,
which opens or updates one issue with the output.

Usage: python3 scripts/check_pins.py [--write-report FILE]
The report is always written, with a "Could not check" section for anything a fetch failed on, and the
exit code is 0: drift is a to-do, not a failure. Under GitHub Actions it also writes items= (drift found)
and unchecked= (fetches that failed) to $GITHUB_OUTPUT; the workflow closes its issue when both are 0.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import http_policy

ROOT = Path(__file__).resolve().parent.parent
ALLOWED_CLASSES = ("learn", "github_pinned", "github_pins_aux", "archive")
MAX_BYTES = 2 * 1024 * 1024
LEARN_PIN = re.compile(r"^Learn git_commit_id ([0-9a-f]{40}), updated_at (\d{4}-\d{2}-\d{2})$")
GITHUB_PIN = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/(blob|tree)/[0-9a-f]{40}(?:/(.*))?$")
ARCHIVE_URL = re.compile(r"^https://web\.archive\.org/web/\d{14}/https?://\S+$")
WAYBACK_SNAP = re.compile(r"https?://web\.archive\.org/web/\d{14}/[^\s\"'<>]+")
META = re.compile(r'<meta name="(git_commit_id|updated_at)" content="([^"]+)"')
CHECKLIST = "https://raw.githubusercontent.com/Azure/review-checklists/main/checklists/avd_checklist.en.json"
CHECKLIST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}$")
UUID_LIKE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
UA = {"User-Agent": "avd-assess pin check (https://github.com/avd-ops/avd-assess)"}
TIMEOUT = 20
WORKERS = 2
RETRY_CAP = 30  # seconds; the longest Retry-After we honor before the one retry
DEFAULT_ARCHIVE_MAX_CONSECUTIVE_FAILURES = 5
HOST_DELAYS = {
    "learn.microsoft.com": 0.4,
    "archive.org": 1.2,
    "web.archive.org": 1.2,
    "api.github.com": 0.5,
}
FAILURE_CATEGORIES = ("timeout", "rate_limit", "unavailable_source", "invalid_response")
PIN_STATUS_SCHEMA = "avd-assess-pin-status/v1"
PIN_DRIFT_SCHEMA = "avd-assess-pin-drift/v1"
PIN_DRIFT_STATE_SCHEMA = "avd-assess-pin-drift-state/v1"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}\Z")
GITHUB_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
DEFAULT_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/+-]{1,100}\Z")
SPDX_TOKEN_RE = re.compile(r"^[A-Za-z0-9.+-]{1,64}\Z")
UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
MAX_REPO_META_BYTES = 256 * 1024
RENAMED_SENTINEL = object()
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
BIDI_OR_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_HOST_LOCK = threading.Lock()
_HOST_NEXT = {}
_GH_META_LOCK = threading.Lock()
_GH_META_CACHE = {}
_GH_META_INFLIGHT = {}
_GH_API_CIRCUIT_OPEN = False
_GH_FALLBACK_LOCK = threading.Lock()
_GH_FALLBACK_BRANCH_CACHE = {}
_GH_FALLBACK_INFLIGHT = {}


def sanitize_plain_text(val, max_len=200):
    """Strip ANSI, control, BiDi, and non-ASCII chars and neutralize Markdown/GH-Actions triggers."""
    if val is None:
        return ""
    s = str(val)
    s = ANSI_ESCAPE_RE.sub("", s)
    s = BIDI_OR_ZW_RE.sub("", s)
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = CTRL_CHARS_RE.sub("", s)
    s = "".join(ch for ch in s if 0x20 <= ord(ch) <= 0x7E)
    s = s.replace("<!--", "< !--").replace("-->", "-- >")
    s = re.sub(r":{2,}", ":", s)
    s = s.replace("@", "(at)").replace("#", "(num)")
    s = s.strip()
    if max_len > 0 and len(s) > max_len:
        if max_len >= 4:
            return s[: max_len - 3] + "..."
        return s[:max_len]
    return s


def _validate_default_branch(val):
    if not isinstance(val, str) or not DEFAULT_BRANCH_RE.fullmatch(val):
        return None
    if ".." in val or "//" in val or val.startswith("/") or val.endswith("/"):
        return None
    low = val.lower()
    if "%2f" in low or "%5c" in low:
        return None
    return val


def _normalize_pushed_at(val):
    if not isinstance(val, str) or not val:
        return None
    try:
        iso = val[:-1] + "+00:00" if val.endswith("Z") else val
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        out = dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return out if UTC_TS_RE.fullmatch(out) else None
    except ValueError:
        return None


def reset_github_meta_state():
    """Clear single-flight metadata caches and reset the run-scoped GitHub API circuit breaker."""
    global _GH_API_CIRCUIT_OPEN
    with _GH_META_LOCK:
        _GH_META_CACHE.clear()
        _GH_META_INFLIGHT.clear()
        _GH_API_CIRCUIT_OPEN = False
    with _GH_FALLBACK_LOCK:
        _GH_FALLBACK_BRANCH_CACHE.clear()
        _GH_FALLBACK_INFLIGHT.clear()


def classify_failure(error, missing_meta=False):
    """Map fetch or parse failures to the closed pin-status failureCategory enum."""
    if missing_meta or isinstance(error, (ValueError, json.JSONDecodeError)):
        return "invalid_response"
    if isinstance(error, urllib.error.HTTPError):
        if error.code == 429:
            return "rate_limit"
        return "unavailable_source"
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, urllib.error.URLError) and "timed out" in str(error).lower():
        return "timeout"
    return "unavailable_source"


def is_eligible_pinned_ref(ref):
    """True for any pinned reference, INCLUDING usable deprecated refs (never exempted)."""
    if not isinstance(ref, dict):
        return False
    pin = str(ref.get("pin", ""))
    return bool(LEARN_PIN.match(pin) or GITHUB_PIN.match(pin))


def _pin_kind(ref):
    pin = str((ref or {}).get("pin", ""))
    if LEARN_PIN.match(pin):
        return "learn"
    if GITHUB_PIN.match(pin):
        return "github"
    return None


def _pace(url):
    """Spaces requests to rate-limited hosts (Learn, Wayback) so weekly runs avoid HTTP 429 storms."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    delay = HOST_DELAYS.get(host, 0.0)
    if delay <= 0:
        return
    with _HOST_LOCK:
        now = time.monotonic()
        wait = max(0.0, _HOST_NEXT.get(host, now) - now)
        _HOST_NEXT[host] = max(now, _HOST_NEXT.get(host, now)) + delay
    if wait > 0:
        time.sleep(wait)


def retry_after(error):
    """Seconds to wait before retrying a 429, a 5xx or a timeout or reset, or None for an error worth
    reporting at once (a 404 or policy refusal is not a hiccup)."""
    if isinstance(error, http_policy.PolicyError):
        return None
    if isinstance(error, urllib.error.HTTPError):
        if not (error.code == 429 or 500 <= error.code < 600):
            return None
        try:
            return min(RETRY_CAP, max(1, int((error.headers or {}).get("Retry-After", ""))))
        except (TypeError, ValueError):
            return 5
    return 5 if isinstance(error, (urllib.error.URLError, TimeoutError, ConnectionError)) else None


def fetch(url, method="GET"):
    """One retry, after a backoff, on a rate limit (429), a server error (5xx), a timeout or a reset:
    Learn rate-limits a weekly run of every page, and a transient error is not drift."""
    for attempt in (1, 2):
        _pace(url)
        try:
            return http_policy.safe_fetch(
                url,
                method=method,
                allowed_classes=ALLOWED_CLASSES,
                headers=UA,
                timeout=TIMEOUT,
                max_bytes=MAX_BYTES,
            )
        except (http_policy.PolicyError, urllib.error.URLError, TimeoutError, ConnectionError) as e:  # HTTPError is a URLError
            wait = retry_after(e)
            if attempt == 2 or wait is None:
                raise
            time.sleep(wait)


def exists(owner, repo, branch, path):
    """True if the path exists at the branch, False if GitHub says 404, None if it can't be checked.
    github.com answers for files and folders; raw.githubusercontent.com only for files, but it is the
    one host some build containers can reach, so it is the fallback for files and, best effort, for a
    folder's README; a folder raw can't see stays unchecked rather than reported gone."""
    if branch is RENAMED_SENTINEL or not branch:
        return None
    for url, kinds in ((f"https://github.com/{owner}/{repo}/tree/{branch}/{path}".rstrip("/"), "any"),
                       (f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}".rstrip("/"), "file"),
                       (f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}/README.md".replace("//README", "/README"), "folder")):
        try:
            fetch(url, "HEAD")
            return True
        except urllib.error.HTTPError as e:
            if e.code == 404 and kinds == "any":
                return False
            continue  # raw can't say a folder is gone (it may just have no README); only github.com can
        except (http_policy.PolicyError, urllib.error.URLError, TimeoutError, ConnectionError, OSError) as err:
            _ = err  # try next fallback URL if this vantage cannot reach github.com or raw
    return None


def _empty_repo_meta(status="unavailable", failure_category="unavailable_source", redirect_detected=False):
    return {
        "status": status,
        "failureCategory": failure_category,
        "redirectDetected": redirect_detected,
        "id": None,
        "fullName": None,
        "defaultBranch": None,
        "archived": None,
        "disabled": None,
        "pushedAt": None,
        "spdx": None,
    }


def _fetch_repo_meta_uncached(owner, repo, metadata_fetcher=None):
    global _GH_API_CIRCUIT_OPEN
    with _GH_META_LOCK:
        if _GH_API_CIRCUIT_OPEN:
            return _empty_repo_meta(status="unavailable", failure_category="rate_limit")

    url = f"https://api.github.com/repos/{owner}/{repo}"
    fetcher = metadata_fetcher or http_policy.safe_fetch_metadata
    _pace(url)
    try:
        status_code, headers_map, raw_bytes = fetcher(
            url,
            allowed_classes=("github_pins_aux",),
            headers=UA,
            timeout=TIMEOUT,
            max_bytes=MAX_REPO_META_BYTES,
        )
    except http_policy.PolicyError:
        return _empty_repo_meta(status="unavailable", failure_category="invalid_response")
    except TimeoutError:
        return _empty_repo_meta(status="unavailable", failure_category="timeout")
    except urllib.error.URLError as e:
        cat = "timeout" if "timed out" in str(e).lower() else "unavailable_source"
        return _empty_repo_meta(status="unavailable", failure_category=cat)
    except (OSError, ConnectionError):
        return _empty_repo_meta(status="unavailable", failure_category="unavailable_source")

    if status_code == 429:
        with _GH_META_LOCK:
            _GH_API_CIRCUIT_OPEN = True
        return _empty_repo_meta(status="unavailable", failure_category="rate_limit")

    if status_code == 403:
        rem = [v.strip() for v in headers_map.get("x-ratelimit-remaining", [])]
        if "0" in rem or bool(headers_map.get("retry-after")):
            with _GH_META_LOCK:
                _GH_API_CIRCUIT_OPEN = True
            return _empty_repo_meta(status="unavailable", failure_category="rate_limit")
        return _empty_repo_meta(status="unavailable", failure_category="unavailable_source")

    if status_code in (404, 410):
        return _empty_repo_meta(status="gone", failure_category="unavailable_source")

    if status_code == 451:
        return _empty_repo_meta(status="blocked", failure_category="unavailable_source")

    if status_code in (301, 308):
        return _empty_repo_meta(status="renamed", failure_category="unavailable_source", redirect_detected=True)

    if status_code != 200:
        return _empty_repo_meta(status="unavailable", failure_category="unavailable_source")

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return _empty_repo_meta(status="unavailable", failure_category="invalid_response")

    if not isinstance(data, dict):
        return _empty_repo_meta(status="unavailable", failure_category="invalid_response")

    repo_id = data.get("id")
    full_name = data.get("full_name")
    branch = _validate_default_branch(data.get("default_branch"))
    if (
        not isinstance(repo_id, int)
        or isinstance(repo_id, bool)
        or repo_id < 1
        or not isinstance(full_name, str)
        or len(full_name) > 140
        or not GITHUB_FULL_NAME_RE.fullmatch(full_name)
        or branch is None
    ):
        return _empty_repo_meta(status="unavailable", failure_category="invalid_response")

    archived = data["archived"] if isinstance(data.get("archived"), bool) else None
    disabled = data["disabled"] if isinstance(data.get("disabled"), bool) else None
    pushed_at = _normalize_pushed_at(data.get("pushed_at"))
    spdx = None
    lic = data.get("license")
    if isinstance(lic, dict):
        raw_spdx = lic.get("spdx_id")
        if isinstance(raw_spdx, str) and SPDX_TOKEN_RE.fullmatch(raw_spdx):
            spdx = raw_spdx

    meta_status = "renamed" if full_name.lower() != f"{owner}/{repo}".lower() else "ok"
    return {
        "status": meta_status,
        "failureCategory": None,
        "redirectDetected": False,
        "id": repo_id,
        "fullName": full_name,
        "defaultBranch": branch,
        "archived": archived,
        "disabled": disabled,
        "pushedAt": pushed_at,
        "spdx": spdx,
    }


def fetch_github_repo_meta(owner, repo, metadata_fetcher=None):
    """Single-flight, negative-cached GitHub repository metadata lookup with run-scoped circuit breaker."""
    key = (owner.lower(), repo.lower())
    with _GH_META_LOCK:
        if key in _GH_META_CACHE:
            return dict(_GH_META_CACHE[key])
        event = _GH_META_INFLIGHT.get(key)
        if event is None:
            event = threading.Event()
            _GH_META_INFLIGHT[key] = event
            is_leader = True
        else:
            is_leader = False
    if not is_leader:
        event.wait()
        with _GH_META_LOCK:
            return dict(_GH_META_CACHE[key])

    result = None
    try:
        result = _fetch_repo_meta_uncached(owner, repo, metadata_fetcher=metadata_fetcher)
    finally:
        if result is None:
            result = _empty_repo_meta(status="unavailable", failure_category="unavailable_source")
        with _GH_META_LOCK:
            _GH_META_CACHE[key] = result
            _GH_META_INFLIGHT.pop(key, None)
            event.set()
    return dict(result)


def _probe_fallback_branch(owner, repo):
    key = (owner.lower(), repo.lower())
    with _GH_FALLBACK_LOCK:
        if key in _GH_FALLBACK_BRANCH_CACHE:
            return _GH_FALLBACK_BRANCH_CACHE[key]
        event = _GH_FALLBACK_INFLIGHT.get(key)
        if event is None:
            event = threading.Event()
            _GH_FALLBACK_INFLIGHT[key] = event
            is_leader = True
        else:
            is_leader = False
    if not is_leader:
        event.wait()
        with _GH_FALLBACK_LOCK:
            return _GH_FALLBACK_BRANCH_CACHE[key]

    found_branch = None
    try:
        for branch in ("main", "master"):
            if exists(owner, repo, branch, ""):
                found_branch = branch
                break
    finally:
        with _GH_FALLBACK_LOCK:
            _GH_FALLBACK_BRANCH_CACHE[key] = found_branch
            _GH_FALLBACK_INFLIGHT.pop(key, None)
            event.set()
    return found_branch


def default_branch(owner, repo):
    """The repo's default branch from cached API metadata, RENAMED_SENTINEL on redirect, or fallback probe."""
    meta = fetch_github_repo_meta(owner, repo)
    if meta["redirectDetected"]:
        return RENAMED_SENTINEL
    if meta["status"] in ("gone", "blocked"):
        return None
    if meta["defaultBranch"]:
        return meta["defaultBranch"]
    return _probe_fallback_branch(owner, repo)


def learn_one_detailed(ref):
    """Check one Learn-pinned reference (including deprecated refs) and return structured status."""
    m = LEARN_PIN.match(str(ref.get("pin", "")))
    if not m:
        return None
    rid = ref["id"]
    try:
        meta = dict(META.findall(fetch(ref["url"])))
    except (http_policy.PolicyError, urllib.error.URLError, TimeoutError, ConnectionError, OSError, ValueError) as e:
        return {
            "id": rid,
            "status": "unavailable",
            "failureCategory": classify_failure(e),
            "row": "",
            "error": f"{rid}: {e}",
            "liveDigest": None,
        }
    live_commit = meta.get("git_commit_id", "")
    if not re.fullmatch(r"[0-9a-f]{40}", live_commit):
        return {
            "id": rid,
            "status": "unavailable",
            "failureCategory": classify_failure(None, missing_meta=True),
            "row": "",
            "error": f"{rid}: missing git_commit_id meta tag at {ref['url']}",
            "liveDigest": None,
        }
    live_digest = hashlib.sha256(f"learn:{live_commit}".encode("ascii")).hexdigest()
    if live_commit != m.group(1):
        return {
            "id": rid,
            "status": "drifted",
            "failureCategory": None,
            "row": f"| `{rid}` | {m.group(2)} | {meta.get('updated_at', '?')[:10]} | {len(ref.get('claims') or [])} | {ref['url']} |",
            "error": "",
            "liveDigest": live_digest,
        }
    return {"id": rid, "status": "ok", "failureCategory": None, "row": "", "error": "", "liveDigest": live_digest}


def learn_one(ref):
    res = learn_one_detailed(ref)
    if res is None:
        return None
    if res["status"] == "unavailable":
        return ("fail", res["error"])
    if res["status"] == "drifted":
        return ("drift", res["row"])
    return ("ok", "")


def github_one_detailed(ref):
    """Check one GitHub-pinned reference (including deprecated refs) and return structured status."""
    m = GITHUB_PIN.match(str(ref.get("pin", "")))
    if not m:
        return None
    rid = ref["id"]
    owner, repo, kind, path = m.groups()
    meta = fetch_github_repo_meta(owner, repo)
    branch = default_branch(owner, repo)
    if branch is RENAMED_SENTINEL:
        return {
            "id": rid,
            "status": "unavailable",
            "failureCategory": "unavailable_source",
            "row": "",
            "error": f"{rid}: repository {owner}/{repo} redirected (301/308); skipped path check",
            "liveDigest": None,
        }
    if branch is None:
        cat = meta.get("failureCategory") or "unavailable_source"
        return {
            "id": rid,
            "status": "unavailable",
            "failureCategory": cat,
            "row": "",
            "error": f"{rid}: no default branch found for {owner}/{repo}",
            "liveDigest": None,
        }
    found = exists(owner, repo, branch, path or "")
    if found is None:
        return {
            "id": rid,
            "status": "unavailable",
            "failureCategory": "unavailable_source",
            "row": "",
            "error": f"{rid}: {owner}/{repo} {kind} {path or '(root)'} at {branch} could not be checked from here",
            "liveDigest": None,
        }
    if not found:
        return {
            "id": rid,
            "status": "drifted",
            "failureCategory": None,
            "row": f"| `{rid}` | {path or '(repo root)'} | {owner}/{repo} |",
            "error": "",
            "liveDigest": hashlib.sha256(f"github:drifted:{branch}".encode("ascii")).hexdigest(),
        }
    return {
        "id": rid,
        "status": "ok",
        "failureCategory": None,
        "row": "",
        "error": "",
        "liveDigest": hashlib.sha256(f"github:ok:{branch}".encode("ascii")).hexdigest(),
    }


def github_one(ref):
    res = github_one_detailed(ref)
    if res is None:
        return None
    if res["status"] == "unavailable":
        return ("fail", res["error"])
    if res["status"] == "drifted":
        return ("drift", res["row"])
    return ("ok", "")


def deduplicated_sweep(commit_refs_map, learn_fn=None, github_fn=None):
    """Check unique (pin_kind, url, pin) pairs once across active commits and fan out per commit."""
    learn_checker = learn_fn or learn_one_detailed
    github_checker = github_fn or github_one_detailed
    cache = {}
    unique_items = []
    total_slots = 0

    for refs in commit_refs_map.values():
        for ref in refs:
            kind = _pin_kind(ref)
            if kind is None:
                continue
            total_slots += 1
            key = (kind, str(ref.get("url", "")), str(ref.get("pin", "")))
            if key not in cache:
                cache[key] = None
                unique_items.append((key, ref))

    def _run_one(item):
        key, ref = item
        kind = key[0]
        res = learn_checker(ref) if kind == "learn" else github_checker(ref)
        if res is None:
            res = {"id": ref["id"], "status": "unavailable", "failureCategory": "invalid_response", "row": "", "error": f"{ref['id']}: unchecked", "liveDigest": None}
        return key, res

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for key, res in pool.map(_run_one, unique_items):
            cache[key] = res

    per_commit = {}
    for commit, refs in commit_refs_map.items():
        results = {}
        for ref in refs:
            kind = _pin_kind(ref)
            if kind is None:
                continue
            key = (kind, str(ref.get("url", "")), str(ref.get("pin", "")))
            base = cache[key]
            results[ref["id"]] = {
                "id": ref["id"],
                "status": base["status"],
                "failureCategory": base.get("failureCategory"),
                "row": base.get("row", ""),
                "error": base.get("error", ""),
                "liveDigest": base.get("liveDigest"),
            }
        per_commit[commit] = results
    stats = {"uniqueChecked": len(unique_items), "totalSlots": total_slots}
    return per_commit, stats


def build_pin_status(refs, ref_results, source_commit, checked_at_utc=None):
    """Build a complete avd-assess-pin-status/v1 document covering every eligible pinned ref."""
    ts = checked_at_utc or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    eligible = [r for r in refs if is_eligible_pinned_ref(r)]
    ref_map = {}
    for ref in sorted(eligible, key=lambda r: r["id"]):
        rid = ref["id"]
        res = ref_results.get(rid)
        if not res:
            ref_map[rid] = {"status": "unavailable", "failureCategory": "unavailable_source"}
            continue
        status = res["status"]
        if status == "unavailable":
            cat = res.get("failureCategory") or "unavailable_source"
            if cat not in FAILURE_CATEGORIES:
                cat = "unavailable_source"
            ref_map[rid] = {"status": "unavailable", "failureCategory": cat}
        elif status == "drifted":
            ref_map[rid] = {"status": "drifted"}
        else:
            ref_map[rid] = {"status": "ok"}
    return {
        "$schema": "https://assess.avd-ops.dev/schemas/avd-assess-pin-status/v1.json",
        "schema": PIN_STATUS_SCHEMA,
        "checkedAtUtc": ts,
        "sourceCommit": source_commit,
        "eligibleRefCount": len(ref_map),
        "references": ref_map,
    }


def prune_pin_status_dir(dir_path, active_commits, now_utc=None, max_active=3, max_age_days=30, max_bytes=512 * 1024):
    """Enforce active commit count/size caps and prune retired commit files older than max_age_days."""
    root = Path(dir_path)
    if not root.is_dir():
        return []
    now = now_utc or datetime.now(UTC)
    active_list = list(active_commits)
    if len(active_list) > max_active:
        raise ValueError(f"active commit count {len(active_list)} exceeds max_active {max_active}")
    active_set = set(active_list)
    removed = []
    for path in sorted(root.glob("*.json")):
        if not SHA40_RE.fullmatch(path.stem):
            continue
        size = path.stat().st_size
        if path.stem in active_set:
            if size > max_bytes:
                raise ValueError(f"active pin-status {path.name} exceeds {max_bytes} bytes ({size})")
            continue
        ts_dt = None
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            ts_str = doc.get("checkedAtUtc")
            if isinstance(ts_str, str):
                ts_dt = datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        except (OSError, ValueError):
            ts_dt = None
        if ts_dt is None:
            ts_dt = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
        if now - ts_dt > timedelta(days=max_age_days):
            path.unlink()
            removed.append(path.name)
    return removed


def _resolve_head_commit():
    proc = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
    sha = proc.stdout.strip()
    if proc.returncode == 0 and SHA40_RE.fullmatch(sha):
        return sha
    return "0" * 40


def _arg_value(argv, flag):
    if flag not in argv:
        return None
    idx = argv.index(flag)
    if idx + 1 >= len(argv):
        raise ValueError(f"{flag} requires a value")
    return argv[idx + 1]


def _arg_values_after(argv, flag):
    if flag not in argv:
        return []
    out = []
    for tok in argv[argv.index(flag) + 1 :]:
        if tok.startswith("--"):
            break
        out.append(tok)
    return out


def _load_refs_at_commit(commit):
    proc = subprocess.run(["git", "-C", str(ROOT), "show", f"{commit}:index.json"], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"unable to load index.json at {commit}: {proc.stderr.strip()}")
    return (json.loads(proc.stdout) or {}).get("references") or []


def missing_archives(refs):
    """Non-deprecated references whose pin is not an immutable GitHub commit and that lack an archive snapshot."""
    return [
        r for r in refs
        if not r.get("deprecated")
        and not GITHUB_PIN.match(str(r.get("pin", "")))
        and not r.get("archive")
    ]


def _normalize_wayback(url):
    if not url:
        return None
    if url.startswith("http://web.archive.org/"):
        url = "https://" + url[len("http://") :]
    return url if ARCHIVE_URL.match(url) else None


def wayback_available(url):
    """Checks Wayback Machine availability API for an existing snapshot URL, or None."""
    api = "https://archive.org/wayback/available?url=" + urllib.parse.quote(url, safe="")
    data = json.loads(fetch(api))
    closest = ((data.get("archived_snapshots") or {}).get("closest")) or {}
    if not closest.get("available"):
        return None
    return _normalize_wayback(closest.get("url"))


def wayback_save(url):
    """Submits a Save Page Now request to Wayback Machine and returns the snapshot URL, or None."""
    body = fetch(f"https://web.archive.org/save/{url}")
    m = WAYBACK_SNAP.search(body or "")
    if m:
        snap = _normalize_wayback(m.group(0))
        if snap:
            return snap
    return wayback_available(url)


def archive_one(ref, save=False):
    """Resolves a suggested Wayback archive URL for one unarchived reference."""
    try:
        snap = wayback_save(ref["url"]) if save else wayback_available(ref["url"])
        return ("found", f"| `{ref['id']}` | `{snap or 'none-found'}` | {ref['url']} |")
    except (http_policy.PolicyError, urllib.error.URLError, TimeoutError, ConnectionError, OSError, ValueError) as e:
        return ("fail", f"archive {ref['id']}: {e}")


def bounded_archive_sweep(
    unarchived_refs,
    check_fn,
    *,
    max_items=None,
    budget_seconds=None,
    max_consecutive_failures=DEFAULT_ARCHIVE_MAX_CONSECUTIVE_FAILURES,
    monotonic=time.monotonic,
):
    """Run Wayback archive lookups sequentially with item, wall-clock, and circuit-breaker caps."""
    rows, failed = [], []
    total = len(unarchived_refs)
    checked = 0
    consecutive_failures = 0
    stop_reason = "complete"
    start = monotonic()
    for ref in unarchived_refs:
        if max_items is not None and max_items > 0 and checked >= max_items:
            stop_reason = "max_items"
            break
        if budget_seconds is not None and budget_seconds > 0 and (monotonic() - start) >= budget_seconds:
            stop_reason = "budget_seconds"
            break
        if (
            max_consecutive_failures is not None
            and max_consecutive_failures > 0
            and consecutive_failures >= max_consecutive_failures
        ):
            stop_reason = "consecutive_failures"
            break
        checked += 1
        result = check_fn(ref)
        if result is None:
            consecutive_failures = 0
            continue
        kind, text = result
        if kind in ("found", "drift"):
            rows.append(text)
            consecutive_failures = 0
        elif kind == "fail":
            failed.append(text)
            consecutive_failures += 1
        else:
            consecutive_failures = 0
    stats = {
        "totalUnarchived": total,
        "checked": checked,
        "skipped": total - checked,
        "stopReason": stop_reason,
    }
    return rows, failed, stats


def filter_report_results(refs, head_results):
    """Split head pin-check results for human drift reports, skipping deprecated refs from alerts and errors.

    Deprecated refs remain tracked in avd-assess-pin-status/v1 via build_pin_status(); this helper only
    keeps deleted/deprecated sources out of active drift alerts and the Could not check section.
    """
    learn, gh, ref_failures = [], [], []
    deprecated_skipped = 0
    for r in refs:
        if not is_eligible_pinned_ref(r):
            continue
        if r.get("deprecated"):
            deprecated_skipped += 1
            continue
        res = head_results.get(r["id"], {})
        status = res.get("status")
        kind = _pin_kind(r)
        if status == "drifted":
            if kind == "learn":
                learn.append(res["row"])
            elif kind == "github":
                gh.append(res["row"])
        elif status == "unavailable":
            ref_failures.append(
                {
                    "id": r["id"],
                    "category": res.get("failureCategory") or "unavailable_source",
                    "detail": res.get("error", f"{r['id']}: unavailable"),
                }
            )
    return learn, gh, ref_failures, deprecated_skipped


def collapse_archive_failures(arch_failed, archive_stats):
    """Collapse repeated Wayback failures into one summary line when the circuit breaker trips."""
    if not arch_failed:
        return []
    if archive_stats.get("stopReason") == "consecutive_failures":
        last_detail = arch_failed[-1]
        if len(last_detail) > 160:
            last_detail = last_detail[:157] + "..."
        summary = (
            f"archive sweep stopped on consecutive failures ({len(arch_failed)} total failure(s), "
            f"{archive_stats.get('skipped', 0)} deferred; last: {last_detail})"
        )
        return [summary]
    return list(arch_failed)


def run(fn, refs):
    rows, failed = [], []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for result in pool.map(fn, refs):
            if result is None:
                continue
            kind, text = result
            if kind == "drift":
                rows.append(text)
            elif kind == "fail":
                failed.append(text)
    return rows, failed


def landing_zone_drift():
    dims = yaml.safe_load((ROOT / "dimensions.yaml").read_text(encoding="utf-8"))
    lz = dims["landingZone"]
    m = re.match(r"^https://github\.com/([^/]+)/([^/]+)/blob/[0-9a-f]{40}/(.+)$", lz["source"])
    owner, repo, path = m.groups()
    branch = default_branch(owner, repo)
    if branch is None or branch is RENAMED_SENTINEL:
        raise RuntimeError(f"no default branch found for {owner}/{repo}")
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
    live = set(re.findall(r"^param ([A-Za-z0-9_]+)", fetch(url), re.MULTILINE))
    pinned = set(lz["parameters"])
    return sorted(live - pinned), sorted(pinned - live), lz["commit"], url


def checklist_drift():
    ref = yaml.safe_load((ROOT / "references" / "review-checklists-avd.yaml").read_text(encoding="utf-8"))
    pinned = {c["id"] for c in ref.get("claims") or []}
    raw_items = json.loads(fetch(CHECKLIST))["items"]
    live_ids = {
        str(i["id"])
        for i in raw_items
        if isinstance(i, dict)
        and isinstance(i.get("id"), str)
        and CHECKLIST_ID.fullmatch(i["id"])
        and not UUID_LIKE.fullmatch(i["id"])
    }
    pinned_commit = re.search(r"/blob/([0-9a-f]{40})/", str(ref["pin"]))
    return sorted(pinned - live_ids), sorted(live_ids - pinned), len(live_ids), pinned_commit.group(1) if pinned_commit else "?"


def _parse_learn_row(row):
    parts = [p.strip() for p in row.strip("|").split("|")]
    return {
        "id": parts[0].strip("`"),
        "pinnedDate": parts[1],
        "liveUpdatedAt": parts[2],
        "claimsCount": int(parts[3]) if parts[3].isdigit() else 0,
        "url": parts[4],
    }


def _parse_gh_row(row):
    parts = [p.strip() for p in row.strip("|").split("|")]
    return {"id": parts[0].strip("`"), "path": parts[1], "repo": parts[2]}


def collect_github_repo_health(refs, metadata_fetcher=None):
    """Collect cached GitHub repository health across every GitHub-pinned reference."""
    grouped = {}
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        m = GITHUB_PIN.match(str(ref.get("pin", "")))
        if not m:
            continue
        owner, repo, _, _ = m.groups()
        key = f"{owner}/{repo}".lower()
        if key not in grouped:
            grouped[key] = {"owner": owner, "repo": repo, "refs": []}
        grouped[key]["refs"].append(ref)

    repositories = {}
    checked_repos = 0
    for key in sorted(grouped.keys()):
        info = grouped[key]
        meta = fetch_github_repo_meta(info["owner"], info["repo"], metadata_fetcher=metadata_fetcher)
        repo_refs = info["refs"]
        if meta["status"] != "unavailable":
            checked_repos += 1
        ref_licenses = sorted({str(r.get("license", ""))[:400] for r in repo_refs if r.get("license")})
        ref_ids = sorted({str(r["id"]) for r in repo_refs if r.get("id")})
        repositories[key] = {
            "id": meta["id"],
            "fullName": meta["fullName"],
            "defaultBranch": meta["defaultBranch"],
            "status": meta["status"],
            "redirectDetected": bool(meta["redirectDetected"]),
            "failureCategory": meta["failureCategory"],
            "archived": meta["archived"],
            "disabled": meta["disabled"],
            "pushedAt": meta["pushedAt"],
            "spdx": meta["spdx"],
            "allRefsDeprecated": all(bool(r.get("deprecated")) for r in repo_refs),
            "refLicenses": ref_licenses,
            "refIds": ref_ids,
        }

    total_repos = len(repositories)
    coverage_ratio = round(checked_repos / total_repos, 4) if total_repos else 1.0
    with _GH_META_LOCK:
        tripped = bool(_GH_API_CIRCUIT_OPEN)
    return {
        "totalReferencedRepos": total_repos,
        "checkedRepos": checked_repos,
        "coverageRatio": coverage_ratio,
        "circuitBreakerTripped": tripped,
        "repositories": repositories,
    }


def _landing_zone_params_digest(lz_payload):
    canonical = json.dumps(
        {
            "newParams": sorted((lz_payload or {}).get("newParams") or []),
            "removedParams": sorted((lz_payload or {}).get("removedParams") or []),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def build_pin_drift_state(
    refs,
    ref_results,
    repo_health,
    cl_payload,
    lz_payload,
    source_commit,
    checked_at_utc=None,
):
    """Build raw avd-assess-pin-drift-state/v1 from current run results (pre-finalization)."""
    ts = checked_at_utc or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    eligible = [r for r in refs if is_eligible_pinned_ref(r)]
    ref_states = {}
    for ref in sorted(eligible, key=lambda r: r["id"]):
        rid = ref["id"]
        res = ref_results.get(rid) or {}
        status = res.get("status", "unavailable")
        if status not in ("ok", "drifted", "unavailable"):
            status = "unavailable"
        if status == "unavailable":
            cat = res.get("failureCategory") or "unavailable_source"
            if cat not in FAILURE_CATEGORIES:
                cat = "unavailable_source"
            entry = {
                "status": "unavailable",
                "failureCategory": cat,
                "lastKnownStatus": "ok",
                "consecutiveUnavailableRuns": 1,
            }
        elif status == "drifted":
            entry = {
                "status": "drifted",
                "lastKnownStatus": "drifted",
                "firstDriftedUtc": ts,
            }
        else:
            entry = {
                "status": "ok",
                "lastKnownStatus": "ok",
            }
        live_digest = res.get("liveDigest")
        if isinstance(live_digest, str) and SHA64_RE.fullmatch(live_digest):
            entry["liveDigest"] = live_digest
        ref_states[rid] = entry

    repo_states = {}
    for key, entry in sorted((repo_health or {}).get("repositories", {}).items()):
        repo_states[key] = {
            "id": entry.get("id"),
            "fullName": entry.get("fullName"),
            "status": entry.get("status", "unavailable"),
            "archived": entry.get("archived"),
            "disabled": entry.get("disabled"),
            "spdx": entry.get("spdx"),
        }

    raw_unpinned = (cl_payload or {}).get("unpinnedIds") or []
    unpinned_ids = sorted({
        cid for cid in raw_unpinned
        if isinstance(cid, str) and CHECKLIST_ID.fullmatch(cid) and not UUID_LIKE.fullmatch(cid)
    })[:500]
    coverage_ratio = float((repo_health or {}).get("coverageRatio", 1.0))

    return {
        "$schema": "https://assess.avd-ops.dev/schemas/avd-assess-pin-drift-state/v1.json",
        "schema": PIN_DRIFT_STATE_SCHEMA,
        "checkedAtUtc": ts,
        "sourceCommit": source_commit,
        "references": ref_states,
        "repositories": repo_states,
        "unpinnedChecklistIds": unpinned_ids,
        "landingZoneParamsDigest": _landing_zone_params_digest(lz_payload),
        "repoHealthCoverageRatio": coverage_ratio,
        "consecutiveLowCoverageRuns": 1 if coverage_ratio < 0.80 else 0,
        "lastPostedFindingsSha256": None,
    }


def main():
    argv = sys.argv[1:]
    source_commit = _arg_value(argv, "--source-commit") or _resolve_head_commit()
    extra_commits = [c for c in _arg_values_after(argv, "--extra-commits") if SHA40_RE.fullmatch(c)][:2]
    rolling_dir = _arg_value(argv, "--rolling-dir")
    pin_status_out = _arg_value(argv, "--write-pin-status")
    pin_drift_state_out = _arg_value(argv, "--write-pin-drift-state")
    checked_at_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    refs = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "references").glob("*.yaml"))]
    commit_refs_map = {source_commit: refs}
    aux_failures = []
    for sha in extra_commits:
        try:
            commit_refs_map[sha] = _load_refs_at_commit(sha)
        except (OSError, RuntimeError, ValueError) as e:
            aux_failures.append(f"extra commit {sha}: {e}")

    per_commit, sweep_stats = deduplicated_sweep(commit_refs_map)
    head_results = per_commit[source_commit]
    out = ["# Pin drift report", ""]
    items = 0

    learn, gh, ref_failures, deprecated_skipped = filter_report_results(refs, head_results)

    out += [f"## Learn pages whose commit moved ({len(learn)})", ""]
    out += (["| Reference | Pinned | Live | Claims to re-read | Page |", "|---|---|---|---|---|"] + learn) if learn else ["None."]
    out.append("")

    out += [f"## GitHub sources whose pinned path is gone at the default branch ({len(gh)})", ""]
    out += (["| Reference | Path | Repo |", "|---|---|---|"] + gh) if gh else ["None."]
    out.append("")

    if deprecated_skipped:
        note = (
            f"Note: skipped {deprecated_skipped} deprecated reference(s) from active drift alerts "
            "and Could not check errors (still tracked in pin-status)."
        )
        out += [note, ""]

    lz_payload = {"commit": "", "url": "", "newParams": [], "removedParams": []}
    try:
        new, gone, commit, url = landing_zone_drift()
        items += len(new) + len(gone)
        lz_payload = {"commit": commit, "url": url, "newParams": new, "removedParams": gone}
        out += [f"## Landing zone parameters against dimensions.yaml (pinned at `{commit[:7]}`, compared with {url})", ""]
        out.append(f"- New at head, no dimension yet: {', '.join(f'`{p}`' for p in new) or 'none'}")
        out.append(f"- Pinned but gone at head: {', '.join(f'`{p}`' for p in gone) or 'none'}")
    except (OSError, RuntimeError, ValueError, KeyError, yaml.YAMLError, http_policy.PolicyError, urllib.error.URLError, TimeoutError) as e:
        aux_failures.append(f"landing zone: {e}")
    out.append("")

    cl_payload = {"commit": "", "totalAtHead": 0, "pinnedCount": 0, "unpinnedIds": [], "removedIds": []}
    try:
        removed, unpinned, total, commit = checklist_drift()
        items += len(removed) + len(unpinned)
        cl_payload = {
            "commit": commit,
            "totalAtHead": total,
            "pinnedCount": total - len(unpinned),
            "unpinnedIds": unpinned,
            "removedIds": removed,
        }
        out += [f"## AVD review checklist against the pinned claims (pinned at `{commit[:7]}`)", ""]
        out.append(f"- Items at head: {total}; pinned as claims: {total - len(unpinned)}; not yet pinned: {len(unpinned)}")
        out.append(f"- Unpinned checklist IDs at head: {', '.join(f'`{i}`' for i in unpinned) or 'none'}")
        out.append(f"- Pinned items no longer at head: {', '.join(f'`{i}`' for i in removed) or 'none'}")
    except (OSError, RuntimeError, ValueError, KeyError, yaml.YAMLError, http_policy.PolicyError, urllib.error.URLError, TimeoutError) as e:
        aux_failures.append(f"checklist: {e}")
    out.append("")

    unarchived = missing_archives(refs)
    archive_stats = {"totalUnarchived": len(unarchived), "checked": 0, "skipped": len(unarchived), "stopReason": "disabled"}
    out += [f"## Non-GitHub pins without an archive snapshot ({len(unarchived)})", ""]
    if "--archive" in sys.argv or "--archive-save" in sys.argv:
        save_mode = "--archive-save" in sys.argv
        raw_limit = _arg_value(argv, "--archive-limit")
        raw_budget = _arg_value(argv, "--archive-budget-seconds")
        raw_max_fail = _arg_value(argv, "--archive-max-failures")
        arch_limit = int(raw_limit) if raw_limit is not None else None
        arch_budget = float(raw_budget) if raw_budget is not None else None
        arch_max_fail = int(raw_max_fail) if raw_max_fail is not None else DEFAULT_ARCHIVE_MAX_CONSECUTIVE_FAILURES
        arch_rows, arch_failed, archive_stats = bounded_archive_sweep(
            unarchived,
            lambda r: archive_one(r, save=save_mode),
            max_items=arch_limit,
            budget_seconds=arch_budget,
            max_consecutive_failures=arch_max_fail,
        )
        aux_failures += collapse_archive_failures(arch_failed, archive_stats)
        if archive_stats["skipped"] > 0:
            out.append(
                f"Checked {archive_stats['checked']} of {archive_stats['totalUnarchived']} "
                f"unarchived reference(s) (stopped: {archive_stats['stopReason']}; "
                f"{archive_stats['skipped']} deferred to future runs)."
            )
            out.append("")
        out += (["| Reference | Suggested archive | URL |", "|---|---|---|"] + arch_rows) if arch_rows else ["None."]
    elif unarchived:
        out.append(f"{len(unarchived)} non-GitHub reference(s) lack `archive:` (run with `--archive` to query Wayback Machine or `--archive-save` to capture).")
    else:
        out.append("None.")
    out.append("")

    failures = [f["detail"] for f in ref_failures] + aux_failures
    if failures:
        out += ["## Could not check", ""] + [f"- {f}" for f in failures] + [""]
    out.append("A pin moves only by a reviewed pull request: re-read the page, update the claims that changed, and move the pin and `read` date together.")
    text = "\n".join(out) + "\n"
    print(text)
    if "--write-report" in sys.argv:
        Path(sys.argv[sys.argv.index("--write-report") + 1]).write_text(text, encoding="utf-8")

    if pin_status_out:
        ps_doc = build_pin_status(refs, head_results, source_commit, checked_at_utc=checked_at_utc)
        out_p = Path(pin_status_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(ps_doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    repo_health = collect_github_repo_health(refs)

    if pin_drift_state_out:
        pds_doc = build_pin_drift_state(
            refs,
            head_results,
            repo_health,
            cl_payload,
            lz_payload,
            source_commit,
            checked_at_utc=checked_at_utc,
        )
        pds_p = Path(pin_drift_state_out)
        pds_p.parent.mkdir(parents=True, exist_ok=True)
        pds_p.write_text(json.dumps(pds_doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    if rolling_dir:
        rdir = Path(rolling_dir)
        rdir.mkdir(parents=True, exist_ok=True)
        for sha, c_refs in commit_refs_map.items():
            ps_doc = build_pin_status(c_refs, per_commit[sha], sha, checked_at_utc=checked_at_utc)
            (rdir / f"{sha}.json").write_text(json.dumps(ps_doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        prune_pin_status_dir(rdir, list(commit_refs_map.keys()))

    items += len(learn) + len(gh)
    if "--json" in sys.argv:
        payload = {
            "$schema": "https://assess.avd-ops.dev/schemas/avd-assess-pin-drift/v1.json",
            "schema": PIN_DRIFT_SCHEMA,
            "itemsCount": items,
            "uncheckedCount": len(failures),
            "learnDrift": [_parse_learn_row(r) for r in learn],
            "githubDrift": [_parse_gh_row(r) for r in gh],
            "landingZoneDrift": lz_payload,
            "checklistDrift": cl_payload,
            "unarchived": [{"id": r["id"], "url": r["url"]} for r in unarchived],
            "refFailures": ref_failures,
            "auxFailures": aux_failures,
            "sweepStats": sweep_stats,
            "archiveSweep": archive_stats,
            "deprecatedSkippedCount": deprecated_skipped,
            "failures": failures,
            "githubRepoHealth": repo_health,
        }
        Path(sys.argv[sys.argv.index("--json") + 1]).write_text(
            json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
        )
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"items={items}\nunchecked={len(failures)}\n")
    print(f"RESULT {'DRIFT' if items else 'OK'} ({items} items: {len(learn)} Learn, {len(gh)} GitHub, the rest landing zone and checklist; {len(failures)} unchecked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
