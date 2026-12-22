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

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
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
UUID_LIKE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
UA = {"User-Agent": "avd-assess pin check (https://github.com/avd-ops/avd-assess)"}
TIMEOUT = 20
WORKERS = 2
RETRY_CAP = 30  # seconds; the longest Retry-After we honor before the one retry
HOST_DELAYS = {
    "learn.microsoft.com": 0.4,
    "archive.org": 1.2,
    "web.archive.org": 1.2,
}
_HOST_LOCK = threading.Lock()
_HOST_NEXT = {}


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
        except Exception:
            continue
    return None


def default_branch(owner, repo):
    """The repo's default branch from the API, or the first of main and master whose root README answers."""
    try:
        return json.loads(fetch(f"https://api.github.com/repos/{owner}/{repo}"))["default_branch"]
    except Exception:  # the API is rate-limited or blocked; probe the usual names instead
        for branch in ("main", "master"):
            if exists(owner, repo, branch, ""):
                return branch
    return None


def learn_one(ref):
    if ref.get("deprecated"):
        return None
    m = LEARN_PIN.match(str(ref.get("pin", "")))
    if not m:
        return None
    try:
        meta = dict(META.findall(fetch(ref["url"])))
    except Exception as e:
        return ("fail", f"{ref['id']}: {e}")
    live_commit = meta.get("git_commit_id", "")
    if not re.fullmatch(r"[0-9a-f]{40}", live_commit):
        return ("fail", f"{ref['id']}: missing git_commit_id meta tag at {ref['url']}")
    if live_commit != m.group(1):
        return ("drift", f"| `{ref['id']}` | {m.group(2)} | {meta.get('updated_at', '?')[:10]} | {len(ref.get('claims') or [])} | {ref['url']} |")
    return ("ok", "")


def github_one(ref):
    if ref.get("deprecated"):
        return None
    m = GITHUB_PIN.match(str(ref.get("pin", "")))
    if not m:
        return None
    owner, repo, kind, path = m.groups()
    branch = default_branch(owner, repo)
    if branch is None:
        return ("fail", f"{ref['id']}: no default branch found for {owner}/{repo}")
    found = exists(owner, repo, branch, path or "")
    if found is None:
        return ("fail", f"{ref['id']}: {owner}/{repo} {kind} {path or '(root)'} at {branch} could not be checked from here")
    if not found:
        return ("drift", f"| `{ref['id']}` | {path or '(repo root)'} | {owner}/{repo} |")
    return ("ok", "")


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
    except Exception as e:
        return ("fail", f"archive {ref['id']}: {e}")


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
    if branch is None:
        raise RuntimeError(f"no default branch found for {owner}/{repo}")
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
    live = set(re.findall(r"^param ([A-Za-z0-9_]+)", fetch(url), re.M))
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


def main():
    refs = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "references").glob("*.yaml"))]
    out = ["# Pin drift report", ""]
    failures = []
    items = 0

    learn, failed = run(learn_one, refs)
    failures += failed
    out += [f"## Learn pages whose commit moved ({len(learn)})", ""]
    out += (["| Reference | Pinned | Live | Claims to re-read | Page |", "|---|---|---|---|---|"] + learn) if learn else ["None."]
    out.append("")

    gh, failed = run(github_one, refs)
    failures += failed
    out += [f"## GitHub sources whose pinned path is gone at the default branch ({len(gh)})", ""]
    out += (["| Reference | Path | Repo |", "|---|---|---|"] + gh) if gh else ["None."]
    out.append("")

    lz_payload = {"commit": "", "url": "", "newParams": [], "removedParams": []}
    try:
        new, gone, commit, url = landing_zone_drift()
        items += len(new) + len(gone)
        lz_payload = {"commit": commit, "url": url, "newParams": new, "removedParams": gone}
        out += [f"## Landing zone parameters against dimensions.yaml (pinned at `{commit[:7]}`, compared with {url})", ""]
        out.append(f"- New at head, no dimension yet: {', '.join(f'`{p}`' for p in new) or 'none'}")
        out.append(f"- Pinned but gone at head: {', '.join(f'`{p}`' for p in gone) or 'none'}")
    except Exception as e:
        failures.append(f"landing zone: {e}")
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
    except Exception as e:
        failures.append(f"checklist: {e}")
    out.append("")

    unarchived = missing_archives(refs)
    out += [f"## Non-GitHub pins without an archive snapshot ({len(unarchived)})", ""]
    if "--archive" in sys.argv or "--archive-save" in sys.argv:
        save_mode = "--archive-save" in sys.argv
        arch_rows, arch_failed = run(lambda r: archive_one(r, save=save_mode), unarchived)
        failures += arch_failed
        out += (["| Reference | Suggested archive | URL |", "|---|---|---|"] + arch_rows) if arch_rows else ["None."]
    elif unarchived:
        out.append(f"{len(unarchived)} non-GitHub reference(s) lack `archive:` (run with `--archive` to query Wayback Machine or `--archive-save` to capture).")
    else:
        out.append("None.")
    out.append("")

    if failures:
        out += ["## Could not check", ""] + [f"- {f}" for f in failures] + [""]
    out.append("A pin moves only by a reviewed pull request: re-read the page, update the claims that changed, and move the pin and `read` date together.")
    text = "\n".join(out) + "\n"
    print(text)
    if "--write-report" in sys.argv:
        Path(sys.argv[sys.argv.index("--write-report") + 1]).write_text(text, encoding="utf-8")
    items += len(learn) + len(gh)
    if "--json" in sys.argv:
        payload = {
            "schema": "avd-assess-pin-drift/v1",
            "itemsCount": items,
            "uncheckedCount": len(failures),
            "learnDrift": [_parse_learn_row(r) for r in learn],
            "githubDrift": [_parse_gh_row(r) for r in gh],
            "landingZoneDrift": lz_payload,
            "checklistDrift": cl_payload,
            "unarchived": [{"id": r["id"], "url": r["url"]} for r in unarchived],
            "failures": failures,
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
