#!/usr/bin/env python3
"""Proves the pin check (scripts/check_pins.py) retries a 429, a 5xx or a timeout once, honoring
Retry-After up to its cap, and reports a 404 or a second failure at once. Offline: urlopen and sleep are
replaced.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import io
import sys
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_pins  # noqa: E402

errors = []


def http(code, retry_after=None):
    headers = {"Retry-After": retry_after} if retry_after is not None else {}
    return urllib.error.HTTPError("https://example.invalid/", code, "x", headers, None)


for err, want in ((http(429, "12"), 12), (http(429, "600"), check_pins.RETRY_CAP), (http(503), 5),
                  (http(500, "soon"), 5), (urllib.error.HTTPError("u", 502, "x", None, None), 5),
                  (urllib.error.URLError("timed out"), 5), (TimeoutError(), 5), (http(404), None), (ValueError(), None)):
    got = check_pins.retry_after(err)
    if got != want:
        errors.append(f"retry_after({err!r}) is {got}, want {want}")


def run(answers, url="https://learn.microsoft.com/azure/virtual-desktop/overview"):
    """fetch() against scripted http_policy hooks; returns (result or exception, calls, sleeps)."""
    calls, sleeps = [], []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def open_once(req, timeout):
        calls.append(req.full_url)
        answer = answers[len(calls) - 1]
        if isinstance(answer, BaseException):
            raise answer
        return Response(answer.encode())

    real = (
        check_pins.http_policy._resolve_host,
        check_pins.http_policy._open_once,
        check_pins.time.sleep,
        check_pins._pace,
    )
    public_ip = ".".join(["93", "184", "216", "34"])
    check_pins.http_policy._resolve_host = lambda host: [public_ip]
    check_pins.http_policy._open_once = open_once
    check_pins.time.sleep = sleeps.append
    check_pins._pace = lambda _url: None
    try:
        result = check_pins.fetch(url)
    except Exception as e:  # noqa: BLE001
        result = e
    finally:
        (
            check_pins.http_policy._resolve_host,
            check_pins.http_policy._open_once,
            check_pins.time.sleep,
            check_pins._pace,
        ) = real
    return result, len(calls), sleeps


result, calls, sleeps = run([http(429, "3"), "ok"])
if (result, calls, sleeps) != ("ok", 2, [3]):
    errors.append(f"a 429 then success should retry once after 3 s, got {result!r}, {calls} calls, sleeps {sleeps}")
result, calls, _ = run([http(503), http(503)])
if not isinstance(result, urllib.error.HTTPError) or calls != 2:
    errors.append(f"two 503s should fail after one retry, got {result!r} after {calls} calls")
result, calls, sleeps = run([http(404)])
if not isinstance(result, urllib.error.HTTPError) or calls != 1 or sleeps:
    errors.append(f"a 404 should fail at once, got {result!r} after {calls} calls")
result, calls, sleeps = run(["never-called"], url="https://example.invalid/page")
if not isinstance(result, check_pins.http_policy.PolicyError) or calls != 0 or sleeps:
    errors.append(f"disallowed URL should raise PolicyError with 0 opens/retries, got {result!r}, {calls} calls")

# Archive-on-read checks: missing_archives filters out GitHub commit pins, deprecated refs, and archived refs;
# wayback_available normalizes http -> https and rejects malformed snapshot URLs.
sample_refs = [
    {"id": "gh", "url": "https://github.com/a/b", "pin": "https://github.com/a/b/blob/" + ("a" * 40) + "/x.md"},
    {"id": "learn-unarchived", "url": "https://learn.microsoft.com/x", "pin": "Learn git_commit_id " + ("b" * 40) + ", updated_at 2026-10-20"},
    {"id": "learn-archived", "url": "https://learn.microsoft.com/y", "pin": "Learn git_commit_id " + ("c" * 40) + ", updated_at 2026-10-20", "archive": "https://web.archive.org/web/20261020000000/https://learn.microsoft.com/y"},
    {"id": "learn-deprecated", "url": "https://learn.microsoft.com/z", "pin": "Learn git_commit_id " + ("d" * 40) + ", updated_at 2026-10-20", "deprecated": {"since": "1.0.0", "replacedBy": None}},
]
got_missing = [r["id"] for r in check_pins.missing_archives(sample_refs)]
if got_missing != ["learn-unarchived"]:
    errors.append(f"missing_archives returned {got_missing}, want ['learn-unarchived']")

real_fetch = check_pins.fetch
try:
    check_pins.fetch = lambda url, method="GET": '{"archived_snapshots":{"closest":{"available":true,"url":"http://web.archive.org/web/20261209010203/https://learn.microsoft.com/x"}}}'
    snap = check_pins.wayback_available("https://learn.microsoft.com/x")
    if snap != "https://web.archive.org/web/20261209010203/https://learn.microsoft.com/x":
        errors.append(f"wayback_available returned {snap!r}")
    check_pins.fetch = lambda url, method="GET": "<html><a href=\"https://web.archive.org/web/20261209040506/https://learn.microsoft.com/x\">saved</a></html>"
    saved = check_pins.wayback_save("https://learn.microsoft.com/x")
    if saved != "https://web.archive.org/web/20261209040506/https://learn.microsoft.com/x":
        errors.append(f"wayback_save returned {saved!r}")
finally:
    check_pins.fetch = real_fetch

# H2 fail-closed check: learn_one must report 'fail' when git_commit_id meta tag is missing or invalid.
try:
    learn_ref = {
        "id": "learn-missing-meta",
        "url": "https://learn.microsoft.com/x",
        "pin": "Learn git_commit_id " + ("a" * 40) + ", updated_at 2026-10-20",
        "claims": [{"id": "c1", "says": "x"}],
    }
    check_pins.fetch = lambda url, method="GET": "<html><head><title>Consent</title></head></html>"
    status, msg = check_pins.learn_one(learn_ref)
    if status != "fail" or "missing git_commit_id" not in msg:
        errors.append(f"learn_one with missing meta tag returned ({status!r}, {msg!r}), want fail")
    check_pins.fetch = lambda url, method="GET": f'<html><meta name="git_commit_id" content="{"b" * 40}"><meta name="updated_at" content="2026-12-13"></html>'
    status, _ = check_pins.learn_one(learn_ref)
    if status != "drift":
        errors.append(f"learn_one with moved 40-hex commit returned {status!r}, want drift")
finally:
    check_pins.fetch = real_fetch

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)

# Per-host pacing sleeps only for rate-limited hosts in HOST_DELAYS, never for arbitrary hosts like example.invalid.
pace_sleeps = []
orig_sleep, orig_mono = check_pins.time.sleep, check_pins.time.monotonic
fake_now = [100.0]
try:
    check_pins._HOST_NEXT.clear()
    check_pins.time.sleep = pace_sleeps.append
    check_pins.time.monotonic = lambda: fake_now[0]
    check_pins._pace("https://example.invalid/page")
    if pace_sleeps:
        errors.append(f"_pace slept for unconfigured host: {pace_sleeps}")
    check_pins._pace("https://learn.microsoft.com/a")
    check_pins._pace("https://learn.microsoft.com/b")
    if len(pace_sleeps) != 1 or abs(pace_sleeps[0] - check_pins.HOST_DELAYS["learn.microsoft.com"]) > 1e-6:
        errors.append(f"_pace expected one {check_pins.HOST_DELAYS['learn.microsoft.com']}s sleep for learn.microsoft.com, got {pace_sleeps}")
finally:
    check_pins.time.sleep, check_pins.time.monotonic = orig_sleep, orig_mono
    check_pins._HOST_NEXT.clear()

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print("RESULT PASS (pin check retries: 9 errors classified, 3 fetch sequences, archive and pacing checks passed)")
