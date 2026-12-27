#!/usr/bin/env python3
"""Proves the pin check (scripts/check_pins.py) retries a 429, a 5xx or a timeout once, honoring
Retry-After up to its cap, and reports a 404 or a second failure at once. Offline: urlopen and sleep are
replaced.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import hashlib
import io
import json
import sys
import tempfile
import threading
import urllib.error
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tools")]
import bounded_history
import check_pin_health_allowlist
import check_pins
import diff_pin_transitions
import ingest_pin_status
import pin_baseline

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
    public_ip = ".".join((str(93), str(184), str(216), str(34)))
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
# Section 3.4 & 5 fixtures: failure classification, deprecated-ref scanning, dedup sweep,
# pruning, bounded history caps, and attestation-verified trusted pin-status store.
for exc, missing_meta, want_cat in (
    (TimeoutError("timed out"), False, "timeout"),
    (urllib.error.URLError("timed out"), False, "timeout"),
    (http(429), False, "rate_limit"),
    (http(503), False, "unavailable_source"),
    (None, True, "invalid_response"),
    (ValueError("bad"), False, "invalid_response"),
):
    got_cat = check_pins.classify_failure(exc, missing_meta=missing_meta)
    if got_cat != want_cat:
        errors.append(f"classify_failure({exc!r}, {missing_meta}) = {got_cat!r}, want {want_cat!r}")

dep_ref = {
    "id": "dep-learn",
    "url": "https://learn.microsoft.com/azure/virtual-desktop/old",
    "pin": "Learn git_commit_id " + ("a" * 40) + ", updated_at 2026-10-20",
    "deprecated": {"since": "1.0.0", "replacedBy": "new-learn"},
    "claims": [{"id": "c1", "says": "old claim"}],
}
if not check_pins.is_eligible_pinned_ref(dep_ref):
    errors.append("usable deprecated ref must remain eligible for freshness scanning")
try:
    check_pins.fetch = lambda url, method="GET": f'<meta name="git_commit_id" content="{"a" * 40}">'
    dep_res = check_pins.learn_one_detailed(dep_ref)
    if dep_res is None or dep_res["status"] != "ok":
        errors.append(f"deprecated ref was skipped or misreported: {dep_res!r}")
finally:
    check_pins.fetch = real_fetch

# Deduplicated sweep across 3 active commits calls checker once per unique (kind, url, pin).
ref_shared = {
    "id": "shared-ref",
    "url": "https://learn.microsoft.com/azure/virtual-desktop/shared",
    "pin": "Learn git_commit_id " + ("a" * 40) + ", updated_at 2026-10-20",
}
ref_only_new = {
    "id": "new-ref",
    "url": "https://learn.microsoft.com/azure/virtual-desktop/new",
    "pin": "Learn git_commit_id " + ("b" * 40) + ", updated_at 2026-10-21",
}
c1, c2, c3 = "1" * 40, "2" * 40, "3" * 40
seen_calls = []
def _fake_learn(ref):
    seen_calls.append(ref["id"])
    return {"id": ref["id"], "status": "ok", "failureCategory": None, "row": "", "error": ""}

per_commit, sweep_stats = check_pins.deduplicated_sweep(
    {c1: [ref_shared, ref_only_new], c2: [ref_shared], c3: [ref_shared]},
    learn_fn=_fake_learn,
)
if sweep_stats != {"uniqueChecked": 2, "totalSlots": 4} or len(seen_calls) != 2:
    errors.append(f"deduplicated_sweep expected 2 unique / 4 slots, got {sweep_stats}, calls={seen_calls}")
if set(per_commit[c1].keys()) != {"shared-ref", "new-ref"} or set(per_commit[c2].keys()) != {"shared-ref"}:
    errors.append(f"deduplicated_sweep incomplete per-commit fan-out: {per_commit}")

# Rolling directory pruning: keeps active commits, deletes retired >30d, rejects oversized active file.
now_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    (tdir / f"{c1}.json").write_text(json.dumps({"checkedAtUtc": "2026-12-22T06:00:00Z"}), encoding="utf-8")
    old_commit = "9" * 40
    (tdir / f"{old_commit}.json").write_text(json.dumps({"checkedAtUtc": "2026-11-01T06:00:00Z"}), encoding="utf-8")
    recent_retired = "8" * 40
    (tdir / f"{recent_retired}.json").write_text(json.dumps({"checkedAtUtc": "2026-12-10T06:00:00Z"}), encoding="utf-8")
    pruned = check_pins.prune_pin_status_dir(tdir, [c1], now_utc=now_dt)
    if pruned != [f"{old_commit}.json"] or not (tdir / f"{recent_retired}.json").exists():
        errors.append(f"prune_pin_status_dir wrong pruning result: {pruned}")
    (tdir / f"{c1}.json").write_bytes(b"x" * (512 * 1024 + 1))
    try:
        check_pins.prune_pin_status_dir(tdir, [c1], now_utc=now_dt)
        errors.append("prune_pin_status_dir should reject active file > 512 KB")
    except ValueError:
        pass

# Bounded historical release-zip scan caps.
sample_rels = [
    {"tagName": "v1.0.0", "publishedAt": "2026-01-01T00:00:00Z"},
    {"tagName": "v1.1.0", "publishedAt": "2026-02-01T00:00:00Z"},
    {"tagName": "v1.2.0", "publishedAt": "2026-03-01T00:00:00Z"},
]
cov_cnt = bounded_history.fetch_bounded_history(sample_rels, lambda t, v: 100, lambda t, v: None, lambda t, v: None, max_releases=2)
if cov_cnt["complete"] or cov_cnt["reason"] != "max_releases" or cov_cnt["scannedVersions"] != ["1.1.0", "1.2.0"]:
    errors.append(f"bounded_history max_releases unexpected: {cov_cnt}")
cov_sz = bounded_history.fetch_bounded_history(sample_rels, lambda t, v: 500, lambda t, v: None, lambda t, v: None, max_archive_bytes=200)
if cov_sz["reason"] != "max_archive_bytes" or cov_sz["scannedVersions"]:
    errors.append(f"bounded_history max_archive_bytes unexpected: {cov_sz}")
cov_tot = bounded_history.fetch_bounded_history(sample_rels, lambda t, v: 150, lambda t, v: None, lambda t, v: None, max_total_bytes=200)
if cov_tot["reason"] != "max_total_bytes" or cov_tot["scannedVersions"] != ["1.2.0"]:
    errors.append(f"bounded_history max_total_bytes unexpected: {cov_tot}")
ticks = iter([0.0, 0.0, 150.0, 150.0])
cov_tm = bounded_history.fetch_bounded_history(
    sample_rels, lambda t, v: 10, lambda t, v: None, lambda t, v: None, max_elapsed_seconds=120, clock=lambda: next(ticks)
)
if cov_tm["reason"] != "max_elapsed_seconds":
    errors.append(f"bounded_history max_elapsed_seconds unexpected: {cov_tm}")

# Attestation-verified ingestion & offline trusted store reader.
sample_index = {"references": [ref_shared, dep_ref]}
ps_good = check_pins.build_pin_status(
    sample_index["references"],
    {"shared-ref": {"status": "ok"}, "dep-learn": {"status": "drifted"}},
    source_commit=c1,
    checked_at_utc="2026-12-22T06:00:00Z",
)
good_att = [{
    "verificationResult": {
        "statement": {"predicateType": ingest_pin_status.EXPECTED_PREDICATE},
        "signature": {
            "certificate": {
                "sourceRepositoryURI": f"https://github.com/{ingest_pin_status.EXPECTED_REPO}",
                "buildSignerURI": f"{ingest_pin_status.EXPECTED_WORKFLOW}@refs/heads/main",
                "sourceRepositoryRef": ingest_pin_status.EXPECTED_REF,
            }
        },
    }
}]

def _mock_runner(ver_text, att_obj):
    def _run(cmd):
        if cmd[:2] == ["gh", "--version"]:
            return ver_text
        return json.dumps(att_obj)
    return _run

with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    ps_file = tdir / "pin-status.json"
    store_dir = tdir / "store"
    ps_file.write_text(json.dumps(ps_good), encoding="utf-8")

    # gh < 2.50 refused
    try:
        ingest_pin_status.ingest_pin_status(ps_file, store_dir, c1, index_doc=sample_index, now_utc=now_dt, runner=_mock_runner("gh version 2.49.0", good_att))
        errors.append("ingest_pin_status should reject gh < 2.50")
    except RuntimeError:
        pass

    # Valid attestation succeeds and offline loader reads cleanly
    ingest_pin_status.ingest_pin_status(ps_file, store_dir, c1, index_doc=sample_index, now_utc=now_dt, runner=_mock_runner("gh version 2.50.0", good_att))
    loaded, lerr = ingest_pin_status.load_trusted_pin_status(store_dir, c1, sample_index, now_utc=now_dt)
    if lerr is not None or loaded["eligibleRefCount"] != 2:
        errors.append("load_trusted_pin_status failed on valid record")

    # Wrong workflow refused
    bad_att = json.loads(json.dumps(good_att))
    bad_att[0]["verificationResult"]["signature"]["certificate"]["buildSignerURI"] = "avd-ops/avd-assess/.github/workflows/other.yml@refs/heads/main"
    try:
        ingest_pin_status.verify_provenance_payload(bad_att)
        errors.append("verify_provenance_payload accepted wrong workflow")
    except ValueError:
        pass

    # Non-monotonic rollback refused
    ps_older = dict(ps_good, checkedAtUtc="2026-12-21T06:00:00Z")
    older_file = tdir / "older.json"
    older_file.write_text(json.dumps(ps_older), encoding="utf-8")
    try:
        ingest_pin_status.ingest_pin_status(older_file, store_dir, c1, index_doc=sample_index, now_utc=now_dt, runner=_mock_runner("gh version 2.50.0", good_att))
        errors.append("ingest_pin_status accepted non-monotonic checkedAtUtc")
    except ValueError:
        pass

    # Expired (>14d) fails closed in offline loader
    _, exp_err = ingest_pin_status.load_trusted_pin_status(store_dir, c1, sample_index, now_utc=now_dt + timedelta(days=15))
    if not exp_err or "pin-status-unavailable" not in exp_err:
        errors.append("expired pin-status should fail closed")

    # Future-skewed (>5m) fails closed
    _, skew_err = ingest_pin_status.load_trusted_pin_status(store_dir, c1, sample_index, now_utc=datetime(2026, 12, 22, 5, 50, 0, tzinfo=UTC))
    if not skew_err or "skewed" not in skew_err:
        errors.append("future-skewed pin-status should fail closed")

    # Missing deprecated ref key fails coverage
    ps_missing = json.loads(json.dumps(ps_good))
    del ps_missing["references"]["dep-learn"]
    ps_missing["eligibleRefCount"] = 1
    if not ingest_pin_status.validate_pin_status_coverage(ps_missing, sample_index):
        errors.append("coverage check must reject unscanned deprecated ref")

    # Tampered store sha256 fails closed
    rec_path = store_dir / f"{c1}.store.json"
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    rec["sha256"] = "0" * 64
    rec_path.write_text(json.dumps(rec), encoding="utf-8")
    _, tam_err = ingest_pin_status.load_trusted_pin_status(store_dir, c1, sample_index, now_utc=now_dt)
    if not tam_err or "sha256 mismatch" not in tam_err:
        errors.append("tampered store should fail closed")

# Bounded Wayback archive sweep caps and circuit-breaker.
arch_refs = [{"id": f"r{i}", "url": f"https://learn.microsoft.com/azure/r{i}"} for i in range(5)]

ar_rows, ar_fail, ar_stats = check_pins.bounded_archive_sweep(
    arch_refs,
    lambda r: ("found", f"| `{r['id']}` | `snap` | {r['url']} |"),
)
if len(ar_rows) != 5 or ar_fail or ar_stats != {"totalUnarchived": 5, "checked": 5, "skipped": 0, "stopReason": "complete"}:
    errors.append(f"bounded_archive_sweep complete unexpected: rows={len(ar_rows)}, fail={ar_fail}, stats={ar_stats}")

ar_rows, ar_fail, ar_stats = check_pins.bounded_archive_sweep(
    arch_refs,
    lambda r: ("found", r["id"]),
    max_items=2,
)
if ar_rows != ["r0", "r1"] or ar_stats != {"totalUnarchived": 5, "checked": 2, "skipped": 3, "stopReason": "max_items"}:
    errors.append(f"bounded_archive_sweep max_items unexpected: rows={ar_rows}, stats={ar_stats}")

clock_vals = iter([0.0, 0.0, 50.0, 95.0])
ar_rows, ar_fail, ar_stats = check_pins.bounded_archive_sweep(
    arch_refs,
    lambda r: ("found", r["id"]),
    budget_seconds=90,
    monotonic=lambda: next(clock_vals),
)
if ar_rows != ["r0", "r1"] or ar_stats != {"totalUnarchived": 5, "checked": 2, "skipped": 3, "stopReason": "budget_seconds"}:
    errors.append(f"bounded_archive_sweep budget_seconds unexpected: rows={ar_rows}, stats={ar_stats}")

outcomes = iter([("fail", "f0"), ("found", "ok1"), ("fail", "f2"), ("fail", "f3"), ("found", "never")])
ar_rows, ar_fail, ar_stats = check_pins.bounded_archive_sweep(
    arch_refs,
    lambda _r: next(outcomes),
    max_consecutive_failures=2,
)
if ar_rows != ["ok1"] or ar_fail != ["f0", "f2", "f3"] or ar_stats != {"totalUnarchived": 5, "checked": 4, "skipped": 1, "stopReason": "consecutive_failures"}:
    errors.append(f"bounded_archive_sweep circuit-breaker unexpected: rows={ar_rows}, fail={ar_fail}, stats={ar_stats}")

# Report hygiene: deprecated refs are skipped from active drift alerts and Could not check errors,
# while remaining eligible in pin-status; circuit-breaker archive failures collapse to one summary line.
dep_gh_ref = {
    "id": "dep-gh",
    "url": "https://github.com/a/b/blob/main/gone.md",
    "pin": "https://github.com/a/b/blob/" + ("e" * 40) + "/gone.md",
    "deprecated": {"since": "2.2.0", "replacedBy": None},
}
active_learn_ref = {
    "id": "act-learn",
    "url": "https://learn.microsoft.com/azure/virtual-desktop/active",
    "pin": "Learn git_commit_id " + ("f" * 40) + ", updated_at 2026-10-20",
}
active_gh_fail = {
    "id": "act-gh-fail",
    "url": "https://github.com/a/b/blob/main/flaky.md",
    "pin": "https://github.com/a/b/blob/" + ("1" * 40) + "/flaky.md",
}
mixed_results = {
    "dep-learn": {"status": "drifted", "row": "| `dep-learn` | ... |", "error": "", "failureCategory": None},
    "dep-gh": {"status": "unavailable", "row": "", "error": "dep-gh: 404", "failureCategory": "unavailable_source"},
    "act-learn": {"status": "drifted", "row": "| `act-learn` | ... |", "error": "", "failureCategory": None},
    "act-gh-fail": {"status": "unavailable", "row": "", "error": "act-gh-fail: 503", "failureCategory": "unavailable_source"},
}
f_learn, f_gh, f_fail, f_dep_skip = check_pins.filter_report_results(
    [dep_ref, dep_gh_ref, active_learn_ref, active_gh_fail], mixed_results
)
if f_learn != ["| `act-learn` | ... |"] or f_gh != [] or [x["id"] for x in f_fail] != ["act-gh-fail"] or f_dep_skip != 2:
    errors.append(f"filter_report_results unexpected: learn={f_learn}, gh={f_gh}, fail={f_fail}, skipped={f_dep_skip}")

collapsed = check_pins.collapse_archive_failures(
    [f"archive r{i}: HTTP Error 503: Service Unavailable" for i in range(5)],
    {"stopReason": "consecutive_failures", "skipped": 12},
)
if len(collapsed) != 1 or "5 total failure(s)" not in collapsed[0] or "12 deferred" not in collapsed[0] or "503" not in collapsed[0]:
    errors.append(f"collapse_archive_failures consecutive_failures unexpected: {collapsed}")

uncollapsed = check_pins.collapse_archive_failures(
    ["archive r0: HTTP Error 503", "archive r1: timeout"],
    {"stopReason": "complete", "skipped": 0},
)
if len(uncollapsed) != 2:
    errors.append(f"collapse_archive_failures complete should preserve failures, got: {uncollapsed}")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)

# Phase 1B Section 7 falsifier tests (100% offline, deterministic).
p1b_errors = []


def _p1b_expect(cond, msg):
    if not cond:
        p1b_errors.append(msg)


def _sha256_text(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _make_single_zip(zip_path, entry_name, raw_bytes, external_attr=0o100644 << 16):
    with zipfile.ZipFile(zip_path, "w") as zf:
        zi = zipfile.ZipInfo(entry_name)
        zi.external_attr = external_attr
        zf.writestr(zi, raw_bytes)


# 7.1 Concurrent single-flight cache & run-scoped circuit breaker.
check_pins.reset_github_meta_state()
orig_pace, orig_sleep = check_pins._pace, check_pins.time.sleep
try:
    check_pins._pace = lambda _url: None
    sleep_calls = []
    check_pins.time.sleep = sleep_calls.append
    meta_calls = []
    meta_lock = threading.Lock()

    def _singleflight_fetcher(url, **_kw):
        with meta_lock:
            meta_calls.append(url)
        payload = json.dumps({
            "id": 101,
            "full_name": "Azure/review-checklists",
            "default_branch": "main",
            "archived": False,
            "disabled": False,
            "pushed_at": "2026-12-20T00:00:00Z",
            "license": {"spdx_id": "MIT"},
        }).encode("utf-8")
        return 200, {}, payload

    mixed_pairs = [
        ("Azure", "review-checklists"),
        ("azure", "Review-Checklists"),
        ("AZURE", "review-checklists"),
    ]
    with ThreadPoolExecutor(max_workers=2) as pool:
        metas = list(pool.map(lambda p: check_pins.fetch_github_repo_meta(p[0], p[1], metadata_fetcher=_singleflight_fetcher), mixed_pairs))
    _p1b_expect(len(meta_calls) == 1, f"single-flight expected 1 API call for 3 mixed-case refs, got {len(meta_calls)}")
    _p1b_expect(all(m["id"] == 101 and m["status"] == "ok" for m in metas), f"single-flight returned bad meta: {metas}")

    # Access 403 (X-RateLimit-Remaining > 0) stays unavailable_source without tripping circuit breaker.
    check_pins.reset_github_meta_state()
    m_acc = check_pins.fetch_github_repo_meta(
        "Azure",
        "avdaccelerator",
        metadata_fetcher=lambda _u, **_kw: (403, {"x-ratelimit-remaining": ["59"]}, b"{}"),
    )
    _p1b_expect(
        m_acc["status"] == "unavailable" and m_acc["failureCategory"] == "unavailable_source" and not check_pins._GH_API_CIRCUIT_OPEN,
        f"access 403 should stay unavailable_source without tripping circuit breaker: {m_acc}",
    )

    # First 429 or rate-limit 403 trips circuit breaker with zero retries/sleeps and negative-caches remaining repos.
    for rl_status, rl_hdrs, label in (
        (429, {"retry-after": ["60"]}, "429"),
        (403, {"x-ratelimit-remaining": ["0"]}, "rate-limit-403"),
    ):
        check_pins.reset_github_meta_state()
        sleep_calls.clear()
        rl_calls = []

        def _rl_fetcher(url, calls=rl_calls, st=rl_status, hdrs=rl_hdrs, **_kw):
            calls.append(url)
            return st, hdrs, b"{}"

        m1 = check_pins.fetch_github_repo_meta("Azure", "review-checklists", metadata_fetcher=_rl_fetcher)
        m2 = check_pins.fetch_github_repo_meta("Azure", "avdaccelerator", metadata_fetcher=_rl_fetcher)
        _p1b_expect(
            len(rl_calls) == 1 and not sleep_calls and check_pins._GH_API_CIRCUIT_OPEN,
            f"circuit breaker ({label}) failed: calls={len(rl_calls)}, sleeps={sleep_calls}",
        )
        _p1b_expect(
            m1["failureCategory"] == "rate_limit" and m2["failureCategory"] == "rate_limit",
            f"circuit breaker ({label}) must negative-cache rate_limit: m1={m1}, m2={m2}",
        )

    # Unknown default branch after rate_limit emits unavailable(rate_limit), never 404/drifted.
    check_pins.reset_github_meta_state()
    orig_meta_fn, orig_exists_fn = check_pins.fetch_github_repo_meta, check_pins.exists
    try:
        check_pins.fetch_github_repo_meta = lambda owner, repo, metadata_fetcher=None: {
            "status": "unavailable",
            "failureCategory": "rate_limit",
            "redirectDetected": False,
            "id": None,
            "fullName": None,
            "defaultBranch": None,
            "archived": None,
            "disabled": None,
            "pushedAt": None,
            "spdx": None,
        }
        check_pins.exists = lambda owner, repo, branch, path: None
        gh_rl_ref = {
            "id": "gh-rl-ref",
            "url": "https://github.com/Azure/review-checklists",
            "pin": f"https://github.com/Azure/review-checklists/blob/{c1}/README.md",
        }
        res_rl = check_pins.github_one_detailed(gh_rl_ref)
        _p1b_expect(
            res_rl["status"] == "unavailable" and res_rl["failureCategory"] == "rate_limit",
            f"unknown default branch under rate limit must stay unavailable(rate_limit), got {res_rl}",
        )
        ps_rl = check_pins.build_pin_status([gh_rl_ref], {"gh-rl-ref": res_rl}, source_commit=c1, checked_at_utc="2026-12-26T00:00:00Z")
        _p1b_expect(
            ps_rl["references"]["gh-rl-ref"] == {"status": "unavailable", "failureCategory": "rate_limit"},
            f"pin-status must preserve rate_limit category: {ps_rl}",
        )
    finally:
        check_pins.fetch_github_repo_meta, check_pins.exists = orig_meta_fn, orig_exists_fn

    # 7.2 301/308 RENAMED_SENTINEL with zero fallback probes + landing_zone_drift guard, and 404/410/451.
    check_pins.reset_github_meta_state()
    orig_safe_meta, orig_probe_fb, orig_exists_fn = (
        check_pins.http_policy.safe_fetch_metadata,
        check_pins._probe_fallback_branch,
        check_pins.exists,
    )
    try:
        probe_calls = []
        check_pins._probe_fallback_branch = lambda o, r: probe_calls.append((o, r)) or "main"
        check_pins.exists = lambda o, r, b, p: probe_calls.append(("exists", b)) or True
        for redir_code in (301, 308):
            check_pins.reset_github_meta_state()
            check_pins.http_policy.safe_fetch_metadata = lambda u, c=redir_code, **_kw: (
                c,
                {"location": ["https://api.github.com/repositories/999"]},
                b"",
            )
            br = check_pins.default_branch("Azure", "review-checklists")
            _p1b_expect(br is check_pins.RENAMED_SENTINEL and not probe_calls, f"{redir_code} must return RENAMED_SENTINEL with 0 probes")
            gh_res_ren = check_pins.github_one_detailed({
                "id": "gh-ren",
                "url": "https://github.com/Azure/review-checklists",
                "pin": f"https://github.com/Azure/review-checklists/blob/{c1}/README.md",
            })
            _p1b_expect(
                gh_res_ren["status"] == "unavailable" and "redirected" in gh_res_ren["error"] and not probe_calls,
                f"renamed repo github_one_detailed must skip path check: {gh_res_ren}",
            )

        # landing_zone_drift() must refuse RENAMED_SENTINEL rather than interpolating it into a URL.
        orig_def_br = check_pins.default_branch
        try:
            check_pins.default_branch = lambda o, r: check_pins.RENAMED_SENTINEL
            try:
                check_pins.landing_zone_drift()
                p1b_errors.append("landing_zone_drift must raise RuntimeError when default_branch returns RENAMED_SENTINEL")
            except RuntimeError:
                pass
        finally:
            check_pins.default_branch = orig_def_br

        for code, want_st in ((404, "gone"), (410, "gone"), (451, "blocked")):
            check_pins.reset_github_meta_state()
            m_st = check_pins.fetch_github_repo_meta("Azure", "review-checklists", metadata_fetcher=lambda _u, c=code, **_kw: (c, {}, b"{}"))
            _p1b_expect(m_st["status"] == want_st, f"HTTP {code} expected status={want_st}, got {m_st}")
    finally:
        check_pins.http_policy.safe_fetch_metadata = orig_safe_meta
        check_pins._probe_fallback_branch = orig_probe_fb
        check_pins.exists = orig_exists_fn
finally:
    check_pins._pace, check_pins.time.sleep = orig_pace, orig_sleep
    check_pins.reset_github_meta_state()

# 7.3 Allowlist validation, TTL expiration, disabled override, and mixed deprecated multi-ref.
with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    good_al = tdir / "good-allowlist.json"
    good_al.write_text(
        json.dumps({
            "$schema": "https://assess.avd-ops.dev/schemas/avd-assess-pin-health-allowlist/v1.json",
            "schema": "avd-assess-pin-health-allowlist/v1",
            "repositories": [
                {
                    "repo": "azure/review-checklists",
                    "archivedOk": True,
                    "reason": "Canonical archived snapshot",
                    "reviewed": "2026-12-20",
                    "licenseAcknowledged": {"spdx": "Apache-2.0", "reviewed": "2026-12-20"},
                },
                {
                    "repo": "azure/avdaccelerator",
                    "archivedOk": True,
                    "reason": "Expired entry test",
                    "reviewed": "2025-01-01",
                },
            ],
        }),
        encoding="utf-8",
    )
    active_al, al_warnings = check_pin_health_allowlist.load_allowlist(
        good_al, now_utc=datetime(2026, 12, 26, 0, 0, 0, tzinfo=UTC)
    )
    _p1b_expect("azure/review-checklists" in active_al and "azure/avdaccelerator" not in active_al, f"allowlist TTL failed: {active_al}")
    _p1b_expect(any("expired" in w for w in al_warnings), f"expired allowlist entry must emit warning: {al_warnings}")

    bad_allowlist_cases = [
        ("wildcard", [{"repo": "azure/*", "archivedOk": True, "reason": "bad", "reviewed": "2026-12-20"}]),
        ("non-allowlisted", [{"repo": "evil-org/evil-repo", "archivedOk": True, "reason": "bad", "reviewed": "2026-12-20"}]),
        (
            "duplicate",
            [
                {"repo": "azure/review-checklists", "archivedOk": True, "reason": "one", "reviewed": "2026-12-20"},
                {"repo": "azure/review-checklists", "archivedOk": True, "reason": "two", "reviewed": "2026-12-20"},
            ],
        ),
        ("uppercase", [{"repo": "Azure/review-checklists", "archivedOk": True, "reason": "bad", "reviewed": "2026-12-20"}]),
        ("missing-action", [{"repo": "azure/review-checklists", "reason": "no flags", "reviewed": "2026-12-20"}]),
    ]
    for label, entries in bad_allowlist_cases:
        bp = tdir / f"bad-{label}.json"
        bp.write_text(json.dumps({"schema": "avd-assess-pin-health-allowlist/v1", "repositories": entries}), encoding="utf-8")
        try:
            check_pin_health_allowlist.load_allowlist(bp)
            p1b_errors.append(f"allowlist accepted invalid {label}")
        except ValueError:
            pass
        _p1b_expect(check_pin_health_allowlist.main(["--allowlist", str(bp)]) == 1, f"allowlist CLI must exit 1 on {label}")

# 7.4 Compound SPDX & licenseAcknowledged normalization and classification.
_p1b_expect(
    diff_pin_transitions.parse_spdx_tokens("MIT AND CC-BY-4.0") == ("spdx", frozenset({"MIT", "CC-BY-4.0"})),
    "compound MIT AND CC-BY-4.0 failed",
)
_p1b_expect(
    diff_pin_transitions.parse_spdx_tokens("GPL-3.0") == diff_pin_transitions.parse_spdx_tokens("GPL-3.0-only"),
    "GPL-3.0 must equal GPL-3.0-only",
)
_p1b_expect(
    diff_pin_transitions.parse_spdx_tokens("MIT (core module; separate commercial SaaS)") == ("spdx", frozenset({"MIT"})),
    "MIT paren-semicolon suffix stripping failed",
)
today_d = date(2026, 12, 26)
for ref_lics, live_spdx, ack_entry, want_bucket in (
    (["MIT"], "Apache-2.0", None, "licenseChanged"),
    (["MIT"], None, None, "licenseChanged"),
    (["MIT"], "NOASSERTION", None, "licenseNoAssertion"),
    (["reference only"], "LGPL-2.1", None, "licenseChanged"),
    (["reference only"], "SSPL-1.0", None, "licenseChanged"),
    (["reference only"], "CC-BY-NC-4.0", None, "licenseChanged"),
    (["reference only"], "MIT", None, "ok"),
    (["MIT"], "Apache-2.0", {"licenseAcknowledged": {"spdx": "Apache-2.0", "reviewed": "2026-12-20"}}, "licenseAcknowledged"),
    (["MIT"], "GPL-3.0-only", {"licenseAcknowledged": {"spdx": "Apache-2.0", "reviewed": "2026-12-20"}}, "licenseChanged"),
    (["MIT"], "Apache-2.0", {"licenseAcknowledged": {"spdx": "Apache-2.0", "reviewed": "2025-01-01"}}, "licenseChanged"),
):
    got_bucket, _ = diff_pin_transitions.classify_license_delta(ref_lics, live_spdx, ack_entry, today_d)
    _p1b_expect(
        got_bucket == want_bucket,
        f"classify_license_delta({ref_lics}, {live_spdx}, {ack_entry}) = {got_bucket!r}, want {want_bucket!r}",
    )

# 7.5 Attested baseline selection, safe zip extraction, attestation verification, and replay checks.
run_ok_id = 5001
run_list = [
    {
        "id": 5002,
        "path": ".github/workflows/pins.yml",
        "head_repository": {"full_name": pin_baseline.EXPECTED_REPO},
        "head_branch": "main",
        "event": "schedule",
        "conclusion": "failure",
        "created_at": "2026-12-26T06:00:00Z",
        "run_number": 52,
        "head_sha": c1,
    },
    {
        "id": run_ok_id,
        "path": ".github/workflows/pins.yml",
        "head_repository": {"full_name": pin_baseline.EXPECTED_REPO},
        "head_branch": "main",
        "event": "schedule",
        "conclusion": "failure",  # report-and-propose failed after attest-pin-status succeeded
        "created_at": "2026-12-19T06:00:00Z",
        "run_number": 51,
        "head_sha": c1,
    },
]
arts_map = {
    5002: [{"id": 1, "name": "pin-status", "expired": True, "size_in_bytes": 100}],
    run_ok_id: [
        {"id": 2, "name": "pin-status", "expired": False, "size_in_bytes": 1024},
        {"id": 3, "name": "pin-drift-state", "expired": False, "size_in_bytes": 2048},
    ],
}
sel_run, sel_arts, sel_reason = pin_baseline.select_qualifying_run_and_artifacts(run_list, arts_map, current_run_id=5003)
_p1b_expect(
    sel_reason == "ok" and sel_run["id"] == run_ok_id and set(sel_arts.keys()) == {"pin-status", "pin-drift-state"},
    f"qualifying failed-downstream run should be selected: reason={sel_reason}, run={sel_run}",
)

_, _, big_reason = pin_baseline.select_qualifying_run_and_artifacts(
    [run_list[1]],
    {run_ok_id: [
        {"id": 2, "name": "pin-status", "expired": False, "size_in_bytes": pin_baseline.MAX_ARTIFACT_BYTES + 1},
        {"id": 3, "name": "pin-drift-state", "expired": False, "size_in_bytes": 2048},
    ]},
    current_run_id=5003,
)
_p1b_expect(big_reason == "artifact_too_large", f"oversized artifact must be refused pre-download, got {big_reason!r}")

verify_cmd = pin_baseline.build_attestation_verify_cmd(Path("out/abc.json"))
_p1b_expect(
    verify_cmd == [
        "gh", "attestation", "verify", str(Path("out/abc.json")),
        "-R", "avd-ops/avd-assess",
        "--signer-workflow", "avd-ops/avd-assess/.github/workflows/pins.yml",
        "--source-ref", "refs/heads/main",
        "--predicate-type", "https://slsa.dev/provenance/v1",
        "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
        "--deny-self-hosted-runners",
        "--format", "json",
    ],
    f"build_attestation_verify_cmd args mismatch: {verify_cmd}",
)

with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    good_ps_raw = json.dumps(ps_good).encode("utf-8")
    good_zip = tdir / "good.zip"
    _make_single_zip(good_zip, f"{c1}.json", good_ps_raw)
    ext_path, ext_doc, ext_bytes = pin_baseline.safe_extract_single_commit_json(good_zip, tdir / "out", c1)
    _p1b_expect(ext_doc["sourceCommit"] == c1 and ext_bytes == good_ps_raw, "safe_extract_single_commit_json failed on valid zip")

    # Reject mismatch filename/head_sha, oversized, multi-file, path traversal, and symlink.
    z_wrong_sha = tdir / "wrong-sha.zip"
    _make_single_zip(z_wrong_sha, f"{c2}.json", good_ps_raw)
    z_big = tdir / "big.zip"
    _make_single_zip(z_big, f"{c1}.json", b"x" * (pin_baseline.MAX_ARTIFACT_BYTES + 1))
    z_sym = tdir / "sym.zip"
    _make_single_zip(z_sym, f"{c1}.json", good_ps_raw, external_attr=0o120777 << 16)
    z_trav = tdir / "trav.zip"
    _make_single_zip(z_trav, f"../{c1}.json", good_ps_raw)
    z_multi = tdir / "multi.zip"
    with zipfile.ZipFile(z_multi, "w") as zf:
        zf.writestr(f"{c1}.json", good_ps_raw)
        zf.writestr("extra.txt", b"extra")
    for zlabel, zp in (("wrong-sha", z_wrong_sha), ("oversized", z_big), ("symlink", z_sym), ("traversal", z_trav), ("multi", z_multi)):
        try:
            pin_baseline.safe_extract_single_commit_json(zp, tdir / f"ex-{zlabel}", c1)
            p1b_errors.append(f"safe_extract_single_commit_json accepted {zlabel}")
        except ValueError:
            pass

    # Attestation verification: valid vs attestation_failed vs attestation_unavailable.
    att_ok_payload = [{
        "verificationResult": {
            "statement": {
                "predicateType": pin_baseline.EXPECTED_PREDICATE,
                "subject": [{"digest": {"sha256": hashlib.sha256(ext_bytes).hexdigest()}}],
            },
            "signature": {
                "certificate": {
                    "sourceRepositoryURI": f"https://github.com/{pin_baseline.EXPECTED_REPO}",
                    "buildSignerURI": f"{pin_baseline.EXPECTED_WORKFLOW}@refs/heads/main",
                    "sourceRepositoryRef": pin_baseline.EXPECTED_REF,
                    "issuer": pin_baseline.EXPECTED_OIDC_ISSUER,
                }
            },
        }
    }]
    ok_att, r_ok, _ = pin_baseline.verify_extracted_artifact_attestation(
        ext_path, ext_bytes, runner=_mock_runner("gh version 2.94.0", att_ok_payload)
    )
    _p1b_expect(ok_att and r_ok == "none", f"valid attestation failed: {r_ok}")

    bad_digest_payload = json.loads(json.dumps(att_ok_payload))
    bad_digest_payload[0]["verificationResult"]["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
    ok_fail, r_fail, _ = pin_baseline.verify_extracted_artifact_attestation(
        ext_path, ext_bytes, runner=_mock_runner("gh version 2.94.0", bad_digest_payload)
    )
    _p1b_expect(not ok_fail and r_fail == "attestation_failed", f"digest mismatch must yield attestation_failed, got {r_fail}")

    ok_unavail, r_unavail, _ = pin_baseline.verify_extracted_artifact_attestation(
        ext_path,
        ext_bytes,
        runner=lambda cmd: (0, "gh version 2.94.0", "") if cmd[:2] == ["gh", "--version"] else (1, "", "HTTP 503 service unavailable"),
    )
    _p1b_expect(
        not ok_unavail and r_unavail == "attestation_unavailable",
        f"infra 503 must yield attestation_unavailable, got {r_unavail}",
    )

# 7.6 Watchdog continuous age domain, corpus integrity replay/index checks, and transition engine.
for prev_ts, curr_ts, want_st, want_reason, want_days in (
    ("2026-12-12T00:00:00Z", "2026-12-26T00:00:00Z", "ok", "none", 14),
    ("2026-12-11T00:01:00Z", "2026-12-26T00:00:00Z", "stale", "gap_over_14d", 14),
    ("2026-11-25T23:59:00Z", "2026-12-26T00:00:00Z", "stale", "stale_over_30d", 30),
    ("2026-12-27T00:00:00Z", "2026-12-26T00:00:00Z", "invalid", "clock_skew", None),
):
    got_st, got_r, _, got_d = pin_baseline.evaluate_watchdog_age(prev_ts, curr_ts)
    _p1b_expect(
        (got_st, got_r, got_d) == (want_st, want_reason, want_days),
        f"watchdog({prev_ts}, {curr_ts}) = {(got_st, got_r, got_d)}, want {(want_st, want_reason, want_days)}",
    )

# Corpus integrity: older checkedAtUtc replay and index.json key mismatch rejected.
ref_learn_a = {
    "id": "learn-a",
    "url": "https://learn.microsoft.com/azure/a",
    "pin": f"Learn git_commit_id {c1}, updated_at 2026-10-20",
    "license": "CC-BY-4.0",
}
ref_gh_a = {
    "id": "gh-a",
    "url": "https://github.com/Azure/review-checklists",
    "pin": f"https://github.com/Azure/review-checklists/blob/{c1}/README.md",
    "license": "MIT",
}
ref_gh_dep = {
    "id": "gh-dep",
    "url": "https://github.com/Azure/avdaccelerator",
    "pin": f"https://github.com/Azure/avdaccelerator/blob/{c1}/README.md",
    "license": "MIT",
    "deprecated": {"since": "1.0.0", "replacedBy": None},
}
sample_refs_p1b = [ref_learn_a, ref_gh_a, ref_gh_dep]
sample_idx_p1b = {"references": sample_refs_p1b}
lz_empty = {"commit": c1, "url": "https://example.invalid", "newParams": [], "removedParams": []}
cl_empty = {"commit": c1, "totalAtHead": 10, "pinnedCount": 10, "unpinnedIds": [], "removedIds": []}

def _make_run_docs(ts, commit, ref_res, repo_entries, *, unpinned=None, lz=None, coverage=1.0):
    ps = check_pins.build_pin_status(sample_refs_p1b, ref_res, source_commit=commit, checked_at_utc=ts)
    total_r = len(repo_entries)
    checked_r = sum(1 for e in repo_entries.values() if e["status"] != "unavailable")
    rh = {
        "totalReferencedRepos": total_r,
        "checkedRepos": checked_r,
        "coverageRatio": coverage,
        "circuitBreakerTripped": False,
        "repositories": repo_entries,
    }
    cl_doc = dict(cl_empty, unpinnedIds=list(unpinned or []))
    lz_doc = lz or lz_empty
    ds = check_pins.build_pin_drift_state(sample_refs_p1b, ref_res, rh, cl_doc, lz_doc, source_commit=commit, checked_at_utc=ts)
    gh_rows = [
        {"id": rid, "path": "README.md", "repo": "Azure/review-checklists"}
        for rid in ("gh-a", "gh-dep")
        if (ref_res.get(rid) or {}).get("status") == "drifted"
    ]
    drift = {
        "$schema": "https://assess.avd-ops.dev/schemas/avd-assess-pin-drift/v1.json",
        "schema": "avd-assess-pin-drift/v1",
        "itemsCount": len(gh_rows),
        "uncheckedCount": 0,
        "learnDrift": [],
        "githubDrift": gh_rows,
        "landingZoneDrift": lz_doc,
        "checklistDrift": cl_doc,
        "unarchived": [],
        "refFailures": [],
        "auxFailures": [],
        "sweepStats": {"uniqueChecked": 3, "totalSlots": 3},
        "archiveSweep": {"totalUnarchived": 0, "checked": 0, "skipped": 0, "stopReason": "disabled"},
        "deprecatedSkippedCount": 1,
        "failures": [],
        "githubRepoHealth": rh,
    }
    return ps, ds, drift

d_ok = _sha256_text("learn:ok")
d_move1 = _sha256_text("learn:move1")
d_move2 = _sha256_text("learn:move2")
d_gh_ok = _sha256_text("github:ok:main")
d_gh_404 = _sha256_text("github:drifted:main")

base_repos = {
    "azure/review-checklists": {
        "id": 100, "fullName": "Azure/review-checklists", "defaultBranch": "main", "status": "ok",
        "redirectDetected": False, "failureCategory": None, "archived": False, "disabled": False,
        "pushedAt": "2026-12-20T00:00:00Z", "spdx": "MIT", "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-a"],
    },
    "azure/avdaccelerator": {
        "id": 200, "fullName": "Azure/avdaccelerator", "defaultBranch": "main", "status": "ok",
        "redirectDetected": False, "failureCategory": None, "archived": False, "disabled": False,
        "pushedAt": "2026-12-20T00:00:00Z", "spdx": "MIT", "allRefsDeprecated": True,
        "refLicenses": ["MIT"], "refIds": ["gh-dep"],
    },
}

ps_w0, ds_w0, drift_w0 = _make_run_docs(
    "2026-11-01T00:00:00Z",
    c1,
    {
        "learn-a": {"status": "ok", "liveDigest": d_ok},
        "gh-a": {"status": "ok", "liveDigest": d_gh_ok},
        "gh-dep": {"status": "ok", "liveDigest": d_gh_ok},
    },
    base_repos,
)
_p1b_expect(
    pin_baseline.validate_baseline_corpus_integrity(ps_w0, ds_w0, sample_idx_p1b, "2026-11-08T00:00:00Z") == (True, "none"),
    "valid baseline corpus integrity check failed",
)
_p1b_expect(
    pin_baseline.validate_baseline_corpus_integrity(
        ps_w0, ds_w0, sample_idx_p1b, "2026-11-08T00:00:00Z", min_replay_floor_utc="2026-11-02T00:00:00Z"
    ) == (False, "clock_skew"),
    "older checkedAtUtc replay must be rejected as clock_skew",
)
_p1b_expect(
    pin_baseline.validate_baseline_corpus_integrity(ps_w0, ds_w0, {"references": [ref_learn_a]}, "2026-11-08T00:00:00Z")
    == (False, "schema_invalid"),
    "index.json exact key mismatch must be rejected",
)

# attestation_failed sets securityAlert == True distinct from attestation_unavailable.
tr_att_fail = diff_pin_transitions.compute_transitions(
    drift_w0,
    ps_w0,
    ds_w0,
    {"baselineStatus": "invalid", "baselineReason": "attestation_failed", "securityAlert": True, "pinStatus": None, "pinDriftState": None},
    {},
)
tr_att_unavail = diff_pin_transitions.compute_transitions(
    drift_w0,
    ps_w0,
    ds_w0,
    {"baselineStatus": "missing", "baselineReason": "attestation_unavailable", "securityAlert": False, "pinStatus": None, "pinDriftState": None},
    {},
)
_p1b_expect(tr_att_fail["securityAlert"] is True and tr_att_unavail["securityAlert"] is False, "securityAlert mismatch on attestation")

# Transition classes, flap suppression, GitHub 404 -> newlyGone, driftedAgain, resolved, 28d standingResurface.
pb_w0 = {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": ps_w0, "pinDriftState": ds_w0}
ps_w1, ds_w1_raw, drift_w1 = _make_run_docs(
    "2026-11-08T00:00:00Z",
    c1,
    {
        "learn-a": {"status": "drifted", "liveDigest": d_move1},
        "gh-a": {"status": "drifted", "liveDigest": d_gh_404},
        "gh-dep": {"status": "unavailable", "failureCategory": "timeout"},
    },
    base_repos,
)
tr_w1 = diff_pin_transitions.compute_transitions(drift_w1, ps_w1, ds_w1_raw, pb_w0, {})
_p1b_expect([i["target"] for i in tr_w1["transitions"]["newlyDrifted"]] == ["learn-a"], f"expected newlyDrifted=['learn-a'], got {tr_w1['transitions']['newlyDrifted']}")
_p1b_expect([i["target"] for i in tr_w1["transitions"]["newlyGone"]] == ["gh-a"], f"GitHub 404 must route exclusively to newlyGone, got {tr_w1['transitions']['newlyGone']}")
_p1b_expect([i["target"] for i in tr_w1["transitions"]["transientUnavailable"]] == ["gh-dep"], f"first timeout must be transientUnavailable, got {tr_w1['transitions']['transientUnavailable']}")
ds_w1_fin = diff_pin_transitions.finalize_pin_drift_state(
    ds_w1_raw, pb_w0, tr_w1, diff_pin_transitions.build_comment_receipt(True, tr_w1["findingsSha256"])
)

# Week 2: learn-a moves again (driftedAgain), gh-a stays gone (standingDrifted), gh-dep stays timeout (newlyUnavailable).
pb_w1 = {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": ps_w1, "pinDriftState": ds_w1_fin}
ps_w2, ds_w2_raw, drift_w2 = _make_run_docs(
    "2026-11-15T00:00:00Z",
    c1,
    {
        "learn-a": {"status": "drifted", "liveDigest": d_move2},
        "gh-a": {"status": "drifted", "liveDigest": d_gh_404},
        "gh-dep": {"status": "unavailable", "failureCategory": "timeout"},
    },
    base_repos,
)
tr_w2 = diff_pin_transitions.compute_transitions(drift_w2, ps_w2, ds_w2_raw, pb_w1, {})
_p1b_expect([i["target"] for i in tr_w2["transitions"]["driftedAgain"]] == ["learn-a"], f"expected driftedAgain=['learn-a'], got {tr_w2['transitions']['driftedAgain']}")
_p1b_expect([i["target"] for i in tr_w2["transitions"]["standingDrifted"]] == ["gh-a"], f"expected standingDrifted=['gh-a'], got {tr_w2['transitions']['standingDrifted']}")
_p1b_expect([i["target"] for i in tr_w2["transitions"]["newlyUnavailable"]] == ["gh-dep"], f"Run 2 timeout must escalate to newlyUnavailable: {tr_w2['transitions']['newlyUnavailable']}")
ds_w2_fin = diff_pin_transitions.finalize_pin_drift_state(
    ds_w2_raw, pb_w1, tr_w2, diff_pin_transitions.build_comment_receipt(True, tr_w2["findingsSha256"])
)

# Flap suppression: learn-a goes drifted -> unavailable(timeout) -> drifted(same d_move2) without newlyDrifted!
pb_w2 = {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": ps_w2, "pinDriftState": ds_w2_fin}
ps_w3, ds_w3_raw, drift_w3 = _make_run_docs(
    "2026-11-22T00:00:00Z",
    c1,
    {
        "learn-a": {"status": "unavailable", "failureCategory": "timeout"},
        "gh-a": {"status": "ok", "liveDigest": d_gh_ok},
        "gh-dep": {"status": "unavailable", "failureCategory": "unavailable_source"},
    },
    base_repos,
)
tr_w3 = diff_pin_transitions.compute_transitions(drift_w3, ps_w3, ds_w3_raw, pb_w2, {})
_p1b_expect([i["target"] for i in tr_w3["transitions"]["resolved"]] == ["gh-a"], f"drifted -> ok must emit resolved: {tr_w3['transitions']['resolved']}")
_p1b_expect([i["target"] for i in tr_w3["transitions"]["standingUnavailable"]] == ["gh-dep"], f"Run 3 unavailable must be standingUnavailable: {tr_w3['transitions']['standingUnavailable']}")
ds_w3_fin = diff_pin_transitions.finalize_pin_drift_state(ds_w3_raw, pb_w2, tr_w3)
_p1b_expect(
    ds_w3_fin["references"]["learn-a"]["lastKnownStatus"] == "drifted"
    and ds_w3_fin["references"]["learn-a"].get("liveDigest") == d_move2
    and ds_w3_fin["references"]["learn-a"].get("firstDriftedUtc") == "2026-11-08T00:00:00Z",
    f"finalize_pin_drift_state must carry forward lastKnownStatus/liveDigest/firstDriftedUtc across unavailable: {ds_w3_fin['references']['learn-a']}",
)

pb_w3 = {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": ps_w3, "pinDriftState": ds_w3_fin}
ps_w4, ds_w4_raw, drift_w4 = _make_run_docs(
    "2026-12-06T00:00:00Z",  # 28 days after 2026-11-08T00:00:00Z -> crosses 28-day multiple!
    c1,
    {
        "learn-a": {"status": "drifted", "liveDigest": d_move2},
        "gh-a": {"status": "ok", "liveDigest": d_gh_ok},
        "gh-dep": {"status": "ok", "liveDigest": d_gh_ok},
    },
    base_repos,
)
tr_w4 = diff_pin_transitions.compute_transitions(drift_w4, ps_w4, ds_w4_raw, pb_w3, {})
_p1b_expect(
    not tr_w4["transitions"]["newlyDrifted"]
    and [i["target"] for i in tr_w4["transitions"]["standingResurface"]] == ["learn-a"],
    f"flap suppression + 28d standingResurface failed: {tr_w4['transitions']}",
)
_p1b_expect([i["target"] for i in tr_w4["transitions"]["resolved"]] == ["gh-dep"], "unavailable>=2 -> ok must emit resolved")

# Transient -> persistent shift (timeout -> unavailable_source on Run 2 -> newlyUnavailable) and repoGone/repoBlocked transitions.
ps_tp1, ds_tp1_raw, drift_tp1 = _make_run_docs(
    "2026-11-08T00:00:00Z",
    c1,
    {"learn-a": {"status": "unavailable", "failureCategory": "timeout"}, "gh-a": {"status": "ok", "liveDigest": d_gh_ok}, "gh-dep": {"status": "ok", "liveDigest": d_gh_ok}},
    base_repos,
)
tr_tp1 = diff_pin_transitions.compute_transitions(drift_tp1, ps_tp1, ds_tp1_raw, pb_w0, {})
ds_tp1_fin = diff_pin_transitions.finalize_pin_drift_state(ds_tp1_raw, pb_w0, tr_tp1)
pb_tp1 = {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": ps_tp1, "pinDriftState": ds_tp1_fin}

repos_gb = {
    "azure/review-checklists": {
        "id": None, "fullName": None, "defaultBranch": None, "status": "gone",
        "redirectDetected": False, "failureCategory": "unavailable_source", "archived": None, "disabled": None,
        "pushedAt": None, "spdx": None, "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-a"],
    },
    "azure/avdaccelerator": {
        "id": None, "fullName": None, "defaultBranch": None, "status": "blocked",
        "redirectDetected": False, "failureCategory": "unavailable_source", "archived": None, "disabled": None,
        "pushedAt": None, "spdx": None, "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-dep"],
    },
}
ps_tp2, ds_tp2_raw, drift_tp2 = _make_run_docs(
    "2026-11-15T00:00:00Z",
    c1,
    {"learn-a": {"status": "unavailable", "failureCategory": "unavailable_source"}, "gh-a": {"status": "ok", "liveDigest": d_gh_ok}, "gh-dep": {"status": "ok", "liveDigest": d_gh_ok}},
    repos_gb,
)
tr_tp2 = diff_pin_transitions.compute_transitions(drift_tp2, ps_tp2, ds_tp2_raw, pb_tp1, {})
_p1b_expect(
    [i["target"] for i in tr_tp2["transitions"]["newlyUnavailable"]] == ["learn-a"]
    and [i["target"] for i in tr_tp2["transitions"]["repoGone"]] == ["azure/review-checklists"]
    and [i["target"] for i in tr_tp2["transitions"]["repoBlocked"]] == ["azure/avdaccelerator"],
    f"transient->persistent shift or repoGone/repoBlocked unexpected: {tr_tp2['transitions']}",
)

# Week-2 idempotence for non-pin-status fields + repo unavailable carry-forward + disabled/hijack/mixed-deprecated.
repos_w1_health = {
    "azure/review-checklists": {
        "id": 100, "fullName": "Azure/review-checklists-moved", "defaultBranch": "main", "status": "renamed",
        "redirectDetected": False, "failureCategory": None, "archived": True, "disabled": False,
        "pushedAt": "2026-12-20T00:00:00Z", "spdx": "Apache-2.0", "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-a"],
    },
    "azure/avdaccelerator": {
        "id": 200, "fullName": "Azure/avdaccelerator", "defaultBranch": "main", "status": "ok",
        "redirectDetected": False, "failureCategory": None, "archived": True, "disabled": True,
        "pushedAt": "2026-12-20T00:00:00Z", "spdx": "GPL-3.0-only", "allRefsDeprecated": True,
        "refLicenses": ["MIT"], "refIds": ["gh-dep"],
    },
}
lz_changed = {"commit": c1, "url": "https://example.invalid", "newParams": ["fooParam"], "removedParams": []}
ps_h1, ds_h1_raw, drift_h1 = _make_run_docs(
    "2026-12-19T00:00:00Z",
    c1,
    {"learn-a": {"status": "ok", "liveDigest": d_ok}, "gh-a": {"status": "ok", "liveDigest": d_gh_ok}, "gh-dep": {"status": "ok", "liveDigest": d_gh_ok}},
    repos_w1_health,
    unpinned=["Z99.01"],
    lz=lz_changed,
    coverage=0.50,
)
tr_h1 = diff_pin_transitions.compute_transitions(drift_h1, ps_h1, ds_h1_raw, pb_w0, {})
_p1b_expect(
    [i["target"] for i in tr_h1["transitions"]["newlyArchived"]] == ["azure/review-checklists"]
    and [i["target"] for i in tr_h1["transitions"]["repoRenamed"]] == ["azure/review-checklists"]
    and [i["target"] for i in tr_h1["transitions"]["licenseChanged"]] == ["azure/review-checklists"]
    and [i["target"] for i in tr_h1["transitions"]["newlyUnpinnedChecklistIds"]] == ["Z99.01"]
    and [i["target"] for i in tr_h1["transitions"]["landingZoneDriftChanged"]] == ["landingZone"]
    and not tr_h1["transitions"]["repoDisabled"],  # allRefsDeprecated=True skips repo alert
    f"Week-1 repo health / allRefsDeprecated unexpected: {tr_h1['transitions']}",
)
_p1b_expect(tr_h1["watchdog"]["consecutiveLowCoverageRuns"] == 1 and not tr_h1["watchdog"]["lowCoverageAlert"], "Run 1 low coverage should not alert yet")
ds_h1_fin = diff_pin_transitions.finalize_pin_drift_state(
    ds_h1_raw, pb_w0, tr_h1, diff_pin_transitions.build_comment_receipt(True, tr_h1["findingsSha256"])
)

# Week-2 identical findings must be idempotent (0 substantive) and 2nd low-coverage run alerts; Run 3 >=80% resets to 0.
pb_h1 = {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": ps_h1, "pinDriftState": ds_h1_fin}
ps_h2, ds_h2_raw, drift_h2 = _make_run_docs(
    "2026-12-26T00:00:00Z",
    c1,
    {"learn-a": {"status": "ok", "liveDigest": d_ok}, "gh-a": {"status": "ok", "liveDigest": d_gh_ok}, "gh-dep": {"status": "ok", "liveDigest": d_gh_ok}},
    repos_w1_health,
    unpinned=["Z99.01"],
    lz=lz_changed,
    coverage=0.50,
)
tr_h2 = diff_pin_transitions.compute_transitions(drift_h2, ps_h2, ds_h2_raw, pb_h1, {})
_p1b_expect(
    tr_h2["substantiveCount"] == 0 and tr_h2["watchdog"]["consecutiveLowCoverageRuns"] == 2 and tr_h2["watchdog"]["lowCoverageAlert"],
    f"Week-2 idempotence + 2x low coverage alert failed: {tr_h2}",
)
ds_h2_fin = diff_pin_transitions.finalize_pin_drift_state(ds_h2_raw, pb_h1, tr_h2)

# Coverage >= 0.80 resets consecutiveLowCoverageRuns to 0; unavailable repo preserves prior id/archived.
repos_unavail = {
    "azure/review-checklists": {
        "id": None, "fullName": None, "defaultBranch": None, "status": "unavailable",
        "redirectDetected": False, "failureCategory": "rate_limit", "archived": None, "disabled": None,
        "pushedAt": None, "spdx": None, "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-a"],
    },
    "azure/avdaccelerator": base_repos["azure/avdaccelerator"],
}
ps_h3, ds_h3_raw, drift_h3 = _make_run_docs(
    "2026-12-27T00:00:00Z",
    c1,
    {"learn-a": {"status": "ok", "liveDigest": d_ok}, "gh-a": {"status": "ok", "liveDigest": d_gh_ok}, "gh-dep": {"status": "ok", "liveDigest": d_gh_ok}},
    repos_unavail,
    coverage=1.0,
)
tr_h3 = diff_pin_transitions.compute_transitions(drift_h3, ps_h3, ds_h3_raw, {"baselineStatus": "ok", "baselineReason": "none", "securityAlert": False, "pinStatus": ps_h2, "pinDriftState": ds_h2_fin}, {})
ds_h3_fin = diff_pin_transitions.finalize_pin_drift_state(ds_h3_raw, {"baselineStatus": "ok", "baselineReason": "none", "pinDriftState": ds_h2_fin}, tr_h3)
_p1b_expect(
    ds_h3_fin["consecutiveLowCoverageRuns"] == 0
    and ds_h3_fin["repositories"]["azure/review-checklists"]["id"] == 100
    and ds_h3_fin["repositories"]["azure/review-checklists"]["archived"] is True,
    f"unavailable repo carry-forward or coverage reset failed: {ds_h3_fin}",
)

# Hijack (repoIdChanged), disabled:true even when allowlisted, mixed active+deprecated alerts.
repos_hijack_disabled = {
    "azure/review-checklists": {
        "id": 9999, "fullName": "Azure/review-checklists", "defaultBranch": "main", "status": "ok",
        "redirectDetected": False, "failureCategory": None, "archived": True, "disabled": True,
        "pushedAt": "2020-01-01T00:00:00Z", "spdx": "NOASSERTION", "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-a", "gh-dep"],
    },
}
ps_hd, ds_hd_raw, drift_hd = _make_run_docs(
    "2026-12-26T00:00:00Z",
    c1,
    {"learn-a": {"status": "unavailable", "failureCategory": "timeout"}, "gh-a": {"status": "ok", "liveDigest": d_gh_ok}, "gh-dep": {"status": "ok", "liveDigest": d_gh_ok}},
    repos_hijack_disabled,
)
allow_archive_only = {
    "azure/review-checklists": {
        "repo": "azure/review-checklists",
        "archivedOk": True,
        "reason": "Archived ok test",
        "reviewed": "2026-12-20",
    }
}
tr_hd = diff_pin_transitions.compute_transitions(drift_hd, ps_hd, ds_hd_raw, pb_w0, allow_archive_only)
_p1b_expect(
    [i["target"] for i in tr_hd["transitions"]["repoIdChanged"]] == ["azure/review-checklists"]
    and tr_hd["securityAlert"] is True
    and [i["target"] for i in tr_hd["transitions"]["repoDisabled"]] == ["azure/review-checklists"]
    and [i["target"] for i in tr_hd["transitions"]["archivedAllowlisted"]] == ["azure/review-checklists"]
    and not tr_hd["transitions"]["newlyArchived"],
    f"hijack/disabled/allowlist handling unexpected: {tr_hd}",
)

# Fail-open (>30d) excludes dormant, archivedAllowlisted, licenseNoAssertion, licenseAcknowledged, transientUnavailable.
repos_fail_open = {
    "azure/review-checklists": {
        "id": 100, "fullName": "Azure/review-checklists", "defaultBranch": "main", "status": "ok",
        "redirectDetected": False, "failureCategory": None, "archived": True, "disabled": False,
        "pushedAt": "2020-01-01T00:00:00Z", "spdx": "NOASSERTION", "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-a"],
    },
    "azure/avdaccelerator": {
        "id": 200, "fullName": "Azure/avdaccelerator", "defaultBranch": "main", "status": "ok",
        "redirectDetected": False, "failureCategory": None, "archived": False, "disabled": False,
        "pushedAt": "2020-01-01T00:00:00Z", "spdx": "Apache-2.0", "allRefsDeprecated": False,
        "refLicenses": ["MIT"], "refIds": ["gh-dep"],
    },
}
allow_both = {
    "azure/review-checklists": {"repo": "azure/review-checklists", "archivedOk": True, "reason": "ok", "reviewed": "2026-12-20"},
    "azure/avdaccelerator": {"repo": "azure/avdaccelerator", "reason": "ack", "reviewed": "2026-12-20", "licenseAcknowledged": {"spdx": "Apache-2.0", "reviewed": "2026-12-20"}},
}
ps_fo, ds_fo_raw, drift_fo = _make_run_docs(
    "2026-12-26T00:00:00Z",
    c1,
    {"learn-a": {"status": "unavailable", "failureCategory": "timeout"}, "gh-a": {"status": "ok", "liveDigest": d_gh_ok}, "gh-dep": {"status": "ok", "liveDigest": d_gh_ok}},
    repos_fail_open,
)
tr_fo = diff_pin_transitions.compute_transitions(
    drift_fo,
    ps_fo,
    ds_fo_raw,
    {"baselineStatus": "stale", "baselineReason": "stale_over_30d", "securityAlert": False, "pinStatus": ps_w0, "pinDriftState": ds_w0},
    allow_both,
)
_p1b_expect(
    tr_fo["substantiveCount"] == 0
    and tr_fo["watchdog"]["alert"] is True
    and len(tr_fo["transitions"]["dormant"]) == 2
    and len(tr_fo["transitions"]["archivedAllowlisted"]) == 1
    and len(tr_fo["transitions"]["licenseNoAssertion"]) == 1
    and len(tr_fo["transitions"]["licenseAcknowledged"]) == 1
    and len(tr_fo["transitions"]["transientUnavailable"]) == 1,
    f"fail-open exclusions violated: {tr_fo}",
)

# 7.7 Schema validation (Draft202012Validator) & avd-assess-pin-status/v1 byte-compatibility.
schema_checks = (
    ("pin-status.schema.json", ps_w1),
    ("pin-drift.schema.json", drift_w1),
    ("pin-drift-state.schema.json", ds_w1_fin),
    ("pin-transitions.schema.json", tr_w1),
    ("pin-health-allowlist.schema.json", json.loads((ROOT / "scripts" / "pin-health-allowlist.json").read_text(encoding="utf-8"))),
)
for sname, instance in schema_checks:
    sdoc = json.loads((ROOT / "contracts" / "schemas" / sname).read_text(encoding="utf-8"))
    errs = list(Draft202012Validator(sdoc).iter_errors(instance))
    _p1b_expect(not errs, f"{sname} validation failed: {[e.message for e in errs[:3]]}")

# v1 byte-compatibility: build_pin_status ignores extra internal fields (liveDigest, row, error).
ps_v1_clean = check_pins.build_pin_status(
    sample_refs_p1b,
    {"learn-a": {"status": "drifted"}, "gh-a": {"status": "ok"}, "gh-dep": {"status": "unavailable", "failureCategory": "timeout"}},
    source_commit=c1,
    checked_at_utc="2026-12-26T00:00:00Z",
)
ps_v1_extra = check_pins.build_pin_status(
    sample_refs_p1b,
    {
        "learn-a": {"status": "drifted", "liveDigest": d_move1, "row": "| x |", "error": ""},
        "gh-a": {"status": "ok", "liveDigest": d_gh_ok, "row": "", "error": ""},
        "gh-dep": {"status": "unavailable", "failureCategory": "timeout", "liveDigest": None, "error": "timed out"},
    },
    source_commit=c1,
    checked_at_utc="2026-12-26T00:00:00Z",
)
_p1b_expect(
    json.dumps(ps_v1_clean, indent=2, ensure_ascii=True) == json.dumps(ps_v1_extra, indent=2, ensure_ascii=True),
    "avd-assess-pin-status/v1 output must remain byte-compatible",
)

# 7.8 Gate 2 challenger regressions: real Fulcio buildSignerURI, nested SPDX parens, outer allowlist TTL.
with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    ps_raw = json.dumps(ps_good).encode("utf-8")
    zp = tdir / "att-reg.zip"
    _make_single_zip(zp, f"{c1}.json", ps_raw)
    ext_p, _, ext_b = pin_baseline.safe_extract_single_commit_json(zp, tdir / "out", c1)
    att_https_signer = [{
        "verificationResult": {
            "statement": {
                "predicateType": pin_baseline.EXPECTED_PREDICATE,
                "subject": [{"digest": {"sha256": hashlib.sha256(ext_b).hexdigest()}}],
            },
            "signature": {
                "certificate": {
                    "sourceRepositoryURI": f"https://github.com/{pin_baseline.EXPECTED_REPO}",
                    "buildSignerURI": f"https://github.com/{pin_baseline.EXPECTED_WORKFLOW}@refs/heads/main",
                    "sourceRepositoryRef": pin_baseline.EXPECTED_REF,
                    "issuer": pin_baseline.EXPECTED_OIDC_ISSUER,
                }
            },
        }
    }]
    ok_https, r_https, _ = pin_baseline.verify_extracted_artifact_attestation(
        ext_p, ext_b, runner=_mock_runner("gh version 2.94.0", att_https_signer)
    )
    _p1b_expect(
        ok_https and r_https == "none",
        f"real Fulcio https://github.com/ buildSignerURI must verify, got ok={ok_https}, reason={r_https}",
    )
    att_lookalike = json.loads(json.dumps(att_https_signer))
    att_lookalike[0]["verificationResult"]["signature"]["certificate"]["buildSignerURI"] = (
        f"https://github.com/{pin_baseline.EXPECTED_WORKFLOW}.evil.yml@refs/heads/main"
    )
    ok_look, r_look, _ = pin_baseline.verify_extracted_artifact_attestation(
        ext_p, ext_b, runner=_mock_runner("gh version 2.94.0", att_lookalike)
    )
    _p1b_expect(
        not ok_look and r_look == "attestation_failed",
        f"lookalike workflow suffix in buildSignerURI must be rejected, got ok={ok_look}, reason={r_look}",
    )

_p1b_expect(
    diff_pin_transitions.parse_spdx_tokens("MIT AND (Apache-2.0 OR BSD-3-Clause)")
    == ("spdx", frozenset({"MIT", "APACHE-2.0", "BSD-3-CLAUSE"})),
    "nested parenthesized compound SPDX must not be downgraded to prose",
)
_p1b_expect(
    diff_pin_transitions.parse_spdx_tokens("(MIT OR Apache-2.0) AND (GPL-3.0-only OR BSD-3-Clause)")
    == ("spdx", frozenset({"MIT", "APACHE-2.0", "GPL-3.0-ONLY", "BSD-3-CLAUSE"})),
    "dual-grouped compound SPDX must not be downgraded to prose",
)
nested_delta, _ = diff_pin_transitions.classify_license_delta(
    ["MIT AND (Apache-2.0 OR BSD-3-Clause)"], "MIT", None, today_d
)
_p1b_expect(
    nested_delta == "licenseChanged",
    f"compound parenthesized SPDX narrowed to MIT must emit licenseChanged, got {nested_delta!r}",
)

expired_outer_allow = {
    "azure/review-checklists": {
        "repo": "azure/review-checklists",
        "reason": "outer reviewed expired, inner fresh",
        "reviewed": "2025-01-01",
        "licenseAcknowledged": {"spdx": "Apache-2.0", "reviewed": "2026-12-20"},
    }
}
exp_delta, _ = diff_pin_transitions.classify_license_delta(
    ["MIT"], "Apache-2.0", expired_outer_allow["azure/review-checklists"], today_d
)
_p1b_expect(
    exp_delta == "licenseChanged",
    f"classify_license_delta must ignore licenseAcknowledged when outer reviewed is expired, got {exp_delta!r}",
)
tr_exp_outer = diff_pin_transitions.compute_transitions(
    drift_h1, ps_h1, ds_h1_raw, pb_w0, expired_outer_allow
)
_p1b_expect(
    [i["target"] for i in tr_exp_outer["transitions"]["licenseChanged"]] == ["azure/review-checklists"]
    and not tr_exp_outer["transitions"]["licenseAcknowledged"],
    f"compute_transitions must not apply licenseAcknowledged when outer reviewed is expired: {tr_exp_outer['transitions']}",
)

# 7.9 Deprecated references stay tracked in state but are skipped from human drift transitions.
dep_ids = {"caf-avd-assess", "caf-avd-bcdr", "caf-avd-resolved"}
dep_prior_ds = {
    "schema": "avd-assess-pin-drift-state/v1",
    "checkedAtUtc": "2026-12-20T00:00:00Z",
    "sourceCommit": c1,
    "references": {
        "caf-avd-assess": {
            "status": "unavailable",
            "failureCategory": "unavailable_source",
            "lastKnownStatus": "ok",
            "consecutiveUnavailableRuns": 1,
        },
        "caf-avd-bcdr": {
            "status": "drifted",
            "lastKnownStatus": "drifted",
            "firstDriftedUtc": "2026-12-13T00:00:00Z",
            "liveDigest": "a" * 64,
        },
        "caf-avd-resolved": {
            "status": "drifted",
            "lastKnownStatus": "drifted",
            "firstDriftedUtc": "2026-12-13T00:00:00Z",
            "liveDigest": "b" * 64,
        },
    },
    "repositories": {},
    "unpinnedChecklistIds": [],
    "landingZoneParamsDigest": "0" * 64,
    "repoHealthCoverageRatio": 1.0,
    "consecutiveLowCoverageRuns": 0,
    "lastPostedFindingsSha256": None,
}
dep_curr_ds = {
    "schema": "avd-assess-pin-drift-state/v1",
    "checkedAtUtc": "2026-12-27T00:00:00Z",
    "sourceCommit": c1,
    "references": {
        "caf-avd-assess": {
            "status": "unavailable",
            "failureCategory": "unavailable_source",
            "lastKnownStatus": "ok",
            "consecutiveUnavailableRuns": 2,
        },
        "caf-avd-bcdr": {
            "status": "drifted",
            "lastKnownStatus": "drifted",
            "firstDriftedUtc": "2026-12-13T00:00:00Z",
            "liveDigest": "a" * 64,
        },
        "caf-avd-resolved": {
            "status": "ok",
            "lastKnownStatus": "ok",
        },
        "caf-avd-new": {
            "status": "unavailable",
            "failureCategory": "unavailable_source",
            "lastKnownStatus": "ok",
            "consecutiveUnavailableRuns": 1,
        },
        "active-ref": {
            "status": "drifted",
            "lastKnownStatus": "drifted",
            "liveDigest": "c" * 64,
        },
    },
    "repositories": {},
    "unpinnedChecklistIds": [],
    "landingZoneParamsDigest": "0" * 64,
    "repoHealthCoverageRatio": 1.0,
    "consecutiveLowCoverageRuns": 0,
    "lastPostedFindingsSha256": None,
}
dep_drift = {
    "schema": "avd-assess-pin-drift/v1",
    "itemsCount": 1,
    "uncheckedCount": 0,
    "learnDrift": [],
    "githubDrift": [],
    "landingZoneDrift": {"newParams": [], "removedParams": []},
    "checklistDrift": {"unpinnedIds": []},
    "unarchived": [],
    "refFailures": [],
    "auxFailures": [],
    "githubRepoHealth": {"totalReferencedRepos": 0, "checkedRepos": 0, "coverageRatio": 1.0, "circuitBreakerTripped": False, "repositories": {}},
}
dep_ps = {"schema": "avd-assess-pin-status/v1", "sourceCommit": c1, "eligibleRefCount": 0, "references": {}}
dep_pb = {"schema": "avd-assess-prior-baseline/v1", "baselineStatus": "ok", "baselineReason": "none", "pinDriftState": dep_prior_ds}
tr_dep = diff_pin_transitions.compute_transitions(
    dep_drift, dep_ps, dep_curr_ds, dep_pb, {}, deprecated_ref_ids=dep_ids | {"caf-avd-new"}
)
_p1b_expect(
    [i["target"] for i in tr_dep["transitions"]["newlyDrifted"]] == ["active-ref"]
    and not tr_dep["transitions"]["standingDrifted"]
    and not tr_dep["transitions"]["transientUnavailable"]
    and not tr_dep["transitions"]["newlyUnavailable"]
    and not tr_dep["transitions"]["resolved"],
    f"deprecated refs must be excluded from transition buckets while active refs remain: {tr_dep['transitions']}",
)
with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    (tdir / "drift.json").write_text(json.dumps(dep_drift), encoding="utf-8")
    (tdir / "ps.json").write_text(json.dumps(dep_ps), encoding="utf-8")
    (tdir / "ds.json").write_text(json.dumps(dep_curr_ds), encoding="utf-8")
    (tdir / "pb.json").write_text(json.dumps(dep_pb), encoding="utf-8")
    (tdir / "index.json").write_text(
        json.dumps({
            "references": [
                {"id": "caf-avd-assess", "deprecated": {"since": "2.2.0", "replacedBy": None}},
                {"id": "caf-avd-bcdr", "deprecated": {"since": "2.2.0", "replacedBy": None}},
                {"id": "caf-avd-resolved", "deprecated": {"since": "2.2.0", "replacedBy": None}},
                {"id": "caf-avd-new", "deprecated": {"since": "2.2.0", "replacedBy": None}},
                {"id": "active-ref"},
            ]
        }),
        encoding="utf-8",
    )
    rc_dep = diff_pin_transitions.main([
        "compute",
        "--drift-json", str(tdir / "drift.json"),
        "--pin-status", str(tdir / "ps.json"),
        "--curr-drift-state", str(tdir / "ds.json"),
        "--prior-baseline", str(tdir / "pb.json"),
        "--index", str(tdir / "index.json"),
        "--out-transitions", str(tdir / "tr.json"),
        "--out-report", str(tdir / "rep.md"),
    ])
    tr_cli = json.loads((tdir / "tr.json").read_text(encoding="utf-8"))
    _p1b_expect(
        rc_dep == 0
        and [i["target"] for i in tr_cli["transitions"]["newlyDrifted"]] == ["active-ref"]
        and not tr_cli["transitions"]["standingDrifted"]
        and not tr_cli["transitions"]["transientUnavailable"]
        and not tr_cli["transitions"]["newlyUnavailable"]
        and not tr_cli["transitions"]["resolved"],
        f"CLI --index must filter deprecated refs from transitions, rc={rc_dep}, transitions={tr_cli['transitions']}",
    )

if p1b_errors:
    print("\n".join(p1b_errors))
    print(f"RESULT FAIL ({len(p1b_errors)} errors)")
    sys.exit(1)
print("RESULT PASS (pin check retries, failures, deprecated-ref, dedup, pruning, bounded history, bounded archive, report hygiene, trusted store passed)")
