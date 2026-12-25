#!/usr/bin/env python3
"""Proves the pin check (scripts/check_pins.py) retries a 429, a 5xx or a timeout once, honoring
Retry-After up to its cap, and reports a 404 or a second failure at once. Offline: urlopen and sleep are
replaced.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import io
import json
import sys
import tempfile
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tools")]
import bounded_history
import check_pins
import ingest_pin_status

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
now_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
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
        errors.append(f"load_trusted_pin_status failed on valid record: {lerr}")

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
        errors.append(f"expired pin-status should fail closed, got {exp_err!r}")

    # Future-skewed (>5m) fails closed
    _, skew_err = ingest_pin_status.load_trusted_pin_status(store_dir, c1, sample_index, now_utc=datetime(2026, 12, 22, 5, 50, 0, tzinfo=timezone.utc))
    if not skew_err or "skewed" not in skew_err:
        errors.append(f"future-skewed pin-status should fail closed, got {skew_err!r}")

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
        errors.append(f"tampered store should fail closed, got {tam_err!r}")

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
print("RESULT PASS (pin check retries, failures, deprecated-ref, dedup, pruning, bounded history, bounded archive, report hygiene, trusted store passed)")
