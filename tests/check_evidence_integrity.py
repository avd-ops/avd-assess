#!/usr/bin/env python3
"""Tests Controls A and B: corpus-wide duplicate/matching-metrics checks, declared vs. verified
provenance honesty, fork-safe provenance verifier (mocked network), and workflow contract.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import json
import re
import subprocess
import sys
import tempfile
import urllib.error
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tools"))

import build_benchmarks  # noqa: E402
import check_evidence  # noqa: E402
import verify_math  # noqa: E402

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


def _has_accusatory_word(text):
    return bool(re.search(r"\b(fraud|fraudulent|fake|fabricated|cheated)\b", text, re.IGNORECASE))


# Load a real evidence record (read-only) for synthetic scratch tests.
real_storage = ROOT / "evidence" / "bm-20261226-storage-fslogix-io-d2asv6.json"
real_autoscale = ROOT / "evidence" / "bm-20261226-control-plane-autoscale-d2asv6.json"
base_storage = json.loads(real_storage.read_text(encoding="utf-8"))
base_autoscale = json.loads(real_autoscale.read_text(encoding="utf-8"))

# --- Control A: corpus-wide duplicate checks and identical-metrics review flags ---
with tempfile.TemporaryDirectory() as tmp:
    t = Path(tmp)

    # Planted 1: copying a real evidence file under a new id with identical runRecordRef + rawArtifactSha256
    copy1 = copy.deepcopy(base_storage)
    copy1["id"] = "bm-20261229-copied-evidence"
    p_copy1 = t / f"{copy1['id']}.json"
    p_copy1.write_text(json.dumps(copy1, indent=2) + "\n", encoding="utf-8")

    # 1a) Single-file CLI invocation must check against baseline evidence/ and fail.
    r_single = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_evidence.py"), str(p_copy1)],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    expect(r_single.returncode == 1, f"Planted 1 single-file check_evidence should fail, got rc={r_single.returncode}")
    expect("duplicate experiment.runRecordRef" in r_single.stdout, f"Planted 1 single should report duplicate runRecordRef: {r_single.stdout!r}")
    expect("duplicate experiment.rawArtifactSha256" in r_single.stdout, f"Planted 1 single should report duplicate rawArtifactSha256: {r_single.stdout!r}")
    expect(not _has_accusatory_word(r_single.stdout), f"Control A output must use neutral wording: {r_single.stdout!r}")

    # 1b) Explicit pair CLI invocation must fail even with empty baseline dir.
    r_pair = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_evidence.py"), "--corpus-dir", "", str(real_storage), str(p_copy1)],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    expect(r_pair.returncode == 1, f"Planted 1 pair check_evidence should fail, got rc={r_pair.returncode}")
    expect("duplicate experiment.runRecordRef" in r_pair.stdout, f"Planted 1 pair should report duplicate runRecordRef: {r_pair.stdout!r}")

    # 1c) verify_math --corpus must fail (exit 1) on copied evidence in a scratch evidence dir.
    ev1 = t / "ev1"
    ev1.mkdir()
    (ev1 / real_storage.name).write_text(real_storage.read_text(encoding="utf-8"), encoding="utf-8")
    (ev1 / p_copy1.name).write_text(p_copy1.read_text(encoding="utf-8"), encoding="utf-8")
    c1 = t / "corpus1.json"
    c1.write_text(build_benchmarks.build_corpus(evidence_dir=ev1), encoding="utf-8")
    r_m1 = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify_math.py"), "--corpus", str(c1), "--evidence", str(ev1), "--predicates", str(ROOT / "predicates.json")],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    expect(r_m1.returncode == 1, f"Planted 1 verify_math should exit 1, got {r_m1.returncode}: {r_m1.stdout!r}")
    expect("duplicate experiment.runRecordRef" in r_m1.stdout, f"Planted 1 verify_math missing duplicate runRecordRef: {r_m1.stdout!r}")
    expect("declared" in r_m1.stdout and "0 verified" in r_m1.stdout, f"verify_math must state declared / 0 verified: {r_m1.stdout!r}")

    # Planted 2: two files in different profiles/groups sharing rawArtifactSha256 (distinct runRecordRef)
    ev2 = t / "ev2"
    ev2.mkdir()
    s_a = copy.deepcopy(base_storage)
    s_a["id"] = "bm-20261229-cross-prof-a"
    s_a["experiment"]["runRecordRef"] = "avd-benchmark@" + ("1" * 40) + "#cross-a"
    s_a["experiment"]["rawArtifactSha256"] = "a" * 64
    s_b = copy.deepcopy(base_autoscale)
    s_b["id"] = "bm-20261229-cross-prof-b"
    s_b["experiment"]["runRecordRef"] = "avd-benchmark@" + ("2" * 40) + "#cross-b"
    s_b["experiment"]["rawArtifactSha256"] = "a" * 64
    pa, pb = ev2 / f"{s_a['id']}.json", ev2 / f"{s_b['id']}.json"
    pa.write_text(json.dumps(s_a), encoding="utf-8")
    pb.write_text(json.dumps(s_b), encoding="utf-8")
    dup_errs2, _ = check_evidence.check_corpus([pa, pb], baseline_dir=None)
    expect(any("rawArtifactSha256" in e for errs in dup_errs2.values() for e in errs), f"Planted 2 check_corpus must fail shared rawArtifactSha256: {dup_errs2}")
    c2 = t / "corpus2.json"
    c2.write_text(build_benchmarks.build_corpus(evidence_dir=ev2), encoding="utf-8")
    r_m2 = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify_math.py"), "--corpus", str(c2), "--evidence", str(ev2), "--predicates", str(ROOT / "predicates.json")],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    expect(r_m2.returncode == 1 and "duplicate experiment.rawArtifactSha256" in r_m2.stdout, f"Planted 2 verify_math must fail shared rawArtifactSha256: rc={r_m2.returncode} out={r_m2.stdout!r}")

    # Planted 3: two files sharing runRecordRef (distinct rawArtifactSha256)
    ev3 = t / "ev3"
    ev3.mkdir()
    r_a = copy.deepcopy(base_storage)
    r_a["id"] = "bm-20261229-dup-ref-a"
    r_a["experiment"]["runRecordRef"] = "avd-benchmark@" + ("3" * 40) + "#shared-ref"
    r_a["experiment"]["rawArtifactSha256"] = "b" * 64
    r_b = copy.deepcopy(base_autoscale)
    r_b["id"] = "bm-20261229-dup-ref-b"
    r_b["experiment"]["runRecordRef"] = "avd-benchmark@" + ("3" * 40) + "#shared-ref"
    r_b["experiment"]["rawArtifactSha256"] = "c" * 64
    pra, prb = ev3 / f"{r_a['id']}.json", ev3 / f"{r_b['id']}.json"
    pra.write_text(json.dumps(r_a), encoding="utf-8")
    prb.write_text(json.dumps(r_b), encoding="utf-8")
    dup_errs3, _ = check_evidence.check_corpus([pra, prb], baseline_dir=None)
    expect(any("runRecordRef" in e for errs in dup_errs3.values() for e in errs), f"Planted 3 check_corpus must fail shared runRecordRef: {dup_errs3}")
    c3 = t / "corpus3.json"
    c3.write_text(build_benchmarks.build_corpus(evidence_dir=ev3), encoding="utf-8")
    r_m3 = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify_math.py"), "--corpus", str(c3), "--evidence", str(ev3), "--predicates", str(ROOT / "predicates.json")],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    expect(r_m3.returncode == 1 and "duplicate experiment.runRecordRef" in r_m3.stdout, f"Planted 3 verify_math must fail shared runRecordRef: rc={r_m3.returncode} out={r_m3.stdout!r}")

    # Planted 4: identical metrics block under DIFFERENT provenance -> PASS + neutral REVIEW flag
    ev4 = t / "ev4"
    ev4.mkdir()
    m_a = copy.deepcopy(base_storage)
    m_a["id"] = "bm-20261229-same-metrics-a"
    m_a["experiment"]["runRecordRef"] = "avd-benchmark@" + ("4" * 40) + "#metrics-a"
    m_a["experiment"]["rawArtifactSha256"] = "4" * 64
    m_b = copy.deepcopy(base_storage)
    m_b["id"] = "bm-20261229-same-metrics-b"
    m_b["experiment"]["runRecordRef"] = "avd-benchmark@" + ("5" * 40) + "#metrics-b"
    m_b["experiment"]["rawArtifactSha256"] = "5" * 64
    pma, pmb = ev4 / f"{m_a['id']}.json", ev4 / f"{m_b['id']}.json"
    pma.write_text(json.dumps(m_a), encoding="utf-8")
    pmb.write_text(json.dumps(m_b), encoding="utf-8")
    r_ce4 = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_evidence.py"), "--corpus-dir", "", str(pma), str(pmb)],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    expect(r_ce4.returncode == 0, f"Planted 4 identical metrics with distinct provenance must pass, got rc={r_ce4.returncode}: {r_ce4.stdout!r}")
    expect("REVIEW " in r_ce4.stdout and "needs review" in r_ce4.stdout, f"Planted 4 check_evidence must emit neutral REVIEW flag: {r_ce4.stdout!r}")
    expect(not _has_accusatory_word(r_ce4.stdout), f"Planted 4 output must use neutral wording: {r_ce4.stdout!r}")
    c4 = t / "corpus4.json"
    c4.write_text(build_benchmarks.build_corpus(evidence_dir=ev4), encoding="utf-8")
    r_m4 = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "verify_math.py"), "--corpus", str(c4), "--evidence", str(ev4), "--predicates", str(ROOT / "predicates.json")],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    expect(r_m4.returncode in (0, 2), f"Planted 4 verify_math must not fail on identical metrics alone, got rc={r_m4.returncode}: {r_m4.stdout!r}")
    expect("REVIEW " in r_m4.stdout and "needs review" in r_m4.stdout, f"Planted 4 verify_math must emit REVIEW flag: {r_m4.stdout!r}")
    expect(len(verify_math.find_duplicate_metrics([m_a, m_b])) == 1, "find_duplicate_metrics should return 1 flag for Planted 4")

    # Near-miss 1: same batchId, same repo@commit, distinct #fragment, distinct hash, slightly different metrics (0.1 ms)
    ev_nm1 = t / "ev_nm1"
    ev_nm1.mkdir()
    nm1_a = copy.deepcopy(base_storage)
    nm1_a["id"] = "bm-20261229-nearmiss-batch-a"
    nm1_a["experiment"]["batchId"] = "b20261229-shared"
    nm1_a["experiment"]["runRecordRef"] = "avd-benchmark@" + ("6" * 40) + "#storage-part1"
    nm1_a["experiment"]["rawArtifactSha256"] = "6" * 64
    nm1_b = copy.deepcopy(base_storage)
    nm1_b["id"] = "bm-20261229-nearmiss-batch-b"
    nm1_b["experiment"]["batchId"] = "b20261229-shared"
    nm1_b["experiment"]["runRecordRef"] = "avd-benchmark@" + ("6" * 40) + "#storage-part2"
    nm1_b["experiment"]["rawArtifactSha256"] = "7" * 64
    nm1_b["metrics"]["readLatencyMs"]["max"] = round(nm1_b["metrics"]["readLatencyMs"]["max"] + 0.1, 2)
    pnm1a, pnm1b = ev_nm1 / f"{nm1_a['id']}.json", ev_nm1 / f"{nm1_b['id']}.json"
    pnm1a.write_text(json.dumps(nm1_a), encoding="utf-8")
    pnm1b.write_text(json.dumps(nm1_b), encoding="utf-8")
    errs_nm1, flags_nm1 = check_evidence.check_corpus([pnm1a, pnm1b], baseline_dir=None)
    expect(not errs_nm1 and not flags_nm1, f"Near-miss 1 should have 0 errors and 0 flags, got errs={errs_nm1} flags={flags_nm1}")

    # Near-miss 2: different batches, close/similar rounded metrics differing by 0.1 ms
    ev_nm2 = t / "ev_nm2"
    ev_nm2.mkdir()
    nm2_a = copy.deepcopy(base_storage)
    nm2_a["id"] = "bm-20261229-nearmiss-diff-a"
    nm2_a["experiment"]["batchId"] = "b20261229-a"
    nm2_a["experiment"]["runRecordRef"] = "avd-benchmark@" + ("8" * 40) + "#run-a"
    nm2_a["experiment"]["rawArtifactSha256"] = "8" * 64
    nm2_b = copy.deepcopy(base_storage)
    nm2_b["id"] = "bm-20261229-nearmiss-diff-b"
    nm2_b["experiment"]["batchId"] = "b20261229-b"
    nm2_b["experiment"]["runRecordRef"] = "avd-benchmark@" + ("9" * 40) + "#run-b"
    nm2_b["experiment"]["rawArtifactSha256"] = "9" * 64
    nm2_b["metrics"]["writeLatencyMs"]["p50"] = round(nm2_b["metrics"]["writeLatencyMs"]["p50"] + 0.1, 2)
    pnm2a, pnm2b = ev_nm2 / f"{nm2_a['id']}.json", ev_nm2 / f"{nm2_b['id']}.json"
    pnm2a.write_text(json.dumps(nm2_a), encoding="utf-8")
    pnm2b.write_text(json.dumps(nm2_b), encoding="utf-8")
    errs_nm2, flags_nm2 = check_evidence.check_corpus([pnm2a, pnm2b], baseline_dir=None)
    expect(not errs_nm2 and not flags_nm2, f"Near-miss 2 should have 0 errors and 0 flags, got errs={errs_nm2} flags={flags_nm2}")

# --- Control B: offline honesty + mocked networked provenance verifier + workflow contract ---
corpus_doc = json.loads(build_benchmarks.build_corpus())
expect(
    all(r.get("provenanceStatus") == "declared" for r in corpus_doc["records"]),
    "corpus.json records must carry provenanceStatus='declared' from offline builder",
)

r_ce_real = subprocess.run(
    [sys.executable, str(ROOT / "scripts" / "check_evidence.py")],
    capture_output=True,
    text=True,
    cwd=ROOT,
)
expect(
    r_ce_real.returncode == 0 and "12 declared, 0 verified" in r_ce_real.stdout,
    f"check_evidence.py on real corpus should report 12 declared, 0 verified: {r_ce_real.stdout!r}",
)
expect("REVIEW " not in r_ce_real.stdout, f"real 12 evidence records should have 0 identical-metrics review flags: {r_ce_real.stdout!r}")

try:
    import verify_evidence_provenance as vep  # noqa: E402
except ImportError as exc:
    errors.append(f"scripts/verify_evidence_provenance.py missing or unimportable: {exc}")
    vep = None

if vep is not None:
    # 1) Allowlisted public repo + HTTP 200 -> verified (public-commit-only)
    def ok_fetch(url, method="HEAD", allowed_classes=("github_pinned",)):
        expect(method == "HEAD" and allowed_classes == ("github_pinned",), f"unexpected fetch args: {method} {allowed_classes}")
        return ""

    res_ok = vep.check_record_provenance(base_storage, "evidence/bm-storage.json", fetcher=ok_fetch)
    expect(res_ok["provenanceStatus"] == "verified", f"expected verified, got {res_ok}")
    expect(res_ok["verificationScope"] == "public-commit-only", f"expected public-commit-only scope, got {res_ok}")
    expect(res_ok["detailStatus"] == "commit_resolved", f"expected commit_resolved, got {res_ok}")

    # 2) Allowlisted public repo + HTTP 404 -> unverified / commit_not_found
    def not_found_fetch(url, method="HEAD", allowed_classes=("github_pinned",)):
        raise urllib.error.HTTPError(url, 404, "Not Found", hdrs=None, fp=None)

    res_404 = vep.check_record_provenance(base_storage, "evidence/bm-storage.json", fetcher=not_found_fetch)
    expect(res_404["provenanceStatus"] == "unverified" and res_404["detailStatus"] == "commit_not_found", f"expected commit_not_found, got {res_404}")

    # 3) Non-allowlisted repo (e.g. legacy runs@...) -> unverified / repo_not_allowlisted, fetcher NOT called
    called = []

    def fail_if_called(url, method="HEAD", allowed_classes=("github_pinned",)):
        called.append(url)
        return ""

    legacy_runs = copy.deepcopy(base_storage)
    legacy_runs["experiment"]["runRecordRef"] = "runs@" + ("a" * 40) + "#run-1"
    res_pol = vep.check_record_provenance(legacy_runs, "evidence/bm-legacy.json", fetcher=fail_if_called)
    expect(not called, f"fetcher must not be called for non-allowlisted repo, called: {called}")
    expect(res_pol["provenanceStatus"] == "unverified" and res_pol["detailStatus"] == "repo_not_allowlisted", f"expected repo_not_allowlisted, got {res_pol}")

    # 4) Network error -> unverified / network_error
    def net_err_fetch(url, method="HEAD", allowed_classes=("github_pinned",)):
        raise urllib.error.URLError("timed out")

    res_net = vep.check_record_provenance(base_storage, "evidence/bm-storage.json", fetcher=net_err_fetch)
    expect(res_net["provenanceStatus"] == "unverified" and res_net["detailStatus"] == "network_error", f"expected network_error, got {res_net}")

    # 5) No runRecordRef (e.g., v1 record) -> declared / no_ref
    v1_doc = {"schema": "avd-assess-evidence/v1", "id": "2026-10-21-sandbox-light-example"}
    res_v1 = vep.check_record_provenance(v1_doc, "evidence/2026-10-21-sandbox-light-example.json", fetcher=fail_if_called)
    expect(res_v1["provenanceStatus"] == "declared" and res_v1["detailStatus"] == "no_ref", f"expected declared/no_ref, got {res_v1}")

    # Report validation & rendering
    report = {
        "schema": vep.REPORT_SCHEMA,
        "baseSha": "0" * 40,
        "headSha": "1" * 40,
        "records": [res_ok, res_404, res_pol, res_net, res_v1],
    }
    val_errs = vep.validate_report(report)
    expect(not val_errs, f"valid provenance report failed validation: {val_errs}")
    md = vep.render_report_md(report)
    expect("public-commit-only" in md and "declared" in md and "unverified" in md, f"report markdown missing required honesty labels: {md!r}")
    expect(not _has_accusatory_word(md), f"report markdown must use neutral wording: {md!r}")

    # Tampered report rejections
    bad_extra = copy.deepcopy(report)
    bad_extra["extra"] = "nope"
    expect(bool(vep.validate_report(bad_extra)), "extra top-level key must be rejected")

    bad_enum = copy.deepcopy(report)
    bad_enum["records"][0]["provenanceStatus"] = "gold"
    expect(bool(vep.validate_report(bad_enum)), "invalid provenanceStatus enum must be rejected")

    bad_nonascii = copy.deepcopy(report)
    bad_nonascii["records"][0]["path"] = "evidence/caf" + chr(233) + ".json"
    expect(bool(vep.validate_report(bad_nonascii)), "non-ASCII path must be rejected")

    bad_bidi = copy.deepcopy(report)
    bad_bidi["records"][0]["recordId"] = "bm-20261229-x\u202e"
    expect(bool(vep.validate_report(bad_bidi)), "bidi control char must be rejected")

    bad_over = copy.deepcopy(report)
    bad_over["records"] = [copy.deepcopy(res_v1) for _ in range(vep.MAX_RECORDS + 1)]
    expect(bool(vep.validate_report(bad_over)), "over-limit records list must be rejected")

    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        rp = t / "bad.json"
        rp.write_text(json.dumps(bad_extra), encoding="utf-8")
        rc_rep = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify_evidence_provenance.py"), "--mode", "report", "--in", str(rp)],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        expect(rc_rep.returncode == 1, f"CLI --mode report must exit 1 on invalid JSON, got {rc_rep.returncode}")

# Workflow contract check for .github/workflows/verify-evidence-provenance.yml
wf_path = ROOT / ".github" / "workflows" / "verify-evidence-provenance.yml"
if not wf_path.exists():
    errors.append(".github/workflows/verify-evidence-provenance.yml missing")
else:
    raw_wf = wf_path.read_text(encoding="utf-8")
    wf = yaml.safe_load(raw_wf) or {}
    expect(wf.get("permissions") == {}, f"workflow top-level permissions must be {{}}, got {wf.get('permissions')!r}")
    on_cfg = wf.get("on") if "on" in wf else wf.get(True, {})
    expect("pull_request_target" not in on_cfg, "workflow must not use pull_request_target")
    jobs = wf.get("jobs") or {}
    expect(set(jobs.keys()) == {"fetch-provenance", "report-provenance"}, f"unexpected workflow jobs: {sorted(jobs.keys())}")
    raw_uses_comment = re.compile(r"uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+")
    for line in raw_wf.splitlines():
        if re.match(r"^\s*-?\s*uses:\s*", line):
            expect(bool(raw_uses_comment.search(line.strip())), f"uses line missing 40-char SHA pin or '# vX.Y.Z': {line}")
    for jname, job in jobs.items():
        expect(job.get("permissions") == {}, f"{jname}: permissions must be {{}}, got {job.get('permissions')!r}")
        expect(isinstance(job.get("timeout-minutes"), int) and job["timeout-minutes"] > 0, f"{jname}: missing timeout-minutes")
        for idx, step in enumerate(job.get("steps") or []):
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                expect((step.get("with") or {}).get("persist-credentials") is False, f"{jname}.steps[{idx}]: persist-credentials must be false")
            run_cmd = step.get("run")
            if isinstance(run_cmd, str):
                expect("${{" not in run_cmd, f"{jname}.steps[{idx}]: run block must not contain '${{{{ ... }}}}'")
    rep_job = jobs.get("report-provenance") or {}
    rep_co = next((s for s in (rep_job.get("steps") or []) if str(s.get("uses", "")).startswith("actions/checkout@")), {})
    expect((rep_co.get("with") or {}).get("ref") == "${{ github.base_ref }}", "report-provenance must check out '${{ github.base_ref }}'")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS (evidence integrity: Control A duplicates/review flags, Control B provenance/workflow)")
