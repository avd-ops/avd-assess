#!/usr/bin/env python3
"""Tests tools/verify_math.py: golden textbook vectors (--self-test), corpus verification
(--corpus), rounding-safe degeneracy, Bessel-Popoviciu, exact integer right-censoring,
unit-invariant Fraction sign-flip, N > 12 fail-closed, and zero-variance Spearman.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import copy
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "scripts"))
import build_benchmarks  # noqa: E402
import check_evidence  # noqa: E402
import verify_math  # noqa: E402

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


# 1. Golden-vector self-test must pass cleanly.
expect(verify_math.run_self_test() == 0, "verify_math --self-test failed")

# 2. Real corpus check must exit 2 (pilot/SKU warnings) or 0 (never 1).
rc_corpus = verify_math.verify_corpus(ROOT / "benchmarks" / "corpus.json", ROOT / "evidence", ROOT / "predicates.json")
expect(rc_corpus in (0, 2), f"verify_math --corpus returned unexpected exit code {rc_corpus}")

# 3. Unit invariance of exact Fraction paired sign-flip (s vs ms).
b_s = [1.0, 1.1, 1.2, 1.3, 1.4, 1.5]
t_s = [1.2, 1.35, 1.4, 1.55, 1.6, 1.75]
b_ms = [v * 1000 for v in b_s]
t_ms = [v * 1000 for v in t_s]
r_s = verify_math.paired_sign_flip_exact(b_s, t_s)
r_ms = verify_math.paired_sign_flip_exact(b_ms, t_ms)
expect(r_s["pValue"] == r_ms["pValue"], f"sign-flip p not unit-invariant: {r_s['pValue']} vs {r_ms['pValue']}")

# 4. N > 12 fails closed with ValueError.
try:
    verify_math.paired_sign_flip_exact([1.0] * 13, [2.0] * 13)
    errors.append("N=13 must fail closed")
except ValueError as exc:
    expect("unsupported-sample-size" in str(exc), f"unexpected error text: {exc}")

# 5. Rounding-safe degeneracy & Bessel-Popoviciu invariants.
expect(not verify_math.check_distribution_invariants({"min": 100, "max": 100, "stddev": 1}, unit="iops", raw=False),
       "rounded iops min==max stddev=1 should pass")
expect(bool(verify_math.check_distribution_invariants({"min": 100, "max": 100, "stddev": 2}, unit="iops", raw=False)),
       "rounded iops min==max stddev=2 should fail")
expect(bool(verify_math.check_distribution_invariants({"min": 100, "max": 100, "stddev": 0.1}, unit="iops", raw=True)),
       "raw min==max stddev=0.1 should fail")
expect(bool(verify_math.check_distribution_invariants({"min": 0, "max": 10, "n": 2, "stddev": 8.0}, unit="ms", raw=False)),
       "stddev > Bessel-Popoviciu bound should fail")
expect(not verify_math.check_distribution_invariants({"min": 0, "max": 10, "n": 2, "stddev": 7.0}, unit="ms", raw=False),
       "valid n=2 sample SD <= 7.07 should pass")
expect(bool(verify_math.check_distribution_invariants({"min": 10, "max": 20, "mean": 25}, unit="ms", raw=False)),
       "mean > max should fail")

# 6. Duplicate pairedBaselineId rejected by verify_corpus.
sample = json.loads((ROOT / "tests" / "fixtures" / "evidence" / "good" / "bm-20261028-multisession-density-e4sv5.json").read_text(encoding="utf-8"))
with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "multisession-density"
    ev.mkdir(parents=True)
    b = copy.deepcopy(sample)
    b["id"] = "bm-20261222-base-0"
    b["experiment"] = {"role": "baseline", "factor": "wdotProfile", "rawArtifactSha256": "a" * 64, "runRecordRef": "r@" + "a" * 40 + "#run-b"}
    (ev / f"{b['id']}.json").write_text(json.dumps(b), encoding="utf-8")
    for idx in range(2):
        t = copy.deepcopy(sample)
        t["id"] = f"bm-20261222-treat-{idx}"
        t["experiment"] = {
            "role": "treatment",
            "pairedBaselineId": b["id"],
            "factor": "wdotProfile",
            "rawArtifactSha256": f"{idx + 1:064x}",
            "runRecordRef": "r@" + "a" * 40 + f"#run-t-{idx}",
        }
        (ev / f"{t['id']}.json").write_text(json.dumps(t), encoding="utf-8")
    cpath = Path(tmp) / "corpus.json"
    cpath.write_text(json.dumps({"groups": [], "pairedComparisons": []}), encoding="utf-8")
    expect(verify_math.verify_corpus(cpath, tmp) == 1, "duplicate pairedBaselineId must fail verify_corpus")

# 7. Phase 2 predicate, lifecycle, integrity, hash-pin, and endpoint tests.
predicates = verify_math.load_predicates(ROOT / "predicates.json")
rtt_gate = next(p for p in predicates if p["id"] == "rtt.p95.gate")
obs_24h = {
    "id": "bm-20261222-obs-24h",
    "tier": "observational",
    "source": "sandbox",
    "profile": {"id": "insights-observational"},
    "environment": {"windowHours": 24},
    "telemetryIntegrity": {"dailyCapTruncated": False, "ingestionFlushComplete": True, "allLogsUsed": False},
    "metrics": {"rttMs": {"n": 30, "quantileMethod": "kql-tdigest", "min": 40, "p95": 80, "max": 120}},
}
expect(verify_math.evaluate_run_predicate(rtt_gate, obs_24h) == "insufficient", "observational windowHours=24 < 168 must be insufficient")
syn_1h = copy.deepcopy(obs_24h)
syn_1h["tier"] = "synthetic"
syn_1h["environment"]["windowHours"] = 1
syn_1h["metrics"]["rttMs"]["quantileMethod"] = "exact-hf7"
expect(verify_math.evaluate_run_predicate(rtt_gate, syn_1h) == "agrees", "synthetic windowHours=1 >= 0.25 with rtt p95=80 should agree")
syn_bad_rtt = copy.deepcopy(syn_1h)
syn_bad_rtt["metrics"]["rttMs"]["p95"] = 999
syn_bad_rtt["metrics"]["rttMs"]["max"] = 999
expect(verify_math.evaluate_run_predicate(rtt_gate, syn_bad_rtt) == "disagrees", "rtt p95=999 must disagree")
expect(verify_math.compute_experience_gate(syn_bad_rtt, predicates) == "fail", "rtt p95=999 must fail experienceGate")

bad_ti = copy.deepcopy(syn_1h)
bad_ti["metrics"]["rttMs"]["quantileMethod"] = "kql-tdigest"
bad_ti["telemetryIntegrity"] = {"dailyCapTruncated": True, "ingestionFlushComplete": True, "allLogsUsed": False}
expect(verify_math.evaluate_run_predicate(rtt_gate, bad_ti) == "insufficient", "truncated kql-tdigest must be insufficient")

with tempfile.TemporaryDirectory() as tmp:
    # Mismatched predicatesSha256 rejected by check_evidence.
    bad_sha = copy.deepcopy(sample)
    bad_sha["profile"]["predicatesSha256"] = "0" * 64
    p_sha = Path(tmp) / f"{bad_sha['id']}.json"
    p_sha.write_text(json.dumps(bad_sha), encoding="utf-8")
    expect(any("predicatesSha256" in e for e in check_evidence.check(p_sha)), "mismatched predicatesSha256 must fail check_evidence")

    # gap: claim with agrees rejected by schema.
    bad_gap = copy.deepcopy(sample)
    bad_gap["verdict"]["claims"].append({"claim": "gap:baseline-profile", "verdict": "agrees"})
    p_gap = Path(tmp) / f"{bad_gap['id']}.json"
    p_gap.write_text(json.dumps(bad_gap), encoding="utf-8")
    expect(bool(check_evidence.check(p_gap)), "gap: claim with verdict agrees must be refused")

    # estate with exact sampleHostsCount rejected by schema.
    bad_est = copy.deepcopy(sample)
    bad_est["source"] = "estate"
    bad_est["consent"] = True
    bad_est["environment"]["sampleHostsBand"] = "3-9"
    bad_est["environment"]["sampleSessionsBand"] = "10-25"
    p_est = Path(tmp) / f"{bad_est['id']}.json"
    p_est.write_text(json.dumps(bad_est), encoding="utf-8")
    expect(bool(check_evidence.check(p_est)), "estate with sampleHostsCount must be refused")

    # Verify rttMs.p95=999 with agrees / pass fails check_evidence.
    bad_verdict = copy.deepcopy(sample)
    bad_verdict["metrics"]["inputDelayMs"]["p95"] = 999
    bad_verdict["metrics"]["inputDelayMs"]["p99"] = 999
    bad_verdict["verdict"]["experienceGate"] = "pass"
    p_v = Path(tmp) / f"{bad_verdict['id']}.json"
    p_v.write_text(json.dumps(bad_verdict), encoding="utf-8")
    expect(any("experienceGate" in e for e in check_evidence.check(p_v)), "contradictory experienceGate=pass must fail check_evidence")

    # Replicated group with clean lifecycle & 3 batchIds evaluates scope=group predicateVerdicts and passes verify_corpus.
    ev = Path(tmp) / "ev" / "multisession-density"
    ev.mkdir(parents=True)
    for i in range(6):
        rec = copy.deepcopy(sample)
        rec["id"] = f"bm-20261222-rep-{i}"
        rec["experiment"]["batchId"] = f"batch-{i % 3}"
        rec["experiment"]["rawArtifactSha256"] = f"{i + 1:064x}"
        rec["experiment"]["runRecordRef"] = "avd-landing-zone@" + ("b" * 40) + f"#run-{i}"
        rec["metrics"]["cpuPct"]["stddev"] = 9.0
        rec["metrics"]["pqlPerCore"]["stddev"] = 0.3
        rec["metrics"]["availableMemoryMiB"]["stddev"] = 1200.0
        rec["metrics"]["memoryPerSessionMiB"]["stddev"] = 120.0
        rec["metrics"]["inputDelayMs"]["stddev"] = 18.0
        (ev / f"{rec['id']}.json").write_text(json.dumps(rec), encoding="utf-8")
    rep_corpus_text = build_benchmarks.build_corpus(evidence_dir=Path(tmp) / "ev")
    rep_corpus = json.loads(rep_corpus_text)
    g0 = rep_corpus["groups"][0]
    expect(g0["maturity"] == "replicated", f"expected replicated group, got {g0['maturity']}")
    expect(any(pv["predicateId"] == "input-delay.host.p95.group-pass" and pv["verdict"] == "agrees" for pv in g0["predicateVerdicts"]),
           f"expected passing scope=group predicateVerdict, got {g0['predicateVerdicts']}")
    cp = Path(tmp) / "rep-corpus.json"
    cp.write_text(rep_corpus_text, encoding="utf-8")
    expect(verify_math.verify_corpus(cp, Path(tmp) / "ev", ROOT / "predicates.json") == 0, "valid replicated corpus must pass verify_corpus exit 0")

    # False lifecycleAttestation keeps group at pilot.
    first_file = ev / "bm-20261222-rep-0.json"
    r0 = json.loads(first_file.read_text(encoding="utf-8"))
    r0["experiment"]["lifecycleAttestation"]["tPlus3Reconciled"] = False
    first_file.write_text(json.dumps(r0), encoding="utf-8")
    lc_corpus = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp) / "ev"))
    expect(lc_corpus["groups"][0]["maturity"] == "pilot", "false lifecycleAttestation must keep group at pilot")

    # Verify N=6 confirmatory testing restricts to primaryEndpoint only.
    ev6 = Path(tmp) / "ev6" / "multisession-density"
    ev6.mkdir(parents=True)
    for i in range(6):
        b = copy.deepcopy(sample)
        b["id"] = f"bm-20261222-b6-{i}"
        b["experiment"] = {
            "role": "baseline", "factor": "wdotProfile", "batchId": f"batch-{i % 3}",
            "lifecycleAttestation": {"tornDownClean": True, "residualMetersZero": True, "goBatchApproved": True, "tPlus3Reconciled": True},
            "rawArtifactSha256": f"{i + 1:064x}", "runRecordRef": "r@" + "a" * 40 + f"#b6-{i}",
        }
        b["metrics"]["inputDelayMs"]["p95"] = 60.0 + i
        b["metrics"]["cpuPct"]["p95"] = 70.0 + i
        for mv in b["metrics"].values():
            if isinstance(mv, dict):
                mv["stddev"] = 5.0
        (ev6 / f"{b['id']}.json").write_text(json.dumps(b), encoding="utf-8")
        t = copy.deepcopy(b)
        t["id"] = f"bm-20261222-t6-{i}"
        t["environment"]["wdotProfile"] = "none"
        t["experiment"]["role"] = "treatment"
        t["experiment"]["pairedBaselineId"] = b["id"]
        t["experiment"]["rawArtifactSha256"] = f"{i + 20:064x}"
        t["experiment"]["runRecordRef"] = "r@" + "a" * 40 + f"#t6-{i}"
        t["metrics"]["inputDelayMs"]["p95"] = 75.0 + i * 1.2
        t["metrics"]["cpuPct"]["p95"] = 82.0 + i * 1.2
        (ev6 / f"{t['id']}.json").write_text(json.dumps(t), encoding="utf-8")
    p6_corpus = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp) / "ev6"))
    pc6 = p6_corpus["pairedComparisons"][0]
    expect(pc6["comparisons"]["inputDelayMs"]["p95"]["confirmatory"] is True, "N=6 must mark primaryEndpoint confirmatory")
    expect(pc6["comparisons"]["cpuPct"]["p95"]["confirmatory"] is False, "N=6 must keep non-primary endpoint non-confirmatory")

# CRLF vs LF normalization in predicates_file_sha256 (Windows core.autocrlf=true parity)
    pred_lf = Path(tmp) / "pred_lf.json"
    pred_crlf = Path(tmp) / "pred_crlf.json"
    lf_bytes = (ROOT / "predicates.json").read_bytes().replace(b"\r\n", b"\n")
    pred_lf.write_bytes(lf_bytes)
    pred_crlf.write_bytes(lf_bytes.replace(b"\n", b"\r\n"))
    expect(
        verify_math.predicates_file_sha256(pred_lf) == verify_math.predicates_file_sha256(pred_crlf),
        "predicates_file_sha256 must match across LF and CRLF checkouts",
    )

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS (verify_math self-test, corpus, invariants, Fraction, bijection, Phase 2 predicates/lifecycle/endpoints)")
