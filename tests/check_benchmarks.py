#!/usr/bin/env python3
"""Tests scripts/build_benchmarks.py: empty honest corpus baseline, distinct runRecordRef
replication gate, run-level Welch's t (with df), bootstrap CI, Hedges' g, and Cliff's delta.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import copy
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_benchmarks  # noqa: E402

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


corpus = json.loads(build_benchmarks.build_corpus())
expect(corpus["schema"] == "avd-benchmark-corpus/v1", "schema must be avd-benchmark-corpus/v1")
expect(len(corpus["profiles"]) == 7, f"expected 7 profiles, got {len(corpus['profiles'])}")
expect(len(corpus["records"]) >= 1, f"expected at least 1 real record with valid provenance, got {len(corpus['records'])}")
expect(all(r.get("experiment", {}).get("runRecordRef") and r.get("experiment", {}).get("rawArtifactSha256") for r in corpus["records"]), "every real corpus record must carry runRecordRef and rawArtifactSha256")
expect(all(p["maturity"] == "untested" for p in corpus["profiles"] if p.get("recordCount", 0) == 0), "profiles with 0 records should remain untested")
expect(all(p["maturity"] == "pilot" for p in corpus["profiles"] if 0 < p.get("recordCount", 0) < 5), "profiles with <5 distinct runRecordRefs must stay pilot")

sample = json.loads((ROOT / "tests" / "fixtures" / "evidence" / "good" / "bm-20261028-multisession-density-e4sv5.json").read_text(encoding="utf-8"))
for m in sample["metrics"].values():
    if isinstance(m, dict):
        m["n"] = 120
        m["stddev"] = 4.0

with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "multisession-density"
    ev.mkdir(parents=True)

    # 1) Five files sharing ONE runRecordRef must NOT become replicated.
    for i in range(5):
        dup = copy.deepcopy(sample)
        dup["id"] = f"bm-20261209-dup-run-{i}"
        dup["experiment"]["runRecordRef"] = "avd-landing-zone@" + ("a" * 40) + "#run-same"
        dup["experiment"]["rawArtifactSha256"] = f"{i:064x}"
        (ev / f"{dup['id']}.json").write_text(json.dumps(dup), encoding="utf-8")
    dup_corpus = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp)))
    expect(dup_corpus["groups"][0]["maturity"] == "pilot", "duplicate runRecordRef must stay pilot")

# 1b) Five files sharing ONE rawArtifactSha256 (sliced single run) or >= 5 estate records must NOT become replicated / field-validated.
with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "multisession-density"
    ev.mkdir(parents=True)
    for i in range(5):
        s_hash = copy.deepcopy(sample)
        s_hash["id"] = f"bm-20261209-dup-hash-{i}"
        s_hash["source"] = "estate"
        s_hash["consent"] = True
        s_hash["experiment"]["runRecordRef"] = "avd-landing-zone@" + ("a" * 40) + f"#run-slice-{i}"
        s_hash["experiment"]["rawArtifactSha256"] = "d" * 64
        (ev / f"{s_hash['id']}.json").write_text(json.dumps(s_hash), encoding="utf-8")
    dup_hash_corpus = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp)))
    expect(dup_hash_corpus["groups"][0]["maturity"] == "pilot", "duplicate rawArtifactSha256 and estate records without clearance must stay pilot")

# 2) Five distinct runRecordRefs per arm -> replicated + run-level Welch t, df, bootstrap CI, Hedges g, Cliff's delta.
with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "multisession-density"
    ev.mkdir(parents=True)

    base_ids = []
    for i in range(5):
        b = copy.deepcopy(sample)
        b["id"] = f"bm-20261209-base-{i}"
        b["experiment"] = {
            "role": "baseline",
            "factor": "wdotProfile",
            "rawArtifactSha256": f"{i:064x}",
            "runRecordRef": "avd-landing-zone@" + ("a" * 40) + f"#run-b-{i}",
        }
        b["metrics"]["cpuPct"]["p95"] = 76.0 + i * 0.5
        b["metrics"]["cpuPct"]["p50"] = 56.0 + i * 0.5
        base_ids.append(b["id"])
        (ev / f"{b['id']}.json").write_text(json.dumps(b), encoding="utf-8")

    for i in range(5):
        t = copy.deepcopy(sample)
        t["id"] = f"bm-20261209-treat-{i}"
        t["environment"]["wdotProfile"] = "none"
        t["experiment"] = {
            "role": "treatment",
            "pairedBaselineId": base_ids[i],
            "factor": "wdotProfile",
            "rawArtifactSha256": f"{i + 10:064x}",
            "runRecordRef": "avd-landing-zone@" + ("a" * 40) + f"#run-t-{i}",
        }
        t["metrics"]["cpuPct"]["p95"] = 88.0 + i * 0.6
        t["metrics"]["cpuPct"]["p50"] = 67.0 + i * 0.6
        (ev / f"{t['id']}.json").write_text(json.dumps(t), encoding="utf-8")

    syn = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp)))
    expect(len(syn["groups"]) == 2, f"expected 2 groups, got {len(syn['groups'])}")
    expect(all(g["maturity"] == "replicated" and g["distinctRunCount"] == 5 for g in syn["groups"]), "5 distinct runRecordRefs should reach replicated")
    expect(len(syn["pairedComparisons"]) == 1, f"expected 1 arm-level comparison, got {len(syn['pairedComparisons'])}")
    pc = syn["pairedComparisons"][0]
    expect(pc["statisticalStatus"] == "replicated-comparison", f"got {pc['statisticalStatus']}")
    cpu_p95 = pc["comparisons"]["cpuPct"]["p95"]
    expect("welchZ" not in cpu_p95, "welchZ must not be present")
    for req in ("welchT", "df", "bootstrapDiffCi95", "hedgesG", "cliffsDelta"):
        expect(req in cpu_p95, f"missing run-level stat {req}")
    expect(cpu_p95["df"] <= 8.0 and cpu_p95["welchT"] > 0, f"unexpected t/df: {cpu_p95}")
    expect(cpu_p95["cliffsDelta"] == 1.0, f"expected complete separation Cliff's delta=1.0, got {cpu_p95['cliffsDelta']}")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print(f"RESULT PASS (corpus: {len(corpus['records'])} records, {len(corpus['groups'])} groups, run-level tests passed)")
