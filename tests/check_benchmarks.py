#!/usr/bin/env python3
"""Tests scripts/build_benchmarks.py: corpus baseline, distinct runRecordRef and explicit batchId
replication gate, strict 1-to-1 pairing, exact Fraction paired sign-flip permutation, and inversion CI.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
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

# 2) Six distinct 1-to-1 pairs across >= 3 explicit batchIds -> replicated + exact sign-flip + inversion CI.
with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "multisession-density"
    ev.mkdir(parents=True)

    base_ids = []
    clean_lc = {"tornDownClean": True, "residualMetersZero": True, "goBatchApproved": True, "tPlus3Reconciled": True}
    for i in range(6):
        b = copy.deepcopy(sample)
        b["id"] = f"bm-20261209-base-{i}"
        b["experiment"] = {
            "role": "baseline",
            "factor": "wdotProfile",
            "batchId": f"batch-{i % 3}",
            "lifecycleAttestation": clean_lc,
            "rawArtifactSha256": f"{i:064x}",
            "runRecordRef": "avd-landing-zone@" + ("a" * 40) + f"#run-b-{i}",
        }
        b["metrics"]["cpuPct"]["p95"] = 76.0 + i * 0.5
        b["metrics"]["cpuPct"]["p50"] = 56.0 + i * 0.5
        base_ids.append(b["id"])
        (ev / f"{b['id']}.json").write_text(json.dumps(b), encoding="utf-8")

    for i in range(6):
        t = copy.deepcopy(sample)
        t["id"] = f"bm-20261209-treat-{i}"
        t["environment"]["wdotProfile"] = "none"
        t["experiment"] = {
            "role": "treatment",
            "pairedBaselineId": base_ids[i],
            "factor": "wdotProfile",
            "batchId": f"batch-{i % 3}",
            "lifecycleAttestation": clean_lc,
            "rawArtifactSha256": f"{i + 10:064x}",
            "runRecordRef": "avd-landing-zone@" + ("a" * 40) + f"#run-t-{i}",
        }
        t["metrics"]["cpuPct"]["p95"] = 88.0 + i * 0.6
        t["metrics"]["cpuPct"]["p50"] = 67.0 + i * 0.6
        (ev / f"{t['id']}.json").write_text(json.dumps(t), encoding="utf-8")

    syn = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp)))
    expect(len(syn["groups"]) == 2, f"expected 2 groups, got {len(syn['groups'])}")
    expect(all(g["maturity"] == "replicated" and g["distinctRunCount"] == 6 for g in syn["groups"]), "6 distinct runs across 3 batchIds should reach replicated")
    expect(len(syn["pairedComparisons"]) == 1, f"expected 1 arm-level comparison, got {len(syn['pairedComparisons'])}")
    pc = syn["pairedComparisons"][0]
    expect(pc["statisticalStatus"] == "replicated-comparison", f"got {pc['statisticalStatus']}")
    expect(pc["pairCount"] == 6 and pc["distinctBatchCount"] == 3, f"unexpected pair/batch counts: {pc}")
    cpu_p95 = pc["comparisons"]["cpuPct"]["p95"]
    expect("welchZ" not in cpu_p95 and "bootstrapDiffCi95" not in cpu_p95, "legacy unpaired/bootstrap keys must not be present")
    for req in ("pairCount", "signFlipP", "meanDiff", "medianDiff", "zeroTies", "inversionCi95", "ciContiguous"):
        expect(req in cpu_p95, f"missing paired stat {req}")
    expect(cpu_p95["signFlipP"] == 0.03125, f"expected exact N=6 p=0.03125, got {cpu_p95['signFlipP']}")
    expect(cpu_p95["inversionCi95"] is not None, "expected finite inversion CI at N=6")

# 3) Six distinct runs WITHOUT explicit batchIds stay pilot (no fake prefix parsing).
with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "multisession-density"
    ev.mkdir(parents=True)
    for i in range(6):
        nb = copy.deepcopy(sample)
        nb["id"] = f"bm-20261209-nobatch-{i}"
        nb["experiment"] = {
            "role": "baseline",
            "factor": "wdotProfile",
            "rawArtifactSha256": f"{i + 20:064x}",
            "runRecordRef": "avd-landing-zone@" + ("a" * 40) + f"#run-nb-{i}",
        }
        (ev / f"{nb['id']}.json").write_text(json.dumps(nb), encoding="utf-8")
    nb_corpus = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp)))
    expect(nb_corpus["groups"][0]["maturity"] == "pilot", "runs without >= 3 explicit batchIds must stay pilot")

# 4) Duplicate pairedBaselineId produces invalid-pairing status.
with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "multisession-density"
    ev.mkdir(parents=True)
    b = copy.deepcopy(sample)
    b["id"] = "bm-20261209-one-base"
    b["experiment"] = {"role": "baseline", "factor": "wdotProfile", "rawArtifactSha256": "e" * 64, "runRecordRef": "r@" + "a" * 40 + "#run-ob"}
    (ev / f"{b['id']}.json").write_text(json.dumps(b), encoding="utf-8")
    for i in range(2):
        t = copy.deepcopy(sample)
        t["id"] = f"bm-20261209-dup-t-{i}"
        t["experiment"] = {"role": "treatment", "pairedBaselineId": b["id"], "factor": "wdotProfile", "rawArtifactSha256": f"{i + 30:064x}", "runRecordRef": "r@" + "a" * 40 + f"#run-dt-{i}"}
        (ev / f"{t['id']}.json").write_text(json.dumps(t), encoding="utf-8")
    inv = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp)))
    expect(any(p["statisticalStatus"] == "invalid-pairing" for p in inv["pairedComparisons"]), "duplicate pairedBaselineId must report invalid-pairing")

# 5) storage-fslogix-io separates cleanly by profileStorageSku in real corpus and synthetic tests.
fslogix_groups = [g for g in corpus["groups"] if g["profileId"] == "storage-fslogix-io"]
fslogix_skus = {g.get("profileStorageSku") for g in fslogix_groups}
expect(
    fslogix_skus == {"none", "Premium_LRS", "PremiumV2_LRS", "StandardV2_LRS"},
    f"expected storage-fslogix-io groups for none/Premium_LRS/PremiumV2_LRS/StandardV2_LRS, got {sorted(map(str, fslogix_skus))}",
)
expect(len(fslogix_groups) == 4, f"expected 4 storage-fslogix-io groups in real corpus, got {len(fslogix_groups)}")

with tempfile.TemporaryDirectory() as tmp:
    ev = Path(tmp) / "storage-fslogix-io"
    ev.mkdir(parents=True)
    for idx, psku in enumerate(("PremiumV2_LRS", "StandardV2_LRS")):
        rec = copy.deepcopy(sample)
        rec["id"] = f"bm-20261226-sku-split-{idx}"
        rec["profile"]["id"] = "storage-fslogix-io"
        rec["environment"]["profileStorageSku"] = psku
        rec["experiment"] = {
            "role": "baseline",
            "rawArtifactSha256": f"{idx + 40:064x}",
            "runRecordRef": "avd-benchmark@" + ("a" * 40) + f"#run-sku-{idx}",
        }
        (ev / f"{rec['id']}.json").write_text(json.dumps(rec), encoding="utf-8")
    sku_corpus = json.loads(build_benchmarks.build_corpus(evidence_dir=Path(tmp)))
    expect(len(sku_corpus["groups"]) == 2, f"expected 2 distinct groups differing only by profileStorageSku, got {len(sku_corpus['groups'])}")
    expect(
        {g.get("profileStorageSku") for g in sku_corpus["groups"]} == {"PremiumV2_LRS", "StandardV2_LRS"},
        "synthetic storage-fslogix-io groups must preserve distinct profileStorageSku values",
    )

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print(f"RESULT PASS (corpus: {len(corpus['records'])} records, {len(corpus['groups'])} groups, run-level tests passed)")
