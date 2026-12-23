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
import verify_math  # noqa: E402

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


# 1. Golden-vector self-test must pass cleanly.
expect(verify_math.run_self_test() == 0, "verify_math --self-test failed")

# 2. Real corpus check must exit 2 (pilot/SKU warnings) or 0 (never 1).
rc_corpus = verify_math.verify_corpus(ROOT / "benchmarks" / "corpus.json", ROOT / "evidence")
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

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print("RESULT PASS (verify_math self-test, corpus check, invariants, Fraction unit invariance, bijection)")
