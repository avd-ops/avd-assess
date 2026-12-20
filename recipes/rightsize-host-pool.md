---
id: rightsize-host-pool
intent: Baseline, benchmark, and rightsize host pools using workload profiles and measured evidence
position_files:
  - methods/targets-benchmarks.md
  - methods/baseline-profile.md
  - methods/tune-rightsize.md
  - methods/use-cases.md
  - baselines.yaml
  - gold-standards.yaml
  - benchmarks/profiles.yaml
sot_references:
  - ref:session-host-sizing
  - ref:waf-performance-targets
  - ref:waf-performance-testing
  - gap:baseline-profile
  - gap:gold-standards
gateway_checks:
  - tests/check_baselines.py
  - tests/check_use_cases.py
  - tests/check_benchmarks.py
  - scripts/check_evidence.py
exit_criteria:
  - Sizing decisions distinguish published priors from replicated measured evidence
  - Workload persona and experience targets cite pinned ref: or gold-standards.yaml entries
  - Cost and capacity changes cite measured p90/p95 percentiles rather than configured maxSessionLimit
---

# Recipe: Rightsize a host pool

## Steps

1. Classify each host pool's persona and constraints using [methods/use-cases.md](../methods/use-cases.md) and [use-cases.yaml](../use-cases.yaml).
2. Read the baseline target profile from [methods/baseline-profile.md](../methods/baseline-profile.md), [baselines.yaml](../baselines.yaml), and [gold-standards.yaml](../gold-standards.yaml).
3. Compare measured `C25` / `C27` usage percentiles against the target envelope following [methods/targets-benchmarks.md](../methods/targets-benchmarks.md).
4. Apply the iterative tuning loop in [methods/tune-rightsize.md](../methods/tune-rightsize.md) and verify no reliability or user-experience regression.
