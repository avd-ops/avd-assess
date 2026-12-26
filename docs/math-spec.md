# Validation Mathematics Specification (Phase 2 / v2)

Status: active Phase 2 reference (2026-12-22; Stage 0 ACM v1.1 terminology alignment 2026-12-26, non-breaking for `avd-benchmark-result/v2` / `v5.x`). Companion to `avd-ops/docs/formal-validation-math-spec.md` and `avd-ops` Decision 0059.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.

## Guarantee and Scope

This specification defines an **internally verifiable**, pure-stdlib, offline mathematical validation contract implemented by `tools/verify_math.py` and verified against `tests/fixtures/math/golden-vectors.json`. When redacted `sandbox`/`lab` `evidence/*.json` run-summary records are packaged inside `datapackage.json` (excluding `source: estate`), readers can independently recompute `benchmarks/corpus.json` summaries and test statistics from those summaries. Raw guest and KQL telemetry remains hash-referenced outside the public bundle, so end-to-end reproduction from raw telemetry is not claimed.

## M1. Distributions, Quantiles, Algebraic Invariants, and Censoring

### M1.1 Quantile Estimators (`quantileMethod`)
- **`exact-hf7` (canonical exact definition, Hyndman-Fan Type 7):** Given sorted finite observations `x[0] <= ... <= x[n-1]` (`n >= 1`) and integer percentile `q_num` in `0..100` (`q = q_num / 100`):
  - `h_num = (n - 1) * q_num`, `k = h_num // 100`, `r = h_num % 100`.
  - **Exact integer short-circuit:** If `r == 0`, return `x[k]` directly without touching `x[k + 1]` (prevents `0 * (+inf) = NaN` when `x[k + 1]` is right-censored).
  - Otherwise (`r > 0`, requiring both `x[k]` and `x[k + 1]` finite): `Q7(q) = x[k] + (r / 100) * (x[k + 1] - x[k])`.
- **`nearest-rank`:** `x[max(0, ceil(q * n) - 1)]`.
- **`kql-tdigest`:** Approximate Log Analytics `percentile()` (t-digest backend). Valid for observational ingestion; must not be golden-verified for exact equality against `exact-hf7`. Under `avd-benchmark-result/v2`, any record using `kql-tdigest` must carry `telemetryIntegrity` (`dailyCapTruncated: false`, `ingestionFlushComplete: true`, `allLogsUsed: false`).

### M1.2 Interquartile Range (IQR)
Under `exact-hf7`, `IQR = Q7(75) - Q7(25)`. Exclusive-median Tukey hinges are removed from `scripts/build_benchmarks.py`.

### M1.3 Algebraic Distribution Invariants
- Monotonicity: `min <= p10 <= p25 <= p50 <= p75 <= p90 <= p95 <= p99 <= max`.
- IQR consistency (when `p25`, `p75`, `iqr` are present under `exact-hf7`): `abs(iqr - (p75 - p25)) <= tau_u`.
- CI ordering: `ci95.low <= ci95.high`.
- Mean containment (when `mean` is present): `min <= mean <= max`.
- Rounding-safe degeneracy (when `min == max` and `stddev` is present):
  - Unrounded raw inputs: `stddev == 0`.
  - Per-unit rounded published inputs: `stddev <= tau_u`.
- Bessel-corrected parity-tight Popoviciu bound (when `n >= 2`, `min`, `max`, `stddev` are present; `R = max - min`):
  - Even `n`: `0 <= s <= (R / 2) * sqrt(n / (n - 1)) + tau_u`.
  - Odd `n`: `0 <= s <= (R / 2) * sqrt((n + 1) / n) + tau_u`.

### M1.4 Tail-Resolution Eligibility
Heuristic `n_min(q) = ceil(1 / (1 - q))`: `p90 >= 10`, `p95 >= 20`, `p99 >= 100`. Samples below `n_min(q)` may be stored descriptively with flag `low-tail-resolution`, and must not support inferential `agrees`/`disagrees` verdicts on quantile `q`.

### M1.5 Exact Integer Right-Censoring
Quantiles are computed over all `n` attempted steps with `m_censored` right-censored timeouts ordered at `+inf`. When `m_censored > 0`, `mean` and `stddev` are omitted. Integer percentile `q_num` is point-identifiable under `exact-hf7` iff:

```text
((n - 1) * q_num + 99) // 100 < n - m_censored
```

Examples:
- `n = 20, m_censored = 1, q_num = 95`: `19 < 19` is `False` (censored; avoids IEEE-754 `0.05 < 1 - 0.95` trap).
- `n = 21, m_censored = 1, q_num = 95`: `19 < 20` is `True` (identifiable; integer short-circuit returns finite `x[19]` without touching `x[20] = +inf`).
- `n = 100, m_censored = 1, q_num = 99`: `99 < 99` is `False` (censored).

## M2. C21 Assessment Scoring, Coverage, and Sensitivity

1. **Two distinct check-level rollups (never conflated):**
   - Worst-subject rollup (`C21` `results[].outcome`): `gap > warn > unknown > pass`; zero subjects -> `unknown`.
   - Host-share rollup (`gaps/sample-check.md`): host exceeds threshold at `>= 5%` sampled hours; pool severity `low` (`> 0%`), `medium` (`>= 5%`), `high` (`>= 20%`).
2. **Pillar / plane score and coverage:** For applicable set `A_p` (excluding `not-applicable`) and assessed set `E_p` (excluding `unknown`):
   - `S_p = sum(w(c) * u(o(c))) / sum(w(c))` when `sum(w(c)) > 0`, else `None`, with `u(pass)=1, u(warn)=warnFactor, u(gap)=0` and `w={high:3, medium:2, low:1}`.
   - `v2` (`avd-assessment/v2`) makes `coverage` nullable (`None` when `|A_p| == 0`, with `assessed: 0`, `score: None`, and exact `notApplicable`).
3. **Spearman rank correlation:** Returns `None` (undefined) whenever either rank vector has zero variance; never returns `1.0`.
4. **Sensitivity sweep:** `tests/check_scoring.py --sensitivity` sweeps multiple deterministic synthetic vectors across weights `[1,2,3]`, `[1,3,9]`, `[1,1,1]`, `warnFactor` `{0.0, 0.25, 0.5, 0.75, 1.0}`, and both WAF pillars and control planes.

## M3. C25 Run-Level Inference and Replication

### M3.1 Unit of Analysis, Strict 1-to-1 Pairing, and Maturity Gates
- One `C25` record equals one independent run. Within-run sample counts (`n`) are autocorrelated and descriptive only.
- Every `experiment.role == "treatment"` record must pair 1-to-1 with a unique `experiment.pairedBaselineId` whose target has `role == "baseline"`, matching `profile.id`, and matching `experiment.factor`.
- **ACM Artifact Review and Badging v1.1 (2020) terminology alignment** (without implying an ACM-awarded badge):
  - **`repeatable`:** same team, same experimental setup (machine-verifiable sufficiency checks plus team/setup consistency; record counts alone cannot prove repeatability).
  - **`reproducible`:** different independent team, **same** experimental setup/artifacts (the BYO `ExternalAttach` path).
  - **`replicated`:** different independent team, **different/independent** experimental setup/implementation.
- **Maintainer PR-attestation boundary:** Independent-team and independent-setup determinations are explicit, non-computable **maintainer PR-attestation gates** (matching `field-validated` in `scripts/check_evidence.py` and `scripts/build_benchmarks.py`) -- never inferred from local-salt SHA-256 hashes inside `tools/verify_math.py`.
- **Stage 0 non-breaking `avd-benchmark-result/v2` (`v5.x`) machine-verifiable sufficiency criteria:** Schema enum expansion (`repeatable`, `reproducible`, `replicated`) is deferred to the coordinated Stage 2.5 MAJOR bump (`avd-benchmark-result/v2 -> /v3`, `avd-assess` `v6.0.0`), preserving `avd-ops/avd-assess` Sigstore OIDC continuity (Decisions 0008 and 0056). Under `v2`, `tools/verify_math.py` verifies the machine-checkable sufficiency floor:
  1. `>= 5` records in the cell,
  2. Distinct `experiment.runRecordRef` for every record,
  3. Distinct `experiment.rawArtifactSha256` for every record,
  4. `>= 3` distinct explicit `experiment.batchId` values (matching `C17` `avd-run-record/v2` `batchId`),
  5. Redacted lifecycle and spend-gate attestation (`experiment.lifecycleAttestation`: `tornDownClean`, `residualMetersZero`, `goBatchApproved`, and `tPlus3Reconciled` all `true`),
  6. Complete integer `n` and statistical dispersion (`stddev`, `iqr`, `ci95`, or `p25`+`p75`) on every distribution, plus passing `telemetryIntegrity` for `kql-tdigest`.

### M3.2 Exact Paired Sign-Flip Permutation (Constant Additive Shift)
For 1-to-1 paired differences `d_i = t_i - b_i` computed with exact `fractions.Fraction(str(v))` arithmetic (unit-invariant, zero PRNG, fails closed for `N > 12`):
- Two-sided exact p-value at shift `delta`: count of all `2^N` sign vectors `s in {-1, +1}^N` with `|sum(s_i * (d_i - delta))| >= |sum(d_i - delta)|`, divided by `2^N`.
- **Assumption disclosure:** Exact for a sharp **constant additive shift** `delta` under randomized assignment within pairs; not exact for the weak null on a heterogeneous population mean difference.
- **Matched inversion CI (`6 <= N <= 12`):** Exact inversion of `p_two_sided(delta) > 0.05` over exact `Fraction` subset-mean breakpoints. At `N <= 5`, returns `None` (`unbounded-insufficient-N`). If the accepted set is non-contiguous, returns the conservative convex hull `[min(delta), max(delta)]` with `contiguous: false`.

### M3.3 N vs. Holm-Bonferroni Attainability Table (`alpha = 0.05`, Two-Sided)

| Paired runs N | p_min (0 ties) | p_min (1 zero tie) | Max Holm m (0 ties) | Max Holm m (1 zero tie) | Median sign-CI coverage (descriptive) | 1-sided 95% pass-rate LB (k=N) | Operational rule |
|---:|---:|---:|---:|---:|---:|---:|---|
| 5 | 0.062500 | 0.125000 | 0 | 0 | 93.75% | 0.5493 | Descriptive only (inversion CI unbounded) |
| 6 | 0.031250 | 0.062500 | 1 | 0 | 96.88% | 0.6070 | Budget primary only (`m = 1`, 0 ties) |
| 7 | 0.015625 | 0.031250 | 3 | 1 | 98.44% | 0.6518 | Default confirmatory floor (`m <= 3` 0 ties; 1 tie `m = 1` only) |
| 8 | 0.007812 | 0.015625 | 6 | 3 | 99.22% | 0.6877 | Tie-resilient multi-endpoint floor (`m <= 3` survives 1 zero tie) |
| 9 | 0.003906 | 0.007812 | 12 | 6 | 99.61% | 0.7169 | Full secondary family eligible |
| 10 | 0.001953 | 0.003906 | 25 | 12 | 99.80% | 0.7411 | Full secondary family eligible |

### M3.4 Clopper-Pearson Pass-Rate Bound and Exploratory Unpaired Welch
- **Threshold claims on per-run tail quantiles:** For `k` passes out of `N` independent runs, exact one-sided 95% lower bound is `0.05 ** (1 / N)` for `k == N`, `0.0` for `k == 0`, and `Beta^-1(0.05; k, N - k + 1)` otherwise.
- **Exploratory unpaired Welch's t (non-primary only):** Welch's `t`, Welch-Satterthwaite `df`, and two-sided `p = I_{df/(df+t^2)}(df/2, 1/2)`. Never substitutes for available 1-to-1 pairing.

## M4. Structured Predicates, Per-Unit Tolerances, and SKU Feasibility
- **Compiled predicates (`predicates.json`, `avd-assess-predicates/v1`):** Generated from structured `predicates:` blocks in `baselines.yaml` and `gold-standards.yaml` by `scripts/build_index.py` and shipped inside the release bundle. Every `C25` `v2` record pins the raw SHA-256 hex digest of the immutable `predicates.json` file bytes in `profile.predicatesSha256`.
- **Three-state evaluation (`agrees | disagrees | insufficient`):** Checks `n >= minN`, `windowHours >= minWindowHoursByTier[tier]`, exact integer right-censoring (M1.5), non-degeneracy where required, and `telemetryIntegrity` for `kql-tdigest`. `gap:` claims cannot carry `agrees` or `disagrees`.
- **Scopes:** `scope: "run"` predicates govern `verdict.claims[]` and `verdict.experienceGate` (`fail > insufficient > warn > pass`). `scope: "group"` predicates evaluate over corpus cells into `benchmarks/corpus.json` `groups[].predicateVerdicts`.
- **Pre-registered endpoints:** Each profile in `benchmarks/profiles.yaml` declares one `primaryEndpoint` and ordered `secondaryEndpoints`. At `N = 6`, only `primaryEndpoint` is eligible for confirmatory testing.
- **Exact counts privacy boundary:** `environment.sampleHostsCount` and `environment.sampleSessionsCount` are permitted only on `source: sandbox | lab`; JSON Schema forbids them on `source: estate`.
- `ms`: `d=1, tau=0.1`
- `iops`, `mib`, `bool`: `d=0, tau=1` (exact for `bool`)
- `s`, `percent`, `ratio`, `users-per-vcpu`, `minutes`: `d=2, tau=0.01`
- Internal test statistics (`score`, `coverage`, `p`, `welchT`, `df`, `clopperPearsonLB`): `d=4, tau=1e-4` (golden vectors verified to `1e-6`).
- Multi-session SKU feasibility warning: emit a non-fatal warning whenever a multi-session record has `environment.vcpu < 4` (`baselines.yaml`).

## M5. Privacy Policy and Ordinal Inter-Rater Agreement
- **Estate privacy policy:** With `N = 5` estates and 7 quasi-identifiers, formal `k >= 3` / `l >= 2` claims are vacuous and non-composable; `source: estate` remains offline-quarantined by policy with banded sizes only.
- **Ordinal IRR (`L0`-`L3`):** Primary metric is ordinal Krippendorff's `alpha` (handles `>= 2` raters and missing ratings); secondary metric for 2 raters is quadratic-weighted Cohen's `kappa_w`. Threshold `0.75` was originally calibrated for nominal `kappa` and requires re-calibration or lower-CI gating before live use.
