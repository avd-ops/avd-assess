# Validation Math and Epistemic Guarantees

> Personal project, not for production, as is; not affiliated with the author's employer, Liquidware, ServiceNow or Microsoft.

This note explains in plain English what `avd-assess` checks mathematically and cryptographically, what each check guarantees, and what it explicitly cannot prove. It pairs with the offline citation-integrity specification in `avd-ops/docs/sot-claim-verification-spec.md`.

## Two Verification Layers

| Layer | Mechanism | What It Guarantees | What It Cannot Prove |
|---|---|---|---|
| **1. Deductive and cryptographic** (`tools/verify_sot_claims.py`, `tools/ingest_pin_status.py`, `scripts/http_policy.py`, `scripts/verify_pins_pr.py`, `scripts/check_all.py`) | SHA-256 hash equality; versioned regex grammar (`avd-sot-grammar/v1`); bounded JSON input/output; presence-based `clouds` inheritance; 3-state `C26` equality; canonical binding map; attested rolling `pin-status.json`; cloud-scoped observation discovery; order-independent verdict precedence; verbatim rendering. | Deterministic, reproducible checks for explicitly implemented predicates, conditional on trusted inputs, correct implementation, and pinned contract semantics. | Unrestricted natural-language entailment, citation relevance to a free-form question, or real-world validity if an upstream page changed between weekly sweeps. |
| **2. Empirical validation** (`benchmarks/corpus.json`, `scripts/build_benchmarks.py`, `gaps/gold-standards.md`) | Independent run-level unit of analysis (`experiment.runRecordRef` + `experiment.rawArtifactSha256`, `n >= 5` distinct runs for `replicated`); Welch's `t` + Welch-Satterthwaite degrees of freedom; 2,000-resample bootstrap 95% CI on median difference; Hedges' `g`; Cliff's `delta`; Popperian falsification. | Bounded sampling error across replicated benchmark runs; immediate blocking/demotion of `gold` standing on one evidenced `disagrees` observation. | Unmeasured workloads, untested SKUs/regions, or future platform changes. |

## Layer 1: Deductive and Cryptographic Citation Integrity

Layer 1 checks citations offline with zero verification-model calls, zero Azure API calls, and zero runtime network access:

1. **Bundle integrity (`verify_pins()` / `datapackage.json`):** Every vendored JSON document (`index.json`, `map.json`, `contracts/fact-register.json`, `contracts/cloud-environments.json`, `contracts/c26-bindings.json`) is checked against its pinned SHA-256 digest before use. Any mismatch fails closed to `unsupported: sot-bundle-hash-mismatch`.
2. **Versioned grammar and bounds (`avd-sot-grammar/v1`):** Every citation token must full-string match the versioned grammar for `ref:`, `obs:`, `gap:`, or `c26:`. Invalid tokens are replaced with `<invalid-id>` before logging. Turn inputs are capped at 25 claims, 10 citations per claim, 64 KB input JSON, nesting depth 8, and 32 KB rendered output.
3. **Presence-based `clouds` scope (`scripts/clouds_scope.py`):** Resolution checks key presence, never truthiness (explicit `null` or `[]` fails validation instead of falling back). Reference claims resolve `claim.clouds -> ref.clouds -> ("commercial",)`. Observations inherit their parent claim's resolved clouds and cannot expand beyond them (`obs.clouds <= parent claim clouds`). On sovereign estates (`usgov`), any missing cloud match fails closed to `unchecked: cloud-unverified`.
4. **3-state `C26` semantics and canonical bindings (`contracts/cloud-environments.json`, `contracts/c26-bindings.json`):** Capability flags take `true`, `false`, or `"unknown"`. Unknown never defaults to `false` or `true` (`unchecked: c26-unknown`). Boolean polarity is checked unconditionally in both directions (`unsupported: c26-polarity-mismatch`), and authoritative `ref:<slug>#<claim-id>` bindings come strictly from `contracts/c26-bindings.json` (caller-supplied `ref_id` values are ignored).
5. **Attestation-verified rolling `pin-status.json` (`tools/ingest_pin_status.py`):** Connected ingestion requires `gh >= 2.50` and verifies SLSA build provenance pinned to `avd-ops/avd-assess`, `.github/workflows/pins.yml`, and `refs/heads/main`, enforcing `checkedAtUtc <= 14` days, clock-skew tolerance `<= 5` minutes, monotonic timestamps, and exact coverage of every eligible pinned reference (including usable deprecated references -- deprecation never exempts a reference from freshness scanning). Offline verification reads exclusively from the trusted local store and never accepts arbitrary caller-supplied digests.
6. **Observation discovery, standing, and verdict precedence:** From every resolved parent reference claim (direct and via canonical `C26` bindings), all non-deprecated `disagrees` and `extends` observations matching the estate cloud are auto-attached and rendered verbatim. Uncited `disagrees` observations fail closed (`unsupported: overridden-by-disagrees-obs`). Per-proposition standing prevents unrelated `published` citations from elevating `prior`, `gap:`, or `assumption` claims to `write_precondition` or `blocking`. Verdict precedence is order-independent: `unsupported > unchecked > citation_verified / supported`.
7. **Verbatim rendering:** Free-form `claim` prose is dropped from trusted output. Downstream renderers emit canonical `ref.says`, linked `obs.observed`, `C26` values, validated HTTPS source URLs, and pin fingerprints directly.

### What Layer 1 Does Not Prove

- It does **not** verify that a valid citation actually entails or answers a free-form natural-language question.
- It does **not** detect upstream documentation edits between weekly `pins.yml` sweeps.
- It does **not** approve write operations (`governance` gates and human approval remain separate).

## Layer 2: Empirical Validation (`C25` Corpus)

Layer 2 quantifies benchmark observations in `benchmarks/corpus.json` and enforces epistemic standing in `gold-standards.yaml`:

- **Unit of analysis (independence):** One C25 record with a distinct `experiment.runRecordRef` and a distinct `experiment.rawArtifactSha256`, carrying dispersion statistics (`n` plus `stddev`, `iqr`, `ci95`, or `p25`/`p75`). Repeated slices inside one run do not inflate `n`. Reaching `replicated` maturity requires `n >= 5` distinct runs. `field-validated` is never inferred from public record counts alone.
- **Welch's `t` and Welch-Satterthwaite degrees of freedom:** Compares the means of two groups (for example, baseline vs. candidate configuration) without assuming equal variances or equal sample sizes. The Welch-Satterthwaite formula adjusts the effective degrees of freedom downward when variances differ, reducing false positives in small samples.
- **2,000-resample bootstrap 95% confidence interval on median difference:** Resamples observed run-level medians with replacement 2,000 times to estimate a non-parametric 95% interval for the difference in medians. This avoids assuming normality for skewed latency or logon-duration distributions.
- **Hedges' `g`:** Standardized difference between two group means with a small-sample bias correction (`J`), making effect sizes interpretable when `n` is small.
- **Cliff's `delta`:** Non-parametric probability measure in `[-1, 1]` showing how often a randomly drawn run from one group beats a randomly drawn run from the other, independent of outliers or units.
- **Popperian falsification:** Empirical claims stay falsifiable. In `tests/check_method.py`, a single non-deprecated evidenced `disagrees` observation blocks `gold` standing on that claim until the claim is refined or retired.

## Release Cost-Verification Checklist

Reconfirm before cutting a minor/major release or whenever repository visibility or GitHub pricing changes:

- [ ] Confirm repository visibility (`avd-ops/avd-assess` is public) and eligible free standard GitHub-hosted runner allowance (if private, confirm paid overages are disabled).
- [ ] Confirm GitHub artifact-attestation and Pages entitlement and `gh >= 2.50` for connected `pin-status.json` acquisition.
- [ ] Record measured weekly `pins.yml` duration, unique `(url, pin)` count, bounded historical release-zip bytes transferred (`scripts/bounded_history.py`), and rolling Pages `pin-status/` size (`<= 3 x 512 KB`).
