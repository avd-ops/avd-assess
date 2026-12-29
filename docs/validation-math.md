# Validation Math and Epistemic Guarantees

> Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.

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

## Evidence Integrity and Provenance Controls

These deterministic controls reduce accidental duplication, unverified provenance claims, and skipped human review. All outputs use neutral terminology (`duplicate`, `declared`, `unverified`, `needs review`) and never assign intent or delegate verdicts to a model.

| Control | Mechanism | What It Proves | What It Cannot Prove |
|---|---|---|---|
| **A. Corpus-wide duplicate and matching-metrics check** (`scripts/check_evidence.py`, `tools/verify_math.py`) | Checks every validated submission against the full corpus (regardless of CLI args or `replicated` maturity) for reused `experiment.runRecordRef`, `experiment.rawArtifactSha256`, or `experiment.pairedBaselineId` (blocking error). Flags identical canonical `metrics` blocks under different provenance as non-blocking `REVIEW` output. | No two records in the checked corpus reuse the same declared run reference, raw artifact hash, or paired baseline. Exact metric repeats under distinct provenance are surfaced for human review. | Cannot detect slightly altered metrics, rounded collisions explained by independent runs, or distinct hashes generated from non-independent runs. |
| **B. Declared vs. verified provenance** (`scripts/build_benchmarks.py`, `scripts/verify_evidence_provenance.py`, `.github/workflows/verify-evidence-provenance.yml`) | Offline tools (`check_evidence.py`, `build_benchmarks.py`, `verify_math.py`) always label provenance as `declared` (never `verified`) and set `records[].provenanceStatus: "declared"` in `benchmarks/corpus.json`. The fork-safe two-job PR workflow runs `HEAD` checks via `scripts/http_policy.py` against allowlisted public `avd-ops` repositories (`verified` with scope `public-commit-only`, or `unverified`). | Separates offline format checks (`declared`) from live public commit resolution (`verified`, `public-commit-only`). Unlisted repos, 404 commits, and network errors surface as `unverified` for human review. | Cannot verify the `#fragment` run record inside a commit, confirm `rawArtifactSha256` matches raw telemetry bytes, or resolve private/non-allowlisted repositories. |
| **C. Human evidence review checklist** (`scripts/evidence_issue.py`) | Appends a 5-item unchecked human-only checklist, `Provenance status: declared`, and any neutral `REVIEW` flags to every generated evidence PR body. | Ensures reviewers see explicit verification items (raw artifact hash, run reference, placeholder/generated values ruled out, duplicates/matching metrics explained, conflicts of interest). | Does not automate checking those items; a person completes the checklist before merge, and no model ticks items or decides a verdict. |

### Deferred Proposals (Not Shipped)

- **Require verified provenance for `replicated` maturity:** Deferred because tightening `replicated` eligibility changes the meaning of a published contract (`docs/distribution-spec.md` section 6 `BREAKING`). Candidate for the coordinated `avd-benchmark-result/v3` / `v6.0.0` bump (ADR 0059 Stage 2.5), paired with an offline-verifiable attested provenance snapshot so deterministic offline recomputation stays intact.
- **Advisory LLM citation-support review:** Proposal only, never CI-gating. Requires measuring precision and false-positive rate on a human-labeled sample before any offline advisory use.
- **Raw-data digit and PRNG fingerprinting:** Out of scope for `avd-assess`, which stores rounded summaries from small run counts. Belongs in `avd-benchmark` where raw sample series exist.

## Release Cost-Verification Checklist

Reconfirm before cutting a minor/major release or whenever repository visibility or GitHub pricing changes:

- [ ] Confirm repository visibility (`avd-ops/avd-assess` is public) and eligible free standard GitHub-hosted runner allowance (if private, confirm paid overages are disabled).
- [ ] Confirm GitHub artifact-attestation and Pages entitlement and `gh >= 2.50` for connected `pin-status.json` acquisition.
- [ ] Record measured weekly `pins.yml` duration, unique `(url, pin)` count, bounded historical release-zip bytes transferred (`scripts/bounded_history.py`), and rolling Pages `pin-status/` size (`<= 3 x 512 KB`).
