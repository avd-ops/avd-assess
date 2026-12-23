# Gap: design tracks and scoped AVD design analysis

No published Microsoft or community standard defines a unified, zero-LLM Azure Virtual Desktop
(AVD) design methodology that separates per-user licensing from standing Azure overhead, enforces
cross-scope isolation integrity across mixed estates, and prevents exemption gaming. This gap backs
`methods/design-tracks.md`, `tracks.yaml`, `constraints.yaml`, and `avd-ops` ADR 0061 (amending
ADR 0058 / `T4`).

**Searched** (2026-12-22): Microsoft Learn AVD licensing (`ref:avd-licensing#eligible-windows-client-skus`),
Microsoft 365 E3/E5/E7 comparison (`ref:m365-e3-e5-e7-compare#e5-security-compliance-stack`,
`ref:m365-e3-e5-e7-compare#e7-frontier-bundle`), Frontline F-plan differences
(`ref:m365-frontline-plans#f3-no-desktop-apps`), Security Copilot inclusion
(`ref:security-copilot-inclusion#e5-e7-included`), Purview for Agent 365
(`ref:purview-agent-365#agent-365-purview-governance`), local agent discovery
(`ref:agent-365-local-agents#local-agent-discovery-mde-p2`), Intune advanced capabilities
(`ref:intune-advanced-capabilities#intune-suite-separate-addon`), Sentinel billing
(`ref:sentinel-billing#sentinel-separate-azure-meters`), Global Secure Access limitations
(`ref:gsa-known-limitations#no-multi-session`), GPU acceleration (`ref:avd-gpu-acceleration#grid-license-25`,
`ref:avd-gpu-acceleration#density-tradeoff`), AVD on Azure Local (`ref:avd-azure-local#requires-azure-broker-not-standalone`,
`ref:azure-local-disconnected#supported-services-omit-avd`), Azure Government roadmap
(`ref:azure-government-roadmap#avd-ga-gov-and-secret`), Entra Kerberos (`ref:entra-kerberos-overview#cloud-only-supported-workloads`),
and WAF/CAF AVD checklists (`ref:waf-cost-optimization-checklist#CO:08`). Not found: a multi-scope
constraint-first AVD methodology, 4-state N/A taxonomy, `EAR_E5` ratio, or `FOR` ratio.

## What this gap defines (all quantitative cutoffs start as `standing: prior`)

1. **Three observable scopes plus cross-scope edges (ADR 0061):**
   - `est-*` (tenant/identity): derived `subscribedSkus`, identity lane, population-scoped `EAR_E5`.
   - `sub-*` (landing zone/subscription): `infraPosture`, derived networking, `isolationClass`,
     per-landing-zone `FOR`.
   - `hp-*` (host pool): compute/GPU class (`vmSkuMixed`), `availabilityClass`, `legacyAuthRequired`.
   - `isolationEdges` (`cross-scope`): detects `cleanroom` scopes sharing peering, storage, gallery,
     Log Analytics, Private DNS, CA exclusions, or subscriptions with lower-isolation scopes.
   - `Q1`-`Q4` remain derived scope labels/presets only (`tracks.yaml`), never rule keys; mixed
     tenants report `mixed` plus scope distributions.
2. **Flat deterministic constraint rule table (`constraints.yaml`):**
   - Replaces hardcoded track rules with arity 1-3 rules separating rule `class` (`infeasible`,
     `ineligible`, `tension`) from evaluator `outcome` (`blocked`, `conditional`, `unresolved`,
     `allowed`), CI-linted with positive, negative, and empty-facts fixtures (`tests/check_constraints.py`).
   - `Q3` Cost-Risk Inversion is demoted from hard `gap` to an attestable `tension`; `infeasible`
     and `ineligible` rules require `waivable: false` and at least one pinned `ref:` claim.
3. **Anti-gaming semantics (4-state N/A, coverage floors, waivers, `trackFingerprint`):**
   - `not-applicable-structural` (observed; may shrink denominator), `not-applicable-declared`
     (attested bucket; does not shrink denominator), `satisfied-by-alternate` (verified compensating
     control), and `waived` (closed-enum, expiring 30/90/180/365 days, local salted `evidenceHash`).
   - Unobserved controls remain `unresolved` (reducing coverage, never inflating `EAR_E5`).
   - `trackFingerprint` (SHA-256 of resolved scope vectors plus active waivers) flags track-shift drift.
4. **Shared Non-Negotiable Floor and priors (`standing: prior`):**
   - UX (`ref:avd-prerequisites#rtt-under-150`), identity/host hardening
     (`ref:avd-security-guide#shared-responsibility`, `gap:aof-defensible-architecture`), FinOps
     hygiene (`gap:finops-scope`), and human-gated operations apply across all scopes.
   - `EAR_E5 >= 80%` (`standing: prior`, population-weighted, minimum denominator floor) and
     `FOR <= 5%` (`standing: prior`, calibrated 2026-12-22 from 15% via
     `obs:for-scale-curve-calibration`, paired with `$1/$2/$10` idle floors and component checks).

## Calibration and retirement

All quantitative cutoffs (`FOR <= 5%`, `EAR_E5 >= 80%`, idle dollar floors, coverage floors) remain
`standing: prior`. Offline 6-band `centralus` calibration (`obs:for-scale-curve-calibration`,
2026-12-22) tightened `FOR` from 15% to 5% and confirmed `EAR_E5 >= 80%` across weighting schemes.
Real-estate scope samples, settled C17 ledgers, and paired `avd-benchmark` C25 A/B UX/GPU trials
(`gap:workload-benchmark`) remain pending. Retire this gap if Microsoft publishes an equivalent
multi-scope AVD design and trade-off standard.
