# Gap: design tracks (Near-Zero vs. E5 two-axis AVD methodology)

No published Microsoft or community standard defines a two-axis Azure Virtual Desktop (AVD)
design methodology that separates per-user Microsoft 365 licensing from standing Azure platform
overhead, or sets quantitative cutoffs for unused E5 entitlements ("shelfware") and standing
overhead ratios. This gap backs `methods/design-tracks.md`, `tracks.yaml`, and Program 02 (`T4`)
in `avd-ops` (ADR 0058).

**Searched** (2026-12-22): Microsoft Learn AVD licensing (`ref:avd-licensing#eligible-windows-client-skus`),
Microsoft 365 E3/E5/E7 comparison (`ref:m365-e3-e5-e7-compare#e5-security-compliance-stack`,
`ref:m365-e3-e5-e7-compare#e7-frontier-bundle`), Frontline F-plan differences
(`ref:m365-frontline-plans#f3-no-desktop-apps`), Security Copilot inclusion
(`ref:security-copilot-inclusion#e5-e7-included`), Purview for Agent 365
(`ref:purview-agent-365#agent-365-purview-governance`), local agent discovery
(`ref:agent-365-local-agents#local-agent-discovery-mde-p2`), Intune advanced capabilities
(`ref:intune-advanced-capabilities#intune-suite-separate-addon`), Sentinel billing
(`ref:sentinel-billing#sentinel-separate-azure-meters`), Global Secure Access limitations
(`ref:gsa-known-limitations#no-multi-session`), and WAF/CAF AVD checklists
(`ref:waf-cost-optimization-checklist#CO:08`). Not found: a two-axis license-vs-infra assessment
model, a shelfware activation ratio (`EAR_E5`), or a standing overhead ratio (`FOR`).

## What this gap defines (all quantitative cutoffs start as `standing: prior`)

1. **Two orthogonal axes:**
   - `licenseTier`: `floor` (AVD-eligible minimum: F3, Business Premium, E3, Windows Enterprise E3
     or VDA, RDS CAL with Software Assurance; F1 flagged ineligible), `e5` (primary enterprise
     anchor), or optional additive `e7` Frontier rung.
   - `infraPosture`: `near-zero` (consumption-first minimalism targeting near-$0 idle standing
     overhead) or `enterprise` (full standing Azure platform: hub/firewall, Private Link, full
     Sentinel, paid Defender for Cloud plans, ANF or multi-region DR).
2. **Four quadrants (3 valid + 1 default anti-pattern):**
   - `q1-pure-near-zero` (`floor` + `near-zero`): Canonical Pole A.
   - `q2-e5-near-zero` (`e5`/`e7` + `near-zero`): License-Rich, Infra-Lean enterprise pattern.
   - `q3-cost-risk-inversion` (`floor` + `enterprise`): Default anti-pattern (`gap` unless an
     explicit regulatory or network-isolation override applies).
   - `q4-full-enterprise-e5` (`e5`/`e7` + `enterprise`): Canonical Pole B.
3. **Shared Non-Negotiable Floor:** Mandatory across Q1-Q4 covering UX (`ref:avd-prerequisites#rtt-under-150`),
   identity and host hardening (`ref:avd-security-guide#shared-responsibility`, `gap:aof-defensible-architecture`),
   FinOps hygiene (`gap:finops-scope`), and human-gated operations.
4. **Opinionated metrics (`standing: prior`):**
   - `EAR_E5` (`>= 80%` prior): fraction of applicable E5 (or additive E7) AVD controls active,
     excluding controls marked `not-applicable` because the operator declared a genuine third-party
     substitute (`intake.thirdPartySubstitutes`). Inactive applicable controls score `gap`.
   - `FOR` (dual bound): idle absolute-dollar floors (`<= $1/mo` SIEM, `<= $2/mo` paging,
     `<= $10/mo` JIT recovery cold floor) plus active steady-state ratio (`<= 5%` prior, calibrated
     2026-12-22 from 15% via `obs:for-scale-curve-calibration`, paired with mandatory
     component-level standing-meter checks above ~200 users).
5. **Five deterministic claim-validated traps (`gap`):**
   - `f1-ineligible`: Microsoft 365 F1 on Windows 10/11 Enterprise multi-session without VDA,
     Windows Enterprise E3, or RDS CAL with SA.
   - `f3-desktop-apps`: Microsoft 365 F3 paired with deployed M365 desktop client apps.
   - `e5-sentinel-grant-misuse`: ingesting eligible M365 security/Entra tables into Log Analytics
     without Sentinel enabled, or accidental Data Lake attachment.
   - `e7-gsa-multisession`: assigning the Windows Global Secure Access client to pooled
     multi-session AVD hosts (`ref:gsa-known-limitations#no-multi-session`).
   - `q3-cost-risk-inversion`: `floor` licensing paired with `enterprise` standing Azure
     infrastructure under `complianceProfile: standard`.

## Calibration and retirement

All starting cutoffs (`FOR <= 5%`, `EAR_E5 >= 80%`, and idle dollar floors) remain
`standing: prior`. Offline 6-band `centralus` calibration (`obs:for-scale-curve-calibration`,
2026-12-22) tightened `FOR` from 15% to 5%, identified a ~59-user Q3 crossover versus the
$21/u/mo E5-E3 commercial list delta, and confirmed `EAR_E5 >= 80%` across unweighted, severity,
and risk weighting schemes; settled C17 ledgers and paired `avd-benchmark` C25 A/B UX/density tax
trials (`gap:workload-benchmark`) remain pending. Changes occur only through reviewed pull
requests citing logged observations. Retire this gap if Microsoft publishes an equivalent two-axis
AVD design standard.
