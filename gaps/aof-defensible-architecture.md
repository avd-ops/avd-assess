# Gap: defensible AVD architecture against agentic offensive frameworks (AOFs)

**Searched (2026-12-20):** the AVD security guide (`ref:avd-security-guide`), the Zero Trust AVD walk-through (`ref:zero-trust-avd`), the review checklist's security items (`ref:review-checklists-avd`), the Microsoft cloud security benchmark AVD baseline (`ref:mcsb-avd-baseline`), Layered Attack Surface Reduction (`ref:lasr`), and Ismael Valenzuela's December 2026 Time-Based Security AOF analysis ([Think Red. Act Blue.](https://www.thinkredactblue.com/blog/defending-against-agentic-offensive-frameworks), reference only). **Not found:** an AVD-specific operational baseline combining intra-subnet east-west isolation, burst-aware capped-SIEM paging, near-zero-cost canary deception with explicit scanner exclusion, and pre-authorized deterministic non-LLM single-host containment with 15-minute auto-revert and post-containment token revocation.

**What we write.**

1. **Pre-authorized deterministic L1 single-host containment:**
   - Strictly non-LLM Azure Automation runbook triggered by correlated dual signals from distinct source categories matching the same canonical ARM VM ID within a bounded correlation window.
   - Isolated via session-host drain (`allowNewSession = false`), `avd-scaling-exclude=true`, and a quarantine NSG blocking `Internet`, `VirtualNetwork`, and the Azure Instance Metadata Service (IMDS) endpoint, capped at one host and guarded by an availability floor, safe-off kill switch, and 15-minute auto-revert.
   - Auto-revert restores the validated prior NSG while keeping `allowNewSession = false` until an operator completes L3 re-admission steps (Entra session revocation, registration-token rotation, and VM re-image).
2. **Burst-aware capped-SIEM resilience:**
   - Document burst-induced daily cap exhaustion (`0.05 GB/day` `lab` caps) as a trade-off, keep cold-lake Blob exports independent of the Log Analytics cap, define an unexpected `_LogOperation` `OverQuota` spike predicate for optional wake-up paging, and track subnet flow-log coverage for gateway/sensor visibility.
3. **Session-host east-west isolation and outbound egress restriction (`ref:lasr#starting-points`):**
   - Deny intra-subnet east-west traffic between pooled session hosts by default, and offer opt-in default-deny outbound NSG service-tag allowlisting in standalone spokes (explicitly noting residual HTTPS exposure to `AzureCloud`/`Storage` tags without firewall FQDN filtering).
   - Measure session-host managed-identity least privilege using the pinned `managedIdentityBroadRbac` scope (Owner, Contributor, User Access Administrator, Role Based Access Control Administrator, any subscription- or management-group-scoped assignment, or data-plane secret/storage/VM write roles; zero-RBAC DCR/DCE monitoring identities excluded).
4. **Near-zero-cost canary deception with scanner exclusion:**
   - Progress across three opt-in AVD-native tiers: an RBAC-only Honey Key Vault (`avd-security-canary=true`) and optional empty Honey Host Pool watched by `$0` control-plane Activity Log Alerts (noting data-plane `AuditEvent` export is opt-in and separately metered), opt-in in-session decoy lures with OS-policy scan exclusions and narrow NTFS SACL/XPath telemetry emitting canonical VM resource IDs, and an optional isolated zero-peered Ghost Trap session-host fixture with born-quarantined networking, hard auto-seal TTL, and no LLM access to raw trap contents.
   - Exclude canary-tagged resources from automated data-plane posture sweeps so scheduled scanners never trigger recurring false alarms.
