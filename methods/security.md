# Security method

How to judge an estate's security against what Microsoft publishes for AVD. It is the [assessment](assessment.md) method applied to the security pillar, with the extra sources security needs. avd-current-state implements it; the findings go in the same report (avd-second-brain contract C21). Nothing here is a security audit or a compliance attestation.

## Method

1. **Scope to the customer's half** of the shared responsibility table: identity, session host OS, deployment configuration, network controls and app security (`ref:avd-security-guide#shared-responsibility`, `gap:security-scope`).
2. **Start from Microsoft's lists:** the review checklist's security items (`ref:review-checklists-avd#G02.03`, the G items and the rest) and the AVD security guide (`ref:avd-security-guide`), read in the Zero Trust order of identity, endpoints, storage, network, hosts, governance and monitoring (`ref:zero-trust-avd#seven-steps`).
3. **Settle the trust boundary first:** who shares a host decides between pooled, personal and a separate tenant, and it comes from the operator, not telemetry (`ref:avd-security-guide#trust-boundary`, `gap:intake`).
4. **Judge what the control plane shows** with Reader only: Trusted launch with Secure Boot and vTPM (`ref:review-checklists-avd#G02.03`, `obs:trusted-launch-by-default`), device redirection from the host pool's RDP properties (`ref:rdp-properties#redirection-properties`, `obs:redirection-kept-for-usability`, `obs:usgov-itar-redirection-default`), private endpoints and SMB encryption on the profile share including sovereign Private DNS zones and Entra Kerberos in Azure Government (`ref:review-checklists-avd#F01.10`, `ref:azure-government-private-link#usgov-private-dns-zones`, `ref:entra-kerberos-usgov#usgov-kerberos-endpoints`, `obs:smb-channel-aes128-gcm-needed`), diagnostic and audit logging (`ref:review-checklists-avd#G03.05`), Defender for Cloud plans (`ref:review-checklists-avd#G03.04`), and Azure Government region and cryptographic baselines (`ref:azure-government-avd#usgov-regions`, `ref:azure-government-avd#fips-tls-baseline`, `ref:power-platform-usgov#usgov-bap-dataverse-endpoints`).
5. **Read Defender for Cloud's own results** for session hosts where its plan is on, such as a missing EDR or vulnerability findings, and cite them rather than recompute them (`ref:defender-compute-recommendations#vm-recommendations`, `gap:security-scope`). The agents themselves (antivirus, EDR, coexistence, exclusions, network clients on hosts, their cost) are the endpoint protection pillar's rows, `agents.*` in dimensions.yaml (`gap:security-agents-scope`).
6. **Judge the host OS against a reviewed baseline profile,** Microsoft's baseline for the release minus recorded departures, never against every setting (`ref:windows-security-baselines#baselines-published`, `ref:intune-security-baselines#baselines-in-intune`, `gap:host-baseline-profile`).
7. **Leave inside-the-host and directory items `unknown`** until something reads them: local administrators, app control, screen capture protection and watermarking, Conditional Access and MFA (`ref:review-checklists-avd#G03.03`, `ref:screen-capture-protection#host-policy`, `ref:watermarking#needs-capture-protection`, `ref:review-checklists-avd#G04.01`, `gap:security-scope`).
8. **Treat a deliberate trade-off as `warn` with its reason,** and a setting nobody chose as `gap`, upgrading device redirection to `gap` when the estate's compliance profile is `itar-cui`; a model never decides which (`obs:redirection-kept-for-usability`, `obs:usgov-itar-redirection-default`, `gap:scoring`).
9. **Tag each finding twice:** the checklist item and pillar for the score, and the security benchmark control for a security reader (`ref:mcsb-avd-baseline#ES-1`, `gap:security-scope`).
10. **Repeat on a cadence** and compare with the last run, as for every other pillar (`ref:waf-review-assessment#milestones`).
11. **Walk high-leverage attack surface reduction from attacker starting points:** apply a defensive-minimalism lens (`ref:lasr#layered-model`, `ref:lasr#starting-points`) alongside baseline checks to evaluate a compromised user session, stolen credentials or internet access, and a compromised CI or operations agent (`gap:defensive-minimalism-starting-points`), treating the working draft as a complementary review prompt rather than a fixed score (`ref:lasr#working-draft`).
12. **Apply Time-Based Security (`P > D + R`) against automated probing:** pair preventive east-west isolation and egress restriction with burst-aware capped-SIEM visibility, opt-in decoy canaries excluded from automated data-plane sweeps, and pre-authorized deterministic non-LLM single-host containment with 15-minute auto-revert and L3 token-revocation re-admission (`ref:lasr#starting-points`, `gap:aof-defensible-architecture`).
13. **Align application-plane, identity-plane, and Tier 0 recovery controls with agentic intrusion containment guidance:** enforce least-privilege service principals with zero Tenant Root Key Vault assignments and a 90-minute deactivation window, maintain two FIDO2 break-glass accounts and active-attack Conditional Access escalation (high-risk user block, Device Code Flow block, Graph utility block by application ID), audit control-plane persistence (Automation local auth, Bastion, Storage keys, Arc hybrid nodes, Billing Scope and Tenant Root RBAC), isolate Tier 0 cloud resource groups from session hosts with immutable Recovery Services vault backups, and rebuild hybrid identity sync connectors from net-new installations only (`gap:aof-defensible-architecture`).

## Where security lives in the family

Security isn't a separate project. Each foundation repo holds its usual slice, and the upper layers build on them; dependencies point down only, and avd-landing-zone and avd-current-state keep working with nothing above them.

- **avd-assess** (this page): what it should be, and why.
- **avd-current-state**: what is there now. It collects the security facts and runs these checks from a pinned copy of this method.
- **avd-landing-zone**: how it's built. Its defaults should pass these checks, its readiness checks catch drift, and it owns the host baseline profile it builds.
- **avd-second-brain**: why it is the way it is over the estate's life, including accepted risks.
- **avd-swarm**: how it's operated, with any fix a plan a person approves.

The table and the reasons are in `gap:security-scope`.

## Reviewing a deployment

A security reviewer asked to approve deploying AVD with these repos needs a different view: not how to judge an estate, but what the tools themselves do, with which rights, and what proves it. That is the security review map, [security-review.yaml](../security-review.yaml) (`security-review.json`, contract C20, `avd-assess-security-review/v1`). Each claim says in one line what a repo does, links the file at a pinned commit, and carries how strong its evidence is: `run` (a real run showed it), `guarded` (a CI check fails if it breaks), `built` (in the code only) or `designed` (written down only). It also lists what the operator still owns, the reviewer's questions, a short summary per repo of what it can touch, and the gaps found. It cross-links this method and the pillars rather than restating them, and avd-ops.dev renders it.

## Not yet known

- Four security checks run (method.json version 2); the items that still need a fact, a join or a host-side read are listed in `gap:checklist-mapping`.
- No host-side collector reads baseline drift, local administrators or app control yet (`gap:host-baseline-profile`).
- Whether our outcomes agree with Defender for Cloud's for the same estate hasn't been tested (`ref:defender-compute-recommendations#vm-recommendations`).
- Execution control (WDAC/AppLocker and RemoteApp substitution), mandatory session-host egress choke points, session-host managed-identity/IMDS scoping, and in-session knowledge/data compartmentalization have no automated control-plane or host-side checks yet (`gap:defensive-minimalism-starting-points`).
