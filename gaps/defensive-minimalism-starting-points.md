# Gap: defensive-minimalism starting points and high-leverage AVD attack surface reductions

**Searched (2026-12-17):** the AVD security guide (`ref:avd-security-guide`), the Zero Trust AVD walk-through (`ref:zero-trust-avd`), the review checklist's security items (`ref:review-checklists-avd`), the Microsoft cloud security benchmark AVD baseline (`ref:mcsb-avd-baseline`), and Layered Attack Surface Reduction (`ref:lasr`). **Not found:** an AVD-specific starting-point attack-surface-reduction method combining baseline compliance checks with pre-hardening elimination, isolation, choke-point, substitution, and time-limiting questions.

**What we write.**

1. **Complementary review lens (`ref:lasr#working-draft`):** Baseline frameworks check whether deployed surfaces match published hardening settings. Defensive minimalism (`ref:lasr#layered-model`) asks upstream which surfaces can be removed, isolated, forced through a choke point, substituted with a narrower capability, or limited in lifetime before autonomous offensive agents probe every remaining seam.
2. **Three AVD threat starting points (`ref:lasr#starting-points`):**
   - **Compromised end-user AVD session:** Evaluates execution controls on session hosts, host OS surface, FSLogix profile and data share isolation, in-session knowledge exposure, session-host managed identity and Instance Metadata Service (IMDS) reachability, and outbound egress choke points.
   - **Anonymous internet user or stolen user credentials:** Evaluates phishing-resistant authentication (FIDO2), Conditional Access and device binding, AVD Private Link surface reduction, and RemoteApp or browser-only substitution instead of full desktops where roles need limited applications.
   - **Compromised CI/CD runner or operations agent:** Evaluates SHA-pinned supply chain and SBOM verification, read-only collection boundaries, zero-write knowledge/intelligence separation, human-approved remediation gates, and short-lived federated credentials.
3. **Four high-leverage AVD attack-surface gaps surfaced by this lens:**
   - **Execution control and workload substitution:** Enforcing App Control for Business (WDAC) or AppLocker, removing unneeded script interpreters, and substituting RemoteApp or browser-only endpoints for full desktops when a role only needs specific applications.
   - **Session-host egress choke point:** Routing session-host outbound internet traffic through a controlled firewall or egress gateway rather than unrestricted default outbound access, while keeping required AVD service-tag bypass routes intact.
   - **Session-host Managed Identity and IMDS minimization:** Ensuring session-host VMs carry no overly broad Azure RBAC managed identities reachable via IMDS from an interactive user session.
   - **In-session Knowledge and Data compartmentalization:** Enforcing per-user FSLogix share ACLs, keeping backups off session-host-reachable shares, separating administrative identities from user desktop sessions, and scoping internal documentation and share access to least privilege.
