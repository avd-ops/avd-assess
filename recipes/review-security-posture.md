---
id: review-security-posture
intent: Review AVD security posture, Entra ID, Kerberos, and defensible architecture against pinned SOT
position_files:
  - methods/security.md
  - methods/entra.md
  - security-review.yaml
  - dimensions.yaml
sot_references:
  - ref:zero-trust-avd
  - ref:defender-endpoint-avd
  - ref:avd-sso
  - ref:avd-mfa-conditional-access
  - ref:files-entra-kerberos
  - gap:aof-defensible-architecture
gateway_checks:
  - tests/check_security_review.py
  - tests/check_dimensions.py
exit_criteria:
  - Control evidence strength and operator-owned responsibilities are explicitly separated
  - Identity, Conditional Access, break-glass exclusions, and FSLogix Kerberos checks cite exact SOT claims
---

# Recipe: Review security posture

## Steps

1. Read [methods/security.md](../methods/security.md) and [security-review.yaml](../security-review.yaml) to distinguish platform-verified evidence from operator-owned controls.
2. Check identity, SSO, MFA, Conditional Access, and Azure Files Kerberos controls using [methods/entra.md](../methods/entra.md).
3. Verify attack-surface and defensible-architecture dimensions in [dimensions.yaml](../dimensions.yaml) (`gap:aof-defensible-architecture`).
4. Record accepted risks with explicit owner, expiration, and review cadence in the adopter's private companion vault rather than this public repo.
