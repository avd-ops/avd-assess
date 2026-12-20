---
id: triage-symptom-to-sot
intent: Route an AVD symptom or network issue to primary troubleshooting SOT and empirical observations
position_files:
  - methods/diagnostics.md
  - methods/network.md
  - methods/remote-protocols.md
  - endpoints.yaml
sot_references:
  - ref:troubleshoot-overview
  - ref:troubleshoot-agent
  - ref:troubleshoot-rdp-shortpath
  - ref:troubleshoot-service-connection
  - ref:configure-rdp-shortpath
  - gap:endpoint-map
gateway_checks:
  - tests/check_endpoints.py
  - scripts/check_routing.py
exit_criteria:
  - Symptom is mapped to primary authoritative SOT documentation and relevant obs: records
  - Probe vantage matches endpoints.yaml (browser, device, or session host) before trusting a failure
---

# Recipe: Triage a symptom to its SOT

## Steps

1. Look up the symptom and error code in [methods/diagnostics.md](../methods/diagnostics.md) to identify the right telemetry table and primary SOT page.
2. For connectivity or latency symptoms, check [methods/network.md](../methods/network.md), [methods/remote-protocols.md](../methods/remote-protocols.md), and [endpoints.yaml](../endpoints.yaml) so probe vantage matches what the endpoint actually proves.
3. Check `observations/` for any empirical disagreements or caveats between documented behavior and real runs.
4. Capture any new reproducible disagreement as a candidate observation following [contribute-sot-or-observation.md](contribute-sot-or-observation.md).
