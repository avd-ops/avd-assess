---
id: assess-estate-readiness
intent: Assess an AVD estate from collected facts through scoring and an ordered remediation plan
position_files:
  - methods/collection.md
  - methods/assessment.md
  - methods/scoring.md
  - methods/remediation.md
  - dimensions.yaml
sot_references:
  - ref:review-checklists-avd
  - ref:waf-review-assessment
  - gap:collection-map
  - gap:decision-readiness
gateway_checks:
  - tests/check_method.py
  - tests/check_scoring.py
  - tests/check_dimensions.py
exit_criteria:
  - Every judged finding cites a pinned ref:, obs:, or gap: entry from index.json
  - Missing facts score unknown, never fail
  - Remediation plan maps each item to its target control plane and parameter hint
---

# Recipe: Assess estate readiness

## Steps

1. Start with [methods/collection.md](../methods/collection.md) to confirm which `C15` facts (`contracts/fact-register.json`) are required and their privacy boundary.
2. Evaluate collected `C11` facts against the pinned check rules in `method.json` following [methods/assessment.md](../methods/assessment.md).
3. Roll up outcomes by Well-Architected pillar (primary) and control plane (secondary) per [methods/scoring.md](../methods/scoring.md).
4. Map reviewed `fix` dispositions into an ordered remediation plan (`C24`) using [methods/remediation.md](../methods/remediation.md) and [dimensions.yaml](../dimensions.yaml).
5. Cite the exact `avd-assess` commit SHA and check IDs so the assessment stays reproducible after upstream sources move.
