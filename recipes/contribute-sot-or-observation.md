---
id: contribute-sot-or-observation
intent: Contribute a pinned SOT reference, empirical observation, or redacted C25 benchmark record
position_files:
  - evidence/README.md
  - contracts/README.md
  - README.md
sot_references:
  - ref:review-checklists-avd
  - obs:estimate-before-deploy
  - gap:decision-readiness
gateway_checks:
  - scripts/check_evidence.py
  - scripts/audit_hygiene.py
  - tests/check_wording.py
  - scripts/check_routing.py
exit_criteria:
  - Zero copied vendor text, zero tenant identifiers, zero banned third-party product names
  - Every reference carries a pin and read date; every observation links pinned public evidence
  - scripts/check_all.py exits 0
---

# Recipe: Contribute a SOT reference or observation

## Steps

1. Verify the source is not already pinned in `index.json` or listed in `gaps/`.
2. Add only a claim ID, pin metadata, read date, and a one-line summary in your own words -- never copy vendor documentation text.
3. For real-run findings that confirm, extend, or disagree with a pinned claim, add an `observations/<id>.yaml` record citing pinned public evidence (`obs:`).
4. For measured benchmark aggregates, follow [evidence/README.md](../evidence/README.md) (`C25` schema, aggregates only, no tenant data).
5. Rebuild generated JSON (`python3 scripts/build_index.py`) and run `python3 scripts/check_all.py` before opening a pull request.
