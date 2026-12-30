# SME Scoring Replication Pilot (`evals/sme-replication/`)

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.

This directory holds a self-contained, zero-Azure-spend pilot bundle for testing whether an independent Azure Virtual Desktop (AVD) practitioner reaches the same `C21` assessment outcomes and agrees with the verdicts using only the public `avd-assess` methodology at a frozen release.

It directly probes **circularity** (`thesis.md` section 9) -- the risk that a methodology built and scored by one author only agrees with itself -- while full deploy-and-teardown replication (`H1.4`) remains parked.

> A model never decides a verdict. The comparison script reports exact agreement, ordinal Krippendorff's alpha, pillar score deltas, and mismatch rows for human review only.

## Directory layout

- `packet/` -- The **only** directory handed to an outside SME rater (zero spoilers, no `method.json` rule predicates, no expected outcomes).
  - `packet/README.md` -- 1-page SME instructions and column definitions (30-45 minute timebox).
  - `packet/estate-profile.md` -- Human-readable description of synthetic estate `est-a1b2c3d4`.
  - `packet/estate-facts.json` -- Schema-valid `avd-current-state-facts/v1` (`C11`) snapshot matching `estate-profile.md`.
  - `packet/scoring-sheet.csv` -- Blank 20-check template (4 checks per Well-Architected pillar).
- `reference-key.json` -- **Maintainer-only** deterministic reference key derived from `method.json` at the frozen release (`v5.11.0`). Do **not** share this file with SME raters before they submit `scoring-sheet.csv`.

## Study workflow

1. **Freeze a release tag.** Record the exact `avd-assess` tag and commit used (baseline: `v5.11.0`). Do not edit `packet/` mid-study.
2. **Score blindly first (maintainer).** Copy `packet/scoring-sheet.csv` to a working path outside `packet/`, fill it out from the public docs without opening `reference-key.json`, and timestamp or commit your blind sheet before inviting the SME.
3. **Share only `packet/`.** Zip or link `evals/sme-replication/packet/` to one independent AVD practitioner. Ask them not to open `method.json`, `reference-key.json`, or `tests/check_sme_replication.py`, and not to ask clarifying questions during scoring (log ambiguities in `doc_ambiguity` and `notes` instead).
4. **Compare independently.** Once both sheets are returned, run:

```bash
python3 scripts/compare_sme_replication.py \
  --rater-a <maintainer-blind.csv> \
  --rater-b <sme-completed.csv> \
  --reference evals/sme-replication/reference-key.json
```

Add `--format json` or `--out <path>` to save structured output.

## Interpreting mismatches

Every mismatch row should be classified manually into one of three buckets during debrief:

- **Doc ambiguity** -- Public method text did not explain the rule or edge case clearly enough to reproduce the verdict.
- **Missing fact** -- `estate-profile.md` / `estate-facts.json` omitted context a practitioner needs to judge the control.
- **Expert disagreement** -- Both sides read the same docs and facts, and the SME disagrees with the check, threshold, or severity (valuable construct-validity signal).

## Validation

CI runs `python3 tests/check_sme_replication.py` (wired into `scripts/check_all.py`) to verify:

- `packet/estate-facts.json` conforms to `contracts/schemas/current-state-facts.schema.json`.
- `packet/` contains no spoiler files and `packet/scoring-sheet.csv` remains blank with valid check IDs, exact metadata, and existing public doc links.
- Evaluating `method.json` rules over `packet/estate-facts.json` matches `reference-key.json` exactly across all 20 checks (covering all 5 `C21` outcomes: `pass`, `warn`, `gap`, `unknown`, `not-applicable`).
- `scripts/compare_sme_replication.py` computes exact agreement, ordinal Krippendorff's alpha, pillar deltas, and strict input validation.
