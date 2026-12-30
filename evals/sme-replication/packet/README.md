# SME Scoring Replication Packet

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.

Thank you for helping test whether the public `avd-assess` methodology is clear enough for an independent AVD practitioner to score an estate consistently -- and where our checks disagree with real-world judgment.

## Scope and frozen baseline

- **Frozen release:** `avd-assess` `v5.11.0`
- **Timebox:** 30-45 minutes
- **Azure spend:** `$0` (offline paper exercise)
- **What is in this packet:**
  - `estate-profile.md` -- Factual summary of one synthetic, redacted AVD estate (`est-a1b2c3d4`).
  - `estate-facts.json` -- The same estate in redacted `C11` JSON format (`avd-current-state-facts/v1`).
  - `scoring-sheet.csv` -- 20 checks (4 per pillar) to fill in.

## Ground rules (blinding)

1. Use **only** this packet and the public human-readable docs at the frozen release:
   - `methods/assessment.md` and `methods/scoring.md`
   - Pillar method pages listed in each row's `public_doc_refs` column (`methods/*.md`)
   - `dimensions.yaml` and `baselines.yaml`
2. **Do not** open `method.json`, `reference-key.json`, or `tests/` while scoring. The goal is to test whether the published methodology stands on its own.
3. **Do not** ask the author clarifying questions during scoring. If a rule or edge case is unclear, pick your best reading from the public docs and flag it in `doc_ambiguity` and `notes`. That ambiguity is the main thing we want to find.

## How to fill in `scoring-sheet.csv`

Make a copy of `scoring-sheet.csv` (for example `sme-rater-b.csv`) and fill in the last 4 columns for all 20 rows. Do not edit the first 5 columns.

### 1. `method_verdict` (what the public `avd-assess` docs say)

Choose exactly one value per check, rolling up across all in-scope host pools, storage accounts, and subscriptions in `est-a1b2c3d4` (worst applicable finding drives the check outcome: `gap` > `warn` > `unknown` > `pass`):

- `pass` -- Every applicable resource meets the documented expectation.
- `warn` -- Trade-off or lower-severity gap documented as a warning to review.
- `gap` -- One or more applicable resources fail a structural or target requirement.
- `unknown` -- An in-scope plane or required fact was not collected or is missing (never guess).
- `not-applicable` -- The check's precondition or plane does not apply to this estate (for example, no resource matches the check's scope).

### 2. `practitioner_agreement` (your independent expert judgment)

Setting aside what the docs say, do you personally agree with that verdict for this estate?

- `agree` -- Verdict and severity fit real-world AVD practice.
- `disagree-too-strict` -- Flags a risk you would not treat as that severe (or would accept by default).
- `disagree-too-lenient` -- Misses or understates a risk you would treat more seriously.
- `disagree-wrong-rule` -- The underlying check, threshold, or premise feels wrong for AVD.
- `unsure` -- Insufficient context or genuine judgment call.

### 3. `doc_ambiguity` (clarity of the public docs)

- `none` -- Clear how to score from the public docs and estate packet.
- `minor` -- Had to infer a small detail (edge case, default, or multi-resource rollup).
- `blocking` -- Could not tell what verdict the public docs intended without guessing.

### 4. `notes` (brief plain text)

Short reason for any `doc_ambiguity`, missing fact, or `practitioner_agreement` other than `agree`. Keep notes free of real tenant, customer, or personal identifiers.

## When you are done

Return your completed CSV copy to the study organizer, or open a GitHub issue using the [SME scoring replication template](https://github.com/avd-ops/avd-assess/issues/new?template=sme-replication.yml) to paste or attach your completed `scoring-sheet.csv` (or to volunteer for a future round). The organizer will run `scripts/compare_sme_replication.py` to produce an agreement summary and mismatch table without any model deciding a verdict.
