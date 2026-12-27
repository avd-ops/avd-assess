# Foundation contracts

This folder is the authority for the formats the foundation repos exchange: avd-assess (the standards), [avd-current-state](https://github.com/avd-ops/avd-current-state) (the signal engine) and [avd-landing-zone](https://github.com/avd-ops/avd-landing-zone) (the deployment engine). They work the same with or without the layers above them: [avd-second-brain](https://github.com/avd-ops/avd-second-brain) and [avd-swarm](https://github.com/avd-ops/avd-swarm) read these formats and may add guidance, but nothing here requires them (owner, 2026-10-20). The brain's decision 0021 records the move; until then these files were vendored from the brain's `contracts/`, and the bytes didn't change when they moved.

| Contract | Files | Produced by | Read by |
|---|---|---|---|
| C11 `avd-current-state-facts/v1` | `schemas/current-state-facts.schema.json` | avd-current-state | the brain (import), the assess method, avd-swarm (`buddy/app/assess/`, `buddy/app/status/`, Zone A read-only) |
| C15 `avd-fact-register/v1` | `fact-register.json`, `schemas/fact-register.schema.json` | here | every repo that cites a fact, avd-swarm (`buddy/app/assess/`, Zone A read-only) |
| C17 `avd-run-record/v2`, `avd-run-cost/v1` | `schemas/run-record.schema.json`, `schemas/run-journal.schema.json`, `schemas/run-cost.schema.json`, `run-use-cases.json`, `examples/run-record/` | avd-landing-zone, then the other use cases | the operator, the run report |
| C19 `avd-intake/v1`, `avd-intake/v2` | `schemas/intake.schema.json`, `schemas/intake-v2.schema.json`, `examples/assess/intake-v2.example.json` | the operator's answers, `tools/interrogate.py`, avd-current-state (`site/interrogate/`) | avd-current-state, migration-factory, avd-ops (`scripts/interrogation/compile_deploy_config.py` -> `deploy-config/v1`), the brain (never raw `intake.json` into `estate_rag`), avd-swarm (`buddy/app/assess/`, Zone A read-only) |
| `avd-design-philosophy/v1` | `schemas/design-philosophy.schema.json`, `examples/assess/design-philosophy.example.json` | estate operator, `T4` starter presets | `tools/interrogate.py`, avd-ops (`scripts/interrogation/compile_deploy_config.py`), avd-current-state |
| `avd-interrogation-bundle/v1`, `avd-interrogation-bundle/v2` | `schemas/interrogation-bundle.schema.json`, `schemas/interrogation-bundle-v2.schema.json` | `tools/interrogate.py`, avd-current-state (`site/interrogate/`) | `tools/interrogate.py` (`build_intake_from_bundle`), avd-current-state (`AvdInterrogation.psm1`) |
| C20 `avd-assess-index/v1`, `avd-assess-method/v1`, `avd-assess-map/v1`, `avd-assess-predicates/v1`, `avd-assess-endpoints/v1`, `avd-assess-security-review/v1`, `avd-assess-routing/v1` | `schemas/assess-index.schema.json`, `schemas/assess-method.schema.json`, `schemas/assess-map.schema.json`, `schemas/assess-predicates.schema.json`, `schemas/assess-endpoints.schema.json`, `schemas/assess-security-review.schema.json`, `schemas/assess-routing.schema.json`, `examples/assess/routing.example.json` | here (`index.json`, `method.json`, `map.json`, `predicates.json`, `endpoints.json`, `security-review.json`, `routing.json` compiled from `routing.yaml`) | avd-current-state, the brain; the map by the standards library; predicates by `verify_math.py` and `check_evidence.py`; the endpoint map by avd-current-state's endpoint check and avd-linecheck; the security review map by the avd-ops security page; routing by `avd-ops.dev/standards/` and local query tools; avd-swarm (`buddy/app/assess/`, Zone A read-only) |
| C21 `avd-assessment/v2` | `schemas/assessment.schema.json` | avd-current-state | the operator, the brain, avd-swarm (`buddy/app/assess/`, `buddy/app/status/`, Zone A read-only) |
| C22 `avd-check-catalog/v1` | `schemas/check-catalog.schema.json`, `examples/checks/` | avd-current-state (`checks/catalog.json`) | avd-current-state's validator and drift check, avd-landing-zone (vendored with the checks module) |
| C23 `avd-assessment-review/v1` | `schemas/assessment-review.schema.json` | avd-current-state's assessment portal | the plan (C24), the brain (optional import), avd-swarm (`buddy/app/assess/`, Zone A read-only) |
| C24 `avd-remediation-plan/v1` | `schemas/remediation-plan.schema.json` | avd-current-state's assessment portal | the operator, the landing zone (later), the brain, and avd-swarm (optional import; `buddy/app/assess/` Zone A read-only) |
| C25 `avd-benchmark-result/v2` | `schemas/benchmark-result.schema.json`, `examples/assess/benchmark-result.example.json` | avd-benchmark (Tier 1 synthetic), avd-current-state (Tier 2 observational) | here (`evidence/`), the benchmark explorer portal, the standards library, the brain, avd-swarm (`buddy/app/status/`, Zone A read-only) |
| C26 `avd-cloud-environments/v1` | `cloud-environments.json`, `schemas/cloud-environments.schema.json` | here | avd-current-state, avd-linecheck, avd-landing-zone, the 5 plane repos, the brain |
| C27 `avd-measured-usage/v1` | `schemas/measured-usage.schema.json`, `examples/assess/measured-usage.example.json` | avd-current-state (`Export-AvdInsightsUsage.ps1`), external telemetry producers | the assessment and sizing methods, the brain |
| C28 `avd-source-inventory/v1` | `schemas/source-inventory.schema.json`, `examples/assess/source-inventory.example.json` | read-only source inventory exporters (expanded additively with cloud, managed/brokered AVD, Windows 365, physical, and multi-cloud platforms) | the assessment and migration-readiness methods, the brain |
| C29 `avd-wave-plan/v1` | `schemas/wave-plan.schema.json`, `examples/assess/wave-plan.example.json` | `migration-factory` (`avdmf/core/waves.py`; `tools/compile_wave_plan.py` is a non-authoritative reference oracle & fixture generator) | the operator, the brain |
| C30 `avd-verify-report/v1` | `schemas/verify-report.schema.json`, `examples/assess/verify-report.example.json` | post-wave parity evaluators | the operator, the brain |
| `avd-assess-migration-scenarios/v1` | `schemas/migration-scenarios.schema.json`, `examples/assess/migration-scenarios.example.json` | here (`migration-scenarios.yaml`, compiled into `map.json` under `migrationScenarios`) | assessment, migration planning, `migration-factory`, the brain |
| C31 `avd-networking-outputs/v1` | `schemas/networking-outputs.schema.json`, `examples/assess/networking-outputs.example.json` | avd-networking (or compatible hub IaC) | avd-azure, avd-landing-zone, avd-current-state |
| C32 `avd-gcp-outputs/v1` | `schemas/gcp-outputs.schema.json`, `examples/assess/gcp-outputs.example.json` | avd-gcp (GCP Hybrid session-host plane) | avd-azure, avd-landing-zone, avd-current-state |
| C33 `avd-security-outputs/v1` | `schemas/security-outputs.schema.json`, `examples/assess/security-outputs.example.json` | avd-landing-zone (`planes/security/`) | avd-current-state |
| C34 `avd-security-posture/v1` | `schemas/security-posture.schema.json`, `examples/assess/security-posture.example.json` | avd-landing-zone (`planes/security/`), avd-current-state | avd-assess, avd-current-state |
| C35 `avd-fitness-outcome/v1` | `schemas/fitness-outcome.schema.json`, `examples/assess/fitness-outcome.example.json` | avd-remediate, avd-swarm (Digital Twin pre-flight) | avd-second-brain, avd-swarm, avd-servicenow |
| C36 `avd-estate-index/v1`, `avd-estate-index-response/v1`, `avd-estate-card/v1`, `avd-estate-views/v1` | `estate-views.json`, `schemas/estate-index.schema.json`, `schemas/estate-index-response.schema.json`, `schemas/estate-card.schema.json`, `schemas/estate-views.schema.json`, `examples/estate-rag/`, `../tools/c36_validators.py`, `../evals/estate-rag-golden.json` | avd-second-brain local index engine (fed by C11, C21, C25, C35, vault C18/RAID, pinned C20 bundle) | avd-swarm, interactive MCP agents; optional fail-open narrative enrichment in avd-current-state and avd-benchmark |
| C37 `avd-caf-binding/v1` | `schemas/caf-binding.schema.json`, `examples/assess/caf-binding-org.example.json`, `examples/assess/caf-binding-stamp.example.json` | operator / organization CAF standard (local-only; never export) | `avd-ops` (`compile_deploy_config.py`, `site/deploy/`), `avd-current-state` (local-only required tag key check; never export into C11/C21/C36) |
| `federalavd-handoff/v1` | `schemas/federalavd-handoff.schema.json`, `examples/assess/federalavd-handoff-local.example.json`, `examples/assess/federalavd-handoff-public.example.json` | avd-ops `site/deploy/` paste-back stepper and AVD Workbench `deploy-blueprint/v1` | `avd-landing-zone/planes/`, `avd-current-state`, non-production `avd-benchmark` `ExternalAttach`, `avd-swarm` |

The release manifest, `datapackage.json` with profile `avd-assess-bundle/v1` (`schemas/assess-bundle.schema.json`), is how all of the above ship together; it carries no contract number and is never committed ([distribution spec](../docs/distribution-spec.md)).

Contract numbers stay as the brain assigned them. The brain keeps the formats only the upper layers use (C8 to C10, C12, C13, C16, C18) and C14, the target state, which the landing zone reads when one is given.

## How other repos use these files

Each consumer carries byte-identical copies with a `PINS.json` naming `https://github.com/avd-ops/avd-assess`, a commit here, and a SHA-256 per file, and a test that checks the hashes. Nothing fetches these files at run time. A repo still pinned to an older brain commit keeps working; it switches its `source` to this repo at its next pin bump.

`python3 tests/check_contracts.py` checks that every schema is valid JSON Schema 2020-12, every example passes its schema, and the fact register follows its rules (unique IDs, tier prefixes, known decisions, no proposed fact as evidence, every built fact's path present in its contract's schema).

## Changing a contract

Changes start here, then go to the producers and readers, then to the brain and avd-swarm, which vendor these files like everyone else.

These rules keep the foundation working with or without the upper layers: upstream use is supported, never required, and upstream input is guidance that fails open.

1. **Upstream data goes in optional extension points, never in required fields.** A schema validates with its `extensions` absent. Run records already work this way (`extensions.<useCase>`); the other contracts gain an optional `extensions` object, keyed by namespace, the next time each one changes.
2. **Readers ignore what they don't know.** A foundation reader skips unknown extension keys and optional fields, and accepts a newer minor version. A major version it can't read counts as no guidance, not as an error.
3. **Upstream input is advice.** Absent: the foundation runs on its own defaults. Present but stale, invalid or unsupported: that item is dropped with a warning and the run continues, unless the operator asked for `-Strict`. Dropping guidance is failing open; applying an unchecked value never is.
4. **Precedence, lowest to highest: the foundation's baseline, upstream guidance, the operator's explicit choice,** and every applied value records which one it came from. Guidance never lowers the floor: current-state stays read-only, only the landing zone writes, secrets are recreated and never carried.
5. **The register's upstream tiers are optional.** `c12.*` and partner facts may be listed, but no foundation tool needs them, and a method check that cites a fact a run doesn't have scores `unknown`.
6. **Renaming or removing a fact bumps the register's `version`;** adding one doesn't.

## Zone A Workbench consumers and UI bundles

The AVD Workbench Zone A static routes in `avd-swarm` (`avd-swarm/buddy/app/assess/` and `avd-swarm/buddy/app/status/`, vendored commit-pinned from `avd-current-state` and served under `connect-src 'none'`) are read-only consumers of `C11`, `C15`, `C19`, `C20`, `C21`, `C23`, `C24`, and `C25` under Foundation Rules 1-6:

- **`avd-swarm/buddy/app/assess/`** reads `C11` (`AVDCS-STATE`), `C15`, pinned `C20` (`assess-catalog.js`), and `C21` locally in the browser and exports client-side `C19`, `C23`, and `C24` JSON artifacts with zero runtime network calls and zero Azure write paths.
- **`avd-swarm/buddy/app/status/`** reads `C11`, `C21`, and `C25` locally in the browser as a read-only file-drop inspector.
- Both surfaces honor Rules 1-6: foundation tools never depend on them, unknown extension keys and optional fields are ignored, absent or unsupported upstream data fails open without altering foundation behavior, and operator-explicit choices remain highest precedence.

`avd-status-bundle/v1` is an `avd-current-state`-owned read-only UI bundle wrapping `C11`, `C21`, and `C25` for local dashboard loading. Its canonical JSON Schema Draft 2020-12 definition (`site/status/status-bundle.schema.json`) is owned by `avd-current-state` rather than `contracts/schemas/` here, carries no contract number, and follows the same read-only, fail-open consumer boundaries.

## C19 to `deploy-config/v1` mapping alignment

Downstream compilation in `avd-ops` (`scripts/interrogation/compile_deploy_config.py` targeting `site/deploy/deploy-config.schema.json`) consumes `C19` (`avd-intake/v1`, `avd-intake/v2`) and an optional `avd-design-philosophy/v1` profile deterministically and fail-closed. The key fields aligned across both schemas are `cloud`, `complianceProfile`, `residency`, `preferredRegions`, `existingHub`, `identityConstraints`, `legacyAuthRequired`, `profileSolution`, `profileStorageType`, `hostPlacement`, `isolationClass`, `infraPosture`, and `interrogation.status` (blocked or unsupported statuses are refused before emitting a deploy configuration). No secret or credential fields are carried in `C19` or `avd-design-philosophy/v1`.
