---
name: evidence-learn
description: Human-invoked learning-capture skill for avd-assess. Validates C25 AVD benchmark exports, observations, gaps, and reference updates offline with preflight_evidence_learn.py before hash-bound preview and interactive TTY confirmation.
license: MIT
compatibility: Python 3.11+ with PyYAML (for YAML parsing via preflight subprocess) and git; offline deterministic preflight ($0 Azure/LLM cost).
metadata:
  owner: avd-ops
  repo: avd-assess
  adr: "0079"
---

# evidence-learn

Human-invoked learning-capture workflow for `avd-assess` (ADR 0079). Use this skill after a completed benchmark run, lab finding, or upstream documentation check to draft and validate public-safe updates on a dedicated branch for pull-request review.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.

## Non-Negotiable Rules

1. **Human-invoked only, branch and PR only:** Never run on a schedule, never commit or push to `main`, never merge PRs, and never call `gh issue create` or `gh pr create` from this skill.
2. **Offline deterministic preflight (`$0`):** `scripts/preflight_evidence_learn.py` makes zero Azure ARM, Resource Graph, Microsoft Graph, or LLM API calls. Run with Azure environment variables unset when testing in shells that carry ambient credentials.
3. **Never touch report-only or governance files:** Never edit `gold-standards.yaml`, `baselines.yaml`, `method.json`, `contracts/fact-register.json`, `endpoints.yaml`, `endpoints-usgov.yaml`, `tests/wording.json`, `scripts/**`, `tests/**`, `tools/**`, `.github/**`, or `.claude/**`. Never hand-edit `index.json`, `map.json`, or `benchmarks/corpus.json` (regenerate via `scripts/build_index.py` and `scripts/build_benchmarks.py` only).
4. **Quarantine and platform boundary (`C25`):**
   - `evidence/**/*.json` accepts `avd-benchmark-result/v2` (`platform == "avd"`) with `source` in `{"sandbox", "lab"}` only. `source: estate` and `source: fixture` are hard-blocked.
   - `euc-benchmark-run/v2` (`euc-v2`) inputs may be projected into `C25` only when `platform == "avd"`.
   - Windows 365 `ExternalAttach` markers are hard-blocked across all targets (`evidence/`, `observations/`, `gaps/`, `references/`, and local `handoff/` stubs).
5. **Two-PR rule for `evidenceKind: measured`:** Merge `evidence/**/*.json` to `main` in PR 1 to mint a 40-hex commit SHA, then pin `observations/*.yaml` `evidence:` URLs to `https://github.com/avd-ops/avd-assess/blob/<40-hex>/evidence/...` in PR 2.
6. **Human re-read attestation for `references/*.yaml`:** Any change to `pin`, `read`, or `archive` in `references/*.yaml` fails closed unless `--re-read-attested` is explicitly supplied by the human operator.
7. **Hash-bound interactive TTY confirmation:** Agents must NEVER auto-supply `--confirm-sha256` or bypass `--apply`. Present the 1-screen Capture Preview and `<preview-sha256>` nonce to the human operator first.

## Accepted Inputs

- `c25-artifact`: `avd-benchmark-result/v2` JSON (`platform == "avd"`), typically handed off with its path and SHA-256 from `avd-benchmark` (`benchmark-learn`).
- `euc-v2`: `euc-benchmark-run/v2` JSON projected to `C25` only when `platform == "avd"`.
- `lab-finding`: Public-safe finding or upstream doc discovery mapped to an existing `ref:`, `obs:`, or `gap:` identifier with a concrete, falsifiable reproduction note (`observed`).

## Step-by-Step Workflow

### 1. Preview and Validate Before Writing (Mandatory)

Run the stdlib-only preflight in preview mode on the candidate artifact and staged target files:

```powershell
py -3 scripts/preflight_evidence_learn.py --input-kind c25-artifact --artifact <path-to-artifact.json> --stage <repo-relative-paths...>
```

Inspect the 1-screen Capture Preview:
- Input classification and independently recomputed `rawArtifactSha256`
- Recursive `evidence/**/*.json` deduplication status (`runRecordRef`, `rawArtifactSha256`, `pairedBaselineId`, canonical payload SHA-256)
- Leak, Unicode smuggling, wording, and PR declaration (`BREAKING:` / `NOT-BREAKING:`) check verdicts
- Passive `lifecycleAttestation` closeout status and read-only ADR 0059 paired-floor readiness summary (`N = 7` default, `N = 8` Holm `m <= 3`, `N = 6` zero-tie budget)
- Exact `previewSha256` confirmation nonce

### 2. Human Interactive TTY Confirmation (`--apply`)

Only after the human operator reviews the Capture Preview and explicitly confirms `<preview-sha256>` in an interactive TTY:

```powershell
py -3 scripts/preflight_evidence_learn.py --input-kind c25-artifact --artifact <path-to-artifact.json> --stage <repo-relative-paths...> --confirm-sha256 <preview-sha256> --apply
```

### 3. Regenerate Derived Indexes and Re-Verify Post-Write

If `evidence/`, `observations/`, `gaps/`, or `references/` changed, regenerate derived artifacts, re-run preflight, and run the full repo verification suite before committing on the feature branch:

```powershell
py -3 scripts/build_index.py
py -3 scripts/build_benchmarks.py
py -3 scripts/preflight_evidence_learn.py --artifact <path-to-artifact.json> --stage <changed-files...> --pr-title-file <title.txt> --pr-body-file <body.txt>
py -3 scripts/check_evidence.py
py -3 scripts/check_all.py
py -3 scripts/audit_hygiene.py
py -3 scripts/bundle/build_bundle.py --check
py -3 tools/verify_math.py --corpus benchmarks/corpus.json --evidence evidence/
```

Include a `KB: https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0079-evidence-and-swarm-learn-skills.md` line in the pull request body (per `.claude/kb-capture.toml`).

## Cross-Lane Handoff Stubs

If a run reveals an operational symptom for `avd-swarm` (agent health silence, KQL anomalies, runbook gaps), emit a sanitized local stub strictly under `handoff/` using allowlisted fields only (zero raw source prose, zero `gh issue create`, zero cross-repo writes) and pass `--handoff-dir handoff` to `preflight_evidence_learn.py` so the stub is leak-scanned before display.
