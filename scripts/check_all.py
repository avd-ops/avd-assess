#!/usr/bin/env python3
"""Runs every check a pull request runs, in order, and fails if any fails. check.yml and release.yml both
call it, so a check added here runs at every release tag too (docs/distribution-spec.md section 7).

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = [
    ["scripts/build_index.py", "--check"],
    ["tests/check_method.py"],
    ["tests/check_scoring.py"],
    ["tests/check_contracts.py"],
    ["scripts/build_c36_validators.py", "--check"],
    ["tests/check_c36.py"],
    ["tests/check_dimensions.py"],
    ["tests/check_azure_policy_avd.py"],
    ["tests/check_baselines.py"],
    ["tests/check_use_cases.py"],
    ["tests/check_tracks.py"],
    ["tests/check_constraints.py"],
    ["tests/check_migration_scenarios.py"],
    ["scripts/build_interrogation_pack.py", "--check"],
    ["tests/check_interrogation.py"],
    ["tests/check_interrogation_cli.py"],
    ["tests/check_mode_b.py"],
    ["scripts/check_evidence.py"],
    ["scripts/build_benchmarks.py", "--check"],
    ["tests/check_benchmarks.py"],
    ["scripts/build_landscape.py", "--check"],
    ["tests/check_landscape.py"],
    ["tests/check_evidence_fixtures.py"],
    ["tests/check_evidence_issue.py"],
    ["tests/check_evidence_integrity.py"],
    ["tests/check_pin_check.py"],
    ["scripts/check_pin_health_allowlist.py"],
    ["tests/check_http_policy.py"],
    ["tests/check_phase1_maintain.py"],
    ["tests/check_pins_workflow.py"],
    ["tests/check_endpoints.py"],
    ["tests/check_wording.py"],
    ["tests/check_security_review.py"],
    ["tests/check_threat_register.py"],
    ["tests/check_threat_radar.py"],
    ["tests/check_deploy_config.py"],
    ["tests/check_routing.py"],
    ["tests/check_bundle.py"],
    ["tests/check_sot_verifier.py"],
    ["tests/check_math.py"],
    ["tests/check_assess_query.py"],
    ["tests/check_preflight_evidence_learn.py"],
    ["tests/check_sme_replication.py"],
]

failed = []
for args in CHECKS:
    print(f"== {' '.join(args)}", flush=True)
    if subprocess.run([sys.executable, *args], check=False, cwd=ROOT).returncode:
        failed.append(args[0])
if failed:
    print(f"RESULT FAIL {', '.join(failed)}")
    sys.exit(1)
print(f"RESULT PASS all {len(CHECKS)} checks")
