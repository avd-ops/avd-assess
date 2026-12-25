#!/usr/bin/env python3
"""Offline CI verification suite for Mode B C28 -> C29 <- C30 compiler (ADR 0062 Phase 4A).

Exercises Gates 1-4 classification, exact wave-00 pilot sizing boundaries, bulk-wave cap
fail-closed attestations, bandwidth <=70% subdivision, multi-stamp/multi-pool sharding,
RFC 8785 JCS determinism, C30 regression hold and scoped >15% drift recalibration,
cross-engagement refusal, and end-to-end CLI compilation against normative JSON Schemas.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import compile_wave_plan as mod
import interrogate as ig

errors: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def _load_validator(schema_name: str) -> Draft202012Validator:
    schema = json.loads((ROOT / "contracts" / "schemas" / schema_name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


c28_val = _load_validator("source-inventory.schema.json")
c29_val = _load_validator("wave-plan.schema.json")
c30_val = _load_validator("verify-report.schema.json")

# 0. Oracle demotion check (migration-factory avdmf/core/waves.py is authoritative)
check("non-authoritative reference oracle" in (mod.__doc__ or "").lower(), "compile_wave_plan.py docstring must state non-authoritative reference oracle role")
check("avdmf/core/waves.py" in (mod.__doc__ or ""), "compile_wave_plan.py docstring must name migration-factory avdmf/core/waves.py")

# 1. Canonical C28 example compiles into schema-valid C29 deterministically
c28_ex = json.loads((ROOT / "contracts" / "examples" / "assess" / "source-inventory.example.json").read_text(encoding="utf-8"))
check(c28_val.is_valid(c28_ex), "example C28 must be valid")

plan_a = mod.compile_wave_plan(c28_ex, "eng-2026-12-a1b2", "2026-12-23T07:00:00Z")
plan_b = mod.compile_wave_plan(c28_ex, "eng-2026-12-a1b2", "2026-12-23T07:00:00Z")
check(c29_val.is_valid(plan_a), f"compiled C29 invalid: {[e.message for e in c29_val.iter_errors(plan_a)]}")
check(ig.jcs_dumps(plan_a) == ig.jcs_dumps(plan_b), "C29 compilation must be RFC 8785 JCS deterministic")
check(plan_a["waves"][0]["id"] == "wave-00" and plan_a["waves"][0]["userCount"] == 5, "N=150 wave-00 must be 5")
check(sum(w["userCount"] for w in plan_a["waves"]) == 150, "wave user counts must sum to assignedUserCount")

# 2. Gate 1, Gate 2, and Gate 3 branches
entra_pool = {
    "id": "hp-11112222",
    "platform": "avd",
    "location": "centralus",
    "poolKind": "Pooled",
    "deliveryKind": "Desktop",
    "identityMode": "entra-only",
    "onPremisesSidSynced": True,
    "profileFormat": "fslogix-vhdx",
    "oneDriveKfmEnabled": True,
    "sessionHostCount": 10,
    "assignedUserCount": 200,
    "publishedAppCount": 5,
    "compatibleWithLandingZoneInPlace": True,
}
check(mod.classify_gate1_identity(entra_pool) == "Ready (EntraOnly)", "Gate 1 entra-only failed")
check(mod.classify_gate1_identity(entra_pool, legacy_ad_app_dep=True) == "Blocked (Requires AD DS)", "Gate 1 legacy blocked failed")
check(mod.classify_gate1_identity(c28_ex["sourcePools"][0]) == "Remediate First", "Gate 1 rds-upd remediate failed")
check(mod.classify_gate2_disposition(entra_pool) == "in-place-upgrade", "Gate 2 in-place failed")
check(mod.classify_gate2_disposition(c28_ex["sourcePools"][0]) == "side-by-side-migrate", "Gate 2 side-by-side failed")
check(mod.classify_gate3_profile_path(entra_pool, profile_size_gib=0.5) == "path-1-fresh-kfm", "Gate 3 fresh KFM failed")
check(mod.classify_gate3_profile_path(entra_pool, profile_size_gib=30.0) == "path-2-azcopy-sid-guard", "Gate 3 azcopy failed")
check(mod.classify_gate3_profile_path(c28_ex["sourcePools"][0]) == "path-3-profile-transform", "Gate 3 transform failed")
check(
    mod.classify_gate3_profile_path({**entra_pool, "platform": "aws-workspaces", "profileFormat": "aws-fsx-smb"})
    == "path-4-cross-cloud-smb-sync",
    "Gate 3 path-4 cross-cloud SMB sync failed",
)
check(
    mod.classify_gate3_profile_path({**entra_pool, "platform": "windows-365", "profileFormat": "cloudpc-local"})
    == "path-5-cloudpc-intune-reset",
    "Gate 3 path-5 cloudpc-local failed",
)
check(
    mod.classify_gate3_profile_path({**entra_pool, "shiftBasedFrontline": True})
    == "path-5-cloudpc-intune-reset",
    "Gate 3 path-5 shiftBasedFrontline failed",
)

# 2b. Expanded C28 platforms and optional fields validate and compile into schema-valid C29
for plat, pfmt in (
    ("physical-pc", "local-only"),
    ("aws-workspaces", "aws-fsx-smb"),
    ("windows-365", "cloudpc-local"),
    ("avd-managed", "fslogix-vhdx"),
    ("avd-brokered", "vdi-container"),
):
    ext_inv = {
        "schema": "avd-source-inventory/v1",
        "estate": "est-3fa2c1d0",
        "generatedUtc": "2026-12-24T12:00:00Z",
        "producer": {"name": "test", "version": "1.0.0"},
        "sourcePools": [
            {
                **entra_pool,
                "platform": plat,
                "profileFormat": pfmt,
                "compatibleWithLandingZoneInPlace": False,
                "sourceCloud": "other-cloud" if plat == "aws-workspaces" else "commercial",
                "sourceControlPlane": "third-party-broker" if plat == "avd-brokered" else "management-overlay" if plat == "avd-managed" else "native-avd",
                "onPremDataSovereigntyRequired": False,
                "localHardwareLatencyMsP95": 18.5,
                "shiftBasedFrontline": plat == "windows-365",
                "requiresAdDs": False,
            }
        ],
    }
    check(c28_val.is_valid(ext_inv), f"expanded C28 invalid for {plat}: {[e.message for e in c28_val.iter_errors(ext_inv)]}")
    ext_plan = mod.compile_wave_plan(ext_inv, "eng-2026-12-a1b2", "2026-12-24T12:00:00Z")
    check(c29_val.is_valid(ext_plan), f"compiled C29 invalid for {plat}: {[e.message for e in c29_val.iter_errors(ext_plan)]}")

# Pooled KFM warning emitted when path-1 selected on pooled pool
kfm_inv = {
    "schema": "avd-source-inventory/v1",
    "estate": "est-3fa2c1d0",
    "generatedUtc": "2026-12-23T07:00:00Z",
    "producer": {"name": "test", "version": "1.0.0"},
    "sourcePools": [entra_pool],
}
kfm_plan = mod.compile_wave_plan(
    kfm_inv,
    "eng-2026-12-a1b2",
    "2026-12-23T07:00:00Z",
    profile_size_gib_by_pool={"hp-11112222": 0.4},
)
check(any("KFM cannot replace FSLogix" in w for w in kfm_plan["waves"][0]["warnings"]), "Pooled KFM warning missing")

# 3. Exact wave-00 boundaries (N = 3, 20, 80, 10000) & bulk-cap fail-closed
for n_users, expected_pilot in ((3, 3), (20, 5), (80, 5), (10000, 250)):
    inv_n = {
        "schema": "avd-source-inventory/v1",
        "estate": "est-3fa2c1d0",
        "generatedUtc": "2026-12-23T07:00:00Z",
        "producer": {"name": "test", "version": "1.0.0"},
        "sourcePools": [{**entra_pool, "assignedUserCount": n_users}],
    }
    p_n = mod.compile_wave_plan(inv_n, "eng-2026-12-a1b2", "2026-12-23T07:00:00Z")
    check(c29_val.is_valid(p_n), f"N={n_users} C29 invalid")
    check(p_n["waves"][0]["userCount"] == expected_pilot, f"N={n_users} expected wave-00={expected_pilot}, got {p_n['waves'][0]['userCount']}")

    if n_users == 10000:
        # Multi-pool and multi-stamp sharding check
        stamps = {w["stampId"] for w in p_n["waves"]}
        pools = {w["targetPoolId"] for w in p_n["waves"]}
        check("stamp-02" in stamps and "tp-02" in pools, "N=10000 must shard across >=2 stamps and >=2 target pools")

inv_1200 = {
    "schema": "avd-source-inventory/v1",
    "estate": "est-3fa2c1d0",
    "generatedUtc": "2026-12-23T07:00:00Z",
    "producer": {"name": "test", "version": "1.0.0"},
    "sourcePools": [{**entra_pool, "assignedUserCount": 1200}],
}
unattested = mod.compile_wave_plan(inv_1200, "eng-2026-12-a1b2", "2026-12-23T07:00:00Z", bulk_wave_cap=1000)
check(max(w["userCount"] for w in unattested["waves"][1:]) <= 250, "unattested 1000 cap must clamp to 250")
attested = mod.compile_wave_plan(
    inv_1200,
    "eng-2026-12-a1b2",
    "2026-12-23T07:00:00Z",
    bulk_wave_cap=1000,
    automated_rollback_attested=True,
    multi_admin_window_attested=True,
)
check(max(w["userCount"] for w in attested["waves"][1:]) == 1000, "dual-attested 1000 cap must allow 1000")

# 4. Bandwidth <= 70% subdivision
bw_plan = mod.compile_wave_plan(
    {
        "schema": "avd-source-inventory/v1",
        "estate": "est-3fa2c1d0",
        "generatedUtc": "2026-12-23T07:00:00Z",
        "producer": {"name": "test", "version": "1.0.0"},
        "sourcePools": [{**entra_pool, "assignedUserCount": 300}],
    },
    "eng-2026-12-a1b2",
    "2026-12-23T07:00:00Z",
    network_bandwidth_mbps=50.0,
    daily_profile_churn_gib=0.5,
    maintenance_window_hours=4.0,
)
check(all(w["estimatedDeltaSyncHours"] <= 2.8 for w in bw_plan["waves"][1:]), "bulk waves must fit <=70% of 4h window (2.8h)")
check(len(bw_plan["waves"]) > 3, "tight bandwidth must subdivide bulk waves")

# 5. C30 regression hold, scoped >15% drift recalibration, and cross-engagement refusal
two_pool_plan = mod.compile_wave_plan(
    {
        "schema": "avd-source-inventory/v1",
        "estate": "est-3fa2c1d0",
        "generatedUtc": "2026-12-23T07:00:00Z",
        "producer": {"name": "test", "version": "1.0.0"},
        "sourcePools": [{**entra_pool, "assignedUserCount": 6000}],
    },
    "eng-2026-12-a1b2",
    "2026-12-23T07:00:00Z",
)

hold_c30 = mod.evaluate_verify_report(
    "est-3fa2c1d0",
    "eng-2026-12-a1b2",
    0,
    "2026-12-24T12:00:00Z",
    [{
        "targetPoolId": "tp-01",
        "stampId": "stamp-01",
        "sourcePoolId": "hp-11112222",
        "personaId": "knowledge-worker",
        "tier": "medium",
        "vmSize": "Standard_D8ads_v5",
        "hosts": 6,
        "predictedSessionsPerHost": 14,
        "peakSessionsPerHost": 10.0,
        "beforeLogonP95Seconds": 25.0,
        "afterLogonP95Seconds": 24.0,
        "afterRttP95Ms": 175.0,
        "p95CpuPercent": 60.0,
        "p95MemoryPercent": 55.0,
    }],
)
check(c30_val.is_valid(hold_c30), f"hold C30 invalid: {[e.message for e in c30_val.iter_errors(hold_c30)]}")
check(hold_c30["overallVerdict"] == "hold-regression" and hold_c30["gateWaveNext"] == "hold", "RTT 175 must hold")
held_plan = mod.apply_c30_recalibration(two_pool_plan, hold_c30)
check(held_plan["waves"][0]["status"] == "rolled-back", "wave-00 must be rolled-back on hold")
check(held_plan["waves"][1]["status"] == "waiting-stamp-readiness", "affected bulk wave must pause")
check(held_plan["waves"][-1]["status"] == "planned", "unaffected stamp-02 wave must remain planned")

recal_c30 = mod.evaluate_verify_report(
    "est-3fa2c1d0",
    "eng-2026-12-a1b2",
    0,
    "2026-12-24T12:00:00Z",
    [{
        "targetPoolId": "tp-01",
        "stampId": "stamp-01",
        "sourcePoolId": "hp-11112222",
        "personaId": "knowledge-worker",
        "tier": "medium",
        "vmSize": "Standard_D8ads_v5",
        "hosts": 6,
        "predictedSessionsPerHost": 14,
        "peakSessionsPerHost": 10.0,
        "beforeLogonP95Seconds": 25.0,
        "afterLogonP95Seconds": 24.0,
        "afterRttP95Ms": 42.0,
        "p95CpuPercent": 50.0,
        "p95MemoryPercent": 45.0,
    }],
)
check(c30_val.is_valid(recal_c30), f"recal C30 invalid: {[e.message for e in c30_val.iter_errors(recal_c30)]}")
check(recal_c30["overallVerdict"] == "recalibrate", "50% binding util (>15% drift) must trigger recalibrate")
recal_plan = mod.apply_c30_recalibration(two_pool_plan, recal_c30)
check(recal_plan["waves"][0]["status"] == "verified-closed", "wave-00 must close on recalibrate")
check(any("C30 recalibrated density" in w for w in recal_plan["waves"][1]["warnings"]), "affected wave must note recalibration")
check(not any("C30 recalibrated density" in w for w in recal_plan["waves"][-1]["warnings"]), "unaffected stamp-02 wave must stay untouched")

# Cross-engagement refusal
bad_eng = {**recal_c30, "engagement": "eng-2026-12-ffff"}
try:
    mod.apply_c30_recalibration(two_pool_plan, bad_eng)
    check(False, "cross-engagement recalibration must raise ValueError")
except ValueError:
    pass

# 6. CLI end-to-end subprocess check
with tempfile.TemporaryDirectory() as tmp:
    tdir = Path(tmp)
    c29_path = tdir / "wave-plan.json"
    c30_path = tdir / "verify-report.json"
    c29_out = tdir / "wave-plan-updated.json"
    c30_path.write_text(json.dumps(recal_c30), encoding="utf-8")

    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "compile_wave_plan.py"),
            "compile",
            "--inventory", str(ROOT / "contracts" / "examples" / "assess" / "source-inventory.example.json"),
            "--engagement", "eng-2026-12-a1b2",
            "--generated-utc", "2026-12-23T07:00:00Z",
            "--canonical",
            "--out", str(c29_path),
        ],
        check=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "compile_wave_plan.py"),
            "recalibrate",
            "--wave-plan", str(c29_path),
            "--verify-report", str(c30_path),
            "--out", str(c29_out),
        ],
        check=True,
    )
    final_plan = json.loads(c29_out.read_text(encoding="utf-8"))
    check(c29_val.is_valid(final_plan), "CLI recalibrated C29 must validate against schema")

if errors:
    for e in errors:
        print(f"RESULT FAIL {e}")
    sys.exit(1)
print("RESULT PASS mode-b compiler (Gates 1-4, wave-00, bandwidth, sharding, C30 hold/recalibrate, CLI)")
