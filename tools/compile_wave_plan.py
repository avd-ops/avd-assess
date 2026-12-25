#!/usr/bin/env python3
"""Non-authoritative reference oracle and fixture generator for Mode B C28 -> C29 <- C30 (avd-ops ADR 0062 / ADR 0065).

Authoritative ownership of avd-wave-plan/v1 lives in avd-ops/migration-factory (avdmf/core/waves.py).
This module is retained strictly as a non-authoritative reference oracle and fixture generator for
wave00_size and Gate 1-3 baselines (Path 1-5 classification / no-waiver subset). Pure Python 3 standard
library only; makes zero network, Azure, or LLM calls.

Reuses tools/interrogate.py for RFC 8785 (JCS) canonical JSON serialization, the exact
wave-00 pilot formula min(N, min(250, max(5, ceil(0.03 * N)))), and export redaction checks.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

import interrogate as ig

MAX_POOL_USERS = 2500
MAX_STAMP_USERS = 5000
DEFAULT_BULK_CAP = 250
ATTESTED_BULK_CAP = 1000
BANDWIDTH_WINDOW_FRACTION = 0.70
CONSERVATIVE_HANDLE_LIMIT = 2000
WARNING_MAX_LEN = 200

DEFAULT_CONSTRAINTS = {
    "affinity": "enforce",
    "bandwidth": "enforce",
    "capacity": "enforce",
    "stampReady": "enforce",
}


def _clip_warning(msg: str) -> str:
    if len(msg) <= WARNING_MAX_LEN:
        return msg
    return msg[: WARNING_MAX_LEN - 3] + "..."


def _sha256_jcs_hex(doc: Any) -> str:
    return hashlib.sha256(ig.jcs_dumps(doc).encode("utf-8")).hexdigest()


def _delta_sync_hours(
    wave_users: int,
    daily_profile_churn_gib: float,
    network_bandwidth_mbps: float,
) -> float:
    if wave_users <= 0 or daily_profile_churn_gib <= 0:
        return 0.0
    if network_bandwidth_mbps <= 0:
        return 9999.0
    # 1 GiB = 8192 Mib (decimal MiB/s approximation for conservative window sizing)
    hours = (wave_users * daily_profile_churn_gib * 8192.0) / (network_bandwidth_mbps * 3600.0)
    return round(hours, 2)


def classify_gate1_identity(pool: Mapping[str, Any], legacy_ad_app_dep: bool = False) -> str:
    """Gate 1: classify AD-to-Entra readiness for one C28 source pool."""
    if legacy_ad_app_dep:
        return "Blocked (Requires AD DS)"
    if pool.get("identityMode") == "entra-only":
        return "Ready (EntraOnly)"
    if pool.get("onPremisesSidSynced") is True and pool.get("profileFormat") == "fslogix-vhdx":
        return "Ready (EntraOnly)"
    return "Remediate First"


def classify_gate2_disposition(pool: Mapping[str, Any]) -> str:
    """Gate 2: choose in-place upgrade vs. side-by-side migration."""
    if (
        pool.get("compatibleWithLandingZoneInPlace") is True
        and pool.get("platform") == "avd"
        and pool.get("identityMode") == "entra-only"
    ):
        return "in-place-upgrade"
    return "side-by-side-migrate"


def classify_gate3_profile_path(pool: Mapping[str, Any], profile_size_gib: float = 30.0) -> str:
    """Gate 3: select migration profile transition path (Paths 1-5)."""
    fmt = pool.get("profileFormat")
    if fmt in {"aws-fsx-smb", "aws-s3-appstream", "gcp-filestore-smb", "onprem-smb-share"}:
        return "path-4-cross-cloud-smb-sync"
    if fmt == "cloudpc-local" or pool.get("shiftBasedFrontline") is True:
        return "path-5-cloudpc-intune-reset"
    if fmt == "local-only" or (pool.get("oneDriveKfmEnabled") is True and profile_size_gib < 1.0):
        return "path-1-fresh-kfm"
    if fmt == "fslogix-vhdx" and pool.get("onPremisesSidSynced") is True:
        return "path-2-azcopy-sid-guard"
    return "path-3-profile-transform"


def _effective_bulk_cap(
    requested_cap: int,
    automated_rollback_attested: bool,
    multi_admin_window_attested: bool,
) -> tuple[int, str | None]:
    if requested_cap <= DEFAULT_BULK_CAP:
        return max(1, requested_cap), None
    if automated_rollback_attested and multi_admin_window_attested:
        return min(requested_cap, ATTESTED_BULK_CAP), None
    return (
        DEFAULT_BULK_CAP,
        _clip_warning(
            f"Bulk wave cap clamped from {requested_cap} to {DEFAULT_BULK_CAP}: "
            "automated rollback and multi-admin window attestations required."
        ),
    )


def _max_users_for_bandwidth(
    daily_profile_churn_gib: float,
    network_bandwidth_mbps: float,
    maintenance_window_hours: float,
) -> int:
    if daily_profile_churn_gib <= 0 or network_bandwidth_mbps <= 0 or maintenance_window_hours <= 0:
        return 0
    budget_hours = BANDWIDTH_WINDOW_FRACTION * maintenance_window_hours
    per_user_hours = (daily_profile_churn_gib * 8192.0) / (network_bandwidth_mbps * 3600.0)
    if per_user_hours <= 0:
        return ATTESTED_BULK_CAP
    return math.floor(budget_hours / per_user_hours)


def compile_wave_plan(
    source_inventory: Mapping[str, Any],
    engagement: str,
    generated_utc: str,
    constraints: Mapping[str, str] | None = None,
    network_bandwidth_mbps: float = 500.0,
    daily_profile_churn_gib: float = 0.5,
    maintenance_window_hours: float = 4.0,
    bulk_wave_cap: int = DEFAULT_BULK_CAP,
    automated_rollback_attested: bool = False,
    multi_admin_window_attested: bool = False,
    metadata_caching_enabled: bool = False,
    legacy_ad_app_dep_by_pool: Mapping[str, bool] | None = None,
    profile_size_gib_by_pool: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    """Compile a C28 source inventory into a deterministic, schema-valid C29 wave plan."""
    if source_inventory.get("schema") != "avd-source-inventory/v1":
        raise ValueError("source_inventory schema must be 'avd-source-inventory/v1'")

    eff_constraints = dict(DEFAULT_CONSTRAINTS)
    if constraints:
        for k in DEFAULT_CONSTRAINTS:
            if k in constraints:
                eff_constraints[k] = str(constraints[k])

    eff_cap, cap_warning = _effective_bulk_cap(
        bulk_wave_cap,
        automated_rollback_attested,
        multi_admin_window_attested,
    )
    bw_limit_hours = BANDWIDTH_WINDOW_FRACTION * maintenance_window_hours
    bw_user_cap = (
        _max_users_for_bandwidth(daily_profile_churn_gib, network_bandwidth_mbps, maintenance_window_hours)
        if eff_constraints["bandwidth"] == "enforce"
        else eff_cap
    )

    legacy_map = legacy_ad_app_dep_by_pool or {}
    size_map = profile_size_gib_by_pool or {}
    manifest_sha = _sha256_jcs_hex(source_inventory)

    pools = sorted(source_inventory.get("sourcePools") or [], key=lambda p: str(p["id"]))
    waves: list[dict[str, Any]] = []
    wave_idx = 0
    stamp_idx = 1
    stamp_users = 0
    tp_idx = 1
    tp_users = 0
    grp_idx = 1

    for pool in pools:
        pool_id = str(pool["id"])
        total_users = int(pool["assignedUserCount"])
        hosts = int(pool["sessionHostCount"])
        apps = int(pool["publishedAppCount"])
        pool_kind = str(pool["poolKind"])

        g1 = classify_gate1_identity(pool, bool(legacy_map.get(pool_id, False)))
        g2 = classify_gate2_disposition(pool)
        g3 = classify_gate3_profile_path(pool, float(size_map.get(pool_id, 30.0)))

        base_warnings: list[str] = []
        if cap_warning:
            base_warnings.append(cap_warning)
        if g1 != "Ready (EntraOnly)":
            base_warnings.append(_clip_warning(f"Gate 1: {g1}."))
        if g2 == "side-by-side-migrate":
            base_warnings.append(
                _clip_warning("Gate 2: side-by-side-migrate; budget dual-run overlap cost and source teardown TTL.")
            )
        if pool_kind == "Pooled" and g3 == "path-1-fresh-kfm":
            base_warnings.append(
                _clip_warning("KFM cannot replace FSLogix on non-persistent pooled multi-session hosts.")
            )
        if not metadata_caching_enabled and (hosts * apps) > CONSERVATIVE_HANDLE_LIMIT:
            base_warnings.append(
                _clip_warning(
                    f"App Attach handle estimate ({hosts * apps}) exceeds conservative baseline "
                    f"{CONSERVATIVE_HANDLE_LIMIT}; evaluate metadataCachingEnabled."
                )
            )

        pilot_size = ig.wave00_size(total_users)
        remaining = total_users - pilot_size
        chunks: list[tuple[str, int]] = [("canary", pilot_size)]

        if remaining > 0:
            chunk_cap = eff_cap
            if eff_constraints["bandwidth"] == "enforce" and 0 < bw_user_cap < chunk_cap:
                chunk_cap = bw_user_cap
            bulk_ring = "bulk" if g1 == "Ready (EntraOnly)" else "remediated"
            while remaining > 0:
                take = min(chunk_cap, remaining)
                chunks.append((bulk_ring, take))
                remaining -= take

        for ring, count in chunks:
            if eff_constraints["capacity"] == "enforce":
                if tp_users > 0 and (tp_users + count) > MAX_POOL_USERS:
                    tp_idx += 1
                    tp_users = 0
                if stamp_users > 0 and (stamp_users + count) > MAX_STAMP_USERS:
                    stamp_idx += 1
                    stamp_users = 0
                    if tp_users > 0:
                        tp_idx += 1
                        tp_users = 0

            tp_users += count
            stamp_users += count

            sync_hours = _delta_sync_hours(count, daily_profile_churn_gib, network_bandwidth_mbps)
            w_warnings = list(base_warnings)
            if sync_hours > bw_limit_hours:
                w_warnings.append(
                    _clip_warning(
                        f"Delta-sync {sync_hours}h exceeds 70% window ceiling ({round(bw_limit_hours, 2)}h)."
                    )
                )
            if ring == "bulk" and g3 != "path-1-fresh-kfm":
                w_warnings.append(
                    _clip_warning("Azure Files scale-down carries a 24h lock-in; watch snapshot overflow during waves.")
                )

            wave_status = "planned" if g1 == "Ready (EntraOnly)" else "waiting-stamp-readiness"
            waves.append({
                "id": f"wave-{wave_idx:02d}",
                "ring": ring,
                "stampId": f"stamp-{stamp_idx:02d}",
                "targetPoolId": f"tp-{tp_idx:02d}",
                "sourcePoolId": pool_id,
                "groupIds": [f"grp-{grp_idx:02d}"],
                "userCount": count,
                "profilePath": g3,
                "estimatedDeltaSyncHours": sync_hours,
                "status": wave_status,
                "warnings": w_warnings,
            })
            wave_idx += 1
            grp_idx += 1

    plan = {
        "schema": "avd-wave-plan/v1",
        "estate": str(source_inventory["estate"]),
        "engagement": engagement,
        "generatedUtc": generated_utc,
        "manifestSha256": manifest_sha,
        "constraints": eff_constraints,
        "waves": waves,
    }
    issues = ig.lint_export_redaction(plan)
    if issues:
        # C29 schema permits sourcePoolId and groupIds by design; ignore only those key names.
        real = [
            x
            for x in issues
            if "forbidden private field in export" not in x
            or (".sourcePoolId:" not in x and ".groupIds:" not in x)
        ]
        # C29 uses stamp-NN / tp-NN / grp-NN / src-XXXXXXXX pseudonyms rather than C11 patterns.
        real = [
            x
            for x in real
            if "invalid pseudonym" not in x
            or (".stampId:" not in x and ".sourcePoolId:" not in x)
        ]
        if real:
            raise ValueError("wave-plan redaction failure: " + "; ".join(real))
    return plan


def _cpu_band(p95_cpu: float) -> str:
    if p95_cpu < 35.0:
        return "under"
    if p95_cpu < 60.0:
        return "good"
    if p95_cpu < 80.0:
        return "watch"
    return "over"


def _memory_band(p95_mem: float) -> str:
    if p95_mem < 40.0:
        return "under"
    if p95_mem < 80.0:
        return "good"
    return "over"


def evaluate_verify_report(
    estate: str,
    engagement: str,
    wave: int,
    generated_utc: str,
    pool_samples: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Evaluate post-wave C30 telemetry against gaps/scale-and-sharding.md thresholds."""
    if not pool_samples:
        raise ValueError("pool_samples must contain at least one pool")

    pools_out: list[dict[str, Any]] = []
    recalibrations: list[dict[str, Any]] = []
    any_hold = False
    any_recal = False

    for sample in sorted(pool_samples, key=lambda s: (str(s["stampId"]), str(s["targetPoolId"]))):
        before_logon = float(sample["beforeLogonP95Seconds"])
        after_logon = float(sample["afterLogonP95Seconds"])
        after_rtt = float(sample["afterRttP95Ms"])
        p95_cpu = float(sample["p95CpuPercent"])
        p95_mem = float(sample["p95MemoryPercent"])
        peak_sph = float(sample["peakSessionsPerHost"])
        pred_sph = int(sample["predictedSessionsPerHost"])

        rtt_ok = after_rtt <= 150.0
        logon_ok = after_logon <= (before_logon * 1.15)
        exp_pass = rtt_ok and logon_ok

        binding_util = max(p95_cpu, p95_mem)
        bound_by = "cpu" if p95_cpu >= p95_mem else "memory"
        drift = round(abs(binding_util - 80.0) / 80.0, 4)

        reasons: list[str] = []
        if not exp_pass:
            verdict = "hold-regression"
            any_hold = True
            if not rtt_ok:
                reasons.append(_clip_warning(f"afterRttP95Ms {after_rtt} exceeds 150 ms target."))
            if not logon_ok:
                reasons.append(
                    _clip_warning(f"afterLogonP95Seconds {after_logon} exceeds 1.15x baseline {before_logon}.")
                )
        elif peak_sph >= 3.0 and binding_util >= 40.0 and drift > 0.15:
            verdict = "recalibrate"
            any_recal = True
            scale = 80.0 / binding_util if binding_util > 0 else 1.0
            recal_sph = max(1, round(peak_sph * scale))
            reasons.append(
                _clip_warning(
                    f"Binding {bound_by} p95 {binding_util}% drifts {round(drift * 100, 1)}% from 80% target."
                )
            )
            recalibrations.append({
                "personaId": str(sample["personaId"]),
                "tier": str(sample["tier"]),
                "vmSize": str(sample["vmSize"]),
                "predictedSessionsPerHost": pred_sph,
                "recalibratedSessionsPerHost": recal_sph,
                "utilizationDriftRatio": drift,
                "boundBy": bound_by,
                "affectedStamps": [str(sample["stampId"])],
                "affectedTargetPools": [str(sample["targetPoolId"])],
                "claims": ["gap:tune-loop", "gap:sample-check"],
            })
        else:
            verdict = "pass"

        pools_out.append({
            "targetPoolId": str(sample["targetPoolId"]),
            "stampId": str(sample["stampId"]),
            "sourcePoolId": str(sample["sourcePoolId"]),
            "personaId": str(sample["personaId"]),
            "tier": str(sample["tier"]),
            "vmSize": str(sample["vmSize"]),
            "hosts": int(sample["hosts"]),
            "predictedSessionsPerHost": pred_sph,
            "peakSessionsPerHost": peak_sph,
            "beforeLogonP95Seconds": before_logon,
            "afterLogonP95Seconds": after_logon,
            "afterRttP95Ms": after_rtt,
            "p95CpuPercent": p95_cpu,
            "p95MemoryPercent": p95_mem,
            "cpuBand": _cpu_band(p95_cpu),
            "memoryBand": _memory_band(p95_mem),
            "experiencePass": exp_pass,
            "utilizationDriftRatio": drift,
            "verdict": verdict,
            "reasons": reasons,
            "claims": ["gap:sample-check", "gap:tune-loop"],
        })

    if any_hold:
        overall = "hold-regression"
        gate_next = "hold"
    elif any_recal:
        overall = "recalibrate"
        gate_next = "proceed-with-recalibrated-stamps"
    else:
        overall = "pass"
        gate_next = "proceed"

    return {
        "schema": "avd-verify-report/v1",
        "estate": estate,
        "engagement": engagement,
        "wave": int(wave),
        "generatedUtc": generated_utc,
        "overallVerdict": overall,
        "gateWaveNext": gate_next,
        "recalibrations": recalibrations,
        "pools": pools_out,
    }


def apply_c30_recalibration(
    wave_plan: Mapping[str, Any],
    verify_report: Mapping[str, Any],
) -> dict[str, Any]:
    """Apply scoped per-engagement C30 feedback to a C29 wave plan (no cross-engagement bleed)."""
    if wave_plan.get("schema") != "avd-wave-plan/v1":
        raise ValueError("wave_plan schema must be 'avd-wave-plan/v1'")
    if verify_report.get("schema") != "avd-verify-report/v1":
        raise ValueError("verify_report schema must be 'avd-verify-report/v1'")
    if wave_plan.get("estate") != verify_report.get("estate"):
        raise ValueError("cross-estate C30 recalibration refused")
    if wave_plan.get("engagement") != verify_report.get("engagement"):
        raise ValueError("cross-engagement C30 recalibration refused")

    updated = copy.deepcopy(dict(wave_plan))
    target_wave_num = int(verify_report["wave"])
    target_wave_id = f"wave-{target_wave_num:02d}"
    gate_next = verify_report["gateWaveNext"]

    recal_stamps: dict[str, int] = {}
    recal_pools: dict[str, int] = {}
    for rec in verify_report.get("recalibrations") or []:
        sph = int(rec["recalibratedSessionsPerHost"])
        for sid in rec.get("affectedStamps") or []:
            recal_stamps[str(sid)] = sph
        for pid in rec.get("affectedTargetPools") or []:
            recal_pools[str(pid)] = sph

    hold_stamps = {
        str(p["stampId"])
        for p in verify_report.get("pools") or []
        if p.get("verdict") == "hold-regression"
    }
    hold_pools = {
        str(p["targetPoolId"])
        for p in verify_report.get("pools") or []
        if p.get("verdict") == "hold-regression"
    }

    for wave in updated["waves"]:
        wid = str(wave["id"])
        wnum = int(wid.split("-")[1])
        sid = str(wave["stampId"])
        pid = str(wave["targetPoolId"])

        if wid == target_wave_id:
            wave["status"] = "rolled-back" if gate_next == "hold" else "verified-closed"
            continue

        if wnum <= target_wave_num:
            continue

        if gate_next == "hold" and (sid in hold_stamps or pid in hold_pools):
            wave["status"] = "waiting-stamp-readiness"
            note = _clip_warning(f"Paused by C30 regression hold from {target_wave_id}.")
            if note not in wave["warnings"]:
                wave["warnings"].append(note)
        elif gate_next == "proceed-with-recalibrated-stamps" and (sid in recal_stamps or pid in recal_pools):
            sph = recal_pools.get(pid, recal_stamps.get(sid))
            note = _clip_warning(
                f"C30 recalibrated density for {sid}/{pid} from {target_wave_id}: {sph} sessions/host."
            )
            if note not in wave["warnings"]:
                wave["warnings"].append(note)

    return updated


def _dump_json(doc: Any, canonical: bool) -> str:
    if canonical:
        return ig.jcs_dumps(doc) + "\n"
    return json.dumps(doc, indent=2) + "\n"


def _cmd_compile(args: argparse.Namespace) -> int:
    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    plan = compile_wave_plan(
        source_inventory=inv,
        engagement=args.engagement,
        generated_utc=args.generated_utc,
        network_bandwidth_mbps=args.bandwidth_mbps,
        daily_profile_churn_gib=args.churn_gib,
        maintenance_window_hours=args.window_hours,
        bulk_wave_cap=args.bulk_cap,
        automated_rollback_attested=args.automated_rollback_attested,
        multi_admin_window_attested=args.multi_admin_window_attested,
        metadata_caching_enabled=args.metadata_caching_enabled,
    )
    Path(args.out).write_text(_dump_json(plan, args.canonical), encoding="utf-8")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    samples = json.loads(Path(args.samples).read_text(encoding="utf-8"))
    report = evaluate_verify_report(
        estate=args.estate,
        engagement=args.engagement,
        wave=args.wave,
        generated_utc=args.generated_utc,
        pool_samples=samples,
    )
    Path(args.out).write_text(_dump_json(report, args.canonical), encoding="utf-8")
    return 0


def _cmd_recalibrate(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.wave_plan).read_text(encoding="utf-8"))
    report = json.loads(Path(args.verify_report).read_text(encoding="utf-8"))
    updated = apply_c30_recalibration(plan, report)
    Path(args.out).write_text(_dump_json(updated, args.canonical), encoding="utf-8")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Non-authoritative reference oracle & fixture generator for avd-wave-plan/v1 (authoritative producer: migration-factory avdmf/core/waves.py)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_comp = sub.add_parser("compile", help="Compile C28 source-inventory JSON into C29 wave-plan JSON.")
    p_comp.add_argument("--inventory", required=True)
    p_comp.add_argument("--engagement", required=True)
    p_comp.add_argument("--generated-utc", required=True)
    p_comp.add_argument("--bandwidth-mbps", type=float, default=500.0)
    p_comp.add_argument("--churn-gib", type=float, default=0.5)
    p_comp.add_argument("--window-hours", type=float, default=4.0)
    p_comp.add_argument("--bulk-cap", type=int, default=DEFAULT_BULK_CAP)
    p_comp.add_argument("--automated-rollback-attested", action="store_true")
    p_comp.add_argument("--multi-admin-window-attested", action="store_true")
    p_comp.add_argument("--metadata-caching-enabled", action="store_true")
    p_comp.add_argument("--canonical", action="store_true")
    p_comp.add_argument("--out", required=True)
    p_comp.set_defaults(func=_cmd_compile)

    p_ver = sub.add_parser("verify", help="Evaluate post-wave pool telemetry into C30 verify-report JSON.")
    p_ver.add_argument("--estate", required=True)
    p_ver.add_argument("--engagement", required=True)
    p_ver.add_argument("--wave", type=int, required=True)
    p_ver.add_argument("--generated-utc", required=True)
    p_ver.add_argument("--samples", required=True)
    p_ver.add_argument("--canonical", action="store_true")
    p_ver.add_argument("--out", required=True)
    p_ver.set_defaults(func=_cmd_verify)

    p_rec = sub.add_parser("recalibrate", help="Apply C30 verify-report feedback to a C29 wave-plan JSON.")
    p_rec.add_argument("--wave-plan", required=True)
    p_rec.add_argument("--verify-report", required=True)
    p_rec.add_argument("--canonical", action="store_true")
    p_rec.add_argument("--out", required=True)
    p_rec.set_defaults(func=_cmd_recalibrate)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
