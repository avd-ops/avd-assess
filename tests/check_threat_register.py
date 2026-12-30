#!/usr/bin/env python3
"""Checks the C38 threat register (threat-register.yaml -> threat-register.json) and C39 threat triage
schema conformance, including two-tier proofByCloud verification and freshness invariants.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import json
import math
import os
import re
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "contracts" / "schemas"
C38_SCHEMA_PATH = SCHEMAS / "threat-register.schema.json"
C39_SCHEMA_PATH = SCHEMAS / "threat-triage.schema.json"
OBS_SCHEMA_PATH = SCHEMAS / "threat-observation.schema.json"
CLASS_B_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "threat-register" / "class-b-conformance.json"

CLOUDS = ("commercial", "azure-usgov", "m365-gcch", "dod")
SOVEREIGN_CLOUDS = ("azure-usgov", "m365-gcch", "dod")
CLOUD_PARITY_KEYS = {"commercial", "azure-usgov", "m365-gcch", "dod", "secretTopSecretNote"}
SECRET_TOP_SECRET_NOTE = "not publicly documented -- verify with Microsoft account team"
TEARDOWN_OUTCOMES = {
    "deleted",
    "soft-deleted",
    "retained-by-policy",
    "residual-billable",
    "unexpected-leftover",
    "verification-unavailable",
}
COST_COMPONENT_KEYS = (
    "runtimeCharges",
    "boundedConsumptionCharges",
    "fixedCharges",
    "residualRetentionCharges",
    "replacementCapacityCharges",
    "teardownReserve",
)
DOD_CITATION_PREFIXES = (
    "https://learn.microsoft.com/azure/azure-government/documentation-government-overview-dod",
    "https://learn.microsoft.com/azure/azure-government/compliance/azure-services-in-fedramp-auditscope",
    "https://learn.microsoft.com/intune/fundamentals/government-service",
)
LASR_LAYERS = {
    "knowledge",
    "data",
    "management-and-control",
    "trust-and-dependencies",
    "execution",
    "operating-system",
    "identity-and-session",
    "application",
    "network-and-service",
}
OBS_REF_RE = re.compile(r"^observations/[a-z0-9][a-z0-9._-]{0,120}\.yaml$")
ISO_UTC_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?Z$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_THREAT_IDS = [f"AVD-T{i:02d}" for i in range(1, 19)]


def is_https_no_userinfo_url(url):
    """Returns True when url is a non-empty https:// URL without whitespace or userinfo."""
    if not isinstance(url, str) or not url.startswith("https://") or any(ch.isspace() for ch in url):
        return False
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        return False
    return parsed.username is None and parsed.password is None and "@" not in parsed.netloc


def _is_real_number(val):
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _is_real_int(val):
    return isinstance(val, int) and not isinstance(val, bool)


def parse_iso_utc(value):
    """Strictly parses an ISO-8601 UTC timestamp and rejects invalid calendar dates."""
    if not isinstance(value, str):
        return None
    m = ISO_UTC_RE.fullmatch(value)
    if not m:
        return None
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7) or ""
    micro = int(frac[:6].ljust(6, "0")) if frac else 0
    try:
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=UTC)
    except ValueError:
        return None


def _is_safe_non_symlink_observation(root, obs_ref):
    """Returns (True, resolved_path, None) if obs_ref is a safe non-symlink file inside root/observations."""
    if not isinstance(obs_ref, str) or not OBS_REF_RE.fullmatch(obs_ref):
        return False, None, f"invalid observationRef {obs_ref!r}"
    root_path = Path(root)
    obs_dir = (root_path / "observations").resolve()
    rel_parts = Path(obs_ref).parts
    cur = root_path
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            return False, None, f"observationRef {obs_ref!r} traverses or targets a symlink"
    try:
        resolved = cur.resolve()
        resolved.relative_to(obs_dir)
    except ValueError:
        return False, None, f"observationRef {obs_ref!r} escapes observations/"
    if not resolved.is_file():
        return False, None, f"observationRef {obs_ref!r} does not exist"
    return True, resolved, None


def validate_class_b_observation(
    obs_doc,
    *,
    expected_threat_id=None,
    expected_cloud=None,
    proof_entry=None,
    now_utc=None,
    obs_schema=None,
    require_lab_verified=True,
):
    """Deterministic offline validator for Spec section 7.1 Class B observations."""
    errs = []
    if obs_schema is None:
        obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    obs_validator = Draft202012Validator(obs_schema)
    for e in sorted(obs_validator.iter_errors(obs_doc), key=lambda err: list(err.path))[:10]:
        errs.append(f"[schema] /{'/'.join(map(str, e.path))}: {e.message[:160]}")

    if not isinstance(obs_doc, dict):
        return errs or ["[schema] observation must be a YAML mapping"]

    if now_utc is None:
        now_dt = datetime.now(UTC)
    elif isinstance(now_utc, str):
        now_dt = parse_iso_utc(now_utc)
        if now_dt is None:
            errs.append(f"[invalid_now_utc] invalid now_utc {now_utc!r}")
            return errs
    else:
        now_dt = now_utc

    tid = obs_doc.get("threatId")
    cloud = obs_doc.get("cloud")
    clouds = obs_doc.get("clouds")

    if expected_threat_id is not None and tid != expected_threat_id:
        errs.append(f"[threat_mismatch] threatId {tid!r} != {expected_threat_id!r}")
    if expected_cloud is not None and cloud != expected_cloud:
        errs.append(f"[cloud_mismatch] cloud {cloud!r} != {expected_cloud!r}")

    if cloud == "commercial" and clouds != ["commercial"]:
        errs.append(f"[cloud_isolation] commercial observation must have clouds=['commercial'], got {clouds!r}")
    if cloud in SOVEREIGN_CLOUDS and clouds != ["usgov"]:
        errs.append(f"[cloud_isolation] sovereign observation ({cloud}) must have clouds=['usgov'], got {clouds!r}")
    if cloud in SOVEREIGN_CLOUDS and obs_doc.get("drillTool") == "stratus-red-team":
        errs.append(f"[unsupported_drill_tool] drillTool='stratus-red-team' is unsupported on {cloud}")

    if obs_doc.get("costEstimateSchema") != "written-cost-estimate/v2":
        errs.append(f"[cost_estimate_ref] costEstimateSchema must be 'written-cost-estimate/v2', got {obs_doc.get('costEstimateSchema')!r}")
    cost_ref = obs_doc.get("costEstimateRef")
    if not isinstance(cost_ref, str) or not cost_ref.strip():
        errs.append("[cost_estimate_ref] costEstimateRef must be a non-empty string")

    approval = obs_doc.get("goBatchApproval")
    approved_max = None
    if not isinstance(approval, dict):
        errs.append("[go_batch_approval] goBatchApproval must be an object")
    else:
        if not isinstance(approval.get("batchId"), str) or not approval["batchId"].strip():
            errs.append("[go_batch_approval] goBatchApproval.batchId must be non-empty")
        approved_max = approval.get("approvedMaximumUsd")
        if not _is_real_number(approved_max) or approved_max < 0:
            errs.append(f"[go_batch_approval] invalid approvedMaximumUsd {approved_max!r}")
            approved_max = None
        est_sha = approval.get("estimateSha256")
        if not isinstance(est_sha, str) or not HEX64_RE.fullmatch(est_sha):
            errs.append(f"[go_batch_approval] estimateSha256 must be 64-hex, got {est_sha!r}")

    components = obs_doc.get("costComponents")
    if not isinstance(components, dict):
        errs.append("[cost_components] costComponents must be an object")
    else:
        if set(components.keys()) != set(COST_COMPONENT_KEYS):
            errs.append(f"[cost_components] keys {sorted(components.keys())} != {sorted(COST_COMPONENT_KEYS)}")
        comp_values = []
        for k in COST_COMPONENT_KEYS:
            v = components.get(k)
            if not _is_real_number(v) or v < 0:
                errs.append(f"[cost_component_negative] costComponents.{k} must be a number >= 0, got {v!r}")
            else:
                comp_values.append(float(v))
        if approved_max is not None and len(comp_values) == len(COST_COMPONENT_KEYS):
            comp_sum = sum(comp_values)
            if abs(comp_sum - float(approved_max)) > 0.01:
                errs.append(
                    f"[cost_ceiling_mismatch] sum(costComponents)={comp_sum:.4f} != approvedMaximumUsd={float(approved_max):.4f}"
                )

    teardown = obs_doc.get("teardownResources")
    if not isinstance(teardown, list) or not teardown:
        errs.append("[teardown_empty] teardownResources must be a non-empty list")
    else:
        for idx, item in enumerate(teardown):
            if not isinstance(item, dict):
                errs.append(f"[teardown_item] teardownResources[{idx}] must be an object")
                continue
            outcome = item.get("outcome")
            if outcome not in TEARDOWN_OUTCOMES:
                errs.append(f"[teardown_outcome] teardownResources[{idx}] invalid outcome {outcome!r}")
                continue
            if require_lab_verified:
                if outcome in ("unexpected-leftover", "verification-unavailable"):
                    errs.append(f"[teardown_failed] teardownResources[{idx}] outcome={outcome!r} blocks lab_verified")
                if outcome == "residual-billable":
                    ledger = item.get("trackedLedgerRef")
                    if not isinstance(ledger, str) or not ledger.strip():
                        errs.append(f"[untracked_residual_billable] teardownResources[{idx}] residual-billable missing trackedLedgerRef")

    la_quota = obs_doc.get("laDailyQuotaGb")
    if not _is_real_number(la_quota) or la_quota <= 0:
        errs.append(f"[la_quota] laDailyQuotaGb must be > 0, got {la_quota!r}")
    la_cap_hit = obs_doc.get("laCapHit")
    det_outcome = obs_doc.get("detectionOutcome")
    if not isinstance(la_cap_hit, bool):
        errs.append(f"[la_cap_hit] laCapHit must be boolean, got {la_cap_hit!r}")
    if det_outcome not in ("detected", "undetected", "inconclusive"):
        errs.append(f"[detection_outcome] invalid detectionOutcome {det_outcome!r}")
    if la_cap_hit is True and det_outcome != "inconclusive":
        errs.append(f"[la_cap_hit_invalid_outcome] laCapHit=true requires detectionOutcome='inconclusive', got {det_outcome!r}")
    if require_lab_verified and (la_cap_hit is True or det_outcome == "inconclusive"):
        errs.append("[la_cap_hit_blocks_lab_verified] LA cap-hit / inconclusive detection blocks lab_verified")

    sc = obs_doc.get("sampleCount")
    if not _is_real_int(sc) or sc < 1:
        errs.append(f"[sample_count] sampleCount must be integer >= 1, got {sc!r}")
    elif require_lab_verified and sc < 5:
        errs.append(f"[sample_count_below_5] lab_verified requires sampleCount >= 5, got {sc!r}")

    cov_unit = obs_doc.get("sampleCoverageUnit")
    if not isinstance(cov_unit, str) or not cov_unit.strip():
        errs.append("[sample_coverage_unit] sampleCoverageUnit must be non-empty")

    neg_ok = obs_doc.get("negativeControlPassed")
    if not isinstance(neg_ok, bool):
        errs.append(f"[negative_control] negativeControlPassed must be boolean, got {neg_ok!r}")
    elif require_lab_verified and neg_ok is not True:
        errs.append("[negative_control_failed] lab_verified requires negativeControlPassed=true")

    for sha_key in ("federalAvdSha", "missionLzSha", "landingZoneSha"):
        sha_val = obs_doc.get(sha_key)
        if not isinstance(sha_val, str) or not HEX40_RE.fullmatch(sha_val):
            errs.append(f"[missing_target_sha] {sha_key} must be 40-char lowercase hex, got {sha_val!r}")
    os_ref = obs_doc.get("osImageRef")
    if not isinstance(os_ref, str) or not os_ref.strip():
        errs.append("[missing_os_image_ref] osImageRef must be non-empty")

    verified_dt = parse_iso_utc(obs_doc.get("verifiedUtc"))
    if verified_dt is None:
        errs.append(f"[invalid_verified_utc] invalid calendar verifiedUtc {obs_doc.get('verifiedUtc')!r}")
    reverify = obs_doc.get("reverifyAfterDays")
    if not _is_real_int(reverify) or not (1 <= reverify <= 365):
        errs.append(f"[reverify_bounds] reverifyAfterDays must be integer in 1..365, got {reverify!r}")

    if isinstance(proof_entry, dict):
        for shared_key in (
            "federalAvdSha",
            "missionLzSha",
            "landingZoneSha",
            "osImageRef",
            "proofManifestRef",
            "sampleCount",
            "negativeControlPassed",
            "verifiedUtc",
            "reverifyAfterDays",
        ):
            if shared_key in proof_entry and proof_entry.get(shared_key) != obs_doc.get(shared_key):
                errs.append(
                    f"[proof_observation_mismatch] proof.{shared_key}={proof_entry.get(shared_key)!r} != observation.{shared_key}={obs_doc.get(shared_key)!r}"
                )

    return errs


def validate_threat_register(doc, root=ROOT, now_utc=None, c38_schema=None, obs_schema=None):
    """Validates a C38 threat-register document (schema + cross-field + proofByCloud + Class B + freshness)."""
    errs = []
    if c38_schema is None:
        c38_schema = json.loads(C38_SCHEMA_PATH.read_text(encoding="utf-8"))
    if obs_schema is None:
        obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(c38_schema)
    for e in sorted(validator.iter_errors(doc), key=lambda err: list(err.path))[:10]:
        errs.append(f"schema /{'/'.join(map(str, e.path))}: {e.message[:160]}")

    if not isinstance(doc, dict):
        return errs or ["document must be an object"]

    if now_utc is None:
        now_dt = datetime.now(UTC)
    elif isinstance(now_utc, str):
        now_dt = parse_iso_utc(now_utc)
        if now_dt is None:
            errs.append(f"invalid now_utc {now_utc!r}")
            return errs
    else:
        now_dt = now_utc

    threats = doc.get("threats")
    if not isinstance(threats, list):
        return errs

    seen_threat_ids = set()
    for idx, entry in enumerate(threats):
        if not isinstance(entry, dict):
            continue
        tid = entry.get("id", f"threats[{idx}]")
        if tid in seen_threat_ids:
            errs.append(f"{tid}: duplicate threat id")
        seen_threat_ids.add(tid)

        for layer_name in entry.get("lasrLayers") or []:
            if layer_name not in LASR_LAYERS:
                errs.append(f"{tid}: unknown lasrLayer {layer_name!r}")

        parity = entry.get("cloudParity") or {}
        if set(parity.keys()) != CLOUD_PARITY_KEYS:
            errs.append(f"{tid}: cloudParity keys {sorted(parity.keys())} != {sorted(CLOUD_PARITY_KEYS)}")
        if parity.get("secretTopSecretNote") != SECRET_TOP_SECRET_NOTE:
            errs.append(f"{tid}: cloudParity.secretTopSecretNote mismatch")

        for link in entry.get("evidenceLinks") or []:
            url = link.get("url") if isinstance(link, dict) else None
            if not isinstance(url, str) or not url.startswith("https://"):
                errs.append(f"{tid}: evidenceLink url must start with https:// ({url!r})")
                continue
            if not is_https_no_userinfo_url(url):
                errs.append(f"{tid}: evidenceLink url must not contain userinfo ({url!r})")

        seen_controls = set()
        for ctrl in entry.get("controls") or []:
            if not isinstance(ctrl, dict):
                continue
            cid = ctrl.get("controlId")
            if cid in seen_controls:
                errs.append(f"{tid}: duplicate controlId {cid!r}")
            seen_controls.add(cid)
            if ctrl.get("waivable") is False and ctrl.get("enforcementPath") == "waiver-or-block":
                errs.append(f"{tid}/{cid}: waivable=false must not use enforcementPath='waiver-or-block'")
            if ctrl.get("enforcementState") == "report-only" and ctrl.get("defaultEnabled") is True:
                errs.append(f"{tid}/{cid}: enforcementState='report-only' must not have defaultEnabled=true")

        contain = entry.get("contain") or {}
        l2 = contain.get("l2Playbook")
        if l2 not in (None, "P1", "P2", "P3"):
            errs.append(f"{tid}: contain.l2Playbook {l2!r} invalid (P4 must map to l3Checklist)")
        if tid == "AVD-T18":
            local_chk = contain.get("localCheck")
            if l2 is not None or not isinstance(local_chk, str) or not local_chk.strip():
                errs.append("AVD-T18: contain.l2Playbook must be null and contain.localCheck must be non-empty")

        proof_by_cloud = entry.get("proofByCloud") or {}
        for cloud in CLOUDS:
            proof = proof_by_cloud.get(cloud)
            if not isinstance(proof, dict):
                errs.append(f"{tid}/{cloud}: missing proofByCloud entry")
                continue
            status = proof.get("status")
            freshness = "none"

            if status == "static_verified":
                if parity.get(cloud) == "N/A":
                    errs.append(f"{tid}/{cloud}: static_verified cannot promote a cloudParity='N/A' plane")
                ci_ref = proof.get("ciRef")
                if not is_https_no_userinfo_url(ci_ref):
                    errs.append(f"{tid}/{cloud}: static_verified requires https:// ciRef without userinfo ({ci_ref!r})")
                if not isinstance(proof.get("testRef"), str) or not proof["testRef"].strip():
                    errs.append(f"{tid}/{cloud}: static_verified requires non-empty testRef")
            elif status == "lab_verified":
                if parity.get(cloud) == "N/A":
                    errs.append(f"{tid}/{cloud}: lab_verified cannot promote a cloudParity='N/A' plane")
                obs_ref = proof.get("observationRef")
                ok_obs, resolved_obs, obs_err = _is_safe_non_symlink_observation(root, obs_ref)
                if not ok_obs:
                    errs.append(f"{tid}/{cloud}: {obs_err}")
                else:
                    try:
                        obs_doc = yaml.safe_load(resolved_obs.read_text(encoding="utf-8"))
                    except (OSError, yaml.YAMLError) as exc:
                        errs.append(f"{tid}/{cloud}: unreadable observationRef {obs_ref!r}: {exc}")
                        obs_doc = None
                    if not isinstance(obs_doc, dict):
                        errs.append(f"{tid}/{cloud}: observationRef {obs_ref!r} must parse to a YAML mapping")
                    else:
                        obs_errs = validate_class_b_observation(
                            obs_doc,
                            expected_threat_id=tid,
                            expected_cloud=cloud,
                            proof_entry=proof,
                            now_utc=now_dt,
                            obs_schema=obs_schema,
                            require_lab_verified=True,
                        )
                        for oerr in obs_errs:
                            errs.append(f"{tid}/{cloud}: observationRef {obs_ref!r}: {oerr}")

                has_manifest = isinstance(proof.get("proofManifestRef"), str) and bool(proof["proofManifestRef"].strip())
                has_targets = all(
                    isinstance(proof.get(k), str) and bool(HEX40_RE.fullmatch(proof[k]))
                    for k in ("federalAvdSha", "missionLzSha", "landingZoneSha")
                ) and isinstance(proof.get("osImageRef"), str) and bool(proof["osImageRef"].strip())
                if not (has_manifest or has_targets):
                    errs.append(f"{tid}/{cloud}: lab_verified requires proofManifestRef or all 4 target SHAs/osImageRef")

                sc = proof.get("sampleCount")
                if not isinstance(sc, int) or isinstance(sc, bool) or sc < 5:
                    errs.append(f"{tid}/{cloud}: lab_verified requires integer sampleCount >= 5")
                if proof.get("negativeControlPassed") is not True:
                    errs.append(f"{tid}/{cloud}: lab_verified requires negativeControlPassed=true")

                verified_dt = parse_iso_utc(proof.get("verifiedUtc"))
                if verified_dt is None:
                    errs.append(f"{tid}/{cloud}: lab_verified has invalid calendar verifiedUtc {proof.get('verifiedUtc')!r}")

                reverify = proof.get("reverifyAfterDays")
                if not isinstance(reverify, int) or isinstance(reverify, bool) or not (1 <= reverify <= 365):
                    errs.append(f"{tid}/{cloud}: lab_verified requires integer reverifyAfterDays in 1..365")
                elif verified_dt is not None:
                    freshness = "current" if (verified_dt + timedelta(days=reverify) > now_dt) else "expired"
            elif status != "not_assessed":
                errs.append(f"{tid}/{cloud}: invalid proofByCloud status {status!r}")

            if parity.get(cloud) == "Verified" and (status != "lab_verified" or freshness != "current"):
                errs.append(
                    f"{tid}/{cloud}: cloudParity='Verified' requires proofByCloud.status='lab_verified' "
                    f"with freshness='current' (got status={status!r}, freshness={freshness!r})"
                )
    return errs


def check_live_register(c38_schema, obs_schema=None):
    """Checks live threat-register.yaml <-> threat-register.json and Wave 4 invariants."""
    errs = []
    yaml_path = ROOT / "threat-register.yaml"
    json_path = ROOT / "threat-register.json"
    lasr_path = ROOT / "references" / "lasr.yaml"

    yaml_doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    json_text = json_path.read_text(encoding="utf-8")
    json_doc = json.loads(json_text)

    expected_json_text = json.dumps(yaml_doc, indent=2, ensure_ascii=True, default=str) + "\n"
    if json_text != expected_json_text or yaml_doc != json_doc:
        errs.append("threat-register.yaml and threat-register.json are out of sync")

    # Verify LASR layer set alignment against schema enum and references/lasr.yaml.
    lasr_doc = yaml.safe_load(lasr_path.read_text(encoding="utf-8")) or {}
    lasr_claims_text = " ".join(str(c.get("says", "")) for c in lasr_doc.get("claims") or []).lower()
    if "nine architectural layers" not in lasr_claims_text:
        errs.append("references/lasr.yaml no longer documents nine architectural layers")
    schema_lasr = set(c38_schema["$defs"]["threatEntry"]["properties"]["lasrLayers"]["items"]["enum"])
    if schema_lasr != LASR_LAYERS:
        errs.append(f"C38 schema lasrLayers enum {sorted(schema_lasr)} != expected 9 LASR layers")

    errs.extend(validate_threat_register(json_doc, root=ROOT, c38_schema=c38_schema, obs_schema=obs_schema))

    threats = json_doc.get("threats") or []
    got_ids = [t.get("id") for t in threats]
    if sorted(got_ids) != EXPECTED_THREAT_IDS:
        errs.append(f"expected AVD-T01..AVD-T18, got {got_ids!r}")

    for t in threats:
        tid = t.get("id")
        pbc = t.get("proofByCloud") or {}
        parity = t.get("cloudParity") or {}
        ev_links = t.get("evidenceLinks") or []

        if tid == "AVD-T05" and parity.get("m365-gcch") != "Documented":
            errs.append(f"AVD-T05: cloudParity.m365-gcch must be 'Documented', got {parity.get('m365-gcch')!r}")
        if tid == "AVD-T18":
            builtin_link = next((lk for lk in ev_links if lk.get("id") == "avd-t18-learn-policy-builtins"), None)
            if not builtin_link or builtin_link.get("type") != "learn" or not str(builtin_link.get("url", "")).startswith("https://learn.microsoft.com/"):
                errs.append(f"AVD-T18: avd-t18-learn-policy-builtins must be type='learn' with learn.microsoft.com URL, got {builtin_link!r}")
        if parity.get("dod") in ("Documented", "Partial"):
            has_dod_cite = any(
                lk.get("type") == "learn" and any(str(lk.get("url", "")).startswith(pref) for pref in DOD_CITATION_PREFIXES)
                for lk in ev_links
            )
            if not has_dod_cite:
                errs.append(f"{tid}: cloudParity.dod={parity.get('dod')!r} requires a DoD-covering learn evidenceLink")

        for cloud in CLOUDS:
            proof = pbc.get(cloud) or {}
            status = proof.get("status")
            if status == "static_verified":
                if not is_https_no_userinfo_url(proof.get("ciRef")):
                    errs.append(f"{tid}/{cloud}: static_verified requires https:// ciRef without userinfo")
                if not isinstance(proof.get("testRef"), str) or not proof["testRef"].strip():
                    errs.append(f"{tid}/{cloud}: static_verified requires non-empty testRef")
                if parity.get(cloud) == "N/A":
                    errs.append(f"{tid}/{cloud}: static_verified must not target cloudParity='N/A'")
            elif status == "lab_verified":
                errs.append(f"{tid}/{cloud}: Wave 4 Track B must not promote live register entries to lab_verified")
            elif status != "not_assessed":
                errs.append(f"{tid}/{cloud}: unexpected status {status!r}")
            if parity.get(cloud) == "Verified":
                errs.append(f"{tid}/{cloud}: live cloudParity must not be 'Verified' without live Class B lab verification")

    live_controls = {
        (t.get("id"), c.get("controlId"))
        for t in threats
        for c in (t.get("controls") or [])
    }
    tr_ex_path = ROOT / "contracts" / "examples" / "assess" / "threat-register.example.json"
    tr_ex = json.loads(tr_ex_path.read_text(encoding="utf-8"))
    for ex_t in tr_ex.get("threats") or []:
        ex_tid = ex_t.get("id")
        for ex_c in ex_t.get("controls") or []:
            ex_cid = ex_c.get("controlId")
            if (ex_tid, ex_cid) not in live_controls:
                errs.append(f"threat-register.example.json: ({ex_tid}, {ex_cid}) does not resolve in threat-register.json")

    tt_ex_path = ROOT / "contracts" / "examples" / "assess" / "threat-triage.example.json"
    tt_ex = json.loads(tt_ex_path.read_text(encoding="utf-8"))
    for f_entry in tt_ex.get("findings") or []:
        f_tid = f_entry.get("threatId")
        f_cid = f_entry.get("controlId")
        if (f_tid, f_cid) not in live_controls:
            errs.append(f"threat-triage.example.json: ({f_tid}, {f_cid}) does not resolve in threat-register.json")

    return errs, json_doc


def _apply_mutations(doc, mutations):
    out = copy.deepcopy(doc)
    for m in mutations or []:
        cur = out
        path = m["path"]
        for key in path[:-1]:
            cur = cur[key]
        if m["op"] == "set":
            cur[path[-1]] = copy.deepcopy(m["value"])
        elif m["op"] == "del":
            if isinstance(cur, dict):
                cur.pop(path[-1], None)
            elif isinstance(cur, list):
                cur.pop(path[-1])
        else:
            raise ValueError(f"unsupported mutation op {m['op']!r}")
    return out


def run_class_b_conformance_tests(c38_schema, obs_schema, base_doc):
    """Runs positive and negative Class B / Wave 4 falsifier conformance tests."""
    errs = []
    fixture = json.loads(CLASS_B_FIXTURE_PATH.read_text(encoding="utf-8"))
    now_dt = parse_iso_utc(fixture["nowUtc"])
    base_obs = fixture["baseObservation"]
    obs_validator = Draft202012Validator(obs_schema)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        obs_dir = tmp_root / "observations"
        obs_dir.mkdir(parents=True)

        for case in fixture.get("cases") or []:
            cid = case["id"]
            obs_doc = _apply_mutations(base_obs, case.get("mutations"))
            kind = case["kind"]

            if kind == "observation":
                schema_ok = obs_validator.is_valid(obs_doc)
                if schema_ok != case["expectSchemaValid"]:
                    errs.append(f"conformance {cid}: schema valid={schema_ok}, expected {case['expectSchemaValid']}")

                expected_cloud = case.get("expectedCloud", obs_doc.get("cloud"))
                got_errs = validate_class_b_observation(
                    obs_doc,
                    expected_threat_id="AVD-T11",
                    expected_cloud=expected_cloud,
                    now_utc=now_dt,
                    obs_schema=obs_schema,
                    require_lab_verified=True,
                )
                if case["expectLabVerifiedValid"]:
                    if got_errs:
                        errs.append(f"conformance {cid}: expected valid, got {got_errs}")
                else:
                    tag = case["expectErrorTag"]
                    if not any(f"[{tag}]" in msg for msg in got_errs):
                        errs.append(f"conformance {cid}: expected tag [{tag}], got {got_errs}")

                # Also verify end-to-end rejection through validate_threat_register when expectedCloud is set.
                obs_path = obs_dir / f"{cid}.yaml"
                obs_path.write_text(yaml.safe_dump(obs_doc, sort_keys=False), encoding="utf-8")
                reg_doc = copy.deepcopy(base_doc)
                t11 = next(t for t in reg_doc["threats"] if t.get("id") == "AVD-T11")
                target_cloud = case.get("expectedCloud", "commercial")
                t11["cloudParity"][target_cloud] = "Verified"
                t11["proofByCloud"][target_cloud] = {
                    "status": "lab_verified",
                    "observationRef": f"observations/{cid}.yaml",
                    "proofManifestRef": obs_doc.get("proofManifestRef", "evidence/bm-20261230-t11-comm.json"),
                    "sampleCount": obs_doc.get("sampleCount", 5) if isinstance(obs_doc.get("sampleCount"), int) and obs_doc.get("sampleCount", 0) >= 5 else 5,
                    "negativeControlPassed": True,
                    "verifiedUtc": obs_doc.get("verifiedUtc", "2026-12-20T00:00:00Z"),
                    "reverifyAfterDays": obs_doc.get("reverifyAfterDays", 30) if isinstance(obs_doc.get("reverifyAfterDays"), int) and 1 <= obs_doc.get("reverifyAfterDays", 0) <= 365 else 30,
                }
                reg_errs = validate_threat_register(reg_doc, root=tmp_root, now_utc=now_dt, c38_schema=c38_schema, obs_schema=obs_schema)
                if case["expectLabVerifiedValid"]:
                    if reg_errs:
                        errs.append(f"conformance {cid} (register): expected valid, got {reg_errs}")
                else:
                    tag = case["expectErrorTag"]
                    if not any(f"[{tag}]" in msg or "N/A" in msg for msg in reg_errs):
                        errs.append(f"conformance {cid} (register): expected tag [{tag}] or N/A rejection, got {reg_errs}")

            elif kind == "register":
                obs_path = obs_dir / f"{cid}.yaml"
                obs_path.write_text(yaml.safe_dump(obs_doc, sort_keys=False), encoding="utf-8")
                reg_doc = copy.deepcopy(base_doc)
                t11 = next(t for t in reg_doc["threats"] if t.get("id") == "AVD-T11")
                t11["cloudParity"]["commercial"] = "Verified"
                t11["proofByCloud"]["commercial"] = {
                    "status": "lab_verified",
                    "observationRef": f"observations/{cid}.yaml",
                    "proofManifestRef": obs_doc["proofManifestRef"],
                    "sampleCount": obs_doc["sampleCount"],
                    "negativeControlPassed": obs_doc["negativeControlPassed"],
                    "verifiedUtc": obs_doc["verifiedUtc"],
                    "reverifyAfterDays": obs_doc["reverifyAfterDays"],
                }
                reg_errs = validate_threat_register(reg_doc, root=tmp_root, now_utc=now_dt, c38_schema=c38_schema, obs_schema=obs_schema)
                if case["expectValid"]:
                    if reg_errs:
                        errs.append(f"conformance {cid}: expected valid, got {reg_errs}")
                else:
                    needle = case["expectErrorTag"]
                    if not any(needle in msg for msg in reg_errs):
                        errs.append(f"conformance {cid}: expected failure containing {needle!r}, got {reg_errs}")

    return errs


def run_unit_tests(c38_schema, c39_schema, base_doc, obs_schema=None):
    """Runs positive and negative unit tests for C38 proofByCloud/cross-field rules and C39 conformance."""
    errs = []
    if obs_schema is None:
        obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    now = datetime(2026, 12, 29, 18, 0, 0, tzinfo=UTC)
    fixture_base_obs = json.loads(CLASS_B_FIXTURE_PATH.read_text(encoding="utf-8"))["baseObservation"]

    def make_obs(obs_id, **overrides):
        doc = copy.deepcopy(fixture_base_obs)
        doc["id"] = obs_id
        doc["threatId"] = "AVD-T01"
        doc["proofManifestRef"] = "evidence/bm-20261229-t01-comm.json"
        doc.update(overrides)
        return doc

    def expect_ok(label, doc, root):
        got = validate_threat_register(doc, root=root, now_utc=now, c38_schema=c38_schema, obs_schema=obs_schema)
        if got:
            errs.append(f"unit {label}: expected valid, got {got}")

    def expect_fail(label, doc, root, needle):
        got = validate_threat_register(doc, root=root, now_utc=now, c38_schema=c38_schema, obs_schema=obs_schema)
        if not got or not any(needle in g for g in got):
            errs.append(f"unit {label}: expected failure containing {needle!r}, got {got}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        obs_dir = tmp_root / "observations"
        obs_dir.mkdir(parents=True)
        obs_t01 = make_obs("obs-avd-t01-comm")
        obs_file = obs_dir / "obs-avd-t01-comm.yaml"
        obs_file.write_text(yaml.safe_dump(obs_t01, sort_keys=False), encoding="utf-8")

        # 1. Valid static_verified and fail-closed checks on N/A and non-https/userinfo ciRef
        d_static = copy.deepcopy(base_doc)
        d_static["threats"][0]["proofByCloud"]["commercial"] = {
            "status": "static_verified",
            "ciRef": "https://github.com/avd-ops/avd-assess/actions/runs/1",
            "testRef": "tests/check_threat_register.py",
        }
        expect_ok("static_verified valid", d_static, tmp_root)

        d_static_no_ci = copy.deepcopy(d_static)
        d_static_no_ci["threats"][0]["proofByCloud"]["commercial"].pop("ciRef")
        expect_fail("static_verified missing ciRef", d_static_no_ci, tmp_root, "ciRef")

        d_static_http_ci = copy.deepcopy(d_static)
        d_static_http_ci["threats"][0]["proofByCloud"]["commercial"]["ciRef"] = "http" + "://github.com/avd-ops/avd-assess/actions/runs/1"
        expect_fail("static_verified http ciRef", d_static_http_ci, tmp_root, "ciRef")

        d_static_userinfo_ci = copy.deepcopy(d_static)
        d_static_userinfo_ci["threats"][0]["proofByCloud"]["commercial"]["ciRef"] = "https://" + "user" + "@" + "github.com/avd-ops/avd-assess/actions/runs/1"
        expect_fail("static_verified userinfo ciRef", d_static_userinfo_ci, tmp_root, "ciRef")

        d_static_no_test = copy.deepcopy(d_static)
        d_static_no_test["threats"][0]["proofByCloud"]["commercial"].pop("testRef")
        expect_fail("static_verified missing testRef", d_static_no_test, tmp_root, "testRef")

        d_static_na = copy.deepcopy(base_doc)
        d_static_na["threats"][0]["proofByCloud"]["azure-usgov"] = {
            "status": "static_verified",
            "ciRef": "https://github.com/avd-ops/avd-assess/actions/runs/1",
            "testRef": "tests/check_threat_register.py",
        }
        expect_fail("static_verified on N/A plane", d_static_na, tmp_root, "cloudParity='N/A'")

        # 2. Valid lab_verified + Verified cloudParity (both proofManifestRef and 4-SHA variants)
        d_lab = copy.deepcopy(base_doc)
        d_lab["threats"][0]["cloudParity"]["commercial"] = "Verified"
        d_lab["threats"][0]["proofByCloud"]["commercial"] = {
            "status": "lab_verified",
            "observationRef": "observations/obs-avd-t01-comm.yaml",
            "proofManifestRef": "evidence/bm-20261229-t01-comm.json",
            "sampleCount": 5,
            "negativeControlPassed": True,
            "verifiedUtc": "2026-12-20T00:00:00Z",
            "reverifyAfterDays": 30,
        }
        expect_ok("lab_verified valid with proofManifestRef", d_lab, tmp_root)

        d_lab_shas = copy.deepcopy(d_lab)
        d_lab_shas["threats"][0]["proofByCloud"]["commercial"].pop("proofManifestRef")
        d_lab_shas["threats"][0]["proofByCloud"]["commercial"].update({
            "federalAvdSha": obs_t01["federalAvdSha"],
            "missionLzSha": obs_t01["missionLzSha"],
            "landingZoneSha": obs_t01["landingZoneSha"],
            "osImageRef": obs_t01["osImageRef"],
        })
        expect_ok("lab_verified valid with 4 target refs", d_lab_shas, tmp_root)

        d_lab_sha_mismatch = copy.deepcopy(d_lab_shas)
        d_lab_sha_mismatch["threats"][0]["proofByCloud"]["commercial"]["federalAvdSha"] = "f" * 40
        expect_fail("lab_verified mismatched federalAvdSha vs observation", d_lab_sha_mismatch, tmp_root, "proof_observation_mismatch")

        # Missing observationRef target
        d_missing_obs = copy.deepcopy(d_lab)
        d_missing_obs["threats"][0]["proofByCloud"]["commercial"]["observationRef"] = "observations/does-not-exist.yaml"
        expect_fail("lab_verified missing observation file", d_missing_obs, tmp_root, "does not exist")

        # Path traversal observationRef
        d_trav_obs = copy.deepcopy(d_lab)
        d_trav_obs["threats"][0]["proofByCloud"]["commercial"]["observationRef"] = "observations/../threat-register.yaml"
        expect_fail("lab_verified path traversal observationRef", d_trav_obs, tmp_root, "observationRef")

        # Symlink refusal: test real symlink when OS allows, and deterministic mock fallback otherwise.
        sym_obs = obs_dir / "obs-symlink.yaml"
        symlink_tested = False
        try:
            os.symlink(obs_file, sym_obs)
            d_sym = copy.deepcopy(d_lab)
            d_sym["threats"][0]["proofByCloud"]["commercial"]["observationRef"] = "observations/obs-symlink.yaml"
            expect_fail("lab_verified symlink observationRef", d_sym, tmp_root, "symlink")
            symlink_tested = True
        except OSError:
            pass
        if not symlink_tested:
            with mock.patch.object(Path, "is_symlink", autospec=True, side_effect=lambda p: p.name == "obs-avd-t01-comm.yaml"):
                expect_fail("lab_verified symlink observationRef (mocked)", d_lab, tmp_root, "symlink")

        # Mismatched threatId and mismatched cloud inside observation YAML
        obs_bad_tid = obs_dir / "obs-bad-tid.yaml"
        obs_bad_tid.write_text(yaml.safe_dump(make_obs("obs-bad-tid", threatId="AVD-T02"), sort_keys=False), encoding="utf-8")
        d_bad_tid = copy.deepcopy(d_lab)
        d_bad_tid["threats"][0]["proofByCloud"]["commercial"]["observationRef"] = "observations/obs-bad-tid.yaml"
        expect_fail("lab_verified mismatched threatId", d_bad_tid, tmp_root, "threatId")

        obs_bad_cloud = obs_dir / "obs-bad-cloud.yaml"
        obs_bad_cloud.write_text(yaml.safe_dump(make_obs("obs-bad-cloud", cloud="azure-usgov", clouds=["usgov"]), sort_keys=False), encoding="utf-8")
        d_bad_cloud = copy.deepcopy(d_lab)
        d_bad_cloud["threats"][0]["proofByCloud"]["commercial"]["observationRef"] = "observations/obs-bad-cloud.yaml"
        expect_fail("lab_verified mismatched cloud", d_bad_cloud, tmp_root, "cloud")

        # sampleCount < 5, negativeControlPassed=false, missing manifest/shas, invalid calendar verifiedUtc, reverify bounds
        d_low_n = copy.deepcopy(d_lab)
        d_low_n["threats"][0]["proofByCloud"]["commercial"]["sampleCount"] = 4
        expect_fail("lab_verified sampleCount < 5", d_low_n, tmp_root, "sampleCount")

        d_neg_ctrl = copy.deepcopy(d_lab)
        d_neg_ctrl["threats"][0]["proofByCloud"]["commercial"]["negativeControlPassed"] = False
        expect_fail("lab_verified negativeControlPassed=false", d_neg_ctrl, tmp_root, "negativeControlPassed")

        d_no_manifest = copy.deepcopy(d_lab)
        d_no_manifest["threats"][0]["proofByCloud"]["commercial"].pop("proofManifestRef")
        expect_fail("lab_verified missing manifest and SHAs", d_no_manifest, tmp_root, "proofManifestRef")

        d_bad_date = copy.deepcopy(d_lab)
        d_bad_date["threats"][0]["proofByCloud"]["commercial"]["verifiedUtc"] = "2026-02-30T00:00:00Z"
        expect_fail("lab_verified invalid calendar verifiedUtc", d_bad_date, tmp_root, "verifiedUtc")

        d_bad_reverify = copy.deepcopy(d_lab)
        d_bad_reverify["threats"][0]["proofByCloud"]["commercial"]["reverifyAfterDays"] = 366
        expect_fail("lab_verified reverifyAfterDays > 365", d_bad_reverify, tmp_root, "reverifyAfterDays")

        # Verified cloudParity rejected when expired, static_verified, or not_assessed
        obs_expired = obs_dir / "obs-expired.yaml"
        obs_expired.write_text(yaml.safe_dump(make_obs("obs-expired", verifiedUtc="2026-11-29T18:00:00Z"), sort_keys=False), encoding="utf-8")
        d_expired = copy.deepcopy(d_lab)
        d_expired["threats"][0]["proofByCloud"]["commercial"]["observationRef"] = "observations/obs-expired.yaml"
        d_expired["threats"][0]["proofByCloud"]["commercial"]["verifiedUtc"] = "2026-11-29T18:00:00Z"
        d_expired["threats"][0]["proofByCloud"]["commercial"]["reverifyAfterDays"] = 30
        expect_fail("Verified with expired freshness", d_expired, tmp_root, "freshness='expired'")

        d_static_verified_parity = copy.deepcopy(d_static)
        d_static_verified_parity["threats"][0]["cloudParity"]["commercial"] = "Verified"
        expect_fail("Verified with static_verified", d_static_verified_parity, tmp_root, "cloudParity='Verified'")

        d_not_assessed_parity = copy.deepcopy(base_doc)
        d_not_assessed_parity["threats"][0]["proofByCloud"]["commercial"] = {"status": "not_assessed"}
        d_not_assessed_parity["threats"][0]["cloudParity"]["commercial"] = "Verified"
        expect_fail("Verified with not_assessed", d_not_assessed_parity, tmp_root, "cloudParity='Verified'")

        # waivable=false + waiver-or-block, report-only + defaultEnabled=true, P4 in l2Playbook, userinfo URL
        d_waiver_floor = copy.deepcopy(base_doc)
        d_waiver_floor["threats"][0]["controls"][0]["waivable"] = False
        d_waiver_floor["threats"][0]["controls"][0]["enforcementPath"] = "waiver-or-block"
        expect_fail("waivable=false with waiver-or-block", d_waiver_floor, tmp_root, "waiver-or-block")

        d_report_only = copy.deepcopy(base_doc)
        d_report_only["threats"][0]["controls"][0]["enforcementState"] = "report-only"
        d_report_only["threats"][0]["controls"][0]["defaultEnabled"] = True
        expect_fail("report-only with defaultEnabled=true", d_report_only, tmp_root, "report-only")

        d_p4 = copy.deepcopy(base_doc)
        d_p4["threats"][0]["contain"]["l2Playbook"] = "P4"
        expect_fail("P4 in l2Playbook", d_p4, tmp_root, "l2Playbook")

        d_t18_p3 = copy.deepcopy(base_doc)
        t18 = next(t for t in d_t18_p3["threats"] if t.get("id") == "AVD-T18")
        t18["contain"]["l2Playbook"] = "P3"
        expect_fail("AVD-T18 with l2Playbook=P3", d_t18_p3, tmp_root, "AVD-T18: contain.l2Playbook must be null")

        d_userinfo = copy.deepcopy(base_doc)
        d_userinfo["threats"][0]["evidenceLinks"][0]["url"] = "https://" + "user" + "@" + "example.org/doc"
        expect_fail("evidenceLink url with userinfo", d_userinfo, tmp_root, "userinfo")

        # Duplicate threat ID & duplicate controlId
        d_dup_tid = copy.deepcopy(base_doc)
        d_dup_tid["threats"].append(copy.deepcopy(d_dup_tid["threats"][0]))
        expect_fail("duplicate threat id", d_dup_tid, tmp_root, "duplicate threat id")

        d_dup_cid = copy.deepcopy(base_doc)
        d_dup_cid["threats"][0]["controls"].append(copy.deepcopy(d_dup_cid["threats"][0]["controls"][0]))
        expect_fail("duplicate controlId", d_dup_cid, tmp_root, "duplicate controlId")

        # YAML non-finite float (.nan / .inf) rejection in Class B cost and LA quota fields
        base_yaml = yaml.safe_dump(obs_t01, sort_keys=False)
        for label, needle, mut_fn in (
            (
                "yaml runtimeCharges=.nan",
                "[cost_component_negative]",
                lambda s: s.replace("runtimeCharges: 1.5", "runtimeCharges: .nan"),
            ),
            (
                "yaml runtimeCharges=.inf and approvedMaximumUsd=.inf",
                "[cost_component_negative]",
                lambda s: s.replace("runtimeCharges: 1.5", "runtimeCharges: .inf").replace("approvedMaximumUsd: 4.5", "approvedMaximumUsd: .inf"),
            ),
            (
                "yaml laDailyQuotaGb=.inf",
                "[la_quota]",
                lambda s: s.replace("laDailyQuotaGb: 0.023", "laDailyQuotaGb: .inf"),
            ),
            (
                "yaml laDailyQuotaGb=.nan",
                "[la_quota]",
                lambda s: s.replace("laDailyQuotaGb: 0.023", "laDailyQuotaGb: .nan"),
            ),
        ):
            parsed_obs = yaml.safe_load(mut_fn(base_yaml))
            got_obs_errs = validate_class_b_observation(
                parsed_obs,
                expected_threat_id="AVD-T01",
                expected_cloud="commercial",
                now_utc=now,
                obs_schema=obs_schema,
                require_lab_verified=True,
            )
            if not got_obs_errs or not any(needle in msg for msg in got_obs_errs):
                errs.append(f"unit {label}: expected failure containing {needle!r}, got {got_obs_errs}")

    # C39 threat-triage.schema.json conformance tests
    c39v = Draft202012Validator(c39_schema)
    c39_ex = json.loads((ROOT / "contracts" / "examples" / "assess" / "threat-triage.example.json").read_text(encoding="utf-8"))
    if not c39v.is_valid(c39_ex):
        errs.append(f"C39 example failed schema validation: {[e.message for e in c39v.iter_errors(c39_ex)]}")

    for az, gr in (("commercial", "commercial"), ("azure-usgov", "m365-gcch"), ("azure-dod", "m365-dod"), ("azure-usgov", "none")):
        ok_env = copy.deepcopy(c39_ex)
        ok_env["environment"] = {"azureCloud": az, "graphCloud": gr}
        if not c39v.is_valid(ok_env):
            errs.append(f"C39 rejected valid environment {(az, gr)!r}")

    for bad_label, mutate in (
        ("invalid azureCloud usgov", lambda d: d["environment"].__setitem__("azureCloud", "usgov")),
        ("invalid azureCloud m365-gcch", lambda d: d["environment"].__setitem__("azureCloud", "m365-gcch")),
        ("invalid graphCloud azure-usgov", lambda d: d["environment"].__setitem__("graphCloud", "azure-usgov")),
        ("blocked missing blockedReason", lambda d: d["findings"][2].pop("blockedReason", None)),
        ("insufficient_evidence missing blockedReason", lambda d: (d["findings"][0].__setitem__("status", "insufficient_evidence"), d["findings"][0].pop("blockedReason", None))),
        ("extra root property", lambda d: d.__setitem__("extraProp", True)),
        ("extra finding property", lambda d: d["findings"][0].__setitem__("extraProp", True)),
    ):
        bad_c39 = copy.deepcopy(c39_ex)
        mutate(bad_c39)
        if c39v.is_valid(bad_c39):
            errs.append(f"C39 accepted invalid doc ({bad_label})")

    ok_insuff = copy.deepcopy(c39_ex)
    ok_insuff["findings"][0]["status"] = "insufficient_evidence"
    ok_insuff["findings"][0]["blockedReason"] = "C11 snapshot missing conditional access telemetry."
    if not c39v.is_valid(ok_insuff):
        errs.append("C39 rejected insufficient_evidence with blockedReason")

    errs.extend(run_class_b_conformance_tests(c38_schema, obs_schema, base_doc))
    return errs


def main():
    c38_schema = json.loads(C38_SCHEMA_PATH.read_text(encoding="utf-8"))
    c39_schema = json.loads(C39_SCHEMA_PATH.read_text(encoding="utf-8"))
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors, live_doc = check_live_register(c38_schema, obs_schema=obs_schema)
    errors.extend(run_unit_tests(c38_schema, c39_schema, live_doc, obs_schema=obs_schema))
    if errors:
        print("\n".join(errors))
        print(f"RESULT FAIL ({len(errors)} errors)")
        return 1
    threats = live_doc.get("threats") or []
    controls_count = sum(len(t.get("controls") or []) for t in threats)
    print(f"RESULT PASS ({len(threats)} threats, {controls_count} controls, C38/C39/Class-B unit tests passed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
