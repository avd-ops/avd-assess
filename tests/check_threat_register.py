#!/usr/bin/env python3
"""Checks the C38 threat register (threat-register.yaml -> threat-register.json) and C39 threat triage
schema conformance, including two-tier proofByCloud verification and freshness invariants.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import json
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

CLOUDS = ("commercial", "azure-usgov", "m365-gcch", "dod")
CLOUD_PARITY_KEYS = {"commercial", "azure-usgov", "m365-gcch", "dod", "secretTopSecretNote"}
SECRET_TOP_SECRET_NOTE = "not publicly documented -- verify with Microsoft account team"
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
EXPECTED_THREAT_IDS = [f"AVD-T{i:02d}" for i in range(1, 19)]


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


def validate_threat_register(doc, root=ROOT, now_utc=None, c38_schema=None):
    """Validates a C38 threat-register document (schema + cross-field + proofByCloud + freshness)."""
    errs = []
    if c38_schema is None:
        c38_schema = json.loads(C38_SCHEMA_PATH.read_text(encoding="utf-8"))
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
            parsed = urlsplit(url)
            if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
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
                if not isinstance(proof.get("ciRef"), str) or not proof["ciRef"].strip():
                    errs.append(f"{tid}/{cloud}: static_verified requires non-empty ciRef")
                if not isinstance(proof.get("testRef"), str) or not proof["testRef"].strip():
                    errs.append(f"{tid}/{cloud}: static_verified requires non-empty testRef")
            elif status == "lab_verified":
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
                        if obs_doc.get("threatId") != tid:
                            errs.append(f"{tid}/{cloud}: observationRef {obs_ref!r} threatId {obs_doc.get('threatId')!r} != {tid!r}")
                        if obs_doc.get("cloud") != cloud:
                            errs.append(f"{tid}/{cloud}: observationRef {obs_ref!r} cloud {obs_doc.get('cloud')!r} != {cloud!r}")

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


def check_live_register(c38_schema):
    """Checks live threat-register.yaml <-> threat-register.json and Wave 1A seed invariants."""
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

    errs.extend(validate_threat_register(json_doc, root=ROOT, c38_schema=c38_schema))

    threats = json_doc.get("threats") or []
    got_ids = [t.get("id") for t in threats]
    if sorted(got_ids) != EXPECTED_THREAT_IDS:
        errs.append(f"expected AVD-T01..AVD-T18, got {got_ids!r}")

    for t in threats:
        tid = t.get("id")
        pbc = t.get("proofByCloud") or {}
        parity = t.get("cloudParity") or {}
        for cloud in CLOUDS:
            if pbc.get(cloud) != {"status": "not_assessed"}:
                errs.append(f"{tid}/{cloud}: Wave 1A seed proofByCloud must be {{'status': 'not_assessed'}}, got {pbc.get(cloud)!r}")
            if parity.get(cloud) == "Verified":
                errs.append(f"{tid}/{cloud}: Wave 1A seed cloudParity must not be 'Verified'")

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


def run_unit_tests(c38_schema, c39_schema, base_doc):
    """Runs positive and negative unit tests for C38 proofByCloud/cross-field rules and C39 conformance."""
    errs = []
    now = datetime(2026, 12, 29, 18, 0, 0, tzinfo=UTC)
    hex40 = "a" * 40

    def expect_ok(label, doc, root):
        got = validate_threat_register(doc, root=root, now_utc=now, c38_schema=c38_schema)
        if got:
            errs.append(f"unit {label}: expected valid, got {got}")

    def expect_fail(label, doc, root, needle):
        got = validate_threat_register(doc, root=root, now_utc=now, c38_schema=c38_schema)
        if not got or not any(needle in g for g in got):
            errs.append(f"unit {label}: expected failure containing {needle!r}, got {got}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        obs_dir = tmp_root / "observations"
        obs_dir.mkdir(parents=True)
        obs_file = obs_dir / "obs-avd-t01-comm.yaml"
        obs_file.write_text("id: obs-avd-t01-comm\nthreatId: AVD-T01\ncloud: commercial\n", encoding="utf-8")

        # 1. Valid static_verified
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

        d_static_no_test = copy.deepcopy(d_static)
        d_static_no_test["threats"][0]["proofByCloud"]["commercial"].pop("testRef")
        expect_fail("static_verified missing testRef", d_static_no_test, tmp_root, "testRef")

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
            "federalAvdSha": hex40,
            "missionLzSha": hex40,
            "landingZoneSha": hex40,
            "osImageRef": "win11-24h2-avd-gen2",
        })
        expect_ok("lab_verified valid with 4 target refs", d_lab_shas, tmp_root)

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
        obs_bad_tid.write_text("id: obs-bad-tid\nthreatId: AVD-T02\ncloud: commercial\n", encoding="utf-8")
        d_bad_tid = copy.deepcopy(d_lab)
        d_bad_tid["threats"][0]["proofByCloud"]["commercial"]["observationRef"] = "observations/obs-bad-tid.yaml"
        expect_fail("lab_verified mismatched threatId", d_bad_tid, tmp_root, "threatId")

        obs_bad_cloud = obs_dir / "obs-bad-cloud.yaml"
        obs_bad_cloud.write_text("id: obs-bad-cloud\nthreatId: AVD-T01\ncloud: azure-usgov\n", encoding="utf-8")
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
        d_expired = copy.deepcopy(d_lab)
        d_expired["threats"][0]["proofByCloud"]["commercial"]["verifiedUtc"] = "2026-11-29T18:00:00Z"
        d_expired["threats"][0]["proofByCloud"]["commercial"]["reverifyAfterDays"] = 30
        expect_fail("Verified with expired freshness", d_expired, tmp_root, "freshness='expired'")

        d_static_verified_parity = copy.deepcopy(d_static)
        d_static_verified_parity["threats"][0]["cloudParity"]["commercial"] = "Verified"
        expect_fail("Verified with static_verified", d_static_verified_parity, tmp_root, "cloudParity='Verified'")

        d_not_assessed_parity = copy.deepcopy(base_doc)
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

    return errs


def main():
    c38_schema = json.loads(C38_SCHEMA_PATH.read_text(encoding="utf-8"))
    c39_schema = json.loads(C39_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors, live_doc = check_live_register(c38_schema)
    errors.extend(run_unit_tests(c38_schema, c39_schema, live_doc))
    if errors:
        print("\n".join(errors))
        print(f"RESULT FAIL ({len(errors)} errors)")
        return 1
    threats = live_doc.get("threats") or []
    controls_count = sum(len(t.get("controls") or []) for t in threats)
    print(f"RESULT PASS ({len(threats)} threats, {controls_count} controls, C38/C39 unit tests passed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
