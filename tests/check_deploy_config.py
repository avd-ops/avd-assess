#!/usr/bin/env python3
"""Checks deploy-config/v2 schema constraints and securityWaivers[] conformance against C38.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "contracts" / "schemas" / "deploy-config.schema.json"
EXAMPLE_PATH = ROOT / "contracts" / "examples" / "assess" / "deploy-config.example.json"
THREAT_REGISTER_PATH = ROOT / "threat-register.json"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "deploy-config" / "security-waivers-conformance.json"

ISO_UTC_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?Z$")
MAX_WAIVER_DAYS = 180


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


def is_forbidden_reason_codepoint(cp):
    """True for C0/C1 controls and invisible/bidi/tag smuggling Unicode codepoints."""
    return (
        (0x0000 <= cp <= 0x001F)
        or (0x007F <= cp <= 0x009F)
        or cp in (0x00AD, 0x034F, 0x061C, 0xFEFF, 0xFFFD)
        or (0x200B <= cp <= 0x200F)
        or (0x2028 <= cp <= 0x2029)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x2064)
        or (0x2066 <= cp <= 0x2069)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xFFF9 <= cp <= 0xFFFB)
        or (0xE0000 <= cp <= 0xE007F)
        or (0xE0100 <= cp <= 0xE01EF)
    )


def validate_deploy_config_waivers(doc, threat_register_doc, now_utc=None, deploy_schema=None):
    """Validates a deploy-config/v2 document and its securityWaivers[] against C38."""
    errs = []
    if deploy_schema is None:
        deploy_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(deploy_schema)
    for e in sorted(validator.iter_errors(doc), key=lambda err: list(err.path))[:10]:
        errs.append(f"[schema] /{'/'.join(map(str, e.path))}: {e.message[:160]}")

    if not isinstance(doc, dict):
        return errs or ["[schema] document must be an object"]

    if now_utc is None:
        now_dt = datetime.now(UTC)
    elif isinstance(now_utc, str):
        now_dt = parse_iso_utc(now_utc)
        if now_dt is None:
            errs.append(f"[calendar_date] invalid now_utc {now_utc!r}")
            return errs
    else:
        now_dt = now_utc

    waivers = doc.get("securityWaivers")
    if waivers is None:
        return errs
    if not isinstance(waivers, list):
        return errs

    controls_map = {}
    for threat in (threat_register_doc or {}).get("threats") or []:
        tid = threat.get("id")
        for ctrl in threat.get("controls") or []:
            cid = ctrl.get("controlId")
            if tid and cid:
                controls_map[(tid, cid)] = ctrl

    seen_pairs = set()
    for idx, waiver in enumerate(waivers):
        if not isinstance(waiver, dict):
            continue
        cid = waiver.get("controlId")
        tid = waiver.get("threatId")
        prefix = f"securityWaivers[{idx}] ({tid}/{cid})"

        if isinstance(cid, str) and isinstance(tid, str):
            pair = (cid, tid)
            if pair in seen_pairs:
                errs.append(f"[duplicate_waiver] {prefix}: duplicate (controlId, threatId)")
            seen_pairs.add(pair)

            ctrl = controls_map.get((tid, cid))
            if ctrl is None:
                errs.append(f"[unknown_control] {prefix}: control not found in C38 threat register")
            elif ctrl.get("waivable") is not True:
                errs.append(f"[non_waivable] {prefix}: control has waivable=false in C38")

        approved_by = waiver.get("approvedBy")
        if isinstance(approved_by, str) and "@" in approved_by:
            errs.append(f"[approved_by] {prefix}: approvedBy must be a handle without '@'")

        reason = waiver.get("reason")
        if isinstance(reason, str):
            if not reason.strip():
                errs.append(f"[reason_whitespace] {prefix}: reason must not be whitespace-only")
            if any(is_forbidden_reason_codepoint(ord(ch)) for ch in reason):
                errs.append(f"[reason_smuggling] {prefix}: reason contains forbidden control or invisible Unicode codepoint")

        issued_raw = waiver.get("issuedUtc")
        expires_raw = waiver.get("expiresUtc")
        issued_dt = parse_iso_utc(issued_raw) if issued_raw is not None else None
        expires_dt = parse_iso_utc(expires_raw) if expires_raw is not None else None
        if issued_raw is not None and issued_dt is None:
            errs.append(f"[calendar_date] {prefix}: invalid calendar issuedUtc {issued_raw!r}")
        if expires_raw is not None and expires_dt is None:
            errs.append(f"[calendar_date] {prefix}: invalid calendar expiresUtc {expires_raw!r}")

        if issued_dt is not None and expires_dt is not None:
            if expires_dt < issued_dt:
                errs.append(f"[inverted_window] {prefix}: expiresUtc precedes issuedUtc")
            elif expires_dt - issued_dt > timedelta(days=MAX_WAIVER_DAYS):
                errs.append(f"[window_exceeds_180_days] {prefix}: waiver window exceeds {MAX_WAIVER_DAYS} days")

        if issued_dt is not None and issued_dt > now_dt:
            errs.append(f"[future_issued] {prefix}: issuedUtc is in the future relative to nowUtc")
        if expires_dt is not None and now_dt > expires_dt:
            errs.append(f"[expired] {prefix}: waiver expired prior to nowUtc")

    return errs


def _materialize_waiver(raw_waiver):
    """Expands runtime-assembled approvedByParts and reasonSpec without storing raw leaks on disk."""
    item = copy.deepcopy(raw_waiver)
    if "approvedByParts" in item:
        spec = item.pop("approvedByParts")
        item["approvedBy"] = spec["joinWith"].join(spec["parts"])
    if "reasonSpec" in item:
        spec = item.pop("reasonSpec")
        text = spec["template"]
        for key, codepoints in spec.get("injectCodepoints", {}).items():
            text = text.replace(f"{{{key}}}", "".join(chr(cp) for cp in codepoints))
        item["reason"] = text
    return item


def _materialize_case(case):
    if "generateCount" in case:
        tpl = case["templateWaiver"]
        waivers = []
        for i in range(case["generateCount"]):
            waivers.append({
                "controlId": f"{tpl['controlIdPrefix']}{i:02d}",
                "threatId": tpl["threatId"],
                "reason": tpl["reason"],
                "issuedUtc": tpl["issuedUtc"],
                "expiresUtc": tpl["expiresUtc"],
                "approvedBy": tpl["approvedBy"],
            })
        return waivers
    return [_materialize_waiver(w) for w in case.get("securityWaivers", [])]


def main():
    deploy_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    threat_register = json.loads(THREAT_REGISTER_PATH.read_text(encoding="utf-8"))
    example_doc = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    errors = []

    ex_validator = Draft202012Validator(deploy_schema)
    ex_errs = list(ex_validator.iter_errors(example_doc))
    if ex_errs:
        errors.append(f"deploy-config.example.json failed schema validation: {ex_errs[0].message}")

    now_utc = fixture["nowUtc"]
    ex_waiver_errs = validate_deploy_config_waivers(
        example_doc,
        threat_register,
        now_utc=now_utc,
        deploy_schema=deploy_schema,
    )
    if ex_waiver_errs:
        errors.append(f"deploy-config.example.json failed validate_deploy_config_waivers: {ex_waiver_errs}")

    base_cfg = fixture["baseConfig"]
    cases = fixture.get("cases") or []
    for case in cases:
        cid = case["id"]
        doc = copy.deepcopy(base_cfg)
        doc["securityWaivers"] = _materialize_case(case)
        got = validate_deploy_config_waivers(
            doc,
            threat_register,
            now_utc=now_utc,
            deploy_schema=deploy_schema,
        )
        if case["expectValid"]:
            if got:
                errors.append(f"case {cid}: expected valid, got {got}")
        else:
            tag = case["expectErrorTag"]
            if not any(f"[{tag}]" in err_msg for err_msg in got):
                errors.append(f"case {cid}: expected error tag [{tag}], got {got}")

    if errors:
        print("\n".join(errors))
        print(f"RESULT FAIL ({len(errors)} errors)")
        return 1
    print(f"RESULT PASS ({len(cases)} securityWaivers conformance cases, deploy-config/v2 schema verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
