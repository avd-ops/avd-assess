#!/usr/bin/env python3
"""Pure-stdlib pin drift transition engine, state finalizer, Markdown report renderer, and
Phase 1B.3 PR policy-403 fallback helpers for .github/workflows/pins.yml.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import UTC, date, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from check_pin_health_allowlist import DEFAULT_ALLOWLIST_PATH, load_allowlist
except ImportError:
    DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parent / "pin-health-allowlist.json"
    load_allowlist = None

PIN_TRANSITIONS_SCHEMA = "avd-assess-pin-transitions/v1"
PIN_TRANSITIONS_SCHEMA_ID = "https://assess.avd-ops.dev/schemas/avd-assess-pin-transitions/v1.json"
PIN_DRIFT_STATE_SCHEMA = "avd-assess-pin-drift-state/v1"
PIN_DRIFT_STATE_SCHEMA_ID = "https://assess.avd-ops.dev/schemas/avd-assess-pin-drift-state/v1.json"
COMMENT_RECEIPT_SCHEMA = "avd-assess-comment-receipt/v1"

WATCHDOG_MAX_AGE_DAYS = 14
FAIL_OPEN_MAX_AGE_DAYS = 30
RESURFACE_SECONDS = 28 * 86400
DORMANT_DAYS = 730
ALLOWLIST_TTL_DAYS = 365
ISSUE_BODY_MAX_CHARS = 65536

POLICY_403_SUBSTRING = "GitHub Actions is not permitted to create or approve pull requests"
PR_POLICY_NOTICE_MARKER = "<!-- avd-assess-pr-policy-fallback -->"

BOT_LOGINS = {
    "github-actions[bot]",
    "41898282+github-actions[bot]@users.noreply.github.com",
}

SUBSTANTIVE_KEYS = (
    "newlyDrifted",
    "driftedAgain",
    "newlyGone",
    "newlyUnavailable",
    "newlyArchived",
    "repoDisabled",
    "repoGone",
    "repoBlocked",
    "repoRenamed",
    "repoIdChanged",
    "licenseChanged",
    "newlyUnpinnedChecklistIds",
    "landingZoneDriftChanged",
    "standingResurface",
)
STANDING_KEYS = ("standingDrifted", "standingUnavailable")
RESOLVED_KEYS = ("resolved",)
INFO_KEYS = (
    "transientUnavailable",
    "dormant",
    "archivedAllowlisted",
    "licenseNoAssertion",
    "licenseAcknowledged",
)
ALL_TRANSITION_KEYS = SUBSTANTIVE_KEYS + STANDING_KEYS + RESOLVED_KEYS + INFO_KEYS

SPDX_ALIASES = {
    "GPL-3.0": "GPL-3.0-ONLY",
    "GPL-2.0": "GPL-2.0-ONLY",
    "APACHE-2": "APACHE-2.0",
    "CC-BY": "CC-BY-4.0",
    "CC-BY-4": "CC-BY-4.0",
    "BSD-3": "BSD-3-CLAUSE",
    "BSD-2": "BSD-2-CLAUSE",
}
RESTRICTED_LICENSE_PREFIXES = ("GPL-", "AGPL-", "LGPL-", "SSPL-", "BSL-")

SPDX_ID_RE = re.compile(r"^[A-Za-z0-9.+-]{1,64}\Z")
UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
SHA64_RE = re.compile(r"^[0-9a-f]{64}\Z")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
BIDI_OR_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
STDERR_CTRL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
STOP_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}\Z")
OUTPUT_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
PR_URL_RE = re.compile(r"https://github\.com/[^\s]+/pull/\d+")


def _parse_utc(ts_str: str) -> datetime:
    if not isinstance(ts_str, str) or not UTC_TS_RE.fullmatch(ts_str):
        raise ValueError(f"invalid ISO-8601 UTC timestamp: {ts_str!r}")
    return datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def sanitize_plain_text(val, max_len: int = 200) -> str:
    """Strip ANSI, control, BiDi, and non-ASCII chars and neutralize Markdown/GH-Actions triggers."""
    if val is None:
        return ""
    s = str(val)
    s = ANSI_ESCAPE_RE.sub("", s)
    s = BIDI_OR_ZW_RE.sub("", s)
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = CTRL_CHARS_RE.sub("", s)
    s = "".join(ch for ch in s if 0x20 <= ord(ch) <= 0x7E)
    s = s.replace("<!--", "< !--").replace("-->", "-- >")
    s = re.sub(r":{2,}", ":", s)
    s = s.replace("@", "(at)").replace("#", "(num)")
    s = s.strip()
    if max_len > 0 and len(s) > max_len:
        if max_len >= 4:
            return s[: max_len - 3] + "..."
        return s[:max_len]
    return s


def _code_span(val, max_len: int = 160) -> str:
    cleaned = sanitize_plain_text(val, max_len=max_len).replace("`", "'")
    return f"`{cleaned}`"


def _strip_trailing_parens(text: str) -> str:
    s = text.strip()
    while s.endswith(")"):
        depth = 0
        open_idx = -1
        for i in range(len(s) - 1, -1, -1):
            if s[i] == ")":
                depth += 1
            elif s[i] == "(":
                depth -= 1
                if depth == 0:
                    open_idx = i
                    break
        if open_idx <= 0:
            break
        prefix = s[:open_idx].strip()
        if not prefix:
            break
        prefix_tokens = prefix.split()
        if prefix_tokens and prefix_tokens[-1] in ("AND", "OR", "WITH"):
            break
        s = prefix
    return s


def _strip_trailing_semicolon(text: str) -> str:
    depth = 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == ";" and depth == 0:
            return text[:i].strip()
    return text.strip()


def _parse_spdx_expr(s: str) -> tuple[str, frozenset[str]] | None:
    if not s:
        return None
    if s.upper() == "NOASSERTION":
        return "noassertion", frozenset()

    raw_tokens = re.findall(r"\(|\)|[^\s()]+", s)
    if not raw_tokens:
        return None

    norm_tokens: set[str] = set()
    depth = 0
    expect_operand = True
    for tok in raw_tokens:
        if expect_operand:
            if tok == "(":
                depth += 1
            elif tok not in (")", "AND", "OR", "WITH") and SPDX_ID_RE.fullmatch(tok):
                up = tok.upper()
                norm_tokens.add(SPDX_ALIASES.get(up, up))
                expect_operand = False
            else:
                return None
        else:
            if tok == ")":
                depth -= 1
                if depth < 0:
                    return None
            elif tok in ("AND", "OR", "WITH"):
                expect_operand = True
            else:
                return None

    if depth != 0 or expect_operand or not norm_tokens:
        return None
    return "spdx", frozenset(norm_tokens)


def parse_spdx_tokens(raw: str) -> tuple[str, frozenset[str]]:
    """Parse an SPDX license expression or prose string into (kind, normalized_token_set)."""
    if not isinstance(raw, str) or not raw.strip():
        return "prose", frozenset()
    s = raw.strip()
    direct = _parse_spdx_expr(s)
    if direct is not None:
        return direct

    s = _strip_trailing_parens(s)
    s = _strip_trailing_semicolon(s)
    s = _strip_trailing_parens(s)
    parsed = _parse_spdx_expr(s)
    if parsed is not None:
        return parsed
    return "prose", frozenset()


def _date_within_ttl(reviewed_str: str | None, today_utc: date) -> bool:
    if not isinstance(reviewed_str, str) or not DATE_RE.fullmatch(reviewed_str):
        return False
    try:
        rev_date = date.fromisoformat(reviewed_str)
    except ValueError:
        return False
    return (today_utc - rev_date).days <= ALLOWLIST_TTL_DAYS


def classify_license_delta(
    ref_licenses: list[str],
    live_spdx: str | None,
    allowlist_entry: dict | None,
    today_utc: date,
) -> tuple[str, str | None]:
    """Compare pinned reference license strings against live GitHub SPDX ID."""
    if isinstance(allowlist_entry, dict) and (
        "reviewed" not in allowlist_entry or _date_within_ttl(allowlist_entry.get("reviewed"), today_utc)
    ):
        ack = allowlist_entry.get("licenseAcknowledged")
        if (
            isinstance(ack, dict)
            and live_spdx is not None
            and _date_within_ttl(ack.get("reviewed"), today_utc)
        ):
            ack_kind, ack_tokens = parse_spdx_tokens(str(ack.get("spdx") or ""))
            live_kind, live_tokens = parse_spdx_tokens(live_spdx)
            if ack_kind == "spdx" and live_kind == "spdx" and ack_tokens == live_tokens:
                return "licenseAcknowledged", None

    if isinstance(live_spdx, str) and live_spdx.strip().upper() == "NOASSERTION":
        return "licenseNoAssertion", None

    concrete_sets = []
    for lic in ref_licenses or []:
        kind, toks = parse_spdx_tokens(str(lic))
        if kind == "spdx":
            concrete_sets.append(toks)

    if concrete_sets:
        if live_spdx is None:
            return "licenseChanged", "pinned SPDX license changed to None"
        live_kind, live_tokens = parse_spdx_tokens(live_spdx)
        if live_kind != "spdx":
            return "licenseNoAssertion", None
        if all(live_tokens == cset for cset in concrete_sets):
            return "ok", None
        return "licenseChanged", f"pinned SPDX changed to {live_spdx}"

    if live_spdx is None:
        return "licenseChanged", "non-SPDX pinned license changed to live None"
    _, live_tokens = parse_spdx_tokens(live_spdx)
    if any(tok.startswith(RESTRICTED_LICENSE_PREFIXES) or "-NC" in tok for tok in live_tokens):
        return "licenseChanged", f"non-SPDX pinned license changed to restricted {live_spdx}"
    return "ok", None


def _item(
    kind: str,
    target: str,
    detail: str,
    *,
    category: str | None = None,
    weeks_open: int | None = None,
) -> dict:
    obj: dict = {
        "kind": kind,
        "target": sanitize_plain_text(target, max_len=140) or "unknown",
        "detail": sanitize_plain_text(detail, max_len=240) or "detail",
    }
    if category is not None:
        obj["category"] = sanitize_plain_text(category, max_len=64)
    if weeks_open is not None:
        obj["weeksOpen"] = max(0, int(weeks_open))
    return obj


def _github_ref_ids_from_drift(drift_doc: dict) -> set[str]:
    ids: set[str] = set()
    for row in drift_doc.get("githubDrift") or []:
        if isinstance(row, dict) and row.get("id"):
            ids.add(str(row["id"]))
    repos = (drift_doc.get("githubRepoHealth") or {}).get("repositories") or {}
    for entry in repos.values():
        if isinstance(entry, dict):
            for rid in entry.get("refIds") or []:
                ids.add(str(rid))
    return ids


def _compute_findings_sha256(
    baseline_status: str,
    baseline_reason: str,
    security_alert: bool,
    low_coverage_alert: bool,
    transitions: dict,
) -> str:
    canonical = json.dumps(
        {
            "baselineStatus": baseline_status,
            "baselineReason": baseline_reason,
            "securityAlert": security_alert,
            "lowCoverageAlert": low_coverage_alert,
            "transitions": transitions,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def compute_transitions(
    drift_doc: dict,
    pin_status_doc: dict,
    curr_drift_state: dict,
    prior_baseline: dict | None,
    allowlist_map: dict[str, dict] | None,
    hygiene_doc: dict | None = None,
    deprecated_ref_ids: set[str] | frozenset[str] | None = None,
) -> dict:
    """Compute the 22-bucket transition report, watchdog verdict, and deterministic findingsSha256."""
    _ = (pin_status_doc, hygiene_doc)
    checked_at_utc = curr_drift_state["checkedAtUtc"]
    source_commit = curr_drift_state["sourceCommit"]
    curr_dt = _parse_utc(checked_at_utc)
    today_utc = curr_dt.date()

    pb = prior_baseline or {}
    baseline_status = pb.get("baselineStatus") or "missing"
    baseline_reason = pb.get("baselineReason") or "no_prior_run"
    prior_ds = pb.get("pinDriftState")
    if baseline_status in ("missing", "invalid") or not isinstance(prior_ds, dict):
        prior_ds = None

    prior_checked_at = None
    prior_commit = None
    age_seconds = None
    age_days = None
    if prior_ds is not None:
        try:
            prev_dt = _parse_utc(prior_ds["checkedAtUtc"])
            age_seconds = int((curr_dt - prev_dt).total_seconds())
            if age_seconds < 0:
                baseline_status = "invalid"
                baseline_reason = "clock_skew"
                prior_ds = None
                age_seconds = None
            else:
                age_days = int(age_seconds // 86400)
                prior_checked_at = prior_ds["checkedAtUtc"]
                prior_commit = prior_ds["sourceCommit"]
                if age_seconds > FAIL_OPEN_MAX_AGE_DAYS * 86400:
                    baseline_status = "stale"
                    baseline_reason = "stale_over_30d"
                elif age_seconds > WATCHDOG_MAX_AGE_DAYS * 86400 and baseline_reason == "none":
                    baseline_status = "stale"
                    baseline_reason = "gap_over_14d"
        except (KeyError, ValueError):
            baseline_status = "invalid"
            baseline_reason = "schema_invalid"
            prior_ds = None

    fail_open = (
        baseline_status in ("missing", "invalid")
        or baseline_reason == "stale_over_30d"
        or prior_ds is None
    )

    coverage_ratio = float(curr_drift_state.get("repoHealthCoverageRatio", 1.0))
    prior_low_cov = int((prior_ds or {}).get("consecutiveLowCoverageRuns", 0)) if not fail_open else 0
    consecutive_low_cov = (prior_low_cov + 1) if coverage_ratio < 0.80 else 0
    low_coverage_alert = consecutive_low_cov >= 2
    watchdog_alert = (baseline_status in ("missing", "invalid", "stale")) or low_coverage_alert

    transitions: dict[str, list[dict]] = {k: [] for k in ALL_TRANSITION_KEYS}
    github_ref_ids = _github_ref_ids_from_drift(drift_doc)
    curr_refs = curr_drift_state.get("references") or {}
    prior_refs = (prior_ds or {}).get("references") or {}

    deprecated_ids = set(deprecated_ref_ids or ())
    for rid in sorted(curr_refs.keys()):
        if rid in deprecated_ids:
            continue
        curr_ref = curr_refs[rid]
        curr_status = curr_ref.get("status")
        prior_ref = prior_refs.get(rid)
        is_github = rid in github_ref_ids

        if curr_status == "ok":
            if not fail_open and isinstance(prior_ref, dict):
                prev_st = prior_ref.get("status")
                prev_known = prior_ref.get("lastKnownStatus")
                prev_unavail = int(prior_ref.get("consecutiveUnavailableRuns") or 0)
                if prev_st == "drifted" or (prev_st == "unavailable" and (prev_known == "drifted" or prev_unavail >= 2)):
                    transitions["resolved"].append(_item("ref", rid, "reference pin resolved to ok"))
            continue

        if curr_status == "drifted":
            curr_digest = curr_ref.get("liveDigest")
            if fail_open or not isinstance(prior_ref, dict):
                bucket = "newlyGone" if is_github else "newlyDrifted"
                detail = "GitHub pinned path returned 404" if is_github else "Learn page commit moved"
                transitions[bucket].append(_item("ref", rid, detail))
                continue

            if prior_ref.get("lastKnownStatus") == "ok":
                bucket = "newlyGone" if is_github else "newlyDrifted"
                detail = "GitHub pinned path returned 404" if is_github else "Learn page commit moved"
                transitions[bucket].append(_item("ref", rid, detail))
                continue

            prior_digest = prior_ref.get("liveDigest")
            if curr_digest and prior_digest and curr_digest != prior_digest:
                transitions["driftedAgain"].append(
                    _item("ref", rid, "drifted reference target moved again (liveDigest changed)")
                )
                continue

            first_str = prior_ref.get("firstDriftedUtc") or prior_ds["checkedAtUtc"]
            try:
                first_dt = _parse_utc(first_str)
                curr_elapsed = max(0, int((curr_dt - first_dt).total_seconds()))
                prior_elapsed = max(0, int((_parse_utc(prior_ds["checkedAtUtc"]) - first_dt).total_seconds()))
            except ValueError:
                curr_elapsed = 0
                prior_elapsed = 0
            weeks_open = curr_elapsed // (7 * 86400)
            if curr_elapsed >= RESURFACE_SECONDS and (curr_elapsed // RESURFACE_SECONDS) > (
                prior_elapsed // RESURFACE_SECONDS
            ):
                transitions["standingResurface"].append(
                    _item("ref", rid, "standing drift reached 4-week resurface interval", weeks_open=weeks_open)
                )
            else:
                transitions["standingDrifted"].append(
                    _item("ref", rid, "reference remains drifted", weeks_open=weeks_open)
                )
            continue

        if curr_status == "unavailable":
            cat = curr_ref.get("failureCategory") or "unavailable_source"
            if isinstance(prior_ref, dict) and prior_ref.get("status") == "unavailable":
                prev_consec = int(prior_ref.get("consecutiveUnavailableRuns") or 1)
                consec = prev_consec + 1
            else:
                consec = 1

            if consec == 1:
                transitions["transientUnavailable"].append(
                    _item("ref", rid, f"first unavailable run ({cat}); suppressed", category=cat)
                )
            elif consec == 2 or fail_open:
                transitions["newlyUnavailable"].append(
                    _item(
                        "ref",
                        rid,
                        f"unavailable for {consec} consecutive runs ({cat})",
                        category=cat,
                    )
                )
            else:
                transitions["standingUnavailable"].append(
                    _item(
                        "ref",
                        rid,
                        f"remains unavailable ({consec} runs, {cat})",
                        category=cat,
                    )
                )

    curr_repos = (drift_doc.get("githubRepoHealth") or {}).get("repositories") or {}
    prior_repos = (prior_ds or {}).get("repositories") or {}
    allow_map = {str(k).lower(): v for k, v in (allowlist_map or {}).items()}

    for repo_key in sorted(curr_repos.keys()):
        repo_entry = curr_repos[repo_key]
        if not isinstance(repo_entry, dict) or repo_entry.get("allRefsDeprecated"):
            continue
        prior_repo = prior_repos.get(repo_key) if isinstance(prior_repos.get(repo_key), dict) else None
        raw_allow = allow_map.get(repo_key.lower())
        allow_entry = raw_allow if (isinstance(raw_allow, dict) and _date_within_ttl(raw_allow.get("reviewed"), today_utc)) else None

        curr_id = repo_entry.get("id")
        if (
            prior_repo is not None
            and prior_repo.get("id") is not None
            and curr_id is not None
            and curr_id != prior_repo.get("id")
        ):
            transitions["repoIdChanged"].append(
                _item("repo", repo_key, f"repository ID changed {prior_repo['id']} -> {curr_id}")
            )

        repo_status = repo_entry.get("status")
        curr_full_name = repo_entry.get("fullName")
        if repo_status == "gone":
            if fail_open or prior_repo is None or prior_repo.get("status") != "gone":
                transitions["repoGone"].append(_item("repo", repo_key, "repository returned 404/410 gone"))
        elif repo_status == "blocked":
            if fail_open or prior_repo is None or prior_repo.get("status") != "blocked":
                transitions["repoBlocked"].append(_item("repo", repo_key, "repository returned 451 legal block"))
        elif repo_status == "renamed":
            prev_fn = (prior_repo or {}).get("fullName")
            if (
                fail_open
                or prior_repo is None
                or prior_repo.get("status") != "renamed"
                or (curr_full_name and prev_fn and curr_full_name.lower() != prev_fn.lower())
            ):
                transitions["repoRenamed"].append(
                    _item("repo", repo_key, f"repository renamed/redirected ({curr_full_name or 'redirect'})")
                )

        if repo_entry.get("disabled") is True and (
            fail_open or prior_repo is None or prior_repo.get("disabled") is not True
        ):
            transitions["repoDisabled"].append(_item("repo", repo_key, "repository disabled on GitHub"))

        if repo_entry.get("archived") is True:
            if allow_entry is not None and allow_entry.get("archivedOk") is True:
                reason = sanitize_plain_text(allow_entry.get("reason", "allowlisted"), max_len=140)
                transitions["archivedAllowlisted"].append(
                    _item("repo", repo_key, f"archived (allowlisted: {reason})")
                )
            elif fail_open or prior_repo is None or prior_repo.get("archived") is not True:
                transitions["newlyArchived"].append(_item("repo", repo_key, "repository archived on GitHub"))

        if repo_status in ("ok", "renamed"):
            lic_bucket, lic_detail = classify_license_delta(
                repo_entry.get("refLicenses") or [],
                repo_entry.get("spdx"),
                allow_entry,
                today_utc,
            )
            if lic_bucket == "licenseAcknowledged":
                transitions["licenseAcknowledged"].append(
                    _item("repo", repo_key, f"license {repo_entry.get('spdx')} acknowledged in allowlist")
                )
            elif lic_bucket == "licenseNoAssertion":
                transitions["licenseNoAssertion"].append(
                    _item("repo", repo_key, f"GitHub reported {repo_entry.get('spdx') or 'unparseable'} license")
                )
            elif lic_bucket == "licenseChanged" and (
                fail_open or prior_repo is None or prior_repo.get("spdx") != repo_entry.get("spdx")
            ):
                transitions["licenseChanged"].append(
                    _item("repo", repo_key, lic_detail or f"license changed to {repo_entry.get('spdx')}")
                )

        pushed_at = repo_entry.get("pushedAt")
        if pushed_at:
            try:
                pushed_dt = _parse_utc(pushed_at)
                if (curr_dt - pushed_dt).days > DORMANT_DAYS:
                    transitions["dormant"].append(
                        _item("repo", repo_key, f"no push since {pushed_at[:10]} (>{DORMANT_DAYS}d)")
                    )
            except ValueError:
                pass

    curr_unpinned = set(curr_drift_state.get("unpinnedChecklistIds") or [])
    prior_unpinned = set((prior_ds or {}).get("unpinnedChecklistIds") or [])
    new_unpinned = sorted(curr_unpinned) if (fail_open or prior_ds is None) else sorted(curr_unpinned - prior_unpinned)
    for cid in new_unpinned:
        transitions["newlyUnpinnedChecklistIds"].append(_item("checklist", cid, "unpinned checklist item at head"))

    lz = drift_doc.get("landingZoneDrift") or {}
    has_lz_drift = bool(lz.get("newParams") or lz.get("removedParams"))
    curr_lz_digest = curr_drift_state.get("landingZoneParamsDigest", "")
    prior_lz_digest = (prior_ds or {}).get("landingZoneParamsDigest", "")
    if has_lz_drift and (fail_open or prior_ds is None or curr_lz_digest != prior_lz_digest):
        transitions["landingZoneDriftChanged"].append(
            _item(
                "landing_zone",
                "landingZone",
                f"new={len(lz.get('newParams') or [])}, removed={len(lz.get('removedParams') or [])}",
            )
        )

    substantive_count = sum(len(transitions[k]) for k in SUBSTANTIVE_KEYS)
    standing_count = sum(len(transitions[k]) for k in STANDING_KEYS)
    resolved_count = sum(len(transitions[k]) for k in RESOLVED_KEYS)
    security_alert = (
        bool(pb.get("securityAlert"))
        or baseline_reason == "attestation_failed"
        or bool(transitions["repoIdChanged"])
    )

    findings_sha256 = _compute_findings_sha256(
        baseline_status,
        baseline_reason,
        security_alert,
        low_coverage_alert,
        transitions,
    )
    prior_last_posted = (prior_ds or {}).get("lastPostedFindingsSha256")
    should_comment = bool(
        (substantive_count > 0 or watchdog_alert or security_alert)
        and (findings_sha256 != prior_last_posted)
    )

    watchdog = {
        "alert": watchdog_alert,
        "reason": baseline_reason,
        "maxAgeDays": WATCHDOG_MAX_AGE_DAYS,
        "priorCheckedAtUtc": prior_checked_at,
        "priorSourceCommit": prior_commit,
        "ageSeconds": age_seconds,
        "ageDays": age_days,
        "lowCoverageAlert": low_coverage_alert,
        "consecutiveLowCoverageRuns": consecutive_low_cov,
        "coverageRatio": coverage_ratio,
    }

    return {
        "$schema": PIN_TRANSITIONS_SCHEMA_ID,
        "schema": PIN_TRANSITIONS_SCHEMA,
        "checkedAtUtc": checked_at_utc,
        "sourceCommit": source_commit,
        "baselineStatus": baseline_status,
        "baselineReason": baseline_reason,
        "securityAlert": security_alert,
        "substantiveCount": substantive_count,
        "standingCount": standing_count,
        "resolvedCount": resolved_count,
        "shouldComment": should_comment,
        "findingsSha256": findings_sha256,
        "watchdog": watchdog,
        "transitions": transitions,
    }


def finalize_pin_drift_state(
    curr_drift_state: dict,
    prior_baseline: dict | None,
    transitions_doc: dict,
    comment_receipt: dict | None = None,
) -> dict:
    """Finalize attested pin-drift-state/v1 with ref/repo carry-forward and comment-receipt gating."""
    pb = prior_baseline or {}
    baseline_status = pb.get("baselineStatus") or "missing"
    prior_ds = pb.get("pinDriftState")
    if baseline_status in ("missing", "invalid") or not isinstance(prior_ds, dict):
        prior_ds = None

    prior_refs = (prior_ds or {}).get("references") or {}
    final_refs: dict[str, dict] = {}
    curr_ts = curr_drift_state["checkedAtUtc"]

    for rid, curr_ref in sorted((curr_drift_state.get("references") or {}).items()):
        prior_ref = prior_refs.get(rid) if isinstance(prior_refs.get(rid), dict) else None
        status = curr_ref.get("status", "unavailable")
        if status == "ok":
            out_ref: dict = {"status": "ok", "lastKnownStatus": "ok"}
            if isinstance(curr_ref.get("liveDigest"), str) and SHA64_RE.fullmatch(curr_ref["liveDigest"]):
                out_ref["liveDigest"] = curr_ref["liveDigest"]
        elif status == "drifted":
            first_drifted = curr_ts
            if (
                prior_ref is not None
                and prior_ref.get("lastKnownStatus") == "drifted"
                and isinstance(prior_ref.get("firstDriftedUtc"), str)
            ):
                first_drifted = prior_ref["firstDriftedUtc"]
            out_ref = {
                "status": "drifted",
                "lastKnownStatus": "drifted",
                "firstDriftedUtc": first_drifted,
            }
            if isinstance(curr_ref.get("liveDigest"), str) and SHA64_RE.fullmatch(curr_ref["liveDigest"]):
                out_ref["liveDigest"] = curr_ref["liveDigest"]
        else:
            last_known = (
                prior_ref["lastKnownStatus"]
                if (prior_ref is not None and prior_ref.get("lastKnownStatus") in ("ok", "drifted"))
                else "ok"
            )
            prev_consec = (
                int(prior_ref.get("consecutiveUnavailableRuns") or 1)
                if (prior_ref is not None and prior_ref.get("status") == "unavailable")
                else 0
            )
            out_ref = {
                "status": "unavailable",
                "failureCategory": curr_ref.get("failureCategory") or "unavailable_source",
                "lastKnownStatus": last_known,
                "consecutiveUnavailableRuns": prev_consec + 1,
            }
            if prior_ref is not None:
                if isinstance(prior_ref.get("liveDigest"), str) and SHA64_RE.fullmatch(prior_ref["liveDigest"]):
                    out_ref["liveDigest"] = prior_ref["liveDigest"]
                if isinstance(prior_ref.get("firstDriftedUtc"), str):
                    out_ref["firstDriftedUtc"] = prior_ref["firstDriftedUtc"]
        final_refs[rid] = out_ref

    prior_repos = (prior_ds or {}).get("repositories") or {}
    final_repos: dict[str, dict] = {}
    for repo_key, curr_repo in sorted((curr_drift_state.get("repositories") or {}).items()):
        prior_repo = prior_repos.get(repo_key) if isinstance(prior_repos.get(repo_key), dict) else None
        if curr_repo.get("status") == "unavailable" and prior_repo is not None:
            final_repos[repo_key] = {
                "id": prior_repo.get("id"),
                "fullName": prior_repo.get("fullName"),
                "status": "unavailable",
                "archived": prior_repo.get("archived"),
                "disabled": prior_repo.get("disabled"),
                "spdx": prior_repo.get("spdx"),
            }
        else:
            final_repos[repo_key] = {
                "id": curr_repo.get("id"),
                "fullName": curr_repo.get("fullName"),
                "status": curr_repo.get("status", "unavailable"),
                "archived": curr_repo.get("archived"),
                "disabled": curr_repo.get("disabled"),
                "spdx": curr_repo.get("spdx"),
            }

    cov = float(curr_drift_state.get("repoHealthCoverageRatio", 1.0))
    prior_low = int((prior_ds or {}).get("consecutiveLowCoverageRuns", 0)) if prior_ds is not None else 0
    consec_low = (prior_low + 1) if cov < 0.80 else 0

    prior_last_posted = (prior_ds or {}).get("lastPostedFindingsSha256") if prior_ds is not None else None
    last_posted = prior_last_posted
    expected_sha = (transitions_doc or {}).get("findingsSha256")
    if isinstance(comment_receipt, dict) and comment_receipt.get("commentPosted") is True:
        rec_sha = comment_receipt.get("findingsSha256")
        if rec_sha is None or rec_sha == expected_sha:
            last_posted = expected_sha

    return {
        "$schema": PIN_DRIFT_STATE_SCHEMA_ID,
        "schema": PIN_DRIFT_STATE_SCHEMA,
        "checkedAtUtc": curr_ts,
        "sourceCommit": curr_drift_state["sourceCommit"],
        "references": final_refs,
        "repositories": final_repos,
        "unpinnedChecklistIds": list(curr_drift_state.get("unpinnedChecklistIds") or []),
        "landingZoneParamsDigest": curr_drift_state["landingZoneParamsDigest"],
        "repoHealthCoverageRatio": cov,
        "consecutiveLowCoverageRuns": consec_low,
        "lastPostedFindingsSha256": last_posted,
    }


def build_comment_receipt(comment_posted: bool, findings_sha256: str | None) -> dict:
    """Build an avd-assess-comment-receipt/v1 payload for Job 2 state finalization."""
    return {
        "schema": COMMENT_RECEIPT_SCHEMA,
        "commentPosted": bool(comment_posted),
        "findingsSha256": findings_sha256,
    }


def _render_bucket_lines(transitions: dict, keys: tuple[str, ...]) -> list[str]:
    lines: list[str] = []
    for key in keys:
        items = transitions.get(key) or []
        if not items:
            continue
        lines.append(f"### {key} ({len(items)})")
        lines.append("")
        for entry in items:
            tgt = _code_span(entry.get("target", ""), max_len=140)
            det = sanitize_plain_text(entry.get("detail", ""), max_len=240)
            extra = []
            if entry.get("category"):
                extra.append(f"category={_code_span(entry['category'], max_len=64)}")
            if "weeksOpen" in entry:
                extra.append(f"weeksOpen={int(entry['weeksOpen'])}")
            suffix = f" ({', '.join(extra)})" if extra else ""
            lines.append(f"- {tgt}: {det}{suffix}")
        lines.append("")
    return lines


def render_drift_report(
    drift_doc: dict,
    transitions_doc: dict,
    hygiene_md: str = "",
    run_url: str = "",
) -> str:
    """Render an ASCII, sanitized Pin drift report Markdown issue body capped at 65,536 chars."""
    transitions = transitions_doc.get("transitions") or {}
    watchdog = transitions_doc.get("watchdog") or {}
    lines: list[str] = ["# Pin drift report", ""]

    if transitions_doc.get("securityAlert"):
        lines += [
            (
                "> **SECURITY ALERT:** Baseline attestation verification or repository identity check failed "
                f"(reason: {_code_span(transitions_doc.get('baselineReason', 'unknown'), max_len=64)}). "
                "Review workflow provenance and `repoIdChanged` findings immediately."
            ),
            "",
        ]

    if watchdog.get("alert"):
        lines += [
            (
                f"> **WATCHDOG ALERT:** baselineStatus={_code_span(transitions_doc.get('baselineStatus'), max_len=32)}, "
                f"reason={_code_span(watchdog.get('reason'), max_len=64)}, "
                f"ageDays={watchdog.get('ageDays')}, "
                f"coverageRatio={watchdog.get('coverageRatio')}, "
                f"lowCoverageAlert={watchdog.get('lowCoverageAlert')}."
            ),
            "",
        ]

    lines += [
        f"- Checked at (UTC): {_code_span(transitions_doc.get('checkedAtUtc', ''), max_len=32)}",
        f"- Source commit: {_code_span(transitions_doc.get('sourceCommit', ''), max_len=40)}",
        (
            f"- Substantive: {transitions_doc.get('substantiveCount', 0)} | "
            f"Standing: {transitions_doc.get('standingCount', 0)} | "
            f"Resolved: {transitions_doc.get('resolvedCount', 0)} | "
            f"Unchecked: {drift_doc.get('uncheckedCount', 0)}"
        ),
        f"- Findings SHA-256: {_code_span(transitions_doc.get('findingsSha256', ''), max_len=64)}",
        "",
    ]

    if run_url:
        lines += [f"- Workflow run: {sanitize_plain_text(run_url, max_len=300)}", ""]

    sub_lines = _render_bucket_lines(transitions, SUBSTANTIVE_KEYS)
    lines += [f"## Substantive transitions ({transitions_doc.get('substantiveCount', 0)})", ""]
    lines += sub_lines or ["None.", ""]

    st_lines = _render_bucket_lines(transitions, STANDING_KEYS)
    lines += [f"## Standing items ({transitions_doc.get('standingCount', 0)})", ""]
    lines += st_lines or ["None.", ""]

    res_lines = _render_bucket_lines(transitions, RESOLVED_KEYS)
    if res_lines:
        lines += [f"## Resolved ({transitions_doc.get('resolvedCount', 0)})", ""] + res_lines

    info_lines = _render_bucket_lines(transitions, INFO_KEYS)
    if info_lines:
        lines += ["## Informational signals", ""] + info_lines

    if hygiene_md and hygiene_md.strip():
        clean_hygiene = "".join(ch for ch in hygiene_md.replace("\r", "") if ch == "\n" or (0x20 <= ord(ch) <= 0x7E))
        lines += [clean_hygiene.strip(), ""]

    lines.append(
        "A pin moves only by a reviewed pull request: re-read the page, update the claims that changed, "
        "and move the pin and `read` date together."
    )
    body = "\n".join(lines) + "\n"
    if len(body) <= ISSUE_BODY_MAX_CHARS:
        return body

    safe_run = sanitize_plain_text(run_url, max_len=300) if run_url else "workflow run logs"
    notice = f"\n\n... (report truncated to <= {ISSUE_BODY_MAX_CHARS} chars; see full summary at {safe_run})\n"
    keep = ISSUE_BODY_MAX_CHARS - len(notice)
    return body[:keep] + notice


def is_pr_create_policy_blocked(stderr: str) -> bool:
    """True only when gh pr create failed due to the GitHub Actions PR-creation permission policy."""
    return POLICY_403_SUBSTRING in (stderr or "")


def sanitize_ci_stderr(stderr: str, max_chars: int = 1000) -> str:
    """Strip CR, ANSI escapes, control chars (except LF), BiDi, and non-ASCII from CI stderr."""
    if not stderr:
        return ""
    s = ANSI_ESCAPE_RE.sub("", str(stderr))
    s = BIDI_OR_ZW_RE.sub("", s)
    s = s.replace("\r", "")
    s = STDERR_CTRL_RE.sub("", s)
    s = "".join(ch for ch in s if ch == "\n" or 0x20 <= ord(ch) <= 0x7E)
    if max_chars > 0 and len(s) > max_chars:
        return s[:max_chars]
    return s


def format_stop_commands_block(text: str, token: str) -> str:
    """Wrap sanitized stderr inside GitHub Actions ::stop-commands:: markers using a safe token."""
    if not isinstance(token, str) or not STOP_TOKEN_RE.fullmatch(token):
        raise ValueError(f"unsafe stop-commands token: {token!r}")
    clean = sanitize_ci_stderr(text).replace(f"::{token}::", "")
    return f"::stop-commands::{token}\n{clean}\n::{token}::"


def render_policy_blocked_comment(branch: str, commit_sha: str, run_url: str) -> str:
    """Render fixed-text PR-creation policy notice without embedding any raw stderr."""
    safe_branch = _code_span(branch, max_len=100)
    safe_sha = _code_span(commit_sha, max_len=40)
    safe_url = sanitize_plain_text(run_url, max_len=300)
    return "\n".join([
        PR_POLICY_NOTICE_MARKER,
        (
            "Automated PR creation is blocked by repository GitHub Actions policy "
            "(`contents: write` branch pushed, PR creation disabled)."
        ),
        f"- Branch: {safe_branch}",
        f"- Commit: {safe_sha}",
        f"- Workflow run: {safe_url}",
        "",
        "Open the pull request manually from the branch above once reviewed.",
    ]) + "\n"


def format_github_output_line(key: str, value: str) -> str:
    """Format and validate a single-line GITHUB_OUTPUT key=value entry against newline/control injection."""
    if not isinstance(key, str) or not OUTPUT_KEY_RE.fullmatch(key):
        raise ValueError(f"invalid GITHUB_OUTPUT key: {key!r}")
    if not isinstance(value, str):
        raise ValueError(f"invalid GITHUB_OUTPUT value type for {key}: {type(value).__name__}")  # noqa: TRY004
    if "\n" in value or "\r" in value or CTRL_CHARS_RE.search(value) or BIDI_OR_ZW_RE.search(value):
        raise ValueError(f"unsafe newline or control char in GITHUB_OUTPUT value for {key}")
    if any(ord(ch) > 127 for ch in value):
        raise ValueError(f"non-ASCII character in GITHUB_OUTPUT value for {key}")
    return f"{key}={value}"


def _write_github_output(path_str: str | None, pairs: list[tuple[str, str]]) -> None:
    if not path_str:
        return
    lines = [format_github_output_line(k, v) for k, v in pairs]
    with open(path_str, "a", encoding="utf-8", newline="\n") as fh:
        fh.writelines(line + "\n" for line in lines)


def _has_human_activity(commits: list[dict], reviews: list[dict]) -> bool:
    for c in commits or []:
        author = c.get("author") or {}
        login = (author.get("login") or c.get("authorName") or "").strip()
        email = (c.get("authorEmail") or "").strip()
        if login not in BOT_LOGINS and email not in BOT_LOGINS:
            return True
    return bool(reviews)


def _load_allowlist_map(allowlist_path: str | None, curr_checked_at_utc: str) -> dict[str, dict]:
    loader = load_allowlist
    if loader is None:
        from check_pin_health_allowlist import load_allowlist as _dynamic_loader
        loader = _dynamic_loader
    path = Path(allowlist_path) if allowlist_path else DEFAULT_ALLOWLIST_PATH
    now_dt = _parse_utc(curr_checked_at_utc)
    active_map, warnings = loader(path=path, now_utc=now_dt)
    for w in warnings:
        print(f"Allowlist notice: {sanitize_plain_text(w, max_len=200)}", file=sys.stderr)
    return active_map


def _load_deprecated_ref_ids(index_path: str | None) -> set[str]:
    if not index_path:
        return set()
    doc = json.loads(Path(index_path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("references"), list):
        raise TypeError("index JSON must contain a top-level 'references' array")
    return {
        str(r["id"])
        for r in doc["references"]
        if isinstance(r, dict) and r.get("deprecated") and isinstance(r.get("id"), str)
    }


def _cmd_compute(args) -> int:
    drift_doc = json.loads(Path(args.drift_json).read_text(encoding="utf-8"))
    pin_status_doc = json.loads(Path(args.pin_status).read_text(encoding="utf-8"))
    curr_ds = json.loads(Path(args.curr_drift_state).read_text(encoding="utf-8"))
    prior_baseline = json.loads(Path(args.prior_baseline).read_text(encoding="utf-8")) if args.prior_baseline else None
    allowlist_map = _load_allowlist_map(args.allowlist, curr_ds["checkedAtUtc"])
    deprecated_ref_ids = _load_deprecated_ref_ids(args.index)
    hygiene_md = Path(args.hygiene_md).read_text(encoding="utf-8") if args.hygiene_md else ""

    transitions_doc = compute_transitions(
        drift_doc,
        pin_status_doc,
        curr_ds,
        prior_baseline,
        allowlist_map,
        deprecated_ref_ids=deprecated_ref_ids,
    )
    report_md = render_drift_report(drift_doc, transitions_doc, hygiene_md=hygiene_md, run_url=args.run_url)

    out_t = Path(args.out_transitions)
    out_t.parent.mkdir(parents=True, exist_ok=True)
    out_t.write_text(json.dumps(transitions_doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    out_r = Path(args.out_report)
    out_r.parent.mkdir(parents=True, exist_ok=True)
    out_r.write_text(report_md, encoding="utf-8", newline="\n")

    wd = transitions_doc["watchdog"]
    close_issue = (
        transitions_doc["substantiveCount"] == 0
        and transitions_doc["standingCount"] == 0
        and not wd["alert"]
        and not transitions_doc["securityAlert"]
        and int(drift_doc.get("uncheckedCount", 0)) == 0
    )
    gh_out = args.github_output or os.environ.get("GITHUB_OUTPUT")
    _write_github_output(
        gh_out,
        [
            ("close_issue", "true" if close_issue else "false"),
            ("should_comment", "true" if transitions_doc["shouldComment"] else "false"),
            ("findings_sha256", transitions_doc["findingsSha256"]),
        ],
    )
    print(
        f"Transitions: substantive={transitions_doc['substantiveCount']}, "
        f"standing={transitions_doc['standingCount']}, shouldComment={transitions_doc['shouldComment']}"
    )
    return 0


def _cmd_finalize_state(args) -> int:
    curr_ds = json.loads(Path(args.curr_drift_state).read_text(encoding="utf-8"))
    prior_baseline = json.loads(Path(args.prior_baseline).read_text(encoding="utf-8")) if args.prior_baseline else None
    transitions_doc = json.loads(Path(args.transitions).read_text(encoding="utf-8"))
    receipt = None
    if args.comment_receipt and Path(args.comment_receipt).is_file():
        receipt = json.loads(Path(args.comment_receipt).read_text(encoding="utf-8"))

    finalized = finalize_pin_drift_state(curr_ds, prior_baseline, transitions_doc, comment_receipt=receipt)
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(finalized, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"Wrote finalized pin-drift-state to {out_p}")
    return 0


def _upsert_policy_comment(repo: str, issue_number: str, body: str) -> None:
    list_proc = subprocess.run(
        ["gh", "api", f"repos/{repo}/issues/{issue_number}/comments?per_page=100"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if list_proc.returncode != 0:
        raise RuntimeError(f"failed to list comments on issue #{issue_number}: {list_proc.stderr.strip()}")
    comments = json.loads(list_proc.stdout)
    existing_id = None
    for c in comments:
        if isinstance(c, dict) and PR_POLICY_NOTICE_MARKER in str(c.get("body") or ""):
            existing_id = c.get("id")
            break
    if existing_id is not None:
        proc = subprocess.run(
            ["gh", "api", "-X", "PATCH", f"repos/{repo}/issues/comments/{existing_id}", "-f", f"body={body}"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"failed to update policy comment {existing_id}: {proc.stderr.strip()}")
    else:
        proc = subprocess.run(
            ["gh", "issue", "comment", str(issue_number), "--repo", repo, "--body", body],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"failed to post policy comment on issue #{issue_number}: {proc.stderr.strip()}")


def _cmd_pr_create_or_fallback(args) -> int:
    gh_out = args.github_output or os.environ.get("GITHUB_OUTPUT")
    cmd = [
        "gh",
        "pr",
        "create",
        "--head",
        args.branch,
        "--base",
        args.base,
        "--title",
        args.title,
        "--body-file",
        args.body_file,
    ]
    if args.repo:
        cmd += ["--repo", args.repo]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode == 0:
        m = PR_URL_RE.search(proc.stdout or "")
        pr_url = m.group(0) if m else sanitize_plain_text((proc.stdout or "").strip(), max_len=240)
        _write_github_output(gh_out, [("pr_url", pr_url)])
        print(f"Created PR: {pr_url}")
        return 0

    stderr_text = proc.stderr or ""
    print(format_stop_commands_block(stderr_text, "avd_assess_stop_stderr"), file=sys.stderr)
    if is_pr_create_policy_blocked(stderr_text):
        print(f"::warning::{POLICY_403_SUBSTRING}; posting manual-PR notice instead.")
        if not args.issue_number:
            print("RESULT FAIL policy-403 fallback requires --issue-number", file=sys.stderr)
            return 1
        comment_body = render_policy_blocked_comment(args.branch, args.commit_sha, args.run_url)
        try:
            _upsert_policy_comment(args.repo, str(args.issue_number), comment_body)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            print(f"RESULT FAIL policy fallback comment failed: {e}", file=sys.stderr)
            return 1
        _write_github_output(gh_out, [("pr_url", "")])
        return 0

    print("RESULT FAIL gh pr create failed with non-policy error", file=sys.stderr)
    return 1


def _cmd_cleanup_orphan_branch(args) -> int:
    drift_doc = json.loads(Path(args.drift_json).read_text(encoding="utf-8"))
    unpinned = (drift_doc.get("checklistDrift") or {}).get("unpinnedIds") or []
    if unpinned:
        print(f"Orphan cleanup skipped: {len(unpinned)} unpinned checklist ID(s) still open")
        return 0

    ref_proc = subprocess.run(
        ["gh", "api", f"repos/{args.repo}/git/ref/heads/{args.branch}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if ref_proc.returncode != 0:
        print(f"Orphan cleanup: branch {args.branch} does not exist")
        return 0

    cmp_proc = subprocess.run(
        ["gh", "api", f"repos/{args.repo}/compare/{args.base}...{args.branch}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if cmp_proc.returncode != 0:
        print(
            f"Orphan cleanup failed comparing {args.base}...{args.branch}: {cmp_proc.stderr.strip()}",
            file=sys.stderr,
        )
        return 1
    try:
        cmp_doc = json.loads(cmp_proc.stdout)
    except (ValueError, TypeError) as e:
        print(f"Orphan cleanup failed parsing compare JSON: {e}", file=sys.stderr)
        return 1
    if not isinstance(cmp_doc, dict):
        print("Orphan cleanup failed: compare payload must be a JSON object", file=sys.stderr)
        return 1
    commits = [
        {
            "author": {"login": ((c.get("author") or {}).get("login") or "")},
            "authorName": (((c.get("commit") or {}).get("author") or {}).get("name") or ""),
            "authorEmail": (((c.get("commit") or {}).get("author") or {}).get("email") or ""),
        }
        for c in (cmp_doc.get("commits") or [])
    ]

    pr_proc = subprocess.run(
        ["gh", "pr", "list", "--repo", args.repo, "--head", args.branch, "--state", "all", "--json", "number,reviews"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if pr_proc.returncode != 0:
        print(
            f"Orphan cleanup failed listing PRs for {args.branch}: {pr_proc.stderr.strip()}",
            file=sys.stderr,
        )
        return 1
    try:
        prs = json.loads(pr_proc.stdout)
    except (ValueError, TypeError) as e:
        print(f"Orphan cleanup failed parsing PR list JSON: {e}", file=sys.stderr)
        return 1
    if not isinstance(prs, list):
        print("Orphan cleanup failed: PR list payload must be a JSON array", file=sys.stderr)
        return 1
    reviews = []
    for pr in prs:
        if isinstance(pr, dict):
            reviews.extend(pr.get("reviews") or [])

    if _has_human_activity(commits, reviews):
        print(f"Orphan cleanup skipped: human activity detected on {args.branch}")
        return 0

    del_proc = subprocess.run(
        ["gh", "api", "-X", "DELETE", f"repos/{args.repo}/git/refs/heads/{args.branch}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if del_proc.returncode != 0:
        print(f"Failed deleting orphan branch {args.branch}: {del_proc.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"Deleted orphan bot branch {args.branch}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cmp = sub.add_parser("compute", help="Compute transitions and render Pin drift report.")
    p_cmp.add_argument("--drift-json", required=True)
    p_cmp.add_argument("--pin-status", required=True)
    p_cmp.add_argument("--curr-drift-state", required=True)
    p_cmp.add_argument("--prior-baseline", default="")
    p_cmp.add_argument("--allowlist", default="")
    p_cmp.add_argument("--index", default="")
    p_cmp.add_argument("--hygiene-md", default="")
    p_cmp.add_argument("--run-url", default="")
    p_cmp.add_argument("--out-transitions", required=True)
    p_cmp.add_argument("--out-report", required=True)
    p_cmp.add_argument("--github-output", default="")

    p_fin = sub.add_parser("finalize-state", help="Finalize pin-drift-state/<commit>.json.")
    p_fin.add_argument("--curr-drift-state", required=True)
    p_fin.add_argument("--prior-baseline", default="")
    p_fin.add_argument("--transitions", required=True)
    p_fin.add_argument("--comment-receipt", default="")
    p_fin.add_argument("--out", required=True)

    p_pr = sub.add_parser("pr-create-or-fallback", help="Create PR or post policy-403 fallback notice.")
    p_pr.add_argument("--repo", default="avd-ops/avd-assess")
    p_pr.add_argument("--branch", required=True)
    p_pr.add_argument("--base", default="main")
    p_pr.add_argument("--title", required=True)
    p_pr.add_argument("--body-file", required=True)
    p_pr.add_argument("--issue-number", default="")
    p_pr.add_argument("--commit-sha", default="")
    p_pr.add_argument("--run-url", default="")
    p_pr.add_argument("--github-output", default="")

    p_cln = sub.add_parser("cleanup-orphan-branch", help="Delete bot-only expand branch when unpinnedIds == 0.")
    p_cln.add_argument("--repo", default="avd-ops/avd-assess")
    p_cln.add_argument("--branch", default="maintain/expand-rollup")
    p_cln.add_argument("--base", default="main")
    p_cln.add_argument("--drift-json", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "compute":
        return _cmd_compute(args)
    if args.cmd == "finalize-state":
        return _cmd_finalize_state(args)
    if args.cmd == "pr-create-or-fallback":
        return _cmd_pr_create_or_fallback(args)
    if args.cmd == "cleanup-orphan-branch":
        return _cmd_cleanup_orphan_branch(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
