#!/usr/bin/env python3
"""Validates and loads scripts/pin-health-allowlist.json (pure Python stdlib at runtime).

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import copy
import json
import re
import sys
from datetime import UTC, date, datetime
from pathlib import Path

ALLOWLIST_TTL_DAYS = 365
SCHEMA_ID = "avd-assess-pin-health-allowlist/v1"
DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().with_name("pin-health-allowlist.json")
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "contracts" / "schemas" / "pin-health-allowlist.schema.json"

REPO_RE = re.compile(r"^[a-z0-9._-]+/[a-z0-9._-]+$")
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
SPDX_RE = re.compile(r"^[A-Za-z0-9.+-]{1,64}$")

_TOP_ALLOWED_KEYS = frozenset({"$schema", "schema", "repositories"})
_ENTRY_ALLOWED_KEYS = frozenset({"repo", "archivedOk", "reason", "reviewed", "licenseAcknowledged"})
_ENTRY_REQUIRED_KEYS = frozenset({"repo", "reason", "reviewed"})
_LIC_ACK_KEYS = frozenset({"spdx", "reviewed"})


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _default_allowlisted_repos():
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import http_policy

    return http_policy.ALLOWLISTED_GH_REPOS


def _parse_today_utc(now_utc):
    if now_utc is None:
        return datetime.now(UTC).date()
    if isinstance(now_utc, datetime):
        if now_utc.tzinfo is not None:
            return now_utc.astimezone(UTC).date()
        return now_utc.date()
    if isinstance(now_utc, date):
        return now_utc
    if isinstance(now_utc, str):
        if DATE_RE.fullmatch(now_utc):
            return date.fromisoformat(now_utc)
        if re.fullmatch(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", now_utc):
            return datetime.strptime(now_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).date()
        raise ValueError(f"invalid now_utc timestamp: {now_utc!r}")
    raise ValueError(f"unsupported now_utc type: {type(now_utc).__name__}")


def _parse_iso_date(raw, field_name):
    _expect(isinstance(raw, str) and bool(DATE_RE.fullmatch(raw)), f"{field_name} must be YYYY-MM-DD, got {raw!r}")
    try:
        return date.fromisoformat(raw)
    except ValueError as e:
        raise ValueError(f"{field_name} is not a valid calendar date: {raw!r}") from e


def _validate_reason(reason, repo):
    _expect(isinstance(reason, str), f"{repo}: reason must be a string")
    _expect(3 <= len(reason) <= 200, f"{repo}: reason length must be 3..200, got {len(reason)}")
    for ch in reason:
        code = ord(ch)
        _expect(32 <= code <= 126, f"{repo}: reason contains disallowed control or non-ASCII character (ord {code})")
    _expect(
        "<!--" not in reason and "-->" not in reason and "::" not in reason,
        f"{repo}: reason contains disallowed HTML comment or workflow command sequence",
    )


def load_allowlist(path=DEFAULT_ALLOWLIST_PATH, allowlisted_repos=None, now_utc=None) -> tuple[dict[str, dict], list[str]]:
    """Load, validate, and TTL-filter the pin-health repository allowlist using pure Python stdlib.

    Returns (active_map, warnings) where active_map keys are lowercase 'owner/repo' strings and
    expired entries (> ALLOWLIST_TTL_DAYS) are omitted with an informational warning.
    """
    target = Path(path)
    try:
        raw_text = target.read_text(encoding="utf-8")
    except OSError as e:
        raise ValueError(f"could not read allowlist {target}: {e}") from e
    try:
        doc = json.loads(raw_text)
    except ValueError as e:
        raise ValueError(f"allowlist {target} is not valid JSON: {e}") from e

    _expect(isinstance(doc, dict), "allowlist root must be a JSON object")

    unexpected_top = set(doc.keys()) - _TOP_ALLOWED_KEYS
    _expect(not unexpected_top, f"unexpected top-level allowlist keys: {sorted(unexpected_top)}")
    if "$schema" in doc:
        _expect(isinstance(doc["$schema"], str), "allowlist $schema must be a string")
    _expect(doc.get("schema") == SCHEMA_ID, f"allowlist schema must be {SCHEMA_ID!r}, got {doc.get('schema')!r}")

    repos = doc.get("repositories")
    _expect(isinstance(repos, list), "allowlist 'repositories' must be a list")

    allowed_source = _default_allowlisted_repos() if allowlisted_repos is None else allowlisted_repos
    allowed_set = {str(r).lower() for r in allowed_source}
    today = _parse_today_utc(now_utc)

    active: dict[str, dict] = {}
    warnings: list[str] = []
    seen_repos: set[str] = set()

    for idx, entry in enumerate(repos):
        _expect(isinstance(entry, dict), f"repositories[{idx}] must be an object")

        keys = set(entry.keys())
        unexpected = keys - _ENTRY_ALLOWED_KEYS
        _expect(not unexpected, f"repositories[{idx}] has disallowed keys: {sorted(unexpected)}")
        missing = _ENTRY_REQUIRED_KEYS - keys
        _expect(not missing, f"repositories[{idx}] missing required keys: {sorted(missing)}")

        repo = entry["repo"]
        _expect(
            isinstance(repo, str) and bool(REPO_RE.fullmatch(repo)),
            f"repositories[{idx}].repo must be lowercase 'owner/repo' without wildcards: {repo!r}",
        )
        _expect(repo not in seen_repos, f"duplicate allowlist entry for {repo!r}")
        seen_repos.add(repo)

        _expect(repo in allowed_set, f"allowlist repository {repo!r} is not in ALLOWLISTED_GH_REPOS")

        _validate_reason(entry["reason"], repo)
        reviewed_date = _parse_iso_date(entry["reviewed"], f"{repo}.reviewed")

        has_archived_ok = False
        if "archivedOk" in entry:
            _expect(isinstance(entry["archivedOk"], bool), f"{repo}.archivedOk must be a boolean")
            has_archived_ok = entry["archivedOk"] is True

        lic_ack_active = None
        has_lic_ack = "licenseAcknowledged" in entry
        if has_lic_ack:
            lic = entry["licenseAcknowledged"]
            _expect(
                isinstance(lic, dict) and set(lic.keys()) == _LIC_ACK_KEYS,
                f"{repo}.licenseAcknowledged must be an object with exactly keys 'spdx' and 'reviewed'",
            )
            spdx = lic["spdx"]
            _expect(
                isinstance(spdx, str) and bool(SPDX_RE.fullmatch(spdx)),
                f"{repo}.licenseAcknowledged.spdx is invalid: {spdx!r}",
            )
            lic_date = _parse_iso_date(lic["reviewed"], f"{repo}.licenseAcknowledged.reviewed")
            lic_age = (today - lic_date).days
            if lic_age > ALLOWLIST_TTL_DAYS:
                warnings.append(
                    f"allowlist licenseAcknowledged for {repo} expired "
                    f"(reviewed {lic['reviewed']}, age {lic_age}d > {ALLOWLIST_TTL_DAYS}d); ignored"
                )
            else:
                lic_ack_active = {"spdx": spdx, "reviewed": lic["reviewed"]}

        _expect(has_archived_ok or has_lic_ack, f"{repo}: entry must set archivedOk: true or licenseAcknowledged")

        entry_age = (today - reviewed_date).days
        if entry_age > ALLOWLIST_TTL_DAYS:
            warnings.append(
                f"allowlist entry for {repo} expired "
                f"(reviewed {entry['reviewed']}, age {entry_age}d > {ALLOWLIST_TTL_DAYS}d); ignored"
            )
            continue

        normalized: dict = {
            "repo": repo,
            "reason": entry["reason"],
            "reviewed": entry["reviewed"],
        }
        if "archivedOk" in entry:
            normalized["archivedOk"] = entry["archivedOk"]
        if lic_ack_active is not None:
            normalized["licenseAcknowledged"] = copy.deepcopy(lic_ack_active)

        if normalized.get("archivedOk") is True or "licenseAcknowledged" in normalized:
            active[repo] = normalized

    return active, warnings


def _optional_schema_check(path: Path) -> list[str]:
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return []
    if not DEFAULT_SCHEMA_PATH.is_file():
        return []
    schema = json.loads(DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    doc = json.loads(path.read_text(encoding="utf-8"))
    return [
        f"{'/'.join(map(str, e.path))}: {e.message[:120]}"
        for e in sorted(Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path))[:5]
    ]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Validate scripts/pin-health-allowlist.json.")
    ap.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST_PATH), help="Path to pin-health-allowlist.json")
    args = ap.parse_args(argv)
    target = Path(args.allowlist)
    try:
        active, warnings = load_allowlist(target)
    except ValueError as e:
        print(f"RESULT FAIL {target}: {e}")
        return 1

    schema_errs = _optional_schema_check(target)
    if schema_errs:
        for err in schema_errs:
            print(f"RESULT FAIL {target}: {err}")
        return 1

    for warn in warnings:
        print(f"WARNING: {warn}")
    print(f"RESULT PASS {len(active)} active allowlist entries ({len(warnings)} warning(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
