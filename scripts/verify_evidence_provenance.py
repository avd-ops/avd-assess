#!/usr/bin/env python3
"""Fork-safe two-job provenance verifier for public C25 evidence records (pure stdlib).

Job 1 (--mode fetch, permissions: {}):
  Inspects added/modified evidence/**/*.json (or --all) and checks whether declared
  experiment.runRecordRef public commits resolve on GitHub via scripts/http_policy.py
  (HEAD only, allowlisted avd-ops repositories, no raw HTML retained). Emits a strict
  JSON report (avd-assess-evidence-provenance/v1).

Job 2 (--mode report, trusted base branch):
  Validates Job 1's JSON artifact strictly before reading any field, and renders an
  ASCII Markdown summary table without executing PR-submitted code.

Scope limit:
  Resolving a public commit proves only that the commit exists in the named public
  repository ('public-commit-only'). It does not prove the #fragment run record or
  experiment.rawArtifactSha256 raw artifact contents. Offline checks always report
  provenance as 'declared'.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import json
import re
import subprocess
import sys
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import http_policy  # noqa: E402

REPORT_SCHEMA = "avd-assess-evidence-provenance/v1"
REPORT_KEYS = {"schema", "baseSha", "headSha", "records"}
ENTRY_KEYS = {
    "recordId",
    "path",
    "schema",
    "runRecordRef",
    "rawArtifactSha256Prefix",
    "provenanceStatus",
    "verificationScope",
    "detailStatus",
    "targetUrl",
}

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA12_RE = re.compile(r"^[0-9a-f]{12}$")
REF_RE = re.compile(r"^([a-z0-9-]+)@([0-9a-f]{40})#([A-Za-z0-9_-]+)$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_PATH_RE = re.compile(r"^evidence/[A-Za-z0-9._/-]{1,180}\.json$")
SAFE_SCHEMA_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}/v[0-9]+$")
UNSAFE_TEXT_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")

PROVENANCE_STATUSES = {"declared", "verified", "unverified"}
VERIFICATION_SCOPES = {"none", "public-commit-only"}
DETAIL_STATUSES = {
    "commit_resolved",
    "commit_not_found",
    "repo_not_allowlisted",
    "network_error",
    "invalid_ref",
    "no_ref",
}
MAX_RECORDS = 500
MAX_URL_LEN = 512


def _has_unsafe_text(val):
    if not isinstance(val, str):
        return True
    if any(ord(ch) > 127 for ch in val):
        return True
    return bool(UNSAFE_TEXT_RE.search(val))


def parse_run_record_ref(ref):
    """Parse '<repo>@<40-hex-sha>#<fragment>' into (repo, sha, fragment), or None."""
    if not isinstance(ref, str):
        return None
    m = REF_RE.fullmatch(ref)
    return (m.group(1), m.group(2), m.group(3)) if m else None


def check_record_provenance(doc, rel_path, fetcher=http_policy.safe_fetch):
    """Check one evidence dict's declared runRecordRef against public GitHub via http_policy."""
    record_id = str(doc.get("id", "unknown")) if isinstance(doc, dict) else "unknown"
    schema_str = doc.get("schema") if isinstance(doc, dict) and isinstance(doc.get("schema"), str) else "unknown/v0"
    exp = (doc.get("experiment") or {}) if isinstance(doc, dict) and isinstance(doc.get("experiment"), dict) else {}
    ref = exp.get("runRecordRef")
    rhash = exp.get("rawArtifactSha256")
    hash_prefix = rhash[:12] if isinstance(rhash, str) and len(rhash) >= 12 and SHA12_RE.fullmatch(rhash[:12]) else None

    base = {
        "recordId": record_id,
        "path": str(rel_path).replace("\\", "/"),
        "schema": schema_str,
        "runRecordRef": ref if isinstance(ref, str) else None,
        "rawArtifactSha256Prefix": hash_prefix,
        "provenanceStatus": "declared",
        "verificationScope": "none",
        "detailStatus": "no_ref",
        "targetUrl": None,
    }
    if not ref:
        return base

    parsed = parse_run_record_ref(ref)
    if parsed is None:
        base["provenanceStatus"] = "unverified"
        base["detailStatus"] = "invalid_ref"
        return base

    repo, commit, _fragment = parsed
    url = f"https://github.com/avd-ops/{repo}/tree/{commit}"
    try:
        http_policy.validate_url(url, allowed_classes=("github_pinned",))
    except http_policy.PolicyError:
        base["provenanceStatus"] = "unverified"
        base["detailStatus"] = "repo_not_allowlisted"
        return base

    base["targetUrl"] = url
    try:
        fetcher(url, method="HEAD", allowed_classes=("github_pinned",))
        base["provenanceStatus"] = "verified"
        base["verificationScope"] = "public-commit-only"
        base["detailStatus"] = "commit_resolved"
    except http_policy.PolicyError:
        base["provenanceStatus"] = "unverified"
        base["detailStatus"] = "repo_not_allowlisted"
        base["targetUrl"] = None
    except urllib.error.HTTPError as e:
        base["provenanceStatus"] = "unverified"
        base["detailStatus"] = "commit_not_found" if e.code in (404, 410) else "network_error"
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        base["provenanceStatus"] = "unverified"
        base["detailStatus"] = "network_error"
    return base


def validate_report(data):
    """Validate Job 1 provenance report strictly. Returns list of error strings."""
    errs = []
    if not isinstance(data, dict):
        return ["report root must be a JSON object"]
    if set(data.keys()) != REPORT_KEYS:
        return [f"report keys must be {sorted(REPORT_KEYS)}, got {sorted(data.keys())}"]
    if data["schema"] != REPORT_SCHEMA:
        errs.append(f"schema must be {REPORT_SCHEMA!r}, got {data['schema']!r}")
    for key in ("baseSha", "headSha"):
        if not isinstance(data[key], str) or not SHA40_RE.fullmatch(data[key]):
            errs.append(f"{key} must be a 40-char lowercase hex SHA")
    records = data["records"]
    if not isinstance(records, list):
        return errs + ["records must be a list"]
    if len(records) > MAX_RECORDS:
        return errs + [f"records exceeds max {MAX_RECORDS}"]

    for i, entry in enumerate(records):
        prefix = f"records[{i}]"
        if not isinstance(entry, dict):
            errs.append(f"{prefix}: must be an object")
            continue
        if set(entry.keys()) != ENTRY_KEYS:
            errs.append(f"{prefix}: keys must be {sorted(ENTRY_KEYS)}")
            continue
        rid = entry["recordId"]
        if _has_unsafe_text(rid) or not SAFE_ID_RE.fullmatch(rid):
            errs.append(f"{prefix}: invalid recordId")
        path = entry["path"]
        if _has_unsafe_text(path) or not SAFE_PATH_RE.fullmatch(path) or ".." in path.split("/"):
            errs.append(f"{prefix}: invalid path")
        sch = entry["schema"]
        if _has_unsafe_text(sch) or not SAFE_SCHEMA_RE.fullmatch(sch):
            errs.append(f"{prefix}: invalid schema")
        ref = entry["runRecordRef"]
        if ref is not None and (_has_unsafe_text(ref) or len(ref) > 256):
            errs.append(f"{prefix}: invalid runRecordRef")
        hpre = entry["rawArtifactSha256Prefix"]
        if hpre is not None and (not isinstance(hpre, str) or not SHA12_RE.fullmatch(hpre)):
            errs.append(f"{prefix}: invalid rawArtifactSha256Prefix")
        if entry["provenanceStatus"] not in PROVENANCE_STATUSES:
            errs.append(f"{prefix}: invalid provenanceStatus {entry['provenanceStatus']!r}")
        if entry["verificationScope"] not in VERIFICATION_SCOPES:
            errs.append(f"{prefix}: invalid verificationScope {entry['verificationScope']!r}")
        if entry["detailStatus"] not in DETAIL_STATUSES:
            errs.append(f"{prefix}: invalid detailStatus {entry['detailStatus']!r}")
        turl = entry["targetUrl"]
        if turl is not None and (
            _has_unsafe_text(turl)
            or len(turl) > MAX_URL_LEN
            or not turl.startswith("https://github.com/avd-ops/")
        ):
            errs.append(f"{prefix}: invalid targetUrl")
    return errs


def render_report_md(data):
    """Render a validated provenance report as an ASCII Markdown table."""
    records = data["records"]
    verified_n = sum(1 for r in records if r["provenanceStatus"] == "verified")
    unverified_n = sum(1 for r in records if r["provenanceStatus"] == "unverified")
    declared_n = sum(1 for r in records if r["provenanceStatus"] == "declared")
    lines = [
        "## Evidence provenance check (report-only)",
        "",
        f"- Verified (`public-commit-only`): {verified_n}",
        f"- Unverified (needs review): {unverified_n}",
        f"- Declared only (no `runRecordRef`): {declared_n}",
        "",
        "Scope note: `verified` with scope `public-commit-only` confirms only that the declared",
        "commit SHA resolves in an allowlisted public `avd-ops` repository. It does not prove the",
        "`#fragment` run record or `rawArtifactSha256` artifact bytes. Offline checks always report",
        "provenance as `declared`.",
        "",
    ]
    if not records:
        lines.append("No evidence files added or modified in this range.")
        lines.append("")
        return "\n".join(lines)
    lines.extend([
        "| Record | Provenance | Scope | Detail | Ref |",
        "|---|---|---|---|---|",
    ])
    for r in records:
        ref_disp = r["runRecordRef"] or "-"
        lines.append(
            f"| `{r['recordId']}` | `{r['provenanceStatus']}` | `{r['verificationScope']}` "
            f"| `{r['detailStatus']}` | `{ref_disp}` |"
        )
    lines.append("")
    return "\n".join(lines)


def _git_output(*args):
    res = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout.strip()


def _select_evidence_paths(base_sha, head_sha, check_all):
    if check_all:
        ev_dir = ROOT / "evidence"
        if not ev_dir.exists():
            return []
        return sorted(
            p.relative_to(ROOT).as_posix()
            for p in ev_dir.rglob("*.json")
            if p.name != "schema.json"
        )
    out = _git_output("diff", "--name-only", "--diff-filter=AM", base_sha, head_sha, "--", "evidence")
    return sorted(
        line.strip().replace("\\", "/")
        for line in out.splitlines()
        if line.strip().endswith(".json") and Path(line.strip()).name != "schema.json"
    )


def cmd_fetch(args):
    if args.all:
        head = _git_output("rev-parse", "HEAD")
        base_sha, head_sha = head, head
    else:
        if not (args.base_sha and args.head_sha):
            print("RESULT FAIL --mode fetch requires --all or both --base-sha and --head-sha")
            return 1
        if not (SHA40_RE.fullmatch(args.base_sha) and SHA40_RE.fullmatch(args.head_sha)):
            print("RESULT FAIL --base-sha and --head-sha must be 40-char lowercase hex SHAs")
            return 1
        base_sha, head_sha = args.base_sha, args.head_sha

    rel_paths = _select_evidence_paths(base_sha, head_sha, args.all)
    entries = []
    for rel in rel_paths[:MAX_RECORDS]:
        fpath = ROOT / rel
        if not fpath.exists():
            continue
        try:
            doc = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            entries.append({
                "recordId": fpath.stem,
                "path": rel,
                "schema": "unknown/v0",
                "runRecordRef": None,
                "rawArtifactSha256Prefix": None,
                "provenanceStatus": "unverified",
                "verificationScope": "none",
                "detailStatus": "invalid_ref",
                "targetUrl": None,
            })
            continue
        entries.append(check_record_provenance(doc, rel))

    report = {
        "schema": REPORT_SCHEMA,
        "baseSha": base_sha,
        "headSha": head_sha,
        "records": entries,
    }
    errs = validate_report(report)
    if errs:
        for e in errs:
            print(f"RESULT FAIL {e}")
        return 1
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    print(f"RESULT PASS wrote {out_path} ({len(entries)} records)")
    return 0


def cmd_report(args):
    in_path = Path(args.input_file)
    try:
        data = json.loads(in_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"RESULT FAIL cannot read provenance report: {exc}")
        return 1
    errs = validate_report(data)
    if errs:
        for e in errs:
            print(f"RESULT FAIL {e}")
        return 1
    md = render_report_md(data)
    if args.summary_out:
        with open(args.summary_out, "a", encoding="utf-8") as fh:
            fh.write(md)
    else:
        print(md)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Fork-safe public commit provenance check for C25 evidence.")
    ap.add_argument("--mode", choices=("fetch", "report"), required=True)
    ap.add_argument("--base-sha", default=None)
    ap.add_argument("--head-sha", default=None)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--out", default="out/evidence-provenance.json")
    ap.add_argument("--in", dest="input_file", default=None)
    ap.add_argument("--summary-out", default=None)
    args = ap.parse_args(argv)
    if args.mode == "fetch":
        return cmd_fetch(args)
    if not args.input_file:
        print("RESULT FAIL --mode report requires --in <path>")
        return 1
    return cmd_report(args)


if __name__ == "__main__":
    sys.exit(main())
