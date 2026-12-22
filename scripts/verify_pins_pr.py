#!/usr/bin/env python3
"""Fork-safe two-job Layer A PR pin verification (avd-ops/docs/sot-claim-verification-spec.md section 3.3).

Job 1 (--mode fetch, permissions: {}):
  Reads newly added/modified references/*.yaml files, checks live HEAD git_commit_id and declared
  in-page anchors via scripts/http_policy.py without persisting any raw vendor HTML, and emits a
  strictly structured JSON metadata report.

Job 2 (--mode report, trusted base branch):
  Validates Job 1's JSON artifact against the strict schema before reading any field, and renders
  an ASCII Markdown summary table without executing PR-submitted code.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import http_policy

REPORT_SCHEMA = "avd-assess-layer-a-report/v1"
REPORT_KEYS = {"schema", "baseSha", "headSha", "refsTreeSha256", "checkedRefs"}
REF_ENTRY_KEYS = {"refId", "url", "pinKind", "pinStatus", "errorCategory", "claims"}
CLAIM_ENTRY_KEYS = {"claimId", "saysSha256", "anchor", "anchorStatus"}

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
REF_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
CLAIM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,63}$")
ANCHOR_RE = re.compile(r"^#[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
LEARN_PIN_RE = re.compile(r"^Learn git_commit_id ([0-9a-f]{40}), updated_at \d{4}-\d{2}-\d{2}$")
META_RE = re.compile(r'<meta name="(git_commit_id|updated_at)" content="([^"]+)"')
UNSAFE_TEXT_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")

MAX_REFS = 500
MAX_CLAIMS_PER_REF = 250
MAX_URL_LEN = 512
PIN_KINDS = {"learn", "github", "other"}
PIN_STATUSES = {"matched", "unverified", "policy_ok", "policy_rejected"}
ERROR_CATEGORIES = {None, "policy_rejected", "network_error", "missing_meta"}
ANCHOR_STATUSES = {"none", "matched", "missing", "unverified"}


def _has_unsafe_text(val):
    if not isinstance(val, str):
        return True
    if any(ord(ch) > 127 for ch in val):
        return True
    return bool(UNSAFE_TEXT_RE.search(val))


def _valid_https_url(val):
    if not isinstance(val, str) or not val or len(val) > MAX_URL_LEN:
        return False
    if _has_unsafe_text(val) or any(ch.isspace() for ch in val):
        return False
    return val.startswith("https://")


def validate_report(data):
    """Validate Job 1 JSON report strictly. Returns a list of error strings (empty if valid)."""
    errs = []
    if not isinstance(data, dict):
        return ["report root must be a JSON object"]
    if set(data.keys()) != REPORT_KEYS:
        return [f"report keys must be {sorted(REPORT_KEYS)}, got {sorted(data.keys())}"]
    if data["schema"] != REPORT_SCHEMA:
        errs.append(f"schema must be {REPORT_SCHEMA!r}, got {data['schema']!r}")
    for sha_key in ("baseSha", "headSha"):
        if not isinstance(data[sha_key], str) or not SHA40_RE.fullmatch(data[sha_key]):
            errs.append(f"{sha_key} must be a 40-char lowercase hex SHA")
    if not isinstance(data["refsTreeSha256"], str) or not SHA64_RE.fullmatch(data["refsTreeSha256"]):
        errs.append("refsTreeSha256 must be a 64-char lowercase hex SHA-256")
    refs = data["checkedRefs"]
    if not isinstance(refs, list):
        return errs + ["checkedRefs must be a list"]
    if len(refs) > MAX_REFS:
        return errs + [f"checkedRefs exceeds max {MAX_REFS}"]

    for i, entry in enumerate(refs):
        prefix = f"checkedRefs[{i}]"
        if not isinstance(entry, dict):
            errs.append(f"{prefix}: must be an object")
            continue
        if set(entry.keys()) != REF_ENTRY_KEYS:
            errs.append(f"{prefix}: keys must be {sorted(REF_ENTRY_KEYS)}")
            continue
        if not isinstance(entry["refId"], str) or not REF_ID_RE.fullmatch(entry["refId"]):
            errs.append(f"{prefix}: invalid refId")
        if not _valid_https_url(entry["url"]):
            errs.append(f"{prefix}: invalid url")
        if entry["pinKind"] not in PIN_KINDS:
            errs.append(f"{prefix}: invalid pinKind {entry['pinKind']!r}")
        if entry["pinStatus"] not in PIN_STATUSES:
            errs.append(f"{prefix}: invalid pinStatus {entry['pinStatus']!r}")
        if entry["errorCategory"] not in ERROR_CATEGORIES:
            errs.append(f"{prefix}: invalid errorCategory {entry['errorCategory']!r}")
        claims = entry["claims"]
        if not isinstance(claims, list) or len(claims) > MAX_CLAIMS_PER_REF:
            errs.append(f"{prefix}: claims must be a list with at most {MAX_CLAIMS_PER_REF} items")
            continue
        for j, c in enumerate(claims):
            cp = f"{prefix}.claims[{j}]"
            if not isinstance(c, dict):
                errs.append(f"{cp}: must be an object")
                continue
            if set(c.keys()) != CLAIM_ENTRY_KEYS:
                errs.append(f"{cp}: keys must be {sorted(CLAIM_ENTRY_KEYS)}")
                continue
            if not isinstance(c["claimId"], str) or not CLAIM_ID_RE.fullmatch(c["claimId"]):
                errs.append(f"{cp}: invalid claimId")
            if not isinstance(c["saysSha256"], str) or not SHA64_RE.fullmatch(c["saysSha256"]):
                errs.append(f"{cp}: invalid saysSha256")
            anc = c["anchor"]
            if anc is not None and (not isinstance(anc, str) or not ANCHOR_RE.fullmatch(anc)):
                errs.append(f"{cp}: invalid anchor")
            if c["anchorStatus"] not in ANCHOR_STATUSES:
                errs.append(f"{cp}: invalid anchorStatus {c['anchorStatus']!r}")
    return errs


def _anchor_present(html_text, anchor):
    target = anchor[1:]
    pat = re.compile(rf'''\b(?:id|name)=["']{re.escape(target)}["']''', re.IGNORECASE)
    return bool(pat.search(html_text))


def check_ref(ref_doc, fetcher=http_policy.safe_fetch):
    """Check one reference dict and return a schema-valid entry without retaining raw HTML."""
    ref_id = str(ref_doc.get("id", ""))
    url = str(ref_doc.get("url", ""))
    pin = str(ref_doc.get("pin", ""))
    raw_claims = ref_doc.get("claims") or []

    pin_kind = "other"
    pin_status = "unverified"
    error_cat = None
    live_html = None

    learn_match = LEARN_PIN_RE.match(pin)
    if learn_match:
        pin_kind = "learn"
        pinned_sha = learn_match.group(1)
        try:
            html_body = fetcher(url, method="GET", allowed_classes=("learn",))
            meta = dict(META_RE.findall(html_body))
            live_sha = meta.get("git_commit_id", "")
            if not SHA40_RE.fullmatch(live_sha):
                pin_status = "unverified"
                error_cat = "missing_meta"
            elif live_sha == pinned_sha:
                pin_status = "matched"
                live_html = html_body
            else:
                pin_status = "unverified"
            # Discard raw HTML unless live commit matched HEAD for anchor checking below.
            del html_body
        except http_policy.PolicyError:
            pin_status = "unverified"
            error_cat = "policy_rejected"
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
            pin_status = "unverified"
            error_cat = "network_error"
    elif pin.startswith("https://github.com/"):
        pin_kind = "github"
        try:
            http_policy.validate_url(pin, allowed_classes=("github_pinned",))
            pin_status = "policy_ok"
        except http_policy.PolicyError:
            pin_status = "policy_rejected"
            error_cat = "policy_rejected"

    claim_entries = []
    for c in raw_claims:
        cid = str(c.get("id", ""))
        says = str(c.get("says", ""))
        says_sha = hashlib.sha256(says.encode("utf-8")).hexdigest()
        anchor = c.get("anchor")
        if anchor is None:
            anc_status = "none"
        elif pin_status == "matched" and live_html is not None:
            anc_status = "matched" if _anchor_present(live_html, anchor) else "missing"
        else:
            anc_status = "unverified"
        claim_entries.append({
            "claimId": cid,
            "saysSha256": says_sha,
            "anchor": anchor,
            "anchorStatus": anc_status,
        })
    live_html = None

    return {
        "refId": ref_id,
        "url": url,
        "pinKind": pin_kind,
        "pinStatus": pin_status,
        "errorCategory": error_cat,
        "claims": claim_entries,
    }


def compute_refs_tree_sha256(root=ROOT):
    """Compute a deterministic SHA-256 over sorted references/*.yaml relative paths and contents."""
    h = hashlib.sha256()
    refs_dir = Path(root) / "references"
    for path in sorted(refs_dir.glob("*.yaml")):
        rel = path.relative_to(root).as_posix()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        h.update(f"{rel}:{digest}\n".encode("ascii"))
    return h.hexdigest()


def _changed_ref_files(base_sha, head_sha):
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--name-only", "--diff-filter=AM", base_sha, head_sha, "--", "references"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git diff failed")
    return [p.strip() for p in proc.stdout.splitlines() if p.strip().endswith(".yaml")]


def render_summary(report):
    """Validate report strictly and return an ASCII Markdown summary."""
    errs = validate_report(report)
    if errs:
        raise ValueError("invalid Layer A report: " + "; ".join(errs[:5]))
    lines = [
        "## Layer A PR Pin Verification",
        "",
        f"- Base SHA: `{report['baseSha']}`",
        f"- Head SHA: `{report['headSha']}`",
        f"- Refs tree SHA-256: `{report['refsTreeSha256']}`",
        f"- References checked: {len(report['checkedRefs'])}",
        "",
    ]
    if not report["checkedRefs"]:
        lines.append("No references added or modified.")
        return "\n".join(lines) + "\n"
    lines += [
        "| Reference | Kind | Pin status | Error | Anchors |",
        "|---|---|---|---|---|",
    ]
    for entry in report["checkedRefs"]:
        declared = [c for c in entry["claims"] if c["anchor"] is not None]
        if not declared:
            anc_text = "none"
        else:
            counts = {}
            for c in declared:
                st = c["anchorStatus"]
                counts[st] = counts.get(st, 0) + 1
            anc_text = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        err_text = entry["errorCategory"] or "-"
        lines.append(
            f"| `{entry['refId']}` | {entry['pinKind']} | {entry['pinStatus']} | {err_text} | {anc_text} |"
        )
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", choices=("fetch", "report"), required=True)
    ap.add_argument("--base-sha", default="")
    ap.add_argument("--head-sha", default="")
    ap.add_argument("--files", nargs="*", default=None)
    ap.add_argument("--out", default="")
    ap.add_argument("--in", dest="inp", default="")
    ap.add_argument("--summary-out", default="")
    args = ap.parse_args(argv)

    if args.mode == "fetch":
        # Only Job 1 needs YAML parsing; Job 2 stays pure stdlib.
        import yaml

        if not SHA40_RE.fullmatch(args.base_sha) or not SHA40_RE.fullmatch(args.head_sha):
            print("RESULT FAIL --base-sha and --head-sha must be 40-char lowercase hex SHAs", file=sys.stderr)
            return 1
        rel_files = args.files if args.files is not None else _changed_ref_files(args.base_sha, args.head_sha)
        checked = []
        for rel in sorted(rel_files):
            path = ROOT / rel
            if not path.is_file():
                continue
            ref_doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            checked.append(check_ref(ref_doc))
        report = {
            "schema": REPORT_SCHEMA,
            "baseSha": args.base_sha,
            "headSha": args.head_sha,
            "refsTreeSha256": compute_refs_tree_sha256(ROOT),
            "checkedRefs": checked,
        }
        errs = validate_report(report)
        if errs:
            print("RESULT FAIL generated invalid report: " + "; ".join(errs[:5]), file=sys.stderr)
            return 1
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        print(f"RESULT PASS layer-a fetch wrote {len(checked)} ref(s) to {out_path}")
        return 0

    # report mode (pure stdlib; fails closed on malformed Job 1 artifact)
    inp_path = Path(args.inp)
    try:
        data = json.loads(inp_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"RESULT FAIL unreadable Layer A artifact: {e}", file=sys.stderr)
        return 1
    try:
        md = render_summary(data)
    except ValueError as e:
        print(f"RESULT FAIL {e}", file=sys.stderr)
        return 1
    if args.summary_out:
        with open(args.summary_out, "a", encoding="utf-8") as fh:
            fh.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
