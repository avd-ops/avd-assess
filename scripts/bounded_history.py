#!/usr/bin/env python3
"""Bounded historical release-zip downloader and verifier for pins.yml (pure stdlib).

Replaces unbounded `gh release list --limit 200` download loops with explicit caps on release
count, per-archive bytes, aggregate bytes, and elapsed seconds, reporting incomplete auxiliary
coverage explicitly (avd-ops/docs/sot-claim-verification-spec.md section 3.4).

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "bundle"))
import build_site

DEFAULT_MAX_RELEASES = 10
DEFAULT_MAX_ARCHIVE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_ELAPSED_SECONDS = 120
SEMVER_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def _semver_key(tag_name):
    m = SEMVER_TAG_RE.match(str(tag_name))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def select_bounded_releases(releases, max_releases=DEFAULT_MAX_RELEASES):
    """Return (selected_newest_first, skipped_older) filtered to valid vMAJOR.MINOR.PATCH tags."""
    valid = []
    for r in releases:
        tag = r.get("tagName", "")
        key = _semver_key(tag)
        if key is not None:
            valid.append((key, r))
    valid.sort(key=lambda pair: pair[0], reverse=True)
    ordered = [r for _, r in valid]
    if max_releases <= 0:
        return [], ordered
    return ordered[:max_releases], ordered[max_releases:]


def fetch_bounded_history(
    releases,
    downloader,
    verifier,
    extractor,
    max_releases=DEFAULT_MAX_RELEASES,
    max_archive_bytes=DEFAULT_MAX_ARCHIVE_BYTES,
    max_total_bytes=DEFAULT_MAX_TOTAL_BYTES,
    max_elapsed_seconds=DEFAULT_MAX_ELAPSED_SECONDS,
    clock=time.monotonic,
):
    """Download, verify, and extract historical releases within explicit count/byte/time caps.

    Always processes newest-first so the latest previous release is prioritized. Returns a
    coverage report dict with complete=True only when every valid release was scanned.
    """
    selected, skipped_by_count = select_bounded_releases(releases, max_releases=max_releases)
    start = clock()
    scanned = []
    skipped = [r["tagName"][1:] for r in skipped_by_count]
    total_bytes = 0
    reason = "max_releases" if skipped_by_count else None

    for idx, rel in enumerate(selected):
        tag = rel["tagName"]
        version = tag[1:]
        elapsed = clock() - start
        if elapsed >= max_elapsed_seconds:
            reason = "max_elapsed_seconds"
            skipped.extend(r["tagName"][1:] for r in selected[idx:])
            break
        size_bytes = downloader(tag, version)
        if size_bytes > max_archive_bytes:
            reason = "max_archive_bytes"
            skipped.extend(r["tagName"][1:] for r in selected[idx:])
            break
        if total_bytes + size_bytes > max_total_bytes:
            reason = "max_total_bytes"
            skipped.extend(r["tagName"][1:] for r in selected[idx:])
            break
        verifier(tag, version)
        extractor(tag, version)
        total_bytes += size_bytes
        scanned.append((version, rel.get("publishedAt", "")))

    scanned_versions = sorted((v for v, _ in scanned), key=lambda v: tuple(int(x) for x in v.split(".")))
    skipped_versions = sorted(set(skipped), key=lambda v: tuple(int(x) for x in v.split(".")))
    return {
        "schema": "avd-assess-history-coverage/v1",
        "complete": reason is None,
        "scannedVersions": scanned_versions,
        "skippedVersions": skipped_versions,
        "totalBytes": total_bytes,
        "elapsedSeconds": round(max(0.0, clock() - start), 3),
        "reason": reason,
    }


def _run(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({' '.join(cmd)}): {proc.stderr.strip()}")
    return proc.stdout


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--max-releases", type=int, default=DEFAULT_MAX_RELEASES)
    ap.add_argument("--max-archive-bytes", type=int, default=DEFAULT_MAX_ARCHIVE_BYTES)
    ap.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    ap.add_argument("--max-elapsed-seconds", type=int, default=DEFAULT_MAX_ELAPSED_SECONDS)
    args = ap.parse_args(argv)

    out_dir = Path(args.out)
    zips_dir = out_dir / "zips"
    zips_dir.mkdir(parents=True, exist_ok=True)
    raw_list = _run(
        ["gh", "release", "list", "--repo", args.repo, "--exclude-drafts", "--limit", "200", "--json", "tagName,publishedAt"]
    )
    releases = json.loads(raw_list)
    pub_dates = {r["tagName"][1:]: r.get("publishedAt", "") for r in releases if _semver_key(r.get("tagName", ""))}

    def download(tag, version):
        asset = f"avd-assess-{version}.zip"
        _run(["gh", "release", "download", tag, "--repo", args.repo, "-p", asset, "-D", str(zips_dir)])
        return (zips_dir / asset).stat().st_size

    def verify(tag, version):
        asset = zips_dir / f"avd-assess-{version}.zip"
        _run([
            "gh",
            "attestation",
            "verify",
            str(asset),
            "-R",
            args.repo,
            "--signer-workflow",
            f"{args.repo}/.github/workflows/release.yml",
            "--source-ref",
            f"refs/tags/{tag}",
            "--predicate-type",
            "https://slsa.dev/provenance/v1",
        ])

    def extract(tag, version):
        asset = zips_dir / f"avd-assess-{version}.zip"
        build_site.safe_extract(asset, out_dir / version)

    coverage = fetch_bounded_history(
        releases,
        downloader=download,
        verifier=verify,
        extractor=extract,
        max_releases=args.max_releases,
        max_archive_bytes=args.max_archive_bytes,
        max_total_bytes=args.max_total_bytes,
        max_elapsed_seconds=args.max_elapsed_seconds,
    )
    if not coverage["scannedVersions"]:
        print("RESULT FAIL no earlier attested releases scanned; failing closed", file=sys.stderr)
        return 1

    dates = {v: pub_dates.get(v, "") for v in coverage["scannedVersions"]}
    (out_dir / "dates.json").write_text(json.dumps(dates, indent=2) + "\n", encoding="utf-8")
    (out_dir / "previous").write_text(coverage["scannedVersions"][-1], encoding="utf-8")
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(coverage, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if not coverage["complete"]:
        print(
            f"RESULT WARN incomplete auxiliary history coverage ({coverage['reason']}): "
            f"scanned {len(coverage['scannedVersions'])}, skipped {len(coverage['skippedVersions'])}"
        )
    else:
        print(f"RESULT PASS bounded history scanned {len(coverage['scannedVersions'])} releases ({coverage['totalBytes']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
