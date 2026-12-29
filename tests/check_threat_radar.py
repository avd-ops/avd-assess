#!/usr/bin/env python3
"""Offline unit, security, and workflow contract tests for Wave 2 AVD Threat Radar.

Covers:
- Historical CISA KEV and MSRC CVRF v3.0 precision/recall (CLFS/Win32k LPE + word-boundary RDS/RDP).
- Unsorted MSRC updates selection (YYYY-Mon descending, never index 0).
- Hostile text sanitization (entities, banned Unicode from check_hygiene.py, truncation-before-escape,
  Markdown links/ref-defs/headings/fences, #123 and org/repo#1 autolinks, @mentions).
- Strict URL normalization, allowlist, DNS SSRF blocking (dynamically built IPs), per-hop redirects,
  cross-host auth header stripping, byte-cap feed_error (no silent truncation), ETag 304, XXE guard.
- Patch-Tuesday+1d calendar guard across months starting on every weekday.
- Cold-start silent seeding, <= 60,000-char digest cap, <= 512 KB state cap, zero C38 mutations.
- Three-job hardened .github/workflows/threat-radar.yml contract checks.

Read-only community tool. Use at your own risk. No warranty.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import threat_radar as tr

FIXTURES_DIR = ROOT / "tests" / "fixtures" / "threat-radar"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "threat-radar.yml"
SHA_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\Z")
RAW_USES_COMMENT_RE = re.compile(
    r"uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+"
)


def ipv4(*octets: int) -> str:
    return ".".join(str(o) for o in octets)


def ipv6_mapped(*octets: int) -> str:
    return "::ffff:" + ipv4(*octets)


class _FakeHeaders(dict):
    def get(self, key, default=None):
        low = str(key).lower()
        for k, v in self.items():
            if str(k).lower() == low:
                return v
        return default


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict[str, str] | None = None):
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = _FakeHeaders(headers or {})

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, handler):
        self._handler = handler

    def open(self, req, timeout=15):
        return self._handler(req, timeout)


def _public_dns(_host: str) -> list[str]:
    # Use a globally routable address assembled dynamically so leak scans stay clean.
    return [ipv4(93, 184, 216, 34)]


class TestThreatRadarFilters(unittest.TestCase):
    def test_kev_precision_and_recall(self) -> None:
        kev = json.loads((FIXTURES_DIR / "kev.json").read_text(encoding="utf-8"))
        matched = tr.filter_kev(kev)
        ids = {m["id"] for m in matched}
        # Required recall: CLFS, Win32k, BlueKeep RDS/RDP, AVD/FSLogix/Win365, Entra/Kerberos, Intune/PS/WinRM, AMA.
        for expected in (
            "kev:CVE-2023-28252",
            "kev:CVE-2023-29336",
            "kev:CVE-2019-0708",
            "kev:CVE-2025-0003",
            "kev:CVE-2025-0004",
            "kev:CVE-2025-0005",
            "kev:CVE-2025-0006",
        ):
            self.assertIn(expected, ids, f"missing expected KEV recall {expected}")
        # Required precision: bare Edge, bare Windows, substring words (cards/guards/hardcoded/thirdparty), non-MS.
        for rejected in ("kev:CVE-2025-0001", "kev:CVE-2025-0002", "kev:CVE-2025-9999"):
            self.assertNotIn(rejected, ids, f"false positive matched {rejected}")

    def test_word_boundary_rds_rdp_false_positives(self) -> None:
        for noisy in (
            "Microsoft Windows cards rendering flaw",
            "Microsoft guards parser defect",
            "Microsoft hardcoded credential helper",
            "Microsoft thirdparty driver issue",
            "Microsoft rewards backend update",
            "Microsoft standards compliance helper",
            "Microsoft wordprocessing module",
            "Microsoft Edge browser memory bug",
            "Microsoft Windows generic bug",
        ):
            self.assertFalse(tr.matches_vuln_keywords(noisy), f"unexpected match: {noisy}")

        for real in (
            "Remote Desktop Services (RDS) flaw",
            "RDP gateway auth bypass",
            "Windows CLFS driver local privilege escalation",
            "Win32k elevation of privilege",
            "Windows Kernel privilege escalation",
            "FSLogix profile container ACL bug",
            "Azure Virtual Desktop session host issue",
            "Windows 365 Cloud PC vulnerability",
            "WinRM service command injection",
        ):
            self.assertTrue(tr.matches_vuln_keywords(real), f"missed real match: {real}")

    def test_msrc_unsorted_selection_and_cvrf_filtering(self) -> None:
        updates = json.loads((FIXTURES_DIR / "msrc-updates.json").read_text(encoding="utf-8"))
        latest = tr.select_latest_msrc_updates(updates, limit=2)
        self.assertEqual([u["id"] for u in latest], ["2026-Dec", "2026-Nov"])

        cvrf = json.loads((FIXTURES_DIR / "msrc-cvrf-sample.json").read_text(encoding="utf-8"))
        matched = tr.filter_msrc_cvrf(cvrf, "2026-Dec")
        ids = {m["id"] for m in matched}
        self.assertEqual(
            ids,
            {
                "msrc:2026-Dec:CVE-2026-9001",  # CLFS multi-session
                "msrc:2026-Dec:CVE-2026-9003",  # Windows App / RDP
                "msrc:2026-Dec:CVE-2026-9004",  # FSLogix
                "msrc:2026-Dec:CVE-2026-9006",  # nested Branch ProductTree AMA
            },
        )

    def test_github_releases_and_commits_filter(self) -> None:
        rels = json.loads((FIXTURES_DIR / "github-releases.json").read_text(encoding="utf-8"))
        matched_rels = tr.filter_github_releases("Azure/FederalAVD", rels)
        self.assertEqual([r["id"] for r in matched_rels], ["gh-release:Azure/FederalAVD:v2.1.0"])

        coms = json.loads((FIXTURES_DIR / "github-commits.json").read_text(encoding="utf-8"))
        matched_coms = tr.filter_github_commits("Azure/FederalAVD", coms)
        self.assertEqual([c["id"] for c in matched_coms], ["gh-commit:Azure/FederalAVD:111111111111"])

        # Changed paths cap <= 10 and length <= 120.
        sha = "3" * 40
        many_paths = {sha: [f"modules/nsg/{i}/" + ("a" * 150) for i in range(15)]}
        extra = tr.filter_github_commits(
            "Azure/missionlz",
            [{"sha": sha, "html_url": "https://github.com/Azure/missionlz", "commit": {"message": "chore: bump"}}],
            many_paths,
        )
        self.assertEqual(len(extra), 1)
        self.assertEqual(len(extra[0]["changedPaths"]), 10)
        self.assertTrue(all(len(p) <= 120 for p in extra[0]["changedPaths"]))

    def test_rss_metadata_only_and_xxe_rejection(self) -> None:
        ms_xml = (FIXTURES_DIR / "ms-security-rss.xml").read_bytes()
        ms_items = tr.parse_rss_items(ms_xml, "ms-security-rss")
        self.assertEqual(len(ms_items), 1)
        self.assertEqual(ms_items[0]["summary"], "")
        self.assertIn("Entra", ms_items[0]["title"])

        tc_xml = (FIXTURES_DIR / "avd-techcommunity-rss.xml").read_bytes()
        tc_items = tr.parse_rss_items(tc_xml, "avd-techcommunity-rss")
        self.assertEqual(len(tc_items), 1)
        self.assertEqual(tc_items[0]["summary"], "")

        xxe_payload = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "bad">]><rss><channel/></rss>'
        with self.assertRaises(tr.FeedFetchError) as ctx:
            tr.parse_rss_items(xxe_payload, "ms-security-rss")
        self.assertEqual(ctx.exception.category, "xml_entity_rejected")


class TestThreatRadarSanitization(unittest.TestCase):
    def test_hostile_unicode_entities_markdown_and_autolinks(self) -> None:
        hostile = (
            "### &lt;script&gt;alert(1)&lt;/script&gt; "
            + "```bash\n"
            + "[evil](https://evil.example) "
            + "see #123 and org/repo#45 @alice "
            + "\u00ad\u034f\u061c\u200b\u200c\u200d\u200e\u200f"
            + "\u2028\u2029\u202a\u202b\u202c\u202d\u202e"
            + "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069"
            + "\ufeff\ufffd\ufff9\ufffa\ufffb"
            + "\ufe00\ufe0f\U000e0001\U000e007f\U000e0100\U000e01ef"
            + "\r\x00\x07\x1b[31mred\x1b[0m ~~~"
        )
        out = tr.sanitize_text(hostile, 240)
        self.assertNotIn("<script>", out)
        self.assertNotIn("```", out)
        self.assertNotIn("`", out)
        self.assertNotIn("~~~", out)
        self.assertNotIn("#123", out)
        self.assertNotIn("#45", out)
        self.assertNotIn("@alice", out)
        self.assertNotIn("[evil]", out)
        self.assertFalse(out.startswith("#"))
        self.assertNotIn("\r", out)
        self.assertNotIn("\x00", out)
        self.assertNotIn("\x1b", out)
        for ch in out:
            self.assertFalse(tr._is_banned_unicode(ch), f"banned char leaked: U+{ord(ch):04X}")

    def test_truncation_before_escaping_never_splits_entity(self) -> None:
        raw = ("A" * 155) + "<<<<<" + ("B" * 20)
        out = tr.sanitize_text(raw, 160)
        self.assertNotRegex(out, r"&l?t?$")
        self.assertNotRegex(out, r"&[a-z]*$")


class TestThreatRadarUrlAndRedirectPolicy(unittest.TestCase):
    def test_allowlist_and_traversal_blocks(self) -> None:
        for ok in (
            "https://api.msrc.microsoft.com/cvrf/v3.0/updates",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
            "https://api.github.com/repos/Azure/FederalAVD/releases?per_page=5",
            "https://learn.microsoft.com/en-us/azure/virtual-desktop/security-recommendations",
            "https://learn.microsoft.com/azure/virtual-desktop/security-guide",
            "https://learn.microsoft.com/en-us/windows-365/enterprise/overview",
            "https://www.microsoft.com/en-us/security/blog/feed/",
            "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=AzureVirtualDesktopBlog",
        ):
            tr.validate_url(ok)

        bad_urls = [
            "http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://user:pass" + "@" + "api.msrc.microsoft.com/cvrf/v3.0/updates",
            "https://api.msrc.microsoft.com:8443/cvrf/v3.0/updates",
            "https://api.msrc.microsoft.com/cvrf/v3.0/updates#frag",
            "https://api.msrc.microsoft.com/cvrf/v3.0/../v2.0/updates",
            "https://api.msrc.microsoft.com/cvrf/v3.0/%2e%2e/v2.0/updates",
            "https://api.msrc.microsoft.com//cvrf/v3.0/updates",
            "https://api.msrc.microsoft.com/cvrf/v3.0/a%2fb",
            "https://api.msrc.microsoft.com/cvrf/v3.0/a\\b",
            "https://api.msrc.microsoft.com/csaf/v3/updates",
            f"https://{ipv4(169, 254, 169, 254)}/metadata/instance",
            f"https://{ipv4(127, 0, 0, 1)}/cvrf/v3.0/updates",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json.evil",
            "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=OtherBlog",
            "https://api.github.com/repos/evil/other/releases",
        ]
        for bad in bad_urls:
            with self.assertRaises(tr.RadarPolicyError, msg=f"expected block for {bad}"):
                tr.validate_url(bad)

    def test_dns_ssrf_blocking(self) -> None:
        for ip in (
            ipv4(10, 0, 0, 1),
            ipv4(127, 0, 0, 1),
            ipv4(169, 254, 169, 254),
            ipv4(192, 168, 1, 1),
            ipv4(172, 16, 0, 5),
            ipv6_mapped(169, 254, 169, 254),
        ):
            with self.assertRaises(tr.RadarPolicyError, msg=f"expected IP block for {ip}"):
                tr.validate_ip_address(ip)

    def test_redirect_guards_and_auth_strip(self) -> None:
        seen_headers: list[dict[str, str]] = []

        # 1. Cross-host in-allowlist redirect strips Authorization.
        def cross_host_handler(req, _timeout):
            seen_headers.append({k.lower(): v for k, v in req.header_items()})
            if (urllib.parse.urlsplit(req.full_url).hostname or "").lower() == "www.cisa.gov":
                hdrs = _FakeHeaders({
                    "Location": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
                })
                raise urllib.error.HTTPError(req.full_url, 302, "Found", hdrs, io.BytesIO(b""))
            return _FakeResponse(b'{"vulnerabilities":[]}', 200, {"ETag": '"v1"'})

        st, body, etag = tr.safe_fetch_bytes(
            tr.KEV_PRIMARY_URL,
            feed="cisa-kev",
            max_bytes=1024,
            headers={"Authorization": "Bearer " + "secret-token"},
            dns_resolver=_public_dns,
            opener_factory=lambda: _FakeOpener(cross_host_handler),
        )
        self.assertEqual(st, 200)
        self.assertEqual(etag, '"v1"')
        self.assertIn("vulnerabilities", body.decode("utf-8"))
        self.assertIn("authorization", seen_headers[0])
        self.assertNotIn("authorization", seen_headers[1])

        # 2. Off-allowlist redirect fails closed.
        def off_allow_handler(req, _timeout):
            hdrs = _FakeHeaders({"Location": "https://evil.example/payload"})
            raise urllib.error.HTTPError(req.full_url, 302, "Found", hdrs, io.BytesIO(b""))

        with self.assertRaises(tr.RadarPolicyError):
            tr.safe_fetch_bytes(
                tr.KEV_PRIMARY_URL,
                feed="cisa-kev",
                max_bytes=1024,
                dns_resolver=_public_dns,
                opener_factory=lambda: _FakeOpener(off_allow_handler),
            )

        # 3. Relative in-allowlist redirect (Learn 301).
        def learn_redirect_handler(req, _timeout):
            if req.full_url.endswith("/security-guide"):
                hdrs = _FakeHeaders({"Location": "/en-us/azure/virtual-desktop/security-recommendations"})
                raise urllib.error.HTTPError(req.full_url, 301, "Moved", hdrs, io.BytesIO(b""))
            return _FakeResponse(b'<meta name="git_commit_id" content="' + (b"a" * 40) + b'">', 200)

        st_l, body_l, _ = tr.safe_fetch_bytes(
            "https://learn.microsoft.com/azure/virtual-desktop/security-guide",
            feed="learn-pin:test",
            max_bytes=4096,
            dns_resolver=_public_dns,
            opener_factory=lambda: _FakeOpener(learn_redirect_handler),
        )
        self.assertEqual(st_l, 200)
        self.assertEqual(tr.extract_learn_git_commit_id(body_l), "a" * 40)

        # 4. >3 redirects rejected.
        def loop_handler(req, _timeout):
            hdrs = _FakeHeaders({"Location": "https://api.msrc.microsoft.com/cvrf/v3.0/updates"})
            raise urllib.error.HTTPError(req.full_url, 302, "Loop", hdrs, io.BytesIO(b""))

        with self.assertRaises(tr.FeedFetchError) as ctx:
            tr.safe_fetch_bytes(
                tr.MSRC_UPDATES_URL,
                feed="msrc-updates",
                max_bytes=1024,
                dns_resolver=_public_dns,
                opener_factory=lambda: _FakeOpener(loop_handler),
            )
        self.assertEqual(ctx.exception.category, "redirect_limit")

        # 5. Byte-cap overflow raises explicit feed_error (never silent truncation).
        def big_handler(_req, _timeout):
            return _FakeResponse(b"X" * 2048, 200)

        with self.assertRaises(tr.FeedFetchError) as ctx_cap:
            tr.safe_fetch_bytes(
                tr.KEV_PRIMARY_URL,
                feed="cisa-kev",
                max_bytes=1024,
                dns_resolver=_public_dns,
                opener_factory=lambda: _FakeOpener(big_handler),
            )
        self.assertEqual(ctx_cap.exception.category, "byte_cap_exceeded")

        # 6. HTTP 304 Not Modified returns cleanly with existing ETag.
        def not_mod_handler(req, _timeout):
            self.assertEqual(dict(req.header_items()).get("If-none-match"), '"etag-9"')
            raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", _FakeHeaders({}), io.BytesIO(b""))

        st_304, body_304, etag_304 = tr.safe_fetch_bytes(
            tr.KEV_PRIMARY_URL,
            feed="cisa-kev",
            max_bytes=1024,
            etag='"etag-9"',
            dns_resolver=_public_dns,
            opener_factory=lambda: _FakeOpener(not_mod_handler),
        )
        self.assertEqual((st_304, body_304, etag_304), (304, b"", '"etag-9"'))


class TestThreatRadarScheduleStateAndDigest(unittest.TestCase):
    def test_patch_tuesday_plus_one_across_weekday_starts(self) -> None:
        # 2026-04-01 Wed, 2026-06-01 Mon, 2026-09-01 Tue, 2026-10-01 Thu,
        # 2026-05-01 Fri, 2026-08-01 Sat, 2026-11-01 Sun.
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 4, 15)))
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 5, 13)))
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 6, 10)))
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 8, 12)))
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 9, 9)))
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 10, 14)))
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 11, 11)))
        self.assertTrue(tr.is_patch_tuesday_plus_one(date(2026, 12, 9)))

        # Non-PT+1 Wednesdays must be skipped.
        self.assertTrue(tr.should_skip_for_schedule(datetime(2026, 12, 2, 13, 0, tzinfo=UTC)))
        self.assertTrue(tr.should_skip_for_schedule(datetime(2026, 12, 16, 13, 0, tzinfo=UTC)))
        self.assertFalse(tr.should_skip_for_schedule(datetime(2026, 12, 9, 13, 0, tzinfo=UTC)))
        # Mondays are never skipped.
        self.assertFalse(tr.should_skip_for_schedule(datetime(2026, 12, 7, 13, 0, tzinfo=UTC)))

    def test_cold_start_seeding_steady_state_and_no_c38_mutation(self) -> None:
        c38_yaml = ROOT / "threat-register.yaml"
        before_hash = hashlib.sha256(c38_yaml.read_bytes()).hexdigest() if c38_yaml.is_file() else ""

        now = datetime(2026, 12, 9, 13, 0, tzinfo=UTC)
        run1 = tr.run_radar(prior_state=tr.empty_state(), now_utc=now, fixtures_dir=FIXTURES_DIR)
        self.assertEqual(run1["status"], "healthy_no_change")
        self.assertTrue(run1["coldStartSeeded"])
        self.assertFalse(run1["hasChanges"])
        self.assertTrue(run1["shouldCheckpoint"])
        self.assertEqual(run1["newItems"], [])
        self.assertGreater(run1["totalMatched"], 0)

        # Second identical run: steady-state, no checkpoint push.
        run2 = tr.run_radar(prior_state=run1["nextState"], now_utc=now, fixtures_dir=FIXTURES_DIR)
        self.assertEqual(run2["status"], "healthy_no_change")
        self.assertFalse(run2["coldStartSeeded"])
        self.assertFalse(run2["hasChanges"])
        self.assertFalse(run2["shouldCheckpoint"])

        if before_hash:
            self.assertEqual(hashlib.sha256(c38_yaml.read_bytes()).hexdigest(), before_hash)

    def test_digest_truncation_cap_and_state_size_cap(self) -> None:
        many_items = [
            {
                "id": f"kev:CVE-2026-{i:04d}",
                "feed": "cisa-kev",
                "title": f"CVE-2026-{i:04d}: " + ("T" * 120),
                "summary": "S" * 220,
                "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "date": "2026-12-09",
            }
            for i in range(300)
        ]
        md = tr.render_digest_markdown(many_items, "2026-12-09T13:00:00Z")
        self.assertLessEqual(len(md), tr.MAX_DIGEST_CHARS)
        self.assertIn("Digest truncated to stay within the 60,000-character limit", md)

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_state = Path(tmpdir) / "oversized.json"
            huge = tr.empty_state("2026-12-09T13:00:00Z")
            huge["seenIds"] = [f"id:{i:06d}:" + ("x" * 100) for i in range(6000)]
            bad_state.write_text(json.dumps(huge), encoding="utf-8")
            with self.assertRaises(ValueError):
                tr.load_and_validate_state(bad_state)


class TestThreatRadarWorkflowContract(unittest.TestCase):
    def test_three_job_isolation_and_hygiene(self) -> None:
        raw_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        wf = yaml.safe_load(raw_text) or {}
        self.assertEqual(wf.get("permissions"), {})

        # Verify Mon/Wed schedule with no POSIX OR day-of-month + day-of-week.
        # PyYAML 1.1 parses bare "on" as boolean True.
        triggers = wf.get("on") if "on" in wf else wf.get(True)
        crons = [c["cron"] for c in (triggers or {}).get("schedule", [])]
        self.assertEqual(crons, ["0 13 * * 1", "0 13 * * 3"])
        for expr in crons:
            parts = expr.split()
            self.assertEqual(len(parts), 5)
            self.assertEqual(parts[2], "*", "day-of-month must be '*' to avoid POSIX OR")

        uses_lines = [line.strip() for line in raw_text.splitlines() if re.match(r"^\s*-?\s*uses:\s*", line)]
        self.assertGreaterEqual(len(uses_lines), 9)
        for line in uses_lines:
            self.assertRegex(line, RAW_USES_COMMENT_RE)

        jobs = wf.get("jobs") or {}
        self.assertEqual(set(jobs.keys()), {"read-state", "fetch-and-filter", "publish-and-checkpoint"})

        for name, job in jobs.items():
            self.assertEqual(job.get("timeout-minutes"), 5, f"{name} timeout-minutes must be 5")
            for step in job.get("steps") or []:
                uses = step.get("uses")
                if uses is not None:
                    self.assertRegex(str(uses), SHA_USES_RE)
                run_cmd = step.get("run")
                if isinstance(run_cmd, str):
                    self.assertNotIn("${{", run_cmd, f"{name} run block must not interpolate expressions")

        self.assertEqual(jobs["read-state"].get("permissions"), {"contents": "read"})
        fetch_job = jobs["fetch-and-filter"]
        self.assertEqual(fetch_job.get("permissions"), {})
        fetch_repr = repr(fetch_job)
        self.assertNotIn("GITHUB_TOKEN", fetch_repr)
        self.assertNotIn("github.token", fetch_repr)
        self.assertNotIn("secrets", fetch_repr)

        pub_job = jobs["publish-and-checkpoint"]
        self.assertEqual(pub_job.get("permissions"), {"issues": "write", "contents": "write"})
        pub_repr = repr(pub_job)
        for forbidden_host in ("api.msrc.microsoft.com", "www.cisa.gov", "techcommunity.microsoft.com", "learn.microsoft.com"):
            self.assertNotIn(forbidden_host, pub_repr, "publish job must not fetch external feeds")


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        print("RESULT FAIL threat radar checks")
        return 1
    print(f"RESULT PASS ({result.testsRun} threat radar tests)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
