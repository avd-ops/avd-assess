#!/usr/bin/env python3
"""Zero-token AVD & Windows 365 Threat Radar CLI (pure Python 3.11+ stdlib).

Implements ADR 0079 Wave 2 (avd-ops/docs/avd-threat-defense-and-secure-defaults-spec.md section 5):
- Exact normalized (host, path) allowlist with DNS SSRF blocking and per-hop HTTPS redirect checks.
- Conditional HTTP ETag / If-None-Match caching and explicit byte caps (never silent truncation).
- Deterministic Tier-1 feed filters (CISA KEV, MSRC CVRF v3.0, Learn pin drift, upstream deployer
  releases/commits, Microsoft Security & AVD TechCommunity RSS).
- Full-field untrusted-text sanitization aligned with avd-ops scripts/ops/check_hygiene.py.
- Patch-Tuesday+1d schedule guard, silent cold-start seeding, <= 512 KB state validation,
  and <= 60,000-char rolling Markdown digest generation.
- Strictly read-only: never opens PRs, never edits C38 or schemas, never calls an LLM.

Read-only community tool. Use at your own risk. No warranty.
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

STATE_SCHEMA = "avd-threat-radar-state/v1"
RESULT_SCHEMA = "avd-threat-radar-result/v1"
DEFAULT_TIMEOUT = 15
MAX_REDIRECTS = 3

MSRC_MAX_BYTES = 64 * 1024 * 1024
KEV_MAX_BYTES = 10 * 1024 * 1024
LEARN_MAX_BYTES = 2 * 1024 * 1024
FEED_MAX_BYTES = 1 * 1024 * 1024

MAX_STATE_BYTES = 512 * 1024
MAX_DIGEST_CHARS = 60_000
MAX_TITLE_LEN = 160
MAX_SUMMARY_LEN = 240
MAX_PATH_LEN = 120
MAX_CHANGED_PATHS = 10

USER_AGENT = "avd-assess-threat-radar/1.0 (+https://github.com/avd-ops/avd-assess)"

# Canonical (host, path_prefix_or_exact) allowlist pairs (never bare hostnames, no brace shorthand).
# Entries ending with "/" are directory prefixes; entries without "/" require exact path match.
ALLOWLIST: tuple[tuple[str, str], ...] = (
    ("api.msrc.microsoft.com", "/cvrf/v3.0/"),
    (
        "www.cisa.gov",
        "/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ),
    (
        "raw.githubusercontent.com",
        "/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    ),
    ("api.github.com", "/repos/Azure/FederalAVD/"),
    ("api.github.com", "/repos/Azure/missionlz/"),
    ("api.github.com", "/repos/maester365/maester/"),
    ("api.github.com", "/repos/MicrosoftDocs/azure-docs/"),
    ("learn.microsoft.com", "/en-us/azure/virtual-desktop/"),
    ("learn.microsoft.com", "/azure/virtual-desktop/"),
    ("learn.microsoft.com", "/en-us/windows-365/"),
    ("learn.microsoft.com", "/windows-365/"),
    ("learn.microsoft.com", "/en-us/fslogix/"),
    ("learn.microsoft.com", "/fslogix/"),
    ("learn.microsoft.com", "/en-us/security/"),
    ("learn.microsoft.com", "/security/"),
    ("www.microsoft.com", "/en-us/security/blog/feed/"),
    ("techcommunity.microsoft.com", "/t5/s/gxcuf89792/rss/board"),
)

# Query constraint for TechCommunity RSS endpoint.
TECHCOMMUNITY_HOST = "techcommunity.microsoft.com"
TECHCOMMUNITY_PATH = "/t5/s/gxcuf89792/rss/board"
TECHCOMMUNITY_BOARD = "AzureVirtualDesktopBlog"

KEV_PRIMARY_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
KEV_MIRROR_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)
MSRC_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MS_SECURITY_RSS_URL = "https://www.microsoft.com/en-us/security/blog/feed/"
AVD_TECHCOMMUNITY_RSS_URL = (
    "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board"
    "?board.id=AzureVirtualDesktopBlog"
)

UPSTREAM_REPOS: tuple[str, ...] = (
    "Azure/FederalAVD",
    "Azure/missionlz",
    "maester365/maester",
)

SENSITIVE_HEADERS = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
})

MONTH_MAP: dict[str, int] = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

MSRC_ID_RE = re.compile(
    r"^(\d{4})-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:-(.+))?$",
    re.IGNORECASE,
)
ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2f|5c|2e)", re.IGNORECASE)
CONTROL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
XML_ENTITY_DECL_RE = re.compile(r"<!\s*(?:doctype|entity)\b", re.IGNORECASE)
META_GIT_COMMIT_RE = re.compile(
    r'<meta[^>]+name=["\']git_commit_id["\'][^>]+content=["\']([0-9a-f]{40})["\']',
    re.IGNORECASE,
)
META_GIT_COMMIT_REV_RE = re.compile(
    r'<meta[^>]+content=["\']([0-9a-f]{40})["\'][^>]+name=["\']git_commit_id["\']',
    re.IGNORECASE,
)
LEARN_PIN_RE = re.compile(r"Learn git_commit_id ([0-9a-f]{40})", re.IGNORECASE)
SHA40_RE = re.compile(r"^[0-9a-f]{40}\Z")
ISSUE_AUTOLINK_RE = re.compile(r"#(\d+)")
MENTION_RE = re.compile(r"@([A-Za-z0-9_-]+)")
LEADING_HASH_RE = re.compile(r"^#+")

# Exact banned Unicode code points aligned 1:1 with avd-ops/scripts/ops/check_hygiene.py.
BANNED_CHARS: frozenset[str] = frozenset({
    "\u00ad",  # soft hyphen
    "\u034f",  # combining grapheme joiner
    "\u061c",  # Arabic letter mark
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u2028", "\u2029",  # line / paragraph separators
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\ufeff",
    "\ufffd",
    "\ufff9", "\ufffa", "\ufffb",
})

# Filter patterns for CISA KEV and MSRC CVRF v3.0 (word boundaries for short acronyms).
VULN_CORE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"azure virtual desktop", re.IGNORECASE),
    re.compile(r"\bavd\b", re.IGNORECASE),
    re.compile(r"\bwvd\b", re.IGNORECASE),
    re.compile(r"remote desktop", re.IGNORECASE),
    re.compile(r"\brds\b", re.IGNORECASE),
    re.compile(r"\brdp\b", re.IGNORECASE),
    re.compile(r"windows 365", re.IGNORECASE),
    re.compile(r"\bwin365\b", re.IGNORECASE),
    re.compile(r"windows app", re.IGNORECASE),
    re.compile(r"fslogix", re.IGNORECASE),
    re.compile(r"\bentra\b", re.IGNORECASE),
    re.compile(r"kerberos", re.IGNORECASE),
    re.compile(r"hyper-v", re.IGNORECASE),
    re.compile(r"\bintune\b", re.IGNORECASE),
    re.compile(r"powershell", re.IGNORECASE),
    re.compile(r"\bwinrm\b", re.IGNORECASE),
    re.compile(r"azure monitor agent", re.IGNORECASE),
    re.compile(r"\bclfs\b", re.IGNORECASE),
    re.compile(r"common log file system", re.IGNORECASE),
    re.compile(r"\bwin32k\b", re.IGNORECASE),
)

KERNEL_PRODUCT_RE = re.compile(r"windows kernel", re.IGNORECASE)
LPE_CONTEXT_RE = re.compile(
    r"(?:elevation of privilege|privilege escalation|local privilege|\blpe\b)",
    re.IGNORECASE,
)
LPE_CWES = frozenset({"CWE-269", "CWE-416", "CWE-122", "CWE-787"})

UPSTREAM_SECURITY_RE = re.compile(
    r"(?:nsg|networksecuritygroup|rdp|customrdpproperty|privatelink|private[-_ ]endpoint|"
    r"trustedlaunch|trusted[-_ ]launch|rbac|roleassignment|keyvault|key[-_ ]vault|"
    r"intune|conditional[-_ ]access|firewall|imds|fslogix|kerberos|entra|security|bicep|policy)",
    re.IGNORECASE,
)

RSS_SECURITY_RE = re.compile(
    r"(?:azure virtual desktop|\bavd\b|windows 365|\bwin365\b|\bentra\b|"
    r"service principal|automation|bastion|\barc\b|agentic|prompt|"
    r"\brdp\b|\brds\b|fslogix|intune|zero trust|token|conditional access|"
    r"multi-session|multisession|windows app|defender)",
    re.IGNORECASE,
)

TRIAGE_CHECKLIST = (
    "## Operator Triage Flow\n"
    "- [ ] Ignore (document rationale if not applicable)\n"
    "- [ ] Update `C38` (`threat-register.yaml` / `threat-register.json`)\n"
    "- [ ] Harden default (`avd-landing-zone` overlay or upstream PR)\n"
    "- [ ] Add check (`avd-current-state` or Maester)\n"
    "- [ ] Update `avd-swarm` playbook / eval fixture\n"
)


class RadarPolicyError(ValueError):
    """Raised when a URL, redirect, or IP violates the outbound allowlist/SSRF policy."""


class FeedFetchError(RuntimeError):
    """Raised when fetching or parsing a feed fails with a sanitized error category."""

    def __init__(self, feed: str, category: str, detail: str = "") -> None:
        super().__init__(f"{feed}: {category}" + (f" ({detail})" if detail else ""))
        self.feed = feed
        self.category = category
        self.detail = detail


def _is_banned_unicode(ch: str) -> bool:
    if ch in BANNED_CHARS:
        return True
    cp = ord(ch)
    if 0xFE00 <= cp <= 0xFE0F:
        return True
    if 0xE0000 <= cp <= 0xE007F:
        return True
    return 0xE0100 <= cp <= 0xE01EF


def sanitize_text(value: Any, max_len: int) -> str:
    """Sanitize untrusted external text.

    Order: HTML-entity-decode (2x) -> strip ANSI, control, bare CR, and banned Unicode chars ->
    collapse whitespace -> truncate BEFORE escaping -> neutralize HTML, Markdown, backticks,
    autolinks (#123 and org/repo#1), headings, and @mentions.
    """
    if value is None:
        return ""
    s = str(value)
    for _ in range(2):
        unescaped = html.unescape(s)
        if unescaped == s:
            break
        s = unescaped
    s = ANSI_ESCAPE_RE.sub("", s)
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = "".join(ch for ch in s if not _is_banned_unicode(ch))
    s = CTRL_CHARS_RE.sub("", s)
    s = re.sub(r"\s+", " ", s).strip()

    # Truncate BEFORE escaping so escape entities are never split mid-sequence.
    if max_len > 0 and len(s) > max_len:
        if max_len >= 4:
            s = s[: max_len - 3].rstrip() + "..."
        else:
            s = s[:max_len]

    # Neutralize HTML/XML tags and comments.
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    # Neutralize inline code and fenced blocks.
    s = s.replace("`", "'").replace("~~~", "---")
    # Neutralize Markdown links, images, and reference-link definitions.
    s = s.replace("[", "(").replace("]", ")")
    # Neutralize GitHub autolinks (#123 and org/repo#1).
    s = ISSUE_AUTOLINK_RE.sub(r"num-\1", s)
    # Neutralize leading Markdown heading syntax.
    s = LEADING_HASH_RE.sub(
        lambda m: "(hash)" if len(m.group(0)) == 1 else f"(hash{len(m.group(0))})",
        s,
    )
    # Neutralize @mentions.
    s = MENTION_RE.sub(r"(at)\1", s)
    return s


def sanitize_url(value: Any) -> str:
    """Return a validated https:// URL with no userinfo/whitespace/parens, or empty string."""
    if not isinstance(value, str):
        return ""
    url = value.strip()
    if not url or CONTROL_OR_WS_RE.search(url):
        return ""
    if any(ch in url for ch in ("<", ">", "`", "(", ")", "[", "]", "\\")):
        return ""
    if any(_is_banned_unicode(ch) for ch in url):
        return ""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    if parsed.scheme.lower() != "https":
        return ""
    if parsed.username is not None or parsed.password is not None:
        return ""
    if parsed.port not in (None, 443):
        return ""
    host = (parsed.hostname or "").lower()
    if not host or _is_ip_literal(host):
        return ""
    if parsed.fragment:
        url = urllib.parse.urldefrag(url)[0]
    return url


def _is_ip_literal(host: str) -> bool:
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def validate_ip_address(ip_str: str) -> None:
    """Reject any non-global IPv4/IPv6 address (including IPv4-mapped IPv6 equivalents)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise RadarPolicyError(f"invalid resolved IP address: {ip_str!r}") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        raise RadarPolicyError(f"non-global resolved IP blocked: {ip_str!r}")


def default_dns_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        ip_str = str(info[4][0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _match_allowlist(host: str, path: str, query: str) -> bool:
    host_l = host.lower()
    for allowed_host, allowed_path in ALLOWLIST:
        if host_l != allowed_host.lower():
            continue
        if allowed_path.endswith("/"):
            if path.startswith(allowed_path):
                return True
        else:
            if path == allowed_path:
                if host_l == TECHCOMMUNITY_HOST and path == TECHCOMMUNITY_PATH:
                    params = urllib.parse.parse_qs(query, keep_blank_values=False)
                    return params.get("board.id") == [TECHCOMMUNITY_BOARD]
                return True
    return False


def validate_url(url: str) -> urllib.parse.SplitResult:
    """Strictly validate URL scheme, port, host, path normalization, and allowlist match."""
    if not isinstance(url, str) or not url:
        raise RadarPolicyError("empty URL rejected")
    if CONTROL_OR_WS_RE.search(url):
        raise RadarPolicyError("URL contains whitespace or control character")
    if "\\" in url:
        raise RadarPolicyError("URL contains backslash")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise RadarPolicyError(f"malformed URL: {exc}") from exc
    if parsed.scheme.lower() != "https":
        raise RadarPolicyError(f"non-HTTPS scheme rejected: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise RadarPolicyError("URL userinfo rejected")
    if parsed.fragment:
        raise RadarPolicyError("URL fragment rejected")
    try:
        port = parsed.port
    except ValueError as exc:
        raise RadarPolicyError(f"invalid URL port: {exc}") from exc
    if port not in (None, 443):
        raise RadarPolicyError(f"non-443 port rejected: {port!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise RadarPolicyError("missing hostname")
    if _is_ip_literal(host):
        raise RadarPolicyError(f"raw IP literal hostname rejected: {host!r}")

    raw_path = parsed.path or ""
    if not raw_path.startswith("/"):
        raise RadarPolicyError("URL path must be absolute")
    if "//" in raw_path:
        raise RadarPolicyError("URL path contains double slash")
    if ENCODED_TRAVERSAL_RE.search(raw_path):
        raise RadarPolicyError("URL path contains encoded traversal or separator")
    if "\x00" in raw_path:
        raise RadarPolicyError("URL path contains NUL byte")
    segments = raw_path.split("/")
    if any(seg in (".", "..") for seg in segments):
        raise RadarPolicyError("URL path contains dot traversal segment")

    if not _match_allowlist(host, raw_path, parsed.query):
        raise RadarPolicyError(f"URL outside allowlist: ({host!r}, {raw_path!r})")
    return parsed


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _default_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


def safe_fetch_bytes(
    url: str,
    *,
    feed: str,
    max_bytes: int,
    headers: dict[str, str] | None = None,
    etag: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
    opener_factory: Callable[[], Any] = _default_opener,
) -> tuple[int, bytes, str | None]:
    """Fetch HTTPS URL enforcing allowlist, DNS SSRF check, per-hop redirect guard, and byte cap.

    Returns (status_code, body_bytes, response_etag). On 304 Not Modified returns (304, b"", etag).
    """
    current = url
    req_headers: dict[str, str] = {"User-Agent": USER_AGENT}
    if headers:
        for k, v in headers.items():
            req_headers[str(k)] = str(v)
    if etag:
        req_headers["If-None-Match"] = etag

    origin_host = (urllib.parse.urlsplit(url).hostname or "").lower()
    for hop in range(MAX_REDIRECTS + 1):
        parsed = validate_url(current)
        host = (parsed.hostname or "").lower()
        try:
            resolved = dns_resolver(host)
        except OSError as exc:
            raise FeedFetchError(feed, "dns_error", type(exc).__name__) from exc
        if not resolved:
            raise FeedFetchError(feed, "dns_error", "empty_answer")
        for ip_str in resolved:
            validate_ip_address(ip_str)

        if host != origin_host:
            req_headers = {
                k: v for k, v in req_headers.items() if k.lower() not in SENSITIVE_HEADERS
            }
            req_headers.pop("If-None-Match", None)
            origin_host = host

        req = urllib.request.Request(current, headers=req_headers, method="GET")
        opener = opener_factory()
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200))
                resp_headers = getattr(resp, "headers", None)
                resp_etag = resp_headers.get("ETag") if resp_headers is not None else None
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise FeedFetchError(feed, "byte_cap_exceeded", f">{max_bytes}")
                return status, raw, resp_etag
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            hdrs = exc.headers
            exc.close()
            if code == 304:
                return 304, b"", etag
            if code in (301, 302, 303, 307, 308):
                loc = hdrs.get("Location") if hdrs is not None else None
                if not loc:
                    raise FeedFetchError(feed, "redirect_error", "missing_location") from exc
                if hop >= MAX_REDIRECTS:
                    raise FeedFetchError(feed, "redirect_limit", f">{MAX_REDIRECTS}") from exc
                joined = urllib.parse.urljoin(current, loc)
                joined = urllib.parse.urldefrag(joined)[0]
                # Re-validate redirect target strictly against allowlist before looping.
                validate_url(joined)
                current = joined
                continue
            if code == 429:
                raise FeedFetchError(feed, "rate_limit", "http_429") from exc
            raise FeedFetchError(feed, "http_error", f"http_{code}") from exc
        except TimeoutError as exc:
            raise FeedFetchError(feed, "timeout") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise FeedFetchError(feed, "timeout") from exc
            raise FeedFetchError(feed, "network_error", type(exc.reason).__name__) from exc
    raise FeedFetchError(feed, "redirect_limit", f">{MAX_REDIRECTS}")


def is_patch_tuesday_plus_one(d: date) -> bool:
    """Return True iff d is the day immediately after the second Tuesday of d's month."""
    first_weekday = date(d.year, d.month, 1).weekday()  # Mon=0, Tue=1, ...
    first_tue_day = 1 + (1 - first_weekday) % 7
    second_tue = date(d.year, d.month, first_tue_day + 7)
    return d == second_tue + timedelta(days=1)


def should_skip_for_schedule(now_utc: datetime) -> bool:
    """On scheduled Wednesday runs, skip unless UTC date is Patch Tuesday + 1 day."""
    d = now_utc.date()
    if d.weekday() == 2:  # Wednesday
        return not is_patch_tuesday_plus_one(d)
    return False


def matches_vuln_keywords(text: str, cwes: list[str] | None = None) -> bool:
    """Match AVD/W365/multi-session security terms with word boundaries; exclude bare Windows/Edge."""
    if not text:
        return False
    for pat in VULN_CORE_PATTERNS:
        if pat.search(text):
            return True
    if KERNEL_PRODUCT_RE.search(text):
        if LPE_CONTEXT_RE.search(text):
            return True
        if cwes and any(str(c).upper() in LPE_CWES for c in cwes):
            return True
    return False


def filter_kev(kev_doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Filter CISA KEV catalog to Microsoft AVD/W365/multi-session relevant entries."""
    items: list[dict[str, Any]] = []
    vulns = kev_doc.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise FeedFetchError("cisa-kev", "parse_error", "missing_vulnerabilities")
    for entry in vulns:
        if not isinstance(entry, dict):
            continue
        vendor = str(entry.get("vendorProject") or "").strip().lower()
        if vendor != "microsoft":
            continue
        product = str(entry.get("product") or "")
        vuln_name = str(entry.get("vulnerabilityName") or "")
        short_desc = str(entry.get("shortDescription") or "")
        cwes_raw = entry.get("cwes")
        cwes = [str(c) for c in cwes_raw] if isinstance(cwes_raw, list) else []
        combined = f"{product} {vuln_name} {short_desc}"
        if not matches_vuln_keywords(combined, cwes):
            continue
        cve_id = sanitize_text(entry.get("cveID") or "", 40)
        if not cve_id:
            continue
        items.append({
            "id": f"kev:{cve_id}",
            "feed": "cisa-kev",
            "title": sanitize_text(f"{cve_id}: {vuln_name or product}", MAX_TITLE_LEN),
            "summary": sanitize_text(short_desc, MAX_SUMMARY_LEN),
            "url": sanitize_url(
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
            ),
            "date": sanitize_text(entry.get("dateAdded") or "", 32),
        })
    return items


def _parse_msrc_id_sort_key(update_id: str) -> tuple[int, int, int, str] | None:
    m = MSRC_ID_RE.match(update_id.strip())
    if not m:
        return None
    year = int(m.group(1))
    month = MONTH_MAP[m.group(2).lower()]
    suffix = m.group(3) or ""
    return (year, month, 1 if suffix else 0, suffix)


def select_latest_msrc_updates(updates_doc: dict[str, Any], limit: int = 2) -> list[dict[str, str]]:
    """Select latest monthly MSRC CVRF releases by parsed YYYY-Mon ID descending (never index 0)."""
    values = updates_doc.get("value")
    if not isinstance(values, list):
        raise FeedFetchError("msrc-updates", "parse_error", "missing_value")
    ranked: list[tuple[tuple[int, int, int, str], dict[str, str]]] = []
    for row in values:
        if not isinstance(row, dict):
            continue
        uid = str(row.get("ID") or "").strip()
        curl = str(row.get("CvrfUrl") or "").strip()
        key = _parse_msrc_id_sort_key(uid)
        if key is None or not curl:
            continue
        ranked.append((key, {"id": uid, "url": curl}))
    ranked.sort(key=lambda pair: pair[0], reverse=True)
    return [pair[1] for pair in ranked[:limit]]


def _extract_product_names(node: Any, out: dict[str, str], depth: int = 0) -> None:
    if depth > 12 or not isinstance(node, dict):
        return
    fpns = node.get("FullProductName")
    if isinstance(fpns, list):
        for entry in fpns:
            if isinstance(entry, dict):
                pid = entry.get("ProductID")
                val = entry.get("Value")
                if pid is not None and isinstance(val, str):
                    out[str(pid)] = val
    elif isinstance(fpns, dict):
        pid = fpns.get("ProductID")
        val = fpns.get("Value")
        if pid is not None and isinstance(val, str):
            out[str(pid)] = val
    branches = node.get("Branch")
    if isinstance(branches, list):
        for br in branches:
            _extract_product_names(br, out, depth + 1)
    elif isinstance(branches, dict):
        _extract_product_names(branches, out, depth + 1)
    items = node.get("Items")
    if isinstance(items, list):
        for item in items:
            _extract_product_names(item, out, depth + 1)


def _cvrf_value_text(field: Any) -> str:
    if isinstance(field, dict):
        return str(field.get("Value") or "")
    if isinstance(field, str):
        return field
    return ""


def filter_msrc_cvrf(cvrf_doc: dict[str, Any], release_id: str) -> list[dict[str, Any]]:
    """Filter an MSRC CVRF v3.0 JSON bulletin to AVD/W365/multi-session relevant vulnerabilities."""
    vulns = cvrf_doc.get("Vulnerability")
    if not isinstance(vulns, list):
        raise FeedFetchError("msrc-cvrf", "parse_error", "missing_vulnerability")
    products: dict[str, str] = {}
    _extract_product_names(cvrf_doc.get("ProductTree") or {}, products)

    items: list[dict[str, Any]] = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("CVE") or "").strip()
        title = _cvrf_value_text(v.get("Title"))
        notes_texts: list[str] = []
        notes = v.get("Notes")
        if isinstance(notes, list):
            for n in notes:
                if isinstance(n, dict) and n.get("Type") in (1, 2, 3, "Description", "Details", None):
                    notes_texts.append(_cvrf_value_text(n))
        prod_names: list[str] = []
        statuses = v.get("ProductStatuses")
        if isinstance(statuses, list):
            for st in statuses:
                if not isinstance(st, dict):
                    continue
                pids = st.get("ProductID")
                if isinstance(pids, list):
                    for pid in pids:
                        pname = products.get(str(pid))
                        if pname and pname not in prod_names:
                            prod_names.append(pname)
        cwes_raw = v.get("CWE")
        cwes: list[str] = []
        if isinstance(cwes_raw, list):
            for c in cwes_raw:
                cwes.append(_cvrf_value_text(c) if isinstance(c, dict) else str(c))

        combined = " ".join([title, " ".join(prod_names[:20]), " ".join(notes_texts[:3])])
        if not matches_vuln_keywords(combined, cwes):
            continue
        if not cve:
            continue
        items.append({
            "id": f"msrc:{release_id}:{cve}",
            "feed": "msrc-cvrf",
            "title": sanitize_text(title or cve, MAX_TITLE_LEN),
            "summary": sanitize_text(
                notes_texts[0] if notes_texts else ", ".join(prod_names[:3]),
                MAX_SUMMARY_LEN,
            ),
            "url": sanitize_url(
                f"https://msrc.microsoft.com/update-guide/vulnerability/{urllib.parse.quote(cve, safe='')}"
            ),
            "date": sanitize_text(release_id, 32),
        })
    return items


def parse_rss_items(raw_xml: bytes, feed_name: str) -> list[dict[str, Any]]:
    """Parse RSS XML rejecting DOCTYPE/ENTITY declarations; extract title + URL + date only."""
    head = raw_xml.decode("utf-8", errors="replace")
    if XML_ENTITY_DECL_RE.search(head):
        raise FeedFetchError(feed_name, "xml_entity_rejected")
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise FeedFetchError(feed_name, "parse_error", "invalid_xml") from exc

    items: list[dict[str, Any]] = []
    for elem in root.findall(".//item"):
        title_raw = elem.findtext("title") or ""
        link_raw = (elem.findtext("link") or "").strip()
        pub_date = elem.findtext("pubDate") or ""
        guid = (elem.findtext("guid") or link_raw).strip()
        if not RSS_SECURITY_RE.search(title_raw):
            continue
        safe_link = sanitize_url(link_raw)
        item_key = sanitize_text(guid or safe_link or title_raw, 120)
        items.append({
            "id": f"rss:{feed_name}:{item_key}",
            "feed": feed_name,
            "title": sanitize_text(title_raw, MAX_TITLE_LEN),
            "summary": "",  # Metadata only: never ingest raw RSS description bodies.
            "url": safe_link,
            "date": sanitize_text(pub_date, 64),
        })
    return items


def filter_github_releases(repo: str, releases: list[Any]) -> list[dict[str, Any]]:
    """Filter GitHub release metadata to security-relevant releases."""
    items: list[dict[str, Any]] = []
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        name = str(rel.get("name") or tag).strip()
        body = str(rel.get("body") or "")
        html_url = str(rel.get("html_url") or "")
        published = str(rel.get("published_at") or "")
        if not UPSTREAM_SECURITY_RE.search(f"{tag} {name} {body}"):
            continue
        items.append({
            "id": f"gh-release:{repo}:{tag}",
            "feed": f"github:{repo}",
            "title": sanitize_text(f"{repo} release {name}", MAX_TITLE_LEN),
            "summary": sanitize_text(body, MAX_SUMMARY_LEN),
            "url": sanitize_url(html_url),
            "date": sanitize_text(published, 32),
        })
    return items


def filter_github_commits(
    repo: str,
    commits: list[Any],
    changed_paths_by_sha: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    """Filter GitHub commit metadata and changed paths to security-relevant commits."""
    items: list[dict[str, Any]] = []
    for c in commits:
        if not isinstance(c, dict):
            continue
        sha = str(c.get("sha") or "").strip()
        if not SHA40_RE.fullmatch(sha):
            continue
        commit_obj = c.get("commit") if isinstance(c.get("commit"), dict) else {}
        message = str(commit_obj.get("message") or "")
        first_line = message.splitlines()[0] if message else sha[:12]
        author_obj = commit_obj.get("author") if isinstance(commit_obj.get("author"), dict) else {}
        date_str = str(author_obj.get("date") or "")
        html_url = str(c.get("html_url") or "")
        raw_paths = (changed_paths_by_sha or {}).get(sha, [])
        if not isinstance(raw_paths, list):
            raw_paths = []
        clean_paths = [
            sanitize_text(p, MAX_PATH_LEN) for p in raw_paths[:MAX_CHANGED_PATHS]
        ]
        matched = bool(UPSTREAM_SECURITY_RE.search(message)) or any(
            UPSTREAM_SECURITY_RE.search(str(p)) for p in raw_paths
        )
        if not matched:
            continue
        summary = sanitize_text(first_line, MAX_SUMMARY_LEN)
        entry: dict[str, Any] = {
            "id": f"gh-commit:{repo}:{sha[:12]}",
            "feed": f"github:{repo}",
            "title": sanitize_text(f"{repo} {sha[:7]}: {first_line}", MAX_TITLE_LEN),
            "summary": summary,
            "url": sanitize_url(html_url),
            "date": sanitize_text(date_str, 32),
        }
        if clean_paths:
            entry["changedPaths"] = clean_paths
        items.append(entry)
    return items


def load_learn_pins(references_dir: Path) -> list[dict[str, str]]:
    """Parse allowlisted Learn pin references from references/*.yaml using stdlib only."""
    pins: list[dict[str, str]] = []
    if not references_dir.is_dir():
        return pins
    for path in sorted(references_dir.glob("*.yaml")):
        ref_id = ""
        url = ""
        pin_sha = ""
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            if line.startswith("id:"):
                ref_id = line.split(":", 1)[1].strip().strip("\"'")
            elif line.startswith("url:"):
                url = line.split(":", 1)[1].strip().strip("\"'")
            elif line.startswith("pin:"):
                m = LEARN_PIN_RE.search(line)
                if m:
                    pin_sha = m.group(1).lower()
        if not (ref_id and url and pin_sha):
            continue
        try:
            validate_url(url)
        except RadarPolicyError:
            continue
        pins.append({"id": ref_id, "url": url, "sha": pin_sha})
    return pins


def extract_learn_git_commit_id(html_bytes: bytes) -> str | None:
    text = html_bytes.decode("utf-8", errors="ignore")
    m = META_GIT_COMMIT_RE.search(text) or META_GIT_COMMIT_REV_RE.search(text)
    return m.group(1).lower() if m else None


def empty_state(now_iso: str = "") -> dict[str, Any]:
    return {
        "schema": STATE_SCHEMA,
        "seeded": False,
        "updatedUtc": now_iso,
        "seenIds": [],
        "feedEtags": {},
        "repoHeads": {},
    }


def validate_state_dict(data: Any) -> list[str]:
    """Validate avd-threat-radar-state/v1 schema and field bounds."""
    errs: list[str] = []
    if not isinstance(data, dict):
        return ["state root must be a JSON object"]
    allowed_keys = {"schema", "seeded", "updatedUtc", "seenIds", "feedEtags", "repoHeads"}
    extra = set(data.keys()) - allowed_keys
    if extra:
        errs.append(f"unexpected state keys: {sorted(extra)}")
    if data.get("schema") != STATE_SCHEMA:
        errs.append(f"state schema must be {STATE_SCHEMA!r}")
    if not isinstance(data.get("seeded"), bool):
        errs.append("state.seeded must be boolean")
    if not isinstance(data.get("updatedUtc"), str):
        errs.append("state.updatedUtc must be string")
    seen = data.get("seenIds")
    if not isinstance(seen, list) or not all(isinstance(x, str) for x in seen):
        errs.append("state.seenIds must be a list of strings")
    etags = data.get("feedEtags")
    if not isinstance(etags, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in etags.items()
    ):
        errs.append("state.feedEtags must be a string->string object")
    heads = data.get("repoHeads")
    if not isinstance(heads, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and SHA40_RE.fullmatch(v)
        for k, v in heads.items()
    ):
        errs.append("state.repoHeads must map strings to 40-char lowercase hex SHAs")
    return errs


def load_and_validate_state(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError(f"state exceeds {MAX_STATE_BYTES} byte cap ({len(raw)} bytes)")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid state JSON: {exc}") from exc
    errs = validate_state_dict(data)
    if errs:
        raise ValueError("; ".join(errs))
    return data


def serialize_state(state: dict[str, Any]) -> bytes:
    """Serialize state deterministically, pruning oldest seenIds only if exceeding 512 KB."""
    work = {
        "schema": STATE_SCHEMA,
        "seeded": bool(state.get("seeded", False)),
        "updatedUtc": str(state.get("updatedUtc", "")),
        "seenIds": list(dict.fromkeys(str(x) for x in state.get("seenIds", []))),
        "feedEtags": dict(sorted(state.get("feedEtags", {}).items())),
        "repoHeads": dict(sorted(state.get("repoHeads", {}).items())),
    }
    encoded = (json.dumps(work, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    while len(encoded) > MAX_STATE_BYTES and work["seenIds"]:
        drop = max(1, len(work["seenIds"]) // 10)
        work["seenIds"] = work["seenIds"][drop:]
        encoded = (json.dumps(work, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    if len(encoded) > MAX_STATE_BYTES:
        raise ValueError(f"state still exceeds {MAX_STATE_BYTES} byte cap after pruning")
    return encoded


def render_digest_markdown(
    new_items: list[dict[str, Any]],
    now_iso: str,
    *,
    max_chars: int = MAX_DIGEST_CHARS,
) -> str:
    """Render rolling threat radar Markdown digest capped strictly at max_chars."""
    header = (
        f"# AVD Threat Radar (rolling digest)\n\n"
        f"Updated: `{sanitize_text(now_iso, 40)}` | New items: **{len(new_items)}**\n\n"
        f"> Read-only automated delta feed. Zero auto-PRs, zero schema auto-edits.\n\n"
        f"{TRIAGE_CHECKLIST}\n"
        f"## AVD / Windows 365 Deltas\n\n"
    )
    trunc_marker = (
        "\n\n---\n"
        "_Digest truncated to stay within the 60,000-character limit. "
        "Review durable state history on branch `threat-radar-state`._\n"
    )
    body = header
    truncated = False
    for item in new_items:
        title = item.get("title") or ""
        feed = sanitize_text(item.get("feed") or "", 64)
        date_s = item.get("date") or ""
        url = sanitize_url(item.get("url") or "")
        summary = item.get("summary") or ""
        paths = item.get("changedPaths") or []
        line = f"- **[{feed}]** {title}"
        if date_s:
            line += f" ({date_s})"
        if url:
            line += f" - {url}"
        if summary:
            line += f"\n  - {summary}"
        if paths:
            line += f"\n  - Changed paths: {', '.join(paths[:MAX_CHANGED_PATHS])}"
        line += "\n"
        if len(body) + len(line) + len(trunc_marker) > max_chars:
            truncated = True
            break
        body += line
    if truncated:
        body += trunc_marker
    return body[:max_chars]


def render_unhealthy_markdown(errors: list[dict[str, str]], now_iso: str) -> str:
    """Render radar-unhealthy Markdown with failing feed name and error category only."""
    lines = [
        "# AVD Threat Radar unhealthy",
        "",
        f"Checked: `{sanitize_text(now_iso, 40)}`",
        "",
        "One or more Tier-1 feeds failed. Raw response bodies are never printed.",
        "",
        "| Feed | Category | Detail |",
        "| :--- | :--- | :--- |",
    ]
    for err in errors:
        feed = sanitize_text(err.get("feed") or "unknown", 64)
        cat = sanitize_text(err.get("category") or "error", 48)
        det = sanitize_text(err.get("detail") or "", 64)
        lines.append(f"| {feed} | `{cat}` | {det} |")
    lines.append("")
    return "\n".join(lines)


def _read_json_bytes(raw: bytes, feed: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FeedFetchError(feed, "parse_error", "invalid_json") from exc


def run_radar(
    *,
    prior_state: dict[str, Any],
    now_utc: datetime,
    fixtures_dir: Path | None = None,
    references_dir: Path | None = None,
    use_kev_mirror: bool = False,
    schedule_guard: bool = False,
    learn_pin_limit: int = 15,
    dns_resolver: Callable[[str], list[str]] = default_dns_resolver,
    opener_factory: Callable[[], Any] = _default_opener,
) -> dict[str, Any]:
    """Execute one threat radar pass and return result payload, next state, and Markdown bodies."""
    now_iso = now_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if schedule_guard and should_skip_for_schedule(now_utc.astimezone(UTC)):
        return {
            "schema": RESULT_SCHEMA,
            "status": "skipped_schedule_guard",
            "checkedUtc": now_iso,
            "coldStartSeeded": False,
            "hasChanges": False,
            "shouldCheckpoint": False,
            "newItems": [],
            "feedErrors": [],
            "nextState": prior_state,
            "digestMarkdown": "",
            "unhealthyMarkdown": "",
        }

    all_items: list[dict[str, Any]] = []
    feed_errors: list[dict[str, str]] = []
    next_etags: dict[str, str] = dict(prior_state.get("feedEtags", {}))
    next_heads: dict[str, str] = dict(prior_state.get("repoHeads", {}))

    feed_exc_types = (FeedFetchError, RadarPolicyError, OSError, ValueError, KeyError, TypeError)

    def record_error(feed: str, exc: Exception) -> None:
        if isinstance(exc, FeedFetchError):
            feed_errors.append(
                {"feed": exc.feed, "category": exc.category, "detail": exc.detail}
            )
        elif isinstance(exc, RadarPolicyError):
            feed_errors.append(
                {"feed": feed, "category": "policy_error", "detail": ""}
            )
        else:
            feed_errors.append(
                {"feed": feed, "category": "unexpected_error", "detail": type(exc).__name__}
            )

    def fetch_live(url: str, feed: str, max_bytes: int, extra_headers: dict[str, str] | None = None) -> bytes | None:
        status, raw, resp_etag = safe_fetch_bytes(
            url,
            feed=feed,
            max_bytes=max_bytes,
            headers=extra_headers,
            etag=next_etags.get(url),
            dns_resolver=dns_resolver,
            opener_factory=opener_factory,
        )
        if status == 304:
            return None
        if resp_etag:
            next_etags[url] = resp_etag
        return raw

    if fixtures_dir is not None:
        # Offline replay mode (zero network access).
        kev_path = fixtures_dir / "kev.json"
        if kev_path.is_file():
            try:
                all_items.extend(filter_kev(_read_json_bytes(kev_path.read_bytes(), "cisa-kev")))
            except feed_exc_types as exc:
                record_error("cisa-kev", exc)

        msrc_updates_path = fixtures_dir / "msrc-updates.json"
        if msrc_updates_path.is_file():
            try:
                updates = _read_json_bytes(msrc_updates_path.read_bytes(), "msrc-updates")
                for upd in select_latest_msrc_updates(updates, limit=2):
                    cvrf_path = fixtures_dir / f"msrc-cvrf-{upd['id']}.json"
                    if not cvrf_path.is_file():
                        cvrf_path = fixtures_dir / "msrc-cvrf-sample.json"
                    if cvrf_path.is_file():
                        doc = _read_json_bytes(cvrf_path.read_bytes(), "msrc-cvrf")
                        all_items.extend(filter_msrc_cvrf(doc, upd["id"]))
            except feed_exc_types as exc:
                record_error("msrc-cvrf", exc)

        gh_rel_path = fixtures_dir / "github-releases.json"
        if gh_rel_path.is_file():
            try:
                rels = _read_json_bytes(gh_rel_path.read_bytes(), "github-releases")
                if isinstance(rels, list):
                    all_items.extend(filter_github_releases("Azure/FederalAVD", rels))
            except feed_exc_types as exc:
                record_error("github-releases", exc)

        gh_com_path = fixtures_dir / "github-commits.json"
        if gh_com_path.is_file():
            try:
                coms = _read_json_bytes(gh_com_path.read_bytes(), "github-commits")
                if isinstance(coms, list):
                    all_items.extend(filter_github_commits("Azure/FederalAVD", coms))
            except feed_exc_types as exc:
                record_error("github-commits", exc)

        for fname, rss_file in (
            ("ms-security-rss", "ms-security-rss.xml"),
            ("avd-techcommunity-rss", "avd-techcommunity-rss.xml"),
        ):
            rpath = fixtures_dir / rss_file
            if rpath.is_file():
                try:
                    all_items.extend(parse_rss_items(rpath.read_bytes(), fname))
                except feed_exc_types as exc:
                    record_error(fname, exc)
    else:
        # 1. CISA KEV
        kev_url = KEV_MIRROR_URL if use_kev_mirror else KEV_PRIMARY_URL
        try:
            raw = fetch_live(kev_url, "cisa-kev", KEV_MAX_BYTES)
            if raw is not None:
                all_items.extend(filter_kev(_read_json_bytes(raw, "cisa-kev")))
        except feed_exc_types as exc:
            record_error("cisa-kev", exc)

        # 2. MSRC CVRF v3.0 (latest 2 monthly bulletins by parsed YYYY-Mon ID descending)
        try:
            raw = fetch_live(
                MSRC_UPDATES_URL,
                "msrc-updates",
                FEED_MAX_BYTES,
                {"Accept": "application/json"},
            )
            if raw is not None:
                updates_doc = _read_json_bytes(raw, "msrc-updates")
                for upd in select_latest_msrc_updates(updates_doc, limit=2):
                    cvrf_raw = fetch_live(
                        upd["url"],
                        f"msrc-cvrf:{upd['id']}",
                        MSRC_MAX_BYTES,
                        {"Accept": "application/json"},
                    )
                    if cvrf_raw is not None:
                        cvrf_doc = _read_json_bytes(cvrf_raw, f"msrc-cvrf:{upd['id']}")
                        all_items.extend(filter_msrc_cvrf(cvrf_doc, upd["id"]))
        except feed_exc_types as exc:
            record_error("msrc-cvrf", exc)

        # 3. Upstream deployer releases/commits
        for repo in UPSTREAM_REPOS:
            gh_headers = {"Accept": "application/vnd.github+json"}
            try:
                rel_url = f"https://api.github.com/repos/{repo}/releases?per_page=5"
                rel_raw = fetch_live(rel_url, f"github:{repo}:releases", FEED_MAX_BYTES, gh_headers)
                if rel_raw is not None:
                    rels = _read_json_bytes(rel_raw, f"github:{repo}:releases")
                    if isinstance(rels, list):
                        all_items.extend(filter_github_releases(repo, rels))
            except feed_exc_types as exc:
                record_error(f"github:{repo}:releases", exc)
            try:
                com_url = f"https://api.github.com/repos/{repo}/commits?per_page=10"
                com_raw = fetch_live(com_url, f"github:{repo}:commits", FEED_MAX_BYTES, gh_headers)
                if com_raw is not None:
                    coms = _read_json_bytes(com_raw, f"github:{repo}:commits")
                    if isinstance(coms, list) and coms:
                        head_sha = str(coms[0].get("sha") or "").strip().lower()
                        prev_sha = next_heads.get(repo)
                        changed_map: dict[str, list[str]] = {}
                        if prev_sha and SHA40_RE.fullmatch(head_sha) and prev_sha != head_sha:
                            cmp_url = f"https://api.github.com/repos/{repo}/compare/{prev_sha}...{head_sha}"
                            cmp_raw = fetch_live(cmp_url, f"github:{repo}:compare", FEED_MAX_BYTES, gh_headers)
                            if cmp_raw is not None:
                                cmp_doc = _read_json_bytes(cmp_raw, f"github:{repo}:compare")
                                files = cmp_doc.get("files") if isinstance(cmp_doc, dict) else None
                                if isinstance(files, list):
                                    changed_map[head_sha] = [
                                        str(f.get("filename") or "")
                                        for f in files[:MAX_CHANGED_PATHS]
                                        if isinstance(f, dict) and f.get("filename")
                                    ]
                        if SHA40_RE.fullmatch(head_sha):
                            next_heads[repo] = head_sha
                        all_items.extend(filter_github_commits(repo, coms, changed_map))
            except feed_exc_types as exc:
                record_error(f"github:{repo}:commits", exc)

        # 4. Microsoft Security Blog & AVD TechCommunity RSS
        for fname, rurl in (
            ("ms-security-rss", MS_SECURITY_RSS_URL),
            ("avd-techcommunity-rss", AVD_TECHCOMMUNITY_RSS_URL),
        ):
            try:
                raw = fetch_live(rurl, fname, FEED_MAX_BYTES)
                if raw is not None:
                    all_items.extend(parse_rss_items(raw, fname))
            except feed_exc_types as exc:
                record_error(fname, exc)

        # 5. Microsoft Learn pin drift (AVD, W365, FSLogix, Security)
        if references_dir is not None:
            for ref in load_learn_pins(references_dir)[:learn_pin_limit]:
                feed_key = f"learn-pin:{ref['id']}"
                try:
                    raw = fetch_live(ref["url"], feed_key, LEARN_MAX_BYTES)
                    if raw is None:
                        continue
                    live_sha = extract_learn_git_commit_id(raw)
                    if live_sha and live_sha != ref["sha"]:
                        all_items.append({
                            "id": f"learn-drift:{ref['id']}:{live_sha[:12]}",
                            "feed": "learn-pin-drift",
                            "title": sanitize_text(
                                f"Learn pin drift: {ref['id']} ({ref['sha'][:7]} -> {live_sha[:7]})",
                                MAX_TITLE_LEN,
                            ),
                            "summary": sanitize_text(
                                f"Pinned commit {ref['sha']} differs from live {live_sha}",
                                MAX_SUMMARY_LEN,
                            ),
                            "url": sanitize_url(ref["url"]),
                            "date": now_iso[:10],
                        })
                except feed_exc_types as exc:
                    record_error(feed_key, exc)

    # Deduplicate fetched items preserving order.
    deduped: list[dict[str, Any]] = []
    seen_now: set[str] = set()
    for item in all_items:
        iid = str(item.get("id") or "")
        if not iid or iid in seen_now:
            continue
        seen_now.add(iid)
        deduped.append(item)

    prior_seen = set(prior_state.get("seenIds", []))
    was_seeded = bool(prior_state.get("seeded", False))
    new_items = [item for item in deduped if item["id"] not in prior_seen]

    updated_seen = list(prior_state.get("seenIds", []))
    for item in deduped:
        if item["id"] not in prior_seen:
            updated_seen.append(item["id"])
            prior_seen.add(item["id"])

    cold_start_seeded = not was_seeded
    has_changes = (not cold_start_seeded) and bool(new_items)
    if cold_start_seeded:
        reported_items: list[dict[str, Any]] = []
    else:
        reported_items = new_items

    if feed_errors:
        status = "feed_error"
    elif has_changes:
        status = "healthy_with_change"
    else:
        status = "healthy_no_change"

    next_state = {
        "schema": STATE_SCHEMA,
        "seeded": bool(not feed_errors or was_seeded),
        "updatedUtc": now_iso,
        "seenIds": updated_seen,
        "feedEtags": next_etags,
        "repoHeads": next_heads,
    }
    if cold_start_seeded and not feed_errors:
        next_state["seeded"] = True

    should_checkpoint = has_changes or (cold_start_seeded and next_state["seeded"])
    digest_md = render_digest_markdown(reported_items, now_iso) if has_changes else ""
    unhealthy_md = render_unhealthy_markdown(feed_errors, now_iso) if feed_errors else ""

    return {
        "schema": RESULT_SCHEMA,
        "status": status,
        "checkedUtc": now_iso,
        "coldStartSeeded": cold_start_seeded,
        "hasChanges": has_changes,
        "shouldCheckpoint": should_checkpoint,
        "totalMatched": len(deduped),
        "newCount": len(reported_items),
        "newItems": reported_items,
        "feedErrors": feed_errors,
        "nextState": next_state,
        "digestMarkdown": digest_md,
        "unhealthyMarkdown": unhealthy_md,
    }


def _parse_now_utc(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(UTC)
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-token AVD & Windows 365 Threat Radar CLI (stdlib-only)."
    )
    p.add_argument("--validate-state", type=Path, help="Validate state JSON schema and <= 512 KB cap.")
    p.add_argument("--state", type=Path, help="Prior radar state JSON path.")
    p.add_argument("--write-state", type=Path, help="Output updated state JSON path.")
    p.add_argument("--write-result", type=Path, help="Output structured result JSON path.")
    p.add_argument("--write-digest", type=Path, help="Output rolling Markdown digest path.")
    p.add_argument("--write-unhealthy", type=Path, help="Output radar-unhealthy Markdown path.")
    p.add_argument("--references-dir", type=Path, default=None, help="Path to references/ for Learn pin drift.")
    p.add_argument("--fixtures-dir", type=Path, default=None, help="Offline fixture directory (zero network).")
    p.add_argument("--now-utc", default=None, help="Override UTC timestamp (ISO-8601) for deterministic runs.")
    p.add_argument("--schedule-guard", action="store_true", help="Skip non-Patch-Tuesday+1d Wednesdays.")
    p.add_argument("--use-kev-mirror", action="store_true", help="Use cisagov/kev-data mirror instead of cisa.gov.")
    p.add_argument("--dry-run", action="store_true", help="Run without writing state or output files.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.validate_state is not None:
        try:
            load_and_validate_state(args.validate_state)
        except (OSError, ValueError) as exc:
            print(f"RESULT FAIL state validation: {exc}", file=sys.stderr)
            return 1
        print("RESULT PASS state valid")
        return 0

    now_utc = _parse_now_utc(args.now_utc)
    if args.state is not None and args.state.is_file():
        try:
            prior = load_and_validate_state(args.state)
        except (OSError, ValueError) as exc:
            print(f"RESULT FAIL invalid prior state: {exc}", file=sys.stderr)
            return 1
    else:
        prior = empty_state(now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"))

    refs_dir = args.references_dir
    if refs_dir is None and args.fixtures_dir is None:
        default_refs = Path(__file__).resolve().parent.parent / "references"
        if default_refs.is_dir():
            refs_dir = default_refs

    outcome = run_radar(
        prior_state=prior,
        now_utc=now_utc,
        fixtures_dir=args.fixtures_dir,
        references_dir=refs_dir,
        use_kev_mirror=args.use_kev_mirror,
        schedule_guard=args.schedule_guard,
    )

    if args.dry_run:
        summary = {
            "status": outcome["status"],
            "checkedUtc": outcome["checkedUtc"],
            "coldStartSeeded": outcome["coldStartSeeded"],
            "hasChanges": outcome["hasChanges"],
            "totalMatched": outcome.get("totalMatched", 0),
            "newCount": outcome.get("newCount", 0),
            "feedErrors": outcome["feedErrors"],
        }
        print(json.dumps(summary, indent=2, ensure_ascii=True))
        return 0

    if args.write_state is not None:
        args.write_state.parent.mkdir(parents=True, exist_ok=True)
        args.write_state.write_bytes(serialize_state(outcome["nextState"]))
    if args.write_result is not None:
        args.write_result.parent.mkdir(parents=True, exist_ok=True)
        payload = {k: v for k, v in outcome.items() if k not in ("nextState", "digestMarkdown", "unhealthyMarkdown")}
        args.write_result.write_text(
            json.dumps(payload, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    if args.write_digest is not None:
        args.write_digest.parent.mkdir(parents=True, exist_ok=True)
        args.write_digest.write_text(outcome["digestMarkdown"], encoding="utf-8", newline="\n")
    if args.write_unhealthy is not None:
        args.write_unhealthy.parent.mkdir(parents=True, exist_ok=True)
        args.write_unhealthy.write_text(outcome["unhealthyMarkdown"], encoding="utf-8", newline="\n")

    print(
        f"RESULT {outcome['status']} "
        f"matched={outcome.get('totalMatched', 0)} "
        f"new={outcome.get('newCount', 0)} "
        f"errors={len(outcome['feedErrors'])}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
