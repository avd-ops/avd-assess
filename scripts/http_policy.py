#!/usr/bin/env python3
"""Centralized outbound HTTP/SSRF policy for avd-assess network-capable scripts (pure stdlib).

Implements avd-ops/docs/sot-claim-verification-spec.md section 3.3:
- Destination-class allowlist (learn, github_pinned, github_pins_aux, archive).
- HTTPS only, port 443 only, no userinfo, no raw IP hostnames, no path traversal.
- DNS/IP validation rejecting non-global addresses (private, loopback, link-local, IMDS,
  multicast, reserved, unspecified, and IPv4-mapped IPv6 equivalents).
- Forbidden auth/cookie headers refused; redirects followed manually hop-by-hop with every
  hop re-validated against policy and DNS/IP rules.
- Explicit timeout and max response byte limits.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 20
DEFAULT_MAX_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5

ALLOWLISTED_GH_REPOS = frozenset({
    # Public avd-ops family repositories.
    "avd-ops/avd-current-state",
    "avd-ops/avd-assess",
    "avd-ops/avd-benchmark",
    "avd-ops/avd-landing-zone",
    "avd-ops/avd-hcl",
    "avd-ops/avd-swarm",
    "avd-ops/avd-second-brain",
    "avd-ops/avd-remediate",
    "avd-ops/avd-linecheck",
    "avd-ops/avd-ops",
    # Pinned upstream repositories.
    "azure/avdaccelerator",
    "azure/federalavd",
    "azure/review-checklists",
    "azure/azure-proactive-resiliency-library-v2",
    "azure/well-architected-reliability-assessment",
    "azure/psrule.rules.azure",
    "azure/azure-monitor-baseline-alerts",
    "azure/azure-rest-api-specs",
    "azure/azure-policy",
    "azure/windowsappkiosk",
    "azure/azqr",
    "azure/agentops",
    "azure/sre-agent-plugins",
    "azure/azure-resiliency-agent",
    "azure/avd-operator",
    "azure/azure-governance-visualizer",
    "azure/enterprise-azure-policy-as-code",
    "microsoftdocs/azure-docs",
    "microsoftdocs/windowsserverdocs",
    "microsoftdocs/supportarticles-docs",
    "microsoftdocs/cloud-adoption-framework",
    "the-virtual-desktop-team/windows-desktop-optimization-tool",
    "microsoft/ari",
    "microsoft/application-insights-workbooks",
    "nextron-labs/lasr",
    "specterops/azurehound",
    "prowler-cloud/prowler",
    "maester365/maester",
    "cisagov/scubagear",
    "datadog/stratus-red-team",
    "redcanaryco/atomic-red-team",
    "activitywatch/activitywatch",
    "cmu-sei/ghosts",
    "devolutions/msrdpex",
    "flaui/flaui",
    "mediar-ai/terminator",
    "microsoft/ufo",
    "nvidia/noca",
    "openadaptai/openadapt",
    "phoronix-test-suite/phoronix-test-suite",
    "xlang-ai/osworld-v2",
})

LEARN_SECTIONS = (
    "azure|cloud-computing|compliance|copilot|defender-endpoint|dynamics365|entra|fslogix|graph|"
    "intune|mem|microsoft-365|microsoft-agent-365|microsoftteams|power-platform|previous-versions|"
    "purview|rest|security|sharepoint|surface|troubleshoot|universal-print|windows|windows-365|"
    "windows-app|windows-server"
)
LEARN_PATH_RE = re.compile(rf"^/(?:[a-z]{{2}}-[a-z]{{2}}/)?(?:{LEARN_SECTIONS})(?:/|$)")
GH_PINNED_RE = re.compile(r"^/([^/]+)/([^/]+)/(blob|tree)/[0-9a-f]{40}(?:/.*)?$")
GH_AUX_RE = re.compile(r"^/([^/]+)/([^/]+)/(blob|tree)/[A-Za-z0-9._-]+(?:/.*)?$")
GH_RAW_RE = re.compile(r"^/([^/]+)/([^/]+)/[A-Za-z0-9._-]+(?:/.*)?$")
GH_API_REPO_RE = re.compile(r"^/repos/([^/]+)/([^/]+)$")
WAYBACK_WEB_RE = re.compile(r"^/web/\d{14}/(https?://\S+)$")
WAYBACK_SAVE_RE = re.compile(r"^/save/(https://\S+)$")
GH_API_REDIRECT_TARGET_RE = re.compile(r"^https://api\.github\.com/repositories/[0-9]{1,20}\Z")
ENCODED_SEP_RE = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")

FORBIDDEN_HEADERS = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
})


class PolicyError(ValueError):
    """Raised when an outbound HTTP request violates the centralized policy."""


def _check_path_traversal(raw_path):
    """Reject encoded slashes/backslashes, NUL bytes, backslashes, and '.'/'..' segments."""
    if ENCODED_SEP_RE.search(raw_path):
        raise PolicyError(f"encoded path separator refused: {raw_path!r}")
    decoded = raw_path
    for _ in range(2):
        decoded = urllib.parse.unquote(decoded)
    if "\x00" in decoded or "\\" in decoded:
        raise PolicyError(f"unsafe character in path: {raw_path!r}")
    for seg in decoded.split("/"):
        if seg in (".", ".."):
            raise PolicyError(f"path traversal segment refused: {raw_path!r}")


def _is_raw_ip(host):
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return True


def _gh_repo_allowed(owner, repo):
    return f"{owner}/{repo}".lower() in ALLOWLISTED_GH_REPOS


def validate_url(url, allowed_classes=("learn", "github_pinned")):
    """Validate URL against allowed destination classes and return the matched class name."""
    if not isinstance(url, str) or not url:
        raise PolicyError("URL must be a non-empty string")
    if CONTROL_OR_SPACE_RE.search(url) or "\\" in url:
        raise PolicyError(f"URL contains whitespace, control char, or backslash: {url!r}")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise PolicyError(f"only https:// is permitted: {url!r}")
    if parts.username is not None or parts.password is not None:
        raise PolicyError(f"userinfo in URL is refused: {url!r}")
    try:
        port = parts.port
    except ValueError as e:
        raise PolicyError(f"invalid port in URL: {url!r}") from e
    if port not in (None, 443):
        raise PolicyError(f"non-443 port {port} is refused: {url!r}")
    host = (parts.hostname or "").lower()
    if not host:
        raise PolicyError(f"missing hostname: {url!r}")
    if _is_raw_ip(host):
        raise PolicyError(f"raw IP literal hostname is refused: {url!r}")

    raw_path = parts.path or "/"
    _check_path_traversal(raw_path)

    if "learn" in allowed_classes and host == "learn.microsoft.com":
        if LEARN_PATH_RE.match(raw_path):
            return "learn"
        raise PolicyError(f"Learn path outside allowlisted doc sections: {raw_path!r}")

    if "github_pinned" in allowed_classes and host == "github.com":
        m = GH_PINNED_RE.match(raw_path)
        if m and _gh_repo_allowed(m.group(1), m.group(2)):
            return "github_pinned"

    if "github_pins_aux" in allowed_classes:
        if host == "github.com":
            m = GH_AUX_RE.match(raw_path)
            if m and _gh_repo_allowed(m.group(1), m.group(2)):
                return "github_pins_aux"
        elif host == "raw.githubusercontent.com":
            m = GH_RAW_RE.match(raw_path)
            if m and _gh_repo_allowed(m.group(1), m.group(2)):
                return "github_pins_aux"
        elif host == "api.github.com":
            m = GH_API_REPO_RE.match(raw_path)
            if m and _gh_repo_allowed(m.group(1), m.group(2)):
                return "github_pins_aux"

    if "archive" in allowed_classes:
        if host == "archive.org" and raw_path == "/wayback/available":
            params = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
            for target in params.get("url", []):
                validate_url(target, allowed_classes=("learn", "github_pinned"))
            return "archive"
        if host == "web.archive.org":
            if WAYBACK_WEB_RE.match(raw_path):
                return "archive"
            m = WAYBACK_SAVE_RE.match(raw_path)
            if m:
                validate_url(m.group(1), allowed_classes=("learn", "github_pinned"))
                return "archive"

    raise PolicyError(f"URL not permitted under classes {tuple(allowed_classes)}: {url!r}")


def validate_ip_address(ip_str):
    """Raise PolicyError unless ip_str is a global unicast address (rejecting IMDS/private/etc.)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError as e:
        raise PolicyError(f"invalid resolved IP address: {ip_str!r}") from e
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise PolicyError(f"non-global resolved IP address refused: {ip_str!r}")


def _resolve_host(hostname):
    """Resolve hostname via DNS and validate every returned address against SSRF rules."""
    infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    ips = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise PolicyError(f"DNS returned no addresses for {hostname!r}")
    for ip_str in ips:
        validate_ip_address(ip_str)
    return ips


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_once(req, timeout):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)


def _check_headers(headers):
    clean = {}
    for key, val in (headers or {}).items():
        if str(key).lower() in FORBIDDEN_HEADERS:
            raise PolicyError(f"forbidden outbound header refused: {key!r}")
        clean[str(key)] = str(val)
    return clean


def safe_fetch(
    url,
    method="GET",
    allowed_classes=("learn", "github_pinned"),
    headers=None,
    timeout=DEFAULT_TIMEOUT,
    max_bytes=DEFAULT_MAX_BYTES,
):
    """Fetch url while enforcing allowlist, DNS/IP SSRF blocking, headers, redirects, and size cap."""
    clean_headers = _check_headers(headers)
    current = url
    for hop in range(MAX_REDIRECTS + 1):
        validate_url(current, allowed_classes=allowed_classes)
        host = (urllib.parse.urlsplit(current).hostname or "").lower()
        _resolve_host(host)
        req = urllib.request.Request(current, headers=clean_headers, method=method)
        try:
            with _open_once(req, timeout=timeout) as resp:
                if method == "HEAD":
                    return ""
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise PolicyError(f"response exceeded {max_bytes} byte cap for {current!r}")
                return raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                loc = (e.headers or {}).get("Location") if e.headers is not None else None
                if not loc:
                    raise PolicyError(f"redirect {e.code} missing Location header for {current!r}") from e
                if hop >= MAX_REDIRECTS:
                    raise PolicyError(f"exceeded max redirects ({MAX_REDIRECTS}) for {url!r}") from e
                next_url = urllib.parse.urljoin(current, loc)
                next_url = urllib.parse.urldefrag(next_url)[0]
                validate_url(next_url, allowed_classes=allowed_classes)
                current = next_url
                continue
            raise
    raise PolicyError(f"exceeded max redirects ({MAX_REDIRECTS}) for {url!r}")


def _headers_multimap(raw_headers) -> dict[str, list[str]]:
    """Build a lowercased key -> list[str] header multimap preserving duplicate headers."""
    out: dict[str, list[str]] = {}
    if raw_headers is None:
        return out
    items = raw_headers.items() if hasattr(raw_headers, "items") else ()
    for key, val in items:
        out.setdefault(str(key).lower(), []).append(str(val))
    return out


def safe_fetch_metadata(
    url: str,
    allowed_classes: tuple[str, ...] = ("github_pins_aux",),
    headers: dict[str, str] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = 256 * 1024,
) -> tuple[int, dict[str, list[str]], bytes]:
    """Fetch metadata without following redirects, validating 301/308 Location targets strictly."""
    clean_headers = _check_headers(headers)
    validate_url(url, allowed_classes=allowed_classes)
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    _resolve_host(host)
    req = urllib.request.Request(url, headers=clean_headers, method="GET")
    try:
        with _open_once(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            headers_map = _headers_multimap(getattr(resp, "headers", None))
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise PolicyError(f"response exceeded {max_bytes} byte cap for {url!r}")
            return status, headers_map, raw
    except urllib.error.HTTPError as e:
        headers_map = _headers_multimap(e.headers)
        if e.code in (302, 303, 307):
            raise PolicyError(f"disallowed metadata redirect {e.code} for {url!r}") from e
        if e.code in (301, 308):
            locs = headers_map.get("location", [])
            if len(locs) != 1 or not GH_API_REDIRECT_TARGET_RE.fullmatch(locs[0]):
                raise PolicyError(f"disallowed metadata redirect target for {url!r}: {locs!r}") from e
            return e.code, headers_map, b""
        raw = b""
        if e.fp is not None:
            raw = e.fp.read(max_bytes)
        return e.code, headers_map, raw
