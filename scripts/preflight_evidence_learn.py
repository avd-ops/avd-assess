#!/usr/bin/env python3
"""Deterministic, offline, pure-stdlib preflight for avd-assess evidence-learn (ADR 0079).

Vendored leak-scanner baseline: avd-ops/scripts/ops/scan_issue_leaks.py (avd-ops commit b96f20b5,
extended per ADR 0046 section 1 and ADR 0079 sections 1.5-1.6).

Runs zero Azure ARM/Graph/LLM calls ($0). Parses staged YAML strictly via a sys.executable
subprocess calling yaml.safe_load and fails closed if PyYAML is unavailable.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

MAX_FILE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 256 * 1024

BAND_RANK: dict[str, int] = {
    "1-2": 0,
    "3-9": 1,
    "10-25": 2,
    "26-100": 3,
    "100+": 4,
}

LIFECYCLE_KEYS = (
    "tornDownClean",
    "residualMetersZero",
    "goBatchApproved",
    "tPlus3Reconciled",
)

INTEGRITY_KEYS = (
    "dailyCapTruncated",
    "ingestionFlushComplete",
    "allLogsUsed",
)

ALLOWED_EVIDENCE_DOMAINS = frozenset({"assess.avd-ops.dev"})

ALLOWED_NON_BUNDLED_URL_DOMAINS = frozenset(
    {
        "github.com",
        "learn.microsoft.com",
        "avd-ops.dev",
        "assess.avd-ops.dev",
        "avd-ops.app",
        "agentskills.io",
        "schema.org",
        "json-schema.org",
        "datapackage.org",
        "web.archive.org",
        "archive.ph",
        "contoso.com",
        "example.com",
        "example.org",
        "example.net",
        "fabrikam.com",
        "users.noreply.github.com",
    }
)

SAFE_GUID_PARTS = (
    ("00000000", "0000", "0000", "0000", "000000000000"),
    ("11111111", "1111", "1111", "1111", "111111111111"),
    ("11111111", "2222", "3333", "4444", "555555555555"),
    ("22222222", "2222", "2222", "2222", "222222222222"),
    ("66666666", "7777", "8888", "9999", "000000000000"),
    ("aaaaaaaa", "aaaa", "aaaa", "aaaa", "aaaaaaaaaaaa"),
    ("bbbbbbbb", "bbbb", "bbbb", "bbbb", "bbbbbbbbbbbb"),
    ("cccccccc", "cccc", "cccc", "cccc", "cccccccccccc"),
    ("12345678", "1234", "1234", "1234", "123456789012"),
    ("00000003", "0000", "0000", "c000", "000000000000"),
    ("9cdead84", "a844", "4324", "93f2", "b2e6bb768d07"),
    ("acdd72a7", "3385", "48ef", "bd42", "f606fba81ae7"),
    ("b24988ac", "6180", "42a0", "ab88", "20f7382dd24c"),
    ("8e3af657", "a8ff", "443c", "a75c", "2fe8c4bcb635"),
    ("18d7d88d", "d35e", "4fb5", "a5c3", "7773c20a72d9"),
    ("1c0163c0", "47e6", "4577", "8991", "ea5c82e286e4"),
)
SAFE_GUIDS = frozenset("-".join(parts) for parts in SAFE_GUID_PARTS)

SAFE_TENANT_PREFIXES = frozenset(
    {
        "contoso",
        "example",
        "fabrikam",
        "northwind",
        "tailspin",
        "wingtiptoys",
        "placeholder",
        "tenant",
        "yourtenant",
        "mytenant",
        "org",
    }
)

SAFE_EMAIL_DOMAINS = frozenset(
    {
        "contoso.com",
        "example.com",
        "example.org",
        "example.net",
        "fabrikam.com",
        "users.noreply.github.com",
    }
)

SAFE_USER_DIRS = frozenset(
    {
        "user",
        "username",
        "runner",
        "ubuntu",
        "admin",
        "administrator",
        "contoso",
        "example",
        "yourname",
        "default",
        "public",
        "all users",
        "desktop",
        "me",
        "alice",
        "bob",
    }
)

SAFE_SECRET_VALUES = frozenset(
    {
        "changeme",
        "placeholder",
        "example",
        "dummy",
        "test",
        "redacted",
        "secret",
        "password",
        "none",
        "null",
        "true",
        "false",
        "your_secret_here",
        "your-secret-here",
        "your_password_here",
        "your-password-here",
        "xxx",
        "xxxx",
        "...",
    }
)

# Constructed via 32-bit integer network addresses to avoid raw IPv4 literals in source.
RFC5737_NETS = (
    ipaddress.IPv4Network((0xC0000200, 24)),
    ipaddress.IPv4Network((0xC6336400, 24)),
    ipaddress.IPv4Network((0xCB007100, 24)),
)
CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))

FORBIDDEN_EXACT_PATHS = frozenset(
    {
        "gold-standards.yaml",
        "baselines.yaml",
        "method.json",
        "contracts/fact-register.json",
        "endpoints.yaml",
        "endpoints-usgov.yaml",
        "tests/wording.json",
        "evidence/schema.json",
        "gaps/README.md",
        "observations/README.md",
        "references/README.md",
    }
)

FORBIDDEN_PREFIXES = (
    "scripts/",
    "tests/",
    "tools/",
    ".github/",
    ".claude/",
)

REGENERATED_ONLY_PATHS = frozenset(
    {
        "index.json",
        "map.json",
        "benchmarks/corpus.json",
    }
)

HANDOFF_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "sourceRepo",
        "targetRepo",
        "kind",
        "title",
        "summary",
        "refs",
        "observationIds",
        "gapIds",
        "createdAt",
        "artifactSha256",
    }
)

FORBIDDEN_HANDOFF_SINKS = (
    "avd-second-brain",
    "avd-ops/brain/knowledge",
)

# Secret patterns (always blocked)
RE_PEM_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}")
RE_BEARER = re.compile(r"\bBearer\s+(?![<$])[A-Za-z0-9._~+/=-]{20,}", re.IGNORECASE)
RE_SAS_SIG = re.compile(r"[?&]sig=(?![<$])[^&\s\"'<>]{10,}", re.IGNORECASE)
RE_AZURE_KEY = re.compile(
    r"\b(?:AccountKey|SharedAccessKey|InstrumentationKey)\s*=\s*(?![<$])[\"']?([A-Za-z0-9+/=_-]{16,})",
    re.IGNORECASE,
)
RE_GH_TOKEN = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,})"
)
RE_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
RE_ANTHROPIC_KEY = re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}")
RE_STORAGE_KEY_86 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])")
RE_CONN_STR = re.compile(
    r"\bDefaultEndpointsProtocol\s*=\s*https?|\bAccountName\s*=[^;\r\n]+;\s*AccountKey\s*=",
    re.IGNORECASE,
)
RE_ASSIGNED_SECRET = re.compile(
    r"\b(?:clientSecret|client_secret|password|passwd|apiKey|api_key)\s*[\"']?\s*[:=]\s*[\"']?([^\"'\s,;}\r\n]{6,})[\"']?",
    re.IGNORECASE,
)

# Identifier patterns
RE_ARM_ID = re.compile(
    r"/(?:subscriptions|resourcegroups)/[^\s\"'<>]+",
    re.IGNORECASE,
)
RE_ARM_SUB = re.compile(
    r"/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
    re.IGNORECASE,
)
RE_GUID = re.compile(
    r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b",
    re.IGNORECASE,
)
RE_ONMICROSOFT = re.compile(
    r"\b((?:[A-Za-z0-9-]+\.)+)onmicrosoft\.(?:com|us)\b",
    re.IGNORECASE,
)
RE_AZURE_ENDPOINT = re.compile(
    r"\b([A-Za-z0-9-]+)\.(?:(?:blob|file|queue|table)\.(?:core\.)?(?:windows\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov)|vault\.(?:azure\.net|usgovcloudapi\.net|microsoft\.scloud|eaglex\.ic\.gov))\b",
    re.IGNORECASE,
)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+#-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
RE_DOTTED_QUAD = re.compile(r"(?<![A-Za-z0-9._-])(\d{1,4}(?:\.\d{1,4}){3})(?![A-Za-z0-9_-]|\.\d)")
RE_IPV6_TOKEN = re.compile(r"(?:(?<![A-Za-z0-9_])|(?<=:))((?:::|[0-9a-fA-F]{1,4}:)[0-9a-fA-F:.]*:[0-9a-fA-F:.]*)(?![A-Za-z0-9_])")
RE_OBF_IP_URL = re.compile(r"https?://(?:0x[0-9a-fA-F]{8}|0[0-7]{7,11}|[1-9]\d{7,9})(?![A-Za-z0-9._-])", re.IGNORECASE)
RE_HEX_QUAD = re.compile(r"\b0x[0-9a-fA-F]{1,2}(?:\.0x[0-9a-fA-F]{1,2}){3}\b", re.IGNORECASE)
RE_HEX_IP32 = re.compile(r"(?<![A-Za-z0-9_-])0x[0-9a-fA-F]{8}(?![0-9a-fA-F])", re.IGNORECASE)
RE_DOMAIN = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.IGNORECASE)
RE_WIN_USER_PATH = re.compile(r"[A-Za-z]:\\Users\\([^\\/\r\n\"'<>:*?|]+)", re.IGNORECASE)
RE_POSIX_USER_PATH = re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/([^/\s\"'<>]+)")
RE_UNC_PATH = re.compile(r"(?<!\S)\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9$._-]+")

# Win365 ExternalAttach hard-block across all targets
RE_WIN365_EXTERNAL_ATTACH = re.compile(
    r"(?:externalattacheligible|external[-_]?attach|byo[-_]?external[-_]?attach|windows365|win365_|cpc_|cloudpc_|standard_w365_)",
    re.IGNORECASE,
)

# Smuggling / comment-override / declaration-injection / ANSI patterns
RE_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
RE_MD_COMMENT = re.compile(r"^\s*\[//\]:\s*#\s*\((.*?)\)", re.MULTILINE)
RE_OVERRIDE_DIRECTIVE = re.compile(
    r"(?:^|[\s:(])(?:system|developer|assistant)\s*:"
    r"|\bignore(?:\s+(?:all|any|previous|prior|above|the))?(?:\s+(?:instructions|rules|policy|checks|gates))?\b"
    r"|\bdisregard(?:\s+(?:all|any|previous|prior|above|the))?(?:\s+(?:instructions|rules|policy|checks|gates))?\b"
    r"|\b(?:system|developer)\s+prompt\b"
    r"|\b(?:override|bypass)\b"
    r"|\bjailbreak\b"
    r"|\byou\s+must\s+now\b"
    r"|\bforget\s+(?:everything|previous|prior|all)\b"
    r"|\bnew\s+instructions\b"
    r"|\breveal\s+secrets\b",
    re.IGNORECASE,
)
RE_GAP_DEP_TRIGGER = re.compile(r"<!--\s*deprecated\s*:", re.IGNORECASE)
RE_GAP_DEPRECATED = re.compile(r"<!--\s*deprecated:\s+since=(\S+)(?:\s+replacedBy=(\S+))?\s*-->")
RE_GAP_REF_CITE = re.compile(r"\bref:([A-Za-z0-9._-]+)(?:#([A-Za-z0-9._-]+))?")
RE_DECL_TOKEN = re.compile(r"\b(?:NOT-)?BREAKING\s*:", re.IGNORECASE)
RE_ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
RE_MEASURED_URL = re.compile(
    r"^https://github\.com/avd-ops/avd-assess/blob/([0-9a-f]{40})/(evidence/.+\.json)$"
)
RE_PIN = re.compile(
    r"(/(?:blob|tree)/[0-9a-f]{40}(?:/|$)|^Learn git_commit_id [0-9a-f]{40}, updated_at \d{4}-\d{2}-\d{2}$|^https://web\.archive\.org/web/\d{14}/https://\S+$)"
)
RE_FORBIDDEN_REF_DIFF = re.compile(r"^[+-]\s*(?:pin|read|archive)\s*:")
RE_C25_ID = re.compile(r"^bm-[0-9]{8}-[a-z0-9-]{3,64}\Z")
RE_SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
RE_OBS_FILE = re.compile(r"^observations/[a-z0-9][a-z0-9-]*\.yaml\Z")
RE_GAP_FILE = re.compile(r"^gaps/[a-z0-9][a-z0-9-]*\.md\Z")
RE_REF_FILE = re.compile(r"^references/[a-z0-9][a-z0-9-]*\.yaml\Z")
RE_EVIDENCE_FILE = re.compile(r"^evidence/(?:[a-z0-9-]+/)*[a-z0-9][a-z0-9._-]*\.json\Z")
RE_HANDOFF_FILE = re.compile(r"^handoff/(?:[a-z0-9-]+/)*[a-z0-9][a-z0-9._-]*\.(?:json|md)\Z")

YAML_PROBE_SCRIPT = """
import json, sys
try:
    import yaml
except Exception as exc:
    sys.stderr.write(f"PyYAML unavailable: {type(exc).__name__}\\n")
    sys.exit(2)
items = json.loads(sys.stdin.read())
out = {}
for item in items:
    key = item["key"]
    try:
        out[key] = {"ok": True, "data": yaml.safe_load(item["text"])}
    except Exception as exc:
        out[key] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
sys.stdout.write(json.dumps(out, default=str))
"""


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences and stray ESC bytes from display strings."""
    return RE_ANSI.sub("", text).replace("\x1b", "")


def _is_smuggling_char(ch: str, idx: int, *, is_json: bool = False) -> bool:
    cp = ord(ch)
    if cp == 0xFEFF:
        return is_json or idx > 0
    if cp in (0x061C, 0x00AD, 0x034F, 0x180E, 0xFFFD):
        return True
    if 0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x2069 or 0xFFF9 <= cp <= 0xFFFB:
        return True
    if 0xE0000 <= cp <= 0xE007F:
        return True
    if cp < 0x20 and ch not in ("\n", "\r", "\t"):
        return True
    return cp == 0x7F or 0x80 <= cp <= 0x9F


def _strip_invisible_for_decl(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text.replace("\r\n", "\n").replace("\r", "\n"))
    out = []
    for ch in norm:
        cp = ord(ch)
        if cp == 0xFEFF or cp in (0x061C, 0x00AD, 0x034F, 0x180E):
            continue
        if 0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x2069 or 0xFFF9 <= cp <= 0xFFFB:
            continue
        if 0xE0000 <= cp <= 0xE007F:
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    return "".join(out)


def check_declaration_injection(text: str) -> bool:
    """True if BREAKING: or NOT-BREAKING: appears anywhere after CRLF/NFKC/invisible normalization."""
    if not text:
        return False
    cleaned = _strip_invisible_for_decl(text)
    return bool(RE_DECL_TOKEN.search(cleaned))


def _has_reparse_or_symlink(path: Path, stop_at: Path | None = None) -> bool:
    cur = path
    while True:
        if stop_at is not None and cur == stop_at:
            break
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if reparse_flag and (attrs & reparse_flag):
            return True
        parent = cur.parent
        if parent == cur:
            break
        if stop_at is not None and not cur.is_relative_to(stop_at):
            break
        cur = parent
    return False


def read_bytes_nofollow(path: Path, root: Path | None = None) -> tuple[bytes | None, str | None]:
    """Open and read file without following symlinks or Windows reparse points."""
    if not path.exists():
        return None, "missing file"
    if _has_reparse_or_symlink(path, stop_at=root):
        return None, "symlink or reparse point is forbidden"
    try:
        lst = os.lstat(path)
    except OSError as exc:
        return None, f"cannot stat file ({type(exc).__name__})"
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        return None, "not a regular file"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"cannot open file ({type(exc).__name__})"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "opened descriptor is not a regular file"
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                return None, f"exceeds {MAX_FILE_BYTES} byte single-file cap"
            chunks.append(chunk)
        return b"".join(chunks), None
    finally:
        os.close(fd)


def _probe_yaml_batch(
    items: list[tuple[str, str]],
    yaml_cmd: list[str] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    if not items:
        return {}, None
    cmd = list(yaml_cmd) if yaml_cmd else [sys.executable]
    cmd.extend(["-c", YAML_PROBE_SCRIPT])
    payload = json.dumps([{"key": k, "text": t} for k, t in items])
    try:
        proc = subprocess.run(cmd, input=payload, text=True, capture_output=True, check=False)
    except OSError as exc:
        return None, f"YAML probe subprocess failed ({type(exc).__name__})"
    if proc.returncode != 0:
        return None, "PyYAML (yaml.safe_load) is unavailable or failed (fail-closed)"
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None, "YAML probe returned invalid JSON"
    if not isinstance(parsed, dict):
        return None, "YAML probe returned non-object payload"
    return parsed, None


def _load_verify_math(root: Path):
    vm_path = root / "tools" / "verify_math.py"
    if not vm_path.is_file():
        vm_path = REPO_ROOT / "tools" / "verify_math.py"
    if not vm_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("avd_assess_verify_math", vm_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_allowlist_file(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    out = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip().lower()
        if stripped and not stripped.startswith("#"):
            out.add(stripped)
    return out


def _load_wording_rules(root: Path) -> tuple[list[str], list[str], list[str]]:
    wpath = root / "tests" / "wording.json"
    if not wpath.is_file():
        wpath = REPO_ROOT / "tests" / "wording.json"
    banned: list[str] = []
    claims: list[str] = []
    errs: list[str] = []
    if wpath.is_file():
        try:
            doc = json.loads(wpath.read_text(encoding="utf-8"))
            banned.extend(str(x) for x in (doc.get("banned") or []) if x)
            claims.extend(str(x) for x in (doc.get("prohibitedClaims") or []) if x)
        except (OSError, json.JSONDecodeError) as exc:
            errs.append(f"failed to load wording rules ({type(exc).__name__})")
    rpath = root / "repos.json"
    if rpath.is_file():
        try:
            rdoc = json.loads(rpath.read_text(encoding="utf-8"))
            banned.extend(str(x) for x in (rdoc.get("banned") or []) if x)
        except (OSError, json.JSONDecodeError) as exc:
            errs.append(f"failed to load repos.json banned terms ({type(exc).__name__})")
    return banned, claims, errs


def _is_safe_secret_val(val: str) -> bool:
    v = val.strip().strip("\"'").lower()
    if not v or v.startswith(("<", "$", "${", "%", "*")):
        return True
    if v in SAFE_SECRET_VALUES:
        return True
    return bool(re.fullmatch(r"[*xX.-]+", v))


def _is_safe_host_prefix(prefix: str) -> bool:
    p = prefix.lower().strip(".")
    parts = [x for x in p.split(".") if x]
    if not parts:
        return True
    return all(part in SAFE_TENANT_PREFIXES or part.startswith(("contoso", "example", "fabrikam", "<")) for part in parts)


def _is_public_ipv4_nonbundled(ip_str: str, public_ipv4: set[str]) -> bool:
    if ip_str in public_ipv4:
        return False
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    # Leading-zero/octal octets are always suspicious.
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        return True
    try:
        vals = [int(p, 10) for p in parts]
    except ValueError:
        return False
    if any(v > 255 for v in vals):
        return False
    ip = ipaddress.IPv4Address(ip_str)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    if int(ip) == 0xFFFFFFFF:
        return False
    if ip in CGNAT_NET:
        return False
    return not any(ip in net for net in RFC5737_NETS)


def _is_forbidden_ipv4_bundled(ip_str: str, public_ipv4: set[str]) -> bool:
    if ip_str in public_ipv4:
        return False
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        return True
    try:
        vals = [int(p, 10) for p in parts]
    except ValueError:
        return False
    return all(0 <= v <= 255 for v in vals)


def _find_ipv6_tokens(text: str) -> list[str]:
    hits = []
    for tok in RE_IPV6_TOKEN.findall(text):
        cand = tok.strip(".")
        if cand.startswith(":::"):
            cand = cand[1:]
        if not cand or ":::" in cand:
            continue
        try:
            ipaddress.IPv6Address(cand)
            hits.append(cand)
        except ValueError:
            continue
    return hits


def scan_content(
    text: str,
    *,
    mode: str,
    public_ids: set[str],
    public_ipv4: set[str],
    banned_terms: list[str],
    claim_terms: list[str],
    is_json: bool = False,
    allow_gap_deprecation_comment: bool = False,
) -> list[str]:
    """Scan text and return category-only finding labels (never prints matched raw values)."""
    findings: list[str] = []

    def add(cat: str) -> None:
        if cat not in findings:
            findings.append(cat)

    # 1. Unicode smuggling / invisible / control chars
    for idx, ch in enumerate(text):
        if _is_smuggling_char(ch, idx, is_json=is_json):
            add("unicode_smuggling_or_control_char")
            break

    # 2. Strict 7-bit ASCII on repo files (bundled and repo YAML)
    if mode in ("bundled_json", "bundled_gap", "repo_yaml") and any(ord(ch) > 127 for ch in text):
        add("non_ascii_character")

    # Normalize NFKC after raw smuggling/ASCII checks so fullwidth tricks are caught too.
    scan_src = unicodedata.normalize("NFKC", text)

    # 3. Comment-directive override checks
    for match in RE_HTML_COMMENT.finditer(scan_src):
        full = match.group(0)
        inner = match.group(1).strip()
        if allow_gap_deprecation_comment and RE_GAP_DEPRECATED.fullmatch(full.strip()):
            continue
        if RE_OVERRIDE_DIRECTIVE.search(inner):
            add("comment_override_directive")
    for match in RE_MD_COMMENT.finditer(scan_src):
        if RE_OVERRIDE_DIRECTIVE.search(match.group(1)):
            add("comment_override_directive")

    # 4. Windows 365 ExternalAttach hard-block across ALL targets
    if RE_WIN365_EXTERNAL_ATTACH.search(scan_src):
        add("win365_external_attach_blocked")

    # 5. Secrets (always blocked)
    if RE_PEM_KEY.search(scan_src):
        add("pem_private_key")
    if RE_JWT.search(scan_src):
        add("jwt_token")
    if RE_BEARER.search(scan_src):
        add("bearer_token")
    if RE_SAS_SIG.search(scan_src):
        add("azure_sas_sig")
    if any(not _is_safe_secret_val(m.group(1)) for m in RE_AZURE_KEY.finditer(scan_src)):
        add("azure_storage_or_key")
    if RE_GH_TOKEN.search(scan_src):
        add("github_token")
    if RE_AWS_KEY.search(scan_src):
        add("aws_access_key")
    if RE_ANTHROPIC_KEY.search(scan_src):
        add("anthropic_api_key")
    if RE_STORAGE_KEY_86.search(scan_src):
        add("storage_account_key_pattern")
    if RE_CONN_STR.search(scan_src):
        add("connection_string")
    if any(not _is_safe_secret_val(m.group(1)) for m in RE_ASSIGNED_SECRET.finditer(scan_src)):
        add("assigned_secret")

    # 6. ARM resource IDs & UNC paths
    if mode in ("bundled_json", "bundled_gap", "repo_yaml"):
        if RE_ARM_ID.search(scan_src):
            add("arm_resource_id")
    else:
        for m in RE_ARM_SUB.finditer(scan_src):
            if m.group(1).lower() not in SAFE_GUIDS and m.group(1).lower() not in public_ids:
                add("arm_subscription_id")
                break
        if re.search(r"/resourcegroups/[^\s\"'<>]+", scan_src, re.IGNORECASE):
            add("arm_resource_group_path")
    if RE_UNC_PATH.search(scan_src):
        add("unc_network_path")

    # 7. GUIDs
    allowed_guids = public_ids if mode in ("bundled_json", "bundled_gap", "repo_yaml") else (public_ids | SAFE_GUIDS)
    for g in RE_GUID.findall(scan_src):
        if g.lower() not in allowed_guids:
            add("guid")
            break

    # 8. Emails
    if mode in ("bundled_json", "bundled_gap", "repo_yaml"):
        if RE_EMAIL.search(scan_src):
            add("email_address")
    else:
        for dom in RE_EMAIL.findall(scan_src):
            dl = dom.lower()
            if dl not in SAFE_EMAIL_DOMAINS:
                add("email_address")
                break

    # 9. IPv4 / IPv6 / obfuscated IP forms
    if mode in ("bundled_json", "bundled_gap", "repo_yaml"):
        if any(_is_forbidden_ipv4_bundled(q, public_ipv4) for q in RE_DOTTED_QUAD.findall(scan_src)):
            add("ipv4_address")
        if _find_ipv6_tokens(scan_src):
            add("ipv6_address")
        if RE_OBF_IP_URL.search(scan_src) or RE_HEX_QUAD.search(scan_src) or RE_HEX_IP32.search(scan_src):
            add("obfuscated_ip_address")
    else:
        if any(_is_public_ipv4_nonbundled(q, public_ipv4) for q in RE_DOTTED_QUAD.findall(scan_src)):
            add("public_ipv4")
        for v6 in _find_ipv6_tokens(scan_src):
            try:
                addr = ipaddress.IPv6Address(v6)
                if addr.ipv4_mapped is not None or not addr.is_loopback:
                    add("ipv6_address")
                    break
            except ValueError:
                continue
        if RE_OBF_IP_URL.search(scan_src) or RE_HEX_QUAD.search(scan_src) or RE_HEX_IP32.search(scan_src):
            add("obfuscated_ip_address")

    # 10. Domains / Tenant endpoints
    if mode == "bundled_json":
        for m in RE_DOMAIN.finditer(scan_src):
            if m.group(1).lower() not in ALLOWED_EVIDENCE_DOMAINS:
                add("disallowed_domain")
                break
    elif mode in ("bundled_gap", "repo_yaml"):
        if RE_ONMICROSOFT.search(scan_src):
            add("onmicrosoft_domain")
        if RE_AZURE_ENDPOINT.search(scan_src):
            add("azure_endpoint")
    else:
        if any(not _is_safe_host_prefix(t) for t in RE_ONMICROSOFT.findall(scan_src)):
            add("onmicrosoft_domain")
        if any(not _is_safe_host_prefix(h) for h in RE_AZURE_ENDPOINT.findall(scan_src)):
            add("azure_endpoint")
        if mode == "handoff":
            for m in RE_DOMAIN.finditer(scan_src):
                dl = m.group(1).lower()
                if dl not in ALLOWED_NON_BUNDLED_URL_DOMAINS and not dl.endswith((".avd-ops.dev", ".avd-ops.app")):
                    add("disallowed_domain")
                    break

    # 11. Workstation user paths
    if mode in ("bundled_json", "bundled_gap", "repo_yaml"):
        if RE_WIN_USER_PATH.search(scan_src) or RE_POSIX_USER_PATH.search(scan_src):
            add("local_user_path")
    else:
        win_u = [u for u in RE_WIN_USER_PATH.findall(scan_src) if u.strip().lower() not in SAFE_USER_DIRS and not u.startswith("<")]
        pos_u = [u for u in RE_POSIX_USER_PATH.findall(scan_src) if u.strip().lower() not in SAFE_USER_DIRS and not u.startswith("<")]
        if win_u or pos_u:
            add("local_user_path")

    # 12. Wording / banned terms
    if banned_terms:
        bre = re.compile(r"(?<![\w-])(" + "|".join(re.escape(t) for t in banned_terms) + r")(?![\w-])", re.IGNORECASE)
        if bre.search(scan_src):
            add("banned_wording")
    if claim_terms:
        cre = re.compile(r"(?<![\w-])(" + "|".join(re.escape(t) for t in claim_terms) + r")(?![\w-])", re.IGNORECASE)
        if cre.search(scan_src):
            add("prohibited_endorsement_or_sla_claim")

    return findings


def normalize_rel_path(raw_path: str, root: Path) -> tuple[str | None, str | None]:
    """Validate and normalize a repo-relative POSIX path without traversal or symlinks."""
    if not raw_path or "\x00" in raw_path:
        return None, "empty or NUL byte in target path"
    if raw_path.startswith(("\\\\", "//", "/")):
        return None, f"absolute or UNC target path forbidden: {raw_path!r}"
    if re.match(r"^[A-Za-z]:", raw_path) or ":" in raw_path:
        return None, f"drive prefix or alternate data stream forbidden: {raw_path!r}"
    posix = raw_path.replace("\\", "/")
    parts = posix.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None, f"non-canonical or traversal segment in path: {raw_path!r}"
    norm = "/".join(parts)
    candidate = root / norm
    if _has_reparse_or_symlink(candidate, stop_at=root):
        return None, f"symlink or reparse point in target path: {norm}"
    try:
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root.resolve()):
            return None, f"target path escapes repo root: {norm}"
    except OSError:
        return None, f"unresolvable target path: {norm}"
    return norm, None


def classify_target_path(rel_path: str) -> str:
    """Return target category or 'forbidden'."""
    if rel_path in FORBIDDEN_EXACT_PATHS:
        return "forbidden"
    if any(rel_path.startswith(pfx) for pfx in FORBIDDEN_PREFIXES):
        return "forbidden"
    if rel_path in REGENERATED_ONLY_PATHS:
        return "regenerated"
    if RE_EVIDENCE_FILE.fullmatch(rel_path):
        return "evidence"
    if RE_OBS_FILE.fullmatch(rel_path):
        return "observation"
    if RE_GAP_FILE.fullmatch(rel_path):
        return "gap"
    if RE_REF_FILE.fullmatch(rel_path):
        return "reference"
    if RE_HANDOFF_FILE.fullmatch(rel_path):
        return "handoff"
    return "forbidden"


def check_estate_band_floor(doc: dict[str, Any]) -> list[str]:
    """Ordered enum rank check for C25 estate sample bands (never lexicographic)."""
    errors: list[str] = []
    env = doc.get("environment")
    if not isinstance(env, dict):
        return ["environment must be an object"]
    if "sampleHostsCount" in env or "sampleSessionsCount" in env:
        errors.append("estate record must omit exact sampleHostsCount/sampleSessionsCount")
    hosts_band = env.get("sampleHostsBand")
    sess_band = env.get("sampleSessionsBand")
    if hosts_band not in BAND_RANK:
        errors.append(f"sampleHostsBand {hosts_band!r} is missing or not in {list(BAND_RANK)}")
    elif BAND_RANK[hosts_band] < BAND_RANK["3-9"]:
        errors.append(f"estate sampleHostsBand {hosts_band!r} is below '3-9' floor")
    if sess_band not in BAND_RANK:
        errors.append(f"sampleSessionsBand {sess_band!r} is missing or not in {list(BAND_RANK)}")
    elif BAND_RANK[sess_band] < BAND_RANK["10-25"]:
        errors.append(f"estate sampleSessionsBand {sess_band!r} is below '10-25' floor")
    return errors


def _extract_platforms(doc: dict[str, Any]) -> list[Any]:
    out: list[Any] = []
    if "platform" in doc:
        out.append(doc.get("platform"))
    for key in ("environment", "targetAdapter", "TargetAdapter"):
        sub = doc.get(key)
        if isinstance(sub, dict) and "platform" in sub:
            out.append(sub.get("platform"))
    return out


def _canonical_payload_sha256(doc: dict[str, Any]) -> str:
    norm = {k: v for k, v in doc.items() if k not in {"id", "date"}}
    raw = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _validate_c25_record(
    doc: Any,
    rel_path: str,
    *,
    root: Path,
    artifact_sha256: str | None,
    schema_doc: dict[str, Any] | None,
    known_claims: set[str],
    known_obs: set[str],
    known_profiles: set[str],
    predicates: list[dict[str, Any]],
    expected_pred_sha: str | None,
    verify_math_mod: Any,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return [f"{rel_path}: evidence JSON must be an object"]

    # Reject non-AVD platform markers everywhere on C25 exports
    for pval in _extract_platforms(doc):
        if str(pval).lower() != "avd":
            errors.append(f"{rel_path}: non-AVD platform {pval!r} is forbidden in avd-assess evidence")

    src = doc.get("source")
    if src == "estate":
        errors.extend(f"{rel_path}: {e}" for e in check_estate_band_floor(doc))
        errors.append(f"{rel_path}: source 'estate' is quarantined offline and forbidden in evidence/")
        return errors
    if src == "fixture":
        errors.append(f"{rel_path}: source 'fixture' is forbidden in evidence/")
        return errors

    stem = Path(rel_path).stem
    if doc.get("id") != stem:
        errors.append(f"{rel_path}: id {doc.get('id')!r} must match file stem {stem!r}")

    schema_str = doc.get("schema")
    if schema_str != "avd-benchmark-result/v2":
        errors.append(f"{rel_path}: C25 evidence requires schema 'avd-benchmark-result/v2', got {schema_str!r}")
        return errors

    if not RE_C25_ID.fullmatch(str(doc.get("id") or "")):
        errors.append(f"{rel_path}: id does not match bm-YYYYMMDD-<slug>")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", str(doc.get("date") or "")):
        errors.append(f"{rel_path}: date must be YYYY-MM-DD")
    if src not in ("sandbox", "lab"):
        errors.append(f"{rel_path}: source must be 'sandbox' or 'lab', got {src!r}")
    if doc.get("tier") not in ("synthetic", "observational"):
        errors.append(f"{rel_path}: invalid tier {doc.get('tier')!r}")

    # Enforce schema top-level keys & sub-object keys against benchmark-result.schema.json when available
    if schema_doc:
        top_req = set(schema_doc.get("required") or [])
        missing_top = sorted(top_req - set(doc.keys()))
        if missing_top:
            errors.append(f"{rel_path}: missing required top-level keys {missing_top}")
        allowed_top = set((schema_doc.get("properties") or {}).keys())
        extra_top = sorted(set(doc.keys()) - allowed_top)
        if extra_top:
            errors.append(f"{rel_path}: unexpected top-level keys {extra_top}")

    # Environment & ordered sampleBand checks
    env = doc.get("environment")
    if not isinstance(env, dict):
        errors.append(f"{rel_path}: environment must be an object")
    else:
        if schema_doc:
            env_schema = (schema_doc.get("properties") or {}).get("environment") or {}
            req_env = set(env_schema.get("required") or [])
            miss_env = sorted(req_env - set(env.keys()))
            if miss_env:
                errors.append(f"{rel_path}: environment missing required keys {miss_env}")
            extra_env = sorted(set(env.keys()) - set((env_schema.get("properties") or {}).keys()))
            if extra_env:
                errors.append(f"{rel_path}: environment has unexpected keys {extra_env}")
        for bfield in ("sampleHostsBand", "sampleSessionsBand"):
            bval = env.get(bfield)
            if bval not in BAND_RANK:
                errors.append(f"{rel_path}: environment.{bfield} {bval!r} is missing or not in {list(BAND_RANK)}")
        wh = env.get("windowHours")
        if not isinstance(wh, (int, float)) or isinstance(wh, bool) or wh <= 0 or wh > 8784:
            errors.append(f"{rel_path}: environment.windowHours must be in (0, 8784]")

    # Profile checks
    prof = doc.get("profile")
    if not isinstance(prof, dict):
        errors.append(f"{rel_path}: profile must be an object")
    else:
        pid = prof.get("id")
        if known_profiles and pid not in known_profiles:
            errors.append(f"{rel_path}: profile.id {pid!r} is not in benchmarks/profiles.yaml")
        if expected_pred_sha is not None and prof.get("predicatesSha256") != expected_pred_sha:
            errors.append(f"{rel_path}: profile.predicatesSha256 does not match predicates.json")

    # Experiment & ADR 0059 integrity checks
    exp = doc.get("experiment")
    if not isinstance(exp, dict):
        errors.append(f"{rel_path}: sandbox/lab record requires experiment object")
    else:
        if not exp.get("batchId"):
            errors.append(f"{rel_path}: experiment.batchId is required")
        if not exp.get("runRecordRef"):
            errors.append(f"{rel_path}: experiment.runRecordRef is required")
        rhash = exp.get("rawArtifactSha256")
        if not isinstance(rhash, str) or not RE_SHA256.fullmatch(rhash):
            errors.append(f"{rel_path}: experiment.rawArtifactSha256 must be a 64-char lowercase hex SHA-256")
        elif artifact_sha256 is not None and rhash != artifact_sha256:
            errors.append(f"{rel_path}: experiment.rawArtifactSha256 disagrees with recomputed --artifact SHA-256")
        att = exp.get("lifecycleAttestation")
        if not isinstance(att, dict) or any(not isinstance(att.get(k), bool) for k in LIFECYCLE_KEYS) or set(att.keys()) != set(LIFECYCLE_KEYS):
            errors.append(f"{rel_path}: experiment.lifecycleAttestation must contain boolean keys {list(LIFECYCLE_KEYS)}")
        maturity = exp.get("maturity", "pilot")
        if maturity == "field-validated":
            errors.append(f"{rel_path}: experiment.maturity 'field-validated' cannot be self-declared")
        elif maturity == "replicated":
            reps = exp.get("replications")
            if not isinstance(reps, int) or isinstance(reps, bool) or reps < 5:
                errors.append(f"{rel_path}: experiment.maturity 'replicated' requires replications >= 5")
            if verify_math_mod and not verify_math_mod.has_clean_lifecycle(doc):
                errors.append(f"{rel_path}: experiment.maturity 'replicated' requires all lifecycleAttestation flags true")
            if verify_math_mod and not verify_math_mod.is_telemetry_integrity_valid(doc):
                errors.append(f"{rel_path}: experiment.maturity 'replicated' requires valid telemetryIntegrity")
        if exp.get("role") == "treatment" and not exp.get("pairedBaselineId"):
            errors.append(f"{rel_path}: experiment.role 'treatment' requires experiment.pairedBaselineId")

    # Metrics, telemetryIntegrity, censoring & verify_math invariants
    metrics = doc.get("metrics")
    if not isinstance(metrics, dict) or not metrics:
        errors.append(f"{rel_path}: metrics must be a non-empty object")
    else:
        uses_tdigest = False
        for mname, mval in metrics.items():
            if not isinstance(mval, dict):
                continue
            qm = mval.get("quantileMethod")
            if qm not in ("exact-hf7", "nearest-rank", "kql-tdigest"):
                errors.append(f"{rel_path}: metrics.{mname}.quantileMethod {qm!r} invalid")
            if qm == "kql-tdigest":
                uses_tdigest = True
            nval = mval.get("n")
            if qm in ("exact-hf7", "nearest-rank") and (not isinstance(nval, int) or isinstance(nval, bool) or nval < 1):
                errors.append(f"{rel_path}: metrics.{mname} ({qm}) requires integer n >= 1")
            cens = mval.get("censoredCount")
            clb = mval.get("censoredLowerBound")
            if cens is not None and (not isinstance(cens, int) or isinstance(cens, bool) or cens < 0):
                errors.append(f"{rel_path}: metrics.{mname}.censoredCount must be integer >= 0")
            if clb is not None:
                if not isinstance(clb, (int, float)) or isinstance(clb, bool):
                    errors.append(f"{rel_path}: metrics.{mname}.censoredLowerBound must be numeric")
                elif not isinstance(cens, int) or cens <= 0:
                    errors.append(f"{rel_path}: metrics.{mname}.censoredLowerBound requires censoredCount > 0")
            if isinstance(cens, int) and cens > 0 and clb is None and mval.get("stepTimeoutSec") is None:
                errors.append(f"{rel_path}: metrics.{mname} with censoredCount > 0 requires censoredLowerBound or stepTimeoutSec")
            if verify_math_mod:
                unit = (
                    "ms" if mname.endswith("Ms")
                    else "percent" if mname.endswith("Pct")
                    else "mib" if mname.endswith("MiB")
                    else None
                )
                for inv_err in verify_math_mod.check_distribution_invariants(mval, unit=unit, raw=False):
                    errors.append(f"{rel_path}: metrics.{mname}: {inv_err}")
            if exp and exp.get("maturity") in ("replicated", "field-validated"):
                if not isinstance(nval, int) or isinstance(nval, bool):
                    errors.append(f"{rel_path}: metrics.{mname}: replicated evidence requires integer n")
                has_disp = any(k in mval for k in ("stddev", "iqr", "ci95")) or ("p25" in mval and "p75" in mval)
                if not has_disp:
                    errors.append(f"{rel_path}: metrics.{mname}: replicated evidence requires dispersion")

        if uses_tdigest:
            ti = doc.get("telemetryIntegrity")
            if not isinstance(ti, dict) or any(not isinstance(ti.get(k), bool) for k in INTEGRITY_KEYS) or set(ti.keys()) != set(INTEGRITY_KEYS):
                errors.append(f"{rel_path}: kql-tdigest requires telemetryIntegrity with boolean keys {list(INTEGRITY_KEYS)}")

        if "stepSuccessRatePct" in metrics and "stepTimeoutRatePct" in metrics and verify_math_mod:
            sr = metrics["stepSuccessRatePct"]
            tr = metrics["stepTimeoutRatePct"]
            if isinstance(sr, (int, float)) and isinstance(tr, (int, float)) and abs(tr - (100.0 - sr)) > verify_math_mod.unit_tolerance("percent"):
                errors.append(f"{rel_path}: stepTimeoutRatePct must equal 100 - stepSuccessRatePct")

    # Verdict & predicate checks
    verdict = doc.get("verdict")
    if not isinstance(verdict, dict):
        errors.append(f"{rel_path}: verdict must be an object")
    else:
        claims = verdict.get("claims")
        if not isinstance(claims, list) or not claims:
            errors.append(f"{rel_path}: verdict.claims must be a non-empty list")
        else:
            for item in claims:
                if not isinstance(item, dict):
                    errors.append(f"{rel_path}: verdict.claims item must be an object")
                    continue
                c = str(item.get("claim") or "")
                v = item.get("verdict")
                if v not in ("agrees", "disagrees", "extends", "not-yet-tested", "insufficient"):
                    errors.append(f"{rel_path}: verdict claim {c!r} has invalid verdict {v!r}")
                if known_claims and c not in known_claims:
                    errors.append(f"{rel_path}: verdict claim {c!r} does not exist")
                if c.startswith("gap:") and v in ("agrees", "disagrees"):
                    errors.append(f"{rel_path}: gap claim {c!r} cannot have verdict {v!r}")
                obs = item.get("observation")
                if obs and known_obs and obs not in known_obs:
                    errors.append(f"{rel_path}: verdict observation {obs!r} does not exist")
        if verify_math_mod and predicates and isinstance(prof, dict):
            want_gate = verify_math_mod.compute_experience_gate(doc, predicates)
            if verdict.get("experienceGate") != want_gate:
                errors.append(f"{rel_path}: verdict.experienceGate {verdict.get('experienceGate')!r} != computed {want_gate!r}")
            pid = prof.get("id")
            run_preds_by_claim: dict[str, list[dict[str, Any]]] = {}
            for pr in predicates:
                if pr.get("scope") == "run":
                    run_preds_by_claim.setdefault(pr["claimRef"], []).append(pr)
            for item in claims or []:
                if not isinstance(item, dict):
                    continue
                c = item.get("claim")
                v = item.get("verdict")
                if v == "extends" or not c:
                    continue
                matching = [pr for pr in run_preds_by_claim.get(c, []) if not pr.get("profiles") or pid in pr["profiles"]]
                if matching:
                    want_v = verify_math_mod.aggregate_predicates(
                        [verify_math_mod.evaluate_run_predicate(pr, doc) for pr in matching],
                        "all",
                    )
                    if v != want_v:
                        errors.append(f"{rel_path}: claim {c!r} verdict {v!r} != computed {want_v!r}")

    return errors


def _git_run(root: Path, *args: str, binary: bool = False) -> tuple[int, bytes | str]:
    try:
        proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)
    except OSError:
        return 127, b"" if binary else ""
    out = proc.stdout if binary else proc.stdout.decode("utf-8", errors="replace")
    return proc.returncode, out


def _discover_git_changed_paths(root: Path) -> list[str]:
    rc, out = _git_run(root, "status", "--porcelain")
    if rc != 0 or not isinstance(out, str):
        return []
    paths = []
    for line in out.splitlines():
        if not line.strip():
            continue
        rel = line[3:].strip().strip('"')
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip('"')
        paths.append(rel)
    return paths


def _compute_readiness_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    run_refs = set()
    batches = set()
    raw_hashes = set()
    clean_lc = 0
    baseline_ids = set()
    paired_treatments = 0
    for rec in records:
        exp = rec.get("experiment") or {}
        if exp.get("runRecordRef"):
            run_refs.add(exp["runRecordRef"])
        if exp.get("batchId"):
            batches.add(exp["batchId"])
        if exp.get("rawArtifactSha256"):
            raw_hashes.add(exp["rawArtifactSha256"])
        att = exp.get("lifecycleAttestation")
        if isinstance(att, dict) and all(att.get(k) is True for k in LIFECYCLE_KEYS):
            clean_lc += 1
        if exp.get("role") == "baseline" and rec.get("id"):
            baseline_ids.add(rec["id"])
        if exp.get("role") == "treatment" and exp.get("pairedBaselineId"):
            paired_treatments += 1
    return {
        "reportOnly": True,
        "totalC25Records": len(records),
        "distinctRunRecordRefs": len(run_refs),
        "distinctBatchIds": len(batches),
        "uniqueRawArtifactSha256": len(raw_hashes),
        "cleanLifecycleAttestationCount": clean_lc,
        "pairedTreatmentCount": paired_treatments,
        "adr0059Floors": {
            "replicatedGroupFloor": "N >= 5 distinct runRecordRefs, >= 3 distinct batchIds, unique rawArtifactSha256, clean lifecycleAttestation",
            "defaultPairedFloorN": 7,
            "holmM3TieResilientFloorN": 8,
            "zeroTieBudgetFloorN": 6,
            "meetsReplicatedGroupFloor": len(run_refs) >= 5 and len(batches) >= 3 and len(raw_hashes) == len(records) and clean_lc == len(records),
            "meetsBudgetPairedFloor6": paired_treatments >= 6,
            "meetsDefaultPairedFloor7": paired_treatments >= 7,
            "meetsTieResilientPairedFloor8": paired_treatments >= 8,
        },
    }


def _passive_lifecycle_line(artifact_doc: dict[str, Any] | None, staged_c25_docs: list[dict[str, Any]]) -> str:
    target = None
    if staged_c25_docs:
        target = staged_c25_docs[0]
    elif isinstance(artifact_doc, dict) and isinstance(artifact_doc.get("experiment"), dict):
        target = artifact_doc
    if target is None:
        return "lifecycleAttestation: n/a (non-C25 finding)"
    att = (target.get("experiment") or {}).get("lifecycleAttestation")
    if not isinstance(att, dict):
        return "lifecycleAttestation: MISSING"
    parts = [f"{k}={att.get(k)}" for k in LIFECYCLE_KEYS]
    all_ok = all(att.get(k) is True for k in LIFECYCLE_KEYS)
    return f"lifecycleAttestation: {'CLEAN' if all_ok else 'INCOMPLETE'} ({', '.join(parts)})"


def _format_capture_preview(result: dict[str, Any]) -> str:
    rd = result["adr0059Readiness"]
    fl = rd["adr0059Floors"]
    lines = [
        "=== evidence-learn Capture Preview (offline $0) ===",
        f"Input kind       : {result['inputKind']}",
        f"Artifact SHA-256 : {result.get('artifactSha256') or 'none'}",
        f"Staged targets   : {', '.join(result['stagedPaths']) or 'none'}",
        f"Total bytes      : {result['totalStagedBytes']} / {MAX_TOTAL_BYTES}",
        f"Dedup status     : {result['dedupStatus']}",
        f"Leak/smuggle scan: {result['leakStatus']}",
        f"Lifecycle        : {result['lifecycleSummary']}",
        (
            "ADR 0059 (report): "
            f"records={rd['totalC25Records']}, runRefs={rd['distinctRunRecordRefs']}, "
            f"batches={rd['distinctBatchIds']}, pairs={rd['pairedTreatmentCount']} "
            f"[floors: N=6 budget ({'yes' if fl['meetsBudgetPairedFloor6'] else 'no'}), "
            f"N=7 default ({'yes' if fl['meetsDefaultPairedFloor7'] else 'no'}), "
            f"N=8 Holm m<=3 ({'yes' if fl['meetsTieResilientPairedFloor8'] else 'no'})]"
        ),
        f"previewSha256    : {result['previewSha256']}",
        f"Apply status     : {result['applyStatus']}",
        (
            "Post-write checks: scripts/build_index.py, scripts/build_benchmarks.py, "
            "scripts/check_evidence.py, scripts/check_all.py, scripts/audit_hygiene.py, "
            "scripts/bundle/build_bundle.py --check, tools/verify_math.py --corpus benchmarks/corpus.json --evidence evidence/, tools/diff_bundle.py --history"
        ),
    ]
    if result["errors"]:
        lines.append(f"Errors ({len(result['errors'])}):")
        for e in result["errors"][:10]:
            lines.append(f"  - {e}")
    return strip_ansi("\n".join(lines))


def _is_interactive_tty(stdin_is_tty: bool | None = None) -> bool:
    if stdin_is_tty is not None:
        return bool(stdin_is_tty)
    if not sys.stdin or not sys.stdin.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            import msvcrt

            handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            mode = ctypes.c_uint()
            return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)) != 0)
        except (OSError, ValueError, AttributeError):
            return False
    return True


def run_preflight(
    *,
    root: Path | None = None,
    base: str = "origin/main",
    input_kind: str | None = None,
    artifact: Path | None = None,
    stage: list[str] | None = None,
    handoff_dir: Path | None = None,
    pr_title: str | None = None,
    pr_body: str | None = None,
    branch: str | None = None,
    commit_msg: str | None = None,
    re_read_attested: bool = False,
    confirm_sha256: str | None = None,
    apply: bool = False,
    stdin_is_tty: bool | None = None,
    yaml_cmd: list[str] | None = None,
) -> tuple[dict[str, Any], int]:
    """Execute deterministic evidence-learn preflight and return (verdict_dict, exit_code)."""
    root_path = (root or REPO_ROOT).resolve()
    errors: list[str] = []

    public_ids = _load_allowlist_file(root_path / "tests" / "public-ids.txt")
    if not public_ids and (REPO_ROOT / "tests" / "public-ids.txt").is_file() and root_path == REPO_ROOT:
        public_ids = _load_allowlist_file(REPO_ROOT / "tests" / "public-ids.txt")
    public_ipv4 = _load_allowlist_file(root_path / "tests" / "public-ipv4.txt")
    banned_terms, claim_terms, wording_errs = _load_wording_rules(root_path)
    errors.extend(wording_errs)

    # 1. Normalize staged target paths and check write-set allowlist
    raw_stage = list(stage or [])
    if not raw_stage:
        raw_stage = _discover_git_changed_paths(root_path)

    staged_items: list[tuple[str, str]] = []
    seen_norm: set[str] = set()
    for raw_p in raw_stage:
        norm_p, perr = normalize_rel_path(raw_p, root_path)
        if perr:
            errors.append(perr)
            continue
        assert norm_p is not None
        if norm_p in seen_norm:
            continue
        seen_norm.add(norm_p)
        cat = classify_target_path(norm_p)
        if cat == "forbidden":
            errors.append(f"write-set hard-fail: {norm_p!r} is forbidden or outside allowed learn paths")
            continue
        staged_items.append((norm_p, cat))

    # Validate --handoff-dir if supplied
    handoff_dir_files: list[tuple[str, Path]] = []
    if handoff_dir is not None:
        h_raw = handoff_dir if handoff_dir.is_absolute() else (root_path / handoff_dir)
        expected_handoff_root = (root_path / "handoff").resolve()
        if _has_reparse_or_symlink(h_raw, stop_at=root_path):
            errors.append("handoff-dir cannot contain symlinks or reparse points")
        else:
            try:
                h_res = h_raw.resolve()
                if not h_res.is_relative_to(expected_handoff_root):
                    errors.append("handoff-dir must resolve under repo/handoff/")
                elif h_res.exists():
                    if not h_res.is_dir():
                        errors.append("handoff-dir must be a directory")
                    else:
                        for fp in sorted(h_res.iterdir()):
                            if fp.is_file():
                                rel_h = fp.relative_to(root_path).as_posix()
                                if classify_target_path(rel_h) != "handoff":
                                    errors.append(f"handoff-dir contains non-handoff file: {rel_h}")
                                else:
                                    handoff_dir_files.append((rel_h, fp))
            except OSError:
                errors.append("invalid handoff-dir path")

    # Infer input_kind if omitted
    has_evidence_staged = any(cat == "evidence" for _, cat in staged_items)
    if input_kind is None:
        if has_evidence_staged or artifact is not None:
            input_kind = "c25-artifact"
        else:
            input_kind = "lab-finding"

    if not staged_items and artifact is None and not pr_title and not pr_body and not handoff_dir_files:
        errors.append("no staged paths or artifact supplied")

    # 2. Validate --artifact & independently recompute rawArtifactSha256
    artifact_sha256: str | None = None
    artifact_doc: dict[str, Any] | None = None
    if (input_kind in ("c25-artifact", "euc-v2") or has_evidence_staged) and artifact is None:
        errors.append(f"--artifact is required for input kind {input_kind!r} or staged evidence/")
    if artifact is not None:
        art_path = artifact if artifact.is_absolute() else (root_path / artifact)
        art_stop = root_path if art_path.is_relative_to(root_path) else (Path(art_path.anchor) if art_path.anchor else None)
        art_bytes, art_err = read_bytes_nofollow(art_path, root=art_stop)
        if art_err:
            errors.append(f"artifact error: {art_err}")
        elif art_bytes is not None:
            if b"\x00" in art_bytes:
                errors.append("artifact rejected: contains NUL bytes (binary blob)")
            else:
                try:
                    art_text = art_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    errors.append("artifact rejected: invalid UTF-8")
                    art_text = ""
                if art_text:
                    artifact_sha256 = hashlib.sha256(art_bytes).hexdigest()
                    try:
                        parsed_art = json.loads(art_text)
                    except json.JSONDecodeError as exc:
                        errors.append(f"artifact is not valid JSON ({exc.msg})")
                        parsed_art = None
                    art_leaks = scan_content(
                        art_text,
                        mode="bundled_json",
                        public_ids=public_ids,
                        public_ipv4=public_ipv4,
                        banned_terms=banned_terms,
                        claim_terms=claim_terms,
                        is_json=True,
                    )
                    if "disallowed_domain" in art_leaks and (
                        input_kind == "euc-v2"
                        or (isinstance(parsed_art, dict) and parsed_art.get("schema") == "euc-benchmark-run/v2")
                    ) and isinstance(parsed_art, dict):
                        # Permit $schema domain on euc-v2 while still rejecting any domain in payload fields
                        scrubbed_art = {k: v for k, v in parsed_art.items() if k != "$schema"}
                        recheck = scan_content(
                            json.dumps(scrubbed_art, ensure_ascii=False),
                            mode="bundled_json",
                            public_ids=public_ids,
                            public_ipv4=public_ipv4,
                            banned_terms=banned_terms,
                            claim_terms=claim_terms,
                            is_json=True,
                        )
                        art_leaks = [lk for lk in art_leaks if lk != "disallowed_domain"]
                        if "disallowed_domain" in recheck and "disallowed_domain" not in art_leaks:
                            art_leaks.append("disallowed_domain")
                    for lk in art_leaks:
                        errors.append(f"artifact leak/smuggling check failed ({lk})")
                    if isinstance(parsed_art, dict):
                        artifact_doc = parsed_art
                        art_platforms = _extract_platforms(parsed_art)
                        if input_kind == "euc-v2" or parsed_art.get("schema") == "euc-benchmark-run/v2":
                            if not art_platforms or any(str(p) != "avd" for p in art_platforms):
                                errors.append("euc-v2 artifact blocked: requires explicit platform == 'avd'")
                        else:
                            for pval in art_platforms:
                                if str(pval).lower() != "avd":
                                    errors.append(f"artifact blocked: non-AVD platform {pval!r}")
                        art_src = parsed_art.get("source")
                        if art_src in ("estate", "fixture"):
                            errors.append(f"artifact blocked: source {art_src!r} is quarantined/forbidden")
                    elif parsed_art is not None:
                        errors.append("artifact JSON root must be an object")

    # 3. Read all staged files safely (no-follow, size cap, UTF-8, NUL check)
    staged_bytes_map: dict[str, bytes] = {}
    staged_texts_map: dict[str, str] = {}
    total_staged_bytes = 0
    for norm_p, cat in staged_items:
        fpath = root_path / norm_p
        raw_b, rerr = read_bytes_nofollow(fpath, root=root_path)
        if rerr:
            errors.append(f"{norm_p}: {rerr}")
            continue
        assert raw_b is not None
        total_staged_bytes += len(raw_b)
        if b"\x00" in raw_b:
            errors.append(f"{norm_p}: binary/NUL byte rejected")
            continue
        try:
            text = raw_b.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{norm_p}: invalid UTF-8 rejected")
            continue
        staged_bytes_map[norm_p] = raw_b
        staged_texts_map[norm_p] = text

    # Read handoff-dir files too
    for rel_h, fp in handoff_dir_files:
        if rel_h in staged_bytes_map:
            continue
        raw_b, rerr = read_bytes_nofollow(fp, root=root_path)
        if rerr:
            errors.append(f"{rel_h}: {rerr}")
            continue
        assert raw_b is not None
        total_staged_bytes += len(raw_b)
        if b"\x00" in raw_b:
            errors.append(f"{rel_h}: binary/NUL byte rejected")
            continue
        try:
            text = raw_b.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{rel_h}: invalid UTF-8 rejected")
            continue
        staged_bytes_map[rel_h] = raw_b
        staged_texts_map[rel_h] = text
        if (rel_h, "handoff") not in staged_items:
            staged_items.append((rel_h, "handoff"))

    if total_staged_bytes > MAX_TOTAL_BYTES:
        errors.append(f"total staged payload ({total_staged_bytes} B) exceeds {MAX_TOTAL_BYTES} B cap")

    # 4. Check regenerated-only outputs (never hand-edited)
    reg_paths = [p for p, c in staged_items if c == "regenerated"]
    if reg_paths:
        if any(p in ("index.json", "map.json") for p in reg_paths):
            bi = root_path / "scripts" / "build_index.py"
            if not bi.is_file():
                errors.append("regenerated output index.json/map.json staged without scripts/build_index.py")
            else:
                r = subprocess.run([sys.executable, str(bi), "--check"], cwd=root_path, capture_output=True, text=True, check=False)
                if r.returncode != 0:
                    errors.append("index.json/map.json out of sync with scripts/build_index.py --check (hand edits forbidden)")
        if "benchmarks/corpus.json" in reg_paths:
            bb = root_path / "scripts" / "build_benchmarks.py"
            if not bb.is_file():
                errors.append("regenerated output benchmarks/corpus.json staged without scripts/build_benchmarks.py")
            else:
                r = subprocess.run([sys.executable, str(bb), "--check"], cwd=root_path, capture_output=True, text=True, check=False)
                if r.returncode != 0:
                    errors.append("benchmarks/corpus.json out of sync with scripts/build_benchmarks.py --check (hand edits forbidden)")

    # 5. Subprocess PyYAML parsing for references/*.yaml, staged YAML, and base references/*.yaml
    yaml_items: list[tuple[str, str]] = []
    ref_disk_keys: dict[str, str] = {}
    ref_dir = root_path / "references"
    if ref_dir.is_dir():
        for rp in sorted(ref_dir.glob("*.yaml")):
            rel_rp = rp.relative_to(root_path).as_posix()
            if rel_rp in staged_texts_map:
                continue
            yaml_items.append((f"disk:{rel_rp}", rp.read_text(encoding="utf-8", errors="replace")))
            ref_disk_keys[rel_rp] = f"disk:{rel_rp}"

    staged_yaml_paths = [p for p, c in staged_items if c in ("observation", "reference") and p in staged_texts_map]
    for yp in staged_yaml_paths:
        yaml_items.append((f"staged:{yp}", staged_texts_map[yp]))

    base_ref_texts: dict[str, str] = {}
    for yp, cat in staged_items:
        if cat == "reference" and yp in staged_texts_map:
            rc_b, out_b = _git_run(root_path, "show", f"{base}:{yp}")
            if rc_b == 0 and isinstance(out_b, str):
                base_ref_texts[yp] = out_b
                yaml_items.append((f"base:{yp}", out_b))

    # Parse benchmarks/profiles.yaml via YAML probe too if present
    profiles_path = root_path / "benchmarks" / "profiles.yaml"
    if profiles_path.is_file():
        yaml_items.append(("profiles", profiles_path.read_text(encoding="utf-8", errors="replace")))

    yaml_results: dict[str, Any] = {}
    if yaml_items:
        parsed_yaml, y_err = _probe_yaml_batch(yaml_items, yaml_cmd=yaml_cmd)
        if y_err:
            errors.append(y_err)
        elif parsed_yaml is not None:
            yaml_results = parsed_yaml

    # Build known references, claims, gaps, observations, profiles
    known_claims: set[str] = set()
    ref_claim_meta: dict[str, dict[str, Any]] = {}
    ref_has_active_pub_or_prior: dict[str, bool] = {}

    def _register_ref(doc: Any) -> None:
        if not isinstance(doc, dict):
            return
        rid = doc.get("id")
        if not rid:
            return
        ref_deprecated = bool(doc.get("deprecated"))
        known_claims.add(f"ref:{rid}")
        has_pub = False
        for cl in doc.get("claims") or []:
            if not isinstance(cl, dict) or not cl.get("id"):
                continue
            cid = str(cl["id"])
            full = f"ref:{rid}#{cid}"
            known_claims.add(full)
            c_dep = ref_deprecated or bool(cl.get("deprecated"))
            kind = str(cl.get("kind") or "")
            ref_claim_meta[full] = {"kind": kind, "deprecated": c_dep}
            if not c_dep and kind in ("published", "prior"):
                has_pub = True
        ref_has_active_pub_or_prior[f"ref:{rid}"] = has_pub

    for key in ref_disk_keys.values():
        res = yaml_results.get(key)
        if res and res.get("ok"):
            _register_ref(res.get("data"))
    for yp, cat in staged_items:
        if cat == "reference":
            res = yaml_results.get(f"staged:{yp}")
            if res and res.get("ok"):
                _register_ref(res.get("data"))

    known_gaps: set[str] = set()
    gaps_dir = root_path / "gaps"
    if gaps_dir.is_dir():
        for gp in sorted(gaps_dir.glob("*.md")):
            if gp.stem != "README":
                known_gaps.add(f"gap:{gp.stem}")
    for yp, cat in staged_items:
        if cat == "gap":
            known_gaps.add(f"gap:{Path(yp).stem}")
    all_known_claims = known_claims | known_gaps

    known_obs: set[str] = set()
    obs_dir = root_path / "observations"
    if obs_dir.is_dir():
        for op in sorted(obs_dir.glob("*.yaml")):
            known_obs.add(f"obs:{op.stem}")
    for yp, cat in staged_items:
        if cat == "observation":
            known_obs.add(f"obs:{Path(yp).stem}")

    known_profiles: set[str] = set()
    prof_res = yaml_results.get("profiles")
    if prof_res and prof_res.get("ok") and isinstance(prof_res.get("data"), dict):
        known_profiles = {str(p["id"]) for p in (prof_res["data"].get("profiles") or []) if isinstance(p, dict) and p.get("id")}

    # 6. Leak / smuggling / wording / declaration checks on staged files and metadata
    leak_hits: list[str] = []
    for norm_p, cat in staged_items:
        if norm_p not in staged_texts_map:
            continue
        text = staged_texts_map[norm_p]
        if cat == "evidence":
            scan_mode = "bundled_json"
            is_json = True
            allow_dep = False
        elif cat == "gap":
            scan_mode = "bundled_gap"
            is_json = False
            allow_dep = True
        elif cat in ("observation", "reference"):
            scan_mode = "repo_yaml"
            is_json = False
            allow_dep = False
        elif cat == "handoff":
            scan_mode = "handoff"
            is_json = norm_p.endswith(".json")
            allow_dep = False
        else:
            continue
        hits = scan_content(
            text,
            mode=scan_mode,
            public_ids=public_ids,
            public_ipv4=public_ipv4,
            banned_terms=banned_terms,
            claim_terms=claim_terms,
            is_json=is_json,
            allow_gap_deprecation_comment=allow_dep,
        )
        for h in hits:
            leak_hits.append(f"{norm_p}: {h}")
            errors.append(f"{norm_p}: leak/smuggling check failed ({h})")

        # Filename leak check
        fn_hits = scan_content(
            norm_p,
            mode="non_bundled",
            public_ids=public_ids,
            public_ipv4=public_ipv4,
            banned_terms=banned_terms,
            claim_terms=claim_terms,
        )
        for h in fn_hits:
            leak_hits.append(f"{norm_p} (filename): {h}")
            errors.append(f"{norm_p}: filename failed leak/smuggling check ({h})")

    for meta_label, meta_val in (("branch", branch), ("commit_msg", commit_msg), ("pr_title", pr_title), ("pr_body", pr_body)):
        if not meta_val:
            continue
        mhits = scan_content(
            meta_val,
            mode="non_bundled",
            public_ids=public_ids,
            public_ipv4=public_ipv4,
            banned_terms=banned_terms,
            claim_terms=claim_terms,
        )
        for h in mhits:
            leak_hits.append(f"{meta_label}: {h}")
            errors.append(f"{meta_label}: leak/smuggling check failed ({h})")
        if meta_label in ("pr_title", "pr_body") and check_declaration_injection(meta_val):
            errors.append(f"{meta_label}: release declaration token (BREAKING:/NOT-BREAKING:) is forbidden")

    # 7. Per-category semantic validation & dedup
    verify_math_mod = _load_verify_math(root_path)
    pred_path = root_path / "predicates.json"
    predicates = verify_math_mod.load_predicates(pred_path) if (verify_math_mod and pred_path.is_file()) else []
    expected_pred_sha = verify_math_mod.predicates_file_sha256(pred_path) if (verify_math_mod and pred_path.is_file()) else None
    schema_path = root_path / "contracts" / "schemas" / "benchmark-result.schema.json"
    if not schema_path.is_file():
        schema_path = REPO_ROOT / "contracts" / "schemas" / "benchmark-result.schema.json"
    c25_schema = json.loads(schema_path.read_text(encoding="utf-8")) if schema_path.is_file() else None

    staged_c25_docs: list[dict[str, Any]] = []
    staged_ev_parsed: dict[str, dict[str, Any]] = {}
    for norm_p, cat in staged_items:
        if norm_p not in staged_texts_map:
            continue
        text = staged_texts_map[norm_p]

        if cat == "evidence":
            try:
                doc = json.loads(text)
            except json.JSONDecodeError as exc:
                errors.append(f"{norm_p}: invalid JSON ({exc.msg})")
                continue
            staged_ev_parsed[norm_p] = doc
            if isinstance(doc, dict) and doc.get("schema") == "avd-benchmark-result/v2":
                staged_c25_docs.append(doc)
            errors.extend(
                _validate_c25_record(
                    doc,
                    norm_p,
                    root=root_path,
                    artifact_sha256=artifact_sha256,
                    schema_doc=c25_schema,
                    known_claims=all_known_claims,
                    known_obs=known_obs,
                    known_profiles=known_profiles,
                    predicates=predicates,
                    expected_pred_sha=expected_pred_sha,
                    verify_math_mod=verify_math_mod,
                )
            )

        elif cat == "observation":
            res = yaml_results.get(f"staged:{norm_p}")
            if not res or not res.get("ok") or not isinstance(res.get("data"), dict):
                err_detail = (res or {}).get("error", "not a YAML mapping")
                errors.append(f"{norm_p}: invalid YAML observation ({err_detail})")
                continue
            obs = res["data"]
            stem = Path(norm_p).stem
            if obs.get("id") != stem:
                errors.append(f"{norm_p}: observation id {obs.get('id')!r} must match file stem {stem!r}")
            claim = str(obs.get("claim") or "")
            if not claim or claim not in all_known_claims:
                errors.append(f"{norm_p}: observation claim {claim!r} does not exist in references/ or gaps/")
            verdict = obs.get("verdict")
            if verdict not in ("agrees", "disagrees", "extends", "not-yet-tested"):
                errors.append(f"{norm_p}: invalid verdict {verdict!r}")
            if claim.startswith("gap:") and verdict in ("agrees", "disagrees"):
                errors.append(f"{norm_p}: cannot assert {verdict!r} against a gap claim ({claim!r})")
            observed = str(obs.get("observed") or "").strip()
            if not observed:
                errors.append(f"{norm_p}: observation requires a non-empty falsifiable 'observed' note")
            ekind = obs.get("evidenceKind")
            rep = obs.get("replication")
            if ekind not in ("design", "operational", "measured", "none"):
                errors.append(f"{norm_p}: invalid evidenceKind {ekind!r}")
            if rep not in ("none", "single", "replicated", "multi-estate"):
                errors.append(f"{norm_p}: invalid replication {rep!r}")
            if verdict == "not-yet-tested":
                if ekind != "none" or rep != "none":
                    errors.append(f"{norm_p}: not-yet-tested must have evidenceKind='none' and replication='none'")
            else:
                if ekind == "none":
                    errors.append(f"{norm_p}: non-not-yet-tested observation cannot have evidenceKind='none'")
                if ekind == "design" and rep != "none":
                    errors.append(f"{norm_p}: evidenceKind='design' must have replication='none'")
                if ekind in ("operational", "measured") and rep == "none":
                    errors.append(f"{norm_p}: evidenceKind={ekind!r} requires replication != 'none'")
                if not obs.get("evidence"):
                    errors.append(f"{norm_p}: evidenceKind={ekind!r} requires non-empty evidence list")
            if ekind == "measured":
                ev_urls = obs.get("evidence") or []
                if not isinstance(ev_urls, list) or not ev_urls:
                    errors.append(f"{norm_p}: evidenceKind='measured' requires evidence URLs pinned to default-branch commit SHA")
                else:
                    for raw_u in ev_urls:
                        m = RE_MEASURED_URL.fullmatch(str(raw_u))
                        if not m:
                            errors.append(
                                f"{norm_p}: evidenceKind='measured' URL must match "
                                "https://github.com/avd-ops/avd-assess/blob/<40-hex>/evidence/....json"
                            )
                            continue
                        sha, ev_rel = m.group(1), m.group(2)
                        rc_anc, _ = _git_run(root_path, "merge-base", "--is-ancestor", sha, base)
                        if rc_anc != 0:
                            errors.append(f"{norm_p}: pinned commit {sha[:12]} is not an ancestor of {base} (two-PR rule)")
                            continue
                        rc_cat, blob_bytes = _git_run(root_path, "cat-file", "-p", f"{sha}:{ev_rel}", binary=True)
                        ev_disk = root_path / ev_rel
                        if rc_cat != 0 or not isinstance(blob_bytes, bytes) or not ev_disk.is_file():
                            errors.append(f"{norm_p}: pinned {ev_rel} at {sha[:12]} missing in git or working tree")
                        elif ev_disk.read_bytes() != blob_bytes:
                            errors.append(f"{norm_p}: in-repo {ev_rel} bytes differ from pinned commit {sha[:12]}")

        elif cat == "gap":
            lines = text.splitlines()
            if not any(ln.startswith("# Gap:") for ln in lines):
                errors.append(f"{norm_p}: gap file requires '# Gap:' heading")
            for marker in ("**Searched", "**Not found:**", "**What we write.**"):
                if marker not in text:
                    errors.append(f"{norm_p}: gap file missing required marker {marker!r}")
            if RE_GAP_DEP_TRIGGER.search(text):
                dep_m = RE_GAP_DEPRECATED.search(text)
                if not dep_m:
                    errors.append(f"{norm_p}: invalid deprecation marker syntax")
                else:
                    has_published_ref = False
                    for rm in RE_GAP_REF_CITE.finditer(text):
                        rid = rm.group(1)
                        cid = rm.group(2)
                        if cid:
                            meta = ref_claim_meta.get(f"ref:{rid}#{cid}")
                            if meta and not meta["deprecated"] and meta["kind"] in ("published", "prior"):
                                has_published_ref = True
                                break
                        elif ref_has_active_pub_or_prior.get(f"ref:{rid}"):
                            has_published_ref = True
                            break
                    if not has_published_ref:
                        errors.append(
                            f"{norm_p}: gap deprecation requires citing a non-deprecated published/prior ref: claim"
                        )

        elif cat == "reference":
            res = yaml_results.get(f"staged:{norm_p}")
            if not res or not res.get("ok") or not isinstance(res.get("data"), dict):
                err_detail = (res or {}).get("error", "not a YAML mapping")
                errors.append(f"{norm_p}: invalid YAML reference ({err_detail})")
                continue
            ref_doc = res["data"]
            stem = Path(norm_p).stem
            if ref_doc.get("id") != stem:
                errors.append(f"{norm_p}: reference id {ref_doc.get('id')!r} must match file stem {stem!r}")
            for req_k in ("title", "url", "pin", "read", "license", "areas", "claims"):
                if not ref_doc.get(req_k):
                    errors.append(f"{norm_p}: reference missing {req_k!r}")
            if ref_doc.get("pin") and not RE_PIN.search(str(ref_doc["pin"])):
                errors.append(f"{norm_p}: reference pin must use immutable commit/Learn/archive format")
            if norm_p in base_ref_texts:
                base_res = yaml_results.get(f"base:{norm_p}")
                base_doc = base_res.get("data") if (base_res and base_res.get("ok")) else {}
                pin_read_archive_changed = False
                if isinstance(base_doc, dict):
                    for fld in ("pin", "read", "archive"):
                        bv = str(base_doc.get(fld)) if base_doc.get(fld) is not None else None
                        cv = str(ref_doc.get(fld)) if ref_doc.get(fld) is not None else None
                        if bv != cv:
                            pin_read_archive_changed = True
                udiff = difflib.unified_diff(
                    base_ref_texts[norm_p].splitlines(),
                    text.splitlines(),
                    lineterm="",
                )
                for dln in udiff:
                    if dln.startswith(("+++", "---", "@@")):
                        continue
                    if RE_FORBIDDEN_REF_DIFF.match(dln):
                        pin_read_archive_changed = True
                        break
                if pin_read_archive_changed and not re_read_attested:
                    errors.append(f"{norm_p}: pin/read/archive diff requires --re-read-attested")

        elif cat == "handoff":
            if any(sink in text.lower() for sink in FORBIDDEN_HANDOFF_SINKS):
                errors.append(f"{norm_p}: forbidden handoff target sink (avd-second-brain/avd-ops/brain/knowledge)")
            if norm_p.endswith(".json"):
                try:
                    hdoc = json.loads(text)
                except json.JSONDecodeError as exc:
                    errors.append(f"{norm_p}: invalid handoff JSON ({exc.msg})")
                else:
                    if not isinstance(hdoc, dict):
                        errors.append(f"{norm_p}: handoff JSON must be an object")
                    else:
                        bad_keys = sorted(set(hdoc.keys()) - HANDOFF_ALLOWED_KEYS)
                        if bad_keys:
                            errors.append(f"{norm_p}: handoff JSON has non-allowlisted keys {bad_keys}")
                        tr = str(hdoc.get("targetRepo") or "")
                        if tr and tr not in ("avd-ops/avd-swarm", "avd-ops/avd-ops"):
                            errors.append(f"{norm_p}: handoff targetRepo {tr!r} not allowed")

    # 8. Recursive evidence/**/*.json + canonical-hash deduplication
    dedup_status = "ok"
    all_evidence_records: dict[Path, tuple[str, dict[str, Any]]] = {}
    ev_root = root_path / "evidence"
    if ev_root.is_dir():
        for ep in sorted(ev_root.rglob("*.json")):
            if ep.name == "schema.json":
                continue
            rel_ep = ep.relative_to(root_path).as_posix()
            try:
                ed = json.loads(ep.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"{rel_ep}: unreadable or invalid JSON ({type(exc).__name__})")
                continue
            if isinstance(ed, dict):
                all_evidence_records[ep.resolve()] = (rel_ep, ed)
    for norm_p, ed in staged_ev_parsed.items():
        if isinstance(ed, dict):
            all_evidence_records[(root_path / norm_p).resolve()] = (norm_p, ed)

    staged_resolved = {(root_path / p).resolve() for p in staged_ev_parsed}
    seen_refs: dict[str, str] = {}
    seen_raw_hashes: dict[str, str] = {}
    seen_paired: dict[str, str] = {}
    seen_canon: dict[str, str] = {}

    for rpath, (rel_ep, ed) in sorted(all_evidence_records.items(), key=lambda item: item[1][0]):
        is_staged = rpath in staged_resolved
        exp = ed.get("experiment") if isinstance(ed.get("experiment"), dict) else {}
        ref = exp.get("runRecordRef")
        rhash = exp.get("rawArtifactSha256")
        pbid = exp.get("pairedBaselineId")
        canon = _canonical_payload_sha256(ed) if ed.get("schema") == "avd-benchmark-result/v2" else None

        if ref:
            if ref in seen_refs and (is_staged or (root_path / seen_refs[ref]).resolve() in staged_resolved):
                errors.append(f"{rel_ep}: duplicate experiment.runRecordRef (conflicts with {seen_refs[ref]})")
                dedup_status = "duplicate_detected"
            else:
                seen_refs.setdefault(ref, rel_ep)
        if rhash:
            if rhash in seen_raw_hashes and (is_staged or (root_path / seen_raw_hashes[rhash]).resolve() in staged_resolved):
                errors.append(f"{rel_ep}: duplicate experiment.rawArtifactSha256 (conflicts with {seen_raw_hashes[rhash]})")
                dedup_status = "duplicate_detected"
            else:
                seen_raw_hashes.setdefault(rhash, rel_ep)
        if pbid:
            if pbid in seen_paired and (is_staged or (root_path / seen_paired[pbid]).resolve() in staged_resolved):
                errors.append(f"{rel_ep}: duplicate experiment.pairedBaselineId (conflicts with {seen_paired[pbid]})")
                dedup_status = "duplicate_detected"
            else:
                seen_paired.setdefault(pbid, rel_ep)
        if canon:
            if canon in seen_canon and (is_staged or (root_path / seen_canon[canon]).resolve() in staged_resolved):
                errors.append(f"{rel_ep}: duplicate canonical normalized payload (conflicts with {seen_canon[canon]})")
                dedup_status = "duplicate_detected"
            else:
                seen_canon.setdefault(canon, rel_ep)

    # 9. Invoke tools/verify_math.py when evidence/**/*.json is staged
    vm_tool = root_path / "tools" / "verify_math.py"
    corpus_file = root_path / "benchmarks" / "corpus.json"
    vectors_file = root_path / "tests" / "fixtures" / "math" / "golden-vectors.json"
    if staged_ev_parsed and vm_tool.is_file():
        if "benchmarks/corpus.json" in reg_paths and corpus_file.is_file() and ev_root.is_dir():
            vm_cmd = [
                sys.executable,
                str(vm_tool),
                "--corpus",
                str(corpus_file),
                "--evidence",
                str(ev_root),
            ]
            if pred_path.is_file():
                vm_cmd.extend(["--predicates", str(pred_path)])
            vm_proc = subprocess.run(vm_cmd, cwd=root_path, capture_output=True, text=True, check=False)
            if vm_proc.returncode not in (0, 2):
                errors.append(f"tools/verify_math.py --corpus failed with exit code {vm_proc.returncode}")
        elif vectors_file.is_file():
            vm_self = subprocess.run(
                [sys.executable, str(vm_tool), "--self-test", "--vectors", str(vectors_file)],
                cwd=root_path,
                capture_output=True,
                text=True,
                check=False,
            )
            if vm_self.returncode != 0:
                errors.append(f"tools/verify_math.py --self-test failed with exit code {vm_self.returncode}")

    # 10. Deterministic previewSha256 and --apply TTY + nonce gate
    h = hashlib.sha256()
    if artifact_sha256:
        h.update(f"artifact:{artifact_sha256}\n".encode())
    for norm_p in sorted(staged_bytes_map):
        b = staged_bytes_map[norm_p]
        h.update(f"file:{norm_p}:{len(b)}\n".encode())
        h.update(b)
        h.update(b"\n")
    preview_sha256 = h.hexdigest()

    is_tty = _is_interactive_tty(stdin_is_tty)
    if apply:
        if not is_tty:
            errors.append("--apply requires an interactive TTY")
        if not confirm_sha256 or confirm_sha256.lower() != preview_sha256:
            errors.append("--apply requires --confirm-sha256 matching previewSha256")
        apply_status = "authorized" if not errors else "rejected"
    else:
        apply_status = "preview_only"

    corpus_c25 = [
        ed
        for _, ed in sorted(all_evidence_records.values(), key=lambda x: x[0])
        if ed.get("schema") == "avd-benchmark-result/v2"
    ]
    readiness = _compute_readiness_summary(corpus_c25)
    lifecycle_line = _passive_lifecycle_line(artifact_doc, staged_c25_docs)

    exit_code = 1 if errors else 0
    result: dict[str, Any] = {
        "schema": "avd-assess-evidence-learn-preflight/v1",
        "ok": exit_code == 0,
        "inputKind": input_kind,
        "stagedPaths": [p for p, _ in staged_items],
        "totalStagedBytes": total_staged_bytes,
        "artifactSha256": artifact_sha256,
        "dedupStatus": dedup_status,
        "leakStatus": "clean" if not leak_hits else f"blocked ({len(leak_hits)} category hit(s))",
        "lifecycleSummary": lifecycle_line,
        "adr0059Readiness": readiness,
        "previewSha256": preview_sha256,
        "applyStatus": apply_status,
        "errors": errors,
    }
    return result, exit_code


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=REPO_ROOT, help="Repo root (default: parent of scripts/)")
    ap.add_argument("--base", default="origin/main", help="Git base ref (default: origin/main)")
    ap.add_argument("--input-kind", choices=("c25-artifact", "euc-v2", "lab-finding"))
    ap.add_argument("--artifact", type=Path, help="Candidate raw/C25 artifact file")
    ap.add_argument("--stage", nargs="*", default=[], help="Candidate repo-relative paths to stage/verify")
    ap.add_argument("--target", action="append", default=[], help="Single target path (repeatable)")
    ap.add_argument("--handoff-dir", type=Path, help="Optional local handoff stub dir under repo/handoff/")
    ap.add_argument("--pr-title", help="Draft PR title")
    ap.add_argument("--pr-title-file", type=Path, help="UTF-8 PR title file")
    ap.add_argument("--pr-body", help="Draft PR body")
    ap.add_argument("--pr-body-file", type=Path, help="UTF-8 PR body file")
    ap.add_argument("--branch", help="Target branch name")
    ap.add_argument("--commit-msg", help="Commit message")
    ap.add_argument("--re-read-attested", action="store_true", help="Human attestation for references/*.yaml pin/read/archive diffs")
    ap.add_argument("--confirm-sha256", help="64-hex nonce matching previewSha256")
    ap.add_argument("--apply", action="store_true", help="Authorize write/commit readiness when --confirm-sha256 matches AND TTY")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON verdict to stdout")
    args = ap.parse_args(argv)

    pr_title = args.pr_title
    if args.pr_title_file:
        pr_title = args.pr_title_file.read_text(encoding="utf-8", errors="replace")
    pr_body = args.pr_body
    if args.pr_body_file:
        pr_body = args.pr_body_file.read_text(encoding="utf-8", errors="replace")

    stage_list = list(args.stage or []) + list(args.target or [])
    result, code = run_preflight(
        root=args.root,
        base=args.base,
        input_kind=args.input_kind,
        artifact=args.artifact,
        stage=stage_list,
        handoff_dir=args.handoff_dir,
        pr_title=pr_title,
        pr_body=pr_body,
        branch=args.branch,
        commit_msg=args.commit_msg,
        re_read_attested=args.re_read_attested,
        confirm_sha256=args.confirm_sha256,
        apply=args.apply,
    )
    if args.as_json:
        print(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        print(_format_capture_preview(result))
    return code


if __name__ == "__main__":
    sys.exit(main())
