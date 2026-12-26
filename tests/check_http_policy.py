#!/usr/bin/env python3
"""Offline tests for centralized outbound HTTP/SSRF policy and Layer A PR pin verification.

All IPv4/IPv6 test literals are assembled dynamically so tests/check_method.py stays leak-clean.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import io
import json
import sys
import tempfile
import urllib.error
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import http_policy
import verify_pins_pr

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


def expect_policy_error(label, fn):
    try:
        fn()
    except http_policy.PolicyError:
        return
    errors.append(f"{label}: expected PolicyError")


def ipv4(*octets):
    return ".".join(str(o) for o in octets)


# 1. URL allowlist and traversal checks.
SHA = "a" * 40
for ok_url, classes in (
    ("https://learn.microsoft.com/en-us/azure/virtual-desktop/overview", ("learn",)),
    ("https://learn.microsoft.com/entra/identity/overview", ("learn",)),
    (f"https://github.com/Azure/review-checklists/blob/{SHA}/checklists/avd_checklist.en.json", ("github_pinned",)),
    (f"https://github.com/avd-ops/avd-assess/blob/{SHA}/README.md", ("github_pinned",)),
    ("https://api.github.com/repos/Azure/review-checklists", ("github_pins_aux",)),
    ("https://raw.githubusercontent.com/Azure/review-checklists/main/checklists/avd_checklist.en.json", ("github_pins_aux",)),
    ("https://archive.org/wayback/available?url=https%3A%2F%2Flearn.microsoft.com%2Fazure%2Fvirtual-desktop%2Foverview", ("archive",)),
    ("https://web.archive.org/web/20250618150305/https://eucscore.com/freeware/index.html", ("archive",)),
):
    try:
        http_policy.validate_url(ok_url, allowed_classes=classes)
    except http_policy.PolicyError as e:
        errors.append(f"valid URL refused ({ok_url}): {e}")

for bad_url, classes in (
    ("http://learn.microsoft.com/azure/virtual-desktop/overview", ("learn",)),
    ("file:///etc/passwd", ("learn", "github_pinned")),
    ("https://user:pass" + "@" + "learn.microsoft.com/azure/virtual-desktop/overview", ("learn",)),
    ("https://learn.microsoft.com:8443/azure/virtual-desktop/overview", ("learn",)),
    ("https://learn.microsoft.com/en-us/answers/questions/12345/test", ("learn",)),
    ("https://learn.microsoft.com/en-us/users/someone", ("learn",)),
    ("https://learn.microsoft.com/azure/../answers/questions/1", ("learn",)),
    ("https://learn.microsoft.com/azure/%2e%2e/answers/questions/1", ("learn",)),
    ("https://learn.microsoft.com/azure/virtual-desktop%2foverview", ("learn",)),
    ("https://learn.microsoft.com/azure\\virtual-desktop", ("learn",)),
    (f"https://github.com/evil-org/evil-repo/blob/{SHA}/README.md", ("github_pinned",)),
    ("https://github.com/Azure/review-checklists/blob/main/README.md", ("github_pinned",)),
    ("https://api.github.com/repos/Azure/review-checklists/contents/README.md", ("github_pins_aux",)),
    (f"https://{ipv4(169, 254, 169, 254)}/latest/meta-data/", ("learn", "github_pinned", "archive")),
    ("https://archive.org/wayback/available?url=https%3A%2F%2Fevil.example%2Fx", ("archive",)),
    ("https://web.archive.org/web/20250618150305/https://eucscore.com/freeware/index.html", ("learn", "github_pinned")),
    ("https://web.archive.org/web/notatimestamp/https://eucscore.com/freeware/index.html", ("archive",)),
):
    expect_policy_error(f"bad URL {bad_url}", lambda u=bad_url, c=classes: http_policy.validate_url(u, allowed_classes=c))

# 2. Corpus round-trip: every existing reference passes policy validation.
ref_count = 0
for path in sorted((ROOT / "references").glob("*.yaml")):
    ref = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    ref_count += 1
    url = str(ref.get("url", ""))
    pin = str(ref.get("pin", ""))
    if pin.startswith("Learn "):
        try:
            http_policy.validate_url(url, allowed_classes=("learn",))
        except http_policy.PolicyError as e:
            errors.append(f"corpus ref {path.stem} Learn URL refused: {e}")
    elif pin.startswith("https://github.com/"):
        try:
            http_policy.validate_url(pin, allowed_classes=("github_pinned",))
        except http_policy.PolicyError as e:
            errors.append(f"corpus ref {path.stem} GitHub pin refused: {e}")
    elif pin.startswith("https://web.archive.org/"):
        try:
            http_policy.validate_url(pin, allowed_classes=("archive",))
        except http_policy.PolicyError as e:
            errors.append(f"corpus ref {path.stem} Wayback pin refused: {e}")

# 3. DNS/IP SSRF checks (dynamic IP strings).
public_ip = ipv4(93, 184, 216, 34)
try:
    http_policy.validate_ip_address(public_ip)
except http_policy.PolicyError as e:
    errors.append(f"public IP refused: {e}")

imds_ip = ipv4(169, 254, 169, 254)
for bad_ip in (
    imds_ip,
    ipv4(127, 0, 0, 1),
    ipv4(10, 0, 0, 1),
    ipv4(192, 168, 1, 1),
    ipv4(100, 64, 0, 1),
    "::1",
    f"::ffff:{imds_ip}",
):
    expect_policy_error(f"non-global IP {bad_ip}", lambda ip=bad_ip: http_policy.validate_ip_address(ip))

# 4. Header, redirect, and byte-cap checks (offline mock).
class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


expect_policy_error(
    "Authorization header",
    lambda: http_policy.safe_fetch(
        "https://learn.microsoft.com/azure/virtual-desktop/overview",
        headers={"Authorization": "Bearer red"},
    ),
)
expect_policy_error(
    "Cookie header",
    lambda: http_policy.safe_fetch(
        "https://learn.microsoft.com/azure/virtual-desktop/overview",
        headers={"cookie": "sid=red"},
    ),
)

orig_resolve, orig_open = http_policy._resolve_host, http_policy._open_once
try:
    http_policy._resolve_host = lambda host: [public_ip]

    def _redirect(location):
        def _opener(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 302, "Found", {"Location": location}, None)
        return _opener

    for bad_loc in (
        "https://evil.example/payload",
        "https://learn.microsoft.com/en-us/answers/questions/1",
        "http://learn.microsoft.com/azure/virtual-desktop/overview",
    ):
        http_policy._open_once = _redirect(bad_loc)
        expect_policy_error(
            f"redirect to {bad_loc}",
            lambda: http_policy.safe_fetch("https://learn.microsoft.com/azure/virtual-desktop/overview"),
        )

    calls = []

    def _good_redirect_then_ok(req, timeout):
        calls.append(req.full_url)
        if len(calls) == 1:
            raise urllib.error.HTTPError(req.full_url, 302, "Found", {"Location": "/en-us/azure/virtual-desktop/overview"}, None)
        return _FakeResp(b"ok")

    http_policy._open_once = _good_redirect_then_ok
    body = http_policy.safe_fetch("https://learn.microsoft.com/azure/virtual-desktop/overview")
    expect(body == "ok" and len(calls) == 2, f"expected allowlisted relative redirect to succeed, got {body!r}, calls={calls}")

    http_policy._open_once = lambda req, timeout: _FakeResp(b"x" * 20)
    expect_policy_error(
        "max_bytes exceeded",
        lambda: http_policy.safe_fetch("https://learn.microsoft.com/azure/virtual-desktop/overview", max_bytes=10),
    )

    # 4b. safe_fetch_metadata non-following redirect, header multimap, byte-cap, and e.fp is None safety.
    from email.message import Message

    repo_api_url = "https://api.github.com/repos/Azure/review-checklists"

    class _FakeMetaResp(io.BytesIO):
        def __init__(self, body, headers, status=200):
            super().__init__(body)
            self.headers = headers
            self.status = status

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    hdr_ok = Message()
    hdr_ok["Content-Type"] = "application/json"
    hdr_ok["X-RateLimit-Remaining"] = "59"
    http_policy._open_once = lambda req, timeout: _FakeMetaResp(b'{"id": 1}', hdr_ok, status=200)
    st, hmap, raw = http_policy.safe_fetch_metadata(repo_api_url)
    expect(
        st == 200 and hmap.get("x-ratelimit-remaining") == ["59"] and raw == b'{"id": 1}',
        f"safe_fetch_metadata 200 unexpected: st={st}, hmap={hmap}, raw={raw!r}",
    )

    http_policy._open_once = lambda req, timeout: _FakeMetaResp(b"y" * 25, hdr_ok, status=200)
    expect_policy_error(
        "safe_fetch_metadata max_bytes exceeded",
        lambda: http_policy.safe_fetch_metadata(repo_api_url, max_bytes=10),
    )

    for ok_code in (301, 308):
        meta_calls = []

        def _good_meta_redir(req, timeout, code=ok_code, calls=meta_calls):
            calls.append(req.full_url)
            hdr = Message()
            hdr["Location"] = "https://api.github.com/repositories/123456"
            raise urllib.error.HTTPError(req.full_url, code, "Moved", hdr, io.BytesIO(b"ignored"))

        http_policy._open_once = _good_meta_redir
        st, hmap, raw = http_policy.safe_fetch_metadata(repo_api_url)
        expect(
            st == ok_code
            and len(meta_calls) == 1
            and raw == b""
            and hmap.get("location") == ["https://api.github.com/repositories/123456"],
            f"safe_fetch_metadata {ok_code} should return non-following tuple, got st={st}, calls={meta_calls}, raw={raw!r}",
        )

    for bad_code in (302, 303, 307):
        def _bad_code_redir(req, timeout, code=bad_code):
            hdr = Message()
            hdr["Location"] = "https://api.github.com/repositories/123456"
            raise urllib.error.HTTPError(req.full_url, code, "Redirect", hdr, None)

        http_policy._open_once = _bad_code_redir
        expect_policy_error(
            f"safe_fetch_metadata disallowed redirect {bad_code}",
            lambda: http_policy.safe_fetch_metadata(repo_api_url),
        )

    dup_hdr = Message()
    dup_hdr["Location"] = "https://api.github.com/repositories/1"
    dup_hdr["Location"] = "https://api.github.com/repositories/2"
    http_policy._open_once = lambda req, timeout: (_ for _ in ()).throw(
        urllib.error.HTTPError(req.full_url, 301, "Moved", dup_hdr, None)
    )
    expect_policy_error(
        "safe_fetch_metadata duplicate Location",
        lambda: http_policy.safe_fetch_metadata(repo_api_url),
    )

    for bad_target in (
        "https://api.github.com/repositories/123\n",
        "/repositories/123",
        "http://api.github.com/repositories/123",
        "https://user" + "@" + "api.github.com/repositories/123",
        "https://api.github.com/repositories/123?foo=1",
        "https://api.github.com/repositories/123#frag",
    ):
        hdr_bad = Message()
        hdr_bad["Location"] = bad_target
        http_policy._open_once = lambda req, timeout, h=hdr_bad: (_ for _ in ()).throw(
            urllib.error.HTTPError(req.full_url, 301, "Moved", h, None)
        )
        expect_policy_error(
            f"safe_fetch_metadata bad Location {bad_target!r}",
            lambda: http_policy.safe_fetch_metadata(repo_api_url),
        )

    hdr_404 = Message()
    hdr_404["X-RateLimit-Remaining"] = "58"
    http_policy._open_once = lambda req, timeout: (_ for _ in ()).throw(
        urllib.error.HTTPError(req.full_url, 404, "Not Found", hdr_404, None)
    )
    st, hmap, raw = http_policy.safe_fetch_metadata(repo_api_url)
    expect(
        st == 404 and raw == b"" and hmap.get("x-ratelimit-remaining") == ["58"],
        f"safe_fetch_metadata e.fp is None safety failed: st={st}, raw={raw!r}, hmap={hmap}",
    )

    for fhdr in ("Authorization", "Cookie", "Proxy-Authorization", "X-API-Key", "X-Auth-Token"):
        expect_policy_error(
            f"safe_fetch_metadata forbidden header {fhdr}",
            lambda h=fhdr: http_policy.safe_fetch_metadata(repo_api_url, headers={h: "val"}),
        )
finally:
    http_policy._resolve_host, http_policy._open_once = orig_resolve, orig_open

# 5. Layer A Job 1 check_ref tests (no raw HTML persisted).
learn_ref = {
    "id": "sample-learn",
    "url": "https://learn.microsoft.com/azure/virtual-desktop/overview",
    "pin": f"Learn git_commit_id {SHA}, updated_at 2026-10-20",
    "claims": [
        {"id": "c-ok", "says": "First claim", "anchor": "#good-anchor"},
        {"id": "c-miss", "says": "Second claim", "anchor": "#missing-anchor"},
    ],
}
html_match = f'<html><meta name="git_commit_id" content="{SHA}"><h2 id="good-anchor">Good</h2></html>'
entry = verify_pins_pr.check_ref(learn_ref, fetcher=lambda u, method, allowed_classes: html_match)
expect(entry["pinStatus"] == "matched", f"expected matched pinStatus, got {entry['pinStatus']!r}")
expect([c["anchorStatus"] for c in entry["claims"]] == ["matched", "missing"], f"unexpected anchor statuses: {entry['claims']}")
expect("<meta" not in json.dumps(entry), "raw HTML leaked into Layer A JSON entry")

html_other = f'<html><meta name="git_commit_id" content="{"b" * 40}"></html>'
entry_old = verify_pins_pr.check_ref(learn_ref, fetcher=lambda u, method, allowed_classes: html_other)
expect(entry_old["pinStatus"] == "unverified", f"non-HEAD commit should be unverified, got {entry_old['pinStatus']!r}")
expect(all(c["anchorStatus"] == "unverified" for c in entry_old["claims"]), "anchors on non-HEAD commit should be unverified")

def _raise_policy(u, method, allowed_classes):
    raise http_policy.PolicyError("blocked")

entry_pol = verify_pins_pr.check_ref(learn_ref, fetcher=_raise_policy)
expect(entry_pol["errorCategory"] == "policy_rejected", f"expected policy_rejected, got {entry_pol['errorCategory']!r}")

# 6. Layer A Job 2 strict validation and report rejection.
good_report = {
    "schema": verify_pins_pr.REPORT_SCHEMA,
    "baseSha": "1" * 40,
    "headSha": "2" * 40,
    "refsTreeSha256": "3" * 64,
    "checkedRefs": [entry],
}
expect(verify_pins_pr.validate_report(good_report) == [], f"valid report failed: {verify_pins_pr.validate_report(good_report)}")
summary = verify_pins_pr.render_summary(good_report)
expect("sample-learn" in summary and "matched" in summary, "rendered summary missing expected row")

bad_variants = []
r = copy.deepcopy(good_report)
r["extra"] = 1
bad_variants.append(("extra top-level key", r))

r = copy.deepcopy(good_report)
r["schema"] = "wrong/v1"
bad_variants.append(("wrong schema", r))

r = copy.deepcopy(good_report)
r["headSha"] = "not-a-sha"
bad_variants.append(("bad headSha", r))

r = copy.deepcopy(good_report)
r["checkedRefs"][0]["pinStatus"] = "bogus"
bad_variants.append(("invalid pinStatus", r))

r = copy.deepcopy(good_report)
r["checkedRefs"][0]["url"] = "https://learn.microsoft.com/azure\x1b[31m/bad"
bad_variants.append(("ANSI char in url", r))

r = copy.deepcopy(good_report)
r["checkedRefs"][0]["url"] = "https://learn.microsoft.com/azure\u202ebad"
bad_variants.append(("BiDi char in url", r))

r = copy.deepcopy(good_report)
r["checkedRefs"][0]["url"] = "http://learn.microsoft.com/azure/virtual-desktop/overview"
bad_variants.append(("non-https url", r))

bad_variants.append(("non-dict root", ["not", "a", "dict"]))

for label, bad in bad_variants:
    expect(bool(verify_pins_pr.validate_report(bad)), f"malformed report accepted ({label})")

with tempfile.TemporaryDirectory() as tmp:
    bad_file = Path(tmp) / "bad.json"
    bad_file.write_text("{not json", encoding="utf-8")
    expect(verify_pins_pr.main(["--mode", "report", "--in", str(bad_file)]) == 1, "report mode accepted invalid JSON")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print(f"RESULT PASS (http_policy & layer-a: allowlist, {ref_count} corpus refs, SSRF, redirects, caps, Job 1/2 checks)")
