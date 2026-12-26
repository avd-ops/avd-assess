#!/usr/bin/env python3
"""Checks evidence submissions (evidence/*.json and evidence/*/*.json, avd-assess-evidence/v1 or
avd-benchmark-result/v2 C25, gap:evidence-intake and gap:workload-benchmark) before they are merged:
the schema, the privacy rules, and that every metric, profile, claim and observation exists. Anyone
runs the same check on their own file before submitting, and CI runs it on every pull request.

  python3 scripts/check_evidence.py                      # every file in evidence/
  python3 scripts/check_evidence.py my-submission.json   # one file, before you submit it

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import json
import re
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import verify_math  # noqa: E402

EVIDENCE = ROOT / "evidence"
SCHEMA = json.loads((EVIDENCE / "schema.json").read_text(encoding="utf-8"))
BENCHMARK_SCHEMA = json.loads((ROOT / "contracts" / "schemas" / "benchmark-result.schema.json").read_text(encoding="utf-8"))
PREDICATES_PATH = ROOT / "predicates.json"

# Metrics the baselines measure that have no registry entry yet; each says where its baseline lives.
EXTRA_METRICS = {
    "memory-per-user": "gap:baseline-profile",
    "users-per-gpu": "gap:deployment-dimensions",
    "measured-density": "gap:baseline-profile",
    "sessions-per-host-peak": "gap:baseline-profile",
    "time-to-connect": "gap:logon-target",
}

GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6 = re.compile(r"(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::1", re.IGNORECASE)
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
ALLOWED_DOMAINS = {"assess.avd-ops.dev"}
QUANTILE_ORDER = ("min", "p10", "p25", "p50", "p75", "p90", "p95", "p99", "max")
# Decision 0035 section 2 / Decision 0059 (M5): real-estate C25 records stay in offline maintainer quarantine
# by policy (banded sizes only; no vacuous k>=3/l>=2 claim at N=5) until an attested clearance record flips this gate.
ESTATE_QUARANTINE_ACTIVE = True


def check_c25_stats(doc):
    """Checks distribution quantile order, dispersion consistency, predicates, and provenance rules."""
    problems = []
    exp = doc.get("experiment") or {}
    source = doc.get("source")
    if source in {"sandbox", "lab"}:
        if not exp.get("runRecordRef"):
            problems.append(f"source {source!r} requires experiment.runRecordRef naming the producing run")
        if not exp.get("rawArtifactSha256"):
            problems.append(f"source {source!r} requires experiment.rawArtifactSha256")
        if not exp.get("batchId"):
            problems.append(f"source {source!r} requires experiment.batchId")
        if not isinstance(exp.get("lifecycleAttestation"), dict):
            problems.append(f"source {source!r} requires experiment.lifecycleAttestation")
    maturity = exp.get("maturity", "pilot")
    replications = exp.get("replications")
    if maturity == "replicated":
        if not isinstance(replications, int) or replications < 5:
            problems.append("experiment.maturity 'replicated' requires experiment.replications >= 5")
        if not exp.get("rawArtifactSha256"):
            problems.append("experiment.maturity 'replicated' requires experiment.rawArtifactSha256")
        if not exp.get("batchId"):
            problems.append("experiment.maturity 'replicated' requires experiment.batchId")
        if not verify_math.has_clean_lifecycle(doc):
            problems.append("experiment.maturity 'replicated' requires all lifecycleAttestation flags true")
        if not verify_math.is_telemetry_integrity_valid(doc):
            problems.append("experiment.maturity 'replicated' requires valid telemetryIntegrity for kql-tdigest")
    elif maturity == "field-validated":
        problems.append("experiment.maturity 'field-validated' cannot be self-declared on individual submissions (requires offline estate quarantine clearance)")
    if exp.get("role") == "treatment" and not exp.get("pairedBaselineId"):
        problems.append("experiment.role 'treatment' requires experiment.pairedBaselineId")

    if verify_math.uses_kql_tdigest(doc) and not isinstance(doc.get("telemetryIntegrity"), dict):
        problems.append("kql-tdigest distribution requires telemetryIntegrity")

    metrics = doc.get("metrics") or {}
    if "stepSuccessRatePct" in metrics and "stepTimeoutRatePct" in metrics:
        expected_timeout = 100.0 - metrics["stepSuccessRatePct"]
        if abs(metrics["stepTimeoutRatePct"] - expected_timeout) > verify_math.unit_tolerance("percent"):
            problems.append("metrics/stepTimeoutRatePct must equal 100 - stepSuccessRatePct within rounding tolerance")

    for mname, mval in metrics.items():
        if not isinstance(mval, dict):
            continue
        unit = (
            "ms"
            if mname.endswith("Ms")
            else "percent"
            if mname.endswith("Pct")
            else "mib"
            if mname.endswith("MiB")
            else None
        )
        for inv_err in verify_math.check_distribution_invariants(mval, unit=unit, raw=False):
            problems.append(f"metrics/{mname}: {inv_err}")
        if maturity in {"replicated", "field-validated"}:
            if not isinstance(mval.get("n"), int) or isinstance(mval.get("n"), bool):
                problems.append(f"metrics/{mname}: replicated/field-validated evidence requires integer sample count 'n'")
            has_disp = any(k in mval for k in ("stddev", "iqr", "ci95")) or ("p25" in mval and "p75" in mval)
            if not has_disp:
                problems.append(f"metrics/{mname}: replicated/field-validated evidence requires dispersion (stddev, iqr, ci95, or p25+p75)")

    if PREDICATES_PATH.exists():
        want_sha = verify_math.predicates_file_sha256(PREDICATES_PATH)
        got_sha = (doc.get("profile") or {}).get("predicatesSha256")
        if got_sha != want_sha:
            problems.append(f"profile.predicatesSha256 ({got_sha}) does not match bundled predicates.json ({want_sha})")
        predicates = verify_math.load_predicates(PREDICATES_PATH)
        pid = (doc.get("profile") or {}).get("id")
        want_gate = verify_math.compute_experience_gate(doc, predicates)
        got_gate = (doc.get("verdict") or {}).get("experienceGate")
        if got_gate != want_gate:
            problems.append(f"verdict.experienceGate {got_gate!r} does not match computed {want_gate!r}")
        run_preds_by_claim = {}
        for pr in predicates:
            if pr.get("scope") == "run":
                run_preds_by_claim.setdefault(pr["claimRef"], []).append(pr)
        for item in (doc.get("verdict") or {}).get("claims", []):
            claim = item["claim"]
            verdict = item["verdict"]
            if verdict == "extends":
                continue
            matching = [
                pr for pr in run_preds_by_claim.get(claim, [])
                if not pr.get("profiles") or pid in pr["profiles"]
            ]
            if matching:
                want_v = verify_math.aggregate_predicates(
                    [verify_math.evaluate_run_predicate(pr, doc) for pr in matching], "all"
                )
                if verdict != want_v:
                    problems.append(f"verdict claim {claim!r}: verdict {verdict!r} does not match computed {want_v!r}")
    return problems


def load_yaml(path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def known_claims():
    known = set()
    for path in (ROOT / "references").glob("*.yaml"):
        ref = load_yaml(path)
        known.add(f"ref:{ref.get('id')}")
        known.update(f"ref:{ref.get('id')}#{c['id']}" for c in ref.get("claims") or [] if c.get("id"))
    known.update(f"gap:{p.stem}" for p in (ROOT / "gaps").glob("*.md") if p.stem != "README")
    return known


def known_observations():
    return {f"obs:{p.stem}" for p in (ROOT / "observations").glob("*.yaml")}


def known_profiles():
    profiles_path = ROOT / "benchmarks" / "profiles.yaml"
    if not profiles_path.exists():
        return set()
    return {p["id"] for p in (load_yaml(profiles_path).get("profiles") or []) if p.get("id")}


def registry():
    entries = load_yaml(ROOT / "gold-standards.yaml").get("entries") or []
    return {e["metric"]: e["claim"] for e in entries if e.get("metric")}


def check(path, known=None, metrics=None, observations=None, profiles=None):
    """Returns the problems with one submission; an empty list means it passes."""
    known = known if known is not None else known_claims()
    metrics = metrics if metrics is not None else {**EXTRA_METRICS, **registry()}
    observations = observations if observations is not None else known_observations()
    profiles = profiles if profiles is not None else known_profiles()
    problems = []
    raw = path.read_text(encoding="utf-8")
    if any(ord(ch) > 127 for ch in raw):
        problems.append("non-ASCII character")
    for name, pattern in (("a GUID", GUID), ("an email address", EMAIL), ("an IPv4 address", IPV4), ("an IPv6 address", IPV6)):
        if pattern.search(raw):
            problems.append(f"contains what looks like {name}")
    for m in DOMAIN.finditer(raw):
        if m.group(0).lower() not in ALLOWED_DOMAINS:
            problems.append("contains what looks like a domain")
            break
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        return problems + [f"not valid JSON ({e.msg})"]
    schema_str = doc.get("schema") if isinstance(doc, dict) else None
    is_c25 = isinstance(schema_str, str) and schema_str.startswith("avd-benchmark-result/")
    active_schema = BENCHMARK_SCHEMA if is_c25 else SCHEMA
    for e in sorted(Draft202012Validator(active_schema, format_checker=FormatChecker()).iter_errors(doc), key=lambda e: list(e.path))[:8]:
        where = "/".join(map(str, e.path)) or "(top)"
        problems.append(f"{where}: {e.message[:120]}")
    if is_c25 and doc.get("source") == "fixture":
        problems.append("a fixture run (source: fixture) cannot be submitted to evidence or corpus")
    if problems:
        return problems
    if doc["id"] != path.stem:
        problems.append(f"id {doc['id']!r} must match the file name")
    if schema_str == "avd-benchmark-result/v2":
        if doc["source"] == "fixture":
            problems.append("a fixture run (source: fixture) cannot be submitted to evidence or corpus")
        if doc["source"] == "estate":
            if ESTATE_QUARANTINE_ACTIVE:
                problems.append("source 'estate' C25 submissions are quarantined offline by policy (Decision 0035 / Decision 0059 M5) until an attested maintainer clearance record flips this gate")
            if doc.get("consent") is not True:
                problems.append("an estate submission needs consent: true (the owner agreed to share these aggregates)")
            env = doc.get("environment") or {}
            if env.get("sampleHostsBand") == "1-2":
                problems.append("an estate C25 submission requires sampleHostsBand larger than '1-2' (small-cell privacy floor)")
            if env.get("sampleSessionsBand") in {"1-2", "3-9"}:
                problems.append("an estate C25 submission requires sampleSessionsBand >= '10-25' (small-cell privacy floor)")
        pid = doc["profile"]["id"]
        if profiles and pid not in profiles:
            problems.append(f"profile {pid!r} isn't in benchmarks/profiles.yaml")
        for item in doc["verdict"]["claims"]:
            c = item["claim"]
            if c not in known:
                problems.append(f"verdict claim {c!r} doesn't exist")
            obs = item.get("observation")
            if obs and obs not in observations:
                problems.append(f"verdict observation {obs!r} doesn't exist")
        ext = doc.get("extensions")
        if isinstance(ext, dict) and "generator" in ext:
            gen = ext["generator"]
            if not isinstance(gen, dict):
                problems.append("extensions.generator must be an object")
            else:
                allowed_gen = {"kind", "version", "persona", "licenseSelfDeclared", "exportSha256"}
                for gk in gen:
                    if gk not in allowed_gen:
                        problems.append(f"extensions.generator.{gk} is not an allowed property")
                kind = gen.get("kind")
                if kind not in {"native", "euc-score-byo", "user-twin"}:
                    problems.append("extensions.generator.kind must be native, euc-score-byo, or user-twin")
                if not re.match(r"^(?:[0-9]+\.[0-9]+(?:\.[0-9]+)?|unknown)$", str(gen.get("version", ""))):
                    problems.append("extensions.generator.version must be semver or unknown")
                if gen.get("persona") not in {"light", "medium", "heavy", "power", "knowledge-worker", "task-worker"}:
                    problems.append("extensions.generator.persona is not in the closed enum")
                if kind == "euc-score-byo" or "licenseSelfDeclared" in gen:
                    if gen.get("licenseSelfDeclared") != "community-public-results":
                        problems.append("extensions.generator.licenseSelfDeclared must be community-public-results")
                if kind == "euc-score-byo" or "exportSha256" in gen:
                    if not re.match(r"^[0-9a-f]{64}$", str(gen.get("exportSha256", ""))):
                        problems.append("extensions.generator.exportSha256 must be a 64-char hex SHA-256")
        problems.extend(check_c25_stats(doc))
        return problems
    scope = doc["scope"]
    if doc["source"] == "estate":
        if doc.get("consent") is not True:
            problems.append("an estate submission needs consent: true (the owner agreed to share these aggregates)")
        # Any size may submit above the small-cell floor; a real estate gives its size as bands, never exact counts (gap:evidence-intake).
        for exact, band in (("hosts", "hostsBand"), ("users", "usersBand")):
            if exact in scope:
                problems.append(f"an estate submission gives {band}, not the exact {exact}")
            if band not in scope:
                problems.append(f"an estate submission needs {band}")
            elif scope[band] == "1-9":
                problems.append(f"an estate submission requires {band} larger than '1-9' (small-cell privacy floor)")
    elif "hosts" not in scope:
        problems.append("a sandbox or lab submission needs hosts")
    for m in doc["metrics"]:
        name = m["metric"]
        if name not in metrics:
            problems.append(f"metric {name!r} isn't in the gold-standard registry or the checker's list")
            continue
        claim = m.get("claim", metrics[name])
        if claim not in known:
            problems.append(f"metric {name}: claim {claim!r} doesn't exist")
        if m["verdict"] != "not-yet-tested" and not any(k in m for k in ("p50", "p95", "p99")):
            problems.append(f"metric {name}: a verdict needs at least one of p50, p95 or p99")
    return problems


def main(argv):
    paths = [Path(a) for a in argv] or sorted(p for p in EVIDENCE.rglob("*.json") if p.name != "schema.json")
    known, metrics = known_claims(), {**EXTRA_METRICS, **registry()}
    observations, profiles = known_observations(), known_profiles()
    failed = 0
    seen_refs, seen_hashes, seen_paired = {}, {}, {}
    for path in paths:
        problems = check(path, known, metrics, observations, profiles)
        if not argv and not problems:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if doc.get("schema") == "avd-benchmark-result/v2":
                exp = doc.get("experiment") or {}
                ref = exp.get("runRecordRef")
                rhash = exp.get("rawArtifactSha256")
                pbid = exp.get("pairedBaselineId")
                if ref and ref in seen_refs:
                    problems.append(f"duplicate experiment.runRecordRef {ref!r} (already in {seen_refs[ref]})")
                elif ref:
                    seen_refs[ref] = path.name
                if rhash and rhash in seen_hashes:
                    problems.append(f"duplicate experiment.rawArtifactSha256 {rhash[:12]}... (already in {seen_hashes[rhash]})")
                elif rhash:
                    seen_hashes[rhash] = path.name
                if pbid and pbid in seen_paired:
                    problems.append(f"duplicate experiment.pairedBaselineId {pbid!r} (already paired in {seen_paired[pbid]})")
                elif pbid:
                    seen_paired[pbid] = path.name
        for p in problems:
            print(f"{path.name}: {p}")
        failed += bool(problems)
    if failed:
        print(f"RESULT FAIL ({failed} of {len(paths)} submissions)")
        return 1
    print(f"RESULT PASS ({len(paths)} submissions)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
