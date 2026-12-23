#!/usr/bin/env python3
"""Checks the baseline profiles (baselines.yaml, gap:baseline-profile) and the benchmark profile
catalog (benchmarks/profiles.yaml, gap:workload-benchmark): every value has a rule or target,
claims that exist and a known standing; a baseline cites a gap; every class has its density and sizes;
every benchmark profile has a semantic version, tier, harness, metrics and valid citations.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PATH = ROOT / "baselines.yaml"
BENCHMARKS_PATH = ROOT / "benchmarks" / "profiles.yaml"
STANDINGS = {"published", "prior", "guidance", "baseline"}
BANDS = {"under", "good", "watch", "over", "idle"}
CLASSES = {"light", "medium", "heavy", "power"}
TIERS = {"synthetic", "observational"}
SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
PRED_ID = re.compile(r"^[a-z0-9][a-z0-9.-]{2,63}$")
PRED_SCOPES = {"run", "group"}
PRED_ROLES = {"gate", "ideal", "target", "band"}
PRED_STATS = {"p50", "p90", "p95", "p99", "value"}
PRED_OPS = {"lt", "lte", "gt", "gte", "eq", "between"}
PRED_UNITS = {"ms", "iops", "mib", "s", "percent", "ratio", "users-per-vcpu", "minutes", "bool"}
VALID_WINDOW_TIERS = {"observational", "synthetic", "estate", "sandbox", "lab"}
seen_pred_ids = set()

errors = []


def err(msg):
    errors.append(f"baselines.yaml: {msg}")


def berr(msg):
    errors.append(f"benchmarks/profiles.yaml: {msg}")


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


known = set()
for path in (ROOT / "references").glob("*.yaml"):
    ref = load(path)
    known.add(f"ref:{ref.get('id')}")
    known.update(f"ref:{ref.get('id')}#{c['id']}" for c in ref.get("claims") or [] if c.get("id"))
known.update(f"obs:{p.stem}" for p in (ROOT / "observations").glob("*.yaml"))
known.update(f"gap:{p.stem}" for p in (ROOT / "gaps").glob("*.md") if p.stem != "README")


def _prose_numbers(text):
    return {float(m) for m in re.findall(r"\b\d+(?:\.\d+)?\b", str(text or ""))}


def check_predicates(where, item, parent_claims, prose_text):
    preds = item.get("predicates")
    if preds is None:
        return
    if not isinstance(preds, list) or not preds:
        err(f"{where}: predicates must be a non-empty list")
        return
    prose_nums = _prose_numbers(prose_text)
    for pred in preds:
        pid = pred.get("id")
        if not isinstance(pid, str) or not PRED_ID.match(pid):
            err(f"{where}: invalid predicate id {pid!r}")
            continue
        if pid in seen_pred_ids:
            err(f"{where}: duplicate predicate id {pid!r}")
        seen_pred_ids.add(pid)
        cref = pred.get("claimRef")
        if not isinstance(cref, str) or not cref.startswith("ref:") or cref not in known:
            err(f"{where} [{pid}]: claimRef {cref!r} must be an existing ref: claim")
        elif parent_claims and cref not in parent_claims:
            err(f"{where} [{pid}]: claimRef {cref!r} is not listed in parent entry claims")
        scope = pred.get("scope")
        if scope not in PRED_SCOPES:
            err(f"{where} [{pid}]: invalid scope {scope!r}")
        if scope == "group":
            mr = pred.get("minRuns")
            if not isinstance(mr, int) or isinstance(mr, bool) or mr < 1:
                err(f"{where} [{pid}]: scope 'group' requires integer minRuns >= 1")
        elif "minRuns" in pred:
            err(f"{where} [{pid}]: scope 'run' must not set minRuns")
        if pred.get("role") not in PRED_ROLES:
            err(f"{where} [{pid}]: invalid role {pred.get('role')!r}")
        if pred.get("statistic") not in PRED_STATS:
            err(f"{where} [{pid}]: invalid statistic {pred.get('statistic')!r}")
        op = pred.get("op")
        if op not in PRED_OPS:
            err(f"{where} [{pid}]: invalid op {op!r}")
        if pred.get("unit") not in PRED_UNITS:
            err(f"{where} [{pid}]: invalid unit {pred.get('unit')!r}")
        thresh = pred.get("threshold")
        if op == "between":
            if not (isinstance(thresh, list) and len(thresh) == 2 and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in thresh) and thresh[0] <= thresh[1]):
                err(f"{where} [{pid}]: op 'between' requires [low, high] numeric threshold")
            elif prose_nums and not all(float(v) in prose_nums for v in thresh):
                err(f"{where} [{pid}]: threshold {thresh!r} does not appear in prose rule/target {prose_text!r}")
        elif not isinstance(thresh, (int, float, bool)):
            err(f"{where} [{pid}]: invalid threshold {thresh!r}")
        elif not isinstance(thresh, bool) and prose_nums and float(thresh) not in prose_nums:
            # Allow worded numerals like "two" for pql.p95.over.
            if not (pid == "pql.p95.over" and float(thresh) == 2.0 and "two" in str(prose_text).lower()):
                err(f"{where} [{pid}]: threshold {thresh!r} does not appear in prose rule/target {prose_text!r}")
        min_n = pred.get("minN")
        if not isinstance(min_n, int) or isinstance(min_n, bool) or min_n < 1:
            err(f"{where} [{pid}]: minN must be integer >= 1")
        if not isinstance(pred.get("requireNonDegenerate"), bool):
            err(f"{where} [{pid}]: requireNonDegenerate must be boolean")
        wmap = pred.get("minWindowHoursByTier")
        if not isinstance(wmap, dict) or not wmap:
            err(f"{where} [{pid}]: minWindowHoursByTier must be a non-empty object")
        else:
            for tk, tv in wmap.items():
                if tk not in VALID_WINDOW_TIERS or not isinstance(tv, (int, float)) or isinstance(tv, bool) or tv < 0:
                    err(f"{where} [{pid}]: invalid minWindowHoursByTier entry {tk!r}: {tv!r}")
        if not SEMVER.match(str(pred.get("version", ""))):
            err(f"{where} [{pid}]: version {pred.get('version')!r} is not semantic")


def check_value(where, item, text_key):
    if not item.get(text_key):
        err(f"{where}: missing {text_key}")
    claims = item.get("claims") or []
    if not claims:
        err(f"{where}: cites nothing")
    for c in claims:
        if c not in known:
            err(f"{where}: cites {c}, which doesn't exist")
    standing = item.get("standing")
    if standing not in STANDINGS:
        err(f"{where}: standing must be one of {sorted(STANDINGS)}")
    if standing == "baseline" and not any(str(c).startswith("gap:") for c in claims):
        err(f"{where}: a baseline must cite the gap that sets it")
    if standing in {"published", "prior"} and not any(str(c).startswith("ref:") for c in claims):
        err(f"{where}: {standing} needs a ref: claim")
    check_predicates(where, item, claims, item.get(text_key))


doc = load(PATH)
if doc.get("schema") != "avd-assess-baselines/v1":
    err("schema must be avd-assess-baselines/v1")
for item in doc.get("window") or []:
    check_value(f"window {item.get('id')}", item, "rule")
for item in doc.get("experience") or []:
    check_value(f"experience {item.get('metric')}", item, "target")
for metric in doc.get("utilization") or []:
    for band in metric.get("bands") or []:
        if band.get("band") not in BANDS:
            err(f"utilization {metric.get('metric')}: unknown band {band.get('band')!r}")
        check_value(f"utilization {metric.get('metric')}.{band.get('band')}", band, "rule")
for i, item in enumerate(doc.get("host") or []):
    check_value(f"host rule {i + 1}", item, "rule")

bdoc = load(BENCHMARKS_PATH) if BENCHMARKS_PATH.exists() else {}
if bdoc.get("schema") != "avd-assess-benchmarks/v1":
    berr("schema must be avd-assess-benchmarks/v1")
profiles = bdoc.get("profiles") or []
seen_profiles = set()
for prof in profiles:
    pid = prof.get("id")
    if not pid:
        berr("profile missing id")
        continue
    if pid in seen_profiles:
        berr(f"profile {pid} is listed twice")
    seen_profiles.add(pid)
    if not SEMVER.match(str(prof.get("version", ""))):
        berr(f"profile {pid}: version {prof.get('version')!r} is not semantic")
    if prof.get("tier") not in TIERS:
        berr(f"profile {pid}: tier must be one of {sorted(TIERS)}")
    for key in ("title", "summary", "harness", "metrics", "claims"):
        if not prof.get(key):
            berr(f"profile {pid}: missing {key}")
    for c in (prof.get("claims") or []) + (prof.get("observations") or []):
        if c not in known:
            berr(f"profile {pid}: cites {c}, which doesn't exist")
    metric_names = {m.get("metric") for m in (prof.get("metrics") or []) if isinstance(m, dict) and m.get("metric")}
    primary = prof.get("primaryEndpoint")
    if not isinstance(primary, dict) or primary.get("metric") not in metric_names or primary.get("statistic") not in PRED_STATS:
        berr(f"profile {pid}: primaryEndpoint must specify a profile metric and valid statistic")
    else:
        seen_ep = {(primary["metric"], primary["statistic"])}
        for sec in prof.get("secondaryEndpoints") or []:
            if not isinstance(sec, dict) or sec.get("metric") not in metric_names or sec.get("statistic") not in PRED_STATS:
                berr(f"profile {pid}: invalid secondaryEndpoint {sec!r}")
                continue
            ep_key = (sec["metric"], sec["statistic"])
            if ep_key in seen_ep:
                berr(f"profile {pid}: duplicate endpoint {ep_key!r} across primaryEndpoint/secondaryEndpoints")
            seen_ep.add(ep_key)

seen = set()
for cls in doc.get("classes") or []:
    cid = cls.get("id")
    if cid in seen:
        err(f"class {cid} is listed twice")
    seen.add(cid)
    multi = cls.get("multiSession") or {}
    for key in ("usersPerVcpuMax", "minVcpu", "minMemoryGiB", "osDiskGiB"):
        if not isinstance(multi.get(key), (int, float)):
            err(f"class {cid}: multiSession.{key} must be a number")
    bp = cls.get("benchmarkProfile")
    if bp and bp not in seen_profiles:
        err(f"class {cid}: benchmarkProfile {bp!r} isn't in benchmarks/profiles.yaml")
    check_value(f"class {cid}", cls, "id")
if seen != CLASSES:
    err(f"classes must be exactly {sorted(CLASSES)}, found {sorted(seen)}")

gs_doc = load(ROOT / "gold-standards.yaml") if (ROOT / "gold-standards.yaml").exists() else {}
for entry in gs_doc.get("entries") or []:
    check_predicates(
        f"gold-standards.yaml:{entry.get('metric')}",
        entry,
        [entry["claim"]] if entry.get("claim") else [],
        entry.get("why"),
    )

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print(f"RESULT PASS ({len(seen)} classes, {len(seen_profiles)} benchmark profiles, {len(seen_pred_ids)} predicates)")
