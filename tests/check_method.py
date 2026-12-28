#!/usr/bin/env python3
"""Checks the method: references, observations, gaps, the method pages, the gold-standard registry and method.json.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import json
import re
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
VERDICTS = {"agrees", "disagrees", "extends", "not-yet-tested"}
EVIDENCE_KINDS = {"design", "operational", "measured", "none"}
REPLICATIONS = {"none", "single", "replicated", "multi-estate"}
MEASURED_EVIDENCE_URL = re.compile(
    r"^https://github\.com/avd-ops/(?:avd-assess/blob/[0-9a-f]{40}/evidence/(?:[^/]+/)?(bm-[0-9]{8}-[a-z0-9-]+)\.json|(?:avd-landing-zone|avd-hcl)/blob/[0-9a-f]{40}/.*(?:run-records/[^/]+|run\.json))$"
)
CORPUS_EVIDENCE_ID = re.compile(
    r"^https://github\.com/avd-ops/avd-assess/blob/[0-9a-f]{40}/evidence/(?:[^/]+/)?(bm-[0-9]{8}-[a-z0-9-]+)\.json$"
)
KINDS = {"published", "prior", "guidance"}
AREAS = {"collection", "assessment", "benchmarks", "scoring"}
METHODS = ["collection", "assessment", "remediation", "targets-benchmarks", "scoring", "sample-check", "baseline-profile", "tune-rightsize", "use-cases", "finops", "security", "remote-protocols", "diagnostics", "intune", "entra", "m365", "power-platform", "desktop-devops", "design-tracks", "migration"]
STANDINGS = {"candidate", "gold", "baseline", "demoted"}
CITE = re.compile(r"`((?:ref|obs|gap):[A-Za-z0-9._:#-]+)`")
GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PIN = re.compile(r"(/(?:blob|tree)/[0-9a-f]{40}(?:/|$)|^Learn git_commit_id [0-9a-f]{40}, updated_at \d{4}-\d{2}-\d{2}$|^https://web\.archive\.org/web/\d{14}/https://\S+$)")

errors = []


def err(path, msg):
    errors.append(f"{path.relative_to(ROOT)}: {msg}")


def load(path):
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        err(path, f"not valid YAML ({e})")
        return {}


pillars = {p.get("id") for p in (load(ROOT / "pillars.yaml").get("pillars") or [])}

claims = set()
for path in sorted((ROOT / "references").glob("*.yaml")):
    ref = load(path)
    rid = ref.get("id")
    if rid != path.stem:
        err(path, f"id {rid!r} must match the file name")
    for key in ("title", "url", "pin", "read", "license", "areas", "claims"):
        if not ref.get(key):
            err(path, f"missing {key}")
    if ref.get("pin") and not PIN.search(str(ref["pin"])):
        err(path, "pin must be a GitHub blob or tree URL at a 40-character commit, 'Learn git_commit_id <sha>, updated_at <date>', or a web.archive.org snapshot URL")
    for area in ref.get("areas") or []:
        if area not in AREAS:
            err(path, f"unknown area {area!r}")
    for pillar in ref.get("pillars") or []:
        if pillar not in pillars:
            err(path, f"unknown pillar {pillar!r} (see pillars.yaml)")
    if "archive" in ref and not re.match(r"^https://(web\.archive\.org/web/\d{14}/|archive\.ph/)", str(ref["archive"])):
        err(path, "archive must be a web.archive.org snapshot with a 14-digit timestamp, or an archive.ph link")
    claims.add(f"ref:{rid}")
    for c in ref.get("claims") or []:
        if not c.get("id") or not c.get("says"):
            err(path, "every claim needs an id and says")
            continue
        if c.get("kind") not in KINDS:
            err(path, f"claim {c['id']}: kind must be one of {sorted(KINDS)}")
        if f"ref:{rid}#{c['id']}" in claims:
            err(path, f"claim {c['id']} is listed twice")
        claims.add(f"ref:{rid}#{c['id']}")

observations = set()
observation_data = []
for path in sorted((ROOT / "observations").glob("*.yaml")):
    obs = load(path)
    observation_data.append(obs)
    if obs.get("id") != path.stem:
        err(path, "id must match the file name")
    observations.add(f"obs:{path.stem}")
    if obs.get("claim") not in claims:
        err(path, f"claim {obs.get('claim')!r} is not in references/")
    if obs.get("verdict") not in VERDICTS:
        err(path, f"verdict must be one of {sorted(VERDICTS)}")
    ekind = obs.get("evidenceKind")
    rep = obs.get("replication")
    if ekind not in EVIDENCE_KINDS:
        err(path, f"evidenceKind must be one of {sorted(EVIDENCE_KINDS)}")
    if rep not in REPLICATIONS:
        err(path, f"replication must be one of {sorted(REPLICATIONS)}")
    if obs.get("verdict") == "not-yet-tested":
        if ekind != "none" or rep != "none":
            err(path, "not-yet-tested verdict must have evidenceKind 'none' and replication 'none'")
    else:
        if ekind == "none":
            err(path, "only not-yet-tested verdict may have evidenceKind 'none'")
        if ekind == "design" and rep != "none":
            err(path, "evidenceKind 'design' must have replication 'none'")
        if ekind in {"operational", "measured"} and rep == "none":
            err(path, f"evidenceKind {ekind!r} requires replication in single, replicated, or multi-estate")
    if ekind == "measured":
        evs = [str(u) for u in (obs.get("evidence") or [])]
        if not any(MEASURED_EVIDENCE_URL.search(u) for u in evs):
            err(path, "evidenceKind 'measured' requires a C25 bm-*.json or C17 run-record evidence link")
    if not obs.get("observed") or not obs.get("date"):
        err(path, "needs observed and date")
    if obs.get("verdict") != "not-yet-tested" and not obs.get("evidence"):
        err(path, "a verdict other than not-yet-tested needs evidence")
    for link in obs.get("evidence") or []:
        if not str(link).startswith("https://"):
            err(path, f"evidence must be an https link: {link}")

gaps = {f"gap:{p.stem}" for p in (ROOT / "gaps").glob("*.md") if p.stem != "README"}
for path in sorted((ROOT / "gaps").glob("*.md")):
    if path.stem != "README" and "**Searched" not in path.read_text(encoding="utf-8"):
        err(path, "a gap must say what was searched and not found")

known = claims | observations | gaps


def check_cites(path, text):
    for cite in CITE.findall(text):
        if cite not in known:
            err(path, f"cites {cite}, which doesn't exist")


for name in METHODS:
    path = ROOT / "methods" / f"{name}.md"
    if not path.exists():
        err(ROOT / "methods", f"missing {name}.md")
        continue
    text = path.read_text(encoding="utf-8")
    check_cites(path, text)
    section = text.split("## Method", 1)[-1].split("\n## ", 1)[0]
    steps = [line for line in section.splitlines() if re.match(r"^\d+\. ", line)]
    if not steps:
        err(path, "has no numbered steps under ## Method")
    for step in steps:
        if not CITE.search(step):
            err(path, f"step cites no ref:, obs: or gap: -> {step[:60]}")

for path in sorted((ROOT / "gaps").glob("*.md")):
    check_cites(path, path.read_text(encoding="utf-8"))

# method.json and index.json against the contracts held here (C15, C20; tests/check_contracts.py checks the contracts).
contracts = ROOT / "contracts"

def validate(doc_path, schema_name):
    schema = json.loads((contracts / "schemas" / schema_name).read_text(encoding="utf-8"))
    doc = json.loads(doc_path.read_text(encoding="utf-8"))
    for e in sorted(Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path))[:5]:
        err(doc_path, f"{'/'.join(map(str, e.path))}: {e.message[:120]}")
    return doc


validate(ROOT / "index.json", "assess-index.schema.json")
validate(ROOT / "map.json", "assess-map.schema.json")
method = validate(ROOT / "method.json", "assess-method.schema.json")
register = json.loads((contracts / "fact-register.json").read_text(encoding="utf-8"))
facts = {f["id"]: f for f in register["facts"]}
decisions = {d["id"]: d for d in register["decisions"]}
mpath = ROOT / "method.json"
if method.get("factRegister") != register["version"]:
    err(mpath, f"factRegister {method.get('factRegister')} but the register is v{register['version']}")


def check_fact(where, fid, allowed):
    f = facts.get(fid)
    if not f:
        err(mpath, f"{where} uses {fid}, which isn't in the fact register")
    elif f["status"] not in allowed:
        err(mpath, f"{where} uses {fid}, which is {f['status']}")


for row in method.get("collection", []):
    check_fact(f"collection {row['fact']}", row["fact"], {"built", "specified"})
    for c in row.get("claims", []):
        if c not in known:
            err(mpath, f"collection {row['fact']} cites {c}, which doesn't exist")
ids = [c["id"] for c in method.get("checks", [])]
for dup in {i for i in ids if ids.count(i) > 1}:
    err(mpath, f"check {dup} is listed twice")
for c in method.get("checks", []):
    for ref in c["claims"]:
        if ref not in known:
            err(mpath, f"{c['id']} cites {ref}, which doesn't exist")
    for fid in c["facts"]:
        check_fact(c["id"], fid, {"built"})
    for d in c["informs"]:
        if d not in decisions:
            err(mpath, f"{c['id']} informs {d}, which isn't a register decision")
    # Remediation hints (methods/remediation.md): every check says what would fix it, and a
    # landing zone hint needs the commit it was read from.
    hint = c.get("remediation")
    if not hint:
        err(mpath, f"{c['id']} has no remediation hint (use kind manual with a code when nothing is known)")
    elif hint.get("kind", "manual") != "manual" and not method.get("landingZoneCommit"):
        err(mpath, f"{c['id']} names a landing zone {hint['kind']}, but method.json has no landingZoneCommit")
rows = [r["decision"] for r in method.get("readiness", [])]
if sorted(rows) != sorted(decisions):
    err(mpath, "readiness needs exactly one row per register decision")
need = {"decidable": "azure", "decidable-with-intake": "intake", "needs-measurement": "forensic"}
for r in method.get("readiness", []):
    d = decisions.get(r["decision"])
    if not d:
        continue
    for c in r["claims"]:
        if c not in known:
            err(mpath, f"readiness {r['decision']} cites {c}, which doesn't exist")
    for fid in r["facts"]:
        check_fact(f"readiness {r['decision']}", fid, {"built", "specified"})
        if fid in facts and r["decision"] not in facts[fid]["evidences"]:
            err(mpath, f"readiness {r['decision']} uses {fid}, which can't evidence it")
    tier = need[r["readiness"]]
    if tier not in d["decidableFrom"]:
        err(mpath, f"{r['decision']} is {r['readiness']}, but the register says {d['decidableFrom']}")
    elif not any(facts.get(f, {}).get("tier") == tier for f in r["facts"]):
        err(mpath, f"{r['decision']} is {r['readiness']} but names no {tier} fact")

if (method.get("version") or 0) < 12:
    err(mpath, f"method.json version must be >= 12 for Wave 1B hybrid checks, got {method.get('version')!r}")

checks_by_id = {c["id"]: c for c in method.get("checks", [])}
expected_hybrid_checks = {
    "asm-hybrid-no-mixed-pool": (
        "/subscriptions/*/hostPools/*",
        "gap",
        {"c11.hostPool.sessionHosts.total", "c11.hostPool.hostPlacement"},
    ),
    "asm-hybrid-hostpool-identity-reader": (
        "/subscriptions/*/hostPools/*",
        "gap",
        {"c11.hostPool.sessionHosts.total", "c11.hostPool.sessionHosts.arcConnected", "c11.hostPool.arcResourceGroupReaderAssigned"},
    ),
    "asm-hybrid-arc-extension-healthy": (
        "/subscriptions/*/hostPools/*",
        "gap",
        {
            "c11.hostPool.sessionHosts.total",
            "c11.hostPool.sessionHosts.arcConnected",
            "c11.hostPool.sessionHosts.cloudDeviceExtensionFailed",
            "c11.hostPool.sessionHosts.arcAgentDisconnected",
        },
    ),
    "asm-hybrid-no-native-autoscale": (
        "/subscriptions/*/hostPools/*",
        "warn",
        {
            "c11.hostPool.sessionHosts.total",
            "c11.hostPool.hostPlacement",
            "c11.hostPool.scalingPlan.method",
            "c11.hostPool.startVmOnConnect",
        },
    ),
    "asm-hybrid-supported-os": (
        "/subscriptions/*/hostPools/*",
        "gap",
        {
            "c11.hostPool.sessionHosts.total",
            "c11.hostPool.hostPlacement",
            "c11.hostPool.sessionHosts.clientMultisessionOnHybrid",
            "c11.hostPool.sessionHosts.windowsServerEntraOnlyOnHybrid",
        },
    ),
    "asm-azure-local-cluster-readiness": (
        "/azureLocal",
        "gap",
        {"c11.azureLocal.clusters", "c11.azureLocal.clustersRegistered23h2Plus", "c11.azureLocal.customLocations"},
    ),
}
for cid, (want_each, want_fail, want_facts) in expected_hybrid_checks.items():
    chk = checks_by_id.get(cid)
    if not chk:
        err(mpath, f"missing promoted hybrid check {cid!r}")
        continue
    rule = chk.get("rule") or {}
    if rule.get("each") != want_each:
        err(mpath, f"{cid}: expected rule.each {want_each!r}, got {rule.get('each')!r}")
    if rule.get("onFail") != want_fail:
        err(mpath, f"{cid}: expected rule.onFail {want_fail!r}, got {rule.get('onFail')!r}")
    if not want_facts.issubset(set(chk.get("facts") or [])):
        err(mpath, f"{cid}: missing expected facts {sorted(want_facts - set(chk.get('facts') or []))}")

for az_fid, az_path in (
    ("c11.azureLocal.clusters", "/azureLocal/clusters"),
    ("c11.azureLocal.clustersRegistered23h2Plus", "/azureLocal/clustersRegistered23h2Plus"),
    ("c11.azureLocal.customLocations", "/azureLocal/customLocations"),
):
    az_fact = facts.get(az_fid)
    if not az_fact:
        err(mpath, f"fact register missing {az_fid!r}")
    elif az_fact.get("grain") != "estate" or az_fact.get("path") != az_path or az_fact.get("status") != "built":
        err(mpath, f"{az_fid}: expected grain='estate', path={az_path!r}, status='built'")

registry = ROOT / "gold-standards.yaml"
corpus_doc = json.loads((ROOT / "benchmarks" / "corpus.json").read_text(encoding="utf-8"))
replicated_record_ids = {
    rid
    for g in corpus_doc.get("groups", [])
    if g.get("maturity") in {"replicated", "field-validated"} and g.get("distinctRunCount", 0) >= 5
    for rid in g.get("recordIds", [])
}
entries = load(registry).get("entries") or []
all_metrics = {e.get("metric") for e in entries}
metrics = set()
for entry in entries:
    metric = entry.get("metric")
    if not metric or metric in metrics:
        err(registry, f"every entry needs a unique metric ({metric!r})")
    metrics.add(metric)
    for key in ("claim", "standing", "since", "why"):
        if not entry.get(key):
            err(registry, f"{metric}: missing {key}")
    standing = entry.get("standing")
    if standing not in STANDINGS:
        err(registry, f"{metric}: standing must be one of {sorted(STANDINGS)}")
    claim = entry.get("claim")
    if claim not in known:
        err(registry, f"{metric}: claim {claim!r} doesn't exist")
    if standing in {"candidate", "gold"} and not str(claim).startswith("ref:"):
        err(registry, f"{metric}: a {standing} must cite a ref: claim")
    if standing == "baseline" and not str(claim).startswith("gap:"):
        err(registry, f"{metric}: a baseline must cite the gap that sets it")
    if standing == "gold":
        backing = [o for o in observation_data if o.get("claim") == claim and not o.get("deprecated")]
        has_corpus_backed = False
        for o in backing:
            if (
                o.get("verdict") in {"agrees", "extends"}
                and o.get("evidenceKind") == "measured"
                and o.get("replication") in {"replicated", "multi-estate"}
            ):
                linked_ids = {
                    m.group(1)
                    for u in (o.get("evidence") or [])
                    for m in [CORPUS_EVIDENCE_ID.match(str(u))]
                    if m
                }
                if len(linked_ids & replicated_record_ids) >= 5:
                    has_corpus_backed = True
                    break
        if not has_corpus_backed:
            err(registry, f"{metric}: gold needs a measured replicated/multi-estate observation backed by >= 5 replicated records in benchmarks/corpus.json on {claim}")
        if any(o.get("verdict") == "disagrees" for o in backing):
            err(registry, f"{metric}: gold can't stand with a non-deprecated disagrees observation on {claim}")
    for h in entry.get("history") or []:
        if h.get("standing") not in STANDINGS or not h.get("since") or not h.get("until") or not h.get("why"):
            err(registry, f"{metric}: history entries need standing, since, until, and why")
    if entry.get("replaces") and entry["replaces"] not in all_metrics:
        err(registry, f"{metric}: replaces {entry['replaces']!r}, which isn't in the registry")

public_ids = {
    line.strip().lower()
    for line in (ROOT / "tests" / "public-ids.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.startswith("#")
}
for path in sorted(ROOT.rglob("*")):
    if not path.is_file() or ".git" in path.parts or path.name == "public-ids.txt" or path.suffix not in {".md", ".yaml", ".yml", ".py", ".txt", ".json"}:
        continue
    text = path.read_text(encoding="utf-8")
    for g in GUID.findall(text):
        if g.lower() not in public_ids:
            err(path, f"GUID {g[:4]}*** isn't a listed public ID")
    for e in EMAIL.findall(text):
        err(path, f"looks like an email address ({e[:3]}***)")
    for ip in IPV4.findall(text):
        if ip == "0.0.0.0":  # the default route, not an address
            continue
        err(path, f"looks like an IP address ({ip.split('.')[0]}.***)")
    if any(ord(ch) > 127 for ch in text):
        err(path, "non-ASCII character")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print(f"RESULT PASS ({len(claims)} claims, {len(observations)} observations, {len(gaps)} gaps, {len(ids)} checks)")
