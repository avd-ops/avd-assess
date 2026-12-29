#!/usr/bin/env python3
"""Builds index.json (contract C20, avd-assess-index/v1) from references/, observations/ and gaps/,
map.json (avd-assess-map/v1) from pillars.yaml, dimensions.yaml, baselines.yaml, use-cases.yaml and
gold-standards.yaml, predicates.json (avd-assess-predicates/v1) from structured predicates blocks in
baselines.yaml and gold-standards.yaml, endpoints.json (avd-assess-endpoints/v1) from endpoints.yaml,
and security-review.json (avd-assess-security-review/v1) from security-review.yaml, routing.json
(avd-assess-routing/v1) from routing.yaml, and threat-register.json (avd-threat-register/v1) from
threat-register.yaml, so readers need no YAML parser. --check fails when any of them is stale.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "index.json"
MAP = ROOT / "map.json"
PREDICATES = ROOT / "predicates.json"
SECURITY = ROOT / "security-review.json"
ENDPOINTS = ROOT / "endpoints.json"
ENDPOINTS_USGOV = ROOT / "endpoints-usgov.json"
ROUTING = ROOT / "routing.json"
THREAT_REGISTER = ROOT / "threat-register.json"
# Where a probe can run, and the lists each vantage judges, in the order views are written.
VANTAGES = {"browser": ["client"], "device": ["client"], "host": ["host", "platform"]}
REF_KEYS = ["id", "title", "url", "pin", "archive", "read", "license", "areas", "pillars", "clouds", "notes", "deprecated", "claims"]
CLAIM_KEYS = ["id", "says", "kind", "clouds", "anchor", "deprecated"]
OBS_KEYS = ["id", "claim", "verdict", "evidenceKind", "replication", "clouds", "observed", "evidence", "date", "deprecated"]
# A gap page that a later major release may remove says so in one line (docs/distribution-spec.md section 6):
# <!-- deprecated: since=1.2.0 replacedBy=other-gap -->
GAP_DEPRECATED = re.compile(r"<!-- deprecated: since=(\S+)(?: replacedBy=(\S+))? -->")


def pick(data, keys):
    out = {}
    for k in keys:
        if k in ("clouds", "anchor") and k in data:
            out[k] = data[k]
        elif data.get(k) not in (None, ""):
            out[k] = str(data[k]) if k in ("read", "date") else data[k]
    return out


def build():
    refs = []
    for path in sorted((ROOT / "references").glob("*.yaml")):
        ref = pick(yaml.safe_load(path.read_text(encoding="utf-8")) or {}, REF_KEYS)
        ref["claims"] = [pick(c, CLAIM_KEYS) for c in ref.get("claims") or []]
        refs.append(ref)
    obs = [pick(yaml.safe_load(p.read_text(encoding="utf-8")) or {}, OBS_KEYS)
           for p in sorted((ROOT / "observations").glob("*.yaml"))]
    gaps = []
    for p in sorted((ROOT / "gaps").glob("*.md")):
        if p.name == "README.md":
            continue
        text = p.read_text(encoding="utf-8")
        heading = next((l[2:].strip() for l in text.splitlines() if l.startswith("# ")), p.stem)
        gap = {"id": p.stem, "title": heading.removeprefix("Gap: ")}
        mark = GAP_DEPRECATED.search(text)
        if mark:
            gap["deprecated"] = {"since": mark.group(1), "replacedBy": mark.group(2)}
        gaps.append(gap)
    doc = {"schema": "avd-assess-index/v1", "references": refs, "observations": obs, "gaps": gaps}
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def _strip_predicates(node):
    """Removes inline predicates blocks so map.json keeps its existing v1 shape and idPaths."""
    if isinstance(node, dict):
        return {k: _strip_predicates(v) for k, v in node.items() if k != "predicates"}
    if isinstance(node, list):
        return [_strip_predicates(item) for item in node]
    return node


def build_map():
    """The map as one document: the pillars and every row, baseline, persona and registry entry, as written."""
    def read(name):
        return yaml.safe_load((ROOT / name).read_text(encoding="utf-8")) or {}
    dims = read("dimensions.yaml")
    doc = {
        "schema": "avd-assess-map/v1",
        "pillars": read("pillars.yaml").get("pillars", []),
        "landingZone": dims.get("landingZone", {}),
        "dimensions": dims.get("dimensions", []),
        "baselines": _strip_predicates({k: v for k, v in read("baselines.yaml").items() if k != "schema"}),
        "useCases": read("use-cases.yaml").get("entries", []),
        "goldStandards": _strip_predicates(read("gold-standards.yaml").get("entries", [])),
        "benchmarks": read("benchmarks/profiles.yaml").get("profiles", []),
        "designTracks": {k: v for k, v in read("tracks.yaml").items() if k != "schema"},
        "designConstraints": {k: v for k, v in read("constraints.yaml").items() if k != "schema"},
        "migrationScenarios": {k: v for k, v in read("migration-scenarios.yaml").items() if k != "schema"},
    }
    return json.dumps(doc, indent=2, ensure_ascii=True, default=str) + "\n"


def build_predicates():
    """Compiles structured predicates blocks from baselines.yaml and gold-standards.yaml."""
    def collect(node, source, out):
        if isinstance(node, dict):
            preds = node.get("predicates")
            if isinstance(preds, list):
                for p in preds:
                    entry = dict(p)
                    entry["source"] = source
                    out.append(entry)
            for k, v in node.items():
                if k != "predicates":
                    collect(v, source, out)
        elif isinstance(node, list):
            for item in node:
                collect(item, source, out)

    items = []
    for name in ("baselines.yaml", "gold-standards.yaml"):
        data = yaml.safe_load((ROOT / name).read_text(encoding="utf-8")) or {}
        collect(data, name, items)
    items.sort(key=lambda p: p["id"])
    doc = {"schema": "avd-assess-predicates/v1", "predicates": items}
    return json.dumps(doc, indent=2, ensure_ascii=True, default=str) + "\n"


def build_endpoints(source_name="endpoints.yaml"):
    """The endpoint map with each row's source URL and pin filled in from its reference, plus a view per
    vantage (the lists it judges, the rows it may probe, the rest of those lists as not tested), so a
    reader such as avd-linecheck's pack builder filters nothing itself."""
    doc = yaml.safe_load((ROOT / source_name).read_text(encoding="utf-8")) or {}
    refs = {}
    for path in (ROOT / "references").glob("*.yaml"):
        ref = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        refs[ref.get("id")] = ref
    lists = {lst["id"]: lst for lst in doc.get("lists", [])}

    def source(claim):
        ref = refs.get(claim.removeprefix("ref:").split("#")[0], {})
        return {"claim": claim, "url": ref.get("url"), "pin": ref.get("pin")}

    rows = []
    for e in doc.get("endpoints", []):
        row = dict(e)
        row["source"] = source(lists.get(e.get("list"), {}).get("claim", ""))
        rows.append(row)
    out = {
        "schema": doc.get("schema"),
        "version": doc.get("version"),
        "cloud": doc.get("cloud"),
        "readAt": doc.get("readAt", {}),
        "lists": [dict(lst, source=source(lst.get("claim", ""))) for lst in doc.get("lists", [])],
        "endpoints": rows,
        "views": {v: {"lists": judged,
                      "probe": [r["id"] for r in rows if r.get("list") in judged and v in (r.get("probeFrom") or [])],
                      "notTested": [r["id"] for r in rows
                                    if r.get("list") in judged and v not in (r.get("probeFrom") or [])]}
                  for v, judged in VANTAGES.items()},
    }
    return json.dumps(out, indent=2, ensure_ascii=True, default=str) + "\n"


def build_security():
    """The security review map as written, with each evidence item's pinned URL added for readers."""
    doc = yaml.safe_load((ROOT / "security-review.yaml").read_text(encoding="utf-8")) or {}
    pins = doc.get("pins", {})

    def add_urls(node):
        if isinstance(node, dict):
            # avd-assess evidence has no url: a reader resolves it at the avd-assess commit it pinned.
            # A repo with no pin gets none either; tests/check_security_review.py reports it.
            if {"repo", "path", "kind"} <= node.keys() and node["repo"] in pins:
                node["url"] = f"https://github.com/avd-ops/{node['repo']}/blob/{pins[node['repo']]}/{node['path']}"
            for v in node.values():
                add_urls(v)
        elif isinstance(node, list):
            for v in node:
                add_urls(v)
    add_urls(doc)
    return json.dumps(doc, indent=2, ensure_ascii=True, default=str) + "\n"


def build_routing():
    """Compiles routing.yaml into routing.json (avd-assess-routing/v1)."""
    doc = yaml.safe_load((ROOT / "routing.yaml").read_text(encoding="utf-8")) or {}
    out = {
        "schema": "avd-assess-routing/v1",
        "version": 1,
        "scope": doc.get("scope", ""),
        "description": doc.get("description", ""),
        "routes": doc.get("routes") or [],
    }
    return json.dumps(out, indent=2, ensure_ascii=True, default=str) + "\n"


def build_threat_register():
    """Compiles threat-register.yaml into threat-register.json (C38, avd-threat-register/v1)."""
    doc = yaml.safe_load((ROOT / "threat-register.yaml").read_text(encoding="utf-8")) or {}
    return json.dumps(doc, indent=2, ensure_ascii=True, default=str) + "\n"


def main():
    wanted = {
        OUT: build(),
        MAP: build_map(),
        PREDICATES: build_predicates(),
        ENDPOINTS: build_endpoints("endpoints.yaml"),
        ENDPOINTS_USGOV: build_endpoints("endpoints-usgov.yaml"),
        SECURITY: build_security(),
        ROUTING: build_routing(),
        THREAT_REGISTER: build_threat_register(),
    }
    if "--check" in sys.argv:
        stale = [p.name for p, text in wanted.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
        if stale:
            print(f"RESULT FAIL {', '.join(stale)} stale; run python3 scripts/build_index.py")
            return 1
        print("RESULT PASS index.json, map.json, predicates.json, endpoints.json, endpoints-usgov.json, security-review.json, routing.json and threat-register.json are current")
        return 0
    for p, text in wanted.items():
        p.write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote {p.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
