#!/usr/bin/env python3
"""Compiles constraints.yaml, interrogation-aggregates.yaml, interrogation-questions.yaml,
and use-cases.yaml into canonical RFC 8785 (JCS) interrogation-pack.json + external
interrogation-pack.sha256 (avd-ops ADR 0062).

  python3 scripts/build_interrogation_pack.py          # build/write pack and sha256
  python3 scripts/build_interrogation_pack.py --check  # verify committed files are up to date

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from collections import deque
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import interrogate

OUT_PACK = ROOT / "interrogation-pack.json"
OUT_SHA = ROOT / "interrogation-pack.sha256"
PACK_VERSION = "1.0.0"


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _known_claims() -> set[str]:
    known: set[str] = set()
    for p in (ROOT / "references").glob("*.yaml"):
        ref = _load_yaml(p)
        rid = ref.get("id")
        if rid:
            known.add(f"ref:{rid}")
            for c in ref.get("claims") or []:
                cid = c.get("id")
                if cid:
                    known.add(f"ref:{rid}#{cid}")
    for p in (ROOT / "observations").glob("*.yaml"):
        known.add(f"obs:{p.stem}")
    for p in (ROOT / "gaps").glob("*.md"):
        if p.stem != "README":
            known.add(f"gap:{p.stem}")
    return known


def _guard_refs(expr: Any) -> set[str]:
    if not isinstance(expr, dict):
        return set()
    if "field" in expr:
        return {str(expr["field"])}
    refs: set[str] = set()
    for k in ("all", "any", "implies"):
        if k in expr:
            for sub in expr[k]:
                refs |= _guard_refs(sub)
    if "not" in expr:
        refs |= _guard_refs(expr["not"])
    return refs


def _validate_inputs(
    constraints_doc: dict[str, Any],
    agg_doc: dict[str, Any],
    q_doc: dict[str, Any],
    known_claims: set[str],
) -> None:
    errors: list[str] = []

    if constraints_doc.get("schema") != "avd-assess-constraints/v1":
        errors.append("constraints.yaml schema must be avd-assess-constraints/v1")
    if agg_doc.get("schema") != "avd-assess-interrogation-aggregates/v1":
        errors.append("interrogation-aggregates.yaml schema must be avd-assess-interrogation-aggregates/v1")
    if q_doc.get("schema") != "avd-assess-interrogation-questions/v1":
        errors.append("interrogation-questions.yaml schema must be avd-assess-interrogation-questions/v1")

    for src_name, rules in (
        ("constraints.yaml", constraints_doc.get("rules") or []),
        ("interrogation-aggregates.yaml", agg_doc.get("rules") or []),
    ):
        for r in rules:
            rid = r.get("id", "<missing>")
            if r.get("standing") == "prior" and r.get("class") in ("infeasible", "ineligible"):
                errors.append(f"{src_name}:{rid}: standing: prior cannot be infeasible or ineligible")
            for c in r.get("claims") or []:
                if c not in known_claims:
                    errors.append(f"{src_name}:{rid}: unknown claim {c}")

    # Directed guard -> bind acyclicity check over questions
    questions = q_doc.get("questions") or []
    seen_qids: set[str] = set()
    bind_set: set[str] = set()
    for q in questions:
        qid = q.get("id", "<missing>")
        if qid in seen_qids:
            errors.append(f"duplicate question id {qid}")
        seen_qids.add(qid)
        for b in q.get("binds") or []:
            bind_set.add(b)
        for c in q.get("claims") or []:
            if c not in known_claims:
                errors.append(f"interrogation-questions.yaml:{qid}: unknown claim {c}")

    adj: dict[str, set[str]] = {v: set() for v in bind_set}
    for q in questions:
        gvars = _guard_refs(q.get("guard"))
        for gv in gvars:
            adj.setdefault(gv, set())
            for bv in q.get("binds") or []:
                adj[gv].add(bv)

    indeg = {v: 0 for v in adj}
    for u, vs in adj.items():
        for v in vs:
            indeg[v] = indeg.get(v, 0) + 1
    queue = deque([v for v, d in indeg.items() if d == 0])
    visited = 0
    while queue:
        u = queue.popleft()
        visited += 1
        for v in adj.get(u, ()):
            indeg[v] -= 1
            if indeg[v] == 0:
                queue.append(v)
    if visited != len(adj):
        errors.append("cycle detected in directed guard -> bind dependency graph")

    if errors:
        raise SystemExit("\n".join(f"RESULT FAIL {e}" for e in errors))


def build_pack() -> tuple[str, str]:
    constraints_doc = _load_yaml(ROOT / "constraints.yaml")
    agg_doc = _load_yaml(ROOT / "interrogation-aggregates.yaml")
    q_doc = _load_yaml(ROOT / "interrogation-questions.yaml")
    uc_doc = _load_yaml(ROOT / "use-cases.yaml")

    _validate_inputs(constraints_doc, agg_doc, q_doc, _known_claims())

    # Collect persona IDs cleanly from use-cases.yaml
    personas = sorted(
        p["id"]
        for p in (uc_doc.get("personas") or uc_doc.get("entries") or [])
        if isinstance(p, dict) and p.get("id") and p.get("kind", "persona") == "persona"
    )

    pack = {
        "schema": "avd-interrogation-pack/v1",
        "packVersion": PACK_VERSION,
        "generatedFrom": {
            "constraintsSchema": constraints_doc["schema"],
            "questionsSchema": q_doc["schema"],
            "aggregatesSchema": agg_doc["schema"],
            "useCasesSchema": str(uc_doc.get("schema") or "avd-assess-use-cases/v1"),
        },
        "localRules": sorted(constraints_doc.get("rules") or [], key=lambda r: r["id"]),
        "aggregateRules": sorted(agg_doc.get("rules") or [], key=lambda r: r["id"]),
        "questions": sorted(q_doc.get("questions") or [], key=lambda q: q["id"]),
        "retailRateSnapshot": agg_doc["retailRateSnapshot"],
        "personas": personas,
    }

    pack_json = interrogate.jcs_dumps(pack) + "\n"
    pack_sha = hashlib.sha256(pack_json.encode("utf-8")).hexdigest()
    return pack_json, f"{pack_sha}  interrogation-pack.json\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Build canonical RFC 8785 interrogation pack.")
    parser.add_argument("--check", action="store_true", help="Verify committed outputs are up to date.")
    args = parser.parse_args()

    pack_json, sha_text = build_pack()
    if args.check:
        if not OUT_PACK.exists() or not OUT_SHA.exists():
            print("RESULT FAIL interrogation-pack.json or interrogation-pack.sha256 missing; run build_interrogation_pack.py")
            return 1
        actual_pack = OUT_PACK.read_bytes().decode("utf-8")
        actual_sha = OUT_SHA.read_bytes().decode("utf-8")
        if actual_pack != pack_json:
            print("RESULT FAIL interrogation-pack.json is out of date; run scripts/build_interrogation_pack.py")
            return 1
        if actual_sha != sha_text:
            print("RESULT FAIL interrogation-pack.sha256 is out of date; run scripts/build_interrogation_pack.py")
            return 1
        print(f"RESULT PASS interrogation-pack.json ({len(pack_json.encode('utf-8'))} bytes, sha256 verified)")
        return 0

    OUT_PACK.write_bytes(pack_json.encode("utf-8"))
    OUT_SHA.write_bytes(sha_text.encode("utf-8"))
    print(f"Wrote {OUT_PACK.name} ({len(pack_json.encode('utf-8'))} bytes) and {OUT_SHA.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
