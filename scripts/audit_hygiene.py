#!/usr/bin/env python3
"""Read-only Phase 1 self-pruning hygiene audit across the complete avd-assess citation graph
(Decision 0039, docs/assess-self-maintenance-spec.md section 5.2). Reports candidates only; never edits
files, removes IDs, bumps fact-register.json versions, or deletes fixtures.

  python3 scripts/audit_hygiene.py [--json FILE] [--write-report FILE | --append-report FILE]

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CITE = re.compile(r"(?:ref|obs|gap):[A-Za-z0-9._:#-]+")


def _load_yaml(path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _extract_cites(node, out):
    if isinstance(node, str):
        for m in CITE.findall(node):
            out.add(m)
    elif isinstance(node, dict):
        for v in node.values():
            _extract_cites(v, out)
    elif isinstance(node, list):
        for item in node:
            _extract_cites(item, out)


def collect_hygiene(root=ROOT):
    """Scans the complete citation graph and fixture footprint; returns a deterministic dict."""
    refs = {}
    claim_kinds = {}
    deprecated_refs = set()
    deprecated_claims = set()
    for p in sorted((root / "references").glob("*.yaml")):
        doc = _load_yaml(p)
        rid = doc.get("id") or p.stem
        refs[rid] = doc
        if doc.get("deprecated"):
            deprecated_refs.add(f"ref:{rid}")
        for c in doc.get("claims") or []:
            cid = c.get("id")
            if not cid:
                continue
            full = f"ref:{rid}#{cid}"
            claim_kinds[full] = c.get("kind")
            if doc.get("deprecated") or c.get("deprecated"):
                deprecated_claims.add(full)

    observations = {}
    for p in sorted((root / "observations").glob("*.yaml")):
        doc = _load_yaml(p)
        observations[doc.get("id") or p.stem] = doc

    gaps = {}
    deprecated_gaps = set()
    for p in sorted((root / "gaps").glob("*.md")):
        if p.stem == "README":
            continue
        text = p.read_text(encoding="utf-8")
        gaps[p.stem] = text
        if "<!-- deprecated:" in text:
            deprecated_gaps.add(f"gap:{p.stem}")

    # Full citation graph (Decision 0039 / H4 fix: includes gaps/*.md, security-review.yaml, profiles.yaml).
    cited = set()
    cited_outside_gaps = set()

    dims_doc = _load_yaml(root / "dimensions.yaml")
    _extract_cites(dims_doc, cited_outside_gaps)
    for name in ("baselines.yaml", "use-cases.yaml", "endpoints.yaml", "gold-standards.yaml", "security-review.yaml"):
        if (root / name).exists():
            _extract_cites(_load_yaml(root / name), cited_outside_gaps)
    if (root / "benchmarks" / "profiles.yaml").exists():
        _extract_cites(_load_yaml(root / "benchmarks" / "profiles.yaml"), cited_outside_gaps)
    for p in sorted((root / "methods").glob("*.md")):
        cited_outside_gaps.update(CITE.findall(p.read_text(encoding="utf-8")))
    method_doc = json.loads((root / "method.json").read_text(encoding="utf-8"))
    _extract_cites(method_doc, cited_outside_gaps)
    for obs in observations.values():
        if not obs.get("deprecated"):
            _extract_cites(obs, cited_outside_gaps)

    cited = set(cited_outside_gaps)
    for text in gaps.values():
        cited.update(CITE.findall(text))

    # 1. Gap retirement candidates
    gap_rows_with_published_ref = []
    proposed_tokens = set()
    for row in dims_doc.get("dimensions") or []:
        base = row.get("baseline") or {}
        if base.get("standing") == "gap":
            pub_refs = [
                c for c in (base.get("claims") or [])
                if claim_kinds.get(c) in {"published", "prior"} and c not in deprecated_claims
            ]
            if pub_refs:
                gap_rows_with_published_ref.append({"dimension": row["id"], "publishedOrPriorClaims": pub_refs})
        home = row.get("home") or {}
        for tok in [home.get("decision"), *(home.get("facts") or []), *(home.get("intake") or [])]:
            if isinstance(tok, str) and tok.startswith("proposed:"):
                proposed_tokens.add(tok)

    uncited_gaps = sorted(
        f"gap:{gid}" for gid in gaps if f"gap:{gid}" not in deprecated_gaps and f"gap:{gid}" not in cited_outside_gaps
    )

    # 2. Uncited non-deprecated reference claims and C15 facts (informational; external repos read C15).
    uncited_claims = sorted(
        c for c in claim_kinds if c not in deprecated_claims and c not in cited
    )
    register = json.loads((root / "contracts" / "fact-register.json").read_text(encoding="utf-8"))
    method_facts = set()
    for row in method_doc.get("collection") or []:
        method_facts.add(row.get("fact"))
    for chk in method_doc.get("checks") or []:
        method_facts.update(chk.get("facts") or [])
    for rrow in method_doc.get("readiness") or []:
        method_facts.update(rrow.get("facts") or [])
    dim_facts = set()
    for row in dims_doc.get("dimensions") or []:
        home = row.get("home") or {}
        dim_facts.update(home.get("facts") or [])
        dim_facts.update(home.get("intake") or [])
    uncited_facts = [
        {"id": f["id"], "status": f.get("status"), "tier": f.get("tier")}
        for f in sorted(register.get("facts") or [], key=lambda x: x["id"])
        if f["id"] not in method_facts and f["id"] not in dim_facts
    ]

    # 3. Deprecated / contradicted cross-links
    checks_citing_deprecated = []
    for chk in method_doc.get("checks") or []:
        bad = [c for c in (chk.get("claims") or []) if c in deprecated_claims or c in deprecated_refs or c in deprecated_gaps]
        if bad:
            checks_citing_deprecated.append({"check": chk["id"], "claims": bad})

    active_disagrees = {
        o.get("claim")
        for o in observations.values()
        if o.get("verdict") == "disagrees" and not o.get("deprecated")
    }
    gs_doc = _load_yaml(root / "gold-standards.yaml")
    gs_flags = []
    for entry in gs_doc.get("entries") or []:
        if entry.get("standing") == "demoted":
            continue
        claim = entry.get("claim")
        reasons = []
        if claim in active_disagrees:
            reasons.append("active-disagrees-observation")
        if claim in deprecated_claims or claim in deprecated_refs:
            reasons.append("deprecated-reference")
        if reasons:
            gs_flags.append({"metric": entry["metric"], "claim": claim, "reasons": reasons})

    # 4. Fixture inventory
    fixture_inventory = {}
    fix_root = root / "tests" / "fixtures"
    if fix_root.exists():
        for sub in sorted(p for p in fix_root.iterdir() if p.is_dir()):
            files = [f for f in sub.rglob("*") if f.is_file() and "__pycache__" not in f.parts]
            fixture_inventory[sub.name] = {
                "fileCount": len(files),
                "totalBytes": sum(f.stat().st_size for f in files),
            }

    return {
        "schema": "avd-assess-hygiene/v1",
        "gapRetirementCandidates": {
            "dimensionRowsWithPublishedOrPriorRef": gap_rows_with_published_ref,
            "uncitedGapPages": uncited_gaps,
        },
        "uncitedReferenceClaimsCount": len(uncited_claims),
        "uncitedReferenceClaimsSample": uncited_claims[:25],
        "uncitedFactsInRepoCount": len(uncited_facts),
        "uncitedFactsInRepo": uncited_facts,
        "proposedTokensCount": len(proposed_tokens),
        "proposedTokens": sorted(proposed_tokens),
        "checksCitingDeprecated": checks_citing_deprecated,
        "goldStandardsNeedingReview": gs_flags,
        "fixtureInventory": fixture_inventory,
    }


def format_markdown(hygiene):
    lines = ["## Hygiene and pruning candidates (report-only, Phase 1)", ""]
    gap_rows = hygiene["gapRetirementCandidates"]["dimensionRowsWithPublishedOrPriorRef"]
    uncited_gaps = hygiene["gapRetirementCandidates"]["uncitedGapPages"]
    lines.append(
        f"- Gap rows also citing published/prior claims ({len(gap_rows)}): "
        + (", ".join(f"`{r['dimension']}`" for r in gap_rows) or "none")
    )
    lines.append(
        f"- Uncited non-deprecated gap pages ({len(uncited_gaps)}): "
        + (", ".join(f"`{g}`" for g in uncited_gaps) or "none")
    )
    lines.append(
        f"- Uncited non-deprecated reference claims across full graph: {hygiene['uncitedReferenceClaimsCount']}"
    )
    lines.append(
        f"- Fact-register entries not cited inside avd-assess ({hygiene['uncitedFactsInRepoCount']}; "
        "informational only, external family repos may read C15 facts)"
    )
    lines.append(f"- Distinct `proposed:*` tokens in dimensions.yaml: {hygiene['proposedTokensCount']}")
    lines.append(
        f"- Method checks citing deprecated items: {len(hygiene['checksCitingDeprecated'])}"
    )
    lines.append(
        f"- Gold-standard entries flagged for review: {len(hygiene['goldStandardsNeedingReview'])}"
    )
    inv = hygiene["fixtureInventory"]
    inv_str = ", ".join(f"`{k}` ({v['fileCount']} files, {v['totalBytes']} B)" for k, v in inv.items())
    lines.append(f"- Fixture inventory: {inv_str or 'none'}")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", dest="json_path")
    ap.add_argument("--write-report")
    ap.add_argument("--append-report")
    args = ap.parse_args(argv)

    hygiene = collect_hygiene(ROOT)
    md = format_markdown(hygiene)
    print(md)
    if args.json_path:
        Path(args.json_path).write_text(json.dumps(hygiene, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if args.write_report:
        Path(args.write_report).write_text(md, encoding="utf-8")
    if args.append_report:
        rp = Path(args.append_report)
        existing = rp.read_text(encoding="utf-8") if rp.exists() else ""
        rp.write_text(existing.rstrip("\n") + "\n\n" + md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
