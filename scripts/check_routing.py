#!/usr/bin/env python3
"""Validate avd-assess routing.yaml, recipes/*.md, evals/routing-golden.json, and llms.txt.

Ensures every route, recipe, SOT citation (ref:/obs:/gap:), method check ID, golden
routing regression case, and llms.txt link resolves deterministically against index.json
and method.json.

    python3 scripts/check_routing.py [--root DIR]

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")
FRONT_MATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.DOTALL)
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def _load_sot_sets(root: Path) -> tuple[set[str], set[str], set[str], set[str], set[str]]:
    index_doc = json.loads((root / "index.json").read_text(encoding="utf-8"))
    method_doc = json.loads((root / "method.json").read_text(encoding="utf-8"))
    refs = {str(r["id"]) for r in index_doc.get("references") or [] if r.get("id")}
    claims = {
        f"{r['id']}#{c['id']}"
        for r in index_doc.get("references") or []
        if r.get("id")
        for c in r.get("claims") or []
        if c.get("id")
    }
    obs = {str(o["id"]) for o in index_doc.get("observations") or [] if o.get("id")}
    gaps = {str(g["id"]) for g in index_doc.get("gaps") or [] if g.get("id")}
    checks = {str(c["id"]) for c in method_doc.get("checks") or [] if c.get("id")}
    return refs, claims, obs, gaps, checks


def _check_sot_token(
    tok: str,
    refs: set[str],
    claims: set[str],
    obs: set[str],
    gaps: set[str],
) -> str | None:
    if tok.startswith("ref:"):
        body = tok[4:]
        if "#" in body:
            if body not in claims:
                return f"unknown claim reference '{tok}'"
        elif body not in refs:
            return f"unknown reference '{tok}'"
        return None
    if tok.startswith("obs:"):
        if tok[4:] not in obs:
            return f"unknown observation '{tok}'"
        return None
    if tok.startswith("gap:"):
        if tok[4:] not in gaps:
            return f"unknown gap '{tok}'"
        return None
    return f"invalid SOT reference prefix '{tok}' (expected ref:, obs:, or gap:)"


def _route_files(route: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("position_files", "taxonomy_files", "recipes", "gateway_checks"):
        for item in route.get(key) or []:
            if isinstance(item, str) and item not in out:
                out.append(item)
    return out


def match_route(query: str, routing: dict[str, Any]) -> dict[str, Any] | None:
    """Deterministically score routes against query keywords and intent tokens."""
    q_lower = query.lower()
    q_tokens = set(TOKEN_RE.findall(q_lower))
    best_route: dict[str, Any] | None = None
    best_score = 0

    for route in routing.get("routes") or []:
        score = 0
        for kw in route.get("keywords") or []:
            kw_l = str(kw).lower().strip()
            if not kw_l:
                continue
            if " " in kw_l or "-" in kw_l:
                if kw_l in q_lower:
                    score += 3
            elif kw_l in q_tokens:
                score += 2
        intent_tokens = set(TOKEN_RE.findall(str(route.get("intent") or "").lower()))
        score += len(q_tokens & intent_tokens)
        if score > best_score:
            best_score = score
            best_route = route
    return best_route


def _split_front_matter(text: str) -> dict[str, Any] | None:
    m = FRONT_MATTER_RE.match(text)
    if not m:
        return None
    return yaml.safe_load(m.group(1)) or {}


def validate_routing(root: Path = ROOT) -> tuple[list[str], dict[str, Any]]:
    """Validate routing.yaml, recipes/*.md, evals/routing-golden.json, and llms.txt."""
    errors: list[str] = []
    routing_path = root / "routing.yaml"
    eval_path = root / "evals" / "routing-golden.json"
    llms_path = root / "llms.txt"

    if not routing_path.is_file():
        return ["missing routing.yaml"], {}
    refs, claims, obs, gaps, checks = _load_sot_sets(root)

    routing = yaml.safe_load(routing_path.read_text(encoding="utf-8")) or {}
    if routing.get("schema") != "avd-brain-routing/v1":
        errors.append("routing.yaml: schema must be 'avd-brain-routing/v1'")

    routes = routing.get("routes") or []
    seen_ids: set[str] = set()
    for route in routes:
        rid = str(route.get("id") or "").strip()
        if not rid:
            errors.append("routing.yaml: route missing 'id'")
            continue
        if rid in seen_ids:
            errors.append(f"routing.yaml: duplicate route id '{rid}'")
        seen_ids.add(rid)
        for rel_file in _route_files(route):
            if not (root / rel_file).is_file():
                errors.append(f"routing.yaml ({rid}): missing referenced file '{rel_file}'")
        for tok in route.get("sot_references") or []:
            err = _check_sot_token(str(tok), refs, claims, obs, gaps)
            if err:
                errors.append(f"routing.yaml ({rid}): {err}")
        for cid in route.get("method_checks") or []:
            if str(cid) not in checks:
                errors.append(f"routing.yaml ({rid}): unknown method check '{cid}'")

    # Recipes validation
    recipes_dir = root / "recipes"
    recipe_count = 0
    if not recipes_dir.is_dir():
        errors.append("missing recipes/ directory")
    else:
        for rp in sorted(recipes_dir.glob("*.md")):
            if rp.name == "README.md":
                continue
            recipe_count += 1
            text = rp.read_text(encoding="utf-8")
            fm = _split_front_matter(text)
            rel_rp = rp.relative_to(root).as_posix()
            if not fm:
                errors.append(f"{rel_rp}: missing YAML front matter")
                continue
            for req in ("id", "intent", "position_files", "sot_references", "gateway_checks", "exit_criteria"):
                if not fm.get(req):
                    errors.append(f"{rel_rp}: missing required field '{req}'")
            for rel_file in [*(fm.get("position_files") or []), *(fm.get("gateway_checks") or [])]:
                if isinstance(rel_file, str) and not (root / rel_file).is_file():
                    errors.append(f"{rel_rp}: missing referenced file '{rel_file}'")
            for tok in fm.get("sot_references") or []:
                err = _check_sot_token(str(tok), refs, claims, obs, gaps)
                if err:
                    errors.append(f"{rel_rp}: {err}")
            for m in MD_LINK_RE.finditer(text):
                target = m.group(1)
                if re.match(r"^[a-z]+:", target) or target.startswith("#"):
                    continue
                file_part = target.split("#", 1)[0]
                if file_part and not (rp.parent / file_part).resolve().exists():
                    errors.append(f"{rel_rp}: broken markdown link '{target}'")

    # Golden routing evals
    eval_passed = 0
    eval_total = 0
    if not eval_path.is_file():
        errors.append("missing evals/routing-golden.json")
    else:
        eval_doc = json.loads(eval_path.read_text(encoding="utf-8"))
        for case in eval_doc.get("cases") or []:
            eval_total += 1
            query = str(case.get("query") or "")
            expected = str(case.get("expected_route_id") or "")
            must_have = list(case.get("must_include_files") or [])
            matched = match_route(query, routing)
            matched_id = str(matched.get("id")) if matched else None
            matched_files = _route_files(matched) if matched else []
            missing_files = [f for f in must_have if f not in matched_files]
            if matched_id == expected and not missing_files:
                eval_passed += 1
            else:
                errors.append(
                    f"routing eval failed for '{query}': expected '{expected}', got '{matched_id}', "
                    f"missing={missing_files}"
                )

    # Compiled routing.json schema validation (when schema is present in root)
    routing_json_path = root / "routing.json"
    routing_schema_path = root / "contracts" / "schemas" / "assess-routing.schema.json"
    if routing_schema_path.is_file():
        if not routing_json_path.is_file():
            errors.append("missing routing.json (run scripts/build_index.py)")
        else:
            from jsonschema import Draft202012Validator

            schema_doc = json.loads(routing_schema_path.read_text(encoding="utf-8"))
            routing_doc = json.loads(routing_json_path.read_text(encoding="utf-8"))
            validator = Draft202012Validator(schema_doc)
            for err_item in sorted(validator.iter_errors(routing_doc), key=lambda e: list(e.path))[:5]:
                where = "/".join(map(str, err_item.path))
                errors.append(f"routing.json /{where}: {err_item.message[:160]}")

    # llms.txt validation
    if not llms_path.is_file():
        errors.append("missing llms.txt")
    else:
        for m in MD_LINK_RE.finditer(llms_path.read_text(encoding="utf-8")):
            target = m.group(1)
            if re.match(r"^[a-z]+:", target) or target.startswith("#"):
                continue
            file_part = target.split("#", 1)[0]
            if file_part and not (root / file_part).resolve().exists():
                errors.append(f"llms.txt: broken link '{target}'")

    summary = {
        "routes": len(routes),
        "recipes": recipe_count,
        "evalPassed": eval_passed,
        "evalTotal": eval_total,
    }
    return errors, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate avd-assess community SOT routing and recipes.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root.")
    args = parser.parse_args(argv)

    errors, summary = validate_routing(args.root.resolve())
    if errors:
        for err in errors:
            print(f"ERROR {err}", file=sys.stderr)
        print(f"RESULT FAIL check_routing: {len(errors)} error(s)")
        return 1
    print(
        f"RESULT PASS check_routing: {summary['routes']} routes, {summary['recipes']} recipes, "
        f"evals {summary['evalPassed']}/{summary['evalTotal']} passed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
