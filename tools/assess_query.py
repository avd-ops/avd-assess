#!/usr/bin/env python3
"""Zero-auth, offline, read-only local query CLI and stdio MCP server for avd-assess.

Standard library only (Python 3.9+); works under `python3 -I` with zero network or
subprocess imports. Reads local repository files or a release bundle verified via
`avd_assess_bundle.check_bundle()`.

  python3 -I tools/assess_query.py --bundle <dir> verify
  python3 -I tools/assess_query.py route "rdp shortpath udp"
  python3 -I tools/assess_query.py search "kerberos" --cloud usgov --limit 5
  python3 -I tools/assess_query.py claim ref:avd-sso#kerberos-server-object
  python3 -I tools/assess_query.py dimension compute.vm-size
  python3 -I tools/assess_query.py endpoints --cloud azure-public --vantage browser
  python3 -I tools/assess_query.py observations --verdict disagrees
  python3 -I tools/assess_query.py --mcp --bundle <dir>

When `--bundle <dir>` is supplied, the bundle manifest and resource hashes are verified
via `avd_assess_bundle.check_bundle()` before answering any query or entering the `--mcp`
loop. Any verification FAIL exits 1 immediately (fail closed).

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import avd_assess_bundle

VALID_CLOUDS = ("commercial", "usgov")
DEFAULT_CLOUDS = ("commercial",)
VALID_ENDPOINT_CLOUDS = ("azure-public", "azure-usgov")
VALID_VANTAGES = ("browser", "device", "host")
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")

ROUTING_LIST_KEYS = (
    "keywords",
    "position_files",
    "taxonomy_files",
    "sot_references",
    "method_checks",
    "recipes",
    "gateway_checks",
)
ROUTING_SCALAR_KEYS = ("id", "intent")

MCP_PROTOCOL_DEFAULT = "2024-11-05"
SERVER_INFO = {"name": "avd-assess-query", "version": "1.0.0"}

MCP_RESOURCES = (
    {
        "uri": "avd-assess://index",
        "name": "index",
        "description": "Pinned references, claims, observations, and gaps (index.json).",
        "mimeType": "application/json",
    },
    {
        "uri": "avd-assess://map",
        "name": "map",
        "description": "Assessment pillars, dimensions, baselines, use cases, benchmarks, and gold standards (map.json).",
        "mimeType": "application/json",
    },
    {
        "uri": "avd-assess://endpoints",
        "name": "endpoints",
        "description": "Required AVD endpoint map for azure-public (endpoints.json).",
        "mimeType": "application/json",
    },
    {
        "uri": "avd-assess://routing",
        "name": "routing",
        "description": "Community intent-to-SOT routing index (routing.json or routing.yaml).",
        "mimeType": "application/json",
    },
)

MCP_TOOLS = (
    {
        "name": "assess_route",
        "description": "Score and return the best matching SOT route for a natural-language AVD query.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "User query or intent text."},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "assess_search",
        "description": "Search references, claims, observations, gaps, dimensions, use cases, benchmarks, and gold standards.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query text."},
                "pillar": {"type": "string", "description": "Optional pillar ID filter."},
                "cloud": {"type": "string", "enum": list(VALID_CLOUDS), "description": "Optional cloud scope filter."},
                "standing": {"type": "string", "description": "Optional standing or claim kind filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Max results (default 20)."},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "assess_get_claim",
        "description": "Resolve a ref:id#claim, ref:id, obs:id, or gap:id token with pin metadata and reverse links.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "Citation token (ref:id#claim, ref:id, obs:id, or gap:id)."},
            },
            "required": ["token"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "assess_get_dimension",
        "description": "Return a map.json dimension row with resolved baseline claims, checks, facts, and landing zone parameters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Dimension ID (for example compute.vm-size)."},
            },
            "required": ["id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "assess_list_endpoints",
        "description": "List AVD endpoint rows filtered by cloud and optional probe vantage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cloud": {"type": "string", "enum": list(VALID_ENDPOINT_CLOUDS), "description": "Endpoint cloud (default azure-public)."},
                "vantage": {"type": "string", "enum": list(VALID_VANTAGES), "description": "Optional probeFrom vantage filter."},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "assess_list_observations",
        "description": "List empirical observations filtered by optional verdict and cloud scope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "verdict": {"type": "string", "description": "Optional verdict filter (agrees, disagrees, extends, not-yet-tested)."},
                "cloud": {"type": "string", "enum": list(VALID_CLOUDS), "description": "Optional cloud scope filter."},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
)


class QueryError(Exception):
    """Expected, user-facing lookup or validation error."""


def _default_root() -> Path:
    candidate = Path(__file__).resolve().parent.parent
    if (candidate / "index.json").is_file():
        return candidate
    return Path.cwd()


# --- Presence-based clouds scope resolver (matches scripts/clouds_scope.py) ---

def _valid_clouds_list(value: Any) -> bool:
    if not isinstance(value, list) or len(value) < 1:
        return False
    if any(not isinstance(item, str) or item not in VALID_CLOUDS for item in value):
        return False
    return len(set(value)) == len(value)


def resolve_ref_clouds(ref: dict) -> tuple:
    """Resolve effective clouds for a reference using key presence, never truthiness."""
    if "clouds" in ref:
        if not _valid_clouds_list(ref["clouds"]):
            return ()
        return tuple(ref["clouds"])
    return DEFAULT_CLOUDS


def resolve_claim_clouds(ref: dict, claim: dict) -> tuple:
    """Resolve effective clouds for a reference claim using key presence, never truthiness."""
    if "clouds" in claim:
        if not _valid_clouds_list(claim["clouds"]):
            return ()
        return tuple(claim["clouds"])
    return resolve_ref_clouds(ref)


def resolve_obs_clouds(obs: dict, ref: dict, claim: dict) -> tuple:
    """Resolve effective clouds for an observation enforcing obs.clouds <= parent claim clouds."""
    parent = resolve_claim_clouds(ref, claim)
    if "clouds" in obs:
        if not _valid_clouds_list(obs["clouds"]):
            return ()
        if not set(obs["clouds"]).issubset(set(parent)):
            return ()
        return tuple(obs["clouds"])
    return parent


# --- Bundle verification (fail closed via avd_assess_bundle.check_bundle) ---

def verify_bundle(bundle_dir: Path, manifest_sha256: str | None = None) -> tuple:
    """Run avd_assess_bundle.check_bundle() and return (ok, results)."""
    results = list(avd_assess_bundle.check_bundle(bundle_dir, manifest_sha256=manifest_sha256, validate=True))
    ok = bool(results) and all(status != "FAIL" for status, _, _ in results)
    return ok, results


def _format_bundle_failure(results: list) -> str:
    for status, cid, detail in results:
        if status == "FAIL":
            return f"{cid}: {detail}"
    return "bundle verification returned no results"


# --- Zero-dep stdlib parser for routing.yaml ---

def _strip_yaml_comment(line: str) -> str:
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if ch in ("'", '"'):
            if quote is None:
                quote = ch
            elif quote == ch:
                quote = None
        elif ch == "#" and quote is None and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _unquote_yaml_scalar(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        inner = v[1:-1]
        if v[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    return v


def _parse_inline_yaml_list(value: str) -> list:
    inner = value.strip()[1:-1].strip()
    if not inner:
        return []
    items = []
    buf = []
    quote = None
    for ch in inner:
        if ch in ("'", '"'):
            if quote is None:
                quote = ch
            elif quote == ch:
                quote = None
            buf.append(ch)
        elif ch == "," and quote is None:
            items.append(_unquote_yaml_scalar("".join(buf)))
            buf = []
        else:
            buf.append(ch)
    if buf:
        items.append(_unquote_yaml_scalar("".join(buf)))
    return [item for item in items if item != ""]


def parse_routing_yaml(text: str) -> dict:
    """Parse the avd-brain-routing/v1 YAML schema using Python stdlib only."""
    doc: dict = {}
    routes: list = []
    in_routes = False
    current_route = None
    current_list_key = None

    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        content = cleaned.strip()

        if indent == 0:
            current_route = None
            current_list_key = None
            if content == "routes:":
                in_routes = True
                doc["routes"] = routes
                continue
            in_routes = False
            if ":" in content:
                key, _, rest = content.partition(":")
                doc[key.strip()] = _unquote_yaml_scalar(rest)
            continue

        if not in_routes:
            continue

        if content.startswith("- "):
            item_body = content[2:].strip()
            if indent <= 2 and ":" in item_body:
                key, _, rest = item_body.partition(":")
                k = key.strip()
                if k == "id":
                    current_route = {
                        "id": _unquote_yaml_scalar(rest),
                        "intent": "",
                    }
                    for lk in ROUTING_LIST_KEYS:
                        current_route[lk] = []
                    routes.append(current_route)
                    current_list_key = None
                    continue
            if current_route is not None and current_list_key is not None:
                current_route[current_list_key].append(_unquote_yaml_scalar(item_body))
            continue

        if current_route is not None and ":" in content:
            key, _, rest = content.partition(":")
            k = key.strip()
            val = rest.strip()
            if k in ROUTING_SCALAR_KEYS:
                current_route[k] = _unquote_yaml_scalar(val)
                current_list_key = None
            elif k in ROUTING_LIST_KEYS:
                if val.startswith("[") and val.endswith("]"):
                    current_route[k] = _parse_inline_yaml_list(val)
                    current_list_key = None
                elif val == "":
                    current_route[k] = []
                    current_list_key = k
                else:
                    current_route[k] = [_unquote_yaml_scalar(val)]
                    current_list_key = None
            else:
                current_list_key = None

    if "routes" not in doc:
        doc["routes"] = routes
    return doc


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise QueryError(f"missing required file: {path.name}") from exc
    except ValueError as exc:
        raise QueryError(f"invalid JSON in {path.name}: {exc}") from exc


def load_routing(root: Path) -> dict:
    """Load routing.json if present, else parse routing.yaml with the zero-dep parser."""
    json_path = root / "routing.json"
    if json_path.is_file():
        return _read_json(json_path)
    yaml_path = root / "routing.yaml"
    if yaml_path.is_file():
        try:
            return parse_routing_yaml(yaml_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise QueryError(f"unable to read routing.yaml: {exc}") from exc
    raise QueryError("routing data not found (expected routing.json or routing.yaml)")


def load_optional_json(path: Path):
    if not path.is_file():
        return None
    return _read_json(path)


# --- Exact match_route scoring (matches scripts/check_routing.py) ---

def match_route(query: str, routing: dict) -> tuple:
    """Return (best_route_or_None, best_score) matching check_routing.match_route scoring."""
    q_lower = query.lower()
    q_tokens = set(TOKEN_RE.findall(q_lower))
    best_route = None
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
    return best_route, best_score


# --- Index helpers ---

def _build_lookup_tables(index_doc: dict, map_doc: dict | None = None) -> dict:
    refs_by_id = {}
    claims_by_token = {}
    obs_by_id = {}
    obs_by_claim = {}
    obs_by_ref = {}
    gaps_by_id = {}

    for ref in index_doc.get("references") or []:
        if not isinstance(ref, dict) or not ref.get("id"):
            continue
        rid = ref["id"]
        refs_by_id[rid] = ref
        for claim in ref.get("claims") or []:
            if isinstance(claim, dict) and claim.get("id"):
                claims_by_token[f"ref:{rid}#{claim['id']}"] = (ref, claim)

    for obs in index_doc.get("observations") or []:
        if not isinstance(obs, dict) or not obs.get("id"):
            continue
        oid = obs["id"]
        obs_by_id[oid] = obs
        ctok = obs.get("claim")
        if isinstance(ctok, str) and ctok:
            obs_by_claim.setdefault(ctok, []).append(obs)
            if ctok.startswith("ref:") and "#" in ctok:
                ref_id = ctok[4:].split("#", 1)[0]
                obs_by_ref.setdefault(ref_id, []).append(obs)

    for gap in index_doc.get("gaps") or []:
        if isinstance(gap, dict) and gap.get("id"):
            gaps_by_id[gap["id"]] = gap

    dims_by_id = {}
    dims_by_token = {}
    if map_doc:
        for dim in map_doc.get("dimensions") or []:
            if not isinstance(dim, dict) or not dim.get("id"):
                continue
            did = dim["id"]
            dims_by_id[did] = dim
            tokens = set()
            for tok in (dim.get("baseline") or {}).get("claims") or []:
                if isinstance(tok, str):
                    tokens.add(tok)
                    if tok.startswith("ref:") and "#" in tok:
                        tokens.add(tok.split("#", 1)[0])
            for tok in dim.get("observations") or []:
                if isinstance(tok, str):
                    tokens.add(tok)
            for tok in tokens:
                dims_by_token.setdefault(tok, []).append(did)

    return {
        "refs_by_id": refs_by_id,
        "claims_by_token": claims_by_token,
        "obs_by_id": obs_by_id,
        "obs_by_claim": obs_by_claim,
        "obs_by_ref": obs_by_ref,
        "gaps_by_id": gaps_by_id,
        "dims_by_id": dims_by_id,
        "dims_by_token": dims_by_token,
    }


def _obs_resolved_clouds(obs: dict, tables: dict) -> tuple:
    ctok = obs.get("claim", "")
    pair = tables["claims_by_token"].get(ctok)
    if pair is None:
        return ()
    return resolve_obs_clouds(obs, pair[0], pair[1])


def _obs_pillars(obs: dict, tables: dict) -> list:
    ctok = obs.get("claim", "")
    pair = tables["claims_by_token"].get(ctok)
    if pair is None:
        return []
    return list(pair[0].get("pillars") or [])


def _dim_clouds(dim: dict, tables: dict) -> tuple:
    if "clouds" in dim:
        return tuple(dim["clouds"]) if _valid_clouds_list(dim["clouds"]) else ()
    found = set()
    has_ref = False
    for tok in (dim.get("baseline") or {}).get("claims") or []:
        if not isinstance(tok, str):
            continue
        pair = tables["claims_by_token"].get(tok)
        if pair is not None:
            has_ref = True
            found.update(resolve_claim_clouds(pair[0], pair[1]))
        elif tok.startswith("ref:") and "#" not in tok:
            ref = tables["refs_by_id"].get(tok[4:])
            if ref is not None:
                has_ref = True
                found.update(resolve_ref_clouds(ref))
    if not has_ref:
        return DEFAULT_CLOUDS
    return tuple(c for c in VALID_CLOUDS if c in found)


def _text_score(q_lower: str, q_tokens: set, item_id: str, title: str, body: str) -> int:
    if not q_lower:
        return 0
    score = 0
    id_l = item_id.lower()
    title_l = title.lower()
    body_l = body.lower()
    if q_lower == id_l:
        score += 10
    elif q_lower in id_l:
        score += 5
    if q_lower in title_l:
        score += 4
    elif q_lower in body_l:
        score += 2
    id_tokens = set(TOKEN_RE.findall(id_l))
    title_tokens = set(TOKEN_RE.findall(title_l))
    body_tokens = set(TOKEN_RE.findall(body_l))
    score += 2 * len(q_tokens & (id_tokens | title_tokens))
    score += len(q_tokens & (body_tokens - id_tokens - title_tokens))
    return score


# --- Query operations ---

def query_route(root: Path, query: str) -> dict:
    routing = load_routing(root)
    matched, score = match_route(query, routing)
    return {
        "query": query,
        "matched": matched is not None,
        "score": score,
        "route": matched,
    }


def query_search(
    root: Path,
    query: str,
    pillar: str | None = None,
    cloud: str | None = None,
    standing: str | None = None,
    limit: int = 20,
) -> dict:
    if cloud is not None and cloud not in VALID_CLOUDS:
        raise QueryError(f"invalid cloud {cloud!r}; expected one of {list(VALID_CLOUDS)}")
    if limit < 1:
        raise QueryError("limit must be >= 1")
    index_doc = _read_json(root / "index.json")
    map_doc = _read_json(root / "map.json")
    tables = _build_lookup_tables(index_doc, map_doc)

    q_lower = query.strip().lower()
    q_tokens = set(TOKEN_RE.findall(q_lower))
    results = []

    def add(kind: str, item_id: str, title: str, snippet: str, clouds: tuple,
            item_pillars: list, item_standing, extra: dict | None = None):
        if pillar is not None and pillar not in item_pillars:
            return
        if cloud is not None and cloud not in clouds:
            return
        if standing is not None and item_standing != standing:
            return
        score = _text_score(q_lower, q_tokens, item_id, title, snippet)
        if score <= 0:
            return
        entry = {
            "kind": kind,
            "id": item_id,
            "title": title,
            "snippet": snippet[:220],
            "score": score,
            "clouds": list(clouds),
        }
        if item_pillars:
            entry["pillars"] = list(item_pillars)
        if item_standing is not None:
            entry["standing"] = item_standing
        if extra:
            entry.update(extra)
        results.append(entry)

    for ref in index_doc.get("references") or []:
        rid = ref.get("id", "")
        rclouds = resolve_ref_clouds(ref)
        rpillars = list(ref.get("pillars") or [])
        claim_kinds = {c.get("kind") for c in ref.get("claims") or [] if isinstance(c, dict) and c.get("kind")}
        ref_standing = standing if (standing is not None and standing in claim_kinds) else None
        if standing is None or ref_standing is not None:
            add(
                "ref",
                f"ref:{rid}",
                ref.get("title", ""),
                ref.get("notes", "") or " ".join(c.get("says", "") for c in ref.get("claims") or [] if isinstance(c, dict)),
                rclouds,
                rpillars,
                ref_standing,
                {"url": ref.get("url", ""), "pin": ref.get("pin", "")},
            )
        for claim in ref.get("claims") or []:
            if not isinstance(claim, dict) or not claim.get("id"):
                continue
            cid = claim["id"]
            cclouds = resolve_claim_clouds(ref, claim)
            add(
                "claim",
                f"ref:{rid}#{cid}",
                ref.get("title", ""),
                claim.get("says", ""),
                cclouds,
                rpillars,
                claim.get("kind"),
                {"url": ref.get("url", ""), "pin": ref.get("pin", "")},
            )

    for obs in index_doc.get("observations") or []:
        if not isinstance(obs, dict) or not obs.get("id"):
            continue
        oid = obs["id"]
        oclouds = _obs_resolved_clouds(obs, tables)
        opillars = _obs_pillars(obs, tables)
        add(
            "obs",
            f"obs:{oid}",
            obs.get("claim", ""),
            obs.get("observed", ""),
            oclouds,
            opillars,
            None,
            {"verdict": obs.get("verdict", ""), "date": obs.get("date", "")},
        )

    for gap in index_doc.get("gaps") or []:
        if not isinstance(gap, dict) or not gap.get("id"):
            continue
        gid = gap["id"]
        gclouds = tuple(gap["clouds"]) if "clouds" in gap and _valid_clouds_list(gap["clouds"]) else DEFAULT_CLOUDS
        linked_dims = tables["dims_by_token"].get(f"gap:{gid}", [])
        gpillars = sorted({
            tables["dims_by_id"][d].get("pillar")
            for d in linked_dims
            if d in tables["dims_by_id"] and tables["dims_by_id"][d].get("pillar")
        })
        add("gap", f"gap:{gid}", gap.get("title", ""), gap.get("title", ""), gclouds, gpillars, "gap")

    for dim in map_doc.get("dimensions") or []:
        if not isinstance(dim, dict) or not dim.get("id"):
            continue
        did = dim["id"]
        base = dim.get("baseline") or {}
        dclouds = _dim_clouds(dim, tables)
        dpillars = [dim["pillar"]] if dim.get("pillar") else []
        add(
            "dimension",
            did,
            dim.get("title", ""),
            f"{dim.get('decides', '')} {base.get('says', '')}".strip(),
            dclouds,
            dpillars,
            base.get("standing"),
            {"area": dim.get("area", "")},
        )

    for uc in map_doc.get("useCases") or []:
        if not isinstance(uc, dict) or not uc.get("id"):
            continue
        uid = uc["id"]
        upillars = sorted({
            tables["dims_by_id"][d].get("pillar")
            for d in (uc.get("dimensions") or [])
            if d in tables["dims_by_id"] and tables["dims_by_id"][d].get("pillar")
        })
        uclouds = tuple(uc["clouds"]) if "clouds" in uc and _valid_clouds_list(uc["clouds"]) else DEFAULT_CLOUDS
        add(
            "useCase",
            uid,
            uc.get("title", ""),
            f"{uc.get('summary', '')} {uc.get('why', '')}".strip(),
            uclouds,
            upillars,
            None,
        )

    for bm in map_doc.get("benchmarks") or []:
        if not isinstance(bm, dict) or not bm.get("id"):
            continue
        bclouds = tuple(bm["clouds"]) if "clouds" in bm and _valid_clouds_list(bm["clouds"]) else DEFAULT_CLOUDS
        add(
            "benchmark",
            bm["id"],
            bm.get("title", ""),
            bm.get("summary", ""),
            bclouds,
            [],
            None,
            {"tier": bm.get("tier", "")},
        )

    for gs in map_doc.get("goldStandards") or []:
        if not isinstance(gs, dict) or not gs.get("metric"):
            continue
        ctok = gs.get("claim", "")
        pair = tables["claims_by_token"].get(ctok)
        if "clouds" in gs and _valid_clouds_list(gs["clouds"]):
            gclouds = tuple(gs["clouds"])
        elif pair is not None:
            gclouds = resolve_claim_clouds(pair[0], pair[1])
        else:
            gclouds = DEFAULT_CLOUDS
        gpillars = list(pair[0].get("pillars") or []) if pair is not None else []
        add(
            "goldStandard",
            gs["metric"],
            gs["metric"],
            gs.get("why", ""),
            gclouds,
            gpillars,
            gs.get("standing"),
            {"claim": ctok, "since": gs.get("since", "")},
        )

    results.sort(key=lambda item: (-item["score"], item["kind"], item["id"]))
    trimmed = results[:limit]
    return {
        "query": query,
        "filters": {"pillar": pillar, "cloud": cloud, "standing": standing, "limit": limit},
        "totalMatches": len(results),
        "results": trimmed,
    }


def query_claim(root: Path, token: str) -> dict:
    index_doc = _read_json(root / "index.json")
    map_doc = _read_json(root / "map.json")
    tables = _build_lookup_tables(index_doc, map_doc)

    if token.startswith("ref:"):
        body = token[4:]
        if "#" in body:
            pair = tables["claims_by_token"].get(token)
            if pair is None:
                raise QueryError(f"unknown claim token: {token}")
            ref, claim = pair
            obs_list = [
                {
                    "id": f"obs:{o['id']}",
                    "verdict": o.get("verdict", ""),
                    "observed": o.get("observed", ""),
                    "clouds": list(resolve_obs_clouds(o, ref, claim)),
                }
                for o in tables["obs_by_claim"].get(token, [])
            ]
            dims = sorted(set(tables["dims_by_token"].get(token, [])))
            return {
                "token": token,
                "type": "claim",
                "referenceId": ref["id"],
                "title": ref.get("title", ""),
                "url": ref.get("url", ""),
                "pin": ref.get("pin", ""),
                "read": ref.get("read", ""),
                "license": ref.get("license", ""),
                "pillars": list(ref.get("pillars") or []),
                "claim": claim,
                "clouds": list(resolve_claim_clouds(ref, claim)),
                "observations": obs_list,
                "dimensions": dims,
            }
        ref = tables["refs_by_id"].get(body)
        if ref is None:
            raise QueryError(f"unknown reference token: {token}")
        obs_list = [
            {
                "id": f"obs:{o['id']}",
                "claim": o.get("claim", ""),
                "verdict": o.get("verdict", ""),
                "clouds": list(_obs_resolved_clouds(o, tables)),
            }
            for o in tables["obs_by_ref"].get(body, [])
        ]
        dims = sorted(set(tables["dims_by_token"].get(token, [])))
        return {
            "token": token,
            "type": "reference",
            "id": ref["id"],
            "title": ref.get("title", ""),
            "url": ref.get("url", ""),
            "pin": ref.get("pin", ""),
            "read": ref.get("read", ""),
            "license": ref.get("license", ""),
            "areas": list(ref.get("areas") or []),
            "pillars": list(ref.get("pillars") or []),
            "clouds": list(resolve_ref_clouds(ref)),
            "claims": [
                {
                    "id": f"ref:{ref['id']}#{c['id']}",
                    "kind": c.get("kind", ""),
                    "says": c.get("says", ""),
                    "clouds": list(resolve_claim_clouds(ref, c)),
                }
                for c in ref.get("claims") or []
                if isinstance(c, dict) and c.get("id")
            ],
            "observations": obs_list,
            "dimensions": dims,
        }

    if token.startswith("obs:"):
        oid = token[4:]
        obs = tables["obs_by_id"].get(oid)
        if obs is None:
            raise QueryError(f"unknown observation token: {token}")
        parent_tok = obs.get("claim", "")
        parent_pair = tables["claims_by_token"].get(parent_tok)
        parent_meta = None
        if parent_pair is not None:
            p_ref, p_claim = parent_pair
            parent_meta = {
                "token": parent_tok,
                "url": p_ref.get("url", ""),
                "pin": p_ref.get("pin", ""),
                "read": p_ref.get("read", ""),
                "says": p_claim.get("says", ""),
            }
        dims = sorted(set(tables["dims_by_token"].get(token, [])))
        return {
            "token": token,
            "type": "observation",
            "observation": obs,
            "clouds": list(_obs_resolved_clouds(obs, tables)),
            "parent": parent_meta,
            "dimensions": dims,
        }

    if token.startswith("gap:"):
        gid = token[4:]
        gap = tables["gaps_by_id"].get(gid)
        if gap is None:
            raise QueryError(f"unknown gap token: {token}")
        gclouds = tuple(gap["clouds"]) if "clouds" in gap and _valid_clouds_list(gap["clouds"]) else DEFAULT_CLOUDS
        dims = sorted(set(tables["dims_by_token"].get(token, [])))
        return {
            "token": token,
            "type": "gap",
            "gap": gap,
            "clouds": list(gclouds),
            "dimensions": dims,
        }

    raise QueryError(f"invalid citation token {token!r}; expected ref:, obs:, or gap: prefix")


def query_dimension(root: Path, dim_id: str) -> dict:
    index_doc = _read_json(root / "index.json")
    map_doc = _read_json(root / "map.json")
    method_doc = load_optional_json(root / "method.json") or {}
    tables = _build_lookup_tables(index_doc, map_doc)

    dim = tables["dims_by_id"].get(dim_id)
    if dim is None:
        raise QueryError(f"unknown dimension: {dim_id}")

    checks_by_id = {
        c["id"]: c for c in (method_doc.get("checks") or []) if isinstance(c, dict) and c.get("id")
    }
    lz_params = (map_doc.get("landingZone") or {}).get("parameters") or {}
    if isinstance(lz_params, list):
        lz_map = {p["name"]: p for p in lz_params if isinstance(p, dict) and p.get("name")}
    elif isinstance(lz_params, dict):
        lz_map = lz_params
    else:
        lz_map = {}

    baseline = dim.get("baseline") or {}
    resolved_claims = []
    for tok in baseline.get("claims") or []:
        if not isinstance(tok, str):
            continue
        pair = tables["claims_by_token"].get(tok)
        if pair is not None:
            ref, claim = pair
            resolved_claims.append({
                "token": tok,
                "url": ref.get("url", ""),
                "pin": ref.get("pin", ""),
                "read": ref.get("read", ""),
                "kind": claim.get("kind", ""),
                "says": claim.get("says", ""),
                "clouds": list(resolve_claim_clouds(ref, claim)),
            })
        elif tok.startswith("gap:") and tok[4:] in tables["gaps_by_id"]:
            gap = tables["gaps_by_id"][tok[4:]]
            resolved_claims.append({"token": tok, "type": "gap", "title": gap.get("title", "")})
        elif tok.startswith("ref:") and tok[4:] in tables["refs_by_id"]:
            ref = tables["refs_by_id"][tok[4:]]
            resolved_claims.append({
                "token": tok,
                "url": ref.get("url", ""),
                "pin": ref.get("pin", ""),
                "read": ref.get("read", ""),
                "clouds": list(resolve_ref_clouds(ref)),
            })
        else:
            resolved_claims.append({"token": tok, "missing": True})

    resolved_obs = []
    for tok in dim.get("observations") or []:
        if isinstance(tok, str) and tok.startswith("obs:") and tok[4:] in tables["obs_by_id"]:
            obs = tables["obs_by_id"][tok[4:]]
            resolved_obs.append({
                "token": tok,
                "verdict": obs.get("verdict", ""),
                "observed": obs.get("observed", ""),
                "clouds": list(_obs_resolved_clouds(obs, tables)),
            })

    home = dim.get("home") or {}
    resolved_checks = []
    for cid in home.get("checks") or []:
        chk = checks_by_id.get(cid)
        if chk is not None:
            resolved_checks.append({
                "id": chk["id"],
                "plane": chk.get("plane", ""),
                "title": chk.get("title", ""),
                "pillar": chk.get("pillar", ""),
                "severity": chk.get("severity", ""),
                "facts": list(chk.get("facts") or []),
            })
        else:
            resolved_checks.append({"id": cid, "missing": True})

    lz_names = list(dim.get("landingZone") or [])
    resolved_lz = [
        {"name": name, "detail": lz_map[name]} if name in lz_map else {"name": name}
        for name in lz_names
    ]

    return {
        "dimension": dim,
        "clouds": list(_dim_clouds(dim, tables)),
        "resolvedBaselineClaims": resolved_claims,
        "resolvedObservations": resolved_obs,
        "resolvedChecks": resolved_checks,
        "facts": list(home.get("facts") or []),
        "landingZoneParameters": resolved_lz,
    }


def query_endpoints(root: Path, cloud: str = "azure-public", vantage: str | None = None) -> dict:
    if cloud not in VALID_ENDPOINT_CLOUDS:
        raise QueryError(f"invalid endpoint cloud {cloud!r}; expected one of {list(VALID_ENDPOINT_CLOUDS)}")
    if vantage is not None and vantage not in VALID_VANTAGES:
        raise QueryError(f"invalid vantage {vantage!r}; expected one of {list(VALID_VANTAGES)}")
    filename = "endpoints.json" if cloud == "azure-public" else "endpoints-usgov.json"
    ep_path = root / filename
    if not ep_path.is_file():
        raise QueryError(f"endpoint map not available for {cloud}: missing {filename}")
    doc = _read_json(ep_path)
    endpoints = list(doc.get("endpoints") or [])
    if vantage is not None:
        endpoints = [ep for ep in endpoints if vantage in (ep.get("probeFrom") or [])]
    return {
        "cloud": cloud,
        "source": filename,
        "vantage": vantage,
        "count": len(endpoints),
        "endpoints": endpoints,
    }


def query_observations(root: Path, verdict: str | None = None, cloud: str | None = None) -> dict:
    if cloud is not None and cloud not in VALID_CLOUDS:
        raise QueryError(f"invalid cloud {cloud!r}; expected one of {list(VALID_CLOUDS)}")
    index_doc = _read_json(root / "index.json")
    tables = _build_lookup_tables(index_doc)
    items = []
    for obs in index_doc.get("observations") or []:
        if not isinstance(obs, dict) or not obs.get("id"):
            continue
        if verdict is not None and obs.get("verdict") != verdict:
            continue
        oclouds = _obs_resolved_clouds(obs, tables)
        if cloud is not None and cloud not in oclouds:
            continue
        entry = dict(obs)
        entry["clouds"] = list(oclouds)
        items.append(entry)
    return {
        "filters": {"verdict": verdict, "cloud": cloud},
        "count": len(items),
        "observations": items,
    }


def read_mcp_resource(root: Path, uri: str) -> dict:
    if uri == "avd-assess://index":
        text = json.dumps(_read_json(root / "index.json"), ensure_ascii=True)
    elif uri == "avd-assess://map":
        text = json.dumps(_read_json(root / "map.json"), ensure_ascii=True)
    elif uri == "avd-assess://endpoints":
        text = json.dumps(_read_json(root / "endpoints.json"), ensure_ascii=True)
    elif uri == "avd-assess://routing":
        text = json.dumps(load_routing(root), ensure_ascii=True)
    else:
        raise QueryError(f"unknown resource URI: {uri}")
    return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}


# --- MCP stdio JSON-RPC 2.0 server (Content-Length and newline-delimited) ---

def _read_rpc_message(stream) -> tuple:
    """Read one JSON-RPC message from a binary stream. Returns (mode, raw_bytes) or (None, None) on EOF."""
    while True:
        line = stream.readline()
        if not line:
            return None, None
        stripped = line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if lower.startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                raise ValueError("invalid Content-Length header") from exc
            if length < 0:
                raise ValueError("negative Content-Length header")
            while True:
                hdr = stream.readline()
                if not hdr:
                    raise ValueError("unexpected EOF in headers")
                if hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if len(body) != length:
                raise ValueError("truncated Content-Length body")
            return "framed", body
        return "line", stripped


def _write_rpc_message(stream, mode: str, payload: dict) -> None:
    encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if mode == "framed":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def _call_mcp_tool(root: Path, name: str, args: dict) -> dict:
    if not isinstance(args, dict):
        raise QueryError("tool arguments must be an object")
    if name == "assess_route":
        q = args.get("query")
        if not isinstance(q, str) or not q.strip():
            raise QueryError("assess_route requires non-empty string 'query'")
        return query_route(root, q)
    if name == "assess_search":
        q = args.get("query")
        if not isinstance(q, str):
            raise QueryError("assess_search requires string 'query'")
        limit = args.get("limit", 20)
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise QueryError("assess_search 'limit' must be an integer")
        return query_search(
            root,
            q,
            pillar=args.get("pillar"),
            cloud=args.get("cloud"),
            standing=args.get("standing"),
            limit=limit,
        )
    if name == "assess_get_claim":
        tok = args.get("token")
        if not isinstance(tok, str) or not tok.strip():
            raise QueryError("assess_get_claim requires non-empty string 'token'")
        return query_claim(root, tok.strip())
    if name == "assess_get_dimension":
        did = args.get("id")
        if not isinstance(did, str) or not did.strip():
            raise QueryError("assess_get_dimension requires non-empty string 'id'")
        return query_dimension(root, did.strip())
    if name == "assess_list_endpoints":
        return query_endpoints(
            root,
            cloud=args.get("cloud", "azure-public"),
            vantage=args.get("vantage"),
        )
    if name == "assess_list_observations":
        return query_observations(
            root,
            verdict=args.get("verdict"),
            cloud=args.get("cloud"),
        )
    raise QueryError(f"unknown tool: {name}")


def _handle_rpc_request(root: Path, msg: dict):
    """Handle one JSON-RPC 2.0 object. Returns response dict or None for notifications."""
    method = msg.get("method")
    msg_id = msg.get("id")
    is_notification = "id" not in msg

    if not isinstance(method, str):
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32600, "message": "Invalid Request"}}

    params = msg.get("params")
    if params is None:
        params = {}

    if method == "notifications/initialized":
        return None
    if is_notification and method.startswith("notifications/"):
        return None

    if method == "initialize":
        proto = params.get("protocolVersion") if isinstance(params, dict) else None
        if not isinstance(proto, str) or not proto:
            proto = MCP_PROTOCOL_DEFAULT
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": list(MCP_TOOLS)}}
    if method == "tools/call":
        tname = params.get("name") if isinstance(params, dict) else None
        targs = params.get("arguments", {}) if isinstance(params, dict) else {}
        if not isinstance(tname, str):
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Missing tool name"}}
        try:
            data = _call_mcp_tool(root, tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=True)}],
                    "isError": False,
                },
            }
        except QueryError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": str(exc)}],
                    "isError": True,
                },
            }
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": list(MCP_RESOURCES)}}
    if method == "resources/read":
        uri = params.get("uri") if isinstance(params, dict) else None
        if not isinstance(uri, str) or not uri:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Missing resource uri"}}
        try:
            res = read_mcp_resource(root, uri)
            return {"jsonrpc": "2.0", "id": msg_id, "result": res}
        except QueryError as exc:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32002, "message": str(exc)}}

    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def run_mcp_server(root: Path, stdin=None, stdout=None) -> int:
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    while True:
        try:
            mode, raw = _read_rpc_message(in_stream)
        except ValueError as exc:
            _write_rpc_message(out_stream, "line", {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            })
            return 1
        if mode is None:
            return 0
        try:
            msg = json.loads(raw.decode("utf-8"))
        except ValueError:
            _write_rpc_message(out_stream, mode, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            })
            continue
        if not isinstance(msg, dict):
            _write_rpc_message(out_stream, mode, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            })
            continue
        resp = _handle_rpc_request(root, msg)
        if resp is not None:
            _write_rpc_message(out_stream, mode, resp)


# --- Human-readable output formatters ---

def _print_json(data: dict) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=True))


def _print_text(command: str, data: dict) -> None:
    if command == "route":
        route = data.get("route")
        if not route:
            print(f"No route matched query: {data['query']}")
            return
        print(f"Route: {route['id']} (score {data['score']})")
        print(f"Intent: {route.get('intent', '')}")
        if route.get("sot_references"):
            print("SOT references: " + ", ".join(route["sot_references"]))
        if route.get("recipes"):
            print("Recipes: " + ", ".join(route["recipes"]))
        if route.get("method_checks"):
            print("Method checks: " + ", ".join(route["method_checks"]))
        return
    if command == "search":
        print(f"Matches: {data['totalMatches']} (showing {len(data['results'])})")
        for item in data["results"]:
            clouds = ",".join(item.get("clouds") or [])
            print(f"- [{item['kind']}] {item['id']} (score {item['score']}, clouds: {clouds}) - {item['title']}")
            if item.get("snippet") and item["snippet"] != item["title"]:
                print(f"  {item['snippet']}")
        return
    if command == "claim":
        print(f"{data['token']} ({data['type']})")
        if data.get("title"):
            print(f"Title: {data['title']}")
        if data.get("url"):
            print(f"URL: {data['url']}")
        if data.get("pin"):
            print(f"Pin: {data['pin']}")
        if data.get("read"):
            print(f"Read: {data['read']}")
        print("Clouds: " + ", ".join(data.get("clouds") or []))
        if data["type"] == "claim":
            print(f"Says: {data['claim'].get('says', '')}")
        if data.get("observations"):
            print(f"Observations ({len(data['observations'])}): " + ", ".join(o["id"] for o in data["observations"]))
        if data.get("dimensions"):
            print("Dimensions: " + ", ".join(data["dimensions"]))
        return
    if command == "dimension":
        dim = data["dimension"]
        print(f"{dim['id']} ({dim.get('pillar', '')} / {dim.get('area', '')})")
        print(f"Title: {dim.get('title', '')}")
        print(f"Decides: {dim.get('decides', '')}")
        print("Clouds: " + ", ".join(data.get("clouds") or []))
        print(f"Baseline claims ({len(data['resolvedBaselineClaims'])}): " +
              ", ".join(c["token"] for c in data["resolvedBaselineClaims"]))
        if data["resolvedChecks"]:
            print("Checks: " + ", ".join(c["id"] for c in data["resolvedChecks"]))
        if data["facts"]:
            print("Facts: " + ", ".join(data["facts"]))
        if data["landingZoneParameters"]:
            print("Landing zone: " + ", ".join(p["name"] for p in data["landingZoneParameters"]))
        return
    if command == "endpoints":
        print(f"Endpoints ({data['cloud']}, vantage={data['vantage'] or 'all'}): {data['count']}")
        for ep in data["endpoints"]:
            target = ep.get("host") or ep.get("serviceTag") or ep.get("kind", "")
            print(f"- {ep['id']} {ep.get('protocol', '')}/{ep.get('port', '')} {target} ({ep.get('verdict', '')})")
        return
    if command == "observations":
        print(f"Observations: {data['count']}")
        for obs in data["observations"]:
            clouds = ",".join(obs.get("clouds") or [])
            print(f"- obs:{obs['id']} [{obs.get('verdict', '')}] -> {obs.get('claim', '')} (clouds: {clouds})")
        return
    _print_json(data)


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", help="Repository or bundle root directory.")
    ap.add_argument("--bundle", help="Release bundle directory (verified via avd_assess_bundle.check_bundle()).")
    ap.add_argument("--manifest-sha256", help="Optional SHA-256 pin for datapackage.json when verifying --bundle.")
    ap.add_argument("--json", action="store_true", help="Emit JSON output.")
    ap.add_argument("--mcp", action="store_true", help="Run stdio JSON-RPC 2.0 MCP server mode.")

    sub = ap.add_subparsers(dest="command")

    p_verify = sub.add_parser("verify", help="Verify --bundle integrity via avd_assess_bundle.check_bundle().")
    p_verify.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_route = sub.add_parser("route", help="Match a query to the best SOT route.")
    p_route.add_argument("query", help="Query or intent string.")
    p_route.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_search = sub.add_parser("search", help="Search index.json and map.json.")
    p_search.add_argument("query", help="Search string.")
    p_search.add_argument("--pillar", help="Filter by pillar ID.")
    p_search.add_argument("--cloud", choices=VALID_CLOUDS, help="Filter by cloud scope.")
    p_search.add_argument("--standing", help="Filter by standing or claim kind.")
    p_search.add_argument("--limit", type=int, default=20, help="Maximum number of results (default 20).")
    p_search.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_claim = sub.add_parser("claim", help="Resolve ref:id#claim, ref:id, obs:id, or gap:id.")
    p_claim.add_argument("token", help="Citation token.")
    p_claim.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_dim = sub.add_parser("dimension", help="Resolve a map.json dimension row.")
    p_dim.add_argument("id", help="Dimension ID.")
    p_dim.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_ep = sub.add_parser("endpoints", help="List AVD endpoint rows.")
    p_ep.add_argument("--cloud", choices=VALID_ENDPOINT_CLOUDS, default="azure-public", help="Endpoint cloud.")
    p_ep.add_argument("--vantage", choices=VALID_VANTAGES, help="Filter by probeFrom vantage.")
    p_ep.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_obs = sub.add_parser("observations", help="List empirical observations.")
    p_obs.add_argument("--verdict", help="Filter by verdict.")
    p_obs.add_argument("--cloud", choices=VALID_CLOUDS, help="Filter by cloud scope.")
    p_obs.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    return ap


def main(argv=None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)
    as_json = bool(getattr(args, "json", False))

    if args.bundle:
        data_root = Path(args.bundle).resolve()
    elif args.root:
        data_root = Path(args.root).resolve()
    else:
        data_root = _default_root()

    if args.command == "verify":
        target = Path(args.bundle).resolve() if args.bundle else data_root
        ok, results = verify_bundle(target, manifest_sha256=args.manifest_sha256)
        if as_json:
            _print_json({
                "ok": ok,
                "bundle": str(target),
                "checks": [{"status": s, "id": cid, "detail": d} for s, cid, d in results],
            })
        else:
            for status, cid, detail in results:
                print(f"RESULT {status} {cid}: {detail}")
            print(f"RESULT {'PASS' if ok else 'FAIL'} verify: {target.name}")
        return 0 if ok else 1

    # Fail closed before answering any query or entering MCP loop when --bundle is given.
    if args.bundle:
        ok, results = verify_bundle(data_root, manifest_sha256=args.manifest_sha256)
        if not ok:
            reason = _format_bundle_failure(results)
            print(f"RESULT FAIL bundle verification failed: {reason}", file=sys.stderr)
            return 1

    if args.mcp:
        return run_mcp_server(data_root)

    if not args.command:
        ap.error("a subcommand or --mcp is required")

    try:
        if args.command == "route":
            data = query_route(data_root, args.query)
        elif args.command == "search":
            data = query_search(
                data_root,
                args.query,
                pillar=args.pillar,
                cloud=args.cloud,
                standing=args.standing,
                limit=args.limit,
            )
        elif args.command == "claim":
            data = query_claim(data_root, args.token)
        elif args.command == "dimension":
            data = query_dimension(data_root, args.id)
        elif args.command == "endpoints":
            data = query_endpoints(data_root, cloud=args.cloud, vantage=args.vantage)
        elif args.command == "observations":
            data = query_observations(data_root, verdict=args.verdict, cloud=args.cloud)
        else:
            ap.error(f"unknown command: {args.command}")
            return 2
    except QueryError as exc:
        if as_json:
            _print_json({"error": str(exc)})
        else:
            print(f"ERROR {exc}", file=sys.stderr)
        return 1

    if as_json:
        _print_json(data)
    else:
        _print_text(args.command, data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
