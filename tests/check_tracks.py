#!/usr/bin/env python3
"""Checks tracks.yaml (methods/design-tracks.md, gap:design-tracks): schema string, unique IDs,
required keys, valid standings/planes/tiers, and that every cited ref:/obs:/gap: claim exists.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PATH = ROOT / "tracks.yaml"
PLANES = {"azure", "entra", "intune", "m365", "power-platform"}
QUAD_STANDINGS = {"valid", "anti-pattern"}
PRIOR_STANDINGS = {"prior", "candidate", "gold"}
E5_TIERS = {"e5", "e7"}
SUBSTITUTES = {"siem", "edr", "dlp", "identity-governance", "alert-paging", None}
LICENSE_TIERS = {"floor", "e5", "e7"}
INFRA_POSTURES = {"near-zero", "enterprise"}

errors = []


def err(msg):
    errors.append(f"tracks.yaml: {msg}")


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


known = set()
for p in (ROOT / "references").glob("*.yaml"):
    ref = load(p)
    known.add(f"ref:{ref.get('id')}")
    known.update(f"ref:{ref.get('id')}#{c['id']}" for c in ref.get("claims") or [] if c.get("id"))
known.update(f"obs:{p.stem}" for p in (ROOT / "observations").glob("*.yaml"))
known.update(f"gap:{p.stem}" for p in (ROOT / "gaps").glob("*.md") if p.stem != "README")


def check_claims(where, item):
    claims = item.get("claims") or []
    if not claims:
        err(f"{where}: cites nothing")
    for c in claims:
        if c not in known:
            err(f"{where}: cites {c}, which does not exist")


def check_unique(section, items):
    seen = set()
    for item in items:
        iid = item.get("id")
        if not iid:
            err(f"{section}: entry missing id")
        elif iid in seen:
            err(f"{section}: duplicate id {iid!r}")
        seen.add(iid)


doc = load(PATH)
if doc.get("schema") != "avd-assess-tracks/v1":
    err("schema must be avd-assess-tracks/v1")

axes = doc.get("axes") or {}
if set(axes.get("licenseTier") or []) != LICENSE_TIERS:
    err(f"axes.licenseTier must equal {sorted(LICENSE_TIERS)}")
if set(axes.get("infraPosture") or []) != INFRA_POSTURES:
    err(f"axes.infraPosture must equal {sorted(INFRA_POSTURES)}")

quads = doc.get("quadrants") or []
if len(quads) != 4:
    err(f"expected 4 quadrants, found {len(quads)}")
check_unique("quadrants", quads)
for q in quads:
    where = f"quadrant {q.get('id')}"
    for k in ("id", "title", "licenseTier", "infraPosture", "standing", "deployerGuidance", "summary"):
        if not q.get(k):
            err(f"{where}: missing {k}")
    if q.get("licenseTier") not in LICENSE_TIERS:
        err(f"{where}: invalid licenseTier {q.get('licenseTier')!r}")
    if q.get("infraPosture") not in INFRA_POSTURES:
        err(f"{where}: invalid infraPosture {q.get('infraPosture')!r}")
    if q.get("standing") not in QUAD_STANDINGS:
        err(f"{where}: invalid standing {q.get('standing')!r}")
    check_claims(where, q)

traps = doc.get("traps") or []
if len(traps) < 5:
    err(f"expected at least 5 traps, found {len(traps)}")
check_unique("traps", traps)
for t in traps:
    where = f"trap {t.get('id')}"
    for k in ("id", "outcome", "plane", "rule"):
        if not t.get(k):
            err(f"{where}: missing {k}")
    if t.get("outcome") != "gap":
        err(f"{where}: trap outcome must be 'gap'")
    if t.get("plane") not in PLANES:
        err(f"{where}: invalid plane {t.get('plane')!r}")
    check_claims(where, t)

priors = doc.get("priors") or []
if not priors:
    err("priors must be non-empty")
check_unique("priors", priors)
for pr in priors:
    where = f"prior {pr.get('id')}"
    for k in ("id", "metric", "unit", "standing", "calibration"):
        if not pr.get(k):
            err(f"{where}: missing {k}")
    if not isinstance(pr.get("value"), (int, float)):
        err(f"{where}: value must be numeric")
    if pr.get("standing") not in PRIOR_STANDINGS:
        err(f"{where}: invalid standing {pr.get('standing')!r}")
    check_claims(where, pr)

controls = doc.get("e5Controls") or []
if not controls:
    err("e5Controls must be non-empty")
check_unique("e5Controls", controls)
for c in controls:
    where = f"e5Control {c.get('id')}"
    for k in ("id", "tier", "plane", "title"):
        if not c.get(k):
            err(f"{where}: missing {k}")
    if c.get("tier") not in E5_TIERS:
        err(f"{where}: invalid tier {c.get('tier')!r}")
    if c.get("plane") not in PLANES:
        err(f"{where}: invalid plane {c.get('plane')!r}")
    if c.get("substituteCategory") not in SUBSTITUTES:
        err(f"{where}: invalid substituteCategory {c.get('substituteCategory')!r}")
    check_claims(where, c)

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print(
    f"RESULT PASS tracks.yaml ({len(quads)} quadrants, {len(traps)} traps, "
    f"{len(priors)} priors, {len(controls)} e5Controls)"
)
