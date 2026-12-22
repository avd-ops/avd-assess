#!/usr/bin/env python3
"""Presence-based clouds scope resolver and v1-compatible index projection (pure stdlib).

Implements the single normative clouds resolver from avd-ops/docs/sot-claim-verification-spec.md
section 3.2:
- Reference claim: claim.clouds (if key present) -> ref.clouds (if key present) -> ("commercial",).
- Observation: obs.clouds (if key present) -> parent claim resolved clouds.
- Subset rule: when obs.clouds is present, every cloud must be in the parent claim's resolved
  clouds (rejecting silent scope expansion).
- Never falls back on truthiness: explicit None or [] raises ValueError.

Also provides project_index_v1_compat() so strict pre-Phase-1 consumers validating against
additionalProperties: false can read a v1 projection while upgrading their vendored schema.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware, ServiceNow or Microsoft.
"""
import copy
import re

VALID_CLOUDS = ("commercial", "usgov")
DEFAULT_CLOUDS = ("commercial",)
ANCHOR_RE = re.compile(r"^#[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_clouds_value(value):
    """Return an error string if value is not a non-empty, unique list of valid cloud IDs."""
    if not isinstance(value, list):
        return f"clouds must be a list of valid cloud IDs, got {type(value).__name__}"
    if len(value) < 1:
        return "clouds must not be empty"
    for item in value:
        if not isinstance(item, str) or item not in VALID_CLOUDS:
            return f"clouds contains invalid value {item!r}; allowed: {list(VALID_CLOUDS)}"
    if len(set(value)) != len(value):
        return f"clouds must contain unique items, got {value!r}"
    return None


def resolve_ref_clouds(ref):
    """Resolve effective clouds for a reference using key presence, never truthiness."""
    if "clouds" in ref:
        err = validate_clouds_value(ref["clouds"])
        if err:
            raise ValueError(f"reference {ref.get('id', '?')}: {err}")
        return tuple(ref["clouds"])
    return DEFAULT_CLOUDS


def resolve_claim_clouds(ref, claim):
    """Resolve effective clouds for a reference claim using key presence, never truthiness."""
    if "clouds" in claim:
        err = validate_clouds_value(claim["clouds"])
        if err:
            raise ValueError(f"claim {ref.get('id', '?')}#{claim.get('id', '?')}: {err}")
        return tuple(claim["clouds"])
    return resolve_ref_clouds(ref)


def resolve_obs_clouds(obs, ref, claim):
    """Resolve effective clouds for an observation and enforce obs.clouds <= parent claim clouds."""
    parent = resolve_claim_clouds(ref, claim)
    if "clouds" in obs:
        err = validate_clouds_value(obs["clouds"])
        if err:
            raise ValueError(f"observation {obs.get('id', '?')}: {err}")
        extra = [c for c in obs["clouds"] if c not in parent]
        if extra:
            raise ValueError(
                f"observation {obs.get('id', '?')}: clouds {obs['clouds']!r} expands beyond "
                f"parent claim {obs.get('claim', '?')} clouds {list(parent)!r} (extra: {extra!r})"
            )
        return tuple(obs["clouds"])
    return parent


def project_index_v1_compat(index_doc):
    """Return a deep copy of index_doc with Phase 1 optional clouds/anchor keys stripped.

    Supports strict pre-Phase-1 consumers that validate index.json with additionalProperties: false
    while they coordinate schema upgrades.
    """
    projected = copy.deepcopy(index_doc)
    for ref in projected.get("references") or []:
        if isinstance(ref, dict):
            ref.pop("clouds", None)
            for claim in ref.get("claims") or []:
                if isinstance(claim, dict):
                    claim.pop("clouds", None)
                    claim.pop("anchor", None)
    for obs in projected.get("observations") or []:
        if isinstance(obs, dict):
            obs.pop("clouds", None)
    return projected
