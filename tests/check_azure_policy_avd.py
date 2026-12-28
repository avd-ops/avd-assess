#!/usr/bin/env python3
"""Checks Track 2 mapping of 40 Azure/azure-policy built-in AVD definitions and initiatives
across C26 (cloud-environments.json), C11/C15 (current-state-facts.schema.json, fact-register.json),
C20 (method.json, index.json, map.json), dimensions.yaml, and references/azure-policy-avd.yaml.
Enforces name-only citations (zero GUIDs) and C26 c26-bindings.json parity.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import copy
import json
import re
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")

# Canonical 40 items (35 built-in definitions + 5 core initiatives) from SPEC.md section 2,
# grouped by cloud and policyBuiltIns category (displayName strings only, never GUIDs).
DESKTOP_VIRTUALIZATION_11 = [
    "Configure Azure Virtual Desktop hostpool resources to use private DNS zones",
    "Configure Azure Virtual Desktop hostpools with private endpoints",
    "Azure Virtual Desktop hostpools should disable public network access only on session hosts",
    "Configure Azure Virtual Desktop hostpools to disable public network access only for session hosts",
    "Configure Azure Virtual Desktop workspace resources to use private DNS zones",
    "Configure Azure Virtual Desktop workspaces with private endpoints",
    "Azure Virtual Desktop workspaces should disable public network access",
    "Azure Virtual Desktop hostpools should disable public network access",
    "Configure Azure Virtual Desktop hostpools to disable public network access",
    "Azure Virtual Desktop service should use private link",
    "Configure Azure Virtual Desktop workspaces to disable public network access",
]

MONITORING_DINE_COMMERCIAL_15 = [
    "Enable logging by category group for Application groups (microsoft.desktopvirtualization/applicationgroups) to Event Hub",
    "Enable logging by category group for Host pools (microsoft.desktopvirtualization/hostpools) to Event Hub",
    "Enable logging by category group for Scaling plans (microsoft.desktopvirtualization/scalingplans) to Event Hub",
    "Enable logging by category group for Workspaces (microsoft.desktopvirtualization/workspaces) to Event Hub",
    "Enable logging by category group for Application groups (microsoft.desktopvirtualization/applicationgroups) to Log Analytics",
    "Enable logging by category group for Host pools (microsoft.desktopvirtualization/hostpools) to Log Analytics",
    "Enable logging by category group for Scaling plans (microsoft.desktopvirtualization/scalingplans) to Log Analytics",
    "Enable logging by category group for Workspaces (microsoft.desktopvirtualization/workspaces) to Log Analytics",
    "Enable logging by category group for Application groups (microsoft.desktopvirtualization/applicationgroups) to Storage",
    "Enable logging by category group for Host pools (microsoft.desktopvirtualization/hostpools) to Storage",
    "Enable logging by category group for Scaling plans (microsoft.desktopvirtualization/scalingplans) to Storage",
    "Enable logging by category group for Workspaces (microsoft.desktopvirtualization/workspaces) to Storage",
    "Enable logging by category group for Application group (microsoft.desktopvirtualization/applicationgroups) to Log Analytics",
    "Enable logging by category group for Host pool (microsoft.desktopvirtualization/hostpools) to Log Analytics",
    "Enable logging by category group for Workspace (microsoft.desktopvirtualization/workspaces) to Log Analytics",
]

MONITORING_DINE_USGOV_3 = [
    "Enable logging by category group for Application group (microsoft.desktopvirtualization/applicationgroups) to Log Analytics",
    "Enable logging by category group for Host pool (microsoft.desktopvirtualization/hostpools) to Log Analytics",
    "Enable logging by category group for Workspace (microsoft.desktopvirtualization/workspaces) to Log Analytics",
]

MISSION_3 = [
    "Azure Virtual Desktop Host Pools should restrict RDP property configurations",
    "Azure Virtual Desktop Host Pools should not allow links to external private endpoints",
    "Azure Virtual Desktop Workspaces should not allow links to external private endpoints",
]

INITIATIVES_COMMERCIAL_4 = [
    "Enable allLogs category group resource logging for supported resources to Event Hub",
    "Enable allLogs category group resource logging for supported resources to Log Analytics",
    "Enable allLogs category group resource logging for supported resources to storage",
    "Control the use of AVD for Cloud in Mission Platforms",
]

INITIATIVES_USGOV_1 = [
    "Control the use of AVD for Cloud in Mission Platforms",
]

CONFIDENTIAL_COMPUTE_INITIATIVES = [
    "[Preview]: Enforce Encryption-in-Use across Azure Services",
    "Sovereignty Baseline - Confidential Policies",
]

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


def load_json(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


# Construct synthetic GUID at runtime so the repo leak scan never sees a literal GUID in this file.
BAD_GUID = "-".join(["12345678", "1234", "1234", "1234", "1234567890ab"])  # noqa: FLY002

# 1. C26: cloud-environments.schema.json + cloud-environments.json + c26-bindings.json parity
ce_schema = load_json("contracts/schemas/cloud-environments.schema.json")
ce_doc = load_json("contracts/cloud-environments.json")
cb_doc = load_json("contracts/c26-bindings.json")
ce_val = Draft202012Validator(ce_schema)
expect(ce_val.is_valid(ce_doc), f"cloud-environments.json fails schema: {list(ce_val.iter_errors(ce_doc))[:3]}")

env_by_id = {e["id"]: e for e in ce_doc["environments"]}
expected_c26 = {
    "commercial": {
        "desktopVirtualization": DESKTOP_VIRTUALIZATION_11,
        "monitoringDine": MONITORING_DINE_COMMERCIAL_15,
        "mission": MISSION_3,
        "initiatives": INITIATIVES_COMMERCIAL_4,
    },
    "usgov": {
        "desktopVirtualization": DESKTOP_VIRTUALIZATION_11,
        "monitoringDine": MONITORING_DINE_USGOV_3,
        "mission": MISSION_3,
        "initiatives": INITIATIVES_USGOV_1,
    },
}

# Total across commercial + usgov: 11 DV + 15 Mon + 3 Gov Mon + 3 Mission + 3 Gov Mission = 35 definitions,
# plus 3 commercial Monitoring allLogs + 1 commercial Mission/AVDInitiative + 1 Gov Mission/AVDInitiative = 5 initiatives (40 total).
total_defs = (
    len(expected_c26["commercial"]["desktopVirtualization"])
    + len(expected_c26["commercial"]["monitoringDine"])
    + len(expected_c26["usgov"]["monitoringDine"])
    + len(expected_c26["commercial"]["mission"])
    + len(expected_c26["usgov"]["mission"])
)
total_inits = len(INITIATIVES_COMMERCIAL_4) + len(INITIATIVES_USGOV_1)
expect(total_defs == 35, f"expected 35 distinct cloud-scoped definitions, got {total_defs}")
expect(total_inits == 5, f"expected 5 cloud-scoped AVD initiatives, got {total_inits}")
expect(
    not ce_doc["clouds"]["usgov"]["capabilities"]["confidentialVms"]
    and not set(CONFIDENTIAL_COMPUTE_INITIATIVES).intersection(ce_doc["clouds"]["usgov"]["policyBuiltIns"]["initiatives"]),
    "usgov.policyBuiltIns.initiatives must not include Confidential Compute initiatives when confidentialVms is false",
)

for cid, want in expected_c26.items():
    cloud_pb = ce_doc["clouds"][cid].get("policyBuiltIns")
    env_pb = env_by_id[cid].get("policyBuiltIns")
    expect(cloud_pb == env_pb, f"{cid}: clouds.{cid}.policyBuiltIns differs from environments[].policyBuiltIns")
    for bucket, want_list in want.items():
        got = (cloud_pb or {}).get(bucket) or []
        expect(got == want_list, f"{cid}.policyBuiltIns.{bucket} mismatch (got {len(got)}, want {len(want_list)})")
    # Verify c26-bindings.json remains 1:1 with capabilities (untouched by policyBuiltIns).
    expect(
        set(cb_doc["bindings"][cid].keys()) == set(ce_doc["clouds"][cid]["capabilities"].keys()),
        f"{cid}: c26-bindings.json keys mismatch capabilities",
    )

# Backward compatibility: omitting policyBuiltIns still validates against C26 schema.
ce_without_pb = copy.deepcopy(ce_doc)
for cid in ("commercial", "usgov"):
    ce_without_pb["clouds"][cid].pop("policyBuiltIns", None)
for env in ce_without_pb["environments"]:
    env.pop("policyBuiltIns", None)
expect(ce_val.is_valid(ce_without_pb), "C26 schema must keep policyBuiltIns optional for backward compatibility")

# Negative test: C26 schema rejects GUID inside policyBuiltIns.
ce_bad_guid = copy.deepcopy(ce_doc)
ce_bad_guid["clouds"]["commercial"]["policyBuiltIns"]["desktopVirtualization"][0] = BAD_GUID
expect(not ce_val.is_valid(ce_bad_guid), "C26 schema must reject GUID strings in policyBuiltIns")


# 2. C11 + C15: current-state-facts.schema.json + fact-register.json
c11_schema = load_json("contracts/schemas/current-state-facts.schema.json")
c11_val = Draft202012Validator(c11_schema)
register = load_json("contracts/fact-register.json")
facts_by_id = {f["id"]: f for f in register["facts"]}

builtin_fact = facts_by_id.get("c11.policy.builtInDefinitions")
expect(builtin_fact is not None, "fact-register.json missing c11.policy.builtInDefinitions")
if builtin_fact:
    expect(builtin_fact.get("tier") == "azure", "c11.policy.builtInDefinitions tier must be 'azure'")
    expect(builtin_fact.get("contract") == "C11", "c11.policy.builtInDefinitions contract must be 'C11'")
    expect(
        builtin_fact.get("path") == "/subscriptions/*/policy/builtInDefinitions",
        "c11.policy.builtInDefinitions path mismatch",
    )
    expect(builtin_fact.get("grain") == "subscription", "c11.policy.builtInDefinitions grain must be 'subscription'")
    expect(builtin_fact.get("unit") == "enum", "c11.policy.builtInDefinitions unit must be 'enum'")
    expect(builtin_fact.get("privacy") == "public", "c11.policy.builtInDefinitions privacy must be 'public'")
    expect(builtin_fact.get("status") == "built", "c11.policy.builtInDefinitions status must be 'built'")
    expect(builtin_fact.get("evidences") == [], "c11.policy.builtInDefinitions evidences must be []")

all_unique_display_names = sorted(
    set(
        DESKTOP_VIRTUALIZATION_11
        + MONITORING_DINE_COMMERCIAL_15
        + MONITORING_DINE_USGOV_3
        + MISSION_3
        + INITIATIVES_COMMERCIAL_4
        + INITIATIVES_USGOV_1
    )
)
c11_sample = {
    "schema": "avd-current-state-facts/v1",
    "estate": "est-0a1b2c3d",
    "generatedUtc": "2026-12-28T07:00:00Z",
    "producer": {"name": "avd_current_state_facts.ps1", "version": "1.5.0"},
    "sources": [{"kind": "collector", "generatedUtc": "2026-12-28T07:00:00Z", "manifestSha256": "a" * 64}],
    "subscriptions": [
        {
            "id": "sub-1a2b3c4d",
            "collectedUtc": "2026-12-28T07:00:00Z",
            "regions": ["eastus2"],
            "counts": {"hostPools": 1},
            "hostPools": [],
            "virtualMachines": {"total": 0},
            "storageAccounts": [],
            "network": {},
            "keyVaults": {},
            "logAnalytics": {},
            "policy": {
                "assignments": 4,
                "doNotEnforce": 0,
                "builtInDefinitions": all_unique_display_names,
            },
            "roleAssignments": {},
        }
    ],
    "validations": [],
    "redactedValues": 0,
}
expect(c11_val.is_valid(c11_sample), f"C11 schema rejected valid builtInDefinitions: {list(c11_val.iter_errors(c11_sample))[:3]}")

c11_omitted = copy.deepcopy(c11_sample)
c11_omitted["subscriptions"][0]["policy"].pop("builtInDefinitions")
expect(c11_val.is_valid(c11_omitted), "C11 schema must keep policy.builtInDefinitions optional")

c11_guid = copy.deepcopy(c11_sample)
c11_guid["subscriptions"][0]["policy"]["builtInDefinitions"] = [BAD_GUID]
expect(not c11_val.is_valid(c11_guid), "C11 schema must reject GUID strings in policy.builtInDefinitions")

c11_dup = copy.deepcopy(c11_sample)
c11_dup["subscriptions"][0]["policy"]["builtInDefinitions"] = [DESKTOP_VIRTUALIZATION_11[0], DESKTOP_VIRTUALIZATION_11[0]]
expect(not c11_val.is_valid(c11_dup), "C11 schema must reject duplicate entries in policy.builtInDefinitions")


# 3. C20: method.json + index.json + map.json + references/azure-policy-avd.yaml + dimensions.yaml
method_doc = load_json("method.json")
index_doc = load_json("index.json")
map_doc = load_json("map.json")

coll_rows = [r for r in method_doc.get("collection", []) if r.get("fact") == "c11.policy.builtInDefinitions"]
expect(len(coll_rows) == 1, f"method.json must have exactly 1 collection row for c11.policy.builtInDefinitions, got {len(coll_rows)}")
if coll_rows:
    row = coll_rows[0]
    expect(row.get("from") == "arm-rest", f"method.json builtInDefinitions from must be 'arm-rest', got {row.get('from')!r}")
    expect(row.get("type") == "microsoft.authorization/policyassignments", "method.json builtInDefinitions type mismatch")
    expect(row.get("property") == "properties.policyDefinitionId", "method.json builtInDefinitions property mismatch")
    want_claims = [
        "ref:azure-policy-avd#desktop-virtualization-definitions",
        "ref:azure-policy-avd#monitoring-dine-definitions",
        "ref:azure-policy-avd#sovereign-mission-definitions",
        "gap:governance-scope",
    ]
    expect(row.get("claims") == want_claims, f"method.json builtInDefinitions claims mismatch: {row.get('claims')!r}")

ref_doc = yaml.safe_load((ROOT / "references" / "azure-policy-avd.yaml").read_text(encoding="utf-8")) or {}
ref_claim_ids = [c.get("id") for c in ref_doc.get("claims") or []]
expect(
    ref_claim_ids == [
        "desktop-virtualization-definitions",
        "monitoring-dine-definitions",
        "sovereign-mission-definitions",
    ],
    f"references/azure-policy-avd.yaml claim IDs mismatch: {ref_claim_ids!r}",
)
expect("AVDInitiative" in str(ref_doc.get("notes") or ""), "references/azure-policy-avd.yaml notes must mention AVDInitiative")

index_ref = next((r for r in index_doc.get("references", []) if r.get("id") == "azure-policy-avd"), None)
expect(index_ref is not None, "index.json missing azure-policy-avd reference")
if index_ref:
    expect(
        [c.get("id") for c in index_ref.get("claims", [])] == ref_claim_ids,
        "index.json azure-policy-avd claims out of sync with references/azure-policy-avd.yaml",
    )

dims_raw = (ROOT / "dimensions.yaml").read_text(encoding="utf-8")
expect("proposed:c11.policy.builtInDefinitions" not in dims_raw, "dimensions.yaml still contains proposed:c11.policy.builtInDefinitions")
dims_doc = yaml.safe_load(dims_raw) or {}
dims_by_id = {d["id"]: d for d in dims_doc.get("dimensions", [])}
for did in ("governance.policy-guardrails", "governance.locations", "governance.allowed-sizes", "security.posture"):
    facts = (dims_by_id.get(did) or {}).get("home", {}).get("facts", [])
    expect("c11.policy.builtInDefinitions" in facts, f"dimensions.yaml {did} missing c11.policy.builtInDefinitions")
map_dims = {d["id"]: d for d in map_doc.get("dimensions", [])}
for did in ("governance.policy-guardrails", "governance.locations", "governance.allowed-sizes"):
    expect(
        "c11.policy.builtInDefinitions" in (map_dims.get(did) or {}).get("home", {}).get("facts", []),
        f"map.json {did} out of sync with dimensions.yaml",
    )


# 4. Zero GUIDs in Track 2 files/sections and ASCII-only across all touched files.
# Note: index.json and method.json carry pre-existing allowlisted APRL v2 IDs in tests/public-ids.txt
# on unrelated references/checks; verify zero GUIDs in all Track 2 sections and zero unlisted GUIDs overall.
public_ids = {
    line.strip().lower()
    for line in (ROOT / "tests" / "public-ids.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.startswith("#")
}
ZERO_GUID_FILES = [
    "references/azure-policy-avd.yaml",
    "contracts/schemas/cloud-environments.schema.json",
    "contracts/cloud-environments.json",
    "contracts/schemas/current-state-facts.schema.json",
    "contracts/fact-register.json",
    "dimensions.yaml",
    "gaps/governance-scope.md",
    "methods/collection.md",
    "methods/security.md",
    "tests/check_azure_policy_avd.py",
]
GENERATED_ALLOWLIST_FILES = [
    "method.json",
    "index.json",
    "map.json",
]
for rel in ZERO_GUID_FILES:
    text = (ROOT / rel).read_text(encoding="utf-8")
    expect(not GUID_RE.search(text), f"{rel}: contains a GUID")
    bad_ch = next((i for i, ch in enumerate(text) if ord(ch) > 127), None)
    expect(bad_ch is None, f"{rel}: non-ASCII character at offset {bad_ch}")

for rel in GENERATED_ALLOWLIST_FILES:
    text = (ROOT / rel).read_text(encoding="utf-8")
    unlisted = [g for g in GUID_RE.findall(text) if g.lower() not in public_ids]
    expect(not unlisted, f"{rel}: contains unlisted GUID(s): {unlisted[:3]}")
    bad_ch = next((i for i, ch in enumerate(text) if ord(ch) > 127), None)
    expect(bad_ch is None, f"{rel}: non-ASCII character at offset {bad_ch}")

expect(not GUID_RE.search(json.dumps(index_ref or {})), "index.json azure-policy-avd contains a GUID")
expect(not GUID_RE.search(json.dumps(coll_rows)), "method.json c11.policy.builtInDefinitions contains a GUID")
for did in ("governance.policy-guardrails", "governance.locations", "governance.allowed-sizes", "security.posture"):
    expect(not GUID_RE.search(json.dumps(map_dims.get(did) or {})), f"map.json {did} contains a GUID")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)
print(
    f"RESULT PASS (40 built-ins mapped: {len(DESKTOP_VIRTUALIZATION_11)} DV + {len(MONITORING_DINE_COMMERCIAL_15)} Mon + "
    f"{len(MONITORING_DINE_USGOV_3)} GovMon + {len(MISSION_3)}x2 Mission + {total_inits} initiatives ({len(INITIATIVES_COMMERCIAL_4)} comm/{len(INITIATIVES_USGOV_1)} usgov); "
    f"C26/C11/C15/C20/dimensions valid, zero GUIDs)"
)
