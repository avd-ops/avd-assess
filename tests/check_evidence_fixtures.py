#!/usr/bin/env python3
"""Proves the evidence check (scripts/check_evidence.py) passes the good fixtures and refuses each bad one.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_evidence  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures" / "evidence"
errors = []
for path in sorted((FIXTURES / "good").glob("*.json")):
    for p in check_evidence.check(path):
        errors.append(f"good/{path.name} should pass: {p}")
bad = sorted((FIXTURES / "bad").glob("*.json"))
for path in bad:
    if not check_evidence.check(path):
        errors.append(f"bad/{path.name} should be refused but passed")
# A GUID can't sit in a committed fixture (the repo's own leak check refuses it), so build that case here.
with tempfile.TemporaryDirectory() as tmp:
    doc = json.loads((FIXTURES / "bad" / "2026-10-21-domain-in-note.json").read_text(encoding="utf-8"))
    doc["id"] = "2026-10-21-guid-in-note"
    doc["metrics"][0]["note"] = "sub " + "-".join(["0" * 8, "1" * 4, "2" * 4, "3" * 4, "4" * 12])
    path = Path(tmp) / f"{doc['id']}.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    bad.append(path)
    if not any("GUID" in p for p in check_evidence.check(path)):
        errors.append("a GUID in a note should be refused")

    # Verify IPv6, generic domain, and extensions.generator (euc-score-byo) checks on C25
    c25_sample = ROOT / "tests" / "fixtures" / "evidence" / "good" / "bm-20261028-multisession-density-e4sv5.json"
    base_c25 = json.loads(c25_sample.read_text(encoding="utf-8"))

    good_euc = json.loads(json.dumps(base_c25))
    good_euc["extensions"] = {
        "generator": {
            "kind": "euc-score-byo",
            "version": "1.0.0",
            "persona": "knowledge-worker",
            "licenseSelfDeclared": "community-public-results",
            "exportSha256": "a" * 64,
        }
    }
    good_path = Path(tmp) / f"{good_euc['id']}.json"
    good_path.write_text(json.dumps(good_euc), encoding="utf-8")
    for p in check_evidence.check(good_path):
        errors.append(f"valid euc-score-byo C25 should pass: {p}")

    good_task = json.loads(json.dumps(good_euc))
    good_task["extensions"]["generator"]["persona"] = "task-worker"
    task_path = Path(tmp) / f"{good_task['id']}.json"
    task_path.write_text(json.dumps(good_task), encoding="utf-8")
    for p in check_evidence.check(task_path):
        errors.append(f"valid task-worker persona C25 should pass: {p}")

    bad_persona = json.loads(json.dumps(good_euc))
    bad_persona["extensions"]["generator"]["persona"] = "author"
    bad_persona_path = Path(tmp) / f"{bad_persona['id']}.json"
    bad_persona_path.write_text(json.dumps(bad_persona), encoding="utf-8")
    bad.append(bad_persona_path)
    if not any("persona" in p for p in check_evidence.check(bad_persona_path)):
        errors.append("out-of-schema generator persona 'author' should be refused")

    bad_gen = json.loads(json.dumps(good_euc))
    bad_gen["extensions"]["generator"]["licenseSelfDeclared"] = "enterprise"
    bad_gen_path = Path(tmp) / f"{bad_gen['id']}.json"
    bad_gen_path.write_text(json.dumps(bad_gen), encoding="utf-8")
    bad.append(bad_gen_path)
    if not any("licenseSelfDeclared" in p for p in check_evidence.check(bad_gen_path)):
        errors.append("non-community licenseSelfDeclared should be refused")

    bad_ipv6 = json.loads(json.dumps(base_c25))
    bad_ipv6["extensions"] = {"note": "2001:db8::1"}
    ipv6_path = Path(tmp) / f"{bad_ipv6['id']}.json"
    ipv6_path.write_text(json.dumps(bad_ipv6), encoding="utf-8")
    bad.append(ipv6_path)
    if not any("IPv6" in p for p in check_evidence.check(ipv6_path)):
        errors.append("an IPv6 address should be refused")

    bad_dom = json.loads(json.dumps(base_c25))
    bad_dom["extensions"] = {"note": "host01.acme.co.uk"}
    dom_path = Path(tmp) / f"{bad_dom['id']}.json"
    dom_path.write_text(json.dumps(bad_dom), encoding="utf-8")
    bad.append(dom_path)
    if not any("domain" in p for p in check_evidence.check(dom_path)):
        errors.append("a generic domain should be refused")

    # Verify replicated C25 statistical rules: valid replicated passes; missing n/dispersion/replications or non-monotonic fails
    good_rep = json.loads(json.dumps(base_c25))
    good_rep["experiment"] = {
        "maturity": "replicated",
        "replications": 5,
        "role": "baseline",
        "batchId": "batch-20261110-01",
        "lifecycleAttestation": {
            "tornDownClean": True,
            "residualMetersZero": True,
            "goBatchApproved": True,
            "tPlus3Reconciled": True,
        },
        "rawArtifactSha256": "b" * 64,
        "runRecordRef": "avd-landing-zone@" + ("c" * 40) + "#run-20261110-01",
    }
    for mname, mval in good_rep["metrics"].items():
        if isinstance(mval, dict):
            mval["n"] = 120
            mval["mean"] = mval["p50"]
            mval["stddev"] = 4.5
            mval["ci95"] = {"low": mval["p50"] - 1.0, "high": mval["p50"] + 1.0}
    rep_path = Path(tmp) / f"{good_rep['id']}.json"
    rep_path.write_text(json.dumps(good_rep), encoding="utf-8")
    for p in check_evidence.check(rep_path):
        errors.append(f"valid replicated C25 should pass: {p}")

    bad_rep = json.loads(json.dumps(good_rep))
    bad_rep["experiment"]["replications"] = 2
    bad_rep_path = Path(tmp) / f"{bad_rep['id']}.json"
    bad_rep_path.write_text(json.dumps(bad_rep), encoding="utf-8")
    bad.append(bad_rep_path)
    if not any("replications >= 5" in p for p in check_evidence.check(bad_rep_path)):
        errors.append("replicated C25 with replications < 5 should be refused")

    bad_mono = json.loads(json.dumps(good_rep))
    bad_mono["metrics"]["cpuPct"]["p95"] = bad_mono["metrics"]["cpuPct"]["p50"] - 1.0
    bad_mono_path = Path(tmp) / f"{bad_mono['id']}.json"
    bad_mono_path.write_text(json.dumps(bad_mono), encoding="utf-8")
    bad.append(bad_mono_path)
    if not any("non-monotonic" in p for p in check_evidence.check(bad_mono_path)):
        errors.append("non-monotonic quantiles should be refused")

    # Verify M1.3 rounding-safe degeneracy and Bessel-Popoviciu checks in check_evidence.
    bad_pop = json.loads(json.dumps(good_rep))
    bad_pop["metrics"]["cpuPct"] = {"n": 2, "quantileMethod": "exact-hf7", "min": 10.0, "max": 20.0, "p50": 15.0, "p95": 20.0, "stddev": 9.0}
    bad_pop_path = Path(tmp) / f"{bad_pop['id']}.json"
    bad_pop_path.write_text(json.dumps(bad_pop), encoding="utf-8")
    bad.append(bad_pop_path)
    if not any("Bessel-Popoviciu" in p for p in check_evidence.check(bad_pop_path)):
        errors.append("stddev exceeding Bessel-Popoviciu bound should be refused")

    bad_mean = json.loads(json.dumps(good_rep))
    bad_mean["metrics"]["cpuPct"] = {"n": 10, "quantileMethod": "exact-hf7", "min": 10.0, "max": 20.0, "p50": 15.0, "p95": 20.0, "mean": 25.0, "stddev": 2.0}
    bad_mean_path = Path(tmp) / f"{bad_mean['id']}.json"
    bad_mean_path.write_text(json.dumps(bad_mean), encoding="utf-8")
    bad.append(bad_mean_path)
    if not any("mean" in p and "max" in p for p in check_evidence.check(bad_mean_path)):
        errors.append("mean > max should be refused")

    bad_treat = json.loads(json.dumps(good_rep))
    bad_treat["experiment"]["role"] = "treatment"
    bad_treat_path = Path(tmp) / f"{bad_treat['id']}.json"
    bad_treat_path.write_text(json.dumps(bad_treat), encoding="utf-8")
    bad.append(bad_treat_path)
    if not any("pairedBaselineId" in p for p in check_evidence.check(bad_treat_path)):
        errors.append("treatment C25 without pairedBaselineId should be refused")

    bad_noref = json.loads(json.dumps(base_c25))
    del bad_noref["experiment"]["runRecordRef"]
    noref_path = Path(tmp) / f"{bad_noref['id']}.json"
    noref_path.write_text(json.dumps(bad_noref), encoding="utf-8")
    bad.append(noref_path)
    if not any("runRecordRef" in p for p in check_evidence.check(noref_path)):
        errors.append("sandbox/lab C25 without experiment.runRecordRef should be refused")

    for legacy in sorted((FIXTURES / "legacy-c25").glob("bm-*.json")):
        bad.append(legacy)
        if not any("fixture" in p for p in check_evidence.check(legacy)):
            errors.append(f"legacy-c25/{legacy.name} should be refused as fixture")

    # Verify C1 estate quarantine, >= 10-25 session floor, exact-count refusal, and refusal of self-declared field-validated
    bad_estate_exact = json.loads(json.dumps(base_c25))
    bad_estate_exact["source"] = "estate"
    bad_estate_exact["consent"] = True
    bad_estate_exact["environment"]["sampleHostsBand"] = "3-9"
    bad_estate_exact["environment"]["sampleSessionsBand"] = "10-25"
    estate_exact_path = Path(tmp) / f"{bad_estate_exact['id']}.json"
    estate_exact_path.write_text(json.dumps(bad_estate_exact), encoding="utf-8")
    bad.append(estate_exact_path)
    if not check_evidence.check(estate_exact_path):
        errors.append("estate C25 with exact sampleHostsCount/sampleSessionsCount should be refused by schema")

    bad_estate_small = json.loads(json.dumps(base_c25))
    bad_estate_small["source"] = "estate"
    bad_estate_small["consent"] = True
    bad_estate_small["environment"].pop("sampleHostsCount", None)
    bad_estate_small["environment"].pop("sampleSessionsCount", None)
    bad_estate_small["environment"]["sampleHostsBand"] = "1-2"
    bad_estate_small["environment"]["sampleSessionsBand"] = "3-9"
    estate_small_path = Path(tmp) / f"{bad_estate_small['id']}.json"
    estate_small_path.write_text(json.dumps(bad_estate_small), encoding="utf-8")
    bad.append(estate_small_path)
    small_probs = check_evidence.check(estate_small_path)
    if not any("quarantined offline" in p for p in small_probs):
        errors.append("estate C25 should be refused while offline quarantine is active")
    if not any("sampleHostsBand larger than '1-2'" in p for p in small_probs):
        errors.append("estate C25 with sampleHostsBand 1-2 should fail small-cell host floor")
    if not any("sampleSessionsBand >= '10-25'" in p for p in small_probs):
        errors.append("estate C25 with sampleSessionsBand 3-9 should fail >= 10-25 session floor")

    quarantined_estate = json.loads(json.dumps(bad_estate_small))
    quarantined_estate["environment"]["sampleHostsBand"] = "3-9"
    quarantined_estate["environment"]["sampleSessionsBand"] = "10-25"
    q_estate_path = Path(tmp) / f"{quarantined_estate['id']}.json"
    q_estate_path.write_text(json.dumps(quarantined_estate), encoding="utf-8")
    bad.append(q_estate_path)
    if not any("quarantined offline" in p for p in check_evidence.check(q_estate_path)):
        errors.append("estate C25 even with >= 3-9/10-25 bands must stay quarantined offline until clearance")

    bad_self_fv = json.loads(json.dumps(good_rep))
    bad_self_fv["experiment"]["maturity"] = "field-validated"
    bad_self_fv["experiment"]["replications"] = 3
    self_fv_path = Path(tmp) / f"{bad_self_fv['id']}.json"
    self_fv_path.write_text(json.dumps(bad_self_fv), encoding="utf-8")
    bad.append(self_fv_path)
    if not any("cannot be self-declared" in p for p in check_evidence.check(self_fv_path)):
        errors.append("self-declared experiment.maturity 'field-validated' must be refused")

    # Verify additive FederalAVD C25 environment fields and enum validation
    good_fed = json.loads(json.dumps(base_c25))
    good_fed["environment"].update(
        {
            "cloud": "usgov",
            "hostPoolManagement": "standard",
            "securityType": "ConfidentialVM",
            "diskEncryption": "cvm-cmk",
            "stigBaseline": "dod-stig",
            "fslogixContainerMode": "ProfileOfficeContainer",
            "profileStorageSku": "PremiumV2_ZRS",
            "profileAuth": "entra-kerberos-cloud-only",
            "wdotProfile": "federalavd-optimize",
            "privateLinkTopology": "enabled-for-clients-only",
        }
    )
    fed_path = Path(tmp) / f"{good_fed['id']}.json"
    fed_path.write_text(json.dumps(good_fed), encoding="utf-8")
    for p in check_evidence.check(fed_path):
        errors.append(f"valid FederalAVD-aligned C25 should pass: {p}")

    bad_fed = json.loads(json.dumps(good_fed))
    bad_fed["environment"]["cloud"] = "invalid"
    bad_fed["environment"]["hostPoolManagement"] = "custom"
    bad_fed_path = Path(tmp) / f"{bad_fed['id']}.json"
    bad_fed_path.write_text(json.dumps(bad_fed), encoding="utf-8")
    bad.append(bad_fed_path)
    bad_fed_probs = check_evidence.check(bad_fed_path)
    if not any("cloud" in p for p in bad_fed_probs):
        errors.append("invalid C25 environment.cloud should be refused")
    if not any("hostPoolManagement" in p for p in bad_fed_probs):
        errors.append("invalid C25 environment.hostPoolManagement should be refused")

    # Verify additive extensions.generator.kind "user-twin" and unknown generator kind rejection
    good_twin = json.loads(json.dumps(base_c25))
    good_twin["profile"]["manifestCommit"] = "d" * 40
    good_twin["extensions"] = {
        "generator": {
            "kind": "user-twin",
            "version": "9.9.2",
            "persona": "medium",
        }
    }
    twin_path = Path(tmp) / f"{good_twin['id']}.json"
    twin_path.write_text(json.dumps(good_twin), encoding="utf-8")
    for p in check_evidence.check(twin_path):
        errors.append(f"valid user-twin C25 should pass: {p}")

    bad_kind = json.loads(json.dumps(good_twin))
    bad_kind["extensions"]["generator"]["kind"] = "unknown-engine"
    bad_kind_path = Path(tmp) / f"{bad_kind['id']}.json"
    bad_kind_path.write_text(json.dumps(bad_kind), encoding="utf-8")
    bad.append(bad_kind_path)
    if not any("kind" in p for p in check_evidence.check(bad_kind_path)):
        errors.append("unknown extensions.generator.kind should be refused")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print(f"RESULT PASS ({len(bad)} bad submissions refused)")
