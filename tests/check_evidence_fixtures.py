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

    bad_estate_small = json.loads(json.dumps(base_c25))
    bad_estate_small["source"] = "estate"
    bad_estate_small["consent"] = True
    bad_estate_small["environment"]["sampleHostsBand"] = "1-2"
    bad_estate_small["environment"]["sampleSessionsBand"] = "10-25"
    estate_small_path = Path(tmp) / f"{bad_estate_small['id']}.json"
    estate_small_path.write_text(json.dumps(bad_estate_small), encoding="utf-8")
    bad.append(estate_small_path)
    if not any("small-cell privacy floor" in p for p in check_evidence.check(estate_small_path)):
        errors.append("estate C25 with sampleHostsBand 1-2 should be refused")

    good_estate = json.loads(json.dumps(bad_estate_small))
    good_estate["environment"]["sampleHostsBand"] = "3-9"
    good_estate_path = Path(tmp) / f"{good_estate['id']}.json"
    good_estate_path.write_text(json.dumps(good_estate), encoding="utf-8")
    for p in check_evidence.check(good_estate_path):
        errors.append(f"valid estate C25 with >= 3-9 band should pass: {p}")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print(f"RESULT PASS ({len(bad)} bad submissions refused)")
