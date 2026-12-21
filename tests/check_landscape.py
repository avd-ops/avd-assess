#!/usr/bin/env python3
"""Validates benchmarks/deployment-landscape.yaml, .json, and .md invariants.

Personal project, not for production, as is; not affiliated with the author's employer,
Liquidware or Microsoft.
"""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
YAML_PATH = ROOT / "benchmarks" / "deployment-landscape.yaml"
JSON_PATH = ROOT / "benchmarks" / "deployment-landscape.json"
MD_PATH = ROOT / "benchmarks" / "deployment-landscape.md"
SCHEMA_PATH = ROOT / "contracts" / "schemas" / "deployment-landscape.schema.json"

errors = []


def expect(cond, msg):
    if not cond:
        errors.append(msg)


for p in (YAML_PATH, JSON_PATH, MD_PATH, SCHEMA_PATH):
    if not p.exists():
        errors.append(f"missing {p.relative_to(ROOT).as_posix()}")
        continue
    raw = p.read_bytes()
    bad = next((i for i, b in enumerate(raw) if b > 127), None)
    expect(bad is None, f"{p.relative_to(ROOT).as_posix()}: non-ASCII byte at offset {bad}")

if not errors:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    data = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.path))[:10]:
        errors.append(f"schema {'/'.join(map(str, err.path))}: {err.message}")

    sols = data.get("solutions") or []
    ids = [s.get("id") for s in sols]
    expect(len(ids) == len(set(ids)), "duplicate solution ids found")
    summary = data.get("summary") or {}
    expect(summary.get("total") == len(sols), f"summary.total ({summary.get('total')}) != {len(sols)}")
    for key in ("byCategory", "byDevStatus", "byBenchmarkEligibility", "byBenchmarkStatus"):
        total = sum((summary.get(key) or {}).values())
        expect(total == len(sols), f"summary.{key} sum ({total}) != {len(sols)}")

    for s in sols:
        sid = s.get("id")
        elig = s.get("benchmarkEligibility")
        status = s.get("benchmarkStatus")
        adapter = s.get("targetAdapter")
        source_url = s.get("sourceUrl")
        expect(
            isinstance(source_url, str) and source_url.startswith("https://"),
            f"{sid}: missing or invalid https:// sourceUrl",
        )
        if elig.startswith("out-of-scope-"):
            expect(status == "not-applicable", f"{sid}: out-of-scope must have benchmarkStatus=not-applicable, got {status}")
            expect(adapter == "none", f"{sid}: out-of-scope must have targetAdapter=none, got {adapter}")
        else:
            expect(status != "not-applicable", f"{sid}: eligible solution must not be not-applicable")
            expect(adapter != "none", f"{sid}: eligible solution must specify a targetAdapter")

if errors:
    print("\n".join(f"RESULT FAIL {e}" for e in errors))
    sys.exit(1)

print(f"RESULT PASS (deployment landscape: {len(sols)} solutions, schema and invariants valid)")
