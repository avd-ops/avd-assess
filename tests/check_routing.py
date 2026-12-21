#!/usr/bin/env python3
"""Tests for scripts/check_routing.py against the real repo and negative fixtures."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_routing


class TestCheckRouting(unittest.TestCase):
    def test_real_repo_routing_recipes_evals_and_llms_txt(self) -> None:
        errors, summary = check_routing.validate_routing(ROOT)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(summary["routes"], 8)
        self.assertGreaterEqual(summary["recipes"], 5)
        self.assertEqual(summary["evalPassed"], summary["evalTotal"])
        self.assertGreaterEqual(summary["evalTotal"], 8)

    def test_flags_bad_sot_ref_check_id_broken_recipe_and_failed_eval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "recipes").mkdir()
            (root / "evals").mkdir()
            (root / "index.json").write_text(
                json.dumps({"references": [{"id": "real-ref", "claims": []}], "observations": [], "gaps": []}),
                encoding="utf-8",
            )
            (root / "method.json").write_text(
                json.dumps({"checks": [{"id": "asm-real"}]}),
                encoding="utf-8",
            )
            (root / "recipes" / "r1.md").write_text(
                "---\nid: r1\nintent: test\nposition_files:\n  - missing.md\nsot_references:\n  - ref:nope\n"
                "gateway_checks:\n  - missing.py\nexit_criteria:\n  - done\n---\n\nSee [bad](../nope.md).\n",
                encoding="utf-8",
            )
            (root / "routing.yaml").write_text(
                "schema: avd-brain-routing/v1\nroutes:\n  - id: r1\n    intent: check real thing\n"
                "    keywords: [alpha]\n    position_files: [missing.md]\n    sot_references: [ref:nope]\n"
                "    method_checks: [asm-nope]\n    recipes: [recipes/r1.md]\n",
                encoding="utf-8",
            )
            (root / "evals" / "routing-golden.json").write_text(
                json.dumps({"cases": [{"query": "beta", "expected_route_id": "r1", "must_include_files": []}]}),
                encoding="utf-8",
            )
            (root / "llms.txt").write_text("# test\n- [broken](missing.md)\n", encoding="utf-8")

            errors, _ = check_routing.validate_routing(root)
            joined = "\n".join(errors)
            self.assertIn("unknown reference 'ref:nope'", joined)
            self.assertIn("unknown method check 'asm-nope'", joined)
            self.assertIn("broken markdown link '../nope.md'", joined)
            self.assertIn("routing eval failed", joined)
            self.assertIn("llms.txt: broken link 'missing.md'", joined)


if __name__ == "__main__":
    unittest.main()
