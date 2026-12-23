"""Unit tests for scripts/bundle/prepare_release_pr.py."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "bundle"))

import prepare_release_pr


class PrepareReleasePrTests(unittest.TestCase):
    def test_compute_next_tag_variants(self) -> None:
        self.assertEqual(prepare_release_pr.compute_next_tag("v4.6.0", "patch"), "v4.6.1")
        self.assertEqual(prepare_release_pr.compute_next_tag("v4.6.3", "minor"), "v4.7.0")
        self.assertEqual(prepare_release_pr.compute_next_tag("v4.6.3", "major"), "v5.0.0")
        self.assertIsNone(prepare_release_pr.compute_next_tag("v4.6.3", "none"))

    def test_compute_next_tag_rejects_bad_inputs(self) -> None:
        with self.assertRaises(ValueError):
            prepare_release_pr.compute_next_tag("4.6.0", "patch")
        with self.assertRaises(ValueError):
            prepare_release_pr.compute_next_tag("v4.6.0", "huge")

    def test_cli_writes_deterministic_state_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            bump_json = d / "bump.json"
            notes = d / "notes.md"
            state_file = d / ".github" / "release-state.json"
            meta_out = d / "meta.json"
            bump_json.write_text(
                json.dumps({"bump": "minor", "breaking": []}), encoding="utf-8"
            )
            notes.write_text("- Added new field.\n", encoding="utf-8")

            rc = prepare_release_pr.main(
                [
                    "--prev-tag",
                    "v4.6.0",
                    "--bump-json",
                    str(bump_json),
                    "--notes",
                    str(notes),
                    "--commit",
                    "abc123def456",
                    "--state-file",
                    str(state_file),
                    "--pr-meta-out",
                    str(meta_out),
                ]
            )
            self.assertEqual(rc, 0)
            state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(
                state,
                {
                    "previousTag": "v4.6.0",
                    "nextTag": "v4.7.0",
                    "bump": "minor",
                    "breakingCount": 0,
                    "sourceCommit": "abc123def456",
                },
            )
            meta = json.loads(meta_out.read_text(encoding="utf-8"))
            self.assertTrue(meta["needed"])
            self.assertEqual(meta["prTitle"], "chore(release): prepare avd-assess v4.7.0")
            self.assertIn("No KB entry:", meta["prBody"])
            self.assertIn("git tag -s v4.7.0", meta["prBody"])

    def test_cli_none_bump_skips_state_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            bump_json = d / "bump.json"
            notes = d / "notes.md"
            state_file = d / "release-state.json"
            meta_out = d / "meta.json"
            bump_json.write_text(json.dumps({"bump": "none"}), encoding="utf-8")
            notes.write_text("", encoding="utf-8")

            rc = prepare_release_pr.main(
                [
                    "--prev-tag",
                    "v4.6.0",
                    "--bump-json",
                    str(bump_json),
                    "--notes",
                    str(notes),
                    "--commit",
                    "abc123def456",
                    "--state-file",
                    str(state_file),
                    "--pr-meta-out",
                    str(meta_out),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertFalse(state_file.exists())
            meta = json.loads(meta_out.read_text(encoding="utf-8"))
            self.assertFalse(meta["needed"])
            self.assertIsNone(meta["nextTag"])


if __name__ == "__main__":
    unittest.main()
