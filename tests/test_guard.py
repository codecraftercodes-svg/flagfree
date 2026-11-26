"""Unit tests for FlagFree's execution guard module (scripts/guard.py)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = (
    Path(__file__).resolve().parents[1] / ".agents" / "skills" / "flagfree" / "scripts"
)
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import guard  # noqa: E402


class GuardTests(unittest.TestCase):
    """Verify plan loading, canonical hashing, approval checks, and staleness checks."""

    def _write_temp_file(self, directory: Path, name: str, content: str) -> Path:
        path = directory / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_load_valid_json_plan(self) -> None:
        plan_data = {
            "base_commit": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "flags": [{"name": "old_checkout", "classification": "REMOVE"}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            plan_path = self._write_temp_file(
                Path(tmp), "plan.json", json.dumps(plan_data)
            )
            loaded = guard.load_plan(plan_path)
            self.assertEqual(loaded, plan_data)

    def test_reject_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_json = self._write_temp_file(Path(tmp), "bad.json", "{not valid json")
            with self.assertRaises(guard.PlanLoadError):
                guard.load_plan(bad_json)

    def test_reject_empty_file_and_empty_object_and_non_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            empty_file = self._write_temp_file(tmp_dir, "empty.json", "   \n")
            empty_obj = self._write_temp_file(tmp_dir, "empty_obj.json", "{}")
            array_file = self._write_temp_file(tmp_dir, "array.json", '["flag_a"]')

            with self.assertRaises(guard.PlanLoadError):
                guard.load_plan(empty_file)
            with self.assertRaises(guard.PlanValidationError):
                guard.load_plan(empty_obj)
            with self.assertRaises(guard.PlanValidationError):
                guard.load_plan(array_file)

    def test_missing_required_plan_fields_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            missing_commit = self._write_temp_file(
                tmp_dir, "missing.json", json.dumps({"note": "no base commit"})
            )
            blank_commit = self._write_temp_file(
                tmp_dir, "blank.json", json.dumps({"base_commit": "   "})
            )
            with self.assertRaises(guard.PlanValidationError):
                guard.load_plan(missing_commit)
            with self.assertRaises(guard.PlanValidationError):
                guard.load_plan(blank_commit)

    def test_deterministic_digest_independent_of_key_order_and_no_mutation(self) -> None:
        plan_a = {
            "base_commit": "deadbeef1234",
            "metadata": {"z": 2, "a": 1},
            "items": [{"b": "two", "a": "one"}],
        }
        plan_b = {
            "items": [{"a": "one", "b": "two"}],
            "metadata": {"a": 1, "z": 2},
            "base_commit": "deadbeef1234",
        }
        original_snapshot = copy.deepcopy(plan_a)

        digest_a = guard.calculate_plan_digest(plan_a)
        digest_b = guard.calculate_plan_digest(plan_b)

        self.assertEqual(len(digest_a), 64)
        self.assertEqual(digest_a, digest_b)
        self.assertEqual(plan_a, original_snapshot)

    def test_digest_changes_when_plan_content_changes(self) -> None:
        plan = {"base_commit": "deadbeef1234", "flag": "legacy_banner"}
        modified_plan = {"base_commit": "deadbeef1234", "flag": "new_banner"}

        self.assertNotEqual(
            guard.calculate_plan_digest(plan),
            guard.calculate_plan_digest(modified_plan),
        )

    def test_valid_approval_accepted_case_insensitive_hex(self) -> None:
        plan = {"base_commit": "deadbeef1234", "flag": "legacy_banner"}
        digest = guard.calculate_plan_digest(plan)

        verified_lower = guard.verify_approval(plan, digest)
        verified_upper = guard.verify_approval(plan, digest.upper())

        self.assertEqual(verified_lower, digest)
        self.assertEqual(verified_upper, digest)

    def test_incorrect_approval_rejected(self) -> None:
        plan = {"base_commit": "deadbeef1234", "flag": "legacy_banner"}
        wrong_digest = "0" * 64

        with self.assertRaises(guard.DigestError):
            guard.verify_approval(plan, wrong_digest)

    def test_malformed_digest_rejected(self) -> None:
        plan = {"base_commit": "deadbeef1234"}
        malformed_inputs = [
            "",
            "abc123",
            "z" * 64,
            "sha256:" + ("a" * 64),
            " " + ("a" * 64),
        ]
        for bad_digest in malformed_inputs:
            with self.subTest(bad_digest=bad_digest):
                with self.assertRaises(guard.DigestError):
                    guard.verify_approval(plan, bad_digest)

    def test_stale_base_commit_rejected_and_matching_commit_accepted(self) -> None:
        commit = "1234567890abcdef1234567890abcdef12345678"
        plan = {"base_commit": commit}

        self.assertEqual(guard.verify_base_commit(plan, commit), commit)
        self.assertEqual(guard.verify_base_commit(plan, commit.upper()), commit)

        with self.assertRaises(guard.StalePlanError):
            guard.verify_base_commit(plan, "ffffffffffffffffffffffffffffffffffffffff")

        with self.assertRaises(guard.StalePlanError):
            guard.verify_base_commit(plan, "   ")

    def test_cli_hash_and_verify_approval_and_commit(self) -> None:
        commit = "abc1234def5678"
        plan = {"base_commit": commit, "candidate": "flag_x"}
        with tempfile.TemporaryDirectory() as tmp:
            plan_path = self._write_temp_file(
                Path(tmp), "plan.json", json.dumps(plan)
            )
            digest = guard.calculate_plan_digest(plan)

            self.assertEqual(guard.main(["--plan", str(plan_path), "--hash"]), 0)
            self.assertEqual(
                guard.main(
                    [
                        "--plan",
                        str(plan_path),
                        "--verify-approval",
                        digest,
                        "--current-commit",
                        commit,
                    ]
                ),
                0,
            )
            self.assertEqual(
                guard.main(
                    [
                        "--plan",
                        str(plan_path),
                        "--verify-approval",
                        "0" * 64,
                        "--current-commit",
                        commit,
                    ]
                ),
                1,
            )
            self.assertEqual(
                guard.main(
                    [
                        "--plan",
                        str(plan_path),
                        "--verify-approval",
                        digest,
                        "--current-commit",
                        "differentcommit",
                    ]
                ),
                1,
            )


if __name__ == "__main__":
    unittest.main()
