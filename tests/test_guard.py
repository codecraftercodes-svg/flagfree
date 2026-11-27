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


def _make_canonical_plan(
    *,
    base_commit: str = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    classification: str = "REMOVE",
    retirement_intent: bool = True,
    include_action: bool = True,
    project_enabled: bool = False,
    env_enabled: bool = False,
) -> dict:
    evidence: list[dict] = []
    if classification == "KEEP":
        evidence.append(
            {
                "type": "static_source_reference",
                "file": "src/checkout.js",
                "line": 18,
                "column": 7,
                "method": "flagsmith.hasFeature",
                "snippet": 'if (flagsmith.hasFeature("old_checkout")) {',
            }
        )
    evidence.append(
        {
            "type": "flagsmith_state",
            "project_feature_present": True,
            "environment_flag_present": True,
            "project_feature_enabled": project_enabled,
            "environment_flag_enabled": env_enabled,
            "code_references": 0,
            "segment_overrides": 0,
            "identity_overrides": 0,
            "lifecycle_stage": "stale",
        }
    )

    actions = []
    if include_action and classification == "REMOVE":
        actions.append(
            {
                "flag_name": "old_checkout",
                "action_type": "archive_flagsmith_feature",
                "target_classification": "REMOVE",
                "requires_separate_archival_approval": True,
                "code_edits": [],
                "description": "Archive Flagsmith feature 'old_checkout' after separate approval.",
            }
        )

    counts = {"REMOVE": 0, "KEEP": 0, "REVIEW": 0, "UNKNOWN": 0}
    counts[classification] = 1
    status = "READY_FOR_APPROVAL" if actions else "NO_RETIREMENT_ACTIONS"

    return {
        "schema_version": "1.0",
        "base_commit": base_commit,
        "flags": [
            {
                "flag_name": "old_checkout",
                "classification": classification,
                "retirement_intent": retirement_intent,
                "reasons": [f"Flag classified as {classification}."],
                "evidence": evidence,
            }
        ],
        "actions": actions,
        "summary": {
            "total_flags": 1,
            "remove_candidates": counts["REMOVE"],
            "planned_actions": len(actions),
            "counts_by_classification": counts,
            "status": status,
            "explanation": "Test plan summary explanation.",
        },
    }


class GuardTests(unittest.TestCase):
    """Verify canonical plan validation, hashing, approval checks, and staleness checks."""

    def _write_temp_file(self, directory: Path, name: str, content: str) -> Path:
        path = directory / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_load_valid_canonical_plan_and_sample_contract(self) -> None:
        plan_data = _make_canonical_plan()
        with tempfile.TemporaryDirectory() as tmp:
            plan_path = self._write_temp_file(
                Path(tmp), "plan.json", json.dumps(plan_data)
            )
            loaded = guard.load_plan(plan_path)
            self.assertEqual(loaded, plan_data)

        contract_path = Path(__file__).resolve().parents[1] / "contracts" / "sample-plan.json"
        loaded_contract = guard.load_plan(contract_path)
        self.assertEqual(loaded_contract["schema_version"], "1.0")

    def test_reject_invalid_json_and_empty_and_non_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bad_json = self._write_temp_file(tmp_dir, "bad.json", "{not valid json")
            empty_file = self._write_temp_file(tmp_dir, "empty.json", "   \n")
            empty_obj = self._write_temp_file(tmp_dir, "empty_obj.json", "{}")
            array_file = self._write_temp_file(tmp_dir, "array.json", '["flag_a"]')

            with self.assertRaises(guard.PlanLoadError):
                guard.load_plan(bad_json)
            with self.assertRaises(guard.PlanLoadError):
                guard.load_plan(empty_file)
            with self.assertRaises(guard.PlanValidationError):
                guard.load_plan(empty_obj)
            with self.assertRaises(guard.PlanValidationError):
                guard.load_plan(array_file)

    def test_reject_unsupported_schema_version_and_missing_fields(self) -> None:
        bad_version = _make_canonical_plan()
        bad_version["schema_version"] = "0.1"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(bad_version)

        missing_summary = _make_canonical_plan()
        del missing_summary["summary"]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_summary)

        blank_commit = _make_canonical_plan(base_commit="   ")
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(blank_commit)

    def test_reject_missing_evidence_invalid_classification_and_unsafe_actions(self) -> None:
        missing_evidence = _make_canonical_plan()
        missing_evidence["flags"][0]["evidence"] = []
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_evidence)

        invalid_classification = _make_canonical_plan()
        invalid_classification["flags"][0]["classification"] = "DELETE_NOW"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(invalid_classification)

        unsafe_action_target = _make_canonical_plan(
            classification="KEEP", retirement_intent=False, include_action=False
        )
        unsafe_action_target["actions"] = [
            {
                "flag_name": "old_checkout",
                "action_type": "archive_flagsmith_feature",
                "target_classification": "REMOVE",
                "requires_separate_archival_approval": True,
                "code_edits": [],
                "description": "Unsafe action against KEEP flag",
            }
        ]
        unsafe_action_target["summary"]["planned_actions"] = 1
        unsafe_action_target["summary"]["status"] = "READY_FOR_APPROVAL"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(unsafe_action_target)

        unsafe_action_type = _make_canonical_plan()
        unsafe_action_type["actions"][0]["action_type"] = "delete_source_code"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(unsafe_action_type)

        invented_code_edit = _make_canonical_plan()
        invented_code_edit["actions"][0]["code_edits"] = [{"file": "src/a.js"}]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(invented_code_edit)

    def test_deterministic_digest_independent_of_key_order_and_no_mutation(self) -> None:
        plan_a = _make_canonical_plan(base_commit="deadbeef1234")
        plan_b = {
            "summary": copy.deepcopy(plan_a["summary"]),
            "actions": copy.deepcopy(plan_a["actions"]),
            "flags": copy.deepcopy(plan_a["flags"]),
            "base_commit": "deadbeef1234",
            "schema_version": "1.0",
        }
        original_snapshot = copy.deepcopy(plan_a)

        digest_a = guard.calculate_plan_digest(plan_a)
        digest_b = guard.calculate_plan_digest(plan_b)

        self.assertEqual(len(digest_a), 64)
        self.assertEqual(digest_a, digest_b)
        self.assertEqual(plan_a, original_snapshot)

    def test_digest_changes_when_plan_content_changes(self) -> None:
        plan = _make_canonical_plan(base_commit="deadbeef1234")
        modified_plan = _make_canonical_plan(base_commit="deadbeef9999")

        self.assertNotEqual(
            guard.calculate_plan_digest(plan),
            guard.calculate_plan_digest(modified_plan),
        )

    def test_valid_approval_accepted_and_incorrect_or_malformed_rejected(self) -> None:
        plan = _make_canonical_plan(base_commit="deadbeef1234")
        digest = guard.calculate_plan_digest(plan)

        self.assertEqual(guard.verify_approval(plan, digest), digest)
        self.assertEqual(guard.verify_approval(plan, digest.upper()), digest)

        with self.assertRaises(guard.DigestError):
            guard.verify_approval(plan, "0" * 64)

        for bad_digest in ("", "abc123", "z" * 64, "sha256:" + ("a" * 64)):
            with self.subTest(bad_digest=bad_digest):
                with self.assertRaises(guard.DigestError):
                    guard.verify_approval(plan, bad_digest)

    def test_stale_base_commit_rejected_and_matching_commit_accepted(self) -> None:
        commit = "1234567890abcdef1234567890abcdef12345678"
        plan = _make_canonical_plan(base_commit=commit)

        self.assertEqual(guard.verify_base_commit(plan, commit), commit)
        self.assertEqual(guard.verify_base_commit(plan, commit.upper()), commit)

        with self.assertRaises(guard.StalePlanError):
            guard.verify_base_commit(plan, "ffffffffffffffffffffffffffffffffffffffff")
        with self.assertRaises(guard.StalePlanError):
            guard.verify_base_commit(plan, "   ")

    def test_cli_hash_and_verify_approval_and_commit(self) -> None:
        commit = "abc1234def5678"
        plan = _make_canonical_plan(base_commit=commit)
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
