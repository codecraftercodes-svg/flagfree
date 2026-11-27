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


def _make_target(
    *,
    org_id: int = 42135,
    org_name: str = "Toggle Wars",
    project_id: int = 56426,
    project_name: str = "Toggle Wars",
    env_id: int = 120700,
    env_name: str = "Development",
) -> dict:
    return {
        "provider": "flagsmith",
        "organisation": {"id": org_id, "name": org_name},
        "project": {"id": project_id, "name": project_name},
        "environment": {"id": env_id, "name": env_name},
    }


def _make_canonical_plan(
    *,
    base_commit: str = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    classification: str = "REMOVE",
    retirement_intent: bool = True,
    include_action: bool = True,
    project_enabled: bool = False,
    env_enabled: bool = False,
    feature_id: int | None = 305008,
    target: dict | None = None,
) -> dict:
    plan_target = target if target is not None else _make_target()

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
            "feature_id": feature_id,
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
                "feature_id": feature_id,
                "action_type": "archive_flagsmith_feature",
                "cli_command_template": "flagsmith feature update old_checkout --archive",
                "scope": "project_wide",
                "affects_all_environments": True,
                "project_wide_impact_notice": "Archival is project-wide across all environments in project 'Toggle Wars' (id=56426).",
                "reversible": True,
                "target_classification": "REMOVE",
                "target": copy.deepcopy(plan_target),
                "evidence": copy.deepcopy(evidence),
                "approval_state": {
                    "plan_approval": "REQUIRED_BEFORE_EXECUTION",
                    "archival_approval": "REQUIRED_SEPARATELY_POST_MERGE",
                    "distinct_from_plan_approval": True,
                },
                "prerequisites": {
                    "require_pr_merged": True,
                    "pr_status": "NOT_YET_MERGED",
                },
                "code_edits": [],
                "description": "Archive Flagsmith feature 'old_checkout' after separate approval.",
            }
        )

    counts = {"REMOVE": 0, "KEEP": 0, "REVIEW": 0, "UNKNOWN": 0}
    counts[classification] = 1
    status = "READY_FOR_APPROVAL" if actions else "NO_RETIREMENT_ACTIONS"

    return {
        "schema_version": "1.1",
        "base_commit": base_commit,
        "target": plan_target,
        "flags": [
            {
                "flag_name": "old_checkout",
                "feature_id": feature_id,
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
    """Verify v1.1 contract validation, target identity, secrets, approvals, and archival gates."""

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
        self.assertEqual(loaded_contract["schema_version"], "1.1")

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
        bad_version["schema_version"] = "1.0"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(bad_version)

        missing_summary = _make_canonical_plan()
        del missing_summary["summary"]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_summary)

        blank_commit = _make_canonical_plan(base_commit="   ")
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(blank_commit)

    def test_reject_missing_project_or_environment_identity(self) -> None:
        missing_project_id = _make_canonical_plan()
        del missing_project_id["target"]["project"]["id"]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_project_id)

        missing_env_name = _make_canonical_plan()
        del missing_env_name["target"]["environment"]["name"]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_env_name)

        missing_target = _make_canonical_plan()
        del missing_target["target"]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_target)

    def test_reject_wrong_target_identity(self) -> None:
        plan = _make_canonical_plan()
        guard.verify_target_identity(
            plan,
            expected_project_id=56426,
            expected_environment_id=120700,
            expected_organisation_id=42135,
        )

        with self.assertRaises(guard.TargetMismatchError):
            guard.verify_target_identity(plan, expected_project_id=99999)

        with self.assertRaises(guard.TargetMismatchError):
            guard.verify_target_identity(plan, expected_environment_id=88888)

        mismatched_action_target = _make_canonical_plan()
        mismatched_action_target["actions"][0]["target"]["environment"]["id"] = 120701
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(mismatched_action_target)

    def test_reject_missing_feature_identity(self) -> None:
        missing_flag_id = _make_canonical_plan(feature_id=None)
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_flag_id)

        missing_action_id = _make_canonical_plan()
        del missing_action_id["actions"][0]["feature_id"]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(missing_action_id)

    def test_reject_unsupported_action_types_and_invalid_classification(self) -> None:
        unsupported_action = _make_canonical_plan()
        unsupported_action["actions"][0]["action_type"] = "delete_flagsmith_feature"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(unsupported_action)

        invalid_classification = _make_canonical_plan()
        invalid_classification["flags"][0]["classification"] = "DELETE_NOW"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(invalid_classification)

        unsafe_keep_action = _make_canonical_plan(
            classification="KEEP", retirement_intent=False, include_action=False
        )
        unsafe_keep_action["actions"] = _make_canonical_plan()["actions"]
        unsafe_keep_action["summary"]["planned_actions"] = 1
        unsafe_keep_action["summary"]["status"] = "READY_FOR_APPROVAL"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(unsafe_keep_action)

        invented_code_edit = _make_canonical_plan()
        invented_code_edit["actions"][0]["code_edits"] = [{"file": "src/a.js"}]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(invented_code_edit)

    def test_reject_missing_separate_archival_approval_and_unmerged_pr(self) -> None:
        plan = _make_canonical_plan()
        digest = guard.calculate_plan_digest(plan)

        # Schema-level rejection if separate archival approval flag is weakened
        weak_approval = copy.deepcopy(plan)
        weak_approval["actions"][0]["approval_state"]["distinct_from_plan_approval"] = False
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(weak_approval)

        # Schema-level rejection if PR merge prerequisite is disabled
        weak_prereq = copy.deepcopy(plan)
        weak_prereq["actions"][0]["prerequisites"]["require_pr_merged"] = False
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(weak_prereq)

        # Gate-level rejection when PR is unmerged
        with self.assertRaises(guard.ArchivalGateError):
            guard.verify_archival_prerequisites(
                plan,
                pr_merged=False,
                separate_archival_approved=True,
                archival_approval_digest=digest,
            )

        # Gate-level rejection when separate archival approval is missing
        with self.assertRaises(guard.ArchivalGateError):
            guard.verify_archival_prerequisites(
                plan,
                pr_merged=True,
                separate_archival_approved=False,
                archival_approval_digest=digest,
            )

        # Gate-level rejection when archival approval digest is absent
        with self.assertRaises(guard.ArchivalGateError):
            guard.verify_archival_prerequisites(
                plan,
                pr_merged=True,
                separate_archival_approved=True,
                archival_approval_digest=None,
            )

        # Succeeds only when PR is merged AND separate archival approval matches digest
        ready = guard.verify_archival_prerequisites(
            plan,
            pr_merged=True,
            separate_archival_approved=True,
            archival_approval_digest=digest,
        )
        self.assertTrue(ready["ready_for_archival"])

    def test_reject_secrets_in_plan_data(self) -> None:
        plan_with_api_key_field = _make_canonical_plan()
        plan_with_api_key_field["target"]["environment"]["api_key"] = "secret-env-key"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(plan_with_api_key_field)

        plan_with_token_value = _make_canonical_plan()
        plan_with_token_value["summary"]["explanation"] = "Using token ser.abcdef1234567890abcdef"
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(plan_with_token_value)

        plan_with_gh_token = _make_canonical_plan()
        plan_with_gh_token["flags"][0]["reasons"] = ["ghp_1234567890abcdef1234567890abcdef"]
        with self.assertRaises(guard.PlanValidationError):
            guard.validate_plan_schema(plan_with_gh_token)

    def test_deterministic_digest_independent_of_key_order_and_no_mutation(self) -> None:
        plan_a = _make_canonical_plan(base_commit="deadbeef1234")
        plan_b = {
            "summary": copy.deepcopy(plan_a["summary"]),
            "actions": copy.deepcopy(plan_a["actions"]),
            "flags": copy.deepcopy(plan_a["flags"]),
            "target": copy.deepcopy(plan_a["target"]),
            "base_commit": "deadbeef1234",
            "schema_version": "1.1",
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

    def test_cli_hash_verify_approval_commit_and_target(self) -> None:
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
                        "--expected-project-id",
                        "56426",
                        "--expected-environment-id",
                        "120700",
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
                        digest,
                        "--current-commit",
                        commit,
                        "--expected-environment-id",
                        "999999",
                    ]
                ),
                1,
            )


if __name__ == "__main__":
    unittest.main()
