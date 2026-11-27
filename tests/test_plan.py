"""Unit tests for FlagFree's deterministic plan generator (scripts/plan.py)."""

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
import plan  # noqa: E402


SAMPLE_TARGET = {
    "provider": "flagsmith",
    "organisation": {"id": 42135, "name": "Toggle Wars"},
    "project": {"id": 56426, "name": "Toggle Wars"},
    "environment": {"id": 120700, "name": "Development"},
}


def _flagsmith_evidence(
    *,
    feature_id: int | None = 305007,
    project_enabled: bool = False,
    env_enabled: bool = False,
    code_references: int = 0,
    segment_overrides: int = 0,
    identity_overrides: int = 0,
) -> dict:
    return {
        "type": "flagsmith_state",
        "feature_id": feature_id,
        "project_feature_present": feature_id is not None,
        "environment_flag_present": True,
        "project_feature_enabled": project_enabled,
        "environment_flag_enabled": env_enabled,
        "code_references": code_references,
        "segment_overrides": segment_overrides,
        "identity_overrides": identity_overrides,
        "lifecycle_stage": "stale",
    }


def _sample_classification_report(entries: list[dict]) -> dict:
    counts = {"REMOVE": 0, "KEEP": 0, "REVIEW": 0, "UNKNOWN": 0}
    for item in entries:
        if item.get("classification") in counts:
            counts[item["classification"]] += 1
    return {
        "schema_version": "0.1",
        "classifications": entries,
        "summary": counts,
    }


class PlanTests(unittest.TestCase):
    """Test deterministic plan generation, target binding, and guard compatibility."""

    def test_valid_plan_with_remove_and_non_remove_flags(self) -> None:
        report = _sample_classification_report(
            [
                {
                    "flag_name": "show_demo_button",
                    "classification": "KEEP",
                    "retirement_intent": False,
                    "reasons": ["Static reference found"],
                    "evidence": [
                        {
                            "type": "static_source_reference",
                            "file": "src/checkout.js",
                            "line": 18,
                            "column": 7,
                            "method": "flagsmith.hasFeature",
                            "snippet": 'if (flagsmith.hasFeature("show_demo_button")) {',
                        },
                        _flagsmith_evidence(
                            feature_id=305007,
                            project_enabled=False,
                            env_enabled=True,
                        ),
                    ],
                },
                {
                    "flag_name": "legacy_banner",
                    "classification": "REMOVE",
                    "retirement_intent": True,
                    "reasons": ["Explicit intent and all checks passed"],
                    "evidence": [
                        _flagsmith_evidence(
                            feature_id=305008,
                            project_enabled=False,
                            env_enabled=False,
                        )
                    ],
                },
                {
                    "flag_name": "mystery_flag",
                    "classification": "UNKNOWN",
                    "retirement_intent": False,
                    "reasons": ["No references and no retirement intent"],
                    "evidence": [_flagsmith_evidence(feature_id=305009)],
                },
            ]
        )

        generated = plan.build_cleanup_plan(
            report,
            "abc1234def5678",
            target=SAMPLE_TARGET,
        )

        self.assertEqual(generated["schema_version"], "1.1")
        self.assertEqual(generated["base_commit"], "abc1234def5678")
        self.assertEqual(generated["target"], SAMPLE_TARGET)
        self.assertEqual(len(generated["flags"]), 3)
        self.assertEqual(len(generated["actions"]), 1)

        action = generated["actions"][0]
        self.assertEqual(action["flag_name"], "legacy_banner")
        self.assertEqual(action["feature_id"], 305008)
        self.assertEqual(action["action_type"], "archive_flagsmith_feature")
        self.assertEqual(
            action["cli_command_template"],
            "flagsmith feature update legacy_banner --archive",
        )
        self.assertTrue(action["reversible"])
        self.assertTrue(action["prerequisites"]["require_pr_merged"])
        self.assertEqual(action["prerequisites"]["pr_status"], "NOT_YET_MERGED")
        self.assertTrue(action["approval_state"]["distinct_from_plan_approval"])
        self.assertEqual(action["code_edits"], [])
        self.assertEqual(generated["summary"]["status"], "READY_FOR_APPROVAL")

        # Preserves distinct project/env enabled booleans
        show_demo = [f for f in generated["flags"] if f["flag_name"] == "show_demo_button"][0]
        state_ev = [e for e in show_demo["evidence"] if e["type"] == "flagsmith_state"][0]
        self.assertFalse(state_ev["project_feature_enabled"])
        self.assertTrue(state_ev["environment_flag_enabled"])

        # Passes guard schema validation cleanly
        self.assertEqual(guard.validate_plan_schema(generated), generated)

    def test_empty_plan_with_zero_remove_actions_explains_why(self) -> None:
        report = _sample_classification_report(
            [
                {
                    "flag_name": "show_demo_button",
                    "classification": "KEEP",
                    "retirement_intent": False,
                    "reasons": ["Static reference found"],
                    "evidence": [
                        _flagsmith_evidence(
                            feature_id=305007,
                            project_enabled=False,
                            env_enabled=True,
                        )
                    ],
                }
            ]
        )

        generated = plan.build_cleanup_plan(
            report,
            "5404fc8173c6cbaf2b7f42d8c1a13dc3e48ed183",
            target=SAMPLE_TARGET,
        )

        self.assertEqual(generated["actions"], [])
        self.assertEqual(generated["summary"]["planned_actions"], 0)
        self.assertEqual(generated["summary"]["status"], "NO_RETIREMENT_ACTIONS")
        self.assertIn("show_demo_button=KEEP", generated["summary"]["explanation"])
        guard.validate_plan_schema(generated)

    def test_zero_flags_report_produces_valid_empty_plan(self) -> None:
        report = _sample_classification_report([])
        generated = plan.build_cleanup_plan(
            report,
            "5404fc8173c6cbaf2b7f42d8c1a13dc3e48ed183",
            target=SAMPLE_TARGET,
        )
        self.assertEqual(generated["flags"], [])
        self.assertEqual(generated["actions"], [])
        self.assertEqual(generated["summary"]["total_flags"], 0)
        self.assertEqual(generated["summary"]["status"], "NO_RETIREMENT_ACTIONS")
        guard.validate_plan_schema(generated)

    def test_deterministic_output_and_digest_consistency_with_guard(self) -> None:
        entry_a = {
            "flag_name": "alpha_flag",
            "classification": "REMOVE",
            "retirement_intent": True,
            "reasons": ["Clean removal"],
            "evidence": [_flagsmith_evidence(feature_id=101)],
        }
        entry_b = {
            "flag_name": "zeta_flag",
            "classification": "REVIEW",
            "retirement_intent": False,
            "reasons": ["Dynamic reference exists"],
            "evidence": [_flagsmith_evidence(feature_id=102)],
        }

        report_order_1 = _sample_classification_report([copy.deepcopy(entry_b), copy.deepcopy(entry_a)])
        report_order_2 = _sample_classification_report([copy.deepcopy(entry_a), copy.deepcopy(entry_b)])

        plan_1 = plan.build_cleanup_plan(report_order_1, "commit123", target=SAMPLE_TARGET)
        plan_2 = plan.build_cleanup_plan(report_order_2, "commit123", target=SAMPLE_TARGET)

        self.assertEqual(plan_1, plan_2)
        self.assertEqual(
            plan.calculate_plan_digest(plan_1),
            guard.calculate_plan_digest(plan_2),
        )
        self.assertEqual(
            guard.verify_approval(plan_1, plan.calculate_plan_digest(plan_1)),
            plan.calculate_plan_digest(plan_1),
        )

    def test_reject_missing_target_or_feature_id_or_secrets(self) -> None:
        report = _sample_classification_report(
            [
                {
                    "flag_name": "retire_me",
                    "classification": "REMOVE",
                    "retirement_intent": True,
                    "reasons": ["Clean removal"],
                    "evidence": [_flagsmith_evidence(feature_id=305010)],
                }
            ]
        )

        # Missing target identity
        with self.assertRaises(plan.PlanInputError):
            plan.build_cleanup_plan(report, "commit123", target=None)

        # Missing project/environment in target
        bad_target = copy.deepcopy(SAMPLE_TARGET)
        del bad_target["environment"]["id"]
        with self.assertRaises(plan.PlanInputError):
            plan.build_cleanup_plan(report, "commit123", target=bad_target)

        # Secret inside target rejected
        secret_target = copy.deepcopy(SAMPLE_TARGET)
        secret_target["environment"]["api_key"] = "do-not-store"
        with self.assertRaises(plan.PlanInputError):
            plan.build_cleanup_plan(report, "commit123", target=secret_target)

        # Missing feature_id for REMOVE candidate rejected
        missing_fid_report = _sample_classification_report(
            [
                {
                    "flag_name": "retire_no_id",
                    "classification": "REMOVE",
                    "retirement_intent": True,
                    "reasons": ["Missing ID"],
                    "evidence": [_flagsmith_evidence(feature_id=None)],
                }
            ]
        )
        with self.assertRaises(plan.PlanGenerationError):
            plan.build_cleanup_plan(missing_fid_report, "commit123", target=SAMPLE_TARGET)

    def test_reject_invalid_classification_and_missing_evidence_and_unsupported_version(self) -> None:
        invalid_cls_report = _sample_classification_report(
            [
                {
                    "flag_name": "bad_flag",
                    "classification": "ARCHIVE_IMMEDIATELY",
                    "retirement_intent": True,
                    "reasons": ["Invalid"],
                    "evidence": [_flagsmith_evidence(feature_id=1)],
                }
            ]
        )
        with self.assertRaises(plan.PlanInputError):
            plan.build_cleanup_plan(invalid_cls_report, "commit123", target=SAMPLE_TARGET)

        missing_evidence_report = _sample_classification_report(
            [
                {
                    "flag_name": "no_ev",
                    "classification": "REMOVE",
                    "retirement_intent": True,
                    "reasons": ["Missing evidence"],
                    "evidence": [],
                }
            ]
        )
        with self.assertRaises(plan.PlanInputError):
            plan.build_cleanup_plan(missing_evidence_report, "commit123", target=SAMPLE_TARGET)

        unsafe_remove_report = _sample_classification_report(
            [
                {
                    "flag_name": "unsafe_remove",
                    "classification": "REMOVE",
                    "retirement_intent": True,
                    "reasons": ["Tampered report with segment overrides"],
                    "evidence": [_flagsmith_evidence(feature_id=2, segment_overrides=2)],
                }
            ]
        )
        with self.assertRaises(plan.PlanGenerationError):
            plan.build_cleanup_plan(unsafe_remove_report, "commit123", target=SAMPLE_TARGET)

        bad_version_report = _sample_classification_report([])
        bad_version_report["schema_version"] = "9.9"
        with self.assertRaises(plan.PlanInputError):
            plan.build_cleanup_plan(bad_version_report, "commit123", target=SAMPLE_TARGET)

    def test_reject_malformed_input_and_cli_end_to_end_with_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bad_file = tmp_dir / "bad.json"
            bad_file.write_text("{broken", encoding="utf-8")
            with self.assertRaises(plan.PlanInputError):
                plan.load_classification_report(bad_file)

            report = _sample_classification_report(
                [
                    {
                        "flag_name": "retire_me",
                        "classification": "REMOVE",
                        "retirement_intent": True,
                        "reasons": ["Clean retirement candidate"],
                        "evidence": [_flagsmith_evidence(feature_id=305020)],
                    }
                ]
            )
            cls_path = tmp_dir / "classification.json"
            plan_path = tmp_dir / "plan.json"
            cls_path.write_text(json.dumps(report), encoding="utf-8")

            commit = "5404fc8173c6cbaf2b7f42d8c1a13dc3e48ed183"
            exit_code = plan.main(
                [
                    "--classification",
                    str(cls_path),
                    "--base-commit",
                    commit,
                    "--organisation-id",
                    "42135",
                    "--organisation-name",
                    "Toggle Wars",
                    "--project-id",
                    "56426",
                    "--project-name",
                    "Toggle Wars",
                    "--environment-id",
                    "120700",
                    "--environment-name",
                    "Development",
                    "--output",
                    str(plan_path),
                ]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(plan_path.is_file())

            loaded = guard.load_plan(plan_path)
            digest = guard.calculate_plan_digest(loaded)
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
                        "stalecommit999",
                    ]
                ),
                1,
            )

    def test_consumes_report_target_automatically_and_rejects_conflicting_manual_target(self) -> None:
        report = _sample_classification_report(
            [
                {
                    "flag_name": "retire_me",
                    "classification": "REMOVE",
                    "retirement_intent": True,
                    "reasons": ["Clean retirement candidate"],
                    "evidence": [_flagsmith_evidence(feature_id=305021)],
                }
            ]
        )
        report["target"] = copy.deepcopy(SAMPLE_TARGET)

        # Consumes report["target"] automatically without manual target arg
        generated = plan.build_cleanup_plan(report, "commit123")
        self.assertEqual(generated["target"], SAMPLE_TARGET)
        self.assertEqual(generated["actions"][0]["target"], SAMPLE_TARGET)

        # Rejects conflicting manually supplied target
        conflicting = copy.deepcopy(SAMPLE_TARGET)
        conflicting["environment"]["id"] = 999999
        conflicting["environment"]["name"] = "Production"
        with self.assertRaises(plan.PlanInputError):
            plan.build_cleanup_plan(report, "commit123", target=conflicting)

        # Rejects conflicting partial CLI override
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cls_path = tmp_dir / "cls.json"
            cls_path.write_text(json.dumps(report), encoding="utf-8")
            self.assertEqual(
                plan.main(
                    [
                        "--classification",
                        str(cls_path),
                        "--base-commit",
                        "commit123",
                        "--project-id",
                        "99999",
                    ]
                ),
                1,
            )


if __name__ == "__main__":
    unittest.main()
