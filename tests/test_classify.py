"""Unit tests for FlagFree's classification engine (scripts/classify.py)."""

from __future__ import annotations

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

import classify  # noqa: E402


def _make_feature(
    name: str,
    *,
    project_enabled: bool = False,
    env_enabled: bool = False,
    code_references: int = 0,
    segment_overrides: int = 0,
    identity_overrides: int = 0,
    lifecycle_stage: str = "stale",
) -> dict:
    return {
        "name": name,
        "project_feature": {
            "id": 100,
            "type": "standard",
            "default_value": None,
            "enabled": project_enabled,
        },
        "environment_flag": {
            "type": "standard",
            "description": "",
            "enabled": env_enabled,
            "value": None,
            "segment_overrides": segment_overrides,
            "identity_overrides": identity_overrides,
            "code_references": code_references,
            "lifecycle_stage": lifecycle_stage,
        },
    }


def _make_inventory(*features: dict) -> dict:
    return {
        "schema_version": "0.1",
        "source": {"tool": "flagsmith-cli", "commands": []},
        "features": list(features),
        "unmatched_project_features": [],
        "unmatched_environment_flags": [],
    }


def _make_scan_report(
    references: list[dict] | None = None,
    dynamic_references: list[dict] | None = None,
) -> dict:
    return {
        "schema_version": "0.1",
        "scan_root": "demo",
        "references": references or [],
        "dynamic_references": dynamic_references or [],
        "skipped_files": [],
        "warnings": [],
    }


def _static_ref(flag_name: str, file: str = "src/app.js", line: int = 10) -> dict:
    return {
        "file": file,
        "line": line,
        "column": 5,
        "method": "flagsmith.hasFeature",
        "flag_name": flag_name,
        "reference_type": "STATIC",
        "snippet": f'flagsmith.hasFeature("{flag_name}")',
    }


def _dynamic_ref(file: str = "src/app.js", line: int = 20) -> dict:
    return {
        "file": file,
        "line": line,
        "column": 5,
        "method": "flagsmith.hasFeature",
        "flag_name": None,
        "reference_type": "DYNAMIC",
        "reason": "non_literal_or_uncertain_argument",
        "snippet": "flagsmith.hasFeature(flagName)",
    }


class ClassifyTests(unittest.TestCase):
    """Verify conservative flag classification rules, summary counts, and validation."""

    def test_static_reference_produces_keep(self) -> None:
        feature = _make_feature("show_demo_button", project_enabled=False, env_enabled=True)
        result = classify.classify_feature(
            feature,
            static_references=[_static_ref("show_demo_button")],
            dynamic_references=[],
            retirement_intent=False,
        )
        self.assertEqual(result["classification"], "KEEP")
        flagsmith_ev = [e for e in result["evidence"] if e["type"] == "flagsmith_state"][0]
        self.assertFalse(flagsmith_ev["project_feature_enabled"])
        self.assertTrue(flagsmith_ev["environment_flag_enabled"])

    def test_dynamic_reference_produces_review_even_with_retirement_intent(self) -> None:
        feature = _make_feature("candidate_flag")
        without_intent = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[_dynamic_ref()],
            retirement_intent=False,
        )
        with_intent = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[_dynamic_ref()],
            retirement_intent=True,
        )
        self.assertEqual(without_intent["classification"], "REVIEW")
        self.assertEqual(with_intent["classification"], "REVIEW")

    def test_flagsmith_metadata_scanner_disagreement_produces_review(self) -> None:
        feature = _make_feature("ghost_flag", code_references=2)
        result = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[],
            retirement_intent=True,
        )
        self.assertEqual(result["classification"], "REVIEW")

    def test_segment_overrides_produce_review(self) -> None:
        feature = _make_feature("segmented_flag", segment_overrides=1)
        result = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[],
            retirement_intent=True,
        )
        self.assertEqual(result["classification"], "REVIEW")

    def test_identity_overrides_produce_review(self) -> None:
        feature = _make_feature("identity_flag", identity_overrides=3)
        result = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[],
            retirement_intent=True,
        )
        self.assertEqual(result["classification"], "REVIEW")

    def test_no_references_without_retirement_intent_produces_unknown(self) -> None:
        feature = _make_feature("unreferenced_flag")
        result = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[],
            retirement_intent=False,
        )
        self.assertEqual(result["classification"], "UNKNOWN")

    def test_disabled_status_alone_never_produces_remove(self) -> None:
        feature = _make_feature(
            "disabled_flag",
            project_enabled=False,
            env_enabled=False,
            lifecycle_stage="stale",
        )
        result = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[],
            retirement_intent=False,
        )
        self.assertNotEqual(result["classification"], "REMOVE")
        self.assertEqual(result["classification"], "UNKNOWN")

    def test_explicit_retirement_intent_with_all_safety_conditions_met_produces_remove(self) -> None:
        feature = _make_feature(
            "obsolete_flag",
            project_enabled=False,
            env_enabled=False,
            code_references=0,
            segment_overrides=0,
            identity_overrides=0,
        )
        result = classify.classify_feature(
            feature,
            static_references=[],
            dynamic_references=[],
            retirement_intent=True,
        )
        self.assertEqual(result["classification"], "REMOVE")
        self.assertTrue(result["retirement_intent"])

    def test_static_references_override_retirement_intent(self) -> None:
        feature = _make_feature("still_used_flag")
        result = classify.classify_feature(
            feature,
            static_references=[_static_ref("still_used_flag")],
            dynamic_references=[],
            retirement_intent=True,
        )
        self.assertEqual(result["classification"], "KEEP")

    def test_multiple_flags_classified_independently_and_summary_counts_accurate(self) -> None:
        inventory = _make_inventory(
            _make_feature("keep_flag"),
            _make_feature("remove_flag"),
            _make_feature("review_flag", segment_overrides=2),
            _make_feature("unknown_flag"),
        )
        scan_report = _make_scan_report(
            references=[_static_ref("keep_flag")],
            dynamic_references=[],
        )

        report = classify.classify_inventory(
            inventory,
            scan_report,
            retirement_intents=["remove_flag", "review_flag"],
        )

        by_name = {
            item["flag_name"]: item["classification"]
            for item in report["classifications"]
        }
        self.assertEqual(
            by_name,
            {
                "keep_flag": "KEEP",
                "remove_flag": "REMOVE",
                "review_flag": "REVIEW",
                "unknown_flag": "UNKNOWN",
            },
        )
        self.assertEqual(
            report["summary"],
            {"REMOVE": 1, "KEEP": 1, "REVIEW": 1, "UNKNOWN": 1},
        )

    def test_missing_or_malformed_inputs_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            missing = tmp_dir / "missing.json"
            bad_json = tmp_dir / "bad.json"
            bad_json.write_text("{broken", encoding="utf-8")
            list_json = tmp_dir / "list.json"
            list_json.write_text("[]", encoding="utf-8")

            with self.assertRaises(classify.InputLoadError):
                classify.load_json(missing)
            with self.assertRaises(classify.InputLoadError):
                classify.load_json(bad_json)
            with self.assertRaises(classify.InputValidationError):
                classify.load_json(list_json)

        with self.assertRaises(classify.InputValidationError):
            classify.classify_inventory({}, _make_scan_report())
        with self.assertRaises(classify.InputValidationError):
            classify.classify_inventory(_make_inventory(), {"references": []})

    def test_cli_with_multiple_retire_flags_and_output_file(self) -> None:
        inventory = _make_inventory(
            _make_feature("retire_one"),
            _make_feature("retire_two"),
            _make_feature("keep_me"),
        )
        scan_report = _make_scan_report(references=[_static_ref("keep_me")])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            scan_path = tmp_dir / "scan-report.json"
            out_path = tmp_dir / "classification.json"
            inv_path.write_text(json.dumps(inventory), encoding="utf-8")
            scan_path.write_text(json.dumps(scan_report), encoding="utf-8")

            exit_code = classify.main(
                [
                    "--inventory",
                    str(inv_path),
                    "--scan-report",
                    str(scan_path),
                    "--retire",
                    "retire_one",
                    "--retire",
                    "retire_two",
                    "--output",
                    str(out_path),
                ]
            )
            self.assertEqual(exit_code, 0)
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written["summary"]["REMOVE"], 2)
            self.assertEqual(written["summary"]["KEEP"], 1)

    def test_inventory_target_identity_preserved_in_classification_report(self) -> None:
        inv = _make_inventory(_make_feature("show_demo_button"))
        inv["target"] = {
            "provider": "flagsmith",
            "organisation": {"id": 42135, "name": "Toggle Wars"},
            "project": {"id": 56426, "name": "Toggle Wars"},
            "environment": {"id": 120700, "name": "Development"},
        }
        report = classify.classify_inventory(inv, _make_scan_report())
        self.assertEqual(report["target"], inv["target"])

    def test_cross_environment_coverage_forces_review_on_gaps_or_prod_state(self) -> None:
        feature = _make_feature("legacy_flag", project_enabled=False, env_enabled=False)

        # Incomplete coverage -> REVIEW even with retirement intent
        inv_incomplete = _make_inventory(feature)
        inv_incomplete["environment_coverage"] = {
            "project_id": 56426,
            "complete": False,
            "total_environments": 2,
            "inspected_environments": 1,
            "missing_environments": [{"id": 120701, "name": "Production", "reason": "timeout"}],
            "environments": [
                {"id": 120700, "name": "Development", "inspected": True, "flags": {"legacy_flag": feature["environment_flag"]}},
                {"id": 120701, "name": "Production", "inspected": False, "flags": {}},
            ],
        }
        res_inc = classify.classify_inventory(inv_incomplete, _make_scan_report(), retirement_intents=["legacy_flag"])
        self.assertEqual(res_inc["classifications"][0]["classification"], "REVIEW")

        # Active override in Production -> REVIEW even though Development is clean
        prod_override = {**feature["environment_flag"], "segment_overrides": 1}
        inv_override = _make_inventory(feature)
        inv_override["environment_coverage"] = {
            "project_id": 56426,
            "complete": True,
            "total_environments": 2,
            "inspected_environments": 2,
            "missing_environments": [],
            "environments": [
                {"id": 120700, "name": "Development", "inspected": True, "flags": {"legacy_flag": feature["environment_flag"]}},
                {"id": 120701, "name": "Production", "inspected": True, "flags": {"legacy_flag": prod_override}},
            ],
        }
        res_ovr = classify.classify_inventory(inv_override, _make_scan_report(), retirement_intents=["legacy_flag"])
        self.assertEqual(res_ovr["classifications"][0]["classification"], "REVIEW")

        # Clean across both environments -> REMOVE allowed
        inv_clean = _make_inventory(feature)
        inv_clean["environment_coverage"] = {
            "project_id": 56426,
            "complete": True,
            "total_environments": 2,
            "inspected_environments": 2,
            "missing_environments": [],
            "environments": [
                {"id": 120700, "name": "Development", "inspected": True, "flags": {"legacy_flag": feature["environment_flag"]}},
                {"id": 120701, "name": "Production", "inspected": True, "flags": {"legacy_flag": feature["environment_flag"]}},
            ],
        }
        res_clean = classify.classify_inventory(inv_clean, _make_scan_report(), retirement_intents=["legacy_flag"])
        self.assertEqual(res_clean["classifications"][0]["classification"], "REMOVE")

    def test_inventory_warnings_propagate_to_classification_report_and_summary(self) -> None:
        inv = _make_inventory(_make_feature("alpha_flag"))
        inv["warnings"] = [
            "Target project display name mismatch for authoritative project ID 101."
        ]
        report = classify.classify_inventory(inv, _make_scan_report())
        self.assertEqual(report["warnings"], inv["warnings"])
        summary_text = classify._format_summary(report)
        self.assertIn("Warning: Target project display name mismatch", summary_text)


if __name__ == "__main__":
    unittest.main()
