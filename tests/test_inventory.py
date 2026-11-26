"""Unit tests for FlagFree's read-only Flagsmith inventory collector."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS_DIR = (
    Path(__file__).resolve().parents[1] / ".agents" / "skills" / "flagfree" / "scripts"
)
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import inventory  # noqa: E402


SAMPLE_FEATURES = [
    {
        "id": 305007,
        "name": "show_demo_button",
        "type": "standard",
        "default_value": None,
        "enabled": False,
    }
]

SAMPLE_ENV_FLAGS = [
    {
        "feature": "show_demo_button",
        "type": "standard",
        "description": "",
        "enabled": True,
        "value": None,
        "segment_overrides": 0,
        "identity_overrides": 0,
        "code_references": 0,
        "lifecycle_stage": "new",
    }
]


def _completed_process(
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["flagsmith"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


class InventoryTests(unittest.TestCase):
    """Test Flagsmith CLI execution, validation, normalization, and saving."""

    @patch("inventory.subprocess.run")
    def test_fetch_features_valid_json(self, mock_run) -> None:
        mock_run.return_value = _completed_process(stdout=json.dumps(SAMPLE_FEATURES))

        features = inventory.fetch_features()

        self.assertEqual(features, SAMPLE_FEATURES)
        mock_run.assert_called_once()
        call_args, call_kwargs = mock_run.call_args
        self.assertEqual(call_args[0], ["flagsmith", "feature", "list", "--json"])
        self.assertFalse(call_kwargs["shell"])

    @patch("inventory.subprocess.run")
    def test_fetch_environment_flags_valid_json(self, mock_run) -> None:
        mock_run.return_value = _completed_process(stdout=json.dumps(SAMPLE_ENV_FLAGS))

        env_flags = inventory.fetch_environment_flags()

        self.assertEqual(env_flags, SAMPLE_ENV_FLAGS)
        call_args, call_kwargs = mock_run.call_args
        self.assertEqual(call_args[0], ["flagsmith", "flag", "list", "--json"])
        self.assertFalse(call_kwargs["shell"])

    def test_matching_by_feature_name_and_preserving_separate_enabled_values(self) -> None:
        features_snapshot = copy.deepcopy(SAMPLE_FEATURES)
        env_snapshot = copy.deepcopy(SAMPLE_ENV_FLAGS)

        normalized = inventory.normalize_inventory(SAMPLE_FEATURES, SAMPLE_ENV_FLAGS)

        self.assertEqual(SAMPLE_FEATURES, features_snapshot)
        self.assertEqual(SAMPLE_ENV_FLAGS, env_snapshot)
        self.assertEqual(normalized["schema_version"], "0.1")
        self.assertEqual(
            normalized["source"]["commands"],
            ["flagsmith feature list --json", "flagsmith flag list --json"],
        )
        self.assertEqual(len(normalized["features"]), 1)
        self.assertEqual(normalized["unmatched_project_features"], [])
        self.assertEqual(normalized["unmatched_environment_flags"], [])

        entry = normalized["features"][0]
        self.assertEqual(entry["name"], "show_demo_button")
        self.assertFalse(entry["project_feature"]["enabled"])
        self.assertTrue(entry["environment_flag"]["enabled"])
        self.assertEqual(entry["environment_flag"]["code_references"], 0)
        self.assertEqual(entry["environment_flag"]["lifecycle_stage"], "new")

    def test_unmatched_project_features_and_unmatched_environment_flags(self) -> None:
        features = [
            *SAMPLE_FEATURES,
            {
                "id": 305008,
                "name": "project_only_flag",
                "type": "standard",
                "default_value": "v1",
                "enabled": True,
            },
        ]
        env_flags = [
            *SAMPLE_ENV_FLAGS,
            {
                "feature": "env_only_flag",
                "type": "standard",
                "description": "orphaned env entry",
                "enabled": False,
                "value": None,
                "segment_overrides": 1,
                "identity_overrides": 0,
                "code_references": 2,
                "lifecycle_stage": "stale",
            },
        ]

        normalized = inventory.normalize_inventory(features, env_flags)

        self.assertEqual([item["name"] for item in normalized["features"]], ["show_demo_button"])
        self.assertEqual(len(normalized["unmatched_project_features"]), 1)
        self.assertEqual(
            normalized["unmatched_project_features"][0]["name"],
            "project_only_flag",
        )
        self.assertEqual(len(normalized["unmatched_environment_flags"]), 1)
        self.assertEqual(
            normalized["unmatched_environment_flags"][0]["feature"],
            "env_only_flag",
        )

    def test_unknown_fields_preserved(self) -> None:
        features = [
            {
                **SAMPLE_FEATURES[0],
                "custom_project_meta": {"owner": "platform"},
                "tags": ["checkout"],
            }
        ]
        env_flags = [
            {
                **SAMPLE_ENV_FLAGS[0],
                "custom_env_metric": 42,
                "last_evaluated_at": "2026-11-26T00:00:00Z",
            }
        ]

        normalized = inventory.normalize_inventory(features, env_flags)
        entry = normalized["features"][0]

        self.assertEqual(entry["project_feature"]["custom_project_meta"], {"owner": "platform"})
        self.assertEqual(entry["project_feature"]["tags"], ["checkout"])
        self.assertEqual(entry["environment_flag"]["custom_env_metric"], 42)
        self.assertEqual(
            entry["environment_flag"]["last_evaluated_at"],
            "2026-11-26T00:00:00Z",
        )

    @patch("inventory.subprocess.run", side_effect=FileNotFoundError("flagsmith missing"))
    def test_missing_flagsmith_executable(self, _mock_run) -> None:
        with self.assertRaises(inventory.FlagsmithNotFoundError):
            inventory.run_flagsmith_command(["feature", "list", "--json"])

    @patch("inventory.subprocess.run")
    def test_nonzero_cli_exit_code(self, mock_run) -> None:
        mock_run.return_value = _completed_process(
            stdout="",
            stderr="Not authenticated",
            returncode=2,
        )
        with self.assertRaises(inventory.FlagsmithCommandError):
            inventory.run_flagsmith_command(["feature", "list", "--json"])

    @patch("inventory.subprocess.run")
    def test_invalid_json_rejected(self, mock_run) -> None:
        mock_run.return_value = _completed_process(stdout="{broken json")
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.run_flagsmith_command(["feature", "list", "--json"])

    @patch("inventory.subprocess.run")
    def test_unexpected_json_structure_rejected(self, mock_run) -> None:
        # Scalar top-level JSON rejected by run_flagsmith_command
        mock_run.return_value = _completed_process(stdout='"just-a-string"')
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.run_flagsmith_command(["feature", "list", "--json"])

        # Dict top-level JSON rejected by fetch_features / fetch_environment_flags
        mock_run.return_value = _completed_process(stdout='{"unexpected": "object"}')
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.fetch_features()
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.fetch_environment_flags()

        # List containing non-object element rejected
        mock_run.return_value = _completed_process(stdout='["not-an-object"]')
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.fetch_features()

    @patch(
        "inventory.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["flagsmith"], timeout=5),
    )
    def test_timeout_handling(self, _mock_run) -> None:
        with self.assertRaises(inventory.FlagsmithTimeoutError):
            inventory.run_flagsmith_command(["flag", "list", "--json"], timeout=5)

    @patch("inventory.subprocess.run")
    def test_collect_and_save_json_file_output_and_cli(self, mock_run) -> None:
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(SAMPLE_FEATURES)),
            _completed_process(stdout=json.dumps(SAMPLE_ENV_FLAGS)),
            _completed_process(stdout=json.dumps(SAMPLE_FEATURES)),
            _completed_process(stdout=json.dumps(SAMPLE_ENV_FLAGS)),
        ]

        collected = inventory.collect_inventory()
        self.assertEqual(len(collected["features"]), 1)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "nested" / "inventory.json"
            exit_code = inventory.main(["--output", str(out_path)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_path.is_file())

            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written, collected)


if __name__ == "__main__":
    unittest.main()
