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


SAMPLE_CONFIG = {
    "configPath": {"value": "D:\\FlagFree\\flagsmith.json", "source": "default"},
    "project": {"value": 56426, "name": "Toggle Wars", "source": "config"},
    "organisation": {"value": None, "source": "default"},
    "environment": {
        "value": "ser.FAKE_CLIENT_SDK_KEY_DO_NOT_SAVE",
        "name": "Development",
        "source": "config",
    },
    "apiUrl": {"value": "https://api.flagsmith.com", "source": "default"},
}

SAMPLE_ORGS = [
    {
        "id": 42135,
        "uuid": "57d9e13e-93a5-44f8-9ee0-a15defe99fa1",
        "name": "Toggle Wars",
    }
]

SAMPLE_PROJECTS = [
    {
        "id": 56426,
        "uuid": "52d9e424-9f56-4374-9ae6-9e0e61c9ab8e",
        "name": "Toggle Wars",
        "organisation": 42135,
    }
]

SAMPLE_ENVIRONMENTS = [
    {
        "id": 120700,
        "uuid": "c9f1d21e-6e42-48e7-bd30-6a9a0ba9ea02",
        "name": "Development",
        "api_key": "FAKE_DEV_API_KEY_SECRET",
        "project": 56426,
    },
    {
        "id": 120701,
        "uuid": "0bc748ef-927e-44af-a05b-d8348baa6d49",
        "name": "Production",
        "api_key": "FAKE_PROD_API_KEY_SECRET",
        "project": 56426,
    },
]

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


def _mock_cli_sequence(
    *,
    config=SAMPLE_CONFIG,
    projects=SAMPLE_PROJECTS,
    orgs=SAMPLE_ORGS,
    envs=SAMPLE_ENVIRONMENTS,
    features=SAMPLE_FEATURES,
    env_flags=SAMPLE_ENV_FLAGS,
    prod_env_flags=SAMPLE_ENV_FLAGS,
) -> list[subprocess.CompletedProcess[str]]:
    return [
        _completed_process(stdout=json.dumps(config)),
        _completed_process(stdout=json.dumps(projects)),
        _completed_process(stdout=json.dumps(orgs)),
        _completed_process(stdout=json.dumps(envs)),
        _completed_process(stdout=json.dumps(features)),
        _completed_process(stdout=json.dumps(env_flags)),
        _completed_process(stdout=json.dumps(prod_env_flags)),
    ]


class InventoryTests(unittest.TestCase):
    """Test Flagsmith CLI execution, target identity resolution, redaction, and normalization."""

    @patch("inventory.subprocess.run")
    def test_fetch_target_identity_success_and_secret_redaction(self, mock_run) -> None:
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(SAMPLE_CONFIG)),
            _completed_process(stdout=json.dumps(SAMPLE_PROJECTS)),
            _completed_process(stdout=json.dumps(SAMPLE_ORGS)),
            _completed_process(stdout=json.dumps(SAMPLE_ENVIRONMENTS)),
        ]

        target = inventory.fetch_target_identity()

        self.assertEqual(
            target,
            {
                "provider": "flagsmith",
                "organisation": {
                    "id": 42135,
                    "uuid": "57d9e13e-93a5-44f8-9ee0-a15defe99fa1",
                    "name": "Toggle Wars",
                },
                "project": {
                    "id": 56426,
                    "uuid": "52d9e424-9f56-4374-9ae6-9e0e61c9ab8e",
                    "name": "Toggle Wars",
                },
                "environment": {
                    "id": 120700,
                    "uuid": "c9f1d21e-6e42-48e7-bd30-6a9a0ba9ea02",
                    "name": "Development",
                },
            },
        )
        serialized = json.dumps(target)
        self.assertNotIn("FAKE_CLIENT_SDK_KEY_DO_NOT_SAVE", serialized)
        self.assertNotIn("FAKE_DEV_API_KEY_SECRET", serialized)
        self.assertNotIn("api_key", serialized)
        self.assertNotIn("configPath", serialized)

    @patch("inventory.subprocess.run")
    def test_missing_organisation_identity_rejected(self, mock_run) -> None:
        proj_no_org = [{**SAMPLE_PROJECTS[0], "organisation": None}]
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(SAMPLE_CONFIG)),
            _completed_process(stdout=json.dumps(proj_no_org)),
        ]
        with self.assertRaises(inventory.FlagsmithTargetError):
            inventory.fetch_target_identity()

    @patch("inventory.subprocess.run")
    def test_missing_project_identity_rejected(self, mock_run) -> None:
        cfg_no_proj = {**SAMPLE_CONFIG, "project": {"value": None, "source": "default"}}
        mock_run.side_effect = [_completed_process(stdout=json.dumps(cfg_no_proj))]
        with self.assertRaises(inventory.FlagsmithTargetError):
            inventory.fetch_target_identity()

    @patch("inventory.subprocess.run")
    def test_missing_environment_identity_rejected(self, mock_run) -> None:
        cfg_no_env = {
            **SAMPLE_CONFIG,
            "environment": {"value": None, "name": None, "source": "default"},
        }
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(cfg_no_env)),
            _completed_process(stdout=json.dumps(SAMPLE_PROJECTS)),
            _completed_process(stdout=json.dumps(SAMPLE_ORGS)),
            _completed_process(stdout=json.dumps(SAMPLE_ENVIRONMENTS)),
        ]
        with self.assertRaises(inventory.FlagsmithTargetError):
            inventory.fetch_target_identity()

    @patch("inventory.subprocess.run")
    def test_environment_belonging_to_different_project_rejected(self, mock_run) -> None:
        wrong_project_envs = [{**SAMPLE_ENVIRONMENTS[0], "project": 99999}]
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(SAMPLE_CONFIG)),
            _completed_process(stdout=json.dumps(SAMPLE_PROJECTS)),
            _completed_process(stdout=json.dumps(SAMPLE_ORGS)),
            _completed_process(stdout=json.dumps(wrong_project_envs)),
        ]
        with self.assertRaises(inventory.FlagsmithTargetError):
            inventory.fetch_target_identity()

    @patch("inventory.subprocess.run")
    def test_ambiguous_project_or_environment_resolution_rejected(self, mock_run) -> None:
        # Ambiguous project by name when ID is not provided
        cfg_name_proj = {**SAMPLE_CONFIG, "project": {"value": "Toggle Wars", "source": "config"}}
        dup_projects = [
            SAMPLE_PROJECTS[0],
            {**SAMPLE_PROJECTS[0], "id": 56427},
        ]
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(cfg_name_proj)),
            _completed_process(stdout=json.dumps(dup_projects)),
        ]
        with self.assertRaises(inventory.FlagsmithTargetError):
            inventory.fetch_target_identity()

        # Ambiguous environment when two entries share name and no key differentiates
        cfg_no_key = {
            **SAMPLE_CONFIG,
            "environment": {"value": None, "name": "Development", "source": "config"},
        }
        dup_envs = [
            SAMPLE_ENVIRONMENTS[0],
            {**SAMPLE_ENVIRONMENTS[0], "id": 120799},
        ]
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(cfg_no_key)),
            _completed_process(stdout=json.dumps(SAMPLE_PROJECTS)),
            _completed_process(stdout=json.dumps(SAMPLE_ORGS)),
            _completed_process(stdout=json.dumps(dup_envs)),
        ]
        with self.assertRaises(inventory.FlagsmithTargetError):
            inventory.fetch_target_identity()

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
        mock_run.return_value = _completed_process(stdout='"just-a-string"')
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.run_flagsmith_command(["feature", "list", "--json"])

        mock_run.return_value = _completed_process(stdout='{"unexpected": "object"}')
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.fetch_features()
        with self.assertRaises(inventory.FlagsmithResponseError):
            inventory.fetch_environment_flags()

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

    def test_save_inventory_rejects_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "inventory.json"
            leaky = {
                "schema_version": "0.1",
                "target": {"environment": {"api_key": "secret"}},
                "features": [],
            }
            with self.assertRaises(inventory.InventoryError):
                inventory.save_inventory(leaky, out_path)

    @patch("inventory.subprocess.run")
    def test_collect_and_save_json_file_output_and_cli_no_secrets(self, mock_run) -> None:
        mock_run.side_effect = [
            *_mock_cli_sequence(),
            *_mock_cli_sequence(),
        ]

        collected = inventory.collect_inventory()
        self.assertEqual(len(collected["features"]), 1)
        self.assertEqual(collected["target"]["project"]["id"], 56426)
        self.assertEqual(collected["target"]["environment"]["id"], 120700)
        self.assertTrue(collected["environment_coverage"]["complete"])
        self.assertEqual(collected["environment_coverage"]["inspected_environments"], 2)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "nested" / "inventory.json"
            exit_code = inventory.main(["--output", str(out_path)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_path.is_file())

            raw_written = out_path.read_text(encoding="utf-8")
            self.assertNotIn("FAKE_CLIENT_SDK_KEY_DO_NOT_SAVE", raw_written)
            self.assertNotIn("FAKE_DEV_API_KEY_SECRET", raw_written)
            self.assertNotIn("FAKE_PROD_API_KEY_SECRET", raw_written)
            self.assertNotIn("api_key", raw_written)
            written = json.loads(raw_written)
            self.assertEqual(written, collected)

    @patch("inventory.subprocess.run")
    def test_project_environment_coverage_handles_failure_and_redacts_api_key(self, mock_run) -> None:
        mock_run.side_effect = [
            _completed_process(stdout=json.dumps(SAMPLE_ENV_FLAGS)),
            _completed_process(
                stdout="",
                stderr="Auth failed for key FAKE_PROD_API_KEY_SECRET and ser.AbCdEfGhIjKlMnOpQrStUvWx",
                returncode=1,
            ),
        ]

        coverage = inventory.fetch_project_environment_coverage(
            56426,
            env_records=SAMPLE_ENVIRONMENTS,
        )

        self.assertFalse(coverage["complete"])
        self.assertEqual(coverage["total_environments"], 2)
        self.assertEqual(coverage["inspected_environments"], 1)
        self.assertEqual(len(coverage["missing_environments"]), 1)
        self.assertEqual(coverage["missing_environments"][0]["name"], "Production")
        serialized = json.dumps(coverage)
        self.assertNotIn("FAKE_DEV_API_KEY_SECRET", serialized)
        self.assertNotIn("FAKE_PROD_API_KEY_SECRET", serialized)
        self.assertNotIn("AbCdEfGhIjKlMnOpQrStUvWx", serialized)
        self.assertIn("<REDACTED>", serialized)


if __name__ == "__main__":
    unittest.main()
