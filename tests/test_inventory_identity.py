"""Regression tests for FlagFree Flagsmith target identity validation."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest import mock

SCRIPTS_DIR = (
    Path(__file__).resolve().parents[1] / ".agents" / "skills" / "flagfree" / "scripts"
)
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import inventory  # noqa: E402


def _make_mock_cli(
    *,
    config_payload: object,
    projects_payload: object,
    orgs_payload: object,
    envs_payload: object,
    features_payload: object | None = None,
    flags_payload: object | None = None,
):
    """Build a fake run_flagsmith_command handler returning scripted CLI payloads."""

    def _runner(args, **_kwargs):
        cmd = tuple(args[:3]) if len(args) >= 3 else tuple(args)
        if tuple(args[:2]) == ("config", "--json"):
            if isinstance(config_payload, Exception):
                raise config_payload
            return config_payload
        if cmd == ("project", "list", "--json"):
            if isinstance(projects_payload, Exception):
                raise projects_payload
            return projects_payload
        if cmd == ("organisation", "list", "--json"):
            if isinstance(orgs_payload, Exception):
                raise orgs_payload
            return orgs_payload
        if cmd == ("environment", "list", "--json"):
            if isinstance(envs_payload, Exception):
                raise envs_payload
            return envs_payload
        if cmd == ("feature", "list", "--json"):
            return features_payload if features_payload is not None else []
        if tuple(args[:3]) == ("flag", "list", "--json"):
            return flags_payload if flags_payload is not None else []
        raise AssertionError(f"Unexpected Flagsmith CLI command: {args!r}")

    return _runner


class TestInventoryIdentityValidation(unittest.TestCase):
    """Verify authoritative numeric ID validation and display-name warnings."""

    def test_matching_ids_and_matching_names(self) -> None:
        runner = _make_mock_cli(
            config_payload={
                "project": {"value": 101, "name": "Demo Project"},
                "organisation": {"value": 11, "name": "Demo Org"},
                "environment": {"value": "client_key_dev", "name": "Development"},
            },
            projects_payload=[{"id": 101, "name": "Demo Project", "organisation": 11}],
            orgs_payload=[{"id": 11, "name": "Demo Org"}],
            envs_payload=[
                {
                    "id": 1001,
                    "name": "Development",
                    "project": 101,
                    "api_key": "client_key_dev",
                }
            ],
            features_payload=[
                {"id": 501, "name": "alpha_flag", "type": "standard", "enabled": False}
            ],
            flags_payload=[
                {
                    "feature": "alpha_flag",
                    "type": "standard",
                    "enabled": False,
                    "segment_overrides": 0,
                    "identity_overrides": 0,
                    "code_references": 0,
                }
            ],
        )

        with mock.patch.object(inventory, "run_flagsmith_command", side_effect=runner):
            result = inventory.collect_inventory()

        self.assertEqual(result["target"]["project"]["id"], 101)
        self.assertEqual(result["target"]["project"]["name"], "Demo Project")
        self.assertEqual(result["target"]["organisation"]["id"], 11)
        self.assertEqual(result["target"]["environment"]["id"], 1001)
        self.assertEqual(result["warnings"], [])

    def test_matching_ids_but_conflicting_display_names_warns_non_blocking(self) -> None:
        runner = _make_mock_cli(
            config_payload={
                "project": {"value": 101, "name": "Stale Project Name"},
                "organisation": {"value": 11, "name": "Demo Org"},
                "environment": {"value": "client_key_dev", "name": "Development"},
            },
            projects_payload=[{"id": 101, "name": "Renamed Project", "organisation": 11}],
            orgs_payload=[{"id": 11, "name": "Demo Org"}],
            envs_payload=[
                {
                    "id": 1001,
                    "name": "Development",
                    "project": 101,
                    "api_key": "client_key_dev",
                }
            ],
            features_payload=[
                {"id": 501, "name": "alpha_flag", "type": "standard", "enabled": False}
            ],
            flags_payload=[
                {
                    "feature": "alpha_flag",
                    "type": "standard",
                    "enabled": False,
                    "segment_overrides": 0,
                    "identity_overrides": 0,
                    "code_references": 0,
                }
            ],
        )

        with mock.patch.object(inventory, "run_flagsmith_command", side_effect=runner):
            result = inventory.collect_inventory()

        self.assertEqual(result["target"]["project"]["id"], 101)
        self.assertEqual(result["target"]["project"]["name"], "Renamed Project")
        self.assertEqual(len(result["warnings"]), 1)
        warning = result["warnings"][0]
        self.assertIn("101", warning)
        self.assertIn("Stale Project Name", warning)
        self.assertIn("Renamed Project", warning)

    def test_mismatched_project_ids_fail_closed(self) -> None:
        runner = _make_mock_cli(
            config_payload={
                "project": {"value": 999, "name": "Demo Project"},
                "organisation": {"value": 11, "name": "Demo Org"},
                "environment": {"value": "client_key_dev", "name": "Development"},
            },
            projects_payload=[{"id": 101, "name": "Demo Project", "organisation": 11}],
            orgs_payload=[{"id": 11, "name": "Demo Org"}],
            envs_payload=[
                {
                    "id": 1001,
                    "name": "Development",
                    "project": 101,
                    "api_key": "client_key_dev",
                }
            ],
        )

        with mock.patch.object(inventory, "run_flagsmith_command", side_effect=runner):
            with self.assertRaises(inventory.FlagsmithTargetError):
                inventory.collect_inventory()

    def test_missing_or_non_numeric_project_id_fails_closed(self) -> None:
        for bad_project_cfg in (
            {"name": "Demo Project"},
            {"value": None, "name": "Demo Project"},
            {"value": "Demo Project", "name": "Demo Project"},
            {"value": 0, "name": "Demo Project"},
        ):
            runner = _make_mock_cli(
                config_payload={
                    "project": bad_project_cfg,
                    "organisation": {"value": 11, "name": "Demo Org"},
                    "environment": {"value": "client_key_dev", "name": "Development"},
                },
                projects_payload=[{"id": 101, "name": "Demo Project", "organisation": 11}],
                orgs_payload=[{"id": 11, "name": "Demo Org"}],
                envs_payload=[
                    {
                        "id": 1001,
                        "name": "Development",
                        "project": 101,
                        "api_key": "client_key_dev",
                    }
                ],
            )
            with self.subTest(project_cfg=bad_project_cfg):
                with mock.patch.object(inventory, "run_flagsmith_command", side_effect=runner):
                    with self.assertRaises(inventory.FlagsmithTargetError):
                        inventory.collect_inventory()

    def test_unavailable_project_list_verification_fails_closed(self) -> None:
        runner = _make_mock_cli(
            config_payload={
                "project": {"value": 101, "name": "Demo Project"},
                "organisation": {"value": 11, "name": "Demo Org"},
                "environment": {"value": "client_key_dev", "name": "Development"},
            },
            projects_payload=inventory.FlagsmithCommandError(
                "Flagsmith CLI command 'flagsmith project list --json' failed."
            ),
            orgs_payload=[{"id": 11, "name": "Demo Org"}],
            envs_payload=[],
        )

        with mock.patch.object(inventory, "run_flagsmith_command", side_effect=runner):
            with self.assertRaises(inventory.FlagsmithCommandError):
                inventory.collect_inventory()

    def test_mismatched_organisation_ids_fail_closed(self) -> None:
        runner = _make_mock_cli(
            config_payload={
                "project": {"value": 101, "name": "Demo Project"},
                "organisation": {"value": 22, "name": "Wrong Org"},
                "environment": {"value": "client_key_dev", "name": "Development"},
            },
            projects_payload=[{"id": 101, "name": "Demo Project", "organisation": 11}],
            orgs_payload=[
                {"id": 11, "name": "Demo Org"},
                {"id": 22, "name": "Wrong Org"},
            ],
            envs_payload=[
                {
                    "id": 1001,
                    "name": "Development",
                    "project": 101,
                    "api_key": "client_key_dev",
                }
            ],
        )

        with mock.patch.object(inventory, "run_flagsmith_command", side_effect=runner):
            with self.assertRaises(inventory.FlagsmithTargetError):
                inventory.collect_inventory()


if __name__ == "__main__":
    unittest.main()
