"""Unit tests for FlagFree's integrated orchestrator (flagfree.py)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import flagfree  # noqa: E402
from demo import run_demo  # noqa: E402


class FlagFreeOrchestratorTests(unittest.TestCase):
    """Test prepare, resume, approval pauses, verification stops, and integrated demo."""

    def test_integrated_demo_completes_end_to_end(self) -> None:
        summary = run_demo.run_integrated_demo()
        self.assertTrue(summary["approval_refused_without_digest"])
        self.assertEqual(summary["unmerged_gate_status"], "AWAITING_PR_MERGE")
        self.assertEqual(
            summary["post_cleanup_classifications"],
            {
                "ambiguous_experiment": "REVIEW",
                "keep_checkout_banner": "KEEP",
                "legacy_promo": "REMOVE",
            },
        )
        self.assertEqual(summary["final_status"], "COMPLETED")
        self.assertEqual(summary["post_archive_outcome"], "PASS")
        self.assertTrue(summary["audit_chain"]["valid"])
        self.assertTrue(summary["audit_chain"]["checkpoint_verified"])

    def test_resume_stops_without_approval_and_status_verifies_audit(self) -> None:
        providers = run_demo.MockProviders("codecraftercodes-svg/flagfree")
        real_run = subprocess.run

        def patched_subproc(cmd, **kwargs):
            return providers.handle_subprocess(
                list(cmd),
                cwd=Path(kwargs["cwd"]) if kwargs.get("cwd") else None,
                stdin_text=kwargs.get("input"),
                real_run=real_run,
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo = tmp_dir / "app"
            state = tmp_dir / "state"
            shutil.copytree(ROOT_DIR / "demo" / "integrated-demo" / "sample-app", repo)
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            with patch("inventory.subprocess.run", side_effect=patched_subproc):
                prep = flagfree.prepare_workflow(
                    repo_root=repo,
                    flag_name="legacy_promo",
                    state_dir=state,
                )
            self.assertEqual(prep["status"], "AWAITING_TRANSFORMATION_APPROVAL")

            paused = flagfree.resume_workflow(
                state_dir=state,
                repo_root=repo,
                expected_repo="codecraftercodes-svg/flagfree",
            )
            self.assertEqual(paused["status"], "AWAITING_TRANSFORMATION_APPROVAL")

            stat = flagfree.workflow_status(state_dir=state)
            self.assertTrue(stat["artifacts"]["transform_plan"])
            self.assertTrue(stat["audit_chain"]["checkpoint_verified"])
            self.assertNotIn("--skip-transform", flagfree.build_parser().format_help())

    def test_resume_rejects_reused_transformation_approval_for_archival(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            state = tmp_dir / "state"
            state.mkdir()
            repo = tmp_dir / "repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "a.js").write_text("export const x = 1;\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
            head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

            target = {
                "provider": "flagsmith",
                "organisation": {"id": 42135, "name": "Toggle Wars"},
                "project": {"id": 56426, "name": "Toggle Wars"},
                "environment": {"id": 120700, "name": "Development"},
            }
            (state / "inventory.json").write_text(json.dumps({"target": target, "features": []}), encoding="utf-8")
            archival_plan = {
                "schema_version": "1.1",
                "base_commit": head,
                "target": target,
                "flags": [{
                    "flag_name": "legacy_promo",
                    "feature_id": 305010,
                    "classification": "REMOVE",
                    "retirement_intent": True,
                    "reasons": ["Clean"],
                    "evidence": [{
                        "type": "flagsmith_state",
                        "feature_id": 305010,
                        "project_feature_present": True,
                        "environment_flag_present": True,
                        "project_feature_enabled": False,
                        "environment_flag_enabled": False,
                        "code_references": 0,
                        "segment_overrides": 0,
                        "identity_overrides": 0,
                        "lifecycle_stage": "stale",
                    }],
                }],
                "actions": [{
                    "flag_name": "legacy_promo",
                    "feature_id": 305010,
                    "action_type": "archive_flagsmith_feature",
                    "cli_command_template": "flagsmith feature update legacy_promo --archive",
                    "scope": "project_wide",
                    "affects_all_environments": True,
                    "project_wide_impact_notice": "Archival is project-wide across all environments.",
                    "reversible": True,
                    "target_classification": "REMOVE",
                    "target": target,
                    "evidence": [{
                        "type": "flagsmith_state",
                        "feature_id": 305010,
                        "project_feature_present": True,
                        "environment_flag_present": True,
                        "project_feature_enabled": False,
                        "environment_flag_enabled": False,
                        "code_references": 0,
                        "segment_overrides": 0,
                        "identity_overrides": 0,
                        "lifecycle_stage": "stale",
                    }],
                    "approval_state": {
                        "plan_approval": "REQUIRED_BEFORE_EXECUTION",
                        "archival_approval": "REQUIRED_SEPARATELY_POST_MERGE",
                        "distinct_from_plan_approval": True,
                    },
                    "prerequisites": {"require_pr_merged": True, "pr_status": "NOT_YET_MERGED"},
                    "code_edits": [],
                    "description": "Archive legacy_promo",
                }],
                "summary": {
                    "total_flags": 1,
                    "remove_candidates": 1,
                    "planned_actions": 1,
                    "counts_by_classification": {"REMOVE": 1, "KEEP": 0, "REVIEW": 0, "UNKNOWN": 0},
                    "status": "READY_FOR_APPROVAL",
                    "explanation": "Ready",
                },
            }
            (state / "archival-plan.json").write_text(json.dumps(archival_plan), encoding="utf-8")

            import guard
            digest = guard.calculate_plan_digest(archival_plan)

            with patch(
                "github.inspect_pr_status",
                return_value={
                    "number": 10,
                    "url": "https://github.com/codecraftercodes-svg/flagfree/pull/10",
                    "head_branch": "flagfree/retire-legacy_promo-12345678",
                    "normalized_state": "MERGED",
                    "merged": True,
                    "body": "",
                },
            ):
                with self.assertRaises(flagfree.OrchestratorError):
                    flagfree.resume_workflow(
                        state_dir=state,
                        repo_root=repo,
                        expected_repo="codecraftercodes-svg/flagfree",
                        flag_name="legacy_promo",
                        transformation_approval=digest,
                        pr_ref=10,
                        archival_approval=digest,
                        confirm_separate_archival=True,
                    )


if __name__ == "__main__":
    unittest.main()
