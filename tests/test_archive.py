"""Unit tests for FlagFree's post-merge Flagsmith archiver (scripts/archive.py)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT_DIR / ".agents" / "skills" / "flagfree" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import archive as archive_mod  # noqa: E402
import audit  # noqa: E402
import guard  # noqa: E402


EXPECTED_REPO = "codecraftercodes-svg/flagfree"
TRANSFORM_DIGEST = "b" * 64
EXPECTED_BRANCH = f"flagfree/retire-promo_banner-{TRANSFORM_DIGEST[:8]}"


def _coverage(
    *,
    complete: bool = True,
    flag_name: str = "promo_banner",
    prod_enabled: bool = False,
    prod_seg_overrides: int = 0,
) -> dict:
    return {
        "project_id": 56426,
        "complete": complete,
        "total_environments": 2,
        "inspected_environments": 2 if complete else 1,
        "missing_environments": [] if complete else [{"id": 120701, "name": "Production", "reason": "cli_error"}],
        "environments": [
            {
                "id": 120700,
                "name": "Development",
                "inspected": True,
                "flag_count": 1,
                "flags": {
                    flag_name: {
                        "enabled": False,
                        "segment_overrides": 0,
                        "identity_overrides": 0,
                        "code_references": 0,
                    }
                },
            },
            {
                "id": 120701,
                "name": "Production",
                "inspected": complete,
                "flag_count": 1 if complete else 0,
                "flags": (
                    {
                        flag_name: {
                            "enabled": prod_enabled,
                            "segment_overrides": prod_seg_overrides,
                            "identity_overrides": 0,
                            "code_references": 0,
                        }
                    }
                    if complete
                    else {}
                ),
            },
        ],
    }


def _make_target(
    *,
    org_id: int = 42135,
    project_id: int = 56426,
    env_id: int = 120700,
) -> dict:
    return {
        "provider": "flagsmith",
        "organisation": {"id": org_id, "name": "Toggle Wars"},
        "project": {"id": project_id, "name": "Toggle Wars"},
        "environment": {"id": env_id, "name": "Development"},
    }


def _make_archival_plan(
    *,
    flag_name: str = "promo_banner",
    feature_id: int = 305010,
    classification: str = "REMOVE",
    project_enabled: bool = False,
    env_enabled: bool = False,
) -> dict:
    target = _make_target()
    evidence = [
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
    ]
    actions = (
        [
            {
                "flag_name": flag_name,
                "feature_id": feature_id,
                "action_type": "archive_flagsmith_feature",
                "cli_command_template": f"flagsmith feature update {flag_name} --archive",
                "scope": "project_wide",
                "affects_all_environments": True,
                "project_wide_impact_notice": "Archival is project-wide across all environments.",
                "reversible": True,
                "target_classification": "REMOVE",
                "target": copy.deepcopy(target),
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
                "description": "Archive obsolete flag.",
            }
        ]
        if classification == "REMOVE"
        else []
    )
    counts = {"REMOVE": 0, "KEEP": 0, "REVIEW": 0, "UNKNOWN": 0}
    counts[classification] = 1
    return {
        "schema_version": "1.1",
        "base_commit": "5404fc8173c6cbaf2b7f42d8c1a13dc3e48ed183",
        "target": target,
        "flags": [
            {
                "flag_name": flag_name,
                "feature_id": feature_id,
                "classification": classification,
                "retirement_intent": classification == "REMOVE",
                "reasons": [f"Classified {classification}"],
                "evidence": evidence,
            }
        ],
        "actions": actions,
        "summary": {
            "total_flags": 1,
            "remove_candidates": counts["REMOVE"],
            "planned_actions": len(actions),
            "counts_by_classification": counts,
            "status": "READY_FOR_APPROVAL" if actions else "NO_RETIREMENT_ACTIONS",
            "explanation": "Archival plan.",
        },
    }


def _merged_pr(
    *,
    repo: str = EXPECTED_REPO,
    branch: str = EXPECTED_BRANCH,
    state: str = "MERGED",
    merged: bool = True,
    digest_in_body: str = TRANSFORM_DIGEST,
) -> dict:
    return {
        "number": 77,
        "title": "FlagFree: Retire `promo_banner` feature flag code references",
        "url": f"https://github.com/{repo}/pull/77",
        "head_branch": branch,
        "base_branch": "main",
        "raw_state": state,
        "normalized_state": state if state != "CLOSED" else "CLOSED_UNMERGED",
        "merged": merged,
        "merged_at": "2026-11-27T05:00:00Z" if merged else None,
        "closed_at": "2026-11-27T05:00:00Z" if state != "OPEN" else None,
        "merge_commit": {"oid": "abc"} if merged else None,
        "body": f"Transformation Approval Digest: `{digest_in_body}`",
    }


def _active_feature(fid: int = 305010, name: str = "promo_banner", enabled: bool = False) -> list[dict]:
    return [
        {
            "id": fid,
            "name": name,
            "type": "standard",
            "default_value": None,
            "enabled": enabled,
        }
    ]


def _env_flag(
    name: str = "promo_banner",
    enabled: bool = False,
    segment_overrides: int = 0,
    identity_overrides: int = 0,
    code_references: int = 0,
) -> list[dict]:
    return [
        {
            "feature": name,
            "type": "standard",
            "description": "",
            "enabled": enabled,
            "value": None,
            "segment_overrides": segment_overrides,
            "identity_overrides": identity_overrides,
            "code_references": code_references,
            "lifecycle_stage": "stale",
        }
    ]


class ArchiveTests(unittest.TestCase):
    """Verify all 13 pre-archive gates, CLI safety, post-archive verification, and audit logging."""

    def _setup_workspace(
        self,
        tmp_dir: Path,
        plan: dict,
        *,
        source_text: str = "export const ok = true;\n",
    ) -> tuple[Path, Path, Path, str]:
        plan_path = tmp_dir / "archival-plan.json"
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        repo_root = tmp_dir / "repo"
        repo_root.mkdir(exist_ok=True)
        (repo_root / "app.js").write_text(source_text, encoding="utf-8")
        audit_path = tmp_dir / "audit.jsonl"
        digest = guard.calculate_plan_digest(plan)
        return plan_path, repo_root, audit_path, digest

    def test_missing_incorrect_and_reused_approval_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = _make_archival_plan()
            plan_path, repo_root, audit_path, digest = self._setup_workspace(Path(tmp), plan)

            # Missing separate confirmation
            with self.assertRaises(archive_mod.ArchivalPreconditionError):
                archive_mod.archive_feature_after_merge(
                    plan_path,
                    flag_name="promo_banner",
                    archival_approval_digest=digest,
                    separate_archival_approved=False,
                    transformation_approval_digest=TRANSFORM_DIGEST,
                    pr_ref=77,
                    expected_repo=EXPECTED_REPO,
                    repo_root=repo_root,
                    audit_log_path=audit_path,
                )

            # Wrong digest
            with self.assertRaises(archive_mod.ArchivalPreconditionError):
                archive_mod.archive_feature_after_merge(
                    plan_path,
                    flag_name="promo_banner",
                    archival_approval_digest="0" * 64,
                    separate_archival_approved=True,
                    transformation_approval_digest=TRANSFORM_DIGEST,
                    pr_ref=77,
                    expected_repo=EXPECTED_REPO,
                    repo_root=repo_root,
                    audit_log_path=audit_path,
                )

            # Reusing transformation approval digest as archival digest rejected
            with self.assertRaises(archive_mod.ArchivalPreconditionError):
                archive_mod.archive_feature_after_merge(
                    plan_path,
                    flag_name="promo_banner",
                    archival_approval_digest=digest,
                    separate_archival_approved=True,
                    transformation_approval_digest=digest,
                    pr_ref=77,
                    expected_repo=EXPECTED_REPO,
                    repo_root=repo_root,
                    audit_log_path=audit_path,
                )

            self.assertTrue(audit.verify_audit_chain(audit_path)["valid"])

    def test_pr_not_merged_and_wrong_pr_repository_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = _make_archival_plan()
            plan_path, repo_root, audit_path, digest = self._setup_workspace(Path(tmp), plan)

            with (
                patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target()),
                patch("archive.inventory_mod.fetch_features", return_value=_active_feature()),
                patch("archive.fetch_features_including_archived", return_value=_active_feature()),
                patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                patch("archive.inventory_mod.fetch_project_environment_coverage", return_value=_coverage()),
            ):
                with patch("archive.github.inspect_pr_status", return_value=_merged_pr(state="OPEN", merged=False)):
                    with self.assertRaises(archive_mod.ArchivalPreconditionError):
                        archive_mod.archive_feature_after_merge(
                            plan_path,
                            flag_name="promo_banner",
                            archival_approval_digest=digest,
                            separate_archival_approved=True,
                            transformation_approval_digest=TRANSFORM_DIGEST,
                            pr_ref=77,
                            expected_repo=EXPECTED_REPO,
                            repo_root=repo_root,
                            audit_log_path=audit_path,
                        )

                with patch("archive.github.inspect_pr_status", return_value=_merged_pr(repo="other/repo")):
                    with self.assertRaises(archive_mod.ArchivalPreconditionError):
                        archive_mod.archive_feature_after_merge(
                            plan_path,
                            flag_name="promo_banner",
                            archival_approval_digest=digest,
                            separate_archival_approved=True,
                            transformation_approval_digest=TRANSFORM_DIGEST,
                            pr_ref=77,
                            expected_repo=EXPECTED_REPO,
                            repo_root=repo_root,
                            audit_log_path=audit_path,
                        )

    def test_wrong_target_wrong_feature_id_already_archived_and_changed_feature_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = _make_archival_plan()
            plan_path, repo_root, audit_path, digest = self._setup_workspace(Path(tmp), plan)

            # Wrong live target identity
            with patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target(env_id=999999)):
                with self.assertRaises(archive_mod.ArchivalPreconditionError):
                    archive_mod.archive_feature_after_merge(
                        plan_path,
                        flag_name="promo_banner",
                        archival_approval_digest=digest,
                        separate_archival_approved=True,
                        transformation_approval_digest=TRANSFORM_DIGEST,
                        pr_ref=77,
                        expected_repo=EXPECTED_REPO,
                        repo_root=repo_root,
                        audit_log_path=audit_path,
                    )

            with patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target()):
                # Wrong feature ID
                with (
                    patch("archive.inventory_mod.fetch_features", return_value=_active_feature(fid=999)),
                    patch("archive.fetch_features_including_archived", return_value=_active_feature(fid=999)),
                    patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                ):
                    with self.assertRaises(archive_mod.ArchivalPreconditionError):
                        archive_mod.archive_feature_after_merge(
                            plan_path,
                            flag_name="promo_banner",
                            archival_approval_digest=digest,
                            separate_archival_approved=True,
                            transformation_approval_digest=TRANSFORM_DIGEST,
                            pr_ref=77,
                            expected_repo=EXPECTED_REPO,
                            repo_root=repo_root,
                            audit_log_path=audit_path,
                        )

                # Feature already archived (absent from active list, present in --include-archived)
                with (
                    patch("archive.inventory_mod.fetch_features", return_value=[]),
                    patch("archive.fetch_features_including_archived", return_value=_active_feature()),
                    patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                ):
                    with self.assertRaises(archive_mod.ArchivalPreconditionError):
                        archive_mod.archive_feature_after_merge(
                            plan_path,
                            flag_name="promo_banner",
                            archival_approval_digest=digest,
                            separate_archival_approved=True,
                            transformation_approval_digest=TRANSFORM_DIGEST,
                            pr_ref=77,
                            expected_repo=EXPECTED_REPO,
                            repo_root=repo_root,
                            audit_log_path=audit_path,
                        )

                # Feature enabled state changed since planning
                with (
                    patch("archive.inventory_mod.fetch_features", return_value=_active_feature(enabled=True)),
                    patch("archive.fetch_features_including_archived", return_value=_active_feature(enabled=True)),
                    patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag(enabled=True)),
                ):
                    with self.assertRaises(archive_mod.ArchivalPreconditionError):
                        archive_mod.archive_feature_after_merge(
                            plan_path,
                            flag_name="promo_banner",
                            archival_approval_digest=digest,
                            separate_archival_approved=True,
                            transformation_approval_digest=TRANSFORM_DIGEST,
                            pr_ref=77,
                            expected_repo=EXPECTED_REPO,
                            repo_root=repo_root,
                            audit_log_path=audit_path,
                        )

                # Nonzero segment/identity overrides
                with (
                    patch("archive.inventory_mod.fetch_features", return_value=_active_feature()),
                    patch("archive.fetch_features_including_archived", return_value=_active_feature()),
                    patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag(segment_overrides=1)),
                ):
                    with self.assertRaises(archive_mod.ArchivalPreconditionError):
                        archive_mod.archive_feature_after_merge(
                            plan_path,
                            flag_name="promo_banner",
                            archival_approval_digest=digest,
                            separate_archival_approved=True,
                            transformation_approval_digest=TRANSFORM_DIGEST,
                            pr_ref=77,
                            expected_repo=EXPECTED_REPO,
                            repo_root=repo_root,
                            audit_log_path=audit_path,
                        )

    def test_remaining_static_dynamic_references_and_invalid_classification_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Invalid classification (KEEP)
            keep_plan = _make_archival_plan(classification="KEEP")
            keep_path, repo_root, audit_path, keep_digest = self._setup_workspace(tmp_dir, keep_plan)
            with self.assertRaises(archive_mod.ArchivalPreconditionError):
                archive_mod.archive_feature_after_merge(
                    keep_path,
                    flag_name="promo_banner",
                    archival_approval_digest=keep_digest,
                    separate_archival_approved=True,
                    transformation_approval_digest=TRANSFORM_DIGEST,
                    pr_ref=77,
                    expected_repo=EXPECTED_REPO,
                    repo_root=repo_root,
                    audit_log_path=audit_path,
                )

            plan = _make_archival_plan()
            plan_path, repo_root, audit_path, digest = self._setup_workspace(
                tmp_dir,
                plan,
                source_text='if (flagsmith.hasFeature("promo_banner")) { foo(); }\n',
            )
            with (
                patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target()),
                patch("archive.inventory_mod.fetch_features", return_value=_active_feature()),
                patch("archive.fetch_features_including_archived", return_value=_active_feature()),
                patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                patch("archive.inventory_mod.fetch_project_environment_coverage", return_value=_coverage()),
            ):
                # Remaining static reference
                with self.assertRaises(archive_mod.ArchivalPreconditionError):
                    archive_mod.archive_feature_after_merge(
                        plan_path,
                        flag_name="promo_banner",
                        archival_approval_digest=digest,
                        separate_archival_approved=True,
                        transformation_approval_digest=TRANSFORM_DIGEST,
                        pr_ref=77,
                        expected_repo=EXPECTED_REPO,
                        repo_root=repo_root,
                        audit_log_path=audit_path,
                    )

                # Dynamic reference
                (repo_root / "app.js").write_text(
                    "if (flagsmith.hasFeature(dynamicVar)) { foo(); }\n", encoding="utf-8"
                )
                with self.assertRaises(archive_mod.ArchivalPreconditionError):
                    archive_mod.archive_feature_after_merge(
                        plan_path,
                        flag_name="promo_banner",
                        archival_approval_digest=digest,
                        separate_archival_approved=True,
                        transformation_approval_digest=TRANSFORM_DIGEST,
                        pr_ref=77,
                        expected_repo=EXPECTED_REPO,
                        repo_root=repo_root,
                        audit_log_path=audit_path,
                    )

    def test_flagsmith_cli_failure_and_post_archive_verification_failure_no_unarchive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = _make_archival_plan()
            plan_path, repo_root, audit_path, digest = self._setup_workspace(Path(tmp), plan)

            with (
                patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target()),
                patch("archive.inventory_mod.fetch_features", return_value=_active_feature()),
                patch("archive.fetch_features_including_archived", return_value=_active_feature()),
                patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                patch("archive.inventory_mod.fetch_project_environment_coverage", return_value=_coverage()),
                patch("archive.github.inspect_pr_status", return_value=_merged_pr()),
            ):
                # CLI archival command fails
                with patch(
                    "archive.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        args=["flagsmith"], returncode=1, stdout="", stderr="Server error"
                    ),
                ):
                    with self.assertRaises(archive_mod.ArchivalExecutionError):
                        archive_mod.archive_feature_after_merge(
                            plan_path,
                            flag_name="promo_banner",
                            archival_approval_digest=digest,
                            separate_archival_approved=True,
                            transformation_approval_digest=TRANSFORM_DIGEST,
                            pr_ref=77,
                            expected_repo=EXPECTED_REPO,
                            repo_root=repo_root,
                            audit_log_path=audit_path,
                        )

            # Post-archive verification fails (feature STILL active after archive): must NOT call --unarchive!
            executed_cmds: list[list[str]] = []

            def fake_subproc(cmd, **kwargs):
                executed_cmds.append(list(cmd))
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

            with (
                patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target()),
                patch(
                    "archive.inventory_mod.fetch_features",
                    side_effect=[_active_feature(), _active_feature()],  # still active post-archive!
                ),
                patch(
                    "archive.fetch_features_including_archived",
                    side_effect=[_active_feature(), _active_feature()],
                ),
                patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                patch("archive.inventory_mod.fetch_project_environment_coverage", return_value=_coverage()),
                patch("archive.github.inspect_pr_status", return_value=_merged_pr()),
                patch("archive.subprocess.run", side_effect=fake_subproc),
            ):
                res = archive_mod.archive_feature_after_merge(
                    plan_path,
                    flag_name="promo_banner",
                    archival_approval_digest=digest,
                    separate_archival_approved=True,
                    transformation_approval_digest=TRANSFORM_DIGEST,
                    pr_ref=77,
                    expected_repo=EXPECTED_REPO,
                    repo_root=repo_root,
                    audit_log_path=audit_path,
                )
                self.assertEqual(res["post_archive_verification"]["outcome"], "FAIL")
                self.assertFalse(any("--unarchive" in c for c in executed_cmds))
                self.assertTrue(audit.verify_audit_chain(audit_path)["valid"])

    def test_successful_archive_no_delete_no_bypass_flags_and_audit_logged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = _make_archival_plan()
            plan_path, repo_root, audit_path, digest = self._setup_workspace(Path(tmp), plan)

            executed_cmds: list[list[str]] = []

            def fake_subproc(cmd, **kwargs):
                executed_cmds.append(list(cmd))
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

            with (
                patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target()),
                patch(
                    "archive.inventory_mod.fetch_features",
                    side_effect=[_active_feature(), []],  # pre-archive present, post-archive absent
                ),
                patch(
                    "archive.fetch_features_including_archived",
                    side_effect=[_active_feature(), _active_feature()],  # still present in archived list
                ),
                patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                patch("archive.inventory_mod.fetch_project_environment_coverage", return_value=_coverage()),
                patch("archive.github.inspect_pr_status", return_value=_merged_pr()),
                patch("archive.subprocess.run", side_effect=fake_subproc),
            ):
                res = archive_mod.archive_feature_after_merge(
                    plan_path,
                    flag_name="promo_banner",
                    archival_approval_digest=digest,
                    separate_archival_approved=True,
                    transformation_approval_digest=TRANSFORM_DIGEST,
                    pr_ref=77,
                    expected_repo=EXPECTED_REPO,
                    repo_root=repo_root,
                    audit_log_path=audit_path,
                )

            self.assertEqual(res["status"], "ARCHIVED")
            self.assertEqual(res["post_archive_verification"]["outcome"], "PASS")
            self.assertEqual(
                executed_cmds,
                [["flagsmith", "feature", "update", "promo_banner", "--archive"]],
            )
            flat = " ".join(executed_cmds[0])
            self.assertNotIn("delete", flat)
            self.assertNotIn("--yes", flat)
            self.assertNotIn("--no-input", flat)

            chain = audit.verify_audit_chain(audit_path)
            self.assertTrue(chain["valid"])
            self.assertEqual(chain["event_count"], 1)
            self.assertEqual(res["scope"], "project_wide")

    def test_incomplete_or_divergent_project_coverage_returns_actionable_review_without_archiving(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = _make_archival_plan()
            plan_path, repo_root, audit_path, digest = self._setup_workspace(Path(tmp), plan)

            for cov in (_coverage(complete=False), _coverage(prod_enabled=True), _coverage(prod_seg_overrides=1)):
                with (
                    patch("archive.inventory_mod.fetch_target_identity", return_value=_make_target()),
                    patch("archive.inventory_mod.fetch_features", return_value=_active_feature()),
                    patch("archive.fetch_features_including_archived", return_value=_active_feature()),
                    patch("archive.inventory_mod.fetch_environment_flags", return_value=_env_flag()),
                    patch("archive.inventory_mod.fetch_project_environment_coverage", return_value=cov),
                    patch("archive.subprocess.run") as mock_run,
                ):
                    res = archive_mod.archive_feature_after_merge(
                        plan_path,
                        flag_name="promo_banner",
                        archival_approval_digest=digest,
                        separate_archival_approved=True,
                        transformation_approval_digest=TRANSFORM_DIGEST,
                        pr_ref=77,
                        expected_repo=EXPECTED_REPO,
                        repo_root=repo_root,
                        audit_log_path=audit_path,
                    )
                    self.assertEqual(res["status"], "REVIEW")
                    self.assertEqual(res["scope"], "project_wide")
                    self.assertEqual(res["post_archive_verification"]["outcome"], "REVIEW")
                    self.assertFalse(mock_run.called)
            self.assertTrue(audit.verify_audit_chain(audit_path)["valid"])


if __name__ == "__main__":
    unittest.main()
