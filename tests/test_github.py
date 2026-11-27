"""Unit tests for FlagFree's safe GitHub branch/commit/PR automation (scripts/github.py)."""

from __future__ import annotations

import copy
import hashlib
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

import github as gh_mod  # noqa: E402
import transform  # noqa: E402


EXPECTED_REPO = "codecraftercodes-svg/flagfree"
BASE_COMMIT = "5404fc8173c6cbaf2b7f42d8c1a13dc3e48ed183"
ORIGINAL_SRC = (
    'export function greet(flagsmith) {\n'
    '  if (flagsmith.hasFeature("promo_banner")) {\n'
    '    return "sale";\n'
    '  }\n'
    '  return "normal";\n'
    '}\n'
)


def _cp(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["cmd"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _build_fixture_artifacts(repo_dir: Path) -> tuple[dict, dict, dict, str, bytes]:
    inv = {
        "schema_version": "0.1",
        "target": {
            "provider": "flagsmith",
            "organisation": {"id": 42135, "name": "Toggle Wars"},
            "project": {"id": 56426, "name": "Toggle Wars"},
            "environment": {"id": 120700, "name": "Development"},
        },
        "features": [
            {
                "name": "promo_banner",
                "project_feature": {
                    "id": 305010,
                    "type": "standard",
                    "default_value": None,
                    "enabled": True,
                },
                "environment_flag": {
                    "type": "standard",
                    "description": "",
                    "enabled": True,
                    "value": None,
                    "segment_overrides": 0,
                    "identity_overrides": 0,
                    "code_references": 1,
                    "lifecycle_stage": "stale",
                },
            }
        ],
    }
    plan = transform.build_transformation_plan(
        inv, "promo_banner", {"src/greet.js": ORIGINAL_SRC}, BASE_COMMIT
    )
    digest = plan["approval"]["plan_digest"]
    diff_entry = plan["file_diffs"][0]
    transformed_res = transform.transform_source(
        ORIGINAL_SRC, file_path="src/greet.js", flag_name="promo_banner", flag_value=True
    )
    new_bytes = transformed_res["source"].encode("utf-8")

    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "src/greet.js").write_bytes(new_bytes)

    apply_report = {
        "status": "APPLIED",
        "plan_digest": digest,
        "base_commit": BASE_COMMIT,
        "flag_name": "promo_banner",
        "target": copy.deepcopy(plan["target"]),
        "files_written": [
            {
                "file": "src/greet.js",
                "original_sha256": diff_entry["original_sha256"],
                "output_sha256": diff_entry["expected_output_sha256"],
                "line_ending": "LF",
            }
        ],
    }
    verify_report = {
        "schema_version": "1.0",
        "outcome": "PASS",
        "plan_digest": digest,
        "flag_name": "promo_banner",
        "base_commit_expected": BASE_COMMIT,
        "base_commit_actual": BASE_COMMIT,
        "base_commit_verified": True,
        "changed_files": ["src/greet.js"],
        "unrelated_changes": [],
        "changed_files_verified": True,
        "file_checks": [
            {
                "file": "src/greet.js",
                "expected_output_sha256": diff_entry["expected_output_sha256"],
                "actual_sha256": hashlib.sha256(new_bytes).hexdigest(),
                "hash_match": True,
                "ast_parses": True,
                "remaining_static_references": [],
                "dynamic_references": [],
                "diff_present": True,
            }
        ],
        "dynamic_warnings": [],
        "test_execution": {
            "executed": True,
            "passed": True,
            "command": "python -m unittest discover -s tests -v",
        },
        "failures": [],
        "review_reasons": [],
    }
    return plan, apply_report, verify_report, digest, new_bytes


class GitHubTests(unittest.TestCase):
    """Test GitHub auth, origin, dirty worktree, PR state gates, and safe PR creation."""

    def test_unauthenticated_gh_cli_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)
            with patch("github._run_subprocess", return_value=_cp(stderr="not logged in", returncode=1)):
                with self.assertRaises(gh_mod.GitHubAuthError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        verify_r,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=digest,
                    )

    def test_wrong_repository_origin_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)
            with patch(
                "github._run_subprocess",
                side_effect=[
                    _cp(stdout="logged in"),
                    _cp(stdout="https://github.com/other-org/wrong-repo.git\n"),
                ],
            ):
                with self.assertRaises(gh_mod.GitHubRepoError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        verify_r,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=digest,
                    )

    def test_dirty_working_tree_with_unrelated_or_prohibited_files_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)
            with patch(
                "github._run_subprocess",
                side_effect=[
                    _cp(stdout="logged in"),
                    _cp(stdout=f"https://github.com/{EXPECTED_REPO}.git\n"),
                    _cp(stdout=BASE_COMMIT + "\n"),
                    _cp(stdout="main\n"),
                    _cp(stdout=""),  # git diff --cached --name-only
                    _cp(stdout=" M src/greet.js\n?? inventory.json\n"),
                ],
            ):
                with self.assertRaises(gh_mod.GitDirtyWorktreeError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        verify_r,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=digest,
                    )

    def test_verification_failure_and_review_outcome_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)

            for bad_outcome in ("FAIL", "REVIEW"):
                bad_verify = copy.deepcopy(verify_r)
                bad_verify["outcome"] = bad_outcome
                with self.assertRaises(gh_mod.GitHubValidationError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        bad_verify,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=digest,
                    )

    def test_missing_or_wrong_approval_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, _digest, _ = _build_fixture_artifacts(repo)

            for bad_digest in ("", "0" * 64):
                with self.assertRaises(gh_mod.GitHubValidationError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        verify_r,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=bad_digest,
                    )

    def test_no_direct_main_push_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)
            for protected in ("main", "master"):
                with patch(
                    "github._run_subprocess",
                    side_effect=[
                        _cp(stdout="logged in"),
                        _cp(stdout=f"https://github.com/{EXPECTED_REPO}.git\n"),
                        _cp(stdout=BASE_COMMIT + "\n"),
                        _cp(stdout="main\n"),
                        _cp(stdout=""),
                        _cp(stdout=" M src/greet.js\n"),
                    ],
                ):
                    with self.assertRaises(gh_mod.GitHubRepoError):
                        gh_mod.publish_cleanup_pr(
                            repo,
                            plan,
                            apply_r,
                            verify_r,
                            expected_repo=EXPECTED_REPO,
                            approval_digest=digest,
                            branch_name=protected,
                        )

    def test_unexpected_staged_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)
            with patch(
                "github._run_subprocess",
                side_effect=[
                    _cp(stdout="logged in"),
                    _cp(stdout=f"https://github.com/{EXPECTED_REPO}.git\n"),
                    _cp(stdout=BASE_COMMIT + "\n"),
                    _cp(stdout="main\n"),
                    _cp(stdout=""),  # diff --cached
                    _cp(stdout=" M src/greet.js\n"),
                    _cp(returncode=1),  # show-ref branch does not exist
                    _cp(stdout="[]"),  # gh pr list
                    _cp(stdout=""),  # git checkout -b
                    _cp(stdout=""),  # git add -- src/greet.js
                    _cp(stdout="src/greet.js\nflagsmith.json\n"),  # unexpected staged file!
                    _cp(stdout=""),  # git reset HEAD
                ],
            ):
                with self.assertRaises(gh_mod.GitStagingError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        verify_r,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=digest,
                    )

    def test_existing_open_pr_and_closed_unmerged_pr_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)

            open_pr = [
                {
                    "number": 42,
                    "title": "FlagFree: Retire `promo_banner` feature flag code references",
                    "state": "OPEN",
                    "url": f"https://github.com/{EXPECTED_REPO}/pull/42",
                    "headRefName": f"flagfree/retire-promo_banner-{digest[:8]}",
                    "baseRefName": "main",
                    "mergedAt": None,
                    "closedAt": None,
                    "body": "",
                }
            ]
            with patch(
                "github._run_subprocess",
                side_effect=[
                    _cp(stdout="logged in"),
                    _cp(stdout=f"https://github.com/{EXPECTED_REPO}.git\n"),
                    _cp(stdout=BASE_COMMIT + "\n"),
                    _cp(stdout="main\n"),
                    _cp(stdout=""),
                    _cp(stdout=" M src/greet.js\n"),
                    _cp(returncode=1),
                    _cp(stdout=json.dumps(open_pr)),
                ],
            ):
                with self.assertRaises(gh_mod.DuplicatePRError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        verify_r,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=digest,
                    )

            closed_pr = [
                {
                    **open_pr[0],
                    "number": 41,
                    "state": "CLOSED",
                    "closedAt": "2026-11-26T12:00:00Z",
                    "mergedAt": None,
                }
            ]
            with patch(
                "github._run_subprocess",
                side_effect=[
                    _cp(stdout="logged in"),
                    _cp(stdout=f"https://github.com/{EXPECTED_REPO}.git\n"),
                    _cp(stdout=BASE_COMMIT + "\n"),
                    _cp(stdout="main\n"),
                    _cp(stdout=""),
                    _cp(stdout=" M src/greet.js\n"),
                    _cp(returncode=1),
                    _cp(stdout=json.dumps(closed_pr)),
                ],
            ):
                with self.assertRaises(gh_mod.ClosedUnmergedPRError):
                    gh_mod.publish_cleanup_pr(
                        repo,
                        plan,
                        apply_r,
                        verify_r,
                        expected_repo=EXPECTED_REPO,
                        approval_digest=digest,
                    )

    def test_successful_branch_commit_pr_workflow_body_evidence_and_no_auto_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            plan, apply_r, verify_r, digest, _ = _build_fixture_artifacts(repo)
            branch = gh_mod.build_branch_name("promo_banner", digest)
            new_commit = "deadbeef" * 5
            pr_url = f"https://github.com/{EXPECTED_REPO}/pull/77"

            recorded_cmds: list[list[str]] = []
            recorded_stdins: list[str | None] = []
            responses = [
                _cp(stdout="logged in"),
                _cp(stdout=f"https://github.com/{EXPECTED_REPO}.git\n"),
                _cp(stdout=BASE_COMMIT + "\n"),
                _cp(stdout="main\n"),
                _cp(stdout=""),
                _cp(stdout=" M src/greet.js\n"),
                _cp(returncode=1),  # show-ref branch not existing
                _cp(stdout="[]"),  # gh pr list
                _cp(stdout=""),  # git checkout -b
                _cp(stdout=""),  # git add -- src/greet.js
                _cp(stdout="src/greet.js\n"),  # git diff --cached --name-only
                _cp(stdout=""),  # git commit
                _cp(stdout=new_commit + "\n"),  # git rev-parse HEAD
                _cp(stdout=""),  # git push -u origin <branch>
                _cp(stdout=pr_url + "\n"),  # gh pr create
            ]

            def fake_run(cmd, *, cwd=None, stdin_text=None, timeout=30.0, error_cls=None):
                recorded_cmds.append(list(cmd))
                recorded_stdins.append(stdin_text)
                return responses.pop(0)

            with patch("github._run_subprocess", side_effect=fake_run):
                res = gh_mod.publish_cleanup_pr(
                    repo,
                    plan,
                    apply_r,
                    verify_r,
                    expected_repo=EXPECTED_REPO,
                    approval_digest=digest,
                )

            self.assertEqual(res["status"], "PR_CREATED")
            self.assertEqual(res["branch"], branch)
            self.assertEqual(res["pr_number"], 77)
            self.assertEqual(res["pr_url"], pr_url)
            self.assertFalse(res["merged"])

            # Verify no `git add .`, no `--force`, no `gh pr merge`, no auto-merge
            flat_cmds = [" ".join(c) for c in recorded_cmds]
            self.assertFalse(any("git -C" in s and "add ." in s for s in flat_cmds))
            self.assertFalse(any("--force" in s or " -f" in s for s in flat_cmds))
            self.assertFalse(any("pr merge" in s or "--auto" in s for s in flat_cmds))
            self.assertTrue(any("add -- src/greet.js" in s for s in flat_cmds))
            self.assertTrue(any(f"push -u origin {branch}" in s for s in flat_cmds))

            # Verify PR body contains required evidence & safety notes
            pr_body = recorded_stdins[-1]
            assert pr_body is not None
            self.assertIn("promo_banner", pr_body)
            self.assertIn("305010", pr_body)
            self.assertIn("Development", pr_body)
            self.assertIn(digest, pr_body)
            self.assertIn("PASS", pr_body)
            self.assertIn("src/greet.js", pr_body)
            self.assertIn("not** automatically merged", pr_body)
            self.assertIn("not** been archived", pr_body)

    def test_merge_state_interpretation_and_gh_cli_failure(self) -> None:
        self.assertEqual(
            gh_mod.classify_pr_state({"state": "OPEN", "mergedAt": None}),
            "OPEN",
        )
        self.assertEqual(
            gh_mod.classify_pr_state({"state": "MERGED", "mergedAt": "2026-11-27T01:00:00Z"}),
            "MERGED",
        )
        self.assertEqual(
            gh_mod.classify_pr_state({"state": "CLOSED", "mergedAt": None}),
            "CLOSED_UNMERGED",
        )

        with patch(
            "github._run_subprocess",
            side_effect=[
                _cp(
                    stdout=json.dumps(
                        {
                            "number": 88,
                            "title": "FlagFree: Retire `promo_banner`",
                            "state": "MERGED",
                            "url": f"https://github.com/{EXPECTED_REPO}/pull/88",
                            "headRefName": "flagfree/retire-promo_banner-12345678",
                            "baseRefName": "main",
                            "mergedAt": "2026-11-27T02:00:00Z",
                            "closedAt": "2026-11-27T02:00:00Z",
                            "mergeCommit": {"oid": "abc"},
                            "body": "",
                        }
                    )
                ),
                _cp(stderr="API rate limit", returncode=1),
            ],
        ):
            status = gh_mod.inspect_pr_status(88, EXPECTED_REPO)
            self.assertEqual(status["normalized_state"], "MERGED")
            self.assertTrue(status["merged"])

            with self.assertRaises(gh_mod.GitHubCLIError):
                gh_mod.inspect_pr_status(89, EXPECTED_REPO)


if __name__ == "__main__":
    unittest.main()
