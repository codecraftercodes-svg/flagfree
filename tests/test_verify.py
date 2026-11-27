"""Unit tests for FlagFree's independent verifier (scripts/verify.py)."""

from __future__ import annotations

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

import apply as apply_mod  # noqa: E402
import transform  # noqa: E402
import verify as verify_mod  # noqa: E402


def _make_inventory(flag_name: str = "promo_banner", enabled: bool = True) -> dict:
    return {
        "schema_version": "0.1",
        "target": {
            "provider": "flagsmith",
            "organisation": {"id": 42135, "name": "Toggle Wars"},
            "project": {"id": 56426, "name": "Toggle Wars"},
            "environment": {"id": 120700, "name": "Development"},
        },
        "features": [
            {
                "name": flag_name,
                "project_feature": {
                    "id": 305010,
                    "type": "standard",
                    "default_value": None,
                    "enabled": enabled,
                },
                "environment_flag": {
                    "type": "standard",
                    "description": "",
                    "enabled": enabled,
                    "value": None,
                    "segment_overrides": 0,
                    "identity_overrides": 0,
                    "code_references": 1,
                    "lifecycle_stage": "stale",
                },
            }
        ],
        "unmatched_project_features": [],
        "unmatched_environment_flags": [],
    }


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        shell=False,
    )
    return res.stdout.strip()


def _init_repo_and_apply(tmp_dir: Path, files: dict[str, bytes]) -> tuple[Path, Path, dict]:
    repo = tmp_dir / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "flagfree-test@example.com")
    _git(repo, "config", "user.name", "FlagFree Test")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    head = _git(repo, "rev-parse", "HEAD")

    inv = _make_inventory()
    plan = transform.plan_directory_transformation(inv, "promo_banner", repo, head)
    plan_path = tmp_dir / "plan.json"
    transform.save_transformation_plan(plan, plan_path)

    apply_mod.apply_transformation_plan(
        plan_path,
        repo,
        approval_digest=plan["approval"]["plan_digest"],
        expected_project_id=56426,
        expected_environment_id=120700,
    )
    return repo, plan_path, plan


class VerifyTests(unittest.TestCase):
    """Verify PASS, FAIL, and REVIEW outcomes for post-apply verification."""

    def test_valid_post_apply_verification_passes(self) -> None:
        src = (
            b'export function greet(flagsmith) {\n'
            b'  if (flagsmith.hasFeature("promo_banner")) {\n'
            b'    return "sale";\n'
            b'  }\n'
            b'  return "normal";\n'
            b'}\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, _plan = _init_repo_and_apply(
                Path(tmp), {"src/greet.js": src}
            )
            report = verify_mod.verify_transformation(
                plan_path,
                repo,
                expected_project_id=56426,
                expected_environment_id=120700,
            )
            self.assertEqual(report["outcome"], "PASS")
            self.assertTrue(report["base_commit_verified"])
            self.assertTrue(report["changed_files_verified"])
            self.assertTrue(report["file_checks"][0]["hash_match"])
            self.assertTrue(report["file_checks"][0]["ast_parses"])
            self.assertEqual(report["file_checks"][0]["remaining_static_references"], [])
            self.assertEqual(verify_mod.main(["--plan", str(plan_path), "--root", str(repo)]), 0)

    def test_unrelated_file_modification_fails_verification(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        extra = b"export const unrelated = 1;\n"
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, _ = _init_repo_and_apply(
                Path(tmp), {"src/app.js": src, "src/other.js": extra}
            )
            (repo / "src/other.js").write_bytes(b"export const unrelated = 999;\n")

            report = verify_mod.verify_transformation(plan_path, repo)
            self.assertEqual(report["outcome"], "FAIL")
            self.assertEqual(report["unrelated_changes"], ["src/other.js"])
            self.assertEqual(verify_mod.main(["--plan", str(plan_path), "--root", str(repo)]), 1)

    def test_output_hash_mismatch_and_parser_failure_fail_verification(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, _ = _init_repo_and_apply(
                Path(tmp), {"src/app.js": src}
            )
            # Introduce syntax error after apply
            (repo / "src/app.js").write_bytes(b"export const x = (;\n")

            report = verify_mod.verify_transformation(plan_path, repo)
            self.assertEqual(report["outcome"], "FAIL")
            self.assertFalse(report["file_checks"][0]["hash_match"])
            self.assertFalse(report["file_checks"][0]["ast_parses"])

    def test_remaining_static_references_fail_verification(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, _ = _init_repo_and_apply(
                Path(tmp), {"src/app.js": src}
            )
            # Re-introduce static reference post-apply
            (repo / "src/app.js").write_bytes(
                b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
            )

            report = verify_mod.verify_transformation(plan_path, repo)
            self.assertEqual(report["outcome"], "FAIL")
            self.assertEqual(len(report["file_checks"][0]["remaining_static_references"]), 1)

    def test_dynamic_reference_warnings_produce_review_outcome(self) -> None:
        # Scenario: file has valid transformed output, and scan reports a dynamic reference
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, _ = _init_repo_and_apply(
                Path(tmp), {"src/app.js": src}
            )
            fake_scan = {
                "references": [],
                "dynamic_references": [
                    {
                        "file": "src/app.js",
                        "line": 2,
                        "column": 1,
                        "method": "flagsmith.hasFeature",
                        "flag_name": None,
                        "reference_type": "DYNAMIC",
                        "reason": "non_literal_or_uncertain_argument",
                        "snippet": "flagsmith.hasFeature(dynamicKey)",
                    }
                ],
                "skipped_files": [],
                "warnings": [],
            }
            with patch("verify.scan.scan_file", return_value=fake_scan):
                report = verify_mod.verify_transformation(plan_path, repo)
                self.assertEqual(report["outcome"], "REVIEW")
                self.assertEqual(len(report["dynamic_warnings"]), 1)
                self.assertEqual(
                    verify_mod.main(["--plan", str(plan_path), "--root", str(repo)]),
                    2,
                )

    def test_trusted_test_runner_never_runs_arbitrary_plan_commands(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, _ = _init_repo_and_apply(
                Path(tmp), {"src/app.js": src}
            )
            (repo / "tests").mkdir()
            (repo / "tests/test_dummy.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n",
                encoding="utf-8",
            )
            # Untracked tests/ would flag unrelated_changes unless committed; test run_trusted_python_tests directly
            with patch("verify.subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    args=["python"], returncode=0, stdout="OK", stderr=""
                )
                result = verify_mod.run_trusted_python_tests(repo)
                self.assertTrue(result["executed"])
                self.assertTrue(result["passed"])
                called_cmd, called_kwargs = mock_run.call_args[0][0], mock_run.call_args[1]
                self.assertEqual(
                    called_cmd,
                    [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                )
                self.assertFalse(called_kwargs["shell"])


if __name__ == "__main__":
    unittest.main()
