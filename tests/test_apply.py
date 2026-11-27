"""Unit tests for FlagFree's approval-gated source applier (scripts/apply.py)."""

from __future__ import annotations

import copy
import json
import os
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


def _make_inventory(
    *,
    flag_name: str = "promo_banner",
    feature_id: int = 305010,
    enabled: bool = True,
) -> dict:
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
                    "id": feature_id,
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


def _init_temp_git_repo(repo: Path, files: dict[str, bytes]) -> str:
    _git(repo, "init")
    _git(repo, "config", "user.email", "flagfree-test@example.com")
    _git(repo, "config", "user.name", "FlagFree Test")
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial fixture")
    return _git(repo, "rev-parse", "HEAD")


class ApplyTests(unittest.TestCase):
    """Verify approval-gated, all-or-nothing atomic source application."""

    def _build_repo_and_plan(
        self,
        tmp_dir: Path,
        files: dict[str, bytes],
        *,
        flag_name: str = "promo_banner",
        enabled: bool = True,
    ) -> tuple[Path, Path, dict, str]:
        repo = tmp_dir / "repo"
        repo.mkdir()
        head = _init_temp_git_repo(repo, files)
        inv = _make_inventory(flag_name=flag_name, enabled=enabled)
        plan = transform.plan_directory_transformation(inv, flag_name, repo, head)
        plan_path = tmp_dir / "transform-plan.json"
        transform.save_transformation_plan(plan, plan_path)
        return repo, plan_path, plan, head

    def test_valid_approval_applies_and_preserves_crlf_and_lf_line_endings(self) -> None:
        lf_src = (
            b'// keep header\nexport function a(flagsmith) {\n'
            b'  if (flagsmith.hasFeature("promo_banner")) {\n    return 1;\n  }\n  return 0;\n}\n'
        )
        crlf_src = (
            b'export function b(flagsmith) {\r\n'
            b'  return flagsmith.hasFeature("promo_banner") ? "yes" : "no";\r\n}\r\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, plan, _head = self._build_repo_and_plan(
                Path(tmp),
                {"src/a.js": lf_src, "src/b.js": crlf_src},
            )
            digest = plan["approval"]["plan_digest"]

            report = apply_mod.apply_transformation_plan(
                plan_path,
                repo,
                approval_digest=digest,
                expected_project_id=56426,
                expected_environment_id=120700,
            )

            self.assertEqual(report["status"], "APPLIED")
            self.assertEqual(len(report["files_written"]), 2)
            self.assertTrue(report["branch"].startswith("flagfree/retire-promo_banner-"))
            self.assertEqual(_git(repo, "rev-parse", "--abbrev-ref", "HEAD"), report["branch"])

            a_after = (repo / "src/a.js").read_bytes()
            b_after = (repo / "src/b.js").read_bytes()
            self.assertNotIn(b"\r\n", a_after)
            self.assertIn(b"\r\n", b_after)
            self.assertIn(b"// keep header", a_after)
            self.assertIn(b'return "yes";', b_after)

    def test_missing_or_invalid_approval_rejected(self) -> None:
        src = b'export const x = (f) => f.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, plan, _ = self._build_repo_and_plan(
                Path(tmp), {"src/app.js": src}
            )
            # Note: use flagsmith.hasFeature so file transforms
        src2 = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, plan, _ = self._build_repo_and_plan(
                Path(tmp), {"src/app.js": src2}
            )

            with self.assertRaises(apply_mod.ApplyApprovalError):
                apply_mod.apply_transformation_plan(
                    plan_path,
                    repo,
                    approval_digest=None,
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )

            with self.assertRaises(apply_mod.ApplyApprovalError):
                apply_mod.apply_transformation_plan(
                    plan_path,
                    repo,
                    approval_digest="0" * 64,
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )
            self.assertEqual((repo / "src/app.js").read_bytes(), src2)

    def test_dry_run_displays_diffs_and_never_writes_files(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            repo, plan_path, _plan, _ = self._build_repo_and_plan(
                Path(tmp), {"src/app.js": src}
            )
            exit_code = apply_mod.main(
                [
                    "--plan",
                    str(plan_path),
                    "--root",
                    str(repo),
                    "--expected-project-id",
                    "56426",
                    "--expected-environment-id",
                    "120700",
                    "--dry-run",
                ]
            )
            self.assertEqual(exit_code, 0)
            self.assertEqual((repo / "src/app.js").read_bytes(), src)

    def test_stale_base_commit_and_dirty_working_tree_rejected(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo, plan_path, plan, _ = self._build_repo_and_plan(
                tmp_dir, {"src/app.js": src}
            )
            digest = plan["approval"]["plan_digest"]

            # Dirty working tree
            (repo / "src/app.js").write_bytes(src + b"// dirty\n")
            with self.assertRaises(apply_mod.ApplyGitError):
                apply_mod.apply_transformation_plan(
                    plan_path,
                    repo,
                    approval_digest=digest,
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )

            # Commit dirty change -> HEAD advances -> stale base_commit
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "advance head")
            with self.assertRaises(apply_mod.ApplyGitError):
                apply_mod.apply_transformation_plan(
                    plan_path,
                    repo,
                    approval_digest=digest,
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )

    def test_target_identity_mismatch_and_tampered_plan_rejected(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo, plan_path, plan, _ = self._build_repo_and_plan(
                tmp_dir, {"src/app.js": src}
            )
            digest = plan["approval"]["plan_digest"]

            with self.assertRaises(apply_mod.ApplyTargetError):
                apply_mod.apply_transformation_plan(
                    plan_path,
                    repo,
                    approval_digest=digest,
                    expected_project_id=56426,
                    expected_environment_id=999999,
                )

            # Tamper plan JSON on disk -> digest mismatch caught
            tampered = copy.deepcopy(plan)
            tampered["summary"]["explanation"] = "tampered"
            plan_path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(apply_mod.ApplyInputError):
                apply_mod.apply_transformation_plan(
                    plan_path,
                    repo,
                    approval_digest=digest,
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )

    def test_original_hash_mismatch_output_hash_mismatch_and_missing_file_rejected(self) -> None:
        src = b'export const x = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo, plan_path, plan, _ = self._build_repo_and_plan(
                tmp_dir, {"src/app.js": src}
            )

            # 1. Original hash mismatch (plan expects different original hash)
            bad_orig = copy.deepcopy(plan)
            bad_orig["file_diffs"][0]["original_sha256"] = "a" * 64
            bad_orig["approval"]["plan_digest"] = transform.calculate_transformation_digest(bad_orig)
            bad_orig_path = tmp_dir / "bad_orig.json"
            transform.save_transformation_plan(bad_orig, bad_orig_path)
            with self.assertRaises(apply_mod.ApplyValidationError):
                apply_mod.apply_transformation_plan(
                    bad_orig_path,
                    repo,
                    approval_digest=bad_orig["approval"]["plan_digest"],
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )

            # 2. Expected output hash mismatch
            bad_out = copy.deepcopy(plan)
            bad_out["file_diffs"][0]["expected_output_sha256"] = "b" * 64
            bad_out["approval"]["plan_digest"] = transform.calculate_transformation_digest(bad_out)
            bad_out_path = tmp_dir / "bad_out.json"
            transform.save_transformation_plan(bad_out, bad_out_path)
            with self.assertRaises(apply_mod.ApplyValidationError):
                apply_mod.apply_transformation_plan(
                    bad_out_path,
                    repo,
                    approval_digest=bad_out["approval"]["plan_digest"],
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )

            # 3. Missing file (deleted after plan? Clean tree check passes if mocked, so mock git clean)
            (repo / "src/app.js").unlink()
            with patch("apply.verify_git_preconditions", return_value=plan["base_commit"]):
                with self.assertRaises(apply_mod.ApplyValidationError):
                    apply_mod.apply_transformation_plan(
                        plan_path,
                        repo,
                        approval_digest=plan["approval"]["plan_digest"],
                        expected_project_id=56426,
                        expected_environment_id=120700,
                    )

    def test_path_traversal_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "src").mkdir()
            (repo / "src/ok.js").write_text("x", encoding="utf-8")

            for bad_path in ("../outside.js", "src/../../outside.js", "/etc/passwd.js", "C:\\x.js"):
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(apply_mod.ApplyValidationError):
                        apply_mod.resolve_safe_target_file(repo, bad_path)

            with patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(apply_mod.ApplyValidationError):
                    apply_mod.resolve_safe_target_file(repo, "src/ok.js")

    def test_multi_file_all_or_nothing_and_atomic_write_rollback(self) -> None:
        src_a = b'export const a = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 1 : 2;\n'
        src_b = b'export const b = (flagsmith) => flagsmith.hasFeature("promo_banner") ? 3 : 4;\n'
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            repo, plan_path, plan, _ = self._build_repo_and_plan(
                tmp_dir, {"src/a.js": src_a, "src/b.js": src_b}
            )

            # Case 1: Validation fails on 2nd file -> 1st file is NEVER written
            broken_b = copy.deepcopy(plan)
            broken_b["file_diffs"][1]["expected_output_sha256"] = "c" * 64
            broken_b["approval"]["plan_digest"] = transform.calculate_transformation_digest(broken_b)
            broken_b_path = tmp_dir / "broken_b.json"
            transform.save_transformation_plan(broken_b, broken_b_path)

            with self.assertRaises(apply_mod.ApplyValidationError):
                apply_mod.apply_transformation_plan(
                    broken_b_path,
                    repo,
                    approval_digest=broken_b["approval"]["plan_digest"],
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )
            self.assertEqual((repo / "src/a.js").read_bytes(), src_a)
            self.assertEqual((repo / "src/b.js").read_bytes(), src_b)

            # Case 2: Atomic write succeeds on 1st file, fails on 2nd -> 1st file is rolled back
            real_replace = os.replace
            call_count = {"n": 0}

            def flaky_replace(src_p, dst_p):
                call_count["n"] += 1
                if call_count["n"] == 2:
                    raise OSError("Simulated disk failure during second os.replace")
                return real_replace(src_p, dst_p)

            with patch("apply.os.replace", side_effect=flaky_replace):
                with self.assertRaises(apply_mod.ApplyWriteError):
                    apply_mod.apply_transformation_plan(
                        plan_path,
                        repo,
                        approval_digest=plan["approval"]["plan_digest"],
                        expected_project_id=56426,
                        expected_environment_id=120700,
                    )

            self.assertEqual((repo / "src/a.js").read_bytes(), src_a)
            self.assertEqual((repo / "src/b.js").read_bytes(), src_b)


if __name__ == "__main__":
    unittest.main()
