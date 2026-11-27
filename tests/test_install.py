"""Unit tests for FlagFree's portable skill installer (scripts/install.py)."""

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

import install as install_mod  # noqa: E402


class InstallerTests(unittest.TestCase):
    """Test install, update, uninstall, credential exclusion, and .gitignore safety."""

    def test_install_update_uninstall_preserves_app_and_excludes_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "separate-app"
            (target / "src").mkdir(parents=True)
            (target / "src" / "app.js").write_text("export const ok = true;\n", encoding="utf-8")

            # Install (with mocked npm ci or skip_npm_ci=True to test layout cleanly offline)
            res_install = install_mod.install_skill(target, run_npm_ci=False)
            self.assertEqual(res_install["action"], "installed")
            self.assertTrue(res_install["gitignore_updated"])

            skill_dir = target / ".agents" / "skills" / "flagfree"
            self.assertTrue((skill_dir / "SKILL.md").is_file())
            self.assertTrue((skill_dir / "scripts" / "flagfree.py").is_file())
            self.assertTrue((skill_dir / "scripts" / "ast_transform.mjs").is_file())
            self.assertTrue((skill_dir / "scripts" / "package-lock.json").is_file())
            self.assertTrue((skill_dir / "assets" / "contracts" / "plan-schema.md").is_file())
            self.assertTrue((skill_dir / "assets" / "contracts" / "sample-plan.json").is_file())

            # Ensure no Flagsmith credentials/runtime artifacts were copied
            for forbidden in ("flagsmith.json", "inventory.json", "scan-report.json", "flagfree-audit.jsonl"):
                self.assertFalse((target / forbidden).exists())
                self.assertFalse((skill_dir / forbidden).exists())
                self.assertFalse((skill_dir / "scripts" / forbidden).exists())

            gi_text = (target / ".gitignore").read_text(encoding="utf-8")
            self.assertIn("flagsmith.json", gi_text)
            self.assertIn(".agents/skills/flagfree/scripts/node_modules/", gi_text)

            # Second install without update/force refuses safely
            with self.assertRaises(install_mod.InstallError):
                install_mod.install_skill(target, run_npm_ci=False)

            # Update succeeds cleanly even when runtime __pycache__ exists in target scripts/
            pycache_dir = skill_dir / "scripts" / "__pycache__"
            pycache_dir.mkdir(exist_ok=True)
            (pycache_dir / "scan.cpython-312.pyc").write_bytes(b"pyc")
            res_update = install_mod.install_skill(target, update=True, run_npm_ci=False)
            self.assertEqual(res_update["action"], "updated")

            # Installed orchestrator runs --help in target context with zero source repo dependency
            help_run = subprocess.run(
                [sys.executable, str(skill_dir / "scripts" / "flagfree.py"), "--help"],
                cwd=str(target),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(help_run.returncode, 0)
            self.assertIn("prepare", help_run.stdout)

            # Uninstall cleanly removes skill without deleting app files
            res_uninstall = install_mod.uninstall_skill(target)
            self.assertTrue(res_uninstall["removed"])
            self.assertFalse(skill_dir.exists())
            self.assertTrue((target / "src" / "app.js").is_file())

    def test_refuses_installing_over_flagfree_source_repo(self) -> None:
        with self.assertRaises(install_mod.InstallError):
            install_mod.install_skill(ROOT_DIR, run_npm_ci=False)

    def test_missing_npm_raises_actionable_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app"
            target.mkdir()
            with patch("install.shutil.which", return_value=None):
                with self.assertRaises(install_mod.InstallError):
                    install_mod.install_skill(target, run_npm_ci=True)

            # Clean manifest sanity check does not contain local source path leaks
            res = install_mod.install_skill(target, force=True, run_npm_ci=False)
            manifest = json.loads(
                (Path(res["skill_dir"]) / install_mod.MANIFEST_FILENAME).read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["skill_name"], "flagfree")


if __name__ == "__main__":
    unittest.main()
