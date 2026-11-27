"""Portable installer, updater, and uninstaller for the FlagFree Antigravity skill.

Copies only the clean skill bundle (SKILL.md, references/, assets/, scripts/*.py,
ast_transform.mjs, package.json, package-lock.json) into <target>/.agents/skills/flagfree/,
optionally runs pinned ``npm ci`` in <target>/.agents/skills/flagfree/scripts, and
ensures <target>/.gitignore excludes secrets and runtime artifacts.

Never copies flagsmith.json, inventory.json, scan-report.json, audit logs,
node_modules/, or credentials.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

SKILL_SOURCE_DIR = Path(__file__).resolve().parents[1]
MANIFEST_FILENAME = ".flagfree-install.json"

ALLOWED_SCRIPT_FILES: tuple[str, ...] = (
    "apply.py",
    "archive.py",
    "ast_transform.mjs",
    "audit.py",
    "classify.py",
    "flagfree.py",
    "github.py",
    "guard.py",
    "install.py",
    "inventory.py",
    "package-lock.json",
    "package.json",
    "plan.py",
    "scan.py",
    "transform.py",
    "verify.py",
)

ALLOWED_REFERENCE_FILES: tuple[str, ...] = (
    "ast-transformation.md",
    "safety-rules.md",
    "workflow.md",
)

ALLOWED_ASSET_CONTRACTS: tuple[str, ...] = (
    "plan-schema.md",
    "sample-plan.json",
)

FORBIDDEN_NAMES: frozenset[str] = frozenset(
    {
        "flagsmith.json",
        "inventory.json",
        "scan-report.json",
        "classification-report.json",
        "flagfree-audit.jsonl",
        "flagfree-audit.checkpoint.json",
        ".env",
        "node_modules",
        "__pycache__",
        ".venv",
    }
)

GITIGNORE_BLOCK_HEADER = "# FlagFree runtime artifacts & secrets"
GITIGNORE_ENTRIES: tuple[str, ...] = (
    GITIGNORE_BLOCK_HEADER,
    "flagsmith.json",
    "inventory.json",
    "scan-report.json",
    "classification-report.json",
    "flagfree-audit.jsonl",
    "flagfree-audit.checkpoint.json",
    ".flagfree-state/",
    ".agents/skills/flagfree/scripts/node_modules/",
    ".venv/",
    "__pycache__/",
    "*.pyc",
    ".env",
    ".env.*",
)


class InstallError(Exception):
    """Raised when FlagFree skill installation, update, or uninstall fails."""


def _copy_skill_tree(source_root: Path, dest_root: Path) -> list[str]:
    """Copy allowlisted FlagFree skill files into dest_root and return relative paths."""
    copied: list[str] = []

    skill_md = source_root / "SKILL.md"
    if not skill_md.is_file():
        raise InstallError(f"Missing SKILL.md in source skill directory: {source_root}")
    dest_root.mkdir(parents=True, exist_ok=True)
    shutil.copy2(skill_md, dest_root / "SKILL.md")
    copied.append("SKILL.md")

    scripts_src = source_root / "scripts"
    scripts_dst = dest_root / "scripts"
    scripts_dst.mkdir(parents=True, exist_ok=True)
    for name in ALLOWED_SCRIPT_FILES:
        src = scripts_src / name
        if not src.is_file():
            raise InstallError(f"Missing skill script artifact: {src}")
        shutil.copy2(src, scripts_dst / name)
        copied.append(f"scripts/{name}")

    refs_src = source_root / "references"
    refs_dst = dest_root / "references"
    refs_dst.mkdir(parents=True, exist_ok=True)
    for name in ALLOWED_REFERENCE_FILES:
        src = refs_src / name
        if not src.is_file():
            raise InstallError(f"Missing skill reference artifact: {src}")
        shutil.copy2(src, refs_dst / name)
        copied.append(f"references/{name}")

    contracts_src = source_root / "assets" / "contracts"
    contracts_dst = dest_root / "assets" / "contracts"
    contracts_dst.mkdir(parents=True, exist_ok=True)
    for name in ALLOWED_ASSET_CONTRACTS:
        src = contracts_src / name
        if not src.is_file():
            raise InstallError(f"Missing skill contract asset: {src}")
        shutil.copy2(src, contracts_dst / name)
        copied.append(f"assets/contracts/{name}")

    # Safety sanity check on destination before proceeding (runtime caches & node_modules excluded)
    for p in dest_root.rglob("*"):
        if p.name in FORBIDDEN_NAMES and p.name not in ("node_modules", "__pycache__"):
            raise InstallError(f"Forbidden artifact detected in installed tree: {p}")

    return copied


def _ensure_target_gitignore(target_repo: Path) -> bool:
    """Append missing FlagFree runtime/secret exclusions to target .gitignore."""
    gi_path = target_repo / ".gitignore"
    existing_lines: list[str] = []
    if gi_path.exists():
        existing_lines = gi_path.read_text(encoding="utf-8").splitlines()
    existing_set = {line.strip() for line in existing_lines}

    missing = [
        entry
        for entry in GITIGNORE_ENTRIES
        if entry != GITIGNORE_BLOCK_HEADER and entry not in existing_set
    ]
    if not missing:
        return False

    new_lines = list(existing_lines)
    if new_lines and new_lines[-1].strip() != "":
        new_lines.append("")
    if GITIGNORE_BLOCK_HEADER not in existing_set:
        new_lines.append(GITIGNORE_BLOCK_HEADER)
    new_lines.extend(missing)
    gi_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return True


def _run_npm_ci(scripts_dir: Path) -> None:
    """Install pinned Node AST parser dependencies inside installed skill scripts directory."""
    npm_exe = shutil.which("npm")
    if npm_exe is None:
        raise InstallError(
            "npm was not found on PATH. Install Node.js (>= 20) and npm, or pass --skip-npm-ci "
            "if installing offline."
        )
    res = subprocess.run(
        [npm_exe, "ci"],
        cwd=str(scripts_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120.0,
        check=False,
        shell=False,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise InstallError(f"'npm ci' failed in {scripts_dir}: {detail}")


def _write_manifest(dest_root: Path, copied_files: list[str], *, npm_installed: bool) -> None:
    manifest = {
        "skill_name": "flagfree",
        "files": sorted(copied_files),
        "npm_ci_executed": npm_installed,
    }
    (dest_root / MANIFEST_FILENAME).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def install_skill(
    target_repo: str | Path,
    *,
    source_root: Path = SKILL_SOURCE_DIR,
    update: bool = False,
    force: bool = False,
    run_npm_ci: bool = True,
) -> dict[str, Any]:
    """Install or update FlagFree skill and scripts in a separate target repository."""
    target = Path(target_repo).resolve()
    if not target.exists() or not target.is_dir():
        raise InstallError(f"Target repository directory does not exist: {target}")
    if target == source_root.parents[2].resolve():
        raise InstallError(
            "Refusing to install FlagFree over its own source repository; specify a separate target path."
        )

    dest_root = target / ".agents" / "skills" / "flagfree"
    exists = dest_root.exists()
    if not update and exists and not force:
        raise InstallError(
            f"FlagFree skill is already installed at {dest_root}. Use 'update' or '--force'."
        )
    if update and not exists and not force:
        raise InstallError(
            f"FlagFree skill is not currently installed at {dest_root}. Run 'install' first."
        )

    copied = _copy_skill_tree(source_root, dest_root)
    gitignore_updated = _ensure_target_gitignore(target)

    if run_npm_ci:
        _run_npm_ci(dest_root / "scripts")
    _write_manifest(dest_root, copied, npm_installed=run_npm_ci)

    return {
        "action": "updated" if update and exists else "installed",
        "target_repo": str(target),
        "skill_dir": str(dest_root),
        "files_copied": len(copied),
        "npm_ci_executed": run_npm_ci,
        "gitignore_updated": gitignore_updated,
    }


def uninstall_skill(target_repo: str | Path) -> dict[str, Any]:
    """Cleanly remove FlagFree skill files from a target repository without touching app code."""
    target = Path(target_repo).resolve()
    if not target.exists() or not target.is_dir():
        raise InstallError(f"Target repository directory does not exist: {target}")

    dest_root = target / ".agents" / "skills" / "flagfree"
    if not dest_root.exists():
        return {
            "action": "not_installed",
            "target_repo": str(target),
            "skill_dir": str(dest_root),
            "removed": False,
        }

    shutil.rmtree(dest_root)
    # Clean up empty .agents/skills and .agents directories only if empty
    skills_dir = target / ".agents" / "skills"
    agents_dir = target / ".agents"
    for empty_candidate in (skills_dir, agents_dir):
        if empty_candidate.is_dir() and not any(empty_candidate.iterdir()):
            empty_candidate.rmdir()

    return {
        "action": "uninstalled",
        "target_repo": str(target),
        "skill_dir": str(dest_root),
        "removed": True,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="install.py",
        description="Portable installer/updater/uninstaller for the FlagFree skill.",
    )
    parser.add_argument(
        "action",
        choices=("install", "update", "uninstall"),
        help="Installer operation to execute against --target.",
    )
    parser.add_argument(
        "--target",
        required=True,
        metavar="REPO_PATH",
        help="Path to target application repository.",
    )
    parser.add_argument(
        "--skip-npm-ci",
        action="store_true",
        help="Skip running `npm ci` inside the installed skill scripts directory.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing skill directory on install or allow update when missing.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.action == "uninstall":
            res = uninstall_skill(args.target)
        else:
            res = install_skill(
                args.target,
                update=(args.action == "update"),
                force=args.force,
                run_npm_ci=not args.skip_npm_ci,
            )
    except InstallError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
