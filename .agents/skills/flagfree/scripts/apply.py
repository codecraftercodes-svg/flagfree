"""FlagFree approval-gated source-code application engine.

Safely applies an explicitly approved ``code_transformation`` plan onto a clean
Git working tree matching the plan's ``base_commit`` and target identity.

Safety Invariants:
- Never executes commands or code embedded in the plan.
- Rejects missing, malformed, or mismatched approval digests.
- Rejects stale ``base_commit`` or dirty Git working trees.
- Rejects target project/environment mismatches.
- Rejects path traversal, symlinks, unexpected extensions, and paths outside
  the repository root or approved ``file_diffs`` allowlist.
- Validates ALL target files (original SHA-256, re-run pinned AST transform,
  expected output SHA-256) before writing ANY file.
- Writes files atomically via sibling temp file + ``os.replace``, rolling back
  already-written files if an unexpected mid-batch I/O error occurs.
- Supports ``dry_run=True`` to preview proposed diffs without writing files.
- Never modifies Flagsmith, creates Git branches/commits/PRs, or archives flags.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import guard  # noqa: E402
import transform  # noqa: E402

DEFAULT_GIT_TIMEOUT_SECONDS = 15.0
PROTECTED_BRANCHES: frozenset[str] = frozenset(
    {"main", "master", "develop", "prod", "production"}
)


def build_branch_name(flag_name: str, plan_digest: str) -> str:
    """Build a deterministic, non-protected cleanup branch name."""
    safe_slug = re.sub(r"[^a-z0-9_-]+", "-", flag_name.lower()).strip("-") or "flag"
    return f"flagfree/retire-{safe_slug}-{plan_digest[:8]}"


def _prepare_cleanup_branch(
    repo_root: Path,
    flag_name: str,
    plan_digest: str,
    *,
    branch_name: str | None = None,
) -> str:
    """Create and check out a dedicated non-protected branch before writing source edits."""
    target_branch = branch_name or build_branch_name(flag_name, plan_digest)
    if not isinstance(target_branch, str) or not target_branch.strip():
        raise ApplyGitError("Cleanup branch name must be a non-empty string.")
    if any(ch.isspace() for ch in target_branch) or target_branch.startswith("-"):
        raise ApplyGitError(f"Unsafe cleanup branch name: {target_branch!r}.")
    if target_branch.lower() in PROTECTED_BRANCHES:
        raise ApplyGitError(
            f"Refusing to apply transformations directly on protected branch {target_branch!r}."
        )

    current_branch = _run_git(repo_root, ["rev-parse", "--abbrev-ref", "HEAD"]).strip()
    if not current_branch or current_branch == "HEAD":
        raise ApplyGitError(
            "Repository is in detached HEAD state; checkout a base branch before applying."
        )
    if current_branch == target_branch:
        return target_branch

    ref_check = subprocess.run(
        ["git", "-C", str(repo_root), "show-ref", "--verify", "--quiet", f"refs/heads/{target_branch}"],
        capture_output=True,
        text=True,
        check=False,
        shell=False,
    )
    if ref_check.returncode == 0:
        raise ApplyGitError(
            f"Cleanup branch {target_branch!r} already exists; refusing to overwrite."
        )

    _run_git(repo_root, ["checkout", "-b", target_branch])
    return target_branch


class ApplyError(Exception):
    """Base exception for FlagFree source application failures."""


class ApplyInputError(ApplyError):
    """Raised when plan or CLI inputs cannot be loaded or validated."""


class ApplyApprovalError(ApplyError):
    """Raised when explicit approval is missing or invalid."""


class ApplyGitError(ApplyError):
    """Raised when Git HEAD is stale, the working tree is dirty, or Git fails."""


class ApplyTargetError(ApplyError):
    """Raised when target project/environment identity does not match."""


class ApplyValidationError(ApplyError):
    """Raised when file paths, hashes, symlinks, or AST regeneration fail."""


class ApplyWriteError(ApplyError):
    """Raised when atomic file replacement fails."""


def _run_git(
    repo_root: Path,
    args: Sequence[str],
    *,
    timeout: float = DEFAULT_GIT_TIMEOUT_SECONDS,
) -> str:
    """Execute a read-only Git inspection command safely without shell=True."""
    cmd = ["git", "-C", str(repo_root), *args]
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise ApplyGitError("Git executable was not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise ApplyGitError(f"Git command {' '.join(cmd)!r} timed out.") from exc
    except OSError as exc:
        raise ApplyGitError(f"Failed to execute Git command {' '.join(cmd)!r}: {exc}") from exc

    if completed.returncode != 0:
        detail = (completed.stderr or "").strip()
        raise ApplyGitError(
            f"Git command {' '.join(cmd)!r} failed (rc={completed.returncode}): {detail}"
        )
    return completed.stdout


def verify_git_preconditions(
    repo_root: Path,
    expected_base_commit: str,
) -> str:
    """Verify Git HEAD matches expected base_commit and working tree is clean."""
    head_commit = _run_git(repo_root, ["rev-parse", "HEAD"]).strip()
    try:
        guard.verify_base_commit({"base_commit": expected_base_commit}, head_commit)
    except guard.GuardError as exc:
        raise ApplyGitError(str(exc)) from exc

    status_output = _run_git(repo_root, ["status", "--porcelain"])
    if status_output.strip():
        raise ApplyGitError(
            "Refusing to apply transformations on a dirty Git working tree. "
            "Commit, stash, or clean pending changes first."
        )
    return head_commit


def resolve_safe_target_file(repo_root: Path, rel_path: str) -> Path:
    """Resolve and validate a target source file strictly inside repo_root."""
    try:
        safe_rel = transform.validate_safe_relative_path(rel_path)
    except transform.TransformInputError as exc:
        raise ApplyValidationError(str(exc)) from exc

    root_resolved = repo_root.resolve()
    if repo_root.is_symlink():
        raise ApplyValidationError(f"Repository root must not be a symlink: {repo_root}")

    cursor = repo_root
    parts = safe_rel.split("/")
    for part in parts[:-1]:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ApplyValidationError(
                f"Refusing symlinked directory in target path: {cursor}"
            )

    target_path = cursor / parts[-1]
    if target_path.is_symlink():
        raise ApplyValidationError(
            f"Refusing symlinked target file: {safe_rel}"
        )
    if not target_path.exists():
        raise ApplyValidationError(f"Target file does not exist: {safe_rel}")
    if not target_path.is_file():
        raise ApplyValidationError(f"Target path is not a regular file: {safe_rel}")

    resolved_target = target_path.resolve()
    if not resolved_target.is_relative_to(root_resolved):
        raise ApplyValidationError(
            f"Target file resolves outside repository root: {safe_rel}"
        )

    return target_path


def _stage_and_validate_files(
    plan: Mapping[str, Any],
    repo_root: Path,
) -> list[dict[str, Any]]:
    """Validate every approved target file in memory before any disk write."""
    flag_block = plan["flag"]
    flag_name = flag_block["flag_name"]
    flag_value = flag_block["verified_state"]["retained_branch"]
    file_diffs = plan["file_diffs"]
    approved_allowlist = {entry["file"] for entry in file_diffs}

    staged: list[dict[str, Any]] = []
    for entry in file_diffs:
        rel_path = entry["file"]
        if rel_path not in approved_allowlist:
            raise ApplyValidationError(
                f"Target file {rel_path!r} is outside approved allowlist."
            )

        target_path = resolve_safe_target_file(repo_root, rel_path)

        try:
            original_bytes = target_path.read_bytes()
        except OSError as exc:
            raise ApplyValidationError(f"Unable to read {rel_path}: {exc}") from exc

        actual_orig_sha256 = hashlib.sha256(original_bytes).hexdigest()
        expected_orig_sha256 = entry["original_sha256"].lower()
        if not hmac.compare_digest(actual_orig_sha256, expected_orig_sha256):
            raise ApplyValidationError(
                f"Original SHA-256 mismatch for {rel_path}: "
                f"expected {expected_orig_sha256}, actual {actual_orig_sha256}."
            )

        try:
            original_text = original_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ApplyValidationError(
                f"Target file {rel_path} is not valid UTF-8: {exc}"
            ) from exc

        try:
            ast_result = transform.transform_source(
                original_text,
                file_path=rel_path,
                flag_name=flag_name,
                flag_value=flag_value,
            )
        except transform.TransformError as exc:
            raise ApplyValidationError(
                f"AST re-transformation failed for {rel_path}: {exc}"
            ) from exc

        if not ast_result.get("transformed"):
            raise ApplyValidationError(
                f"AST re-transformation produced no changes for {rel_path}, "
                "but plan expected modifications."
            )

        new_text = ast_result["source"]
        new_bytes = new_text.encode("utf-8")
        actual_out_sha256 = hashlib.sha256(new_bytes).hexdigest()
        expected_out_sha256 = entry["expected_output_sha256"].lower()

        if not hmac.compare_digest(actual_out_sha256, expected_out_sha256):
            raise ApplyValidationError(
                f"Generated output SHA-256 mismatch for {rel_path}: "
                f"expected {expected_out_sha256}, actual {actual_out_sha256}."
            )

        staged.append(
            {
                "file": rel_path,
                "path": target_path,
                "original_bytes": original_bytes,
                "new_bytes": new_bytes,
                "original_sha256": actual_orig_sha256,
                "output_sha256": actual_out_sha256,
                "line_ending": "CRLF" if b"\r\n" in original_bytes else "LF",
                "unified_diff": entry["unified_diff"],
            }
        )

    return staged


def atomic_write_bytes(target_path: Path, data: bytes) -> None:
    """Atomically replace target_path via sibling temp file and os.replace."""
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".flagfree_tmp_",
            dir=str(target_path.parent),
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        shutil.copymode(target_path, tmp_path)
        os.replace(tmp_path, target_path)
    except OSError as exc:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise ApplyWriteError(f"Atomic write failed for {target_path}: {exc}") from exc


def load_and_validate_plan(plan_path: str | Path) -> dict[str, Any]:
    """Load a transformation plan JSON file and validate its canonical structure."""
    path = Path(plan_path)
    if not path.exists() or not path.is_file():
        raise ApplyInputError(f"Transformation plan file does not exist: {path}")
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApplyInputError(f"Unable to read transformation plan {path}: {exc}") from exc

    try:
        transform.verify_transformation_plan(plan)
    except transform.TransformError as exc:
        raise ApplyInputError(f"Invalid transformation plan {path}: {exc}") from exc
    return plan


def apply_transformation_plan(
    plan_path: str | Path,
    repo_root: str | Path,
    *,
    approval_digest: str | None = None,
    expected_project_id: int | None = None,
    expected_environment_id: int | None = None,
    dry_run: bool = False,
    branch_name: str | None = None,
    create_branch: bool = True,
) -> dict[str, Any]:
    """Validate preconditions and apply (or dry-run) an approved transformation plan."""
    root_path = Path(repo_root)
    if not root_path.exists() or not root_path.is_dir():
        raise ApplyInputError(f"Repository root does not exist: {root_path}")

    plan = load_and_validate_plan(plan_path)

    if expected_project_id is None or expected_environment_id is None:
        raise ApplyTargetError(
            "Both expected_project_id and expected_environment_id are required to verify target identity."
        )

    try:
        guard.verify_target_identity(
            plan,
            expected_project_id=expected_project_id,
            expected_environment_id=expected_environment_id,
        )
    except guard.GuardError as exc:
        raise ApplyTargetError(str(exc)) from exc

    if not dry_run:
        if approval_digest is None or not str(approval_digest).strip():
            raise ApplyApprovalError(
                "Explicit approval digest is required before applying code transformations."
            )
        try:
            verified_digest = transform.verify_transformation_plan(
                plan, approval_digest=approval_digest
            )
        except transform.TransformError as exc:
            raise ApplyApprovalError(str(exc)) from exc
    else:
        if approval_digest is not None:
            try:
                verified_digest = transform.verify_transformation_plan(
                    plan, approval_digest=approval_digest
                )
            except transform.TransformError as exc:
                raise ApplyApprovalError(str(exc)) from exc
        else:
            verified_digest = plan["approval"]["plan_digest"]

    head_commit = verify_git_preconditions(root_path, plan["base_commit"])
    staged = _stage_and_validate_files(plan, root_path)

    if dry_run:
        return {
            "status": "DRY_RUN",
            "plan_digest": verified_digest,
            "base_commit": head_commit,
            "flag_name": plan["flag"]["flag_name"],
            "target": plan["target"],
            "files_written": [],
            "proposed_files": [
                {
                    "file": item["file"],
                    "original_sha256": item["original_sha256"],
                    "expected_output_sha256": item["output_sha256"],
                    "line_ending": item["line_ending"],
                    "unified_diff": item["unified_diff"],
                }
                for item in staged
            ],
        }

    if not staged:
        return {
            "status": "NO_OP",
            "plan_digest": verified_digest,
            "base_commit": head_commit,
            "flag_name": plan["flag"]["flag_name"],
            "target": plan["target"],
            "files_written": [],
        }

    active_branch = _run_git(root_path, ["rev-parse", "--abbrev-ref", "HEAD"]).strip()
    if create_branch:
        active_branch = _prepare_cleanup_branch(
            root_path,
            plan["flag"]["flag_name"],
            verified_digest,
            branch_name=branch_name,
        )

    written_items: list[dict[str, Any]] = []
    try:
        for item in staged:
            atomic_write_bytes(item["path"], item["new_bytes"])
            written_items.append(item)
    except ApplyWriteError as exc:
        # Roll back any already-written files to preserve all-or-nothing atomicity.
        rollback_errors: list[str] = []
        for prev in reversed(written_items):
            try:
                atomic_write_bytes(prev["path"], prev["original_bytes"])
            except ApplyWriteError as rb_exc:
                rollback_errors.append(f"{prev['file']}: {rb_exc}")
        detail = (
            f" Rollback errors: {'; '.join(rollback_errors)}"
            if rollback_errors
            else " All previously modified files were rolled back."
        )
        raise ApplyWriteError(f"{exc}{detail}") from exc

    return {
        "status": "APPLIED",
        "plan_digest": verified_digest,
        "base_commit": head_commit,
        "branch": active_branch,
        "flag_name": plan["flag"]["flag_name"],
        "target": plan["target"],
        "files_written": [
            {
                "file": item["file"],
                "original_sha256": item["original_sha256"],
                "output_sha256": item["output_sha256"],
                "line_ending": item["line_ending"],
            }
            for item in written_items
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for apply.py."""
    parser = argparse.ArgumentParser(
        prog="apply.py",
        description=(
            "FlagFree approval-gated AST transformation applier "
            "(atomic all-or-nothing writes with dry-run support)."
        ),
    )
    parser.add_argument("--plan", required=True, metavar="PATH", help="Transformation plan JSON path.")
    parser.add_argument("--root", required=True, metavar="DIR", help="Git repository root.")
    parser.add_argument("--approval", metavar="DIGEST", help="Explicit SHA-256 approval digest.")
    parser.add_argument("--expected-project-id", type=int, metavar="ID", help="Expected Flagsmith project ID.")
    parser.add_argument("--expected-environment-id", type=int, metavar="ID", help="Expected Flagsmith environment ID.")
    parser.add_argument(
        "--inventory",
        metavar="PATH",
        help="Optional inventory.json path from which expected project/environment IDs are read.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate and print proposed diffs without writing files.")
    parser.add_argument("--output", metavar="PATH", help="Optional path to save the JSON application report.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for FlagFree transformation application."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        proj_id = args.expected_project_id
        env_id = args.expected_environment_id
        if args.inventory is not None:
            inv_path = Path(args.inventory)
            if not inv_path.is_file():
                raise ApplyInputError(f"Inventory file does not exist: {inv_path}")
            inv_data = json.loads(inv_path.read_text(encoding="utf-8"))
            inv_target = inv_data.get("target", {})
            if proj_id is None:
                proj_id = inv_target.get("project", {}).get("id")
            if env_id is None:
                env_id = inv_target.get("environment", {}).get("id")

        report = apply_transformation_plan(
            args.plan,
            args.root,
            approval_digest=args.approval,
            expected_project_id=proj_id,
            expected_environment_id=env_id,
            dry_run=args.dry_run,
        )
        if args.output is not None:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
    except (ApplyError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"FlagFree apply complete (status={report['status']}, "
        f"flag={report['flag_name']}, digest={report['plan_digest']})"
    )
    if args.dry_run:
        for item in report.get("proposed_files", []):
            print(item["unified_diff"], end="")
    else:
        for item in report.get("files_written", []):
            print(f"  Written: {item['file']} (sha256={item['output_sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
