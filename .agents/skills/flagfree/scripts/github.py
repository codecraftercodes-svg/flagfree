"""FlagFree safe GitHub branch, commit, and pull-request automation.

Publishes verified, explicitly approved source transformations onto a dedicated
cleanup branch and opens a GitHub pull request via ``gh`` CLI.

Safety Invariants:
- Verifies ``gh auth status`` without printing credentials.
- Verifies ``origin`` remote matches the expected ``OWNER/REPO`` GitHub slug.
- Requires ``apply_report['status'] == 'APPLIED'`` and
  ``verify_report['outcome'] == 'PASS'`` matching the approved transformation
  plan digest, flag, target identity, and expected file SHA-256 hashes.
- Rejects dirty working trees (any modified/untracked/staged file outside the
  approved transformation file allowlist).
- Never pushes directly to ``main`` or ``master``, never force-pushes, and
  never uses ``git add .`` or ``git add -A``.
- Never stages prohibited artifacts (``inventory.json``, ``flagsmith.json``,
  ``scan-report.json``, ``node_modules/``, ``.env``, keys, or credentials).
- Detects existing open PRs (prevents duplicates) and closed-unmerged PRs
  (requires human review before retry).
- Never auto-merges PRs and never archives Flagsmith features.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hashlib
import hmac
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import guard  # noqa: E402
import transform  # noqa: E402

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_BASE_BRANCH = "main"

PROTECTED_BRANCHES: frozenset[str] = frozenset(
    {"main", "master", "develop", "prod", "production"}
)

_PROHIBITED_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".credentials",
        ".auth",
        "secrets",
        ".venv",
        "venv",
        "__pycache__",
        ".git",
    }
)
_PROHIBITED_FILENAMES: frozenset[str] = frozenset(
    {
        "inventory.json",
        "scan-report.json",
        "classification-report.json",
        "flagsmith.json",
        ".env",
    }
)
_PROHIBITED_SUFFIXES: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx")

_HTTPS_GITHUB_RE = re.compile(
    r"^https?://(?:[^@/]+@)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_SSH_GITHUB_RE = re.compile(
    r"^(?:ssh://)?git@github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_PR_URL_RE = re.compile(r"https://github\.com/[^/\s]+/[^/\s]+/pull/(\d+)")


class GitHubWorkflowError(Exception):
    """Base exception for FlagFree GitHub automation errors."""


class GitHubAuthError(GitHubWorkflowError):
    """Raised when GitHub CLI is missing or not authenticated."""


class GitHubRepoError(GitHubWorkflowError):
    """Raised when repository origin or base branch validation fails."""


class GitDirtyWorktreeError(GitHubWorkflowError):
    """Raised when the Git working tree has unexpected dirty/untracked files."""


class GitStagingError(GitHubWorkflowError):
    """Raised when staged files violate the approved allowlist or safety rules."""


class GitHubValidationError(GitHubWorkflowError):
    """Raised when plan, apply report, or verification report preconditions fail."""


class DuplicatePRError(GitHubWorkflowError):
    """Raised when an open PR (or same-branch PR) already exists."""


class ClosedUnmergedPRError(GitHubWorkflowError):
    """Raised when a previous PR for the flag was closed without merging."""


class GitHubCLIError(GitHubWorkflowError):
    """Raised when a Git or GitHub CLI command fails."""


def _run_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path | None = None,
    stdin_text: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    error_cls: type[GitHubWorkflowError] = GitHubCLIError,
) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess safely with shell=False and explicit timeout."""
    try:
        return subprocess.run(
            list(cmd),
            cwd=str(cwd) if cwd is not None else None,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise error_cls(f"Required executable {cmd[0]!r} was not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise error_cls(f"Command {' '.join(cmd)!r} timed out after {timeout}s.") from exc
    except OSError as exc:
        raise error_cls(f"Failed to execute {' '.join(cmd)!r}: {exc}") from exc


def _run_git(
    repo_root: Path,
    args: Sequence[str],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    completed = _run_subprocess(
        ["git", "-C", str(repo_root), *args],
        timeout=timeout,
        error_cls=GitHubCLIError,
    )
    if check and completed.returncode != 0:
        detail = (completed.stderr or "").strip()
        raise GitHubCLIError(
            f"Git command 'git {' '.join(args)}' failed (rc={completed.returncode}): {detail}"
        )
    return completed


def _run_gh(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    stdin_text: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    error_cls: type[GitHubWorkflowError] = GitHubCLIError,
) -> subprocess.CompletedProcess[str]:
    completed = _run_subprocess(
        ["gh", *args],
        cwd=cwd,
        stdin_text=stdin_text,
        timeout=timeout,
        error_cls=error_cls,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise error_cls(
            f"GitHub CLI command 'gh {' '.join(args)}' failed (rc={completed.returncode}): {detail}"
        )
    return completed


def verify_gh_auth(*, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
    """Verify GitHub CLI is installed and authenticated without exposing credentials."""
    _run_gh(["auth", "status"], timeout=timeout, error_cls=GitHubAuthError)


def parse_github_repo_slug(remote_url: str) -> str:
    """Extract normalized ``owner/repo`` slug from a GitHub HTTPS or SSH remote URL."""
    if not isinstance(remote_url, str) or not remote_url.strip():
        raise GitHubRepoError("Git origin remote URL is empty.")
    cleaned = remote_url.strip()
    for pattern in (_HTTPS_GITHUB_RE, _SSH_GITHUB_RE):
        match = pattern.match(cleaned)
        if match:
            return match.group(1)
    raise GitHubRepoError(
        f"Origin remote URL is not a recognized GitHub repository: {cleaned!r}."
    )


def verify_repository_origin(
    repo_root: str | Path,
    expected_repo: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, str]:
    """Verify git remote ``origin`` points to ``expected_repo`` (``owner/repo``)."""
    root = Path(repo_root)
    if not isinstance(expected_repo, str) or "/" not in expected_repo.strip():
        raise GitHubRepoError(
            f"expected_repo must be in 'owner/repo' format, got {expected_repo!r}."
        )
    res = _run_git(root, ["remote", "get-url", "origin"], timeout=timeout)
    origin_url = res.stdout.strip()
    actual_slug = parse_github_repo_slug(origin_url)
    if actual_slug.lower() != expected_repo.strip().lower():
        raise GitHubRepoError(
            f"Repository origin mismatch: expected {expected_repo!r}, "
            f"found {actual_slug!r}."
        )
    return {"origin_url": origin_url, "repo_slug": actual_slug}


def _is_prohibited_path(rel_path: str) -> bool:
    """Return True if rel_path touches secrets, inventories, node_modules, or local configs."""
    normalized = rel_path.replace("\\", "/").lstrip("./")
    parts = normalized.split("/")
    filename = parts[-1].lower()
    if filename in _PROHIBITED_FILENAMES or filename.startswith(".env."):
        return True
    if any(part.lower() in _PROHIBITED_PATH_SEGMENTS for part in parts[:-1]):
        return True
    if filename.endswith(_PROHIBITED_SUFFIXES):
        return True
    return False


def _parse_porcelain_entries(status_stdout: str) -> list[tuple[str, str]]:
    """Return list of (xy_status, path) from `git status --porcelain`."""
    entries: list[tuple[str, str]] = []
    for line in status_stdout.splitlines():
        if len(line) < 4:
            continue
        xy = line[:2]
        raw_path = line[3:]
        if " -> " in raw_path:
            raw_path = raw_path.split(" -> ", 1)[1]
        clean = raw_path.strip().strip('"').replace("\\", "/")
        if clean:
            entries.append((xy, clean))
    return entries


def validate_pre_publish_reports(
    plan: Mapping[str, Any],
    apply_report: Mapping[str, Any],
    verify_report: Mapping[str, Any],
    *,
    approval_digest: str,
) -> dict[str, Any]:
    """Validate approved transformation plan, apply_report, and verify_report alignment."""
    if not approval_digest or not isinstance(approval_digest, str):
        raise GitHubValidationError(
            "Explicit approval digest is required before GitHub branch/PR creation."
        )
    try:
        plan_digest = transform.verify_transformation_plan(
            plan, approval_digest=approval_digest
        )
    except transform.TransformError as exc:
        raise GitHubValidationError(f"Transformation plan approval check failed: {exc}") from exc

    file_diffs = plan.get("file_diffs", [])
    if not file_diffs:
        raise GitHubValidationError(
            "Transformation plan contains zero file diffs; nothing to publish in a PR."
        )

    approved_hashes: dict[str, str] = {}
    for entry in file_diffs:
        rel_path = entry["file"]
        if _is_prohibited_path(rel_path):
            raise GitStagingError(
                f"Refusing prohibited path in transformation plan: {rel_path!r}."
            )
        approved_hashes[rel_path] = entry["expected_output_sha256"].lower()

    if not isinstance(apply_report, Mapping) or apply_report.get("status") != "APPLIED":
        raise GitHubValidationError(
            f"Source application has not succeeded (apply_report.status="
            f"{apply_report.get('status') if isinstance(apply_report, Mapping) else None!r})."
        )
    if apply_report.get("plan_digest") != plan_digest:
        raise GitHubValidationError(
            "apply_report.plan_digest does not match approved transformation plan digest."
        )
    if apply_report.get("flag_name") != plan["flag"]["flag_name"]:
        raise GitHubValidationError("apply_report.flag_name does not match plan flag.")
    if apply_report.get("base_commit") != plan["base_commit"]:
        raise GitHubValidationError("apply_report.base_commit does not match plan base_commit.")
    if apply_report.get("target") != plan["target"]:
        raise GitHubValidationError("apply_report.target does not match plan target.")

    applied_files = {
        item["file"]: item["output_sha256"].lower()
        for item in apply_report.get("files_written", [])
        if isinstance(item, Mapping)
    }
    if applied_files != approved_hashes:
        raise GitHubValidationError(
            "apply_report.files_written does not match approved plan file_diffs."
        )

    if not isinstance(verify_report, Mapping):
        raise GitHubValidationError("verify_report must be a JSON object.")
    outcome = verify_report.get("outcome")
    if outcome != "PASS":
        raise GitHubValidationError(
            f"Refusing PR creation because verification outcome is {outcome!r} (must be 'PASS')."
        )
    if verify_report.get("plan_digest") != plan_digest:
        raise GitHubValidationError(
            "verify_report.plan_digest does not match approved transformation plan digest."
        )
    if verify_report.get("base_commit_verified") is not True:
        raise GitHubValidationError("verify_report.base_commit_verified is not True.")
    if verify_report.get("changed_files_verified") is not True:
        raise GitHubValidationError("verify_report.changed_files_verified is not True.")
    if verify_report.get("unrelated_changes"):
        raise GitHubValidationError(
            "verify_report detected unrelated file modifications."
        )
    if verify_report.get("dynamic_warnings"):
        raise GitHubValidationError(
            "verify_report contains dynamic reference warnings; manual review required."
        )

    verified_checks = {
        chk["file"]: chk
        for chk in verify_report.get("file_checks", [])
        if isinstance(chk, Mapping)
    }
    if set(verified_checks) != set(approved_hashes):
        raise GitHubValidationError(
            "verify_report.file_checks does not cover exact approved files."
        )
    for rel_path, expected_sha in approved_hashes.items():
        chk = verified_checks[rel_path]
        if (
            chk.get("hash_match") is not True
            or chk.get("ast_parses") is not True
            or chk.get("remaining_static_references")
            or chk.get("dynamic_references")
            or chk.get("actual_sha256", "").lower() != expected_sha
        ):
            raise GitHubValidationError(
                f"verify_report failed check for approved file {rel_path!r}."
            )

    return {
        "plan_digest": plan_digest,
        "approved_hashes": approved_hashes,
        "flag_name": plan["flag"]["flag_name"],
        "feature_id": plan["flag"]["feature_id"],
    }


def verify_working_tree_for_publish(
    repo_root: Path,
    *,
    expected_base_commit: str,
    approved_hashes: Mapping[str, str],
) -> dict[str, Any]:
    """Confirm current branch, base commit, and that only approved files changed."""
    head_commit = _run_git(repo_root, ["rev-parse", "HEAD"]).stdout.strip()
    try:
        guard.verify_base_commit({"base_commit": expected_base_commit}, head_commit)
    except guard.GuardError as exc:
        raise GitHubValidationError(str(exc)) from exc

    current_branch = _run_git(repo_root, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    if not current_branch or current_branch == "HEAD":
        raise GitHubRepoError("Repository is in detached HEAD state; checkout a base branch first.")

    staged_existing = _run_git(repo_root, ["diff", "--cached", "--name-only"]).stdout.splitlines()
    if [s.strip() for s in staged_existing if s.strip()]:
        raise GitDirtyWorktreeError(
            "Working tree already has pre-staged changes before FlagFree staging."
        )

    status_stdout = _run_git(repo_root, ["status", "--porcelain"]).stdout
    porcelain = _parse_porcelain_entries(status_stdout)

    unexpected: list[str] = []
    modified_approved: set[str] = set()
    for xy, rel_path in porcelain:
        if _is_prohibited_path(rel_path) or rel_path not in approved_hashes:
            unexpected.append(rel_path)
            continue
        # Reject untracked or deleted approved files; expect working-tree modification (' M' or 'M ')
        if "?" in xy or "D" in xy:
            unexpected.append(rel_path)
            continue
        modified_approved.add(rel_path)

    if unexpected:
        raise GitDirtyWorktreeError(
            "Dirty working tree contains unexpected or prohibited files: "
            + ", ".join(sorted(unexpected))
        )

    if modified_approved != set(approved_hashes):
        missing = sorted(set(approved_hashes) - modified_approved)
        raise GitDirtyWorktreeError(
            "Approved transformed file(s) are not modified in the working tree: "
            + ", ".join(missing)
        )

    # Confirm actual disk bytes match approved expected output SHA-256 hashes
    for rel_path, expected_sha in approved_hashes.items():
        actual_sha = hashlib.sha256((repo_root / rel_path).read_bytes()).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_sha.lower()):
            raise GitDirtyWorktreeError(
                f"Working tree file {rel_path!r} hash mismatch before staging: "
                f"expected {expected_sha}, actual {actual_sha}."
            )

    return {
        "head_commit": head_commit,
        "current_branch": current_branch,
    }


def build_branch_name(flag_name: str, plan_digest: str) -> str:
    """Build a deterministic, non-protected feature-cleanup branch name."""
    safe_slug = re.sub(r"[^a-z0-9_-]+", "-", flag_name.lower()).strip("-") or "flag"
    return f"flagfree/retire-{safe_slug}-{plan_digest[:8]}"


def validate_cleanup_branch_name(branch_name: str, base_branch: str) -> str:
    """Reject protected branch names or empty/unsafe branch names."""
    if not isinstance(branch_name, str) or not branch_name.strip():
        raise GitHubRepoError("Cleanup branch name must be a non-empty string.")
    cleaned = branch_name.strip()
    if cleaned.lower() in PROTECTED_BRANCHES or cleaned == base_branch:
        raise GitHubRepoError(
            f"Refusing to commit or push to protected/base branch {cleaned!r}."
        )
    if any(ch.isspace() for ch in cleaned) or ".." in cleaned or cleaned.startswith("-"):
        raise GitHubRepoError(f"Invalid Git branch name: {cleaned!r}.")
    return cleaned


def classify_pr_state(pr_record: Mapping[str, Any]) -> str:
    """Classify a GitHub PR JSON record as OPEN, MERGED, CLOSED_UNMERGED, or UNKNOWN."""
    if not isinstance(pr_record, Mapping):
        return "UNKNOWN"
    raw_state = str(pr_record.get("state") or "").upper()
    merged_at = pr_record.get("mergedAt")
    if raw_state == "MERGED" or (isinstance(merged_at, str) and bool(merged_at.strip())):
        return "MERGED"
    if raw_state == "OPEN":
        return "OPEN"
    if raw_state == "CLOSED":
        return "CLOSED_UNMERGED"
    return "UNKNOWN"


def find_existing_prs(
    repo_slug: str,
    *,
    branch_name: str | None = None,
    flag_name: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> list[dict[str, Any]]:
    """Query GitHub PRs and return matches for ``branch_name`` or ``flag_name``."""
    res = _run_gh(
        [
            "pr",
            "list",
            "--repo",
            repo_slug,
            "--state",
            "all",
            "--json",
            "number,title,state,url,headRefName,baseRefName,mergedAt,closedAt,body",
            "--limit",
            "50",
        ],
        timeout=timeout,
    )
    try:
        items = json.loads(res.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise GitHubCLIError(f"Invalid JSON from 'gh pr list': {exc}") from exc

    if not isinstance(items, list):
        raise GitHubCLIError("Unexpected non-list JSON from 'gh pr list'.")

    matches: list[dict[str, Any]] = []
    flag_marker = f"`{flag_name}`" if flag_name else None
    flag_slug = re.sub(r"[^a-z0-9_-]+", "-", flag_name.lower()).strip("-") if flag_name else None

    for item in items:
        if not isinstance(item, dict):
            continue
        head_ref = str(item.get("headRefName") or "")
        title = str(item.get("title") or "")
        body = str(item.get("body") or "")

        branch_match = bool(branch_name and head_ref == branch_name)
        flag_match = bool(
            flag_name
            and (
                (flag_marker and (flag_marker in title or flag_marker in body))
                or f"FlagFree: Retire `{flag_name}`" in title
                or (flag_slug and f"retire-{flag_slug}-" in head_ref)
                or f"Flag Name**: `{flag_name}`" in body
            )
        )
        if branch_match or flag_match:
            normalized_state = classify_pr_state(item)
            matches.append(
                {
                    "number": item.get("number"),
                    "title": title,
                    "url": item.get("url"),
                    "head_branch": head_ref,
                    "base_branch": item.get("baseRefName"),
                    "raw_state": item.get("state"),
                    "normalized_state": normalized_state,
                    "merged": normalized_state == "MERGED",
                    "merged_at": item.get("mergedAt"),
                    "closed_at": item.get("closedAt"),
                }
            )
    return matches


def inspect_pr_status(
    pr_ref: str | int,
    repo_slug: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Inspect a specific PR's open/merged/closed-unmerged state via `gh pr view`."""
    res = _run_gh(
        [
            "pr",
            "view",
            str(pr_ref),
            "--repo",
            repo_slug,
            "--json",
            "number,title,state,url,headRefName,baseRefName,mergedAt,closedAt,mergeCommit,body",
        ],
        timeout=timeout,
    )
    try:
        item = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise GitHubCLIError(f"Invalid JSON from 'gh pr view': {exc}") from exc
    if not isinstance(item, dict):
        raise GitHubCLIError("Unexpected non-object JSON from 'gh pr view'.")

    normalized = classify_pr_state(item)
    return {
        "number": item.get("number"),
        "title": item.get("title"),
        "url": item.get("url"),
        "head_branch": item.get("headRefName"),
        "base_branch": item.get("baseRefName"),
        "raw_state": item.get("state"),
        "normalized_state": normalized,
        "merged": normalized == "MERGED",
        "merged_at": item.get("mergedAt"),
        "closed_at": item.get("closedAt"),
        "merge_commit": item.get("mergeCommit"),
        "body": item.get("body") or "",
    }


def build_pr_title(flag_name: str) -> str:
    """Build a concise, deterministic PR title for retiring a feature flag."""
    return f"FlagFree: Retire `{flag_name}` feature flag code references"


def build_pr_body(
    plan: Mapping[str, Any],
    verify_report: Mapping[str, Any],
) -> str:
    """Build a structured, secret-free PR body containing full evidence and safety notes."""
    flag = plan["flag"]
    target = plan["target"]
    summary = plan["summary"]
    test_exec = verify_report.get("test_execution", {})
    digest = plan["approval"]["plan_digest"]

    file_lines = "\n".join(
        f"- `{entry['file']}` ({entry['transformation_count']} transformation(s), "
        f"`output_sha256={entry['expected_output_sha256']}`)"
        for entry in plan["file_diffs"]
    )
    transform_lines = "\n".join(
        f"- `{t['file']}:{t['line']}:{t['column']}` — `{t['pattern']}` (`retained_branch={t['retained_branch']}`)"
        for t in plan.get("transformations", [])
    )

    test_status = (
        f"Executed (`{test_exec.get('command')}`, passed={test_exec.get('passed')})"
        if test_exec.get("executed")
        else f"Not auto-executed (`{test_exec.get('command')}`)"
    )

    return "\n".join(
        [
            "## FlagFree Feature Flag Code Cleanup",
            "",
            "### Flag & Target Identity",
            f"- **Flag Name**: `{flag['flag_name']}`",
            f"- **Feature ID**: `{flag['feature_id']}`",
            f"- **Organisation**: `{target['organisation'].get('name')}` (`id={target['organisation'].get('id')}`)",
            f"- **Project**: `{target['project']['name']}` (`id={target['project']['id']}`)",
            f"- **Environment**: `{target['environment']['name']}` (`id={target['environment']['id']}`)",
            f"- **Base Commit**: `{plan['base_commit']}`",
            f"- **Verified Environment State**: `enabled={flag['verified_state']['environment_flag_enabled']}` (matches project default, 0 overrides)",
            "",
            "### Approval & Verification Evidence",
            f"- **Transformation Approval Digest (SHA-256)**: `{digest}`",
            f"- **Independent Verification Outcome**: `{verify_report['outcome']}`",
            f"- **Unit Test Status**: {test_status}",
            f"- **Summary**: {summary['explanation']}",
            "",
            "### Modified Files",
            file_lines,
            "",
            "### AST Transformations",
            transform_lines or "- None",
            "",
            "### Safety Notes",
            "- This PR was **not** automatically merged and requires human review and merge.",
            "- The Flagsmith feature has **not** been archived yet.",
            "- Post-merge Flagsmith archival requires PR merge verification plus a separate explicit archival approval.",
            "",
        ]
    )


def publish_cleanup_pr(
    repo_root: str | Path,
    plan: Mapping[str, Any],
    apply_report: Mapping[str, Any],
    verify_report: Mapping[str, Any],
    *,
    expected_repo: str,
    approval_digest: str,
    base_branch: str = DEFAULT_BASE_BRANCH,
    branch_name: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Create a dedicated cleanup branch, commit approved files, push, and open a GitHub PR."""
    root = Path(repo_root)
    if not root.exists() or not root.is_dir():
        raise GitHubRepoError(f"Repository root does not exist: {root}")

    validated = validate_pre_publish_reports(
        plan, apply_report, verify_report, approval_digest=approval_digest
    )
    plan_digest = validated["plan_digest"]
    approved_hashes = validated["approved_hashes"]
    flag_name = validated["flag_name"]

    verify_gh_auth()
    origin_info = verify_repository_origin(root, expected_repo)
    repo_slug = origin_info["repo_slug"]

    wt_info = verify_working_tree_for_publish(
        root,
        expected_base_commit=plan["base_commit"],
        approved_hashes=approved_hashes,
    )

    target_branch = validate_cleanup_branch_name(
        branch_name or build_branch_name(flag_name, plan_digest),
        base_branch,
    )
    already_on_target_branch = wt_info["current_branch"] == target_branch

    if not already_on_target_branch:
        # Check if local branch already exists before creating it
        ref_check = _run_git(
            root,
            ["show-ref", "--verify", "--quiet", f"refs/heads/{target_branch}"],
            check=False,
        )
        if ref_check.returncode == 0:
            raise GitHubRepoError(
                f"Local branch {target_branch!r} already exists; refusing to overwrite."
            )

    # Check existing PRs for duplicate open PRs or closed-unmerged PRs
    existing_prs = find_existing_prs(
        repo_slug,
        branch_name=target_branch,
        flag_name=flag_name,
    )
    for pr in existing_prs:
        state = pr["normalized_state"]
        if state == "OPEN":
            raise DuplicatePRError(
                f"An open pull request already exists for flag {flag_name!r}: "
                f"#{pr['number']} ({pr['url']})."
            )
        if state == "CLOSED_UNMERGED":
            raise ClosedUnmergedPRError(
                f"A previous pull request for flag {flag_name!r} was closed without merging: "
                f"#{pr['number']} ({pr['url']}). Human review is required before creating another PR."
            )
        if state == "MERGED" and pr["head_branch"] == target_branch:
            raise DuplicatePRError(
                f"Branch {target_branch!r} already has a merged PR #{pr['number']} ({pr['url']})."
            )

    pr_title = build_pr_title(flag_name)
    pr_body = build_pr_body(plan, verify_report)
    try:
        guard._scan_for_secrets({"title": pr_title, "body": pr_body}, "pr_payload")
    except guard.PlanValidationError as exc:
        raise GitHubValidationError(str(exc)) from exc

    if dry_run:
        return {
            "status": "DRY_RUN",
            "repo": repo_slug,
            "base_branch": base_branch,
            "branch": target_branch,
            "approved_files": sorted(approved_hashes),
            "pr_title": pr_title,
            "pr_body": pr_body,
            "plan_digest": plan_digest,
        }

    # 1. Create dedicated cleanup branch if not already created by apply.py
    if not already_on_target_branch:
        _run_git(root, ["checkout", "-b", target_branch])

    # 2. Stage ONLY explicitly approved transformed source files (never `git add .`)
    approved_list = sorted(approved_hashes)
    _run_git(root, ["add", "--", *approved_list])

    # 3. Inspect staged diff and reject any unexpected staged file
    staged_names = [
        line.strip().replace("\\", "/")
        for line in _run_git(root, ["diff", "--cached", "--name-only"]).stdout.splitlines()
        if line.strip()
    ]
    for staged_path in staged_names:
        if _is_prohibited_path(staged_path) or staged_path not in approved_hashes:
            _run_git(root, ["reset", "HEAD", "--", *staged_names], check=False)
            raise GitStagingError(
                f"Unexpected or prohibited file staged: {staged_path!r}."
            )
    if set(staged_names) != set(approved_hashes):
        _run_git(root, ["reset", "HEAD"], check=False)
        raise GitStagingError(
            f"Staged file set {sorted(staged_names)} does not match approved files {approved_list}."
        )

    # 4. Commit with descriptive message
    commit_msg = (
        f"FlagFree: retire {flag_name} code references\n\n"
        f"Flagsmith-Feature-ID: {validated['feature_id']}\n"
        f"FlagFree-Approval-Digest: {plan_digest}\n"
        f"Base-Commit: {wt_info['head_commit']}\n"
    )
    _run_git(root, ["commit", "-m", commit_msg])
    commit_sha = _run_git(root, ["rev-parse", "HEAD"]).stdout.strip()

    # 5. Push branch (never force-push, never main/master)
    _run_git(root, ["push", "-u", "origin", target_branch])

    # 6. Create PR via gh (no auto-merge)
    create_res = _run_gh(
        [
            "pr",
            "create",
            "--repo",
            repo_slug,
            "--base",
            base_branch,
            "--head",
            target_branch,
            "--title",
            pr_title,
            "--body-file",
            "-",
        ],
        cwd=root,
        stdin_text=pr_body,
    )
    stdout_text = create_res.stdout.strip()
    url_match = _PR_URL_RE.search(stdout_text)
    pr_url = url_match.group(0) if url_match else stdout_text.splitlines()[-1].strip()
    pr_number: int | None = int(url_match.group(1)) if url_match else None

    if pr_number is None:
        viewed = inspect_pr_status(pr_url or target_branch, repo_slug)
        pr_number = viewed.get("number")
        pr_url = viewed.get("url") or pr_url

    return {
        "status": "PR_CREATED",
        "repo": repo_slug,
        "base_branch": base_branch,
        "branch": target_branch,
        "commit_sha": commit_sha,
        "pr_number": pr_number,
        "pr_url": pr_url,
        "pr_state": "OPEN",
        "merged": False,
        "plan_digest": plan_digest,
        "approved_files": approved_list,
    }


def _load_json(path: str | Path, label: str) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.is_file():
        raise GitHubValidationError(f"{label} file does not exist: {file_path}")
    try:
        parsed = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GitHubValidationError(f"Unable to load {label} {file_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GitHubValidationError(f"{label} must be a JSON object.")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for github.py."""
    parser = argparse.ArgumentParser(
        prog="github.py",
        description=(
            "FlagFree safe GitHub branch, commit, and PR automation "
            "(never auto-merges or archives flags)."
        ),
    )
    parser.add_argument("--plan", required=True, metavar="PATH", help="Transformation plan JSON path.")
    parser.add_argument("--apply-report", required=True, metavar="PATH", help="Application report JSON path.")
    parser.add_argument("--verify-report", required=True, metavar="PATH", help="Verification report JSON path.")
    parser.add_argument("--root", required=True, metavar="DIR", help="Git repository root.")
    parser.add_argument("--expected-repo", required=True, metavar="OWNER/REPO", help="Expected GitHub repo slug.")
    parser.add_argument("--approval", required=True, metavar="DIGEST", help="Explicit SHA-256 approval digest.")
    parser.add_argument("--base-branch", default=DEFAULT_BASE_BRANCH, metavar="BRANCH", help="Target PR base branch.")
    parser.add_argument("--branch-name", metavar="BRANCH", help="Optional dedicated cleanup branch name.")
    parser.add_argument("--dry-run", action="store_true", help="Run all validations without modifying Git/GitHub.")
    parser.add_argument("--output", metavar="PATH", help="Optional path to save the PR result JSON.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for safe GitHub PR creation."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        plan = _load_json(args.plan, "transformation plan")
        apply_report = _load_json(args.apply_report, "apply report")
        verify_report = _load_json(args.verify_report, "verify report")

        result = publish_cleanup_pr(
            args.root,
            plan,
            apply_report,
            verify_report,
            expected_repo=args.expected_repo,
            approval_digest=args.approval,
            base_branch=args.base_branch,
            branch_name=args.branch_name,
            dry_run=args.dry_run,
        )
        if args.output is not None:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
    except (GitHubWorkflowError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"FlagFree GitHub workflow complete (status={result['status']}, "
        f"branch={result['branch']}, pr_url={result.get('pr_url', 'dry-run')})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
