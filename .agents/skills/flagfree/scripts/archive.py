"""FlagFree post-merge Flagsmith archival executor and verifier.

Executes reversible project-level Flagsmith feature archival ONLY after all
13 pre-archive safety gates pass, then verifies the archived state and logs
every outcome to the tamper-evident audit trail (`audit.py`).

Safety Invariants:
- Uses ONLY ``flagsmith feature update <feature> --archive`` (Flagsmith CLI v2.0.0).
- NEVER uses ``flagsmith feature delete``.
- NEVER passes ``--yes`` or ``--no-input`` to bypass CLI confirmation.
- NEVER archives before the associated GitHub PR is confirmed ``MERGED``.
- NEVER reuses the source-transformation approval digest for archival.
- NEVER automatically unarchives if post-archive verification fails or reviews.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hmac
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit  # noqa: E402
import github  # noqa: E402
import guard  # noqa: E402
import inventory as inventory_mod  # noqa: E402
import scan  # noqa: E402

FEATURE_LIST_INCLUDE_ARCHIVED_ARGS: tuple[str, ...] = (
    "feature",
    "list",
    "--include-archived",
    "--json",
)
DEFAULT_TIMEOUT_SECONDS = 30.0


class ArchiveError(Exception):
    """Base exception for FlagFree archival workflow errors."""


class ArchivalPreconditionError(ArchiveError):
    """Raised when any of the 13 pre-archive safety checks fail."""


class ArchivalExecutionError(ArchiveError):
    """Raised when the Flagsmith CLI archival command fails."""


class ArchivalVerificationError(ArchiveError):
    """Raised when post-archive verification fails or cannot confirm archived state."""


def fetch_features_including_archived(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = inventory_mod.DEFAULT_EXECUTABLE,
) -> list[dict[str, Any]]:
    """Fetch project features including archived ones via read-only Flagsmith CLI."""
    payload = inventory_mod.run_flagsmith_command(
        FEATURE_LIST_INCLUDE_ARCHIVED_ARGS,
        timeout=timeout,
        executable=executable,
    )
    return inventory_mod._validate_record_list(
        payload,
        command_label="flagsmith feature list --include-archived --json",
        key_field="name",
    )


def execute_flagsmith_archive(
    flag_name: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = inventory_mod.DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Execute ONLY ``flagsmith feature update <flag_name> --archive`` (no --yes/--no-input)."""
    if not isinstance(flag_name, str) or not flag_name.strip():
        raise ArchivalPreconditionError("flag_name must be a non-empty string.")
    if any(ch.isspace() for ch in flag_name):
        raise ArchivalPreconditionError(f"Invalid flag_name {flag_name!r}.")

    cmd = [executable, "feature", "update", flag_name, "--archive"]

    # Defense-in-depth: forbid delete and confirmation bypass flags
    lowered = {part.lower() for part in cmd}
    if "delete" in lowered or "--yes" in lowered or "--no-input" in lowered:
        raise ArchivalPreconditionError(
            "Prohibited Flagsmith archival command flags detected."
        )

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
        raise ArchivalExecutionError(
            f"Flagsmith CLI executable {executable!r} was not found."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ArchivalExecutionError(
            f"Flagsmith archival command timed out after {timeout}s."
        ) from exc
    except OSError as exc:
        raise ArchivalExecutionError(
            f"Failed to execute Flagsmith archival command: {exc}"
        ) from exc

    if completed.returncode != 0:
        detail = audit.redact_string((completed.stderr or completed.stdout or "").strip())
        raise ArchivalExecutionError(
            f"Flagsmith archival command failed with exit code {completed.returncode}"
            + (f": {detail}" if detail else "")
        )

    return {
        "command": f"flagsmith feature update {flag_name} --archive",
        "returncode": completed.returncode,
    }


def _find_flag_and_action(
    plan: Mapping[str, Any],
    flag_name: str,
) -> tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]:
    """Locate flag entry, flagsmith_state evidence, and archive action in v1.1 plan."""
    flag_matches = [
        item for item in plan.get("flags", []) if item.get("flag_name") == flag_name
    ]
    if len(flag_matches) != 1:
        raise ArchivalPreconditionError(
            f"Flag {flag_name!r} was not uniquely found in plan['flags'] (count={len(flag_matches)})."
        )
    flag_entry = flag_matches[0]

    if flag_entry.get("classification") != "REMOVE":
        raise ArchivalPreconditionError(
            f"Flag {flag_name!r} has classification {flag_entry.get('classification')!r}; "
            "only 'REMOVE' is eligible for archival."
        )

    action_matches = [
        act for act in plan.get("actions", []) if act.get("flag_name") == flag_name
    ]
    if len(action_matches) != 1:
        raise ArchivalPreconditionError(
            f"Archive action for {flag_name!r} was not uniquely found in plan['actions']."
        )
    action_entry = action_matches[0]
    if action_entry.get("action_type") != "archive_flagsmith_feature":
        raise ArchivalPreconditionError(
            f"Unsupported action_type {action_entry.get('action_type')!r} for {flag_name!r}."
        )

    states = [
        ev
        for ev in flag_entry.get("evidence", [])
        if ev.get("type") == "flagsmith_state"
    ]
    if len(states) != 1:
        raise ArchivalPreconditionError(
            f"Flag {flag_name!r} is missing unique flagsmith_state evidence."
        )

    return flag_entry, states[0], action_entry


def verify_post_archive_state(
    *,
    flag_name: str,
    feature_id: int,
    expected_project_id: int,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = inventory_mod.DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Verify archived state via Flagsmith CLI (never auto-unarchives on discrepancy)."""
    try:
        active_features = inventory_mod.fetch_features(
            timeout=timeout, executable=executable
        )
        all_features = fetch_features_including_archived(
            timeout=timeout, executable=executable
        )
        live_target = inventory_mod.fetch_target_identity(
            timeout=timeout, executable=executable
        )
    except inventory_mod.InventoryError as exc:
        return {
            "outcome": "REVIEW",
            "reason": f"Unable to complete post-archive Flagsmith CLI verification: {exc}",
            "absent_from_active": None,
            "present_in_archived_list": None,
            "project_identity_unchanged": None,
        }

    active_match = any(
        f.get("id") == feature_id or f.get("name") == flag_name
        for f in active_features
    )
    archived_list_match = any(
        f.get("id") == feature_id and f.get("name") == flag_name
        for f in all_features
    )
    actual_project_id = live_target.get("project", {}).get("id")
    project_unchanged = actual_project_id == expected_project_id

    if not active_match and archived_list_match and project_unchanged:
        return {
            "outcome": "PASS",
            "reason": (
                f"Feature '{flag_name}' (id={feature_id}) is absent from active list, "
                "present in --include-archived list, and target project identity is unchanged."
            ),
            "absent_from_active": True,
            "present_in_archived_list": True,
            "project_identity_unchanged": True,
        }

    reasons: list[str] = []
    if active_match:
        reasons.append("feature still appears in active feature list")
    if not archived_list_match:
        reasons.append("feature is missing from --include-archived feature list")
    if not project_unchanged:
        reasons.append(
            f"target project changed ({actual_project_id!r} != {expected_project_id!r})"
        )

    return {
        "outcome": "FAIL",
        "reason": "Post-archive verification failed (no automatic unarchive performed): " + "; ".join(reasons),
        "absent_from_active": not active_match,
        "present_in_archived_list": archived_list_match,
        "project_identity_unchanged": project_unchanged,
    }


def archive_feature_after_merge(
    plan_path: str | Path,
    *,
    flag_name: str,
    archival_approval_digest: str,
    separate_archival_approved: bool,
    transformation_approval_digest: str,
    pr_ref: str | int,
    expected_repo: str,
    repo_root: str | Path,
    audit_log_path: str | Path = audit.DEFAULT_AUDIT_LOG_PATH,
    expected_branch: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = inventory_mod.DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Run all 13 pre-archive safety checks, archive via CLI, verify, and audit-log."""
    audit_kwargs: dict[str, Any] = {
        "plan_digest": None,
        "transformation_approval_digest": transformation_approval_digest,
        "archival_approval_digest": archival_approval_digest,
        "feature_name": flag_name,
        "cli_command": f"flagsmith feature update {flag_name} --archive",
    }

    def _fail(reason: str, exc_cls: type[ArchiveError] = ArchivalPreconditionError) -> None:
        audit.append_audit_event(
            audit_log_path,
            event_type="ARCHIVAL_PRECHECK_FAILED"
            if exc_cls is ArchivalPreconditionError
            else "ARCHIVAL_FAILED",
            result="REFUSED" if exc_cls is ArchivalPreconditionError else "FAILED",
            pre_archive_verification="FAIL" if exc_cls is ArchivalPreconditionError else "PASS",
            failure_reason=reason,
            **audit_kwargs,
        )
        raise exc_cls(reason)

    # 1. Valid archival plan schema v1.1
    try:
        plan = guard.load_plan(plan_path, validate_schema=True)
    except guard.GuardError as exc:
        _fail(f"Invalid archival plan schema: {exc}")

    plan_digest = guard.calculate_plan_digest(plan)
    audit_kwargs["plan_digest"] = plan_digest
    target = plan["target"]
    audit_kwargs["organisation_id"] = target["organisation"].get("id")
    audit_kwargs["project_id"] = target["project"]["id"]
    audit_kwargs["environment_id"] = target["environment"]["id"]

    # 2 & 3. Exact separate archival approval digest, distinct from transformation approval
    if separate_archival_approved is not True:
        _fail("Separate explicit archival approval is required before archival.")

    try:
        guard.validate_digest_format(transformation_approval_digest)
    except guard.DigestError as exc:
        _fail(f"Invalid transformation_approval_digest: {exc}")

    try:
        verified_archival_digest = guard.verify_approval(plan, archival_approval_digest)
    except guard.DigestError as exc:
        _fail(f"Archival approval digest check failed: {exc}")

    if hmac.compare_digest(
        verified_archival_digest.lower(),
        transformation_approval_digest.lower(),
    ):
        _fail(
            "Archival approval digest must be distinct from source-transformation approval digest."
        )

    # 5 & 7. Flag, feature_id, and classification eligibility
    try:
        _flag_entry, planned_state, action_entry = _find_flag_and_action(plan, flag_name)
    except ArchivalPreconditionError as exc:
        _fail(str(exc))

    feature_id = action_entry["feature_id"]
    audit_kwargs["feature_id"] = feature_id

    # 4. Current target organisation, project, and environment match plan
    try:
        live_target = inventory_mod.fetch_target_identity(
            timeout=timeout, executable=executable
        )
        guard.verify_target_identity(
            plan,
            expected_organisation_id=live_target["organisation"].get("id"),
            expected_project_id=live_target["project"]["id"],
            expected_environment_id=live_target["environment"]["id"],
        )
    except (inventory_mod.InventoryError, guard.GuardError) as exc:
        _fail(f"Target identity check failed: {exc}")

    # 6, 10, 13. Live feature present, not already archived, zero overrides, unchanged since planning
    try:
        active_features = inventory_mod.fetch_features(
            timeout=timeout, executable=executable
        )
        all_features = fetch_features_including_archived(
            timeout=timeout, executable=executable
        )
        env_flags = inventory_mod.fetch_environment_flags(
            timeout=timeout, executable=executable
        )
    except inventory_mod.InventoryError as exc:
        _fail(f"Flagsmith read-only state verification failed: {exc}")

    active_match = [f for f in active_features if f.get("name") == flag_name]
    all_match = [f for f in all_features if f.get("name") == flag_name]
    if not active_match and all_match:
        _fail(f"Feature {flag_name!r} is already archived in Flagsmith.")
    if len(active_match) != 1:
        _fail(
            f"Feature {flag_name!r} was not uniquely found in active Flagsmith features "
            f"(count={len(active_match)})."
        )

    live_feature = active_match[0]
    if live_feature.get("id") != feature_id:
        _fail(
            f"Feature ID mismatch for {flag_name!r}: plan specifies id={feature_id}, "
            f"Flagsmith reports id={live_feature.get('id')!r}."
        )

    env_match = [f for f in env_flags if f.get("feature") == flag_name]
    if len(env_match) != 1:
        _fail(
            f"Environment flag {flag_name!r} was not uniquely found in active environment "
            f"(count={len(env_match)})."
        )
    live_env = env_match[0]

    if live_env.get("segment_overrides") != 0 or live_env.get("identity_overrides") != 0:
        _fail(
            f"Nonzero overrides detected for {flag_name!r}: "
            f"segment_overrides={live_env.get('segment_overrides')}, "
            f"identity_overrides={live_env.get('identity_overrides')}."
        )

    if (
        live_feature.get("type") != "standard"
        or live_feature.get("enabled") != planned_state.get("project_feature_enabled")
        or live_env.get("enabled") != planned_state.get("environment_flag_enabled")
        or live_env.get("code_references") != planned_state.get("code_references")
    ):
        _fail(
            f"Feature {flag_name!r} has materially changed since planning; re-inventory and re-plan required."
        )

    # Project-wide environment coverage inspection (archival affects ALL project environments)
    try:
        coverage = inventory_mod.fetch_project_environment_coverage(
            live_target["project"]["id"],
            timeout=timeout,
            executable=executable,
        )
    except inventory_mod.InventoryError as exc:
        coverage = {
            "project_id": live_target["project"]["id"],
            "complete": False,
            "total_environments": 0,
            "inspected_environments": 0,
            "missing_environments": [{"name": "project_environments", "reason": str(exc)}],
            "environments": [],
        }

    coverage_issues: list[str] = []
    if not coverage.get("complete"):
        missing_names = [
            str(m.get("name") or m.get("id") or "unknown")
            for m in coverage.get("missing_environments", [])
        ]
        coverage_issues.append(
            "Incomplete project-wide environment coverage (cannot verify all environments before project-wide archival): "
            + (", ".join(missing_names) if missing_names else "no inspected environments")
        )
    for env_item in coverage.get("environments", []):
        if not env_item.get("inspected"):
            continue
        env_label = f"{env_item.get('name')} (id={env_item.get('id')})"
        flag_state = env_item.get("flags", {}).get(flag_name)
        if not isinstance(flag_state, Mapping):
            coverage_issues.append(
                f"Flag {flag_name!r} is missing from inspected environment {env_label}."
            )
            continue
        if flag_state.get("enabled") is True:
            coverage_issues.append(
                f"Flag {flag_name!r} is still enabled in environment {env_label}; project-wide archival refused."
            )
        if (flag_state.get("segment_overrides") or 0) > 0 or (
            flag_state.get("identity_overrides") or 0
        ) > 0:
            coverage_issues.append(
                f"Flag {flag_name!r} has active overrides in environment {env_label}."
            )
        if (flag_state.get("code_references") or 0) > 0:
            coverage_issues.append(
                f"Flagsmith reports code_references={flag_state.get('code_references')} in environment {env_label}."
            )

    if coverage_issues:
        review_reason = "; ".join(coverage_issues)
        review_summary = {
            "complete": bool(coverage.get("complete")),
            "total_environments": coverage.get("total_environments", 0),
            "inspected_environments": coverage.get("inspected_environments", 0),
            "missing_environments": coverage.get("missing_environments", []),
        }
        audit_event = audit.append_audit_event(
            audit_log_path,
            event_type="FLAGSMITH_ARCHIVAL_REVIEW_REQUIRED",
            result="REVIEW",
            pre_archive_verification="REVIEW",
            post_archive_verification="NOT_EXECUTED",
            failure_reason=review_reason,
            details={
                "scope": "project_wide",
                "environment_coverage": review_summary,
                "issues": coverage_issues,
            },
            **audit_kwargs,
        )
        return {
            "status": "REVIEW",
            "flag_name": flag_name,
            "feature_id": feature_id,
            "scope": "project_wide",
            "project_wide_impact_notice": action_entry.get("project_wide_impact_notice")
            or (
                f"Archival of {flag_name!r} is project-wide across all environments in "
                f"project '{live_target['project']['name']}' (id={live_target['project']['id']})."
            ),
            "pre_archive_verification": "REVIEW",
            "reason": review_reason,
            "action_required": (
                "Ensure every environment in the target project is accessible, has "
                f"flag {flag_name!r} disabled with 0 overrides and 0 code_references, "
                "and re-verify before attempting project-wide archival."
            ),
            "environment_coverage": review_summary,
            "post_archive_verification": {
                "outcome": "REVIEW",
                "reason": review_reason,
                "archived_executed": False,
            },
            "audit_event_hash": audit_event["event_hash"],
            "audit_sequence": audit_event["sequence"],
        }

    # 8 & 9. Re-scan repository: zero static references and zero unresolved dynamic references
    try:
        scan_result = scan.scan_directory(repo_root)
    except scan.ScanError as exc:
        _fail(f"Source scan failed during pre-archive check: {exc}")

    remaining_static = [
        r for r in scan_result["references"] if r.get("flag_name") == flag_name
    ]
    if remaining_static:
        _fail(
            f"Found {len(remaining_static)} remaining static source reference(s) to {flag_name!r}."
        )
    unresolved_dynamic = [
        d for d in scan_result["dynamic_references"] if d.get("flag_name") in (None, flag_name)
    ]
    if unresolved_dynamic:
        _fail(
            f"Found {len(unresolved_dynamic)} unresolved dynamic source reference(s) that could affect {flag_name!r}."
        )

    # 11 & 12. Associated GitHub PR must be MERGED, matching repo, branch, and digest
    try:
        pr_status = github.inspect_pr_status(pr_ref, expected_repo, timeout=timeout)
    except github.GitHubWorkflowError as exc:
        _fail(f"Unable to inspect GitHub PR {pr_ref!r} in {expected_repo!r}: {exc}")

    audit_kwargs["pr_number"] = pr_status.get("number")
    audit_kwargs["pr_url"] = pr_status.get("url")
    audit_kwargs["pr_merge_status"] = pr_status.get("normalized_state")

    pr_url = str(pr_status.get("url") or "")
    expected_url_prefix = f"https://github.com/{expected_repo.lower()}/pull/"
    if not pr_url.lower().startswith(expected_url_prefix):
        _fail(
            f"PR repository mismatch: PR URL {pr_url!r} does not belong to {expected_repo!r}."
        )

    expected_branch_name = expected_branch or github.build_branch_name(
        flag_name, transformation_approval_digest
    )
    if pr_status.get("head_branch") != expected_branch_name:
        _fail(
            f"PR branch mismatch: expected {expected_branch_name!r}, "
            f"found {pr_status.get('head_branch')!r}."
        )

    pr_body = str(pr_status.get("body") or "")
    if pr_body and transformation_approval_digest.lower() not in pr_body.lower():
        _fail(
            "PR body does not reference the expected transformation approval digest."
        )

    if pr_status.get("normalized_state") != "MERGED" or pr_status.get("merged") is not True:
        _fail(
            f"Refusing archival: GitHub PR #{pr_status.get('number')} is not merged "
            f"(state={pr_status.get('normalized_state')})."
        )

    # Execute Flagsmith archival CLI
    try:
        exec_res = execute_flagsmith_archive(
            flag_name, timeout=timeout, executable=executable
        )
    except ArchivalExecutionError as exc:
        _fail(str(exc), exc_cls=ArchivalExecutionError)

    # Part 3: Post-archive verification (never auto-unarchives on discrepancy)
    post_verify = verify_post_archive_state(
        flag_name=flag_name,
        feature_id=feature_id,
        expected_project_id=target["project"]["id"],
        timeout=timeout,
        executable=executable,
    )

    event_result = "SUCCESS" if post_verify["outcome"] == "PASS" else post_verify["outcome"]
    audit_event = audit.append_audit_event(
        audit_log_path,
        event_type="FLAGSMITH_FEATURE_ARCHIVED"
        if post_verify["outcome"] == "PASS"
        else "ARCHIVAL_POST_VERIFICATION_DISCREPANCY",
        result=event_result,
        pre_archive_verification="PASS",
        post_archive_verification=post_verify["outcome"],
        failure_reason=None if post_verify["outcome"] == "PASS" else post_verify["reason"],
        details={
            "absent_from_active": post_verify["absent_from_active"],
            "present_in_archived_list": post_verify["present_in_archived_list"],
            "project_identity_unchanged": post_verify["project_identity_unchanged"],
        },
        **audit_kwargs,
    )

    return {
        "status": "ARCHIVED" if post_verify["outcome"] == "PASS" else post_verify["outcome"],
        "flag_name": flag_name,
        "feature_id": feature_id,
        "scope": "project_wide",
        "project_wide_impact_notice": action_entry.get("project_wide_impact_notice")
        or (
            f"Archived feature {flag_name!r} across all environments in project "
            f"'{target['project']['name']}' (id={target['project']['id']})."
        ),
        "command": exec_res["command"],
        "pre_archive_verification": "PASS",
        "environment_coverage": {
            "complete": bool(coverage.get("complete")),
            "total_environments": coverage.get("total_environments", 0),
            "inspected_environments": coverage.get("inspected_environments", 0),
            "missing_environments": coverage.get("missing_environments", []),
        },
        "post_archive_verification": post_verify,
        "pr": {
            "number": pr_status.get("number"),
            "url": pr_status.get("url"),
            "normalized_state": pr_status.get("normalized_state"),
        },
        "audit_event_hash": audit_event["event_hash"],
        "audit_sequence": audit_event["sequence"],
    }


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for archive.py."""
    parser = argparse.ArgumentParser(
        prog="archive.py",
        description=(
            "FlagFree post-merge Flagsmith feature archiver "
            "(uses `flagsmith feature update <feature> --archive` only)."
        ),
    )
    parser.add_argument("--plan", required=True, metavar="PATH", help="Canonical v1.1 archival plan JSON.")
    parser.add_argument("--flag", required=True, metavar="FLAG_NAME", help="Target feature flag name.")
    parser.add_argument("--archival-approval", required=True, metavar="DIGEST", help="Separate archival plan SHA-256 digest.")
    parser.add_argument(
        "--confirm-separate-archival",
        action="store_true",
        help="Explicitly confirm separate post-merge archival approval.",
    )
    parser.add_argument("--transformation-approval", required=True, metavar="DIGEST", help="Source transformation plan SHA-256 digest.")
    parser.add_argument("--pr", required=True, metavar="REF", help="GitHub PR number, URL, or branch.")
    parser.add_argument("--expected-repo", required=True, metavar="OWNER/REPO", help="Expected GitHub repository.")
    parser.add_argument("--root", required=True, metavar="DIR", help="Repository root for residual reference scan.")
    parser.add_argument("--branch-name", metavar="BRANCH", help="Expected PR head branch name.")
    parser.add_argument(
        "--audit-log",
        default=str(audit.DEFAULT_AUDIT_LOG_PATH),
        metavar="PATH",
        help="Path to append-only JSONL audit log.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for post-merge Flagsmith archival."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = archive_feature_after_merge(
            args.plan,
            flag_name=args.flag,
            archival_approval_digest=args.archival_approval,
            separate_archival_approved=args.confirm_separate_archival,
            transformation_approval_digest=args.transformation_approval,
            pr_ref=args.pr,
            expected_repo=args.expected_repo,
            repo_root=args.root,
            audit_log_path=args.audit_log,
            expected_branch=args.branch_name,
        )
    except ArchiveError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    post_outcome = result["post_archive_verification"]["outcome"]
    print(
        f"FlagFree archival complete (flag={result['flag_name']}, "
        f"post_verify={post_outcome}, audit_seq={result['audit_sequence']})"
    )
    if post_outcome == "PASS":
        return 0
    if post_outcome == "REVIEW":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
