"""FlagFree integrated workflow orchestrator.

Coordinates the FlagFree modules across the 14-stage safe retirement lifecycle:

  1. Inventory (`inventory.py`) including project-wide environment coverage
  2. Source scan (`scan.py`)
  3. Classification (`classify.py`)
  4. Archival plan generation (`plan.py`, project-wide scoped)
  5. AST transformation proposal (`transform.py`)
  6. Human approval checkpoint for source transformation (stops; never auto-approves)
  7. Dedicated branch creation + approval-gated application (`apply.py`)
  8. Independent verification (`verify.py`; stops on FAIL/REVIEW)
  9. GitHub selective commit & PR creation (`github.py`)
 10. PR merge gate (stops until PR is MERGED; never auto-merges)
 11. Separate post-merge archival approval checkpoint (never reuses transform approval)
 12. Flagsmith project-wide archival (`archive.py`: `flagsmith feature update <flag> --archive`)
 13. Post-archive verification (`archive.py`: PASS/FAIL/REVIEW)
 14. Tamper-evident JSONL audit chain + checkpoint (`audit.py`)

Never prints credentials or bypasses approval checkpoints.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import hmac
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import apply as apply_mod  # noqa: E402
import archive as archive_mod  # noqa: E402
import audit  # noqa: E402
import classify  # noqa: E402
import github  # noqa: E402
import guard  # noqa: E402
import inventory as inventory_mod  # noqa: E402
import plan as plan_mod  # noqa: E402
import scan  # noqa: E402
import transform  # noqa: E402
import verify as verify_mod  # noqa: E402


class OrchestratorError(Exception):
    """Raised when workflow inputs or stage preconditions fail."""


def _save_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _get_git_head(repo_root: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        shell=False,
        timeout=15.0,
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise OrchestratorError(
            f"Unable to resolve Git HEAD in {repo_root}: {res.stderr.strip()}"
        )
    return res.stdout.strip()


def _state_paths(state_dir: Path) -> dict[str, Path]:
    return {
        "inventory": state_dir / "inventory.json",
        "scan": state_dir / "scan-report.json",
        "classification": state_dir / "classification-report.json",
        "archival_plan": state_dir / "archival-plan.json",
        "transform_plan": state_dir / "transform-plan.json",
        "apply": state_dir / "apply-report.json",
        "verify": state_dir / "verify-report.json",
        "pr": state_dir / "pr-result.json",
        "archive": state_dir / "archive-result.json",
        "audit_log": state_dir / "flagfree-audit.jsonl",
        "checkpoint": state_dir / "flagfree-audit.checkpoint.json",
    }


def _project_wide_notice(flag_name: str, target: dict[str, Any]) -> str:
    proj = target["project"]
    env = target["environment"]
    return (
        f"PROJECT-WIDE ARCHIVAL IMPACT: Archiving '{flag_name}' affects EVERY environment "
        f"in project '{proj['name']}' (id={proj['id']}), not only active environment "
        f"'{env['name']}' (id={env['id']})."
    )


def prepare_workflow(
    *,
    repo_root: str | Path,
    flag_name: str,
    state_dir: str | Path,
    base_commit: str | None = None,
    retirement_intents: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Run stages 1-5 (discovery, classify, plans) and pause at human approval checkpoint."""
    root = Path(repo_root)
    state = Path(state_dir)
    paths = _state_paths(state)
    commit = base_commit or _get_git_head(root)

    # 1. Inventory (includes project-wide environment coverage when available)
    inv = inventory_mod.collect_inventory()
    inventory_mod.save_inventory(inv, paths["inventory"])

    # 2. Source scan
    scan_report = scan.build_scan_report(root)
    scan.save_report(scan_report, paths["scan"])

    # 3. Classification
    cls_report = classify.classify_inventory(
        inv, scan_report, retirement_intents=list(retirement_intents or [])
    )
    classify.save_classification_report(cls_report, paths["classification"])
    cls_by_name = {
        c["flag_name"]: c for c in cls_report.get("classifications", [])
    }
    flag_cls = cls_by_name.get(flag_name)

    # 4. Archival plan (v1.1)
    archival_plan = plan_mod.build_cleanup_plan(cls_report, commit)
    plan_mod.save_plan(archival_plan, paths["archival_plan"])
    archival_digest = plan_mod.calculate_plan_digest(archival_plan)

    # 5. AST transformation proposal (always attempted; safely refused on ambiguity)
    transform_digest: str | None = None
    transform_status = "NOT_GENERATED"
    refusal_reason: str | None = None
    try:
        transform_plan = transform.plan_directory_transformation(
            inv,
            flag_name,
            root,
            commit,
            scan_report=scan_report,
            classification_report=cls_report,
        )
        transform.save_transformation_plan(transform_plan, paths["transform_plan"])
        transform_digest = transform_plan["approval"]["plan_digest"]
        transform_status = transform_plan["summary"]["status"]
    except transform.TransformRefusalError as exc:
        transform_status = "REFUSED"
        refusal_reason = str(exc)

    target = inv["target"]
    feat_matches = [f for f in inv.get("features", []) if f.get("name") == flag_name]
    feature_id = (
        feat_matches[0]["project_feature"].get("id") if feat_matches else None
    )

    audit.append_audit_event(
        paths["audit_log"],
        checkpoint_path=paths["checkpoint"],
        event_type="WORKFLOW_PREPARED",
        result="SUCCESS" if transform_status != "REFUSED" else "REVIEW",
        plan_digest=archival_digest,
        transformation_approval_digest=transform_digest,
        organisation_id=target["organisation"].get("id"),
        project_id=target["project"]["id"],
        environment_id=target["environment"].get("id"),
        feature_id=feature_id,
        feature_name=flag_name,
        failure_reason=refusal_reason,
        details={
            "classification_summary": cls_report["summary"],
            "archival_status": archival_plan["summary"]["status"],
            "transform_status": transform_status,
        },
    )

    flag_class_label = flag_cls["classification"] if flag_cls else "UNKNOWN"
    if transform_status == "READY_FOR_APPROVAL":
        next_stage = "AWAITING_TRANSFORMATION_APPROVAL"
    elif transform_status == "REFUSED":
        next_stage = (
            f"STOPPED_{flag_class_label}"
            if flag_class_label in ("REVIEW", "KEEP", "UNKNOWN")
            else "STOPPED_TRANSFORM_REFUSED"
        )
    elif flag_class_label == "REMOVE" and transform_status == "NO_CHANGES":
        next_stage = "NO_CODE_TRANSFORM_NEEDED_AWAITING_PR_REF"
    else:
        next_stage = f"STOPPED_{flag_class_label}"

    result: dict[str, Any] = {
        "status": next_stage,
        "flag_name": flag_name,
        "flag_classification": flag_class_label,
        "base_commit": commit,
        "target": target,
        "classification_summary": cls_report["summary"],
        "archival_plan_digest": archival_digest,
        "transform_plan_digest": transform_digest,
        "project_wide_impact_notice": _project_wide_notice(flag_name, target),
        "state_dir": str(state),
    }
    if refusal_reason is not None:
        result["refusal_reason"] = refusal_reason
    if "environment_coverage" in inv:
        cov = inv["environment_coverage"]
        result["environment_coverage"] = {
            "complete": bool(cov.get("complete")),
            "total_environments": cov.get("total_environments", 0),
            "inspected_environments": cov.get("inspected_environments", 0),
            "missing_environments": cov.get("missing_environments", []),
        }
    return result


def resume_workflow(
    *,
    state_dir: str | Path,
    repo_root: str | Path,
    expected_repo: str,
    flag_name: str | None = None,
    transformation_approval: str | None = None,
    pr_ref: str | int | None = None,
    archival_approval: str | None = None,
    confirm_separate_archival: bool = False,
    base_branch: str = github.DEFAULT_BASE_BRANCH,
    run_tests: bool = False,
) -> dict[str, Any]:
    """Resume a FlagFree workflow from saved plans, enforcing every approval & merge gate."""
    root = Path(repo_root)
    state = Path(state_dir)
    paths = _state_paths(state)

    if not paths["inventory"].is_file():
        raise OrchestratorError(f"Missing inventory.json in state_dir {state}; run prepare first.")
    inv = _load_json(paths["inventory"])
    target = inv["target"]
    proj_id = target["project"]["id"]
    env_id = target["environment"]["id"]
    org_id = target["organisation"].get("id")

    has_transform_plan = paths["transform_plan"].is_file()
    transform_plan = _load_json(paths["transform_plan"]) if has_transform_plan else None
    resolved_flag = flag_name or (
        transform_plan["flag"]["flag_name"] if transform_plan else None
    )
    if not resolved_flag:
        raise OrchestratorError("Unable to determine target flag_name; pass --flag.")

    transform_digest = (
        transform_plan["approval"]["plan_digest"] if transform_plan else transformation_approval
    )

    # Stages 6-9: Branch + Apply -> Verify -> GitHub PR
    if (
        transform_plan is not None
        and transform_plan.get("file_diffs")
        and not paths["pr"].is_file()
        and pr_ref is None
    ):
        if not paths["apply"].is_file():
            if not transformation_approval:
                return {
                    "status": "AWAITING_TRANSFORMATION_APPROVAL",
                    "flag_name": resolved_flag,
                    "transform_plan_digest": transform_digest,
                    "note": (
                        "Approving this digest authorizes ONLY source-code transformation "
                        "and PR creation on a dedicated cleanup branch—NOT Flagsmith archival."
                    ),
                    "next_step": (
                        f"Review {paths['transform_plan']} and re-run resume with "
                        f"--transformation-approval {transform_digest}"
                    ),
                }
            apply_report = apply_mod.apply_transformation_plan(
                paths["transform_plan"],
                root,
                approval_digest=transformation_approval,
                expected_project_id=proj_id,
                expected_environment_id=env_id,
            )
            _save_json(paths["apply"], apply_report)
            audit.append_audit_event(
                paths["audit_log"],
                checkpoint_path=paths["checkpoint"],
                event_type="TRANSFORMATIONS_APPLIED",
                result="SUCCESS",
                transformation_approval_digest=apply_report["plan_digest"],
                organisation_id=org_id,
                project_id=proj_id,
                environment_id=env_id,
                feature_id=transform_plan["flag"]["feature_id"],
                feature_name=resolved_flag,
                details={"branch": apply_report.get("branch")},
            )
        else:
            apply_report = _load_json(paths["apply"])

        if not paths["verify"].is_file():
            verify_report = verify_mod.verify_transformation(
                paths["transform_plan"],
                root,
                expected_project_id=proj_id,
                expected_environment_id=env_id,
                run_tests=run_tests,
            )
            _save_json(paths["verify"], verify_report)
            audit.append_audit_event(
                paths["audit_log"],
                checkpoint_path=paths["checkpoint"],
                event_type="TRANSFORMATIONS_VERIFIED",
                result=verify_report["outcome"],
                transformation_approval_digest=verify_report["plan_digest"],
                organisation_id=org_id,
                project_id=proj_id,
                environment_id=env_id,
                feature_id=transform_plan["flag"]["feature_id"],
                feature_name=resolved_flag,
                failure_reason="; ".join(verify_report.get("failures", [])) or None,
            )
        else:
            verify_report = _load_json(paths["verify"])

        if verify_report["outcome"] != "PASS":
            return {
                "status": f"STOPPED_VERIFICATION_{verify_report['outcome']}",
                "flag_name": resolved_flag,
                "verify_outcome": verify_report["outcome"],
                "failures": verify_report.get("failures", []),
                "review_reasons": verify_report.get("review_reasons", []),
            }

        if not transformation_approval:
            transformation_approval = apply_report["plan_digest"]

        pr_res = github.publish_cleanup_pr(
            root,
            transform_plan,
            apply_report,
            verify_report,
            expected_repo=expected_repo,
            approval_digest=transformation_approval,
            base_branch=base_branch,
            branch_name=apply_report.get("branch"),
        )
        _save_json(paths["pr"], pr_res)
        audit.append_audit_event(
            paths["audit_log"],
            checkpoint_path=paths["checkpoint"],
            event_type="GITHUB_PR_CREATED",
            result="SUCCESS",
            transformation_approval_digest=pr_res["plan_digest"],
            organisation_id=org_id,
            project_id=proj_id,
            environment_id=env_id,
            feature_id=transform_plan["flag"]["feature_id"],
            feature_name=resolved_flag,
            pr_number=pr_res.get("pr_number"),
            pr_url=pr_res.get("pr_url"),
            pr_merge_status="OPEN",
        )
        return {
            "status": "AWAITING_PR_MERGE",
            "flag_name": resolved_flag,
            "pr_number": pr_res.get("pr_number"),
            "pr_url": pr_res.get("pr_url"),
            "branch": pr_res.get("branch"),
            "next_step": (
                f"Review and merge PR {pr_res.get('pr_url')}, then re-run resume."
            ),
        }

    # Stage 10: Confirm PR merge
    active_pr_ref = pr_ref
    expected_branch: str | None = None
    if paths["pr"].is_file():
        pr_saved = _load_json(paths["pr"])
        if active_pr_ref is None:
            active_pr_ref = pr_saved.get("pr_number") or pr_saved.get("pr_url")
        expected_branch = pr_saved.get("branch")

    if active_pr_ref is None:
        raise OrchestratorError("PR reference is required for post-merge archival stage.")

    pr_status = github.inspect_pr_status(active_pr_ref, expected_repo)
    if pr_status["normalized_state"] != "MERGED":
        return {
            "status": "AWAITING_PR_MERGE",
            "flag_name": resolved_flag,
            "pr_number": pr_status.get("number"),
            "pr_url": pr_status.get("url"),
            "pr_state": pr_status["normalized_state"],
            "next_step": f"Merge PR #{pr_status.get('number')} before archival.",
        }

    # Ensure archival plan reflects post-cleanup state and full project-wide coverage
    if not paths["archival_plan"].is_file():
        raise OrchestratorError(f"Missing archival-plan.json in {state}.")
    archival_plan = guard.load_plan(paths["archival_plan"])
    has_action = any(a.get("flag_name") == resolved_flag for a in archival_plan.get("actions", []))
    if not has_action:
        fresh_inv = inventory_mod.collect_inventory()
        inventory_mod.save_inventory(fresh_inv, paths["inventory"])
        fresh_scan = scan.build_scan_report(root)
        scan.save_report(fresh_scan, paths["scan"])
        fresh_cls = classify.classify_inventory(
            fresh_inv, fresh_scan, retirement_intents=[resolved_flag]
        )
        classify.save_classification_report(fresh_cls, paths["classification"])
        archival_plan = plan_mod.build_cleanup_plan(fresh_cls, _get_git_head(root))
        plan_mod.save_plan(archival_plan, paths["archival_plan"])
        has_action = any(a.get("flag_name") == resolved_flag for a in archival_plan.get("actions", []))
        if not has_action:
            cls_match = next(
                (c for c in fresh_cls.get("classifications", []) if c.get("flag_name") == resolved_flag),
                None,
            )
            return {
                "status": "ARCHIVAL_REVIEW_REQUIRED",
                "flag_name": resolved_flag,
                "classification": cls_match.get("classification") if cls_match else "UNKNOWN",
                "reasons": cls_match.get("reasons", []) if cls_match else [],
                "scope": "project_wide",
                "project_wide_impact_notice": _project_wide_notice(resolved_flag, target),
            }

    archival_digest = guard.calculate_plan_digest(archival_plan)

    # Stage 11: Separate archival approval gate
    if not archival_approval or not confirm_separate_archival:
        return {
            "status": "AWAITING_ARCHIVAL_APPROVAL",
            "flag_name": resolved_flag,
            "scope": "project_wide",
            "project_wide_impact_notice": _project_wide_notice(resolved_flag, target),
            "pr_number": pr_status.get("number"),
            "pr_url": pr_status.get("url"),
            "pr_state": "MERGED",
            "archival_plan_digest": archival_digest,
            "next_step": (
                f"Review {paths['archival_plan']} (PROJECT-WIDE across all environments) and "
                f"re-run resume with --archival-approval {archival_digest} --confirm-separate-archival"
            ),
        }

    if not transform_digest:
        raise OrchestratorError(
            "transformation_approval_digest is required to prove separate archival approval."
        )
    if hmac.compare_digest(archival_approval.lower(), transform_digest.lower()):
        raise OrchestratorError(
            "Archival approval digest must be distinct from transformation approval digest."
        )

    # Stages 12-14: Archive + post-archive verify + audit
    archive_res = archive_mod.archive_feature_after_merge(
        paths["archival_plan"],
        flag_name=resolved_flag,
        archival_approval_digest=archival_approval,
        separate_archival_approved=confirm_separate_archival,
        transformation_approval_digest=transform_digest,
        pr_ref=active_pr_ref,
        expected_repo=expected_repo,
        repo_root=root,
        audit_log_path=paths["audit_log"],
        expected_branch=expected_branch,
    )
    audit.save_audit_checkpoint(paths["audit_log"], paths["checkpoint"])
    _save_json(paths["archive"], archive_res)

    if archive_res.get("status") == "REVIEW":
        return {
            "status": "ARCHIVAL_REVIEW_REQUIRED",
            "flag_name": resolved_flag,
            "archive_result": archive_res,
            "audit_chain": audit.verify_audit_chain(
                paths["audit_log"], checkpoint_path=paths["checkpoint"]
            ),
        }

    return {
        "status": "COMPLETED"
        if archive_res["post_archive_verification"]["outcome"] == "PASS"
        else f"POST_ARCHIVE_{archive_res['post_archive_verification']['outcome']}",
        "flag_name": resolved_flag,
        "archive_result": archive_res,
        "audit_chain": audit.verify_audit_chain(
            paths["audit_log"], checkpoint_path=paths["checkpoint"]
        ),
    }


def workflow_status(*, state_dir: str | Path) -> dict[str, Any]:
    """Inspect current saved artifacts and audit integrity without mutating state."""
    state = Path(state_dir)
    paths = _state_paths(state)
    present = {name: p.is_file() for name, p in paths.items()}
    audit_status = None
    if paths["audit_log"].is_file():
        cp = paths["checkpoint"] if paths["checkpoint"].is_file() else None
        audit_status = audit.verify_audit_chain(paths["audit_log"], checkpoint_path=cp)
    return {
        "state_dir": str(state),
        "artifacts": present,
        "audit_chain": audit_status,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flagfree.py",
        description="FlagFree integrated safe feature-flag retirement orchestrator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare", help="Run discovery, classification, and plan generation (stops for approval).")
    p_prep.add_argument("--root", required=True, metavar="DIR")
    p_prep.add_argument("--flag", required=True, metavar="FLAG_NAME")
    p_prep.add_argument("--state-dir", required=True, metavar="DIR")
    p_prep.add_argument("--base-commit", metavar="COMMIT")
    p_prep.add_argument("--retire", action="append", default=[], metavar="FLAG_NAME")

    p_res = sub.add_parser("resume", help="Resume workflow through branch/apply/verify/PR/post-merge archival.")
    p_res.add_argument("--state-dir", required=True, metavar="DIR")
    p_res.add_argument("--root", required=True, metavar="DIR")
    p_res.add_argument("--expected-repo", required=True, metavar="OWNER/REPO")
    p_res.add_argument("--flag", metavar="FLAG_NAME")
    p_res.add_argument("--transformation-approval", metavar="DIGEST")
    p_res.add_argument("--pr-ref", metavar="REF")
    p_res.add_argument("--archival-approval", metavar="DIGEST")
    p_res.add_argument("--confirm-separate-archival", action="store_true")
    p_res.add_argument("--base-branch", default=github.DEFAULT_BASE_BRANCH)
    p_res.add_argument("--run-tests", action="store_true")

    p_stat = sub.add_parser("status", help="Inspect workflow artifacts and verify audit chain.")
    p_stat.add_argument("--state-dir", required=True, metavar="DIR")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "prepare":
            out = prepare_workflow(
                repo_root=args.root,
                flag_name=args.flag,
                state_dir=args.state_dir,
                base_commit=args.base_commit,
                retirement_intents=args.retire,
            )
        elif args.command == "resume":
            out = resume_workflow(
                state_dir=args.state_dir,
                repo_root=args.root,
                expected_repo=args.expected_repo,
                flag_name=args.flag,
                transformation_approval=args.transformation_approval,
                pr_ref=args.pr_ref,
                archival_approval=args.archival_approval,
                confirm_separate_archival=args.confirm_separate_archival,
                base_branch=args.base_branch,
                run_tests=args.run_tests,
            )
        else:
            out = workflow_status(state_dir=args.state_dir)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
