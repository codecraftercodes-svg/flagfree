"""FlagFree independent post-application verification engine.

Verifies applied source-code transformations against an approved
``code_transformation`` plan without trusting the applier blindly:
- Confirms Git HEAD remains equal to ``plan['base_commit']``.
- Confirms only approved target files were modified in the working tree.
- Verifies actual post-apply file SHA-256 hashes match ``expected_output_sha256``.
- Re-parses modified files using the pinned ``recast`` + ``@babel/parser`` engine.
- Scans modified files with ``scan.py`` to verify zero remaining static
  references to the retired flag and report any dynamic/unsupported references.
- Inspects Git diff scope for unrelated modifications.
- Optionally runs ONLY the hardcoded, trusted Python unittest command (never
  arbitrary commands from a plan).

Produces a structured verification report with outcome ``PASS``, ``FAIL``, or ``REVIEW``.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hashlib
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
import guard  # noqa: E402
import scan  # noqa: E402
import transform  # noqa: E402

OUTCOME_PASS = "PASS"
OUTCOME_FAIL = "FAIL"
OUTCOME_REVIEW = "REVIEW"

DEFAULT_TIMEOUT_SECONDS = 60.0


class VerifyError(Exception):
    """Base exception for FlagFree verification runner errors."""


def _run_git_cmd(repo_root: Path, args: Sequence[str]) -> tuple[int, str, str]:
    cmd = ["git", "-C", str(repo_root), *args]
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError(f"Git command {' '.join(cmd)!r} failed: {exc}") from exc
    return completed.returncode, completed.stdout, completed.stderr


def _parse_porcelain_paths(status_stdout: str) -> list[str]:
    """Extract relative paths from `git status --porcelain` output."""
    paths: list[str] = []
    for line in status_stdout.splitlines():
        if not line.strip():
            continue
        raw_path = line[3:]
        if " -> " in raw_path:
            raw_path = raw_path.split(" -> ", 1)[1]
        clean = raw_path.strip().strip('"').replace("\\", "/")
        if clean:
            paths.append(clean)
    return sorted(set(paths))


def run_trusted_python_tests(
    repo_root: Path,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Execute ONLY the hardcoded trusted Python unittest command (never plan commands)."""
    tests_dir = repo_root / "tests"
    cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    if not tests_dir.is_dir():
        return {
            "executed": False,
            "passed": None,
            "command": " ".join(cmd),
            "note": "No 'tests/' directory in target repository; run project test suite manually.",
        }

    try:
        completed = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "executed": True,
            "passed": False,
            "command": " ".join(cmd),
            "error": str(exc),
        }

    return {
        "executed": True,
        "passed": completed.returncode == 0,
        "returncode": completed.returncode,
        "command": " ".join(cmd),
    }


def verify_transformation(
    plan_path: str | Path,
    repo_root: str | Path,
    *,
    expected_project_id: int | None = None,
    expected_environment_id: int | None = None,
    run_tests: bool = False,
) -> dict[str, Any]:
    """Independently verify applied transformations and return PASS/FAIL/REVIEW report."""
    root_path = Path(repo_root)
    if not root_path.exists() or not root_path.is_dir():
        raise VerifyError(f"Repository root does not exist: {root_path}")

    try:
        plan = apply_mod.load_and_validate_plan(plan_path)
    except apply_mod.ApplyError as exc:
        raise VerifyError(str(exc)) from exc

    failures: list[str] = []
    review_reasons: list[str] = []

    if expected_project_id is not None or expected_environment_id is not None:
        try:
            guard.verify_target_identity(
                plan,
                expected_project_id=expected_project_id,
                expected_environment_id=expected_environment_id,
            )
        except guard.GuardError as exc:
            failures.append(f"Target identity mismatch: {exc}")

    # 1. Verify HEAD == base_commit
    rc_head, head_out, head_err = _run_git_cmd(root_path, ["rev-parse", "HEAD"])
    base_commit_verified = False
    actual_head = head_out.strip()
    if rc_head != 0:
        failures.append(f"Unable to read Git HEAD: {head_err.strip()}")
    else:
        try:
            guard.verify_base_commit(plan, actual_head)
            base_commit_verified = True
        except guard.GuardError as exc:
            failures.append(str(exc))

    # 2. Verify only approved files changed in Git working tree
    approved_files = {entry["file"] for entry in plan["file_diffs"]}
    rc_status, status_out, status_err = _run_git_cmd(
        root_path, ["status", "--porcelain"]
    )
    changed_paths: list[str] = []
    unrelated_changes: list[str] = []
    if rc_status != 0:
        failures.append(f"Unable to inspect Git status: {status_err.strip()}")
    else:
        changed_paths = _parse_porcelain_paths(status_out)
        unrelated_changes = [p for p in changed_paths if p not in approved_files]
        if unrelated_changes:
            failures.append(
                "Unrelated file modification(s) detected outside approved plan: "
                + ", ".join(unrelated_changes)
            )
        missing_changes = [p for p in sorted(approved_files) if p not in changed_paths]
        if missing_changes:
            failures.append(
                "Expected transformed file(s) show no Git working tree modification: "
                + ", ".join(missing_changes)
            )

    # 3. Verify each approved file: hash, AST parse, static/dynamic scan, diff scope
    flag_name = plan["flag"]["flag_name"]
    retained_branch = plan["flag"]["verified_state"]["retained_branch"]
    file_checks: list[dict[str, Any]] = []
    dynamic_warnings: list[dict[str, Any]] = []

    for entry in plan["file_diffs"]:
        rel_path = entry["file"]
        expected_sha = entry["expected_output_sha256"].lower()
        check_record: dict[str, Any] = {
            "file": rel_path,
            "expected_output_sha256": expected_sha,
            "actual_sha256": None,
            "hash_match": False,
            "ast_parses": False,
            "remaining_static_references": [],
            "dynamic_references": [],
            "diff_present": False,
        }

        try:
            file_path = apply_mod.resolve_safe_target_file(root_path, rel_path)
            raw_bytes = file_path.read_bytes()
        except (apply_mod.ApplyValidationError, OSError) as exc:
            failures.append(f"{rel_path}: unable to safely read file ({exc})")
            file_checks.append(check_record)
            continue

        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        check_record["actual_sha256"] = actual_sha
        check_record["hash_match"] = hmac.compare_digest(actual_sha, expected_sha)
        if not check_record["hash_match"]:
            failures.append(
                f"{rel_path}: post-apply SHA-256 mismatch "
                f"(expected={expected_sha}, actual={actual_sha})."
            )

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            failures.append(f"{rel_path}: invalid UTF-8 after apply ({exc})")
            file_checks.append(check_record)
            continue

        # Re-parse with pinned recast+@babel/parser to confirm valid syntax & no residual unsafe calls
        try:
            ast_res = transform.transform_source(
                text,
                file_path=rel_path,
                flag_name=flag_name,
                flag_value=retained_branch,
            )
            check_record["ast_parses"] = True
            if ast_res.get("transformed"):
                failures.append(
                    f"{rel_path}: transformable references to {flag_name!r} still remain."
                )
        except transform.TransformRefusalError as exc:
            # Determine if refusal was parse error vs dynamic/unsupported reference
            msg = str(exc)
            if "reason=parse_error" in msg:
                failures.append(f"{rel_path}: AST syntax parse failure ({msg})")
            else:
                check_record["ast_parses"] = True
                review_reasons.append(f"{rel_path}: {msg}")
        except transform.TransformExecutionError as exc:
            failures.append(f"{rel_path}: AST verification engine error ({exc})")

        # Scan with conservative scanner for any remaining static or dynamic references
        scan_res = scan.scan_file(file_path, root_path)
        remaining_static = [
            ref for ref in scan_res["references"] if ref.get("flag_name") == flag_name
        ]
        check_record["remaining_static_references"] = remaining_static
        check_record["dynamic_references"] = scan_res["dynamic_references"]

        if remaining_static:
            failures.append(
                f"{rel_path}: {len(remaining_static)} static reference(s) to "
                f"{flag_name!r} still present."
            )
        if scan_res["dynamic_references"]:
            for dyn in scan_res["dynamic_references"]:
                dynamic_warnings.append(dyn)
            review_reasons.append(
                f"{rel_path}: {len(scan_res['dynamic_references'])} dynamic "
                "Flagsmith reference(s) detected and preserved for manual review."
            )

        rc_diff, diff_out, _ = _run_git_cmd(root_path, ["diff", "--", rel_path])
        check_record["diff_present"] = rc_diff == 0 and bool(diff_out.strip())
        if not check_record["diff_present"]:
            failures.append(f"{rel_path}: missing Git diff for modified file.")

        file_checks.append(check_record)

    # 4. Optional trusted unit tests
    if run_tests:
        test_result = run_trusted_python_tests(root_path)
        if test_result.get("executed") and not test_result.get("passed"):
            failures.append("Trusted Python unit test suite failed.")
    else:
        test_result = {
            "executed": False,
            "passed": None,
            "command": f"{sys.executable} -m unittest discover -s tests -v",
            "note": "Tests not automatically run; pass --run-tests or run the trusted project test command manually.",
        }

    if failures:
        outcome = OUTCOME_FAIL
    elif review_reasons:
        outcome = OUTCOME_REVIEW
    else:
        outcome = OUTCOME_PASS

    return {
        "schema_version": "1.0",
        "outcome": outcome,
        "plan_digest": plan["approval"]["plan_digest"],
        "flag_name": flag_name,
        "base_commit_expected": plan["base_commit"],
        "base_commit_actual": actual_head,
        "base_commit_verified": base_commit_verified,
        "changed_files": changed_paths,
        "unrelated_changes": unrelated_changes,
        "changed_files_verified": not unrelated_changes and not failures,
        "file_checks": file_checks,
        "dynamic_warnings": dynamic_warnings,
        "test_execution": test_result,
        "failures": failures,
        "review_reasons": review_reasons,
    }


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for verify.py."""
    parser = argparse.ArgumentParser(
        prog="verify.py",
        description=(
            "FlagFree independent post-application verifier "
            "(reports PASS, FAIL, or REVIEW)."
        ),
    )
    parser.add_argument("--plan", required=True, metavar="PATH", help="Transformation plan JSON path.")
    parser.add_argument("--root", required=True, metavar="DIR", help="Git repository root.")
    parser.add_argument("--expected-project-id", type=int, metavar="ID", help="Expected Flagsmith project ID.")
    parser.add_argument("--expected-environment-id", type=int, metavar="ID", help="Expected Flagsmith environment ID.")
    parser.add_argument("--run-tests", action="store_true", help="Run the trusted Python unittest suite.")
    parser.add_argument("--output", metavar="PATH", help="Optional path to save the JSON verification report.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for independent verification."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = verify_transformation(
            args.plan,
            args.root,
            expected_project_id=args.expected_project_id,
            expected_environment_id=args.expected_environment_id,
            run_tests=args.run_tests,
        )
        if args.output is not None:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
    except (VerifyError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"FlagFree verification complete: outcome={report['outcome']} "
        f"(flag={report['flag_name']}, files={len(report['file_checks'])})"
    )
    for reason in report["failures"]:
        print(f"  FAIL: {reason}", file=sys.stderr)
    for reason in report["review_reasons"]:
        print(f"  REVIEW: {reason}")

    if report["outcome"] == OUTCOME_PASS:
        return 0
    if report["outcome"] == OUTCOME_REVIEW:
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
