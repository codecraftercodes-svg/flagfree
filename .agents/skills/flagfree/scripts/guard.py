"""FlagFree execution guard module.

Provides read-only safety checks for cleanup plans prior to execution:
- Load and validate cleanup plan JSON files.
- Compute deterministic SHA-256 digests using canonical JSON serialization.
- Verify developer approval against the exact plan digest.
- Reject stale plans whose recorded base commit does not match the current commit.

This module never modifies source files, calls Flagsmith, creates Git branches,
or performs external write operations.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys
from typing import Any

# ---------------------------------------------------------------------------
# Provisional Contract Configuration
# ---------------------------------------------------------------------------
# IMPORTANT: The final cleanup plan JSON schema has NOT yet been agreed with
# Member 1. All schema expectations are intentionally isolated here and in
# `validate_plan_schema()` so they can be updated cleanly once finalized.
PROVISIONAL_BASE_COMMIT_FIELD = "base_commit"
PROVISIONAL_REQUIRED_FIELDS: tuple[str, ...] = (PROVISIONAL_BASE_COMMIT_FIELD,)

_SHA256_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class GuardError(Exception):
    """Base exception for all FlagFree guard failures."""


class PlanLoadError(GuardError):
    """Raised when a cleanup plan file cannot be read or parsed as JSON."""


class PlanValidationError(GuardError):
    """Raised when a cleanup plan fails structural or schema validation."""


class DigestError(GuardError):
    """Raised when an approval digest is malformed or does not match the plan."""


class StalePlanError(GuardError):
    """Raised when a plan's recorded base commit does not match the current commit."""


def validate_plan_schema(
    plan: Any,
    *,
    required_fields: Sequence[str] = PROVISIONAL_REQUIRED_FIELDS,
) -> dict[str, Any]:
    """Validate cleanup plan structure against the provisional contract.

    IMPORTANT: Schema rules are provisional pending final contract agreement
    between Member 1 and Member 2. All schema assumptions are isolated in this
    function; no other module function assumes additional plan fields or
    operations.

    Args:
        plan: Parsed JSON data representing a cleanup plan.
        required_fields: Provisional field names that must exist and be non-empty.

    Returns:
        The validated plan dictionary (unmutated).

    Raises:
        PlanValidationError: If the plan is not a non-empty JSON object or is
            missing required provisional fields.
    """
    if not isinstance(plan, dict):
        raise PlanValidationError(
            f"Cleanup plan must be a JSON object, got {type(plan).__name__}."
        )
    if not plan:
        raise PlanValidationError("Cleanup plan JSON object must not be empty.")

    missing_fields = [field for field in required_fields if field not in plan]
    if missing_fields:
        raise PlanValidationError(
            "Cleanup plan is missing required provisional field(s): "
            + ", ".join(missing_fields)
        )

    for field in required_fields:
        value = plan[field]
        if value is None:
            raise PlanValidationError(
                f"Provisional field {field!r} must not be null."
            )
        if isinstance(value, str) and not value.strip():
            raise PlanValidationError(
                f"Provisional field {field!r} must not be empty."
            )

    if PROVISIONAL_BASE_COMMIT_FIELD in required_fields:
        base_commit = plan[PROVISIONAL_BASE_COMMIT_FIELD]
        if not isinstance(base_commit, str) or any(ch.isspace() for ch in base_commit):
            raise PlanValidationError(
                f"Provisional field {PROVISIONAL_BASE_COMMIT_FIELD!r} must be a "
                "non-empty commit string without whitespace."
            )

    return plan


def load_plan(
    plan_path: str | Path,
    *,
    validate_schema: bool = True,
) -> dict[str, Any]:
    """Load a cleanup plan from a UTF-8 JSON file and validate it.

    Args:
        plan_path: Path to the JSON plan file.
        validate_schema: When True (default), validate provisional plan schema.

    Returns:
        Parsed cleanup plan dictionary.

    Raises:
        PlanLoadError: If the file does not exist, is empty, or is invalid JSON.
        PlanValidationError: If the parsed JSON is not a valid plan object.
    """
    path = Path(plan_path)
    if not path.exists():
        raise PlanLoadError(f"Plan file does not exist: {path}")
    if not path.is_file():
        raise PlanLoadError(f"Plan path is not a file: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PlanLoadError(f"Unable to read plan file {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise PlanLoadError(f"Plan file {path} is not valid UTF-8: {exc}") from exc

    if not raw_text.strip():
        raise PlanLoadError(f"Plan file is empty: {path}")

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise PlanLoadError(
            f"Malformed JSON in plan file {path} at line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed, dict):
        raise PlanValidationError(
            f"Cleanup plan must be a JSON object, got {type(parsed).__name__}."
        )
    if not parsed:
        raise PlanValidationError("Cleanup plan JSON object must not be empty.")

    if validate_schema:
        return validate_plan_schema(parsed)

    return parsed


def canonicalize_plan(plan: Mapping[str, Any]) -> bytes:
    """Serialize a plan mapping into canonical UTF-8 JSON bytes without mutation.

    Canonical form uses sorted keys, compact separators ``(',', ':')``, UTF-8
    encoding, and rejects non-standard JSON floats (NaN/Infinity).
    """
    if not isinstance(plan, Mapping):
        raise PlanValidationError(
            f"Cleanup plan must be a JSON object, got {type(plan).__name__}."
        )
    if not plan:
        raise PlanValidationError("Cleanup plan JSON object must not be empty.")

    try:
        canonical_str = json.dumps(
            plan,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise PlanValidationError(
            f"Cleanup plan cannot be serialized as canonical JSON: {exc}"
        ) from exc

    return canonical_str.encode("utf-8")


def calculate_plan_digest(plan: Mapping[str, Any]) -> str:
    """Calculate the deterministic SHA-256 hex digest of a cleanup plan."""
    canonical_bytes = canonicalize_plan(plan)
    return hashlib.sha256(canonical_bytes).hexdigest()


def validate_digest_format(digest: Any) -> str:
    """Validate that a digest is a 64-character hexadecimal SHA-256 string."""
    if not isinstance(digest, str):
        raise DigestError(
            f"Approval digest must be a string, got {type(digest).__name__}."
        )
    if not _SHA256_HEX_PATTERN.fullmatch(digest):
        raise DigestError(
            "Malformed SHA-256 approval digest: expected exactly 64 hexadecimal "
            f"characters, got {digest!r}."
        )
    return digest.lower()


def verify_approval(plan: Mapping[str, Any], approval_digest: str) -> str:
    """Verify that a developer-provided approval digest matches the plan digest.

    Args:
        plan: Cleanup plan dictionary (not mutated).
        approval_digest: 64-character SHA-256 hex digest approved by the user.

    Returns:
        The verified lowercase SHA-256 hex digest.

    Raises:
        DigestError: If the digest is malformed or does not match the plan.
    """
    expected = validate_digest_format(approval_digest)
    actual = calculate_plan_digest(plan)

    if not hmac.compare_digest(actual, expected):
        raise DigestError(
            "Plan approval digest mismatch: plan has been modified or approval is "
            f"for a different plan (approved={expected}, calculated={actual})."
        )
    return actual


def verify_base_commit(
    plan: Mapping[str, Any],
    current_commit: str,
    *,
    commit_field: str = PROVISIONAL_BASE_COMMIT_FIELD,
) -> str:
    """Verify that the plan's recorded base commit matches the current commit.

    Args:
        plan: Cleanup plan dictionary.
        current_commit: Current Git commit identifier of the repository.
        commit_field: Provisional plan key storing the recorded base commit.

    Returns:
        The matching base commit string from the plan.

    Raises:
        PlanValidationError: If the plan lacks a valid base commit value.
        StalePlanError: If `current_commit` is invalid or differs from the plan.
    """
    if not isinstance(current_commit, str) or not current_commit.strip() or any(
        ch.isspace() for ch in current_commit
    ):
        raise StalePlanError(
            f"Invalid current repository commit: {current_commit!r}."
        )

    if not isinstance(plan, Mapping) or commit_field not in plan:
        raise PlanValidationError(
            f"Cleanup plan is missing provisional commit field {commit_field!r}."
        )

    plan_commit = plan[commit_field]
    if not isinstance(plan_commit, str) or not plan_commit.strip() or any(
        ch.isspace() for ch in plan_commit
    ):
        raise PlanValidationError(
            f"Cleanup plan field {commit_field!r} must be a non-empty commit string "
            "without whitespace."
        )

    if not hmac.compare_digest(plan_commit.lower(), current_commit.lower()):
        raise StalePlanError(
            f"Stale cleanup plan: plan {commit_field!r} is {plan_commit!r}, "
            f"but current commit is {current_commit!r}."
        )

    return plan_commit


def guard_plan(
    plan_path: str | Path,
    *,
    approval_digest: str | None = None,
    current_commit: str | None = None,
) -> dict[str, Any]:
    """Run requested guard checks on a plan file and return a summary dict."""
    plan = load_plan(plan_path, validate_schema=True)
    digest = calculate_plan_digest(plan)

    approved = False
    if approval_digest is not None:
        verify_approval(plan, approval_digest)
        approved = True

    fresh = False
    if current_commit is not None:
        verify_base_commit(plan, current_commit)
        fresh = True

    return {
        "plan": plan,
        "digest": digest,
        "base_commit": plan[PROVISIONAL_BASE_COMMIT_FIELD],
        "approved": approved,
        "fresh": fresh,
    }


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for guard.py."""
    parser = argparse.ArgumentParser(
        prog="guard.py",
        description=(
            "FlagFree execution guard: calculate canonical SHA-256 plan digests, "
            "verify explicit approvals, and reject stale plans."
        ),
    )
    parser.add_argument(
        "--plan",
        required=True,
        metavar="PATH",
        help="Path to the cleanup plan JSON file.",
    )
    parser.add_argument(
        "--hash",
        action="store_true",
        help="Calculate and print the canonical SHA-256 digest of the plan.",
    )
    parser.add_argument(
        "--verify-approval",
        metavar="DIGEST",
        help="Verify that DIGEST matches the calculated SHA-256 plan digest.",
    )
    parser.add_argument(
        "--current-commit",
        metavar="COMMIT",
        help="Verify that the plan's recorded base commit matches COMMIT.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for FlagFree guard checks."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = guard_plan(
            args.plan,
            approval_digest=args.verify_approval,
            current_commit=args.current_commit,
        )
    except GuardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.hash:
        print(result["digest"])
        return 0

    status_parts = [f"digest={result['digest']}"]
    if args.verify_approval is not None:
        status_parts.append("approval=VERIFIED")
    if args.current_commit is not None:
        status_parts.append(f"commit=FRESH ({result['base_commit']})")
    if args.verify_approval is None and args.current_commit is None:
        status_parts.append("plan=VALID")

    print("OK: " + " | ".join(status_parts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
