"""FlagFree execution guard module.

Provides read-only safety checks for canonical FlagFree cleanup plans:
- Load and validate cleanup plan JSON files against the canonical v1.0 schema.
- Compute deterministic SHA-256 digests using canonical JSON serialization.
- Verify developer approval against the exact plan digest.
- Reject stale plans whose recorded base commit does not match the current commit.
- Reject unsupported schema versions, missing evidence, invalid classifications,
  and unsafe or ambiguous actions.

This module never executes actions, modifies source files, calls Flagsmith,
creates Git branches, or performs external write operations.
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
# Canonical Plan Contract Configuration (v1.0)
# ---------------------------------------------------------------------------
SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0"})
BASE_COMMIT_FIELD = "base_commit"

VALID_CLASSIFICATIONS: frozenset[str] = frozenset(
    {"REMOVE", "KEEP", "REVIEW", "UNKNOWN"}
)
ALLOWED_ACTION_TYPES: frozenset[str] = frozenset({"archive_flagsmith_feature"})
VALID_PLAN_STATUSES: frozenset[str] = frozenset(
    {"READY_FOR_APPROVAL", "NO_RETIREMENT_ACTIONS"}
)

REQUIRED_TOP_LEVEL_FIELDS: tuple[str, ...] = (
    "schema_version",
    "base_commit",
    "flags",
    "actions",
    "summary",
)

_SHA256_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class GuardError(Exception):
    """Base exception for all FlagFree guard failures."""


class PlanLoadError(GuardError):
    """Raised when a cleanup plan file cannot be read or parsed as JSON."""


class PlanValidationError(GuardError):
    """Raised when a cleanup plan fails structural or contract validation."""


class DigestError(GuardError):
    """Raised when an approval digest is malformed or does not match the plan."""


class StalePlanError(GuardError):
    """Raised when a plan's recorded base commit does not match the current commit."""


def _require_non_empty_str(value: Any, label: str) -> str:
    """Ensure a value is a non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise PlanValidationError(f"{label} must be a non-empty string.")
    return value


def _require_commit_str(value: Any, label: str) -> str:
    """Ensure a commit identifier is a non-empty string without whitespace."""
    if not isinstance(value, str) or not value.strip() or any(
        ch.isspace() for ch in value
    ):
        raise PlanValidationError(
            f"{label} must be a non-empty commit string without whitespace."
        )
    return value


def _validate_flag_evidence(flag_name: str, evidence: Any) -> dict[str, Any]:
    """Validate that a flag entry includes structured Flagsmith state evidence."""
    if not isinstance(evidence, list) or not evidence:
        raise PlanValidationError(
            f"Flag {flag_name!r} must include a non-empty 'evidence' list."
        )

    flagsmith_states: list[dict[str, Any]] = []
    for idx, item in enumerate(evidence):
        if not isinstance(item, dict):
            raise PlanValidationError(
                f"Evidence item {idx} for flag {flag_name!r} must be a JSON object."
            )
        ev_type = item.get("type")
        _require_non_empty_str(ev_type, f"evidence[{idx}].type for {flag_name!r}")
        if ev_type == "flagsmith_state":
            for key in (
                "project_feature_present",
                "environment_flag_present",
                "project_feature_enabled",
                "environment_flag_enabled",
                "code_references",
                "segment_overrides",
                "identity_overrides",
            ):
                if key not in item:
                    raise PlanValidationError(
                        f"flagsmith_state evidence for {flag_name!r} is missing required field {key!r}."
                    )
            flagsmith_states.append(item)

    if len(flagsmith_states) != 1:
        raise PlanValidationError(
            f"Flag {flag_name!r} must include exactly one 'flagsmith_state' evidence entry."
        )

    return flagsmith_states[0]


def _validate_flag_entry(entry: Any, index: int) -> tuple[str, dict[str, Any]]:
    """Validate a single entry in the plan's 'flags' list."""
    if not isinstance(entry, dict):
        raise PlanValidationError(f"flags[{index}] must be a JSON object.")

    for req_key in (
        "flag_name",
        "classification",
        "retirement_intent",
        "reasons",
        "evidence",
    ):
        if req_key not in entry:
            raise PlanValidationError(
                f"flags[{index}] is missing required field {req_key!r}."
            )

    flag_name = _require_non_empty_str(
        entry["flag_name"], f"flags[{index}].flag_name"
    )
    classification = entry["classification"]
    if classification not in VALID_CLASSIFICATIONS:
        raise PlanValidationError(
            f"Flag {flag_name!r} has invalid classification {classification!r}; "
            f"expected one of {sorted(VALID_CLASSIFICATIONS)}."
        )

    retirement_intent = entry["retirement_intent"]
    if not isinstance(retirement_intent, bool):
        raise PlanValidationError(
            f"Flag {flag_name!r} field 'retirement_intent' must be a boolean."
        )

    reasons = entry["reasons"]
    if not isinstance(reasons, list) or not reasons or any(
        not isinstance(r, str) or not r.strip() for r in reasons
    ):
        raise PlanValidationError(
            f"Flag {flag_name!r} must include a non-empty list of reason strings."
        )

    flagsmith_state = _validate_flag_evidence(flag_name, entry["evidence"])

    if classification == "REMOVE":
        if not retirement_intent:
            raise PlanValidationError(
                f"Unsafe REMOVE classification for {flag_name!r}: retirement_intent must be true."
            )
        if not flagsmith_state["project_feature_present"] or not flagsmith_state[
            "environment_flag_present"
        ]:
            raise PlanValidationError(
                f"Unsafe REMOVE classification for {flag_name!r}: incomplete Flagsmith state."
            )
        if (
            flagsmith_state["code_references"] != 0
            or flagsmith_state["segment_overrides"] != 0
            or flagsmith_state["identity_overrides"] != 0
        ):
            raise PlanValidationError(
                f"Unsafe REMOVE classification for {flag_name!r}: Flagsmith overrides or code_references are nonzero."
            )
        for ev in entry["evidence"]:
            if ev.get("type") in (
                "static_source_reference",
                "dynamic_source_reference",
            ):
                raise PlanValidationError(
                    f"Unsafe REMOVE classification for {flag_name!r}: source reference evidence present ({ev.get('type')})."
                )

    return flag_name, entry


def _validate_action_entry(
    action: Any,
    index: int,
    flags_by_name: Mapping[str, Mapping[str, Any]],
) -> tuple[str, str]:
    """Validate an explicit proposed action against safety invariants."""
    if not isinstance(action, dict):
        raise PlanValidationError(f"actions[{index}] must be a JSON object.")

    for req_key in (
        "flag_name",
        "action_type",
        "target_classification",
        "requires_separate_archival_approval",
        "code_edits",
        "description",
    ):
        if req_key not in action:
            raise PlanValidationError(
                f"actions[{index}] is missing required field {req_key!r}."
            )

    flag_name = _require_non_empty_str(
        action["flag_name"], f"actions[{index}].flag_name"
    )
    action_type = action["action_type"]
    if action_type not in ALLOWED_ACTION_TYPES:
        raise PlanValidationError(
            f"Unsafe or unsupported action_type {action_type!r} for flag {flag_name!r}; "
            f"allowed types: {sorted(ALLOWED_ACTION_TYPES)}."
        )

    if flag_name not in flags_by_name:
        raise PlanValidationError(
            f"Action for unknown flag {flag_name!r}: flag is absent from 'flags'."
        )

    flag_classification = flags_by_name[flag_name]["classification"]
    if flag_classification != "REMOVE":
        raise PlanValidationError(
            f"Unsafe action for {flag_name!r}: cannot target flag classified as "
            f"{flag_classification!r} (only 'REMOVE' is eligible)."
        )

    if action["target_classification"] != "REMOVE":
        raise PlanValidationError(
            f"Action target_classification for {flag_name!r} must be 'REMOVE', "
            f"got {action['target_classification']!r}."
        )

    if action["requires_separate_archival_approval"] is not True:
        raise PlanValidationError(
            f"Unsafe action for {flag_name!r}: requires_separate_archival_approval must be true."
        )

    code_edits = action["code_edits"]
    if not isinstance(code_edits, list) or len(code_edits) != 0:
        raise PlanValidationError(
            f"Unsafe or unverified code_edits for {flag_name!r}: v1.0 requires an empty code_edits list."
        )

    _require_non_empty_str(action["description"], f"actions[{index}].description")
    return flag_name, action_type


def _validate_summary(
    summary: Any,
    flags_by_name: Mapping[str, Mapping[str, Any]],
    actions: Sequence[Any],
) -> None:
    """Validate plan summary counts and explanation consistency."""
    if not isinstance(summary, dict):
        raise PlanValidationError("'summary' must be a JSON object.")

    for req_key in (
        "total_flags",
        "remove_candidates",
        "planned_actions",
        "counts_by_classification",
        "status",
        "explanation",
    ):
        if req_key not in summary:
            raise PlanValidationError(
                f"'summary' is missing required field {req_key!r}."
            )

    if summary["status"] not in VALID_PLAN_STATUSES:
        raise PlanValidationError(
            f"Invalid summary.status {summary['status']!r}; "
            f"expected one of {sorted(VALID_PLAN_STATUSES)}."
        )
    _require_non_empty_str(summary["explanation"], "summary.explanation")

    expected_counts = {label: 0 for label in VALID_CLASSIFICATIONS}
    for flag_entry in flags_by_name.values():
        expected_counts[flag_entry["classification"]] += 1

    if summary["total_flags"] != len(flags_by_name):
        raise PlanValidationError(
            f"summary.total_flags ({summary['total_flags']}) does not match "
            f"flag count ({len(flags_by_name)})."
        )
    if summary["remove_candidates"] != expected_counts["REMOVE"]:
        raise PlanValidationError(
            f"summary.remove_candidates ({summary['remove_candidates']}) does not match "
            f"REMOVE count ({expected_counts['REMOVE']})."
        )
    if summary["planned_actions"] != len(actions):
        raise PlanValidationError(
            f"summary.planned_actions ({summary['planned_actions']}) does not match "
            f"action count ({len(actions)})."
        )

    counts = summary["counts_by_classification"]
    if not isinstance(counts, dict):
        raise PlanValidationError("summary.counts_by_classification must be a JSON object.")
    for label in VALID_CLASSIFICATIONS:
        if counts.get(label) != expected_counts[label]:
            raise PlanValidationError(
                f"summary.counts_by_classification[{label!r}] ({counts.get(label)!r}) "
                f"does not match actual count ({expected_counts[label]})."
            )

    expected_status = (
        "READY_FOR_APPROVAL" if len(actions) > 0 else "NO_RETIREMENT_ACTIONS"
    )
    if summary["status"] != expected_status:
        raise PlanValidationError(
            f"summary.status {summary['status']!r} is inconsistent with planned_actions={len(actions)} "
            f"(expected {expected_status!r})."
        )


def validate_plan_schema(plan: Any) -> dict[str, Any]:
    """Validate a cleanup plan against the canonical v1.0 FlagFree plan contract.

    Args:
        plan: Parsed JSON data representing a cleanup plan.

    Returns:
        The validated plan dictionary (unmutated).

    Raises:
        PlanValidationError: If any structural, version, evidence, or safety
            invariant is violated.
    """
    if not isinstance(plan, dict):
        raise PlanValidationError(
            f"Cleanup plan must be a JSON object, got {type(plan).__name__}."
        )
    if not plan:
        raise PlanValidationError("Cleanup plan JSON object must not be empty.")

    missing = [field for field in REQUIRED_TOP_LEVEL_FIELDS if field not in plan]
    if missing:
        raise PlanValidationError(
            "Cleanup plan is missing required field(s): " + ", ".join(missing)
        )

    schema_version = plan["schema_version"]
    if not isinstance(schema_version, str) or schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise PlanValidationError(
            f"Unsupported plan schema_version {schema_version!r}; "
            f"supported versions: {sorted(SUPPORTED_SCHEMA_VERSIONS)}."
        )

    _require_commit_str(plan[BASE_COMMIT_FIELD], BASE_COMMIT_FIELD)

    raw_flags = plan["flags"]
    if not isinstance(raw_flags, list):
        raise PlanValidationError("'flags' must be a JSON list.")

    flags_by_name: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(raw_flags):
        flag_name, validated_entry = _validate_flag_entry(entry, idx)
        if flag_name in flags_by_name:
            raise PlanValidationError(f"Duplicate flag entry {flag_name!r} in 'flags'.")
        flags_by_name[flag_name] = validated_entry

    raw_actions = plan["actions"]
    if not isinstance(raw_actions, list):
        raise PlanValidationError("'actions' must be a JSON list.")

    seen_actions: set[tuple[str, str]] = set()
    for idx, action in enumerate(raw_actions):
        action_key = _validate_action_entry(action, idx, flags_by_name)
        if action_key in seen_actions:
            raise PlanValidationError(
                f"Duplicate action {action_key[1]!r} for flag {action_key[0]!r}."
            )
        seen_actions.add(action_key)

    _validate_summary(plan["summary"], flags_by_name, raw_actions)

    return plan


def load_plan(
    plan_path: str | Path,
    *,
    validate_schema: bool = True,
) -> dict[str, Any]:
    """Load a cleanup plan from a UTF-8 JSON file and validate it."""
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
    """Serialize a plan mapping into canonical UTF-8 JSON bytes without mutation."""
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
    """Verify that a developer-provided approval digest matches the plan digest."""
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
    commit_field: str = BASE_COMMIT_FIELD,
) -> str:
    """Verify that the plan's recorded base commit matches the current commit."""
    if not isinstance(current_commit, str) or not current_commit.strip() or any(
        ch.isspace() for ch in current_commit
    ):
        raise StalePlanError(
            f"Invalid current repository commit: {current_commit!r}."
        )

    if not isinstance(plan, Mapping) or commit_field not in plan:
        raise PlanValidationError(
            f"Cleanup plan is missing commit field {commit_field!r}."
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
        "base_commit": plan[BASE_COMMIT_FIELD],
        "approved": approved,
        "fresh": fresh,
    }


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for guard.py."""
    parser = argparse.ArgumentParser(
        prog="guard.py",
        description=(
            "FlagFree execution guard: validate canonical cleanup plans, "
            "calculate SHA-256 digests, verify approvals, and reject stale plans."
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
