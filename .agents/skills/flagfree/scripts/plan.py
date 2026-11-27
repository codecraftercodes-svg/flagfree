"""FlagFree deterministic cleanup plan generator.

Consumes a FlagFree classification report and a current Git base commit hash to
produce a canonical v1.0 cleanup plan validated against ``guard.py``.

Safety Guarantees:
- Deterministic, creation-independent output (no timestamps or random IDs).
- Only flags classified as ``REMOVE`` with complete safety evidence receive
  explicit ``archive_flagsmith_feature`` actions.
- Never silently promotes ``KEEP``, ``REVIEW``, or ``UNKNOWN`` to ``REMOVE``.
- Never invents source-code edits (``code_edits`` remains empty).
- Uses the exact same canonical JSON and SHA-256 digest rules as ``guard.py``.
- Performs zero Git writes, source-code edits, Flagsmith calls, or PR actions.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import copy
import json
from pathlib import Path
import sys
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import guard  # noqa: E402

PLAN_SCHEMA_VERSION = "1.0"
SUPPORTED_CLASSIFICATION_VERSIONS: frozenset[str] = frozenset({"0.1"})


class PlanError(Exception):
    """Base exception for FlagFree plan generation failures."""


class PlanInputError(PlanError):
    """Raised when a classification report or base commit input is invalid."""


class PlanGenerationError(PlanError):
    """Raised when a plan cannot be safely constructed or fails guard validation."""


def load_classification_report(path: str | Path) -> dict[str, Any]:
    """Load and validate that a classification report file is a JSON object."""
    file_path = Path(path)
    if not file_path.exists():
        raise PlanInputError(f"Classification report does not exist: {file_path}")
    if not file_path.is_file():
        raise PlanInputError(f"Classification report path is not a file: {file_path}")

    try:
        raw = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PlanInputError(
            f"Unable to read classification report {file_path}: {exc}"
        ) from exc

    if not raw.strip():
        raise PlanInputError(f"Classification report file is empty: {file_path}")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PlanInputError(
            f"Malformed JSON in classification report {file_path} at line "
            f"{exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed, dict):
        raise PlanInputError(
            f"Classification report must be a JSON object, got {type(parsed).__name__}."
        )
    return parsed


def validate_base_commit(base_commit: str) -> str:
    """Validate a Git base commit identifier without running Git write operations."""
    if not isinstance(base_commit, str) or not base_commit.strip() or any(
        ch.isspace() for ch in base_commit
    ):
        raise PlanInputError(
            f"Base commit must be a non-empty string without whitespace, got {base_commit!r}."
        )
    return base_commit


def _build_no_action_explanation(flags: Sequence[Mapping[str, Any]]) -> str:
    """Build a deterministic human-readable explanation when 0 actions are planned."""
    if not flags:
        return "No flags were present in the classification report; zero retirement actions planned."
    breakdown = ", ".join(
        f"{item['flag_name']}={item['classification']}" for item in flags
    )
    return (
        "No flags are eligible for retirement (only flags classified as REMOVE "
        f"with verified safety evidence produce actions): {breakdown}."
    )


def _build_action_explanation(
    flags: Sequence[Mapping[str, Any]],
    actions: Sequence[Mapping[str, Any]],
) -> str:
    """Build a deterministic summary explanation when retirement actions are planned."""
    target_names = ", ".join(action["flag_name"] for action in actions)
    non_removed = [
        f"{item['flag_name']}={item['classification']}"
        for item in flags
        if item["classification"] != "REMOVE"
    ]
    suffix = (
        f" Excluded non-REMOVE flags: {', '.join(non_removed)}."
        if non_removed
        else ""
    )
    return (
        f"Planned {len(actions)} explicit Flagsmith archival action(s) for verified "
        f"REMOVE candidate(s): {target_names}.{suffix}"
    )


def build_cleanup_plan(
    classification_report: Mapping[str, Any],
    base_commit: str,
) -> dict[str, Any]:
    """Build a deterministic canonical v1.0 cleanup plan from a classification report."""
    if not isinstance(classification_report, Mapping):
        raise PlanInputError(
            f"Classification report must be a JSON object, got {type(classification_report).__name__}."
        )

    report_version = classification_report.get("schema_version")
    if (
        not isinstance(report_version, str)
        or report_version not in SUPPORTED_CLASSIFICATION_VERSIONS
    ):
        raise PlanInputError(
            f"Unsupported classification report schema_version {report_version!r}; "
            f"expected one of {sorted(SUPPORTED_CLASSIFICATION_VERSIONS)}."
        )

    validated_commit = validate_base_commit(base_commit)

    raw_classifications = classification_report.get("classifications")
    if not isinstance(raw_classifications, list):
        raise PlanInputError(
            "Classification report must contain a 'classifications' list."
        )

    normalized_flags: list[dict[str, Any]] = []
    seen_flags: set[str] = set()

    for idx, entry in enumerate(raw_classifications):
        if not isinstance(entry, Mapping):
            raise PlanInputError(
                f"classifications[{idx}] must be a JSON object."
            )
        flag_name = entry.get("flag_name")
        if not isinstance(flag_name, str) or not flag_name.strip():
            raise PlanInputError(
                f"classifications[{idx}] is missing a non-empty string 'flag_name'."
            )
        if flag_name in seen_flags:
            raise PlanInputError(
                f"Duplicate flag {flag_name!r} in classification report."
            )
        seen_flags.add(flag_name)

        classification = entry.get("classification")
        if classification not in guard.VALID_CLASSIFICATIONS:
            raise PlanInputError(
                f"Flag {flag_name!r} has invalid classification {classification!r}."
            )

        retirement_intent = entry.get("retirement_intent")
        if not isinstance(retirement_intent, bool):
            raise PlanInputError(
                f"Flag {flag_name!r} is missing a boolean 'retirement_intent' field."
            )

        reasons = entry.get("reasons")
        if not isinstance(reasons, list) or not reasons or any(
            not isinstance(r, str) or not r.strip() for r in reasons
        ):
            raise PlanInputError(
                f"Flag {flag_name!r} must include a non-empty list of reason strings."
            )

        evidence = entry.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise PlanInputError(
                f"Flag {flag_name!r} is missing required 'evidence' list."
            )

        normalized_flags.append(
            {
                "flag_name": flag_name,
                "classification": classification,
                "retirement_intent": retirement_intent,
                "reasons": list(reasons),
                "evidence": copy.deepcopy(evidence),
            }
        )

    # Sort deterministically by flag_name so plan content is order-independent.
    normalized_flags.sort(key=lambda item: item["flag_name"])

    actions: list[dict[str, Any]] = []
    counts = {label: 0 for label in guard.VALID_CLASSIFICATIONS}

    for flag_entry in normalized_flags:
        counts[flag_entry["classification"]] += 1
        if flag_entry["classification"] == "REMOVE":
            actions.append(
                {
                    "flag_name": flag_entry["flag_name"],
                    "action_type": "archive_flagsmith_feature",
                    "target_classification": "REMOVE",
                    "requires_separate_archival_approval": True,
                    "code_edits": [],
                    "description": (
                        f"Archive Flagsmith feature '{flag_entry['flag_name']}' after "
                        "explicit plan approval, PR verification/merge (if applicable), "
                        "and separate post-merge archival approval."
                    ),
                }
            )

    explanation = (
        _build_action_explanation(normalized_flags, actions)
        if actions
        else _build_no_action_explanation(normalized_flags)
    )
    status = "READY_FOR_APPROVAL" if actions else "NO_RETIREMENT_ACTIONS"

    plan: dict[str, Any] = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "base_commit": validated_commit,
        "flags": normalized_flags,
        "actions": actions,
        "summary": {
            "total_flags": len(normalized_flags),
            "remove_candidates": counts["REMOVE"],
            "planned_actions": len(actions),
            "counts_by_classification": counts,
            "status": status,
            "explanation": explanation,
        },
    }

    try:
        guard.validate_plan_schema(plan)
    except guard.PlanValidationError as exc:
        raise PlanGenerationError(f"Generated plan failed guard validation: {exc}") from exc

    return plan


def calculate_plan_digest(plan: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-256 digest using guard.py's canonicalization rules."""
    return guard.calculate_plan_digest(plan)


def save_plan(plan: Mapping[str, Any], output_path: str | Path) -> Path:
    """Write a cleanup plan to disk as formatted UTF-8 JSON."""
    if not isinstance(plan, Mapping):
        raise PlanError(f"Plan must be a mapping, got {type(plan).__name__}.")
    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(plan, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise PlanError(f"Unable to write plan file {path}: {exc}") from exc
    return path


def _format_summary(
    plan: Mapping[str, Any],
    digest: str,
    *,
    saved_path: Path | None = None,
) -> str:
    """Format a concise CLI summary for the generated cleanup plan."""
    summary = plan["summary"]
    lines = [
        f"FlagFree cleanup plan generated (schema_version={plan['schema_version']}, base_commit={plan['base_commit']}):",
        f"  Digest (SHA-256): {digest}",
        f"  Status: {summary['status']}",
        (
            f"  Flags: total={summary['total_flags']} | "
            f"REMOVE={summary['counts_by_classification']['REMOVE']}, "
            f"KEEP={summary['counts_by_classification']['KEEP']}, "
            f"REVIEW={summary['counts_by_classification']['REVIEW']}, "
            f"UNKNOWN={summary['counts_by_classification']['UNKNOWN']}"
        ),
        f"  Planned actions: {summary['planned_actions']}",
        f"  Explanation: {summary['explanation']}",
    ]
    if saved_path is not None:
        lines.append(f"  Saved plan to: {saved_path}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for plan.py."""
    parser = argparse.ArgumentParser(
        prog="plan.py",
        description=(
            "FlagFree deterministic cleanup plan generator producing canonical "
            "v1.0 plans validated by guard.py."
        ),
    )
    parser.add_argument(
        "--classification",
        required=True,
        metavar="PATH",
        help="Path to the classification report JSON file.",
    )
    parser.add_argument(
        "--base-commit",
        required=True,
        metavar="COMMIT",
        help="Current Git base commit hash for staleness binding.",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="Optional file path to write the generated cleanup plan JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for deterministic plan generation."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = load_classification_report(args.classification)
        plan = build_cleanup_plan(report, args.base_commit)
        digest = calculate_plan_digest(plan)
        saved_path: Path | None = None
        if args.output is not None:
            saved_path = save_plan(plan, args.output)
    except (PlanError, guard.GuardError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(_format_summary(plan, digest, saved_path=saved_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
