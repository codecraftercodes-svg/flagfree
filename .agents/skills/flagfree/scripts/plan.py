"""FlagFree deterministic cleanup plan generator.

Consumes a FlagFree classification report, a current Git base commit hash, and
non-secret Flagsmith target identity metadata to produce a canonical v1.1
cleanup plan validated against ``guard.py``.

Safety Guarantees:
- Deterministic, creation-independent output (no timestamps or random IDs).
- Requires verified non-secret target identity (organisation/project/environment).
- Requires exact Flagsmith feature ID and name for every retirement candidate.
- Only flags classified as ``REMOVE`` with complete safety evidence receive
  explicit ``archive_flagsmith_feature`` actions.
- Never silently promotes ``KEEP``, ``REVIEW``, or ``UNKNOWN`` to ``REMOVE``.
- Never invents source-code edits (``code_edits`` remains empty).
- Never stores environment keys, API keys, or access tokens.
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

PLAN_SCHEMA_VERSION = "1.1"
SUPPORTED_CLASSIFICATION_VERSIONS: frozenset[str] = frozenset({"0.1"})


class PlanError(Exception):
    """Base exception for FlagFree plan generation failures."""


class PlanInputError(PlanError):
    """Raised when a classification report, target identity, or commit input is invalid."""


class PlanGenerationError(PlanError):
    """Raised when a plan cannot be safely constructed or fails guard validation."""


def load_json_object(path: str | Path, label: str = "input JSON") -> dict[str, Any]:
    """Load and validate that a JSON file contains a JSON object."""
    file_path = Path(path)
    if not file_path.exists():
        raise PlanInputError(f"{label} file does not exist: {file_path}")
    if not file_path.is_file():
        raise PlanInputError(f"{label} path is not a file: {file_path}")

    try:
        raw = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PlanInputError(f"Unable to read {label} {file_path}: {exc}") from exc

    if not raw.strip():
        raise PlanInputError(f"{label} file is empty: {file_path}")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PlanInputError(
            f"Malformed JSON in {label} {file_path} at line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed, dict):
        raise PlanInputError(
            f"{label} must be a JSON object, got {type(parsed).__name__}."
        )
    return parsed


def load_classification_report(path: str | Path) -> dict[str, Any]:
    """Load and validate that a classification report file is a JSON object."""
    return load_json_object(path, label="classification report")


def validate_base_commit(base_commit: str) -> str:
    """Validate a Git base commit identifier without running Git write operations."""
    if not isinstance(base_commit, str) or not base_commit.strip() or any(
        ch.isspace() for ch in base_commit
    ):
        raise PlanInputError(
            f"Base commit must be a non-empty string without whitespace, got {base_commit!r}."
        )
    return base_commit


def build_target_identity(
    *,
    project_id: int | None = None,
    project_name: str | None = None,
    project_uuid: str | None = None,
    environment_id: int | None = None,
    environment_name: str | None = None,
    environment_uuid: str | None = None,
    organisation_id: int | None = None,
    organisation_name: str | None = None,
    organisation_uuid: str | None = None,
) -> dict[str, Any]:
    """Build and validate a non-secret canonical Flagsmith target identity."""
    org: dict[str, Any] = {}
    if organisation_id is not None:
        org["id"] = organisation_id
    if organisation_name is not None:
        org["name"] = organisation_name
    if organisation_uuid is not None:
        org["uuid"] = organisation_uuid

    proj: dict[str, Any] = {}
    if project_id is not None:
        proj["id"] = project_id
    if project_name is not None:
        proj["name"] = project_name
    if project_uuid is not None:
        proj["uuid"] = project_uuid

    env: dict[str, Any] = {}
    if environment_id is not None:
        env["id"] = environment_id
    if environment_name is not None:
        env["name"] = environment_name
    if environment_uuid is not None:
        env["uuid"] = environment_uuid

    target = {
        "provider": "flagsmith",
        "organisation": org,
        "project": proj,
        "environment": env,
    }
    try:
        guard._scan_for_secrets(target, "target")
        return guard._validate_target_identity(target, "target")
    except guard.PlanValidationError as exc:
        raise PlanInputError(f"Invalid Flagsmith target identity: {exc}") from exc


def _assert_targets_compatible(
    report_target: Mapping[str, Any],
    manual_target: Mapping[str, Any],
) -> None:
    """Reject manually supplied target identity if any field conflicts with report target."""
    for scope in ("organisation", "project", "environment"):
        rep_scope = report_target.get(scope, {})
        man_scope = manual_target.get(scope, {})
        for field in ("id", "uuid", "name"):
            rep_val = rep_scope.get(field)
            man_val = man_scope.get(field)
            if rep_val is not None and man_val is not None and rep_val != man_val:
                raise PlanInputError(
                    f"Manually supplied target conflicts with inventory/classification target "
                    f"at {scope}.{field}: inventory={rep_val!r}, manual={man_val!r}."
                )


def _resolve_target_identity(
    classification_report: Mapping[str, Any],
    target: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Resolve target identity from report and/or explicit argument without silent substitution."""
    raw_report_target = classification_report.get("target")
    validated_report_target: dict[str, Any] | None = None
    if raw_report_target is not None:
        if not isinstance(raw_report_target, Mapping):
            raise PlanInputError(
                f"classification_report['target'] must be a JSON object, got {type(raw_report_target).__name__}."
            )
        rep_candidate = copy.deepcopy(dict(raw_report_target))
        try:
            guard._scan_for_secrets(rep_candidate, "classification_report.target")
            validated_report_target = guard._validate_target_identity(
                rep_candidate, "classification_report.target"
            )
        except guard.PlanValidationError as exc:
            raise PlanInputError(f"Invalid Flagsmith target identity in classification report: {exc}") from exc

    validated_manual_target: dict[str, Any] | None = None
    if target is not None:
        if not isinstance(target, Mapping):
            raise PlanInputError(
                f"target must be a JSON object, got {type(target).__name__}."
            )
        man_candidate = copy.deepcopy(dict(target))
        try:
            guard._scan_for_secrets(man_candidate, "target")
            validated_manual_target = guard._validate_target_identity(
                man_candidate, "target"
            )
        except guard.PlanValidationError as exc:
            raise PlanInputError(f"Invalid Flagsmith target identity: {exc}") from exc

    if validated_report_target is not None and validated_manual_target is not None:
        _assert_targets_compatible(validated_report_target, validated_manual_target)
        return validated_report_target

    if validated_report_target is not None:
        return validated_report_target

    if validated_manual_target is not None:
        return validated_manual_target

    raise PlanInputError(
        "Missing Flagsmith target identity: provide target organisation/project/environment "
        "metadata explicitly or in classification_report['target']."
    )


def _extract_feature_id(
    entry: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]],
) -> int | None:
    """Resolve feature_id from entry or flagsmith_state evidence."""
    if "feature_id" in entry and entry["feature_id"] is not None:
        return entry["feature_id"]
    for item in evidence:
        if item.get("type") == "flagsmith_state" and "feature_id" in item:
            return item["feature_id"]
    return None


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
    target: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a deterministic canonical v1.1 cleanup plan from a classification report."""
    if not isinstance(classification_report, Mapping):
        raise PlanInputError(
            f"Classification report must be a JSON object, got {type(classification_report).__name__}."
        )

    try:
        guard._scan_for_secrets(classification_report, "classification_report")
    except guard.PlanValidationError as exc:
        raise PlanInputError(str(exc)) from exc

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
    validated_target = _resolve_target_identity(classification_report, target)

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

        evidence_copy = copy.deepcopy(evidence)
        feature_id = _extract_feature_id(entry, evidence_copy)

        normalized_flags.append(
            {
                "flag_name": flag_name,
                "feature_id": feature_id,
                "classification": classification,
                "retirement_intent": retirement_intent,
                "reasons": list(reasons),
                "evidence": evidence_copy,
            }
        )

    # Sort deterministically by flag_name so plan content is order-independent.
    normalized_flags.sort(key=lambda item: item["flag_name"])

    actions: list[dict[str, Any]] = []
    counts = {label: 0 for label in guard.VALID_CLASSIFICATIONS}

    for flag_entry in normalized_flags:
        counts[flag_entry["classification"]] += 1
        if flag_entry["classification"] == "REMOVE":
            feature_id = flag_entry["feature_id"]
            if isinstance(feature_id, bool) or not isinstance(feature_id, int) or feature_id <= 0:
                raise PlanGenerationError(
                    f"Cannot build archive action for REMOVE flag {flag_entry['flag_name']!r}: "
                    "missing positive integer 'feature_id'."
                )
            actions.append(
                {
                    "flag_name": flag_entry["flag_name"],
                    "feature_id": feature_id,
                    "action_type": "archive_flagsmith_feature",
                    "cli_command_template": f"flagsmith feature update {flag_entry['flag_name']} --archive",
                    "scope": "project_wide",
                    "affects_all_environments": True,
                    "project_wide_impact_notice": (
                        f"Archival is a Flagsmith project-level operation and affects EVERY "
                        f"environment in project '{validated_target['project']['name']}' "
                        f"(id={validated_target['project']['id']}), not only active "
                        f"environment '{validated_target['environment']['name']}' "
                        f"(id={validated_target['environment']['id']})."
                    ),
                    "reversible": True,
                    "target_classification": "REMOVE",
                    "target": copy.deepcopy(validated_target),
                    "evidence": copy.deepcopy(flag_entry["evidence"]),
                    "approval_state": {
                        "plan_approval": "REQUIRED_BEFORE_EXECUTION",
                        "archival_approval": "REQUIRED_SEPARATELY_POST_MERGE",
                        "distinct_from_plan_approval": True,
                    },
                    "prerequisites": {
                        "require_pr_merged": True,
                        "pr_status": "NOT_YET_MERGED",
                    },
                    "code_edits": [],
                    "description": (
                        f"Archive Flagsmith project feature '{flag_entry['flag_name']}' "
                        f"(id={feature_id}) across ALL environments of project "
                        f"'{validated_target['project']['name']}' (id={validated_target['project']['id']}) "
                        "after PR merge and separate post-merge archival approval."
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
        "target": validated_target,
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
    target = plan["target"]
    lines = [
        f"FlagFree cleanup plan generated (schema_version={plan['schema_version']}, base_commit={plan['base_commit']}):",
        (
            f"  Target: org={target['organisation'].get('name') or target['organisation'].get('id')} | "
            f"project={target['project']['name']} ({target['project']['id']}) | "
            f"env={target['environment']['name']} ({target['environment']['id']})"
        ),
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
            "v1.1 plans validated by guard.py."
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
        "--target-json",
        metavar="PATH",
        help="Optional path to a non-secret JSON file describing target organisation/project/environment.",
    )
    parser.add_argument("--organisation-id", type=int, metavar="ID", help="Flagsmith organisation ID.")
    parser.add_argument("--organisation-name", metavar="NAME", help="Flagsmith organisation name.")
    parser.add_argument("--project-id", type=int, metavar="ID", help="Flagsmith project ID.")
    parser.add_argument("--project-name", metavar="NAME", help="Flagsmith project name.")
    parser.add_argument("--environment-id", type=int, metavar="ID", help="Flagsmith environment ID.")
    parser.add_argument("--environment-name", metavar="NAME", help="Flagsmith environment name.")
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
        target_arg: Mapping[str, Any] | None = None
        if args.target_json is not None:
            target_arg = load_json_object(args.target_json, label="target identity")
        elif any(
            v is not None
            for v in (
                args.organisation_id,
                args.organisation_name,
                args.project_id,
                args.project_name,
                args.environment_id,
                args.environment_name,
            )
        ):
            if isinstance(report.get("target"), Mapping):
                partial_target = {
                    "organisation": {
                        k: v
                        for k, v in (
                            ("id", args.organisation_id),
                            ("name", args.organisation_name),
                        )
                        if v is not None
                    },
                    "project": {
                        k: v
                        for k, v in (
                            ("id", args.project_id),
                            ("name", args.project_name),
                        )
                        if v is not None
                    },
                    "environment": {
                        k: v
                        for k, v in (
                            ("id", args.environment_id),
                            ("name", args.environment_name),
                        )
                        if v is not None
                    },
                }
                _assert_targets_compatible(report["target"], partial_target)
            else:
                target_arg = build_target_identity(
                    organisation_id=args.organisation_id,
                    organisation_name=args.organisation_name,
                    project_id=args.project_id,
                    project_name=args.project_name,
                    environment_id=args.environment_id,
                    environment_name=args.environment_name,
                )

        plan = build_cleanup_plan(report, args.base_commit, target=target_arg)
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
