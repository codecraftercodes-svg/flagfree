"""FlagFree conservative feature-flag classification engine.

Combines a Flagsmith inventory report and a source-code scanner report to
classify each feature flag into one of: ``REMOVE``, ``KEEP``, ``REVIEW``, or
``UNKNOWN``.

Dynamic Reference Handling (Version 1 Limitation):
    The v1 source scanner (``scan.py``) reports dynamic Flagsmith calls (such as
    ``flagsmith.hasFeature(flagName)``) with ``flag_name: null`` because the
    runtime flag name cannot be determined statically. Therefore, any
    unresolved dynamic reference in the scanned repository is treated as
    potentially affecting any flag that lacks a known static source reference.
    In version 1, when any unresolved dynamic reference exists in the scan
    report, otherwise-unreferenced retirement candidates are conservatively
    classified as ``REVIEW`` rather than ``REMOVE``.

This module never modifies source files, calls Flagsmith, or infers retirement
intent from disabled flags or lifecycle stages.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence
import copy
import json
from pathlib import Path
import sys
from typing import Any

PROVISIONAL_SCHEMA_VERSION = "0.1"

CLASSIFICATION_REMOVE = "REMOVE"
CLASSIFICATION_KEEP = "KEEP"
CLASSIFICATION_REVIEW = "REVIEW"
CLASSIFICATION_UNKNOWN = "UNKNOWN"

VALID_CLASSIFICATIONS: tuple[str, ...] = (
    CLASSIFICATION_REMOVE,
    CLASSIFICATION_KEEP,
    CLASSIFICATION_REVIEW,
    CLASSIFICATION_UNKNOWN,
)


class ClassifyError(Exception):
    """Base exception for FlagFree classification failures."""


class InputLoadError(ClassifyError):
    """Raised when an input JSON file cannot be read or parsed."""


class InputValidationError(ClassifyError):
    """Raised when inventory or scan report inputs are malformed."""


def load_json(path: str | Path) -> dict[str, Any]:
    """Load and validate a UTF-8 JSON object file."""
    file_path = Path(path)
    if not file_path.exists():
        raise InputLoadError(f"Input JSON file does not exist: {file_path}")
    if not file_path.is_file():
        raise InputLoadError(f"Input path is not a file: {file_path}")

    try:
        raw = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputLoadError(f"Unable to read JSON file {file_path}: {exc}") from exc

    if not raw.strip():
        raise InputLoadError(f"Input JSON file is empty: {file_path}")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise InputLoadError(
            f"Malformed JSON in {file_path} at line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed, dict):
        raise InputValidationError(
            f"Expected JSON object in {file_path}, got {type(parsed).__name__}."
        )
    return parsed


def _validate_non_negative_int(value: Any, field_name: str, flag_name: str) -> int | None:
    """Validate optional Flagsmith integer count fields safely."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InputValidationError(
            f"Invalid {field_name!r} count for flag {flag_name!r}: {value!r}."
        )
    return value


def _build_flagsmith_evidence(
    flag_name: str,
    project_feature: Mapping[str, Any] | None,
    environment_flag: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Build structured Flagsmith evidence preserving separate enabled booleans."""
    project_enabled = (
        project_feature.get("enabled") if isinstance(project_feature, Mapping) else None
    )
    env_enabled = (
        environment_flag.get("enabled") if isinstance(environment_flag, Mapping) else None
    )
    code_refs = (
        _validate_non_negative_int(
            environment_flag.get("code_references"), "code_references", flag_name
        )
        if isinstance(environment_flag, Mapping)
        else None
    )
    segment_overrides = (
        _validate_non_negative_int(
            environment_flag.get("segment_overrides"), "segment_overrides", flag_name
        )
        if isinstance(environment_flag, Mapping)
        else None
    )
    identity_overrides = (
        _validate_non_negative_int(
            environment_flag.get("identity_overrides"), "identity_overrides", flag_name
        )
        if isinstance(environment_flag, Mapping)
        else None
    )
    lifecycle_stage = (
        environment_flag.get("lifecycle_stage")
        if isinstance(environment_flag, Mapping)
        else None
    )

    return {
        "type": "flagsmith_state",
        "feature_id": (
            project_feature.get("id")
            if isinstance(project_feature, Mapping)
            else None
        ),
        "project_feature_present": isinstance(project_feature, Mapping),
        "environment_flag_present": isinstance(environment_flag, Mapping),
        "project_feature_enabled": project_enabled,
        "environment_flag_enabled": env_enabled,
        "code_references": code_refs,
        "segment_overrides": segment_overrides,
        "identity_overrides": identity_overrides,
        "lifecycle_stage": lifecycle_stage,
    }


def _evaluate_environment_coverage(
    flag_name: str,
    environment_coverage: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Summarize and validate project-wide environment coverage for a single flag."""
    if environment_coverage is None:
        return None
    if not isinstance(environment_coverage, Mapping):
        raise InputValidationError("Inventory 'environment_coverage' must be a JSON object.")

    complete = environment_coverage.get("complete")
    if not isinstance(complete, bool):
        raise InputValidationError(
            "Inventory 'environment_coverage.complete' must be a boolean."
        )
    envs = environment_coverage.get("environments")
    if not isinstance(envs, list):
        raise InputValidationError(
            "Inventory 'environment_coverage.environments' must be a list."
        )

    missing_envs: list[str] = []
    missing_flag_envs: list[str] = []
    override_envs: list[str] = []
    code_ref_envs: list[str] = []
    enabled_envs: list[str] = []
    disabled_envs: list[str] = []
    env_summaries: list[dict[str, Any]] = []

    raw_missing = environment_coverage.get("missing_environments", [])
    if isinstance(raw_missing, list):
        for item in raw_missing:
            if isinstance(item, Mapping):
                env_label = str(item.get("name") or item.get("id") or "unknown")
                missing_envs.append(env_label)

    for idx, env_entry in enumerate(envs):
        if not isinstance(env_entry, Mapping):
            raise InputValidationError(
                f"environment_coverage.environments[{idx}] must be a JSON object."
            )
        env_name = str(env_entry.get("name") or f"env_{idx}")
        env_id = env_entry.get("id")
        inspected = bool(env_entry.get("inspected"))
        if not inspected:
            if env_name not in missing_envs:
                missing_envs.append(env_name)
            env_summaries.append(
                {
                    "id": env_id,
                    "name": env_name,
                    "inspected": False,
                    "present": False,
                }
            )
            continue

        flags_map = env_entry.get("flags")
        if not isinstance(flags_map, Mapping):
            raise InputValidationError(
                f"environment_coverage.environments[{idx}].flags must be a JSON object."
            )

        flag_rec = flags_map.get(flag_name)
        if not isinstance(flag_rec, Mapping):
            missing_flag_envs.append(env_name)
            env_summaries.append(
                {
                    "id": env_id,
                    "name": env_name,
                    "inspected": True,
                    "present": False,
                }
            )
            continue

        code_refs = _validate_non_negative_int(
            flag_rec.get("code_references"), "code_references", flag_name
        )
        seg_ovr = _validate_non_negative_int(
            flag_rec.get("segment_overrides"), "segment_overrides", flag_name
        )
        id_ovr = _validate_non_negative_int(
            flag_rec.get("identity_overrides"), "identity_overrides", flag_name
        )
        enabled = flag_rec.get("enabled")

        if code_refs is not None and code_refs > 0:
            code_ref_envs.append(env_name)
        if (seg_ovr is not None and seg_ovr > 0) or (id_ovr is not None and id_ovr > 0):
            override_envs.append(env_name)
        if enabled is True:
            enabled_envs.append(env_name)
        elif enabled is False:
            disabled_envs.append(env_name)

        env_summaries.append(
            {
                "id": env_id,
                "name": env_name,
                "inspected": True,
                "present": True,
                "enabled": enabled,
                "code_references": code_refs,
                "segment_overrides": seg_ovr,
                "identity_overrides": id_ovr,
            }
        )

    return {
        "type": "project_environment_coverage",
        "complete": bool(complete and envs and not missing_envs),
        "total_environments": len(envs),
        "inspected_environments": sum(1 for e in env_summaries if e["inspected"]),
        "missing_environments": missing_envs,
        "missing_flag_environments": missing_flag_envs,
        "code_ref_environments": code_ref_envs,
        "override_environments": override_envs,
        "enabled_environments": enabled_envs,
        "disabled_environments": disabled_envs,
        "environments": env_summaries,
    }


def classify_feature(
    feature: Mapping[str, Any],
    static_references: Sequence[Mapping[str, Any]],
    dynamic_references: Sequence[Mapping[str, Any]],
    retirement_intent: bool = False,
    *,
    environment_coverage: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a single normalized Flagsmith feature conservatively.

    Priority order:
    1. Static source references exist -> KEEP.
    2. Unresolved dynamic reference could affect the flag -> REVIEW.
    3. Incomplete or conflicting project-wide environment coverage -> REVIEW.
    4. Flagsmith code_references > 0 with no static scanner match -> REVIEW.
    5. segment_overrides > 0 or identity_overrides > 0 -> REVIEW.
    6. Explicit retirement intent with all safety preconditions met -> REMOVE.
    7. Otherwise -> UNKNOWN.
    """
    if not isinstance(feature, Mapping):
        raise InputValidationError(
            f"Feature entry must be a JSON object, got {type(feature).__name__}."
        )
    flag_name = feature.get("name")
    if not isinstance(flag_name, str) or not flag_name.strip():
        raise InputValidationError(
            "Feature entry must contain a non-empty string 'name' field."
        )

    if isinstance(static_references, (str, bytes)) or not isinstance(
        static_references, Sequence
    ):
        raise InputValidationError("static_references must be a sequence.")
    if isinstance(dynamic_references, (str, bytes)) or not isinstance(
        dynamic_references, Sequence
    ):
        raise InputValidationError("dynamic_references must be a sequence.")
    if not isinstance(retirement_intent, bool):
        raise InputValidationError("retirement_intent must be a boolean.")

    project_feature = feature.get("project_feature")
    if project_feature is not None and not isinstance(project_feature, Mapping):
        raise InputValidationError(
            f"project_feature for {flag_name!r} must be a JSON object or null."
        )
    environment_flag = feature.get("environment_flag")
    if environment_flag is not None and not isinstance(environment_flag, Mapping):
        raise InputValidationError(
            f"environment_flag for {flag_name!r} must be a JSON object or null."
        )

    matched_static: list[dict[str, Any]] = []
    for ref in static_references:
        if not isinstance(ref, Mapping):
            raise InputValidationError("Each static reference must be a JSON object.")
        if ref.get("flag_name") == flag_name:
            matched_static.append(
                {
                    "type": "static_source_reference",
                    "file": ref.get("file"),
                    "line": ref.get("line"),
                    "column": ref.get("column"),
                    "method": ref.get("method"),
                    "snippet": ref.get("snippet"),
                }
            )

    affecting_dynamic: list[dict[str, Any]] = []
    for ref in dynamic_references:
        if not isinstance(ref, Mapping):
            raise InputValidationError("Each dynamic reference must be a JSON object.")
        dyn_flag = ref.get("flag_name")
        if dyn_flag is None or dyn_flag == flag_name:
            affecting_dynamic.append(
                {
                    "type": "dynamic_source_reference",
                    "file": ref.get("file"),
                    "line": ref.get("line"),
                    "column": ref.get("column"),
                    "method": ref.get("method"),
                    "reason": ref.get("reason"),
                    "snippet": ref.get("snippet"),
                }
            )

    flagsmith_evidence = _build_flagsmith_evidence(
        flag_name, project_feature, environment_flag
    )
    coverage_evidence = _evaluate_environment_coverage(flag_name, environment_coverage)
    code_refs = flagsmith_evidence["code_references"]
    segment_overrides = flagsmith_evidence["segment_overrides"]
    identity_overrides = flagsmith_evidence["identity_overrides"]

    evidence: list[dict[str, Any]] = [
        *matched_static,
        *affecting_dynamic,
        flagsmith_evidence,
    ]
    if coverage_evidence is not None:
        evidence.append(coverage_evidence)
    reasons: list[str] = []

    coverage_issues: list[str] = []
    if coverage_evidence is not None:
        if not coverage_evidence["complete"]:
            missing_desc = ", ".join(coverage_evidence["missing_environments"]) or "unknown"
            coverage_issues.append(
                "Incomplete project-wide environment coverage; could not inspect "
                f"environment(s): {missing_desc}."
            )
        if coverage_evidence["missing_flag_environments"]:
            coverage_issues.append(
                f"Flag {flag_name!r} is missing from inspected environment(s): "
                f"{', '.join(coverage_evidence['missing_flag_environments'])}."
            )
        if coverage_evidence["code_ref_environments"]:
            coverage_issues.append(
                f"Flagsmith reports code_references > 0 in environment(s): "
                f"{', '.join(coverage_evidence['code_ref_environments'])}."
            )
        if coverage_evidence["override_environments"]:
            coverage_issues.append(
                f"Flagsmith reports active overrides in environment(s): "
                f"{', '.join(coverage_evidence['override_environments'])}."
            )
        if coverage_evidence["enabled_environments"] and (
            coverage_evidence["disabled_environments"] or retirement_intent
        ):
            coverage_issues.append(
                f"Flag {flag_name!r} remains enabled in environment(s): "
                f"{', '.join(coverage_evidence['enabled_environments'])} (archival is project-wide)."
            )

    # Rule 1: Static source reference(s) -> KEEP
    if matched_static:
        reasons.append(
            f"Found {len(matched_static)} static source reference(s) for {flag_name!r}."
        )
        if retirement_intent:
            reasons.append(
                "Explicit retirement intent is overridden because static source references remain."
            )
        if affecting_dynamic:
            reasons.append(
                f"Also observed {len(affecting_dynamic)} unresolved dynamic reference(s) in repository."
            )
        classification = CLASSIFICATION_KEEP

    # Rule 2: Unresolved dynamic reference(s) -> REVIEW
    elif affecting_dynamic:
        reasons.append(
            f"Found {len(affecting_dynamic)} unresolved dynamic source reference(s) "
            "that could affect this flag at runtime."
        )
        if retirement_intent:
            reasons.append(
                "Retirement candidate requires manual review because unresolved dynamic references exist."
            )
        classification = CLASSIFICATION_REVIEW

    # Rule 3: Project-wide environment coverage gaps, overrides, or cross-env conflicts -> REVIEW
    elif coverage_issues:
        reasons.extend(coverage_issues)
        classification = CLASSIFICATION_REVIEW

    # Rule 4: Flagsmith code_references > 0 with no scanner static reference -> REVIEW
    elif code_refs is not None and code_refs > 0:
        reasons.append(
            f"Flagsmith reports code_references={code_refs}, but source scanner found no static references."
        )
        classification = CLASSIFICATION_REVIEW

    # Rule 4: Nonzero segment or identity overrides -> REVIEW
    elif (segment_overrides is not None and segment_overrides > 0) or (
        identity_overrides is not None and identity_overrides > 0
    ):
        if segment_overrides is not None and segment_overrides > 0:
            reasons.append(
                f"Flagsmith reports {segment_overrides} active segment override(s)."
            )
        if identity_overrides is not None and identity_overrides > 0:
            reasons.append(
                f"Flagsmith reports {identity_overrides} active identity override(s)."
            )
        classification = CLASSIFICATION_REVIEW

    # Rule 6: REMOVE only when explicit intent + all zero/clean safety invariants hold
    elif (
        retirement_intent
        and project_feature is not None
        and environment_flag is not None
        and code_refs == 0
        and segment_overrides == 0
        and identity_overrides == 0
    ):
        reasons.append(
            "Explicit developer retirement intent provided and all v1 safety checks passed "
            "(0 static references, 0 unresolved dynamic references, code_references=0, "
            "segment_overrides=0, identity_overrides=0)."
        )
        classification = CLASSIFICATION_REMOVE

    # Rule 5: Insufficient evidence -> UNKNOWN
    else:
        if project_feature is None or environment_flag is None:
            reasons.append(
                "Incomplete Flagsmith inventory record (missing project or environment flag metadata)."
            )
        elif not retirement_intent:
            reasons.append(
                "No static or dynamic source references found and no explicit retirement intent supplied."
            )
        else:
            reasons.append(
                "Flagsmith override or code_references metadata is missing; cannot verify retirement safety."
            )
        classification = CLASSIFICATION_UNKNOWN

    return {
        "flag_name": flag_name,
        "classification": classification,
        "retirement_intent": retirement_intent,
        "reasons": reasons,
        "evidence": evidence,
    }


def _normalize_retirement_intents(
    retirement_intents: Iterable[str] | Mapping[str, bool] | None,
) -> set[str]:
    """Validate and normalize explicit developer retirement intents."""
    if retirement_intents is None:
        return set()
    if isinstance(retirement_intents, (str, bytes)):
        raise InputValidationError(
            "retirement_intents must be a collection of flag names or mapping, not a raw string."
        )
    if isinstance(retirement_intents, Mapping):
        selected: set[str] = set()
        for name, flag in retirement_intents.items():
            if not isinstance(name, str) or not name.strip():
                raise InputValidationError("Retirement intent flag names must be non-empty strings.")
            if not isinstance(flag, bool):
                raise InputValidationError(
                    f"Retirement intent value for {name!r} must be a boolean."
                )
            if flag:
                selected.add(name)
        return selected

    selected = set()
    for item in retirement_intents:
        if not isinstance(item, str) or not item.strip():
            raise InputValidationError(
                f"Each retirement intent flag name must be a non-empty string, got {item!r}."
            )
        selected.add(item)
    return selected


def _extract_inventory_features(inventory: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Validate and collect matched and unmatched feature records from an inventory."""
    if not isinstance(inventory, Mapping):
        raise InputValidationError(
            f"Inventory must be a JSON object, got {type(inventory).__name__}."
        )
    if "features" not in inventory or not isinstance(inventory["features"], list):
        raise InputValidationError(
            "Inventory JSON must contain a 'features' list."
        )

    normalized_records: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for idx, item in enumerate(inventory["features"]):
        if not isinstance(item, Mapping):
            raise InputValidationError(
                f"Inventory 'features[{idx}]' must be a JSON object."
            )
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise InputValidationError(
                f"Inventory 'features[{idx}]' is missing a valid 'name' string."
            )
        if name in seen_names:
            raise InputValidationError(f"Duplicate feature {name!r} in inventory.")
        seen_names.add(name)
        normalized_records.append(dict(item))

    unmatched_proj = inventory.get("unmatched_project_features", [])
    if not isinstance(unmatched_proj, list):
        raise InputValidationError(
            "Inventory 'unmatched_project_features' must be a list when provided."
        )
    for idx, item in enumerate(unmatched_proj):
        if not isinstance(item, Mapping):
            raise InputValidationError(
                f"Inventory 'unmatched_project_features[{idx}]' must be a JSON object."
            )
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise InputValidationError(
                f"Inventory 'unmatched_project_features[{idx}]' is missing a valid 'name' string."
            )
        if name in seen_names:
            raise InputValidationError(f"Duplicate feature {name!r} in inventory.")
        seen_names.add(name)
        normalized_records.append(
            {
                "name": name,
                "project_feature": dict(item),
                "environment_flag": None,
            }
        )

    unmatched_env = inventory.get("unmatched_environment_flags", [])
    if not isinstance(unmatched_env, list):
        raise InputValidationError(
            "Inventory 'unmatched_environment_flags' must be a list when provided."
        )
    for idx, item in enumerate(unmatched_env):
        if not isinstance(item, Mapping):
            raise InputValidationError(
                f"Inventory 'unmatched_environment_flags[{idx}]' must be a JSON object."
            )
        name = item.get("feature")
        if not isinstance(name, str) or not name.strip():
            raise InputValidationError(
                f"Inventory 'unmatched_environment_flags[{idx}]' is missing a valid 'feature' string."
            )
        if name in seen_names:
            raise InputValidationError(f"Duplicate feature {name!r} in inventory.")
        seen_names.add(name)
        normalized_records.append(
            {
                "name": name,
                "project_feature": None,
                "environment_flag": dict(item),
            }
        )

    return normalized_records


def _validate_scan_report(scan_report: Mapping[str, Any]) -> tuple[list[Any], list[Any]]:
    """Validate required fields on the source scan report."""
    if not isinstance(scan_report, Mapping):
        raise InputValidationError(
            f"Scan report must be a JSON object, got {type(scan_report).__name__}."
        )
    references = scan_report.get("references")
    dynamic_references = scan_report.get("dynamic_references")
    if not isinstance(references, list):
        raise InputValidationError(
            "Scan report JSON must contain a 'references' list."
        )
    if not isinstance(dynamic_references, list):
        raise InputValidationError(
            "Scan report JSON must contain a 'dynamic_references' list."
        )
    return references, dynamic_references


def classify_inventory(
    inventory: Mapping[str, Any],
    scan_report: Mapping[str, Any],
    retirement_intents: Iterable[str] | Mapping[str, bool] | None = None,
) -> dict[str, Any]:
    """Classify all flags in a Flagsmith inventory using source scan evidence."""
    features = _extract_inventory_features(inventory)
    static_refs, dynamic_refs = _validate_scan_report(scan_report)
    intents = _normalize_retirement_intents(retirement_intents)
    environment_coverage = inventory.get("environment_coverage")

    classifications: list[dict[str, Any]] = []
    summary = {label: 0 for label in VALID_CLASSIFICATIONS}

    for feature in features:
        flag_name = feature["name"]
        result = classify_feature(
            feature=feature,
            static_references=static_refs,
            dynamic_references=dynamic_refs,
            retirement_intent=(flag_name in intents),
            environment_coverage=environment_coverage,
        )
        classifications.append(result)
        summary[result["classification"]] += 1

    report: dict[str, Any] = {
        "schema_version": PROVISIONAL_SCHEMA_VERSION,
        "classifications": classifications,
        "summary": summary,
    }
    if "target" in inventory and inventory["target"] is not None:
        if not isinstance(inventory["target"], Mapping):
            raise InputValidationError(
                "Inventory 'target' must be a JSON object when provided."
            )
        report["target"] = copy.deepcopy(dict(inventory["target"]))
    if environment_coverage is not None:
        report["environment_coverage"] = {
            "complete": bool(environment_coverage.get("complete")),
            "total_environments": environment_coverage.get("total_environments", 0),
            "inspected_environments": environment_coverage.get("inspected_environments", 0),
            "missing_environments": copy.deepcopy(
                environment_coverage.get("missing_environments", [])
            ),
        }
    raw_warnings = inventory.get("warnings")
    if isinstance(raw_warnings, list) and raw_warnings:
        report["warnings"] = [str(w) for w in raw_warnings]
    return report


def save_classification_report(
    report: Mapping[str, Any],
    output_path: str | Path,
) -> Path:
    """Write a classification report dictionary to a UTF-8 JSON file."""
    if not isinstance(report, Mapping):
        raise ClassifyError(
            f"Classification report must be a mapping, got {type(report).__name__}."
        )
    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ClassifyError(
            f"Unable to write classification report to {path}: {exc}"
        ) from exc
    return path


def _format_summary(report: Mapping[str, Any], *, saved_path: Path | None = None) -> str:
    """Format a concise CLI summary of classification results."""
    summary = report.get("summary", {})
    lines = [
        f"FlagFree classification complete (provisional schema {report.get('schema_version', 'unknown')}):",
        (
            "  Summary: "
            f"REMOVE={summary.get(CLASSIFICATION_REMOVE, 0)}, "
            f"KEEP={summary.get(CLASSIFICATION_KEEP, 0)}, "
            f"REVIEW={summary.get(CLASSIFICATION_REVIEW, 0)}, "
            f"UNKNOWN={summary.get(CLASSIFICATION_UNKNOWN, 0)}"
        ),
    ]
    for item in report.get("classifications", []):
        reason_text = "; ".join(item.get("reasons", []))
        lines.append(f"  - {item['flag_name']}: {item['classification']} ({reason_text})")
    for warning in report.get("warnings", []):
        lines.append(f"  Warning: {warning}")
    if saved_path is not None:
        lines.append(f"  Saved classification report to: {saved_path}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for classify.py."""
    parser = argparse.ArgumentParser(
        prog="classify.py",
        description=(
            "FlagFree evidence-based classification engine combining Flagsmith "
            "inventory and source scanner reports."
        ),
    )
    parser.add_argument(
        "--inventory",
        required=True,
        metavar="PATH",
        help="Path to the Flagsmith inventory JSON file.",
    )
    parser.add_argument(
        "--scan-report",
        required=True,
        metavar="PATH",
        help="Path to the source scanner JSON report file.",
    )
    parser.add_argument(
        "--retire",
        action="append",
        default=[],
        metavar="FLAG_NAME",
        help="Explicitly declare developer retirement intent for FLAG_NAME (repeatable).",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="Optional file path to write the classification JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for FlagFree flag classification."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        inventory = load_json(args.inventory)
        scan_report = load_json(args.scan_report)
        report = classify_inventory(
            inventory,
            scan_report,
            retirement_intents=args.retire,
        )
        saved_path: Path | None = None
        if args.output is not None:
            saved_path = save_classification_report(report, args.output)
    except ClassifyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(_format_summary(report, saved_path=saved_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
