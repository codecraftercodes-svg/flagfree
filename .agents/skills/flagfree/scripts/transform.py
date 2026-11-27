"""FlagFree AST-based JavaScript/TypeScript feature-flag transformation planner.

Evaluates supported JS/JSX/TS/TSX source files using ``recast`` + ``@babel/parser``
(via ``ast_transform.mjs``) and generates a deterministic, approval-bound
``code_transformation`` plan containing exact before/after snippets and unified
diffs.

Safety Invariants:
- Never edits source files on disk (read-only planning only).
- Retains branches ONLY from verified, explicitly supplied environment state
  (never inferred from project-level enabled when environment state conflicts
  or is unknown).
- Refuses transformation if:
  * project and environment enabled states conflict or are unknown
  * segment overrides or identity overrides are nonzero
  * feature type is multivariate (non-standard)
  * dynamic references or unsupported AST patterns are present
  * target or feature identity is missing or secrets appear in plan data
- Distinct from the archival cleanup plan (``plan_type="code_transformation"``).
- Classification alone (``REMOVE``/``KEEP``/``REVIEW``/``UNKNOWN``) never
  authorizes code changes; explicit approval tied to the exact SHA-256 digest
  is required.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import copy
import difflib
import hashlib
import hmac
import json
import math
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import guard  # noqa: E402

TRANSFORMATION_SCHEMA_VERSION = "1.0"
TRANSFORMATION_PLAN_TYPE = "code_transformation"
AST_HELPER_PATH = SCRIPTS_DIR / "ast_transform.mjs"

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
)
EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".agents",
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        "coverage",
    }
)
DEFAULT_TIMEOUT_SECONDS = 30.0
TIMEOUT_ENV_VAR = "FLAGFREE_AST_TIMEOUT_SECONDS"
DEFAULT_MAX_FILE_SIZE_BYTES = 1_048_576


class TransformError(Exception):
    """Base exception for FlagFree AST transformation planning failures."""


class TransformInputError(TransformError):
    """Raised when input files, commit hash, or target identity are invalid."""


class TransformRefusalError(TransformError):
    """Raised when safety invariants require refusing AST transformation."""


class TransformExecutionError(TransformError):
    """Raised when the Node AST parser subprocess fails or returns invalid data."""


def _load_json_object(path: str | Path, label: str) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        raise TransformInputError(f"{label} file does not exist: {file_path}")
    try:
        raw = file_path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransformInputError(f"Unable to load {label} {file_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TransformInputError(f"{label} must be a JSON object.")
    return parsed


def validate_feature_transform_eligibility(
    feature_record: Mapping[str, Any],
    *,
    scan_report: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify Flagsmith feature state and refuse unsafe or ambiguous candidates.

    Never infers a feature value from ``project_feature.enabled`` when
    ``environment_flag.enabled`` is missing, and refuses if project and
    environment enabled values conflict.
    """
    if not isinstance(feature_record, Mapping):
        raise TransformInputError("Feature record must be a JSON object.")

    flag_name = feature_record.get("name")
    if not isinstance(flag_name, str) or not flag_name.strip():
        raise TransformInputError("Feature record is missing a valid 'name'.")

    project_feature = feature_record.get("project_feature")
    environment_flag = feature_record.get("environment_flag")
    if not isinstance(project_feature, Mapping):
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: missing project_feature state."
        )
    if not isinstance(environment_flag, Mapping):
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: missing environment_flag state."
        )

    feature_id = project_feature.get("id")
    if isinstance(feature_id, bool) or not isinstance(feature_id, int) or feature_id <= 0:
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: missing positive integer feature_id."
        )

    proj_type = project_feature.get("type")
    env_type = environment_flag.get("type")
    if proj_type != "standard" or env_type != "standard":
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: non-standard/multivariate flag "
            f"(project_type={proj_type!r}, env_type={env_type!r})."
        )

    env_enabled = environment_flag.get("enabled")
    if not isinstance(env_enabled, bool):
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: unknown environment_flag.enabled "
            f"({env_enabled!r}). Never inferring from project state."
        )

    proj_enabled = project_feature.get("enabled")
    if not isinstance(proj_enabled, bool):
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: unknown project_feature.enabled "
            f"({proj_enabled!r})."
        )

    if proj_enabled != env_enabled:
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: project_feature.enabled "
            f"({proj_enabled}) conflicts with environment_flag.enabled ({env_enabled})."
        )

    segment_overrides = environment_flag.get("segment_overrides")
    identity_overrides = environment_flag.get("identity_overrides")
    if (
        isinstance(segment_overrides, bool)
        or not isinstance(segment_overrides, int)
        or segment_overrides != 0
    ):
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: segment_overrides={segment_overrides!r} must be 0."
        )
    if (
        isinstance(identity_overrides, bool)
        or not isinstance(identity_overrides, int)
        or identity_overrides != 0
    ):
        raise TransformRefusalError(
            f"Refusing transformation for {flag_name!r}: identity_overrides={identity_overrides!r} must be 0."
        )

    if scan_report is not None:
        dynamic_refs = scan_report.get("dynamic_references", [])
        if not isinstance(dynamic_refs, list):
            raise TransformInputError("scan_report['dynamic_references'] must be a list.")
        for dyn in dynamic_refs:
            if isinstance(dyn, Mapping) and dyn.get("flag_name") in (None, flag_name):
                raise TransformRefusalError(
                    f"Refusing transformation for {flag_name!r}: unresolved dynamic reference "
                    f"detected at {dyn.get('file')}:{dyn.get('line')}."
                )

    return {
        "flag_name": flag_name,
        "feature_id": feature_id,
        "project_feature_enabled": proj_enabled,
        "environment_flag_enabled": env_enabled,
        "retained_branch": env_enabled,
        "type": "standard",
        "segment_overrides": 0,
        "identity_overrides": 0,
    }


def resolve_ast_timeout(timeout: float | None = None) -> float:
    """Resolve and validate the AST subprocess timeout in seconds."""
    if timeout is None:
        raw_env = os.environ.get(TIMEOUT_ENV_VAR)
        if raw_env is not None and raw_env.strip():
            try:
                parsed = float(raw_env.strip())
            except ValueError as exc:
                raise TransformInputError(
                    f"Invalid {TIMEOUT_ENV_VAR} value {raw_env!r}: expected positive number of seconds."
                ) from exc
            timeout = parsed
        else:
            timeout = DEFAULT_TIMEOUT_SECONDS

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise TransformInputError(
            f"AST transformation timeout must be a finite positive number of seconds, got {timeout!r}."
        )
    return float(timeout)


def transform_source(
    source: str,
    *,
    file_path: str,
    flag_name: str,
    flag_value: bool,
    timeout: float | None = None,
    node_executable: str = "node",
    helper_path: Path = AST_HELPER_PATH,
) -> dict[str, Any]:
    """Run the pinned recast+@babel/parser AST transformer on source text in-memory."""
    if not isinstance(flag_value, bool):
        raise TransformInputError("flag_value must be a boolean.")
    effective_timeout = resolve_ast_timeout(timeout)
    if not helper_path.is_file():
        raise TransformExecutionError(
            f"AST helper script not found: {helper_path}"
        )

    payload = json.dumps(
        {
            "filePath": file_path,
            "source": source,
            "flagName": flag_name,
            "flagValue": flag_value,
        },
        ensure_ascii=False,
    )

    helper_env = dict(os.environ)
    helper_env["FLAGFREE_AST_TIMEOUT_MS"] = str(max(100, int(effective_timeout * 1000)))
    helper_cwd = str(helper_path.parent) if helper_path.parent.is_dir() else None

    try:
        completed = subprocess.run(
            [node_executable, str(helper_path)],
            input=payload,
            cwd=helper_cwd,
            env=helper_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=effective_timeout,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise TransformExecutionError(
            f"Node.js executable {node_executable!r} not found on PATH."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        stderr_hint = (
            exc.stderr.decode("utf-8", errors="replace").strip()
            if isinstance(exc.stderr, bytes)
            else str(exc.stderr or "").strip()
        )
        hint_suffix = f" Partial stderr: {stderr_hint}" if stderr_hint else ""
        raise TransformExecutionError(
            f"AST transformation timed out after {effective_timeout}s on {file_path!r} "
            f"(helper={helper_path}). Failing closed; never proceeding to apply or archive.{hint_suffix}"
        ) from exc
    except OSError as exc:
        raise TransformExecutionError(
            f"Failed to execute AST helper for {file_path}: {exc}"
        ) from exc

    if completed.returncode != 0:
        detail = (completed.stderr or "").strip()
        dep_hint = ""
        if "ERR_MODULE_NOT_FOUND" in detail or "Cannot find package" in detail:
            dep_hint = (
                f" Ensure Node dependencies are installed via 'npm ci' inside {helper_path.parent}."
            )
        raise TransformExecutionError(
            f"AST helper failed for {file_path} with exit code {completed.returncode}: {detail}{dep_hint}"
        )

    stdout_text = (completed.stdout or "").strip()
    if not stdout_text:
        raise TransformExecutionError(
            f"AST helper produced empty stdout for {file_path}."
        )

    try:
        result = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise TransformExecutionError(
            f"AST helper returned invalid JSON for {file_path}: {exc}"
        ) from exc

    if not isinstance(result, dict):
        raise TransformExecutionError(
            f"AST helper returned unexpected structure for {file_path}."
        )

    if not result.get("ok"):
        raise TransformRefusalError(
            f"{result.get('message', 'AST transformation refused')} "
            f"({file_path}:{result.get('line', 1)}:{result.get('column', 1)}, "
            f"reason={result.get('refusal_reason')})"
        )

    return result


def _collect_source_files(
    root: str | Path,
    *,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE_BYTES,
) -> dict[str, str]:
    """Read supported JS/JSX/TS/TSX files under root deterministically without mutations."""
    root_path = Path(root)
    if not root_path.exists() or not root_path.is_dir():
        raise TransformInputError(f"Source root directory does not exist: {root_path}")

    sources: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_path, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in EXCLUDED_DIRS and not (current_dir / d).is_symlink()
        ]
        for fname in sorted(filenames):
            fpath = current_dir / fname
            if fpath.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            if fpath.is_symlink():
                raise TransformRefusalError(
                    f"Refusing symlinked source file: {fpath.relative_to(root_path).as_posix()}"
                )
            if fpath.stat().st_size > max_file_size:
                raise TransformRefusalError(
                    f"Refusing oversized source file: {fpath.relative_to(root_path).as_posix()}"
                )
            rel = fpath.relative_to(root_path).as_posix()
            try:
                sources[rel] = fpath.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise TransformInputError(f"Unable to read {rel}: {exc}") from exc

    return sources


def _compute_unified_diff(rel_path: str, before: str, after: str) -> str:
    diff_lines = list(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            lineterm="\n",
        )
    )
    return "".join(diff_lines)


def _strip_digest_for_hashing(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Return a canonical copy of the transformation plan excluding plan_digest itself."""
    clone = copy.deepcopy(dict(plan))
    approval = clone.get("approval")
    if isinstance(approval, dict):
        approval.pop("plan_digest", None)
    return clone


def calculate_transformation_digest(plan: Mapping[str, Any]) -> str:
    """Calculate the SHA-256 digest of the canonical transformation plan content."""
    hashable = _strip_digest_for_hashing(plan)
    return guard.calculate_plan_digest(hashable)


def build_transformation_plan(
    inventory: Mapping[str, Any],
    flag_name: str,
    source_files: Mapping[str, str],
    base_commit: str,
    *,
    scan_report: Mapping[str, Any] | None = None,
    classification_report: Mapping[str, Any] | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Build a deterministic, approval-bound AST transformation plan without writing files."""
    effective_timeout = resolve_ast_timeout(timeout)
    if not isinstance(inventory, Mapping):
        raise TransformInputError("inventory must be a JSON object.")
    if not isinstance(flag_name, str) or not flag_name.strip():
        raise TransformInputError("flag_name must be a non-empty string.")
    if not isinstance(base_commit, str) or not base_commit.strip() or any(
        ch.isspace() for ch in base_commit
    ):
        raise TransformInputError(
            f"base_commit must be a non-empty commit string without whitespace, got {base_commit!r}."
        )

    try:
        guard._scan_for_secrets(inventory, "inventory")
        target = guard._validate_target_identity(
            copy.deepcopy(dict(inventory["target"])) if isinstance(inventory.get("target"), Mapping) else inventory.get("target"),
            "inventory.target",
        )
    except guard.PlanValidationError as exc:
        raise TransformInputError(f"Invalid inventory target identity: {exc}") from exc

    features = inventory.get("features")
    if not isinstance(features, list):
        raise TransformInputError("inventory must contain a 'features' list.")

    matched_records = [
        item for item in features if isinstance(item, Mapping) and item.get("name") == flag_name
    ]
    if len(matched_records) != 1:
        raise TransformRefusalError(
            f"Flag {flag_name!r} was not uniquely resolved in inventory['features'] "
            f"(matched {len(matched_records)})."
        )

    verified_state = validate_feature_transform_eligibility(
        matched_records[0],
        scan_report=scan_report,
    )

    classification_label: str | None = None
    if isinstance(classification_report, Mapping):
        for cls_item in classification_report.get("classifications", []):
            if isinstance(cls_item, Mapping) and cls_item.get("flag_name") == flag_name:
                classification_label = cls_item.get("classification")
                break

    transformations: list[dict[str, Any]] = []
    file_diffs: list[dict[str, Any]] = []
    parser_info: dict[str, Any] | None = None

    for rel_path in sorted(source_files):
        original_src = source_files[rel_path]
        result = transform_source(
            original_src,
            file_path=rel_path,
            flag_name=flag_name,
            flag_value=verified_state["retained_branch"],
            timeout=effective_timeout,
        )
        if parser_info is None and isinstance(result.get("parser"), dict):
            parser_info = result["parser"]

        if result.get("transformed"):
            new_src = result["source"]
            diff_text = _compute_unified_diff(rel_path, original_src, new_src)
            file_transforms = result.get("transformations", [])
            file_diffs.append(
                {
                    "file": rel_path,
                    "original_sha256": hashlib.sha256(
                        original_src.encode("utf-8")
                    ).hexdigest(),
                    "expected_output_sha256": hashlib.sha256(
                        new_src.encode("utf-8")
                    ).hexdigest(),
                    "line_ending": "CRLF" if "\r\n" in original_src else "LF",
                    "transformation_count": len(file_transforms),
                    "unified_diff": diff_text,
                }
            )
            for item in file_transforms:
                transformations.append(
                    {
                        "file": rel_path,
                        "line": item["line"],
                        "column": item["column"],
                        "pattern": item["pattern"],
                        "retained_branch": item["retained_branch"],
                        "before": item["before"],
                        "after": item["after"],
                        "evidence": {
                            "method": "flagsmith.hasFeature",
                            "argument": flag_name,
                            "environment_flag_enabled": verified_state[
                                "environment_flag_enabled"
                            ],
                        },
                    }
                )

    if parser_info is None:
        # Query parser metadata when zero source files were passed
        probe = transform_source(
            "",
            file_path="probe.js",
            flag_name=flag_name,
            flag_value=verified_state["retained_branch"],
            timeout=effective_timeout,
        )
        parser_info = probe["parser"]

    transformations.sort(key=lambda t: (t["file"], t["line"], t["column"]))
    file_diffs.sort(key=lambda d: d["file"])

    status = "READY_FOR_APPROVAL" if transformations else "NO_TRANSFORMATIONS"
    explanation = (
        f"Proposed {len(transformations)} AST transformation(s) across "
        f"{len(file_diffs)} file(s) for flag '{flag_name}' "
        f"(retained_branch={verified_state['retained_branch']})."
        if transformations
        else f"No transformable AST references found for flag '{flag_name}'."
    )

    plan: dict[str, Any] = {
        "schema_version": TRANSFORMATION_SCHEMA_VERSION,
        "plan_type": TRANSFORMATION_PLAN_TYPE,
        "base_commit": base_commit,
        "target": target,
        "flag": {
            "flag_name": flag_name,
            "feature_id": verified_state["feature_id"],
            "classification": classification_label,
            "verified_state": verified_state,
        },
        "parser": parser_info,
        "transformations": transformations,
        "file_diffs": file_diffs,
        "approval": {
            "requires_explicit_approval": True,
            "classification_sufficient": False,
            "digest_algorithm": "sha256",
        },
        "summary": {
            "total_files_scanned": len(source_files),
            "files_with_changes": len(file_diffs),
            "total_transformations": len(transformations),
            "status": status,
            "explanation": explanation,
        },
    }

    digest = calculate_transformation_digest(plan)
    plan["approval"]["plan_digest"] = digest

    try:
        guard._scan_for_secrets(plan, "transformation_plan")
    except guard.PlanValidationError as exc:
        raise TransformInputError(str(exc)) from exc

    return plan


def plan_directory_transformation(
    inventory: Mapping[str, Any],
    flag_name: str,
    root: str | Path,
    base_commit: str,
    *,
    scan_report: Mapping[str, Any] | None = None,
    classification_report: Mapping[str, Any] | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Scan a directory of source files and build a transformation plan without edits."""
    source_files = _collect_source_files(root)
    return build_transformation_plan(
        inventory,
        flag_name,
        source_files,
        base_commit,
        scan_report=scan_report,
        classification_report=classification_report,
        timeout=timeout,
    )


def validate_safe_relative_path(rel_path: Any) -> str:
    """Validate that a plan file path is a safe, relative JS/TS path."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise TransformInputError("Target file path must be a non-empty string.")
    if "\\" in rel_path or rel_path.startswith("/") or ":" in rel_path:
        raise TransformInputError(
            f"Unsafe or non-relative file path in plan: {rel_path!r}."
        )
    posix_path = PurePosixPath(rel_path)
    if posix_path.is_absolute() or ".." in posix_path.parts or "." in posix_path.parts:
        raise TransformInputError(
            f"Path traversal or non-canonical relative path rejected: {rel_path!r}."
        )
    if posix_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise TransformInputError(
            f"Unsupported file extension in plan path {rel_path!r}."
        )
    return rel_path


def verify_transformation_plan(
    plan: Mapping[str, Any],
    *,
    approval_digest: str | None = None,
    current_commit: str | None = None,
) -> str:
    """Verify transformation plan structure, explicit approval semantics, and digest."""
    if not isinstance(plan, Mapping):
        raise TransformInputError("Transformation plan must be a JSON object.")
    if plan.get("plan_type") != TRANSFORMATION_PLAN_TYPE:
        raise TransformInputError(
            f"Expected plan_type={TRANSFORMATION_PLAN_TYPE!r}, got {plan.get('plan_type')!r}."
        )
    if plan.get("schema_version") != TRANSFORMATION_SCHEMA_VERSION:
        raise TransformInputError(
            f"Unsupported transformation schema_version {plan.get('schema_version')!r}."
        )

    try:
        guard._scan_for_secrets(plan, "transformation_plan")
        guard._validate_target_identity(plan.get("target"), "target")
        guard._require_commit_str(plan.get("base_commit"), "base_commit")
    except guard.PlanValidationError as exc:
        raise TransformInputError(str(exc)) from exc

    flag_block = plan.get("flag")
    if not isinstance(flag_block, Mapping):
        raise TransformInputError("Transformation plan is missing 'flag' block.")
    if not isinstance(flag_block.get("flag_name"), str) or not flag_block["flag_name"].strip():
        raise TransformInputError("Transformation plan 'flag.flag_name' must be a non-empty string.")
    fid = flag_block.get("feature_id")
    if isinstance(fid, bool) or not isinstance(fid, int) or fid <= 0:
        raise TransformInputError("Transformation plan 'flag.feature_id' must be a positive integer.")
    verified_state = flag_block.get("verified_state")
    if not isinstance(verified_state, Mapping):
        raise TransformInputError("Transformation plan is missing 'flag.verified_state'.")
    retained = verified_state.get("retained_branch")
    if not isinstance(retained, bool):
        raise TransformInputError("Transformation plan 'verified_state.retained_branch' must be boolean.")
    if (
        verified_state.get("environment_flag_enabled") is not retained
        or verified_state.get("project_feature_enabled") is not retained
        or verified_state.get("type") != "standard"
        or verified_state.get("segment_overrides") != 0
        or verified_state.get("identity_overrides") != 0
    ):
        raise TransformRefusalError(
            "Transformation plan contains unsafe, conflicting, or non-standard verified_state."
        )

    file_diffs = plan.get("file_diffs")
    if not isinstance(file_diffs, list):
        raise TransformInputError("Transformation plan 'file_diffs' must be a list.")
    seen_files: set[str] = set()
    for idx, diff_entry in enumerate(file_diffs):
        if not isinstance(diff_entry, Mapping):
            raise TransformInputError(f"file_diffs[{idx}] must be a JSON object.")
        safe_rel = validate_safe_relative_path(diff_entry.get("file"))
        if safe_rel in seen_files:
            raise TransformInputError(f"Duplicate file entry {safe_rel!r} in file_diffs.")
        seen_files.add(safe_rel)
        try:
            guard.validate_digest_format(diff_entry.get("original_sha256"))
            guard.validate_digest_format(diff_entry.get("expected_output_sha256"))
        except guard.DigestError as exc:
            raise TransformInputError(
                f"Invalid file SHA-256 hash in file_diffs[{idx}] ({safe_rel}): {exc}"
            ) from exc
        if not isinstance(diff_entry.get("unified_diff"), str):
            raise TransformInputError(f"file_diffs[{idx}].unified_diff must be a string.")

    approval = plan.get("approval")
    if not isinstance(approval, Mapping):
        raise TransformInputError("Transformation plan is missing 'approval' block.")
    if approval.get("requires_explicit_approval") is not True:
        raise TransformRefusalError(
            "Transformation plan must require explicit approval."
        )
    if approval.get("classification_sufficient") is not False:
        raise TransformRefusalError(
            "Classification alone must never authorize code transformations."
        )

    embedded_digest = approval.get("plan_digest")
    try:
        normalized_embedded = guard.validate_digest_format(embedded_digest)
    except guard.DigestError as exc:
        raise TransformInputError(str(exc)) from exc

    recomputed = calculate_transformation_digest(plan)
    if not hmac.compare_digest(recomputed, normalized_embedded):
        raise TransformRefusalError(
            "Transformation plan digest mismatch: plan has been modified."
        )

    if approval_digest is not None:
        try:
            normalized_approval = guard.validate_digest_format(approval_digest)
        except guard.DigestError as exc:
            raise TransformRefusalError(str(exc)) from exc
        if not hmac.compare_digest(recomputed, normalized_approval):
            raise TransformRefusalError(
                "Provided approval digest does not match transformation plan digest."
            )

    if current_commit is not None:
        try:
            guard.verify_base_commit(plan, current_commit)
        except guard.GuardError as exc:
            raise TransformRefusalError(str(exc)) from exc

    return recomputed


def save_transformation_plan(plan: Mapping[str, Any], output_path: str | Path) -> Path:
    """Write a transformation plan JSON file to disk (never modifies source code)."""
    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(plan, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise TransformError(f"Unable to write transformation plan to {path}: {exc}") from exc
    return path


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for transform.py."""
    parser = argparse.ArgumentParser(
        prog="transform.py",
        description=(
            "FlagFree AST-based JavaScript/TypeScript transformation planner "
            "(read-only: generates proposed diffs and approval-bound plan)."
        ),
    )
    parser.add_argument("--inventory", required=True, metavar="PATH", help="Path to inventory.json.")
    parser.add_argument("--flag", required=True, metavar="FLAG_NAME", help="Target feature flag name.")
    parser.add_argument("--root", required=True, metavar="DIR", help="Source directory to analyze.")
    parser.add_argument("--base-commit", required=True, metavar="COMMIT", help="Current Git base commit.")
    parser.add_argument("--scan-report", metavar="PATH", help="Optional scan-report.json path.")
    parser.add_argument("--classification", metavar="PATH", help="Optional classification report path.")
    parser.add_argument(
        "--timeout",
        type=float,
        metavar="SECONDS",
        help=f"Per-file AST helper timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}, or {TIMEOUT_ENV_VAR}).",
    )
    parser.add_argument("--output", metavar="PATH", help="Optional path to save the transformation plan JSON.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for read-only AST transformation planning."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        inventory = _load_json_object(args.inventory, "inventory")
        scan_report = (
            _load_json_object(args.scan_report, "scan report")
            if args.scan_report is not None
            else None
        )
        cls_report = (
            _load_json_object(args.classification, "classification report")
            if args.classification is not None
            else None
        )
        plan = plan_directory_transformation(
            inventory,
            args.flag,
            args.root,
            args.base_commit,
            scan_report=scan_report,
            classification_report=cls_report,
            timeout=args.timeout,
        )
        saved_path: Path | None = None
        if args.output is not None:
            saved_path = save_transformation_plan(plan, args.output)
    except TransformError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    summary = plan["summary"]
    print(
        f"FlagFree transformation plan ready (flag={args.flag}, "
        f"digest={plan['approval']['plan_digest']}, "
        f"transformations={summary['total_transformations']}, "
        f"files={summary['files_with_changes']})"
    )
    if saved_path is not None:
        print(f"  Saved transformation plan to: {saved_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
