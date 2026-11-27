"""FlagFree read-only Flagsmith inventory collector.

Executes read-only Flagsmith CLI v2.0.0 commands:
- ``flagsmith config --json`` (in-memory only; raw config is never stored)
- ``flagsmith project list --json``
- ``flagsmith organisation list --json``
- ``flagsmith environment list --json``
- ``flagsmith feature list --json``
- ``flagsmith flag list --json``

Validates and normalizes responses into a provisional inventory containing
non-secret ``target`` identity (organisation, project, environment), project
features, and environment flag states.

This module never performs Flagsmith write/archive operations, never uses
``shell=True``, and never stores or prints SDK keys, API keys, or credentials.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import copy
import hmac
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

PROVISIONAL_SCHEMA_VERSION = "0.1"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_EXECUTABLE = "flagsmith"

CONFIG_ARGS: tuple[str, ...] = ("config", "--json")
ORGANISATION_LIST_ARGS: tuple[str, ...] = ("organisation", "list", "--json")
PROJECT_LIST_ARGS: tuple[str, ...] = ("project", "list", "--json")
ENVIRONMENT_LIST_ARGS: tuple[str, ...] = ("environment", "list", "--json")
FEATURE_LIST_ARGS: tuple[str, ...] = ("feature", "list", "--json")
FLAG_LIST_ARGS: tuple[str, ...] = ("flag", "list", "--json")

# Guardrail against accidental mutating CLI invocations.
_DISALLOWED_VERBS = frozenset(
    {
        "archive",
        "unarchive",
        "create",
        "update",
        "delete",
        "remove",
        "enable",
        "disable",
        "set",
        "login",
        "logout",
        "auth",
    }
)

_SECRET_KEY_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "environment_key",
        "env_key",
        "client_key",
        "server_key",
        "sdk_key",
        "access_token",
        "auth_token",
        "refresh_token",
        "bearer_token",
        "token",
        "secret",
        "secret_key",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "credentials",
        "authorization",
    }
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bser\.[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    ),
)


class InventoryError(Exception):
    """Base exception for Flagsmith inventory collection failures."""


class FlagsmithNotFoundError(InventoryError):
    """Raised when the Flagsmith CLI executable cannot be found."""


class FlagsmithTimeoutError(InventoryError):
    """Raised when a Flagsmith CLI command exceeds the configured timeout."""


class FlagsmithCommandError(InventoryError):
    """Raised when a Flagsmith CLI command fails or is disallowed."""


class FlagsmithResponseError(InventoryError):
    """Raised when Flagsmith CLI output is invalid JSON or has an unexpected shape."""


class FlagsmithTargetError(InventoryError):
    """Raised when active organisation/project/environment identity is missing, ambiguous, or inconsistent."""


def _assert_no_secrets(obj: Any, path: str = "inventory") -> None:
    """Defense-in-depth check ensuring no credentials/keys are persisted in inventory."""
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            key_str = str(key)
            if key_str.lower().replace("-", "_") in _SECRET_KEY_NAMES:
                raise InventoryError(
                    f"Refusing to persist prohibited credential field {key_str!r} at {path}.{key_str}."
                )
            _assert_no_secrets(value, f"{path}.{key_str}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_secrets(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        for pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(obj):
                raise InventoryError(
                    f"Refusing to persist potential secret value at {path}."
                )


def _normalize_cli_args(args: Sequence[str], executable: str) -> list[str]:
    """Validate CLI argument sequence and ensure a list command without shell=True."""
    if isinstance(args, (str, bytes)) or not isinstance(args, Sequence):
        raise FlagsmithCommandError(
            "Flagsmith CLI arguments must be provided as a sequence of strings, not a raw string."
        )
    if not args:
        raise FlagsmithCommandError("Flagsmith CLI arguments must not be empty.")

    cleaned: list[str] = []
    for item in args:
        if not isinstance(item, str) or not item.strip():
            raise FlagsmithCommandError(
                f"Each Flagsmith CLI argument must be a non-empty string, got {item!r}."
            )
        cleaned.append(item)

    if cleaned[0] == executable:
        sub_args = cleaned[1:]
    else:
        sub_args = cleaned

    if not sub_args:
        raise FlagsmithCommandError("Flagsmith CLI subcommand must not be empty.")

    for token in sub_args:
        if token.lower() in _DISALLOWED_VERBS:
            raise FlagsmithCommandError(
                f"Refusing potentially mutating Flagsmith CLI argument: {token!r}."
            )

    return [executable, *sub_args]


def run_flagsmith_command(
    args: Sequence[str],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> list[Any] | dict[str, Any]:
    """Execute a read-only Flagsmith CLI command and return parsed JSON output."""
    if timeout <= 0:
        raise FlagsmithCommandError(f"Timeout must be positive, got {timeout!r}.")

    cmd = _normalize_cli_args(args, executable)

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
        raise FlagsmithNotFoundError(
            f"Flagsmith CLI executable {executable!r} was not found. "
            "Ensure Flagsmith CLI v2.0.0 is installed and available on PATH."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise FlagsmithTimeoutError(
            f"Flagsmith CLI command {' '.join(cmd)!r} timed out after {timeout}s."
        ) from exc
    except OSError as exc:
        raise FlagsmithCommandError(
            f"Failed to execute Flagsmith CLI command {' '.join(cmd)!r}: {exc}"
        ) from exc

    if completed.returncode != 0:
        stderr_summary = (completed.stderr or "").strip()
        detail = f": {stderr_summary}" if stderr_summary else ""
        raise FlagsmithCommandError(
            f"Flagsmith CLI command {' '.join(cmd)!r} failed with exit code "
            f"{completed.returncode}{detail}"
        )

    stdout = (completed.stdout or "").strip()
    if not stdout:
        raise FlagsmithResponseError(
            f"Flagsmith CLI command {' '.join(cmd)!r} returned empty output."
        )

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise FlagsmithResponseError(
            f"Flagsmith CLI command {' '.join(cmd)!r} returned invalid JSON at "
            f"line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed, (list, dict)):
        raise FlagsmithResponseError(
            f"Unexpected top-level JSON structure from {' '.join(cmd)!r}: "
            f"expected list or object, got {type(parsed).__name__}."
        )

    return parsed


def _validate_record_list(
    payload: Any,
    *,
    command_label: str,
    key_field: str | None = None,
) -> list[dict[str, Any]]:
    """Validate that CLI JSON output is a list of dicts (optionally checking key_field)."""
    if not isinstance(payload, list):
        raise FlagsmithResponseError(
            f"Unexpected top-level JSON structure from {command_label!r}: "
            f"expected list, got {type(payload).__name__}."
        )

    validated: list[dict[str, Any]] = []
    for idx, item in enumerate(payload):
        if not isinstance(item, dict):
            raise FlagsmithResponseError(
                f"Unexpected item at index {idx} from {command_label!r}: "
                f"expected JSON object, got {type(item).__name__}."
            )
        if key_field is not None:
            key_val = item.get(key_field)
            if not isinstance(key_val, str) or not key_val.strip():
                raise FlagsmithResponseError(
                    f"Record at index {idx} from {command_label!r} is missing a "
                    f"non-empty string {key_field!r} field."
                )
        validated.append(item)

    return validated


def _is_positive_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value > 0


def _extract_identity_fields(record: Mapping[str, Any], label: str) -> dict[str, Any]:
    """Extract only stable non-secret identity fields (id, uuid, name)."""
    rec_id = record.get("id")
    rec_name = record.get("name")
    rec_uuid = record.get("uuid")

    if not _is_positive_int(rec_id):
        raise FlagsmithTargetError(
            f"Flagsmith {label} record is missing a positive integer 'id'."
        )
    if not isinstance(rec_name, str) or not rec_name.strip():
        raise FlagsmithTargetError(
            f"Flagsmith {label} record (id={rec_id}) is missing a non-empty 'name'."
        )

    identity: dict[str, Any] = {
        "id": rec_id,
        "name": rec_name,
    }
    if isinstance(rec_uuid, str) and rec_uuid.strip():
        identity["uuid"] = rec_uuid
    return identity


def _resolve_single_by_id_or_name(
    records: Sequence[Mapping[str, Any]],
    *,
    selector: Any,
    label: str,
) -> Mapping[str, Any]:
    """Match exactly one record by stable ID (preferred) or exact name."""
    if _is_positive_int(selector):
        matches = [rec for rec in records if rec.get("id") == selector]
    elif isinstance(selector, str) and selector.strip():
        matches = [rec for rec in records if rec.get("name") == selector]
    else:
        raise FlagsmithTargetError(
            f"Missing or invalid {label} selector in active Flagsmith CLI config."
        )

    if not matches:
        raise FlagsmithTargetError(
            f"Active Flagsmith {label} could not be resolved from CLI records."
        )
    if len(matches) > 1:
        raise FlagsmithTargetError(
            f"Ambiguous Flagsmith {label} resolution: matched {len(matches)} records."
        )
    return matches[0]


def _resolve_environment_record(
    env_records: Sequence[Mapping[str, Any]],
    *,
    env_name_hint: Any,
    env_key_from_config: Any,
) -> Mapping[str, Any]:
    """Resolve the single active environment without ever exposing its SDK key."""
    has_name = isinstance(env_name_hint, str) and bool(env_name_hint.strip())
    has_key = isinstance(env_key_from_config, str) and bool(env_key_from_config.strip())

    if not has_name and not has_key:
        raise FlagsmithTargetError(
            "Missing active Flagsmith environment identity in CLI configuration."
        )

    matches: list[Mapping[str, Any]]
    if has_name:
        matches = [rec for rec in env_records if rec.get("name") == env_name_hint]
        if len(matches) > 1 and has_key:
            key_matches = [
                rec
                for rec in matches
                if isinstance(rec.get("api_key"), str)
                and hmac.compare_digest(rec["api_key"], env_key_from_config)
            ]
            if key_matches:
                matches = key_matches
    else:
        matches = [
            rec
            for rec in env_records
            if isinstance(rec.get("api_key"), str)
            and hmac.compare_digest(rec["api_key"], env_key_from_config)
        ]

    if not matches:
        raise FlagsmithTargetError(
            "Active Flagsmith environment could not be resolved from environment list."
        )
    if len(matches) > 1:
        raise FlagsmithTargetError(
            f"Ambiguous Flagsmith environment resolution: matched {len(matches)} environments."
        )

    return matches[0]


def fetch_target_identity(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Resolve non-secret Flagsmith organisation, project, and environment target identity.

    Uses read-only CLI commands (``config``, ``project list``, ``organisation list``,
    ``environment list``), verifies that the resolved environment belongs to the
    resolved project, and discards all credentials, SDK keys, and raw config output.
    """
    config_payload = run_flagsmith_command(
        CONFIG_ARGS,
        timeout=timeout,
        executable=executable,
    )
    if not isinstance(config_payload, dict):
        raise FlagsmithResponseError(
            "Unexpected top-level JSON structure from 'flagsmith config --json': expected object."
        )

    project_cfg = config_payload.get("project")
    org_cfg = config_payload.get("organisation")
    env_cfg = config_payload.get("environment")

    if not isinstance(project_cfg, Mapping) or project_cfg.get("value") is None:
        raise FlagsmithTargetError(
            "Missing active project configuration in 'flagsmith config --json'."
        )
    if not isinstance(env_cfg, Mapping):
        raise FlagsmithTargetError(
            "Missing active environment configuration in 'flagsmith config --json'."
        )

    project_selector = project_cfg.get("value")
    project_name_hint = project_cfg.get("name")
    org_selector = org_cfg.get("value") if isinstance(org_cfg, Mapping) else None
    env_name_hint = env_cfg.get("name")
    env_key_from_config = env_cfg.get("value")

    projects_raw = run_flagsmith_command(
        PROJECT_LIST_ARGS,
        timeout=timeout,
        executable=executable,
    )
    projects = _validate_record_list(
        projects_raw, command_label="flagsmith project list --json"
    )
    matched_project = _resolve_single_by_id_or_name(
        projects,
        selector=project_selector,
        label="project",
    )
    project_identity = _extract_identity_fields(matched_project, "project")

    if (
        _is_positive_int(project_selector)
        and isinstance(project_name_hint, str)
        and project_name_hint.strip()
        and matched_project.get("name") != project_name_hint
    ):
        raise FlagsmithTargetError(
            "Configured project name conflicts with project ID lookup in Flagsmith."
        )

    project_org_id = matched_project.get("organisation")
    if not _is_positive_int(project_org_id) and org_selector is None:
        raise FlagsmithTargetError(
            f"Missing organisation identity for project {project_identity['name']!r}."
        )

    orgs_raw = run_flagsmith_command(
        ORGANISATION_LIST_ARGS,
        timeout=timeout,
        executable=executable,
    )
    orgs = _validate_record_list(
        orgs_raw, command_label="flagsmith organisation list --json"
    )
    effective_org_selector = (
        org_selector if org_selector is not None else project_org_id
    )
    matched_org = _resolve_single_by_id_or_name(
        orgs,
        selector=effective_org_selector,
        label="organisation",
    )
    org_identity = _extract_identity_fields(matched_org, "organisation")

    if _is_positive_int(project_org_id) and org_identity["id"] != project_org_id:
        raise FlagsmithTargetError(
            f"Configured organisation id={org_identity['id']} does not match "
            f"project organisation id={project_org_id}."
        )

    envs_raw = run_flagsmith_command(
        ENVIRONMENT_LIST_ARGS,
        timeout=timeout,
        executable=executable,
    )
    envs = _validate_record_list(
        envs_raw, command_label="flagsmith environment list --json"
    )
    matched_env = _resolve_environment_record(
        envs,
        env_name_hint=env_name_hint,
        env_key_from_config=env_key_from_config,
    )
    env_identity = _extract_identity_fields(matched_env, "environment")

    env_project_id = matched_env.get("project")
    if not _is_positive_int(env_project_id) or env_project_id != project_identity["id"]:
        raise FlagsmithTargetError(
            f"Environment {env_identity['name']!r} (id={env_identity['id']}) belongs to "
            f"project id={env_project_id!r}, expected project id={project_identity['id']}."
        )

    target = {
        "provider": "flagsmith",
        "organisation": org_identity,
        "project": project_identity,
        "environment": env_identity,
    }
    _assert_no_secrets(target, "target")
    return target


def fetch_features(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> list[dict[str, Any]]:
    """Fetch project-level feature definitions via ``flagsmith feature list --json``."""
    payload = run_flagsmith_command(
        FEATURE_LIST_ARGS,
        timeout=timeout,
        executable=executable,
    )
    return _validate_record_list(
        payload,
        command_label="flagsmith feature list --json",
        key_field="name",
    )


def fetch_environment_flags(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> list[dict[str, Any]]:
    """Fetch environment-level flag states via ``flagsmith flag list --json``."""
    payload = run_flagsmith_command(
        FLAG_LIST_ARGS,
        timeout=timeout,
        executable=executable,
    )
    return _validate_record_list(
        payload,
        command_label="flagsmith flag list --json",
        key_field="feature",
    )


def _index_by_key(
    records: Sequence[Mapping[str, Any]],
    *,
    key_field: str,
    record_label: str,
) -> dict[str, dict[str, Any]]:
    """Index records by feature name without mutating inputs."""
    if isinstance(records, (str, bytes)) or not isinstance(records, Sequence):
        raise FlagsmithResponseError(
            f"{record_label} must be a list of JSON objects, got {type(records).__name__}."
        )

    indexed: dict[str, dict[str, Any]] = {}
    for idx, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise FlagsmithResponseError(
                f"{record_label} item at index {idx} must be a JSON object, "
                f"got {type(record).__name__}."
            )
        name = record.get(key_field)
        if not isinstance(name, str) or not name.strip():
            raise FlagsmithResponseError(
                f"{record_label} item at index {idx} is missing a non-empty "
                f"string {key_field!r} field."
            )
        if name in indexed:
            raise FlagsmithResponseError(
                f"Duplicate {record_label} record found for feature {name!r}."
            )
        indexed[name] = copy.deepcopy(dict(record))

    return indexed


def normalize_inventory(
    features: Sequence[Mapping[str, Any]],
    environment_flags: Sequence[Mapping[str, Any]],
    *,
    target: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Join project features and environment flags into the provisional inventory format.

    - Joins records by feature name (``project_feature["name"]`` ==
      ``environment_flag["feature"]``).
    - Preserves separate ``enabled`` booleans on ``project_feature`` and
      ``environment_flag`` without collapsing them.
    - Preserves unmatched records and unknown fields without inferring removal or
      archival eligibility.
    - When ``target`` is supplied, attaches verified non-secret target identity.
    """
    project_by_name = _index_by_key(
        features,
        key_field="name",
        record_label="project feature",
    )
    env_by_name = _index_by_key(
        environment_flags,
        key_field="feature",
        record_label="environment flag",
    )

    matched_features: list[dict[str, Any]] = []
    unmatched_project_features: list[dict[str, Any]] = []
    unmatched_environment_flags: list[dict[str, Any]] = []

    for name in sorted(project_by_name):
        project_record = project_by_name[name]
        if name in env_by_name:
            env_record = env_by_name[name]
            project_body = {k: v for k, v in project_record.items() if k != "name"}
            env_body = {k: v for k, v in env_record.items() if k != "feature"}
            matched_features.append(
                {
                    "name": name,
                    "project_feature": project_body,
                    "environment_flag": env_body,
                }
            )
        else:
            unmatched_project_features.append(project_record)

    for name in sorted(env_by_name):
        if name not in project_by_name:
            unmatched_environment_flags.append(env_by_name[name])

    inventory: dict[str, Any] = {
        "schema_version": PROVISIONAL_SCHEMA_VERSION,
        "source": {
            "tool": "flagsmith-cli",
            "commands": [
                "flagsmith feature list --json",
                "flagsmith flag list --json",
            ],
        },
        "features": matched_features,
        "unmatched_project_features": unmatched_project_features,
        "unmatched_environment_flags": unmatched_environment_flags,
    }
    if target is not None:
        target_copy = copy.deepcopy(dict(target))
        _assert_no_secrets(target_copy, "target")
        inventory["target"] = target_copy
        inventory["source"]["target_commands"] = [
            "flagsmith config --json",
            "flagsmith project list --json",
            "flagsmith organisation list --json",
            "flagsmith environment list --json",
        ]

    _assert_no_secrets(inventory, "inventory")
    return inventory


def collect_inventory(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Collect target identity and normalize Flagsmith feature/flag inventory."""
    target = fetch_target_identity(timeout=timeout, executable=executable)
    features = fetch_features(timeout=timeout, executable=executable)
    environment_flags = fetch_environment_flags(
        timeout=timeout,
        executable=executable,
    )
    return normalize_inventory(features, environment_flags, target=target)


def save_inventory(
    inventory: Mapping[str, Any],
    output_path: str | Path,
) -> Path:
    """Write a normalized inventory dictionary to a UTF-8 JSON file."""
    if not isinstance(inventory, Mapping):
        raise InventoryError(
            f"Inventory must be a mapping, got {type(inventory).__name__}."
        )
    _assert_no_secrets(inventory, "inventory")

    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(inventory, indent=2, ensure_ascii=False) + "\n"
        path.write_text(serialized, encoding="utf-8")
    except OSError as exc:
        raise InventoryError(
            f"Unable to write inventory to {path}: {exc}"
        ) from exc

    return path


def _format_summary(
    inventory: Mapping[str, Any],
    *,
    saved_path: Path | None = None,
) -> str:
    """Format a concise, credential-free inventory summary for CLI output."""
    matched = inventory.get("features", [])
    unmatched_proj = inventory.get("unmatched_project_features", [])
    unmatched_env = inventory.get("unmatched_environment_flags", [])

    lines = [
        f"Flagsmith inventory collected (provisional schema {inventory.get('schema_version', 'unknown')}):",
    ]
    target = inventory.get("target")
    if isinstance(target, Mapping):
        org = target.get("organisation", {})
        proj = target.get("project", {})
        env = target.get("environment", {})
        lines.append(
            f"  Target: org={org.get('name')} ({org.get('id')}) | "
            f"project={proj.get('name')} ({proj.get('id')}) | "
            f"env={env.get('name')} ({env.get('id')})"
        )

    lines.extend(
        [
            f"  Matched features: {len(matched)}",
            f"  Unmatched project features: {len(unmatched_proj)}",
            f"  Unmatched environment flags: {len(unmatched_env)}",
        ]
    )

    if matched:
        names = ", ".join(item["name"] for item in matched)
        lines.append(f"  Features: {names}")

    if saved_path is not None:
        lines.append(f"  Saved inventory to: {saved_path}")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for inventory.py."""
    parser = argparse.ArgumentParser(
        prog="inventory.py",
        description=(
            "FlagFree read-only Flagsmith inventory collector "
            "(uses Flagsmith CLI v2.0.0)."
        ),
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="Optional file path to write the normalized JSON inventory.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        metavar="SECONDS",
        help=f"CLI command timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for FlagFree read-only inventory collection."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        inventory = collect_inventory(timeout=args.timeout)
        saved_path: Path | None = None
        if args.output is not None:
            saved_path = save_inventory(inventory, args.output)
    except InventoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(_format_summary(inventory, saved_path=saved_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
