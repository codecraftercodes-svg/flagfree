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


_REDACTED_CLI_FLAGS = frozenset(
    {
        "-e",
        "--environment",
        "--api-key",
        "--token",
        "-t",
        "--secret",
        "-k",
    }
)


def _extract_passed_secrets(cmd: Sequence[str]) -> list[str]:
    """Return sensitive option values present in a CLI argv sequence."""
    secrets: list[str] = []
    idx = 0
    while idx < len(cmd):
        token = cmd[idx]
        lowered = token.lower()
        if lowered in _REDACTED_CLI_FLAGS and idx + 1 < len(cmd):
            secrets.append(cmd[idx + 1])
            idx += 2
            continue
        if "=" in token:
            opt, _, val = token.partition("=")
            if opt.lower() in _REDACTED_CLI_FLAGS and val:
                secrets.append(val)
        idx += 1
    return secrets


def _format_redacted_command(cmd: Sequence[str]) -> str:
    """Format CLI arguments while redacting any environment keys or tokens."""
    redacted: list[str] = []
    idx = 0
    while idx < len(cmd):
        token = cmd[idx]
        lowered = token.lower()
        if lowered in _REDACTED_CLI_FLAGS and idx + 1 < len(cmd):
            redacted.append(token)
            redacted.append("<REDACTED>")
            idx += 2
            continue
        if "=" in token:
            opt, _, val = token.partition("=")
            if opt.lower() in _REDACTED_CLI_FLAGS and val:
                redacted.append(f"{opt}=<REDACTED>")
                idx += 1
                continue
        redacted.append(token)
        idx += 1
    return " ".join(redacted)


def _redact_secrets_in_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub secret values and known token patterns from error messages."""
    redacted = text
    for secret in extra_secrets:
        if isinstance(secret, str) and secret:
            redacted = redacted.replace(secret, "<REDACTED>")
    for pattern in _SECRET_VALUE_PATTERNS:
        redacted = pattern.sub("<REDACTED>", redacted)
    return redacted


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
    redacted_cmd = _format_redacted_command(cmd)
    passed_secrets = _extract_passed_secrets(cmd)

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
            f"Flagsmith CLI command {redacted_cmd!r} timed out after {timeout}s."
        ) from exc
    except OSError as exc:
        safe_err = _redact_secrets_in_text(str(exc), passed_secrets)
        raise FlagsmithCommandError(
            f"Failed to execute Flagsmith CLI command {redacted_cmd!r}: {safe_err}"
        ) from exc

    if completed.returncode != 0:
        stderr_summary = _redact_secrets_in_text(
            (completed.stderr or "").strip(), passed_secrets
        )
        detail = f": {stderr_summary}" if stderr_summary else ""
        raise FlagsmithCommandError(
            f"Flagsmith CLI command {redacted_cmd!r} failed with exit code "
            f"{completed.returncode}{detail}"
        )

    stdout = (completed.stdout or "").strip()
    if not stdout:
        raise FlagsmithResponseError(
            f"Flagsmith CLI command {redacted_cmd!r} returned empty output."
        )

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise FlagsmithResponseError(
            f"Flagsmith CLI command {redacted_cmd!r} returned invalid JSON at "
            f"line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed, (list, dict)):
        raise FlagsmithResponseError(
            f"Unexpected top-level JSON structure from {redacted_cmd!r}: "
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


def _fetch_target_context(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
    warnings_out: list[str] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Resolve verified target identity and return raw project environment records in memory."""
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
    if not _is_positive_int(project_selector):
        raise FlagsmithTargetError(
            "Active Flagsmith project ID in 'flagsmith config --json' must be a positive integer."
        )
    project_name_hint = project_cfg.get("name")

    org_selector = org_cfg.get("value") if isinstance(org_cfg, Mapping) else None
    org_name_hint = org_cfg.get("name") if isinstance(org_cfg, Mapping) else None
    if org_selector is not None and not _is_positive_int(org_selector):
        raise FlagsmithTargetError(
            "Active Flagsmith organisation ID in 'flagsmith config --json' must be a positive integer."
        )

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
        isinstance(project_name_hint, str)
        and project_name_hint.strip()
        and project_identity["name"] != project_name_hint
    ):
        warning_msg = (
            f"Target project display name mismatch for authoritative project ID "
            f"{project_identity['id']}: flagsmith config reports {project_name_hint!r}, "
            f"while Flagsmith project list reports {project_identity['name']!r}. "
            f"Using authoritative project identity (id={project_identity['id']}, "
            f"name={project_identity['name']!r})."
        )
        if warnings_out is not None:
            warnings_out.append(warning_msg)

    project_org_id = matched_project.get("organisation")
    if not _is_positive_int(project_org_id):
        raise FlagsmithTargetError(
            f"Missing or invalid organisation ID for project {project_identity['name']!r} "
            f"(id={project_identity['id']})."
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

    if org_identity["id"] != project_org_id:
        raise FlagsmithTargetError(
            f"Configured organisation id={org_identity['id']} does not match "
            f"project organisation id={project_org_id}."
        )

    if (
        isinstance(org_name_hint, str)
        and org_name_hint.strip()
        and org_identity["name"] != org_name_hint
    ):
        warning_msg = (
            f"Target organisation display name mismatch for authoritative organisation ID "
            f"{org_identity['id']}: flagsmith config reports {org_name_hint!r}, "
            f"while Flagsmith organisation list reports {org_identity['name']!r}. "
            f"Using authoritative organisation identity (id={org_identity['id']}, "
            f"name={org_identity['name']!r})."
        )
        if warnings_out is not None:
            warnings_out.append(warning_msg)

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
    return target, envs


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
    target, _envs = _fetch_target_context(timeout=timeout, executable=executable)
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
    environment_key: str | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> list[dict[str, Any]]:
    """Fetch environment-level flag states via ``flagsmith flag list --json``."""
    args: tuple[str, ...]
    label: str
    if environment_key is None:
        args = FLAG_LIST_ARGS
        label = "flagsmith flag list --json"
    else:
        if not isinstance(environment_key, str) or not environment_key.strip():
            raise FlagsmithCommandError("environment_key must be a non-empty string.")
        args = (*FLAG_LIST_ARGS, "-e", environment_key)
        label = "flagsmith flag list --json -e <REDACTED>"

    payload = run_flagsmith_command(
        args,
        timeout=timeout,
        executable=executable,
    )
    return _validate_record_list(
        payload,
        command_label=label,
        key_field="feature",
    )


def fetch_project_environment_coverage(
    project_id: int,
    *,
    env_records: Sequence[Mapping[str, Any]] | None = None,
    pre_fetched_flags_by_env_id: Mapping[int, Sequence[Mapping[str, Any]]] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Inspect flag state and overrides across every environment of the target project.

    Uses ``flagsmith environment list --json`` and ``flagsmith flag list --json -e <api_key>``
    in memory only. API keys are never persisted or included in errors.
    """
    if not _is_positive_int(project_id):
        raise FlagsmithTargetError(
            f"project_id must be a positive integer, got {project_id!r}."
        )

    if env_records is None:
        envs_raw = run_flagsmith_command(
            ENVIRONMENT_LIST_ARGS,
            timeout=timeout,
            executable=executable,
        )
        all_envs = _validate_record_list(
            envs_raw, command_label="flagsmith environment list --json"
        )
    else:
        all_envs = _validate_record_list(
            list(env_records), command_label="flagsmith environment list --json"
        )

    project_envs = [rec for rec in all_envs if rec.get("project") == project_id]
    project_envs.sort(
        key=lambda rec: (
            rec.get("id") if isinstance(rec.get("id"), int) else 0,
            str(rec.get("name") or ""),
        )
    )

    pre_fetched = pre_fetched_flags_by_env_id or {}
    env_summaries: list[dict[str, Any]] = []
    missing_environments: list[dict[str, Any]] = []

    for rec in project_envs:
        identity = _extract_identity_fields(rec, "environment")
        env_id = identity["id"]
        entry: dict[str, Any] = {
            **identity,
            "inspected": False,
            "flag_count": 0,
            "flags": {},
        }

        if env_id in pre_fetched:
            raw_flags = copy.deepcopy(list(pre_fetched[env_id]))
            try:
                indexed = _index_by_key(
                    raw_flags,
                    key_field="feature",
                    record_label=f"environment {identity['name']!r} flag",
                )
            except InventoryError as exc:
                entry["error"] = str(exc)
                missing_environments.append({**identity, "reason": str(exc)})
            else:
                flags_map = {
                    name: {k: v for k, v in flag_rec.items() if k != "feature"}
                    for name, flag_rec in sorted(indexed.items())
                }
                _assert_no_secrets(flags_map, f"environment_coverage.{identity['name']}.flags")
                entry["inspected"] = True
                entry["flag_count"] = len(flags_map)
                entry["flags"] = flags_map
            env_summaries.append(entry)
            continue

        api_key = rec.get("api_key")
        if not isinstance(api_key, str) or not api_key.strip():
            reason = "missing_environment_api_key"
            entry["error"] = "Environment record lacks an API key for CLI inspection."
            missing_environments.append({**identity, "reason": reason})
            env_summaries.append(entry)
            continue

        try:
            env_flags = fetch_environment_flags(
                environment_key=api_key,
                timeout=timeout,
                executable=executable,
            )
            indexed = _index_by_key(
                env_flags,
                key_field="feature",
                record_label=f"environment {identity['name']!r} flag",
            )
        except InventoryError as exc:
            safe_err = _redact_secrets_in_text(str(exc), [api_key])
            entry["error"] = safe_err
            missing_environments.append({**identity, "reason": safe_err})
        else:
            flags_map = {
                name: {k: v for k, v in flag_rec.items() if k != "feature"}
                for name, flag_rec in sorted(indexed.items())
            }
            _assert_no_secrets(flags_map, f"environment_coverage.{identity['name']}.flags")
            entry["inspected"] = True
            entry["flag_count"] = len(flags_map)
            entry["flags"] = flags_map

        env_summaries.append(entry)

    complete = bool(env_summaries) and not missing_environments
    coverage: dict[str, Any] = {
        "project_id": project_id,
        "complete": complete,
        "total_environments": len(env_summaries),
        "inspected_environments": sum(1 for item in env_summaries if item["inspected"]),
        "missing_environments": missing_environments,
        "environments": env_summaries,
        "commands": [
            "flagsmith environment list --json",
            "flagsmith flag list --json -e <REDACTED>",
        ],
    }
    if not env_summaries:
        coverage["reason"] = "no_project_environments_found"

    _assert_no_secrets(coverage, "environment_coverage")
    return coverage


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
    environment_coverage: Mapping[str, Any] | None = None,
    warnings: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Join project features and environment flags into the provisional inventory format.

    - Joins records by feature name (``project_feature["name"]`` ==
      ``environment_flag["feature"]``).
    - Preserves separate ``enabled`` booleans on ``project_feature`` and
      ``environment_flag`` without collapsing them.
    - Preserves unmatched records and unknown fields without inferring removal or
      archival eligibility.
    - When ``target`` is supplied, attaches verified non-secret target identity.
    - When ``environment_coverage`` is supplied, attaches project-wide environment
      coverage records without credentials.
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
    if environment_coverage is not None:
        coverage_copy = copy.deepcopy(dict(environment_coverage))
        _assert_no_secrets(coverage_copy, "environment_coverage")
        inventory["environment_coverage"] = coverage_copy
        inventory["source"]["coverage_commands"] = [
            "flagsmith environment list --json",
            "flagsmith flag list --json -e <REDACTED>",
        ]
    if warnings is not None:
        inventory["warnings"] = [str(item) for item in warnings]

    _assert_no_secrets(inventory, "inventory")
    return inventory


def collect_inventory(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Collect target identity, project-wide environment coverage, and normalized inventory."""
    target_warnings: list[str] = []
    target, env_records = _fetch_target_context(
        timeout=timeout,
        executable=executable,
        warnings_out=target_warnings,
    )
    features = fetch_features(timeout=timeout, executable=executable)
    environment_flags = fetch_environment_flags(
        timeout=timeout,
        executable=executable,
    )
    environment_coverage = fetch_project_environment_coverage(
        target["project"]["id"],
        env_records=env_records,
        pre_fetched_flags_by_env_id={target["environment"]["id"]: environment_flags},
        timeout=timeout,
        executable=executable,
    )
    return normalize_inventory(
        features,
        environment_flags,
        target=target,
        environment_coverage=environment_coverage,
        warnings=target_warnings,
    )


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

    warnings = inventory.get("warnings", [])
    if warnings:
        lines.append(f"  Warnings: {len(warnings)}")
        for warning in warnings:
            lines.append(f"    - {warning}")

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
