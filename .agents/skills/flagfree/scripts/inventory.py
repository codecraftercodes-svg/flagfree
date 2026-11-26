"""FlagFree read-only Flagsmith inventory collector.

Executes read-only Flagsmith CLI v2.0.0 commands (`flagsmith feature list --json`
and `flagsmith flag list --json`), validates and normalizes the JSON responses
into a provisional schema, and optionally writes the inventory to disk.

This module never performs Flagsmith write/archive operations, never uses
``shell=True``, and never prints credentials or environment keys.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import copy
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

PROVISIONAL_SCHEMA_VERSION = "0.1"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_EXECUTABLE = "flagsmith"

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
    """Execute a read-only Flagsmith CLI command and return parsed JSON output.

    Args:
        args: Argument list passed to the Flagsmith CLI (for example,
            ``["feature", "list", "--json"]``).
        timeout: Subprocess timeout in seconds.
        executable: Flagsmith CLI executable name or path.

    Returns:
        Parsed JSON value (list or dict).

    Raises:
        FlagsmithNotFoundError: If the CLI executable is missing.
        FlagsmithTimeoutError: If the command times out.
        FlagsmithCommandError: If the command exits non-zero or args are invalid.
        FlagsmithResponseError: If stdout is empty, invalid JSON, or not a list/dict.
    """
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
    key_field: str,
) -> list[dict[str, Any]]:
    """Validate that CLI JSON output is a list of dicts containing a string key."""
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
        key_val = item.get(key_field)
        if not isinstance(key_val, str) or not key_val.strip():
            raise FlagsmithResponseError(
                f"Record at index {idx} from {command_label!r} is missing a "
                f"non-empty string {key_field!r} field."
            )
        validated.append(item)

    return validated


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
) -> dict[str, Any]:
    """Join project features and environment flags into the provisional inventory format.

    - Joins records by feature name (``project_feature["name"]`` ==
      ``environment_flag["feature"]``).
    - Preserves separate ``enabled`` booleans on ``project_feature`` and
      ``environment_flag`` without collapsing them.
    - Preserves unmatched records and unknown fields without inferring removal or
      archival eligibility.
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

    return {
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


def collect_inventory(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    executable: str = DEFAULT_EXECUTABLE,
) -> dict[str, Any]:
    """Collect and normalize the current Flagsmith feature and flag inventory."""
    features = fetch_features(timeout=timeout, executable=executable)
    environment_flags = fetch_environment_flags(
        timeout=timeout,
        executable=executable,
    )
    return normalize_inventory(features, environment_flags)


def save_inventory(
    inventory: Mapping[str, Any],
    output_path: str | Path,
) -> Path:
    """Write a normalized inventory dictionary to a UTF-8 JSON file."""
    if not isinstance(inventory, Mapping):
        raise InventoryError(
            f"Inventory must be a mapping, got {type(inventory).__name__}."
        )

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
        f"  Matched features: {len(matched)}",
        f"  Unmatched project features: {len(unmatched_proj)}",
        f"  Unmatched environment flags: {len(unmatched_env)}",
    ]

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
