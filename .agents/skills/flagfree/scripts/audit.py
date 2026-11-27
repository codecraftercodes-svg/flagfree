"""FlagFree tamper-evident append-only JSON Lines audit logger.

Records structured lifecycle events with UTC timestamps, secret redaction,
SHA-256 hash chaining, and optional external checkpoint verification.

Security Model & Limitations:
- Append-only JSONL writes (never overwrites prior audit events).
- Redacts access tokens, API keys, environment keys, raw Flagsmith config,
  and secret CLI arguments before hashing and writing.
- Each event records ``sequence``, ``previous_event_hash``, and canonical
  ``event_hash`` (SHA-256 over canonical UTF-8 JSON excluding ``event_hash``).
- External checkpoint files store ``event_count`` and ``head_hash`` (with zero
  secrets) so log truncation, deletion, or prefix rewriting is detected.
- Limitation: A local hash chain and local checkpoint file do not provide full
  remote tamper-resistance against an attacker who can write both files on the
  same host; replicate checkpoints or events to an external WORM/remote store
  for stronger guarantees.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import copy
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

DEFAULT_AUDIT_LOG_PATH = Path("flagfree-audit.jsonl")
DEFAULT_CHECKPOINT_PATH = Path("flagfree-audit.checkpoint.json")
CHECKPOINT_SCHEMA_VERSION = "1.0"
GENESIS_HASH = "0" * 64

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
        "configpath",
        "sdkapiurl",
    }
)

_SECRET_STRING_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bser\.[A-Za-z0-9]{12,}\b"), "[REDACTED_FLAGSMITH_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{16,}\b"
        ),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]{10,}=*"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(\b(?:FLAGSMITH_(?:API_KEY|TOKEN|SECRET|ENVIRONMENT)|API_KEY|ACCESS_TOKEN|SECRET_KEY|PASSWORD)\s*=\s*)\S+"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"((?:^|\s)(?:-e|--environment|--token|--api-key)\s+)\S+"),
        r"\1[REDACTED]",
    ),
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class AuditError(Exception):
    """Base exception for FlagFree audit logging failures."""


class AuditIntegrityError(AuditError):
    """Raised when the audit hash chain or checkpoint validation fails."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def redact_string(value: str) -> str:
    """Redact potential credentials, environment keys, and tokens from a string."""
    cleaned = value
    for pattern, replacement in _SECRET_STRING_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def sanitize_audit_value(value: Any) -> Any:
    """Recursively redact sensitive keys, raw config structures, and secret strings."""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            norm = key_str.lower().replace("-", "_")
            if norm in _SECRET_KEY_NAMES:
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = sanitize_audit_value(v)
        return sanitized
    if isinstance(value, list):
        return [sanitize_audit_value(item) for item in value]
    if isinstance(value, str):
        return redact_string(value)
    return value


def compute_event_hash(event: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hash of an audit event excluding `event_hash`."""
    payload = {k: v for k, v in event.items() if k != "event_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def load_audit_events(audit_path: str | Path) -> list[dict[str, Any]]:
    """Read raw JSONL audit events from disk without mutating the file."""
    path = Path(audit_path)
    if not path.exists():
        return []
    if not path.is_file():
        raise AuditError(f"Audit log path is not a regular file: {path}")

    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"Unable to read audit log {path}: {exc}") from exc

    events: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(raw_lines, start=1):
        if not raw_line.strip():
            raise AuditIntegrityError(
                f"Audit log {path} contains unexpected blank line at line {line_no}."
            )
        try:
            parsed = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise AuditIntegrityError(
                f"Malformed JSON in audit log {path} at line {line_no}: {exc.msg}"
            ) from exc
        if not isinstance(parsed, dict):
            raise AuditIntegrityError(
                f"Audit log line {line_no} in {path} is not a JSON object."
            )
        events.append(parsed)
    return events


def load_audit_checkpoint(checkpoint_path: str | Path) -> dict[str, Any]:
    """Load and validate an external audit checkpoint file."""
    cp_path = Path(checkpoint_path)
    if not cp_path.exists():
        raise AuditError(f"Audit checkpoint file does not exist: {cp_path}")
    if not cp_path.is_file():
        raise AuditError(f"Audit checkpoint path is not a regular file: {cp_path}")

    try:
        parsed = json.loads(cp_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuditIntegrityError(
            f"Unable to load audit checkpoint {cp_path}: {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise AuditIntegrityError("Audit checkpoint must be a JSON object.")

    if parsed.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
        raise AuditIntegrityError(
            f"Unsupported audit checkpoint schema_version {parsed.get('schema_version')!r}."
        )
    count = parsed.get("event_count")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise AuditIntegrityError(f"Invalid checkpoint event_count: {count!r}.")

    head_hash = parsed.get("head_hash")
    if not isinstance(head_hash, str) or not _SHA256_RE.fullmatch(head_hash):
        raise AuditIntegrityError(f"Invalid checkpoint head_hash: {head_hash!r}.")

    return parsed


def save_audit_checkpoint(
    audit_path: str | Path,
    checkpoint_path: str | Path,
) -> dict[str, Any]:
    """Verify the audit chain and atomically save a secret-free external checkpoint."""
    status = verify_audit_chain(audit_path)
    cp_path = Path(checkpoint_path)
    cp_path.parent.mkdir(parents=True, exist_ok=True)

    checkpoint = sanitize_audit_value(
        {
            "schema_version": CHECKPOINT_SCHEMA_VERSION,
            "audit_log_name": Path(audit_path).name,
            "event_count": status["event_count"],
            "head_hash": status["head_hash"],
            "updated_at_utc": _utc_now_iso(),
        }
    )

    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".flagfree_cp_",
            dir=str(cp_path.parent),
        )
        tmp_path = Path(tmp_name)
        data = (json.dumps(checkpoint, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, cp_path)
    except OSError as exc:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise AuditError(f"Unable to write audit checkpoint {cp_path}: {exc}") from exc

    return checkpoint


def verify_audit_chain(
    audit_path: str | Path,
    *,
    checkpoint_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify hash-chain continuity, sequence numbering, and optional checkpoint."""
    events = load_audit_events(audit_path)
    expected_prev = GENESIS_HASH

    for idx, event in enumerate(events):
        seq = event.get("sequence")
        if isinstance(seq, bool) or seq != idx:
            raise AuditIntegrityError(
                f"Audit sequence gap or mismatch at index {idx}: "
                f"expected sequence={idx}, got {seq!r} (possible missing or reordered event)."
            )

        prev_hash = event.get("previous_event_hash")
        if not isinstance(prev_hash, str) or not hmac.compare_digest(
            prev_hash.lower(), expected_prev.lower()
        ):
            raise AuditIntegrityError(
                f"Audit chain break at sequence {idx}: "
                f"previous_event_hash={prev_hash!r}, expected={expected_prev!r}."
            )

        recorded_hash = event.get("event_hash")
        if not isinstance(recorded_hash, str) or len(recorded_hash) != 64:
            raise AuditIntegrityError(
                f"Audit event at sequence {idx} is missing a valid 64-char event_hash."
            )

        recomputed = compute_event_hash(event)
        if not hmac.compare_digest(recomputed.lower(), recorded_hash.lower()):
            raise AuditIntegrityError(
                f"Tampered audit event detected at sequence {idx}: "
                f"recorded event_hash={recorded_hash}, recomputed={recomputed}."
            )

        expected_prev = recomputed

    checkpoint_verified = False
    checkpoint_count: int | None = None
    if checkpoint_path is not None:
        cp = load_audit_checkpoint(checkpoint_path)
        checkpoint_count = cp["event_count"]
        cp_head = cp["head_hash"].lower()

        if len(events) < checkpoint_count:
            raise AuditIntegrityError(
                f"Truncated or missing audit log detected: log contains {len(events)} "
                f"event(s), but external checkpoint expects at least {checkpoint_count}."
            )

        if checkpoint_count == 0:
            if not hmac.compare_digest(cp_head, GENESIS_HASH):
                raise AuditIntegrityError(
                    "Audit checkpoint head_hash mismatch for empty log."
                )
        else:
            at_cp_hash = events[checkpoint_count - 1]["event_hash"].lower()
            if not hmac.compare_digest(at_cp_hash, cp_head):
                raise AuditIntegrityError(
                    f"Audit log diverges from external checkpoint at sequence "
                    f"{checkpoint_count - 1}: log={at_cp_hash}, checkpoint={cp_head}."
                )
        checkpoint_verified = True

    return {
        "valid": True,
        "event_count": len(events),
        "head_hash": expected_prev,
        "audit_path": str(audit_path),
        "checkpoint_verified": checkpoint_verified,
        "checkpoint_event_count": checkpoint_count,
    }


def append_audit_event(
    audit_path: str | Path,
    *,
    event_type: str,
    result: str,
    plan_digest: str | None = None,
    transformation_approval_digest: str | None = None,
    archival_approval_digest: str | None = None,
    organisation_id: int | str | None = None,
    project_id: int | None = None,
    environment_id: int | None = None,
    feature_id: int | None = None,
    feature_name: str | None = None,
    pr_number: int | None = None,
    pr_url: str | None = None,
    pr_merge_status: str | None = None,
    pre_archive_verification: str | None = None,
    post_archive_verification: str | None = None,
    cli_command: str | None = None,
    failure_reason: str | None = None,
    details: Mapping[str, Any] | None = None,
    timestamp_utc: str | None = None,
    checkpoint_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify existing chain (and optional checkpoint) and append a sanitized event."""
    if not isinstance(event_type, str) or not event_type.strip():
        raise AuditError("event_type must be a non-empty string.")
    if not isinstance(result, str) or not result.strip():
        raise AuditError("result must be a non-empty string.")

    path = Path(audit_path)
    active_cp = (
        checkpoint_path
        if checkpoint_path is not None and Path(checkpoint_path).exists()
        else None
    )
    chain_status = verify_audit_chain(path, checkpoint_path=active_cp)
    sequence = chain_status["event_count"]
    prev_hash = chain_status["head_hash"]

    raw_event: dict[str, Any] = {
        "sequence": sequence,
        "timestamp_utc": timestamp_utc or _utc_now_iso(),
        "event_type": event_type,
        "plan_digest": plan_digest,
        "transformation_approval_digest": transformation_approval_digest,
        "archival_approval_digest": archival_approval_digest,
        "organisation_id": organisation_id,
        "project_id": project_id,
        "environment_id": environment_id,
        "feature_id": feature_id,
        "feature_name": feature_name,
        "pr_number": pr_number,
        "pr_url": pr_url,
        "pr_merge_status": pr_merge_status,
        "pre_archive_verification": pre_archive_verification,
        "post_archive_verification": post_archive_verification,
        "cli_command": cli_command,
        "result": result,
        "failure_reason": failure_reason,
        "details": copy.deepcopy(dict(details)) if details is not None else {},
        "previous_event_hash": prev_hash,
    }

    sanitized_event = sanitize_audit_value(raw_event)
    sanitized_event["event_hash"] = compute_event_hash(sanitized_event)

    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(sanitized_event, sort_keys=True, ensure_ascii=False) + "\n"
    try:
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise AuditError(f"Unable to append audit event to {path}: {exc}") from exc

    if checkpoint_path is not None:
        save_audit_checkpoint(path, checkpoint_path)

    return sanitized_event


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for audit.py."""
    parser = argparse.ArgumentParser(
        prog="audit.py",
        description="FlagFree tamper-evident JSONL audit log verifier and viewer.",
    )
    parser.add_argument(
        "--audit-log",
        default=str(DEFAULT_AUDIT_LOG_PATH),
        metavar="PATH",
        help=f"Path to JSONL audit log (default: {DEFAULT_AUDIT_LOG_PATH}).",
    )
    parser.add_argument(
        "--checkpoint",
        metavar="PATH",
        help="Optional external checkpoint JSON file for truncation/tamper verification.",
    )
    parser.add_argument(
        "--write-checkpoint",
        action="store_true",
        help="Verify the audit log and write/update the checkpoint file specified by --checkpoint.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify the audit log hash chain (and checkpoint if provided).",
    )
    parser.add_argument(
        "--show",
        action="store_true",
        help="Print all sanitized audit events.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for audit log verification and inspection."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.write_checkpoint:
            if not args.checkpoint:
                raise AuditError("--write-checkpoint requires --checkpoint PATH.")
            cp = save_audit_checkpoint(args.audit_log, args.checkpoint)
            print(
                f"OK: audit checkpoint saved (events={cp['event_count']}, "
                f"head_hash={cp['head_hash']})"
            )
            return 0

        status = verify_audit_chain(args.audit_log, checkpoint_path=args.checkpoint)
        if args.show:
            for event in load_audit_events(args.audit_log):
                print(json.dumps(event, ensure_ascii=False))
        else:
            cp_msg = (
                f", checkpoint_verified=True (cp_events={status['checkpoint_event_count']})"
                if status["checkpoint_verified"]
                else ""
            )
            print(
                f"OK: audit chain valid (events={status['event_count']}, "
                f"head_hash={status['head_hash']}{cp_msg})"
            )
    except AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
