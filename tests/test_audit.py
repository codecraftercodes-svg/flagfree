"""Unit tests for FlagFree's tamper-evident JSONL audit logger (scripts/audit.py)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT_DIR / ".agents" / "skills" / "flagfree" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit  # noqa: E402


class AuditTests(unittest.TestCase):
    """Test hash-chain integrity, tamper/missing-event detection, redaction, and append-only writes."""

    def test_hash_chain_validity_and_append_only_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "flagfree-audit.jsonl"

            e0 = audit.append_audit_event(
                log_path,
                event_type="PLAN_APPROVED",
                result="SUCCESS",
                plan_digest="a" * 64,
                organisation_id=42135,
                project_id=56426,
                environment_id=120700,
                feature_id=305010,
                feature_name="promo_banner",
            )
            e1 = audit.append_audit_event(
                log_path,
                event_type="FLAGSMITH_FEATURE_ARCHIVED",
                result="SUCCESS",
                plan_digest="a" * 64,
                transformation_approval_digest="b" * 64,
                archival_approval_digest="a" * 64,
                organisation_id=42135,
                project_id=56426,
                environment_id=120700,
                feature_id=305010,
                feature_name="promo_banner",
                pr_number=77,
                pr_url="https://github.com/codecraftercodes-svg/flagfree/pull/77",
                pr_merge_status="MERGED",
                pre_archive_verification="PASS",
                post_archive_verification="PASS",
                cli_command="flagsmith feature update promo_banner --archive",
            )

            self.assertEqual(e0["sequence"], 0)
            self.assertEqual(e0["previous_event_hash"], audit.GENESIS_HASH)
            self.assertEqual(e1["sequence"], 1)
            self.assertEqual(e1["previous_event_hash"], e0["event_hash"])

            # Verify append-only: line 0 was not modified by writing line 1
            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0]), e0)

            status = audit.verify_audit_chain(log_path)
            self.assertTrue(status["valid"])
            self.assertEqual(status["event_count"], 2)
            self.assertEqual(status["head_hash"], e1["event_hash"])
            self.assertEqual(audit.main(["--audit-log", str(log_path), "--verify"]), 0)

    def test_tampered_event_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            audit.append_audit_event(
                log_path,
                event_type="ARCHIVAL_ATTEMPT",
                result="REFUSED",
                feature_name="promo_banner",
                failure_reason="PR not merged",
            )
            audit.append_audit_event(
                log_path,
                event_type="FLAGSMITH_FEATURE_ARCHIVED",
                result="SUCCESS",
                feature_name="promo_banner",
            )

            lines = log_path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[0])
            tampered["result"] = "SUCCESS"
            lines[0] = json.dumps(tampered)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            with self.assertRaises(audit.AuditIntegrityError):
                audit.verify_audit_chain(log_path)
            self.assertEqual(audit.main(["--audit-log", str(log_path), "--verify"]), 1)

            # Refuses to append onto a tampered log
            with self.assertRaises(audit.AuditIntegrityError):
                audit.append_audit_event(
                    log_path, event_type="NEW", result="SUCCESS"
                )

    def test_missing_event_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            for i in range(3):
                audit.append_audit_event(
                    log_path,
                    event_type=f"EVENT_{i}",
                    result="SUCCESS",
                )

            lines = log_path.read_text(encoding="utf-8").splitlines()
            # Delete middle event (sequence 1)
            log_path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")

            with self.assertRaises(audit.AuditIntegrityError):
                audit.verify_audit_chain(log_path)

    def test_secret_redaction_in_audit_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            event = audit.append_audit_event(
                log_path,
                event_type="ARCHIVAL_FAILED",
                result="FAILED",
                cli_command="flagsmith feature update promo_banner -e ser.SecretClientKey123456 --archive",
                failure_reason="Auth failed with Bearer SecretBearerTokenValue123 and ghp_SecretGitHubTokenValue123456",
                details={
                    "api_key": "secret-api-key",
                    "environment_key": "secret-env-key",
                    "access_token": "secret-access-token",
                    "configPath": "D:\\secret\\flagsmith.json",
                    "safe_note": "retained metadata",
                },
            )

            raw_file = log_path.read_text(encoding="utf-8")
            for secret in (
                "ser.SecretClientKey123456",
                "SecretBearerTokenValue123",
                "ghp_SecretGitHubTokenValue123456",
                "secret-api-key",
                "secret-env-key",
                "secret-access-token",
                "D:\\secret\\flagsmith.json",
            ):
                self.assertNotIn(secret, raw_file)

            self.assertEqual(event["details"]["api_key"], "[REDACTED]")
            self.assertEqual(event["details"]["environment_key"], "[REDACTED]")
            self.assertEqual(event["details"]["access_token"], "[REDACTED]")
            self.assertEqual(event["details"]["safe_note"], "retained metadata")
            self.assertTrue(audit.verify_audit_chain(log_path)["valid"])

    def test_external_checkpoint_verification_and_truncation_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_path = tmp_dir / "audit.jsonl"
            cp_path = tmp_dir / "audit.checkpoint.json"

            audit.append_audit_event(
                log_path,
                event_type="PLAN_GENERATED",
                result="SUCCESS",
                checkpoint_path=cp_path,
            )
            e1 = audit.append_audit_event(
                log_path,
                event_type="FLAGSMITH_FEATURE_ARCHIVED",
                result="SUCCESS",
                checkpoint_path=cp_path,
            )

            cp_raw = cp_path.read_text(encoding="utf-8")
            self.assertNotIn("api_key", cp_raw)
            self.assertNotIn("token", cp_raw)

            status = audit.verify_audit_chain(log_path, checkpoint_path=cp_path)
            self.assertTrue(status["valid"])
            self.assertTrue(status["checkpoint_verified"])
            self.assertEqual(status["checkpoint_event_count"], 2)
            self.assertEqual(
                audit.main(
                    [
                        "--audit-log",
                        str(log_path),
                        "--checkpoint",
                        str(cp_path),
                        "--verify",
                    ]
                ),
                0,
            )

            # Truncate trailing event -> detected against external checkpoint!
            lines = log_path.read_text(encoding="utf-8").splitlines()
            log_path.write_text(lines[0] + "\n", encoding="utf-8")
            with self.assertRaises(audit.AuditIntegrityError):
                audit.verify_audit_chain(log_path, checkpoint_path=cp_path)

            # Delete entire log -> also detected against external checkpoint!
            log_path.unlink()
            with self.assertRaises(audit.AuditIntegrityError):
                audit.verify_audit_chain(log_path, checkpoint_path=cp_path)

            # Recreate a different 2-event log -> prefix head_hash mismatch detected!
            audit.append_audit_event(log_path, event_type="FAKE_0", result="SUCCESS")
            audit.append_audit_event(log_path, event_type="FAKE_1", result="SUCCESS")
            with self.assertRaises(audit.AuditIntegrityError):
                audit.verify_audit_chain(log_path, checkpoint_path=cp_path)
            self.assertNotEqual(
                audit.load_audit_events(log_path)[-1]["event_hash"],
                e1["event_hash"],
            )


if __name__ == "__main__":
    unittest.main()
