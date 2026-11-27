"""Reproducible one-command FlagFree integrated lifecycle demo.

Runs inside a clean temporary workspace with mocked Flagsmith and GitHub
providers—never mutating the real Toggle Wars Flagsmith project or GitHub repo.

Command:
    python demo/run_demo.py
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parents[1]
SAMPLE_APP_DIR = ROOT_DIR / "demo" / "integrated-demo" / "sample-app"
SCRIPTS_DIR = ROOT_DIR / ".agents" / "skills" / "flagfree" / "scripts"

for p in (str(ROOT_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import apply as apply_mod  # noqa: E402
import archive as archive_mod  # noqa: E402
import audit  # noqa: E402
import flagfree  # noqa: E402
import github as gh_mod  # noqa: E402


class MockProviders:
    """In-memory Flagsmith CLI v2.0.0 and GitHub CLI state for safe demo replay."""

    def __init__(self, expected_repo: str) -> None:
        self.expected_repo = expected_repo
        self.archived = False
        self.pr_merged = False
        self.pr_number = 204
        self.pr_url = f"https://github.com/{expected_repo}/pull/{self.pr_number}"
        self.pr_branch: str | None = None
        self.pr_body: str = ""
        self.cli_calls: list[str] = []

        self.config = {
            "configPath": {"value": "temp/flagsmith.json", "source": "default"},
            "project": {"value": 56426, "name": "Toggle Wars", "source": "config"},
            "organisation": {"value": 42135, "source": "config"},
            "environment": {
                "value": "ser.DEMO_REDACT_ME_KEY_123456",
                "name": "Development",
                "source": "config",
            },
        }
        self.orgs = [
            {"id": 42135, "uuid": "57d9e13e-93a5-44f8-9ee0-a15defe99fa1", "name": "Toggle Wars"}
        ]
        self.projects = [
            {
                "id": 56426,
                "uuid": "52d9e424-9f56-4374-9ae6-9e0e61c9ab8e",
                "name": "Toggle Wars",
                "organisation": 42135,
            }
        ]
        self.envs = [
            {
                "id": 120700,
                "uuid": "c9f1d21e-6e42-48e7-bd30-6a9a0ba9ea02",
                "name": "Development",
                "api_key": "DEMO_ENV_API_KEY_SECRET",
                "project": 56426,
            }
        ]
        self.features = [
            {"id": 305007, "name": "keep_checkout_banner", "type": "standard", "default_value": None, "enabled": True},
            {"id": 305010, "name": "legacy_promo", "type": "standard", "default_value": None, "enabled": False},
            {"id": 305011, "name": "ambiguous_experiment", "type": "standard", "default_value": None, "enabled": True},
        ]
        self.env_flags = [
            {
                "feature": "keep_checkout_banner",
                "type": "standard",
                "description": "",
                "enabled": True,
                "value": None,
                "segment_overrides": 0,
                "identity_overrides": 0,
                "code_references": 1,
                "lifecycle_stage": "active",
            },
            {
                "feature": "legacy_promo",
                "type": "standard",
                "description": "",
                "enabled": False,
                "value": None,
                "segment_overrides": 0,
                "identity_overrides": 0,
                "code_references": 0,
                "lifecycle_stage": "stale",
            },
            {
                "feature": "ambiguous_experiment",
                "type": "standard",
                "description": "",
                "enabled": True,
                "value": None,
                "segment_overrides": 1,
                "identity_overrides": 0,
                "code_references": 2,
                "lifecycle_stage": "stale",
            },
        ]

    def handle_subprocess(
        self,
        cmd: list[str],
        *,
        cwd: Path | None = None,
        stdin_text: str | None = None,
        real_run: Any,
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[str]:
        self.cli_calls.append(" ".join(cmd))
        exe = Path(cmd[0]).name.lower()

        if exe == "flagsmith":
            sub = cmd[1:]
            if sub == ["config", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(self.config), "")
            if sub == ["project", "list", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(self.projects), "")
            if sub == ["organisation", "list", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(self.orgs), "")
            if sub == ["environment", "list", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(self.envs), "")
            if sub == ["feature", "list", "--json"]:
                active = [
                    f for f in self.features if not (self.archived and f["name"] == "legacy_promo")
                ]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(active), "")
            if sub == ["feature", "list", "--include-archived", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(self.features), "")
            if sub[:3] == ["flag", "list", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(self.env_flags), "")
            if sub == ["feature", "update", "legacy_promo", "--archive"]:
                self.archived = True
                return subprocess.CompletedProcess(cmd, 0, "", "")

        if exe == "gh":
            if cmd[1:3] == ["auth", "status"]:
                return subprocess.CompletedProcess(cmd, 0, "Logged in", "")
            if cmd[1:3] == ["pr", "list"]:
                return subprocess.CompletedProcess(cmd, 0, "[]", "")
            if cmd[1:3] == ["pr", "create"]:
                self.pr_branch = cmd[cmd.index("--head") + 1]
                self.pr_body = stdin_text or ""
                return subprocess.CompletedProcess(cmd, 0, self.pr_url + "\n", "")
            if cmd[1:3] == ["pr", "view"]:
                pr_payload = {
                    "number": self.pr_number,
                    "title": "FlagFree: Retire `legacy_promo` feature flag code references",
                    "state": "MERGED" if self.pr_merged else "OPEN",
                    "url": self.pr_url,
                    "headRefName": self.pr_branch,
                    "baseRefName": "main",
                    "mergedAt": "2026-11-27T05:00:00Z" if self.pr_merged else None,
                    "closedAt": "2026-11-27T05:00:00Z" if self.pr_merged else None,
                    "mergeCommit": {"oid": "deadbeef"} if self.pr_merged else None,
                    "body": self.pr_body,
                }
                return subprocess.CompletedProcess(cmd, 0, json.dumps(pr_payload), "")

        if exe == "git" and "push" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "mocked push ok", "")

        return real_run(
            cmd,
            cwd=cwd,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30.0,
            check=False,
            shell=False,
        )


def run_integrated_demo() -> dict[str, Any]:
    """Execute the complete reproducible integrated FlagFree demo in a temp workspace."""
    expected_repo = "codecraftercodes-svg/flagfree"
    providers = MockProviders(expected_repo)
    real_subprocess_run = subprocess.run
    real_gh_run = gh_mod._run_subprocess

    def patched_subproc(cmd, **kwargs):
        return providers.handle_subprocess(
            list(cmd),
            cwd=Path(kwargs["cwd"]) if kwargs.get("cwd") else None,
            stdin_text=kwargs.get("input"),
            real_run=real_subprocess_run,
        )

    def patched_gh(cmd, *, cwd=None, stdin_text=None, timeout=30.0, error_cls=None):
        return providers.handle_subprocess(
            list(cmd),
            cwd=cwd,
            stdin_text=stdin_text,
            real_run=lambda *a, **kw: real_gh_run(
                cmd, cwd=cwd, stdin_text=stdin_text, timeout=timeout, error_cls=error_cls
            ),
        )

    with tempfile.TemporaryDirectory(prefix="flagfree_integrated_demo_") as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / "sample-app"
        state_dir = tmp_path / "state"
        shutil.copytree(SAMPLE_APP_DIR, repo_dir)

        subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "demo@example.com"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "FlagFree Demo"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "remote", "add", "origin", f"https://github.com/{expected_repo}.git"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "demo baseline"], check=True, capture_output=True)

        with (
            patch("inventory.subprocess.run", side_effect=patched_subproc),
            patch("archive.subprocess.run", side_effect=patched_subproc),
            patch("github._run_subprocess", side_effect=patched_gh),
        ):
            # 1-5: Prepare (Inventory, Scan, Classify, Plans, Audit checkpoint)
            prep = flagfree.prepare_workflow(
                repo_root=repo_dir,
                flag_name="legacy_promo",
                state_dir=state_dir,
                retirement_intents=["legacy_promo", "ambiguous_experiment"],
            )
            transform_digest = prep["transform_plan_digest"]

            # 6a: Verify approval refusal when attempting apply without approval
            approval_refused = False
            try:
                apply_mod.apply_transformation_plan(
                    state_dir / "transform-plan.json",
                    repo_dir,
                    approval_digest=None,
                    expected_project_id=56426,
                    expected_environment_id=120700,
                )
            except apply_mod.ApplyApprovalError:
                approval_refused = True

            # 6b-9: Resume with exact transformation approval -> Apply, Verify, Mock PR
            pr_step = flagfree.resume_workflow(
                state_dir=state_dir,
                repo_root=repo_dir,
                expected_repo=expected_repo,
                transformation_approval=transform_digest,
            )

            # 10a: Refusal before PR merge
            unmerged_step = flagfree.resume_workflow(
                state_dir=state_dir,
                repo_root=repo_dir,
                expected_repo=expected_repo,
            )

            # Simulate developer merging the PR on GitHub, then refreshing post-merge commit
            providers.pr_merged = True
            subprocess.run(["git", "-C", str(repo_dir), "checkout", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "merge", "--no-ff", pr_step["branch"], "-m", "Merge PR #204"], check=True, capture_output=True)

            # 10b: Post-merge re-classify demonstrates KEEP + REMOVE + REVIEW, then stops for separate archival approval
            await_archival = flagfree.resume_workflow(
                state_dir=state_dir,
                repo_root=repo_dir,
                expected_repo=expected_repo,
                transformation_approval=transform_digest,
            )
            post_cls = json.loads((state_dir / "classification-report.json").read_text(encoding="utf-8"))
            archival_digest = await_archival["archival_plan_digest"]

            # 11-14: Separate archival approval -> Archive -> Post-archive verify -> Audit checkpoint
            final = flagfree.resume_workflow(
                state_dir=state_dir,
                repo_root=repo_dir,
                expected_repo=expected_repo,
                transformation_approval=transform_digest,
                archival_approval=archival_digest,
                confirm_separate_archival=True,
            )
            audit_check = audit.verify_audit_chain(
                state_dir / "flagfree-audit.jsonl",
                checkpoint_path=state_dir / "flagfree-audit.checkpoint.json",
            )

        return {
            "prepare_status": prep["status"],
            "approval_refused_without_digest": approval_refused,
            "pr_step_status": pr_step["status"],
            "pr_url": pr_step["pr_url"],
            "unmerged_gate_status": unmerged_step["status"],
            "post_cleanup_classifications": {
                c["flag_name"]: c["classification"]
                for c in post_cls["classifications"]
            },
            "awaiting_archival_status": await_archival["status"],
            "final_status": final["status"],
            "post_archive_outcome": final["archive_result"]["post_archive_verification"]["outcome"],
            "audit_chain": audit_check,
            "mocked_cli_call_count": len(providers.cli_calls),
        }


if __name__ == "__main__":
    summary = run_integrated_demo()
    print(json.dumps(summary, indent=2))
    assert summary["approval_refused_without_digest"] is True
    assert summary["unmerged_gate_status"] == "AWAITING_PR_MERGE"
    assert summary["post_cleanup_classifications"] == {
        "ambiguous_experiment": "REVIEW",
        "keep_checkout_banner": "KEEP",
        "legacy_promo": "REMOVE",
    }
    assert summary["final_status"] == "COMPLETED"
    assert summary["post_archive_outcome"] == "PASS"
    assert summary["audit_chain"]["valid"] is True
    assert summary["audit_chain"]["checkpoint_verified"] is True
