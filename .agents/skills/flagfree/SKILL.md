
---
name: flagfree
description: An AI agent skill for safely retiring obsolete Flagsmith feature flags through evidence-based analysis, explicit approval, code changes, GitHub pull requests and verified post-merge archival.
---

# FlagFree — Safe Feature Flag Retirement Skill

Use this skill to retire obsolete Flagsmith feature flags safely, deterministically, and with an auditable human-in-the-loop workflow.

## Core Safety Mandate

- **Stop on ambiguity or failure**: Stop immediately whenever evidence is ambiguous, incomplete, or any safety check fails. Never guess or proceed silently.
- **No unapproved mutations**: Never modify source code, open pull requests, or archive Flagsmith flags without explicit human approval tied to the exact plan digest.
- **Distinct approval stages**: Source-code transformation approval (`apply.py`), archival plan approval (`guard.py`), and post-merge Flagsmith archival approval (`archive.py`) are separate, explicit approvals. Classification alone (`REMOVE`, `KEEP`, `REVIEW`, `UNKNOWN`) never authorizes code edits.
- **Project-wide archival impact**: Flagsmith feature archival is project-wide across **every** environment in the project, not only the active CLI environment. Always inspect all environments of the project and disclose project-wide impact before archival.
- **Post-merge archival only**: Never archive a Flagsmith feature flag before its corresponding GitHub pull request has been merged and verified.
- **Never store secrets**: Never write Flagsmith environment SDK keys, API keys, or access tokens into inventory files, cleanup plans, transformation plans, or logs.

## Workflow Instructions

Follow these steps strictly in order (or orchestrate with [flagfree.py](./scripts/flagfree.py) `prepare` / `resume` / `status`):

1. **Discover Flagsmith Features, Target Context, All Project Environments, and Source References**
   - Query Flagsmith CLI v2.0.0 (read-only) to inspect features (`flagsmith feature list --json`), target identity (`flagsmith config --json`, `flagsmith project list --json`, `flagsmith organisation list --json`, `flagsmith environment list --json`), and feature state/overrides across **every** environment belonging to the target project using [inventory.py](./scripts/inventory.py), stripping/redacting all `api_key` or SDK key values.
   - Scan the repository conservatively with [scan.py](./scripts/scan.py) to locate supported static `flagsmith.hasFeature("...")` calls and record dynamic/uncertain patterns—including aliased clients (`const f = flagsmith`), destructuring (`const { hasFeature } = flagsmith`), optional chaining (`flagsmith?.hasFeature(...)`), bracket access, unsupported SDK methods, and indirect wrapper calls passing `flagsmith`—as `DYNAMIC` references.

2. **Analyze Evidence and Classify Flags**
   - Run [classify.py](./scripts/classify.py) to evaluate source scan evidence, Flagsmith metadata across all project environments, and explicit developer retirement intent.
   - Classify each flag strictly as one of: `REMOVE`, `KEEP`, `REVIEW`, or `UNKNOWN`.
   - Incomplete project-wide environment coverage, cross-environment state conflicts, active overrides in any environment, or unresolved `DYNAMIC` SDK usage result in `REVIEW` (never `REMOVE`).
   - Treat any flag classified as `KEEP`, `REVIEW`, or `UNKNOWN` as non-actionable for automated removal.

3. **Generate Plans (Archival Plan vs. AST Transformation Plan)**
   - **Archival plan (`schema_version: "1.1"`)**: Run [plan.py](./scripts/plan.py) to produce a deterministic cleanup plan conforming to [plan-schema.md](./assets/contracts/plan-schema.md) with `scope: "project_wide"`, `affects_all_environments: true`, explicit `project_wide_impact_notice`, `code_edits: []`, non-secret `target` identity, `feature_id`, and `prerequisites.require_pr_merged: true`.
   - **AST code transformation plan (`plan_type: "code_transformation"`)**: When safe JS/TS AST code cleanup is applicable (matching `project_feature.enabled == environment_flag.enabled`, standard flag type, 0 overrides, 0 dynamic references), run [transform.py](./scripts/transform.py) (read-only, using `recast@0.24.3` + `@babel/parser@8.1.3`) to produce exact before/after snippets, file SHA-256 hashes, unified diffs, and an explicit approval digest.

4. **Calculate a SHA-256 Digest of the Canonical Plan**
   - Serialize the plan deterministically (canonical UTF-8 JSON with sorted keys) and compute its SHA-256 digest using [guard.py](./scripts/guard.py) (archival plans) or [transform.py](./scripts/transform.py) (transformation plans).

5. **Obtain Explicit Approval Tied to the Exact Digest**
   - Present the plan, proposed diffs, target identity, and exact SHA-256 digest to the user for review.
   - Require explicit user approval referencing that exact SHA-256 transformation digest before creating a cleanup branch or modifying repository files.

6. **Reject Modified, Stale, Dirty, Secret-Bearing, or Wrong-Target Plans**
   - Re-verify the plan's canonical SHA-256 digest, `base_commit`, clean Git working tree, target project/environment identity, and original/output file hashes via [guard.py](./scripts/guard.py) and [apply.py](./scripts/apply.py).

7. **Create Dedicated Branch, Preview Dry-Run, and Apply Only Approved Changes**
   - Preview changes safely with `apply.py --dry-run` (writes zero files, creates no branch).
   - With explicit approval (`--approval <SHA256_DIGEST>`), [apply.py](./scripts/apply.py) validates all files in memory first, checks out a dedicated non-protected branch (`flagfree/retire-...`) **before** writing any file, and applies atomic file replacement (`os.replace` with rollback on mid-batch write error).

8. **Run Independent Verification (`verify.py`)**
   - Verify Git HEAD, modified file scope (no unrelated edits), post-apply file SHA-256 hashes, AST re-parsing, zero remaining static references, dynamic reference warnings, and optional trusted tests via [verify.py](./scripts/verify.py). Stop unless outcome is `PASS`.

9. **Commit and Create a GitHub Pull Request ([github.py](./scripts/github.py))**
   - After `apply_report['status'] == 'APPLIED'` and `verify_report['outcome'] == 'PASS'`, run [github.py](./scripts/github.py) to verify `gh auth status` and repository `origin`, check for duplicate open or closed-unmerged PRs, ensure we are on the dedicated `flagfree/retire-...` branch (never pushing to `main`/`master` and never force-pushing), stage ONLY the approved files (never `git add .`), commit, push, and create a GitHub pull request containing flag identity, target environment, verification evidence, and transformation approval digest.

10. **Wait for Explicit Human PR Merge**
    - Confirm the corresponding GitHub pull request is merged (`inspect_pr_status()` reports `normalized_state == "MERGED"`; PR creation alone is never proof of merge) before initiating any Flagsmith archival action.

11. **Obtain Separate Explicit Project-Wide Approval Before Archival**
    - After the PR is merged, refresh/verify complete project-wide environment coverage (`flagsmith environment list --json` + `flagsmith flag list --json -e <REDACTED>` across every project environment), disclose that archival affects **all** project environments, and request a **separate** explicit approval from the user tied to the archival plan SHA-256 digest (`--archival-approval <DIGEST> --confirm-separate-archival`, distinct from source-transformation approval).

12. **Verify Project Coverage & Archived State Through Flagsmith CLI**
    - Execute the approved archival via [archive.py](./scripts/archive.py) (`flagsmith feature update <feature> --archive`, never using `feature delete`, `--yes`, or `--no-input`). If complete project environment coverage cannot be established or any environment has `enabled=True`, overrides, or code references, `archive.py` refuses archival with an actionable `REVIEW` result (exit 2). After archival executes, verify state via `flagsmith feature list --json` vs `flagsmith feature list --include-archived --json`; if verification reports `FAIL` or `REVIEW`, never automatically unarchive—record the discrepancy for human review.

13. **Maintain a Tamper-Evident Audit Trail ([audit.py](./scripts/audit.py))**
    - Append every preparation, transformation, PR, archival refusal/review, archival execution, and post-archive verification event to an append-only, secret-redacted, SHA-256 hash-chained JSONL log with external checkpoint support using [audit.py](./scripts/audit.py). Verify log and checkpoint integrity with `audit.py --verify --checkpoint <path>`.

14. **Stop on Ambiguity or Safety Check Failure**
    - If any evidence is ambiguous, coverage is incomplete, any digest/hash/target check fails, verification returns `FAIL` or `REVIEW`, the PR is unmerged, or CLI verification does not confirm the expected state, halt immediately and record the outcome in the audit log.

## References and Scripts

- Safety rules and invariants: [safety-rules.md](./references/safety-rules.md)
- Detailed end-to-end workflow: [workflow.md](./references/workflow.md)
- AST transformation guide: [ast-transformation.md](./references/ast-transformation.md)
- Canonical plan contract: [plan-schema.md](./assets/contracts/plan-schema.md)
- Sample plan artifact: [sample-plan.json](./assets/contracts/sample-plan.json)
- Integrated orchestrator: [flagfree.py](./scripts/flagfree.py)
- Inventory collector: [inventory.py](./scripts/inventory.py)
- Source scanner: [scan.py](./scripts/scan.py)
- Classifier: [classify.py](./scripts/classify.py)
- Archival plan generator: [plan.py](./scripts/plan.py)
- AST transformation planner: [transform.py](./scripts/transform.py)
- Execution guard: [guard.py](./scripts/guard.py)
- Approval-gated applier: [apply.py](./scripts/apply.py)
- Independent verifier: [verify.py](./scripts/verify.py)
- GitHub branch & PR automation: [github.py](./scripts/github.py)
- Post-merge Flagsmith archiver: [archive.py](./scripts/archive.py)
- Audit trail logger: [audit.py](./scripts/audit.py)
- Portable skill installer: [install.py](./scripts/install.py)
