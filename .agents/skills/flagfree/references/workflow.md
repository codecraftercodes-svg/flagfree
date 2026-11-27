# FlagFree End-to-End Workflow

Orchestrated via `.agents/skills/flagfree/scripts/flagfree.py` (`prepare`, `resume`, `status`):

1. **Inventory & Project-Wide Environment Coverage (`inventory.py`)**: Collect project features (`flagsmith feature list --json`), active environment flags (`flagsmith flag list --json`), non-secret `target` identity (`flagsmith config/project/organisation/environment --json`), and flag state/overrides across **every** environment in the project (`flagsmith flag list --json -e <REDACTED>` in memory only).
2. **Conservative Source Scan (`scan.py`)**: Scan `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` for direct `flagsmith.hasFeature(...)` calls and classify aliased clients, destructuring, optional chaining, unsupported SDK calls, and indirect wrapper calls passing `flagsmith` as `DYNAMIC`.
3. **Classify (`classify.py`)**: Combine inventory, project-wide environment coverage, and scan evidence into `REMOVE`, `KEEP`, `REVIEW`, or `UNKNOWN`.
4. **Archival Plan (`plan.py`) & Guard (`guard.py`)**: Generate a deterministic `schema_version: "1.1"` archival plan (`code_edits: []`, `scope: "project_wide"`, `affects_all_environments: true`, `project_wide_impact_notice`) bound to `base_commit` and non-secret `target` identity.
5. **AST Transformation Plan (`transform.py`)**: Generate a separate `code_transformation` plan (`recast@0.24.3` + `@babel/parser@8.1.3`) with `original_sha256`, `expected_output_sha256`, unified diffs, and an explicit SHA-256 `plan_digest`. Never modifies source files; stops cleanly if unsafe/dynamic usage is detected.
6. **Dedicated Branch & Approval-Gated Apply (`apply.py`)**:
   - Preview diffs safely with `--dry-run` (writes zero files, creates no branch).
   - Applying requires `--approval <SHA256_DIGEST>`, matching `base_commit`, a clean Git working tree, matching target project/environment IDs, and 100% file hash + AST regeneration validation in memory. Before writing any file, `apply.py` checks out the dedicated `flagfree/retire-...` branch (never modifying protected branches), then writes atomically with `os.replace`.
7. **Independent Verification (`verify.py`)**:
   - Confirms `HEAD == base_commit`, no unrelated changed/untracked files, matching post-apply SHA-256 hashes, valid AST parsing, zero remaining static references, dynamic reference warnings, and optional trusted Python unit tests (`--run-tests`). Returns `PASS` (exit 0), `FAIL` (exit 1), or `REVIEW` (exit 2).
8. **GitHub Commit & PR (`github.py`)**:
   - Verifies `gh auth status`, repository `origin`, clean working tree (only approved modified files), `apply_report['status'] == 'APPLIED'`, `verify_report['outcome'] == 'PASS'`, and checks `gh pr list` for duplicate open or closed-unmerged PRs.
   - Uses the dedicated `flagfree/...` branch (creating it only if not already checked out by `apply.py`), stages only approved files (`git add -- <files>`), commits, pushes without `--force`, and creates a PR via `gh pr create --body-file -` (never auto-merges).
9. **PR Merge Gate & Separate Post-Merge Archival (`archive.py`)**:
   - Confirm `MERGED` PR state (`normalized_state == "MERGED"`), PR repository, branch, and transformation digest match.
   - Require a **separate** explicit archival approval (`--archival-approval <DIGEST> --confirm-separate-archival`, distinct from transformation approval) explicitly disclosing project-wide impact.
   - Re-verify all 13 pre-archive checks plus **complete project-wide environment coverage**; return actionable `REVIEW` (exit 2) without archiving if any environment could not be inspected or still has the flag enabled, overrides, or `code_references > 0`.
   - Execute ONLY `flagsmith feature update <feature> --archive` (never `feature delete`, `--yes`, or `--no-input`). Re-verify state via `flagsmith feature list --json` and `--include-archived --json` (never auto-unarchiving on failure).
10. **Tamper-Evident Audit Logging (`audit.py`)**: Append secret-redacted, SHA-256 hash-chained JSONL events for all outcomes and verify chain integrity via `audit.py --verify`.
