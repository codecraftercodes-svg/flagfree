# FlagFree End-to-End Workflow

1. **Inventory (`inventory.py`)**: Collect project features (`flagsmith feature list --json`), environment flags (`flagsmith flag list --json`), and non-secret `target` identity (`flagsmith config/project/organisation/environment --json`).
2. **Source Scan (`scan.py`)**: Conservatively scan `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` for `flagsmith.hasFeature(...)`, preserving `STATIC` vs `DYNAMIC` uncertainty.
3. **Classify (`classify.py`)**: Combine inventory and scan evidence into `REMOVE`, `KEEP`, `REVIEW`, or `UNKNOWN`.
4. **Archival Plan (`plan.py`) & Guard (`guard.py`)**: Generate a deterministic `schema_version: "1.1"` archival plan (`code_edits: []`) bound to `base_commit` and non-secret `target` identity.
5. **AST Transformation Plan (`transform.py`)**: Generate a separate `code_transformation` plan (`recast@0.24.3` + `@babel/parser@8.1.3`) with `original_sha256`, `expected_output_sha256`, unified diffs, and an explicit SHA-256 `plan_digest`. Never modifies source files.
6. **Dry-Run & Approval-Gated Apply (`apply.py`)**:
   - Preview diffs safely with `--dry-run` (writes zero files).
   - Applying requires `--approval <SHA256_DIGEST>`, matching `base_commit`, a clean Git working tree, matching target project/environment IDs, and 100% file hash + AST regeneration validation before any atomic write (`os.replace`, with automatic rollback on mid-batch write error).
7. **Independent Verification (`verify.py`)**:
   - Confirms `HEAD == base_commit`, no unrelated changed/untracked files, matching post-apply SHA-256 hashes, valid AST parsing, zero remaining static references, dynamic reference warnings, and optional trusted Python unit tests (`--run-tests`).
   - Returns `PASS` (exit 0), `FAIL` (exit 1), or `REVIEW` (exit 2).
   - **Failure Recovery**: If `apply.py` aborts mid-batch, it rolls back already-written files; if `verify.py` reports `FAIL` or `REVIEW` after apply, revert cleanly with `git checkout -- <approved_files>` before retrying or escalating.
8. **GitHub Branch, Commit & PR (`github.py`)**:
   - Verifies `gh auth status`, repository `origin`, clean working tree (only approved modified files), `apply_report['status'] == 'APPLIED'`, `verify_report['outcome'] == 'PASS'`, and checks `gh pr list` for duplicate open or closed-unmerged PRs.
   - Creates a dedicated `flagfree/...` branch (never `main`/`master`), stages only approved files (`git add -- <files>`, never `git add .`), inspects `git diff --cached --name-only`, commits, pushes without `--force`, and creates a PR via `gh pr create --body-file -` (never auto-merges).
   - Tracks PR state (`OPEN`, `MERGED`, `CLOSED_UNMERGED`) via `inspect_pr_status()` (`gh pr view`).
9. **Separate Post-Merge Archival (`archive.py`, `audit.py`)**: Confirm `MERGED` PR state, obtain a **separate** post-merge archival approval (distinct from code-application approval), execute `flagsmith feature update <feature> --archive --no-input`, verify via `flagsmith feature list --include-archived --json`, and log all steps.
