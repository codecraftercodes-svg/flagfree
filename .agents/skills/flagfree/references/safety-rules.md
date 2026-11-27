# FlagFree Safety Rules

1. **Read-Only Discovery & Planning**: `inventory.py`, `scan.py`, `classify.py`, `plan.py`, `guard.py`, `transform.py`, and `verify.py` never mutate Flagsmith or edit repository source files.
2. **Conservative Classification**: Only `REMOVE` candidates with explicit developer retirement intent, 0 static source references, 0 unresolved dynamic references, `code_references == 0`, `segment_overrides == 0`, and `identity_overrides == 0` may receive archival actions. Disabled status alone never authorizes removal.
3. **Target & Feature Identity Binding**: Every plan binds to a non-secret `target` (`organisation`, `project`, `environment` IDs/names) and positive integer `feature_id`. Plans missing target/feature identity or mismatched against the active target are rejected.
4. **No Secrets in Artifacts**: Environment SDK keys, API keys, access tokens, and passwords are prohibited in inventory outputs and plans (`guard.py` and `inventory.py` fail closed on credential keys or token patterns).
5. **Two Distinct Plan Types & Approvals**:
   - **Code transformation approval (`apply.py`)**: Authorizes applying specific AST-verified source edits bound to `plan_digest`, `base_commit`, clean Git working tree, target identity, and per-file `original_sha256` / `expected_output_sha256`.
   - **Archival approval (`guard.py` + `archive.py`)**: Requires a merged GitHub PR (`normalized_state == "MERGED"`) and a **separate** post-merge explicit approval (distinct from code-transformation approval) before running `flagsmith feature update <feature> --archive` (never `feature delete`, `--yes`, or `--no-input`; never auto-unarchives on verification discrepancy).
6. **Path & Write Containment**: `apply.py` rejects path traversal (`..`), symlinks, unexpected extensions, and paths outside the approved `file_diffs` allowlist, validates all files in memory prior to writing, and uses atomic sibling-temp `os.replace` with rollback on I/O failure.
7. **Trusted Verification Only**: `verify.py` never executes arbitrary shell commands from a plan; `--run-tests` runs only the hardcoded trusted Python `unittest` command.
8. **Tamper-Evident Audit Trail (`audit.py`)**: All archival attempts, refusals, executions, and post-archive verification outcomes are recorded in an append-only, secret-redacted, SHA-256 hash-chained JSONL log.
