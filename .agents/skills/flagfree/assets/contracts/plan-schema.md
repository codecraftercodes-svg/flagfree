# FlagFree Canonical Cleanup Plan Contract (`schema_version: "1.1"`)

This document specifies the canonical cleanup plan and archival contract shared by `plan.py` and `guard.py` (see [sample-plan.json](./sample-plan.json)).

## Verified Flagsmith CLI v2.0.0 Capabilities

Verified directly against `flagsmith version v2.0.0`:

- **Context inspection**: `flagsmith config --json` shows resolved `configPath`, `project` (`value` ID + `name`), `organisation` (`value`), `environment` (`name`, plus client-side SDK key `value` which must **never** be copied into plans), `apiUrl`, and `sdkApiUrl`.
- **Read-only identifier discovery**:
  - `flagsmith organisation list --json` / `flagsmith organisation get <org> --json` (`id`, `uuid`, `name`)
  - `flagsmith project list --json` / `flagsmith project get <project> --json` (`id`, `uuid`, `name`, `organisation`)
  - `flagsmith environment list --json` / `flagsmith environment get <env> --json` (`id`, `uuid`, `name`, `project`; contains `api_key` which must **never** be stored in plans)
  - `flagsmith feature list [--include-archived] --json` / `flagsmith feature get <feature> --json` (`id`, `name`, `enabled`, `default_value`)
  - `flagsmith flag list --json` / `flagsmith flag get <feature> --json`
- **Archival vs. deletion**:
  - **Archive**: `flagsmith feature update <feature> --archive` (project-level operation; reversible via `flagsmith feature update <feature> --unarchive`; visible with `flagsmith feature list --include-archived`).
  - **Delete**: `flagsmith feature delete <feature>` is a distinct destructive command and is **not** permitted in FlagFree v1.1 plans.
- **Confirmation flags**: Global `--no-input` (disables interactive prompts) and `--yes` (auto-confirms CLI prompts).

## Top-Level Plan Fields

- `schema_version`: Must be `"1.1"`.
- `base_commit`: Non-empty Git commit hash without whitespace.
- `target`: Non-secret Flagsmith target identity:
  - `provider`: `"flagsmith"`
  - `organisation`: `{ "id": <int>, "name": <str>, ... }` (at least `id` or `name`)
  - `project`: `{ "id": <int>, "name": <str>, ... }` (both required)
  - `environment`: `{ "id": <int>, "name": <str>, ... }` (both required)
- `flags`: Deterministic list sorted by `flag_name`, each containing `flag_name`, `feature_id`, `classification` (`REMOVE | KEEP | REVIEW | UNKNOWN`), `retirement_intent`, `reasons`, and `evidence` (preserving distinct `project_feature_enabled` and `environment_flag_enabled`).
- `actions`: Proposed archival actions (allowed **only** for `REMOVE` flags).
- `summary`: Deterministic counts, `status` (`READY_FOR_APPROVAL | NO_RETIREMENT_ACTIONS`), and `explanation`.

## Archive Action Requirements

Each entry in `actions[]` must satisfy all invariants enforced by `guard.py`:

- `flag_name` (non-empty `str`) and `feature_id` (positive `int`) matching the flag in `flags[]`.
- `action_type`: `"archive_flagsmith_feature"` only.
- `cli_command_template`: `"flagsmith feature update <flag_name> --archive"`.
- `scope`: `"project_wide"` (Flagsmith archival affects the entire project, not a single environment).
- `affects_all_environments`: `true`.
- `project_wide_impact_notice`: Explicit human-readable warning stating project-wide impact across all environments.
- `reversible`: `true`.
- `target_classification`: `"REMOVE"`.
- `target`: Matches top-level `plan.target`.
- `evidence`: Non-empty list including `flagsmith_state` with `code_references == 0`, `segment_overrides == 0`, `identity_overrides == 0`, and no source-reference evidence.
- `approval_state`: `{ "plan_approval": "REQUIRED_BEFORE_EXECUTION" | "APPROVED", "archival_approval": "REQUIRED_SEPARATELY_POST_MERGE" | "APPROVED_SEPARATELY_POST_MERGE", "distinct_from_plan_approval": true }`.
- `prerequisites`: `{ "require_pr_merged": true, "pr_status": "NOT_YET_MERGED" | "MERGED" }`.
- `code_edits`: Must remain `[]` in v1.1.
- **No secrets**: Any credential key name (`api_key`, `token`, `secret`, `environment_key`, etc.) or credential value pattern anywhere in the plan is rejected.
