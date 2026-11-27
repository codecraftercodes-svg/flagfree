# FlagFree

Evidence-based, approval-gated **Flagsmith** feature flag retirement engine and AI agent skill for **Google Antigravity IDE** (with compatible standalone Python CLI orchestration).

**Quick Links:** [Agent Skill (`SKILL.md`)](.agents/skills/flagfree/SKILL.md) · [Workflow Guide](.agents/skills/flagfree/references/workflow.md) · [Safety Rules](.agents/skills/flagfree/references/safety-rules.md) · [AST Engine](.agents/skills/flagfree/references/ast-transformation.md) · [Plan Contract (`v1.1`)](contracts/plan-schema.md) · [Token Methodology](docs/token-measurement.md)

---

## 1. Problem & Why Stale Feature Flags Are Dangerous

Engineering teams adopt feature flags for progressive rollouts and experiments, then leave retired flags scattered across application code and Flagsmith projects long after launches finish. Manual cleanup is slow and error-prone:

- **Dead-branch drift**: Untested fallback paths accumulate technical debt and complicate refactoring.
- **Configuration divergence**: Project-level defaults (`project_feature.enabled`) and per-environment states (e.g., Development vs. Production) frequently differ, making naive "disabled = unused" assumptions unsafe.
- **Premature archival**: Archiving a flag in Flagsmith before source code cleanup merges to main can break live code paths.
- **Unresolved dynamic lookups**: Calls like `flagsmith.hasFeature(flagName)`, aliased SDK clients, or Flagsmith segment/identity overrides cannot be safely retired by simple regex heuristics.

## 2. What FlagFree Does & Who Should Use It

FlagFree pairs conservative static/AST analysis with deterministic SHA-256 plan digests, distinct human approvals, GitHub pull requests, post-merge Flagsmith project-wide archival, and tamper-evident JSONL audit logging:

- **Read-only Flagsmith & source discovery** (`inventory.py`, `scan.py`, `classify.py`)
- **Two distinct deterministic plans**:
  - **Archival plan** (`schema_version: "1.1"`, `plan.py` + `guard.py`, `code_edits: []`, `scope: "project_wide"`, see [plan-schema.md](contracts/plan-schema.md))
  - **AST code-transformation plan** (`schema_version: "1.0"`, `plan_type: "code_transformation"`, `transform.py` using `recast@0.24.3` + `@babel/parser@8.1.3`)
- **Branch-first approval-gated application & independent verification** (`apply.py`, `verify.py`)
- **Safe GitHub selective staging, PR creation, and merge-state inspection** (`github.py`)
- **Post-merge project-wide Flagsmith archival & verification** (`archive.py`)
- **Append-only SHA-256 hash-chained audit trail with external checkpoints** (`audit.py`)

### Who Should Use FlagFree

- **Application teams** retiring stale or rolled-out Flagsmith flags in JavaScript and TypeScript repositories (recursively scanned across `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, skipping `.agents`, `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, `dist`, `build`, and `coverage`).
- **Platform and DevEx teams** requiring digest-bound human approvals, PR merge verification, and tamper-evident audit logs before any project-wide Flagsmith archival runs.
- **Google Antigravity IDE users** seeking verified skill discovery via [.agents/skills/flagfree/SKILL.md](.agents/skills/flagfree/SKILL.md), as well as **CLI workflow users** running the compatible standalone `flagfree.py` orchestrator directly (Antigravity IDE skill discovery was verified; standalone CLI skill discovery was not independently acceptance-tested).

### How the Agent Skill Works

1. **Progressive Discovery**: When a repository containing [SKILL.md](.agents/skills/flagfree/SKILL.md) is opened in **Google Antigravity IDE**, the IDE reads its YAML frontmatter (`name: flagfree`) and loads [workflow.md](.agents/skills/flagfree/references/workflow.md), [safety-rules.md](.agents/skills/flagfree/references/safety-rules.md), and [ast-transformation.md](.agents/skills/flagfree/references/ast-transformation.md) progressively.
2. **Guided Deterministic Execution**: The agent coordinates FlagFree's Python/Node scripts (`flagfree.py prepare`, `resume`, `status`) rather than ad-hoc edits or raw Flagsmith write commands, keeping credentials (`flagsmith.json` and environment `api_key` values) out of plans, diffs, and logs.
3. **Fail-Closed Gates**: Dynamic/aliased SDK usage, incomplete project-wide environment coverage, mismatched target IDs, missing approvals, or unmerged PRs halt execution cleanly instead of guessing.

## 3. Architecture & Skill Package Layout

```text
FlagFree/
├── flagfree.py                                # Root wrapper delegating to portable orchestrator
├── install.ps1                                # PowerShell skill installer/updater/uninstaller
├── .agents/skills/flagfree/
│   ├── SKILL.md                               # Antigravity agent skill definition
│   ├── assets/contracts/
│   │   ├── plan-schema.md                     # Bundled v1.1 plan contract copy
│   │   └── sample-plan.json                   # Bundled v1.1 example plan copy
│   ├── references/
│   │   ├── safety-rules.md                    # Core invariants & fail-closed rules
│   │   ├── workflow.md                        # Step-by-step lifecycle guide
│   │   └── ast-transformation.md              # AST parser evaluation & supported syntax
│   └── scripts/
│       ├── flagfree.py                        # Portable 14-stage workflow orchestrator
│       ├── install.py                         # Cross-platform target-repo installer
│       ├── inventory.py                       # Read-only Flagsmith CLI v2.0.0 collector
│       ├── scan.py                            # Conservative recursive JS/TS source scanner
│       ├── classify.py                        # Evidence-based KEEP/REMOVE/REVIEW/UNKNOWN engine
│       ├── plan.py                            # Canonical v1.1 archival plan generator
│       ├── guard.py                           # Plan validator, digest verifier, secret guard
│       ├── transform.py                       # Read-only AST transformation planner
│       ├── ast_transform.mjs                  # Pinned recast + @babel/parser Node helper
│       ├── apply.py                           # Branch-first approval-gated atomic applier
│       ├── verify.py                          # Independent post-apply verifier (PASS/FAIL/REVIEW)
│       ├── github.py                          # Branch, selective staging, PR & merge-state check
│       ├── archive.py                         # Post-merge project-wide Flagsmith archiver & verifier
│       ├── audit.py                           # Append-only SHA-256 hash-chained JSONL audit log
│       └── package.json & package-lock.json   # Pinned Node dependencies
├── contracts/
│   ├── plan-schema.md                         # Canonical v1.1 archival contract specification
│   └── sample-plan.json                       # Valid v1.1 example plan
├── demo/
│   ├── sample-commerce-app/                   # Scanner fixture (show_demo_button)
│   ├── transform-fixtures/                    # AST transformation & refusal fixtures
│   ├── integrated-demo/sample-app/            # End-to-end sample repo (KEEP, REMOVE, REVIEW)
│   ├── run_demo.py                            # Repeatable one-command integrated demo (mocked)
│   └── measure_run.py                         # Reproducible runtime/CLI measurement harness
├── docs/
│   └── token-measurement.md                   # Token & execution measurement methodology
└── tests/                                     # Unit & integration test suite (14 test modules)
    ├── test_apply.py, test_archive.py, test_ast_transform.py, test_audit.py, ...
    ├── test_classify.py, test_flagfree.py, test_guard.py, test_install.py, ...
    └── test_inventory.py, test_inventory_identity.py, test_plan.py, test_scan.py, ...
```

## 4. End-to-End 14-Stage Workflow

Use `flagfree.py prepare`, `flagfree.py resume`, and `flagfree.py status` (see [workflow.md](.agents/skills/flagfree/references/workflow.md) for script-by-script details):

1. **Inventory** (`inventory.py`): Collect project features, active environment flags, full project-wide environment coverage, and non-secret organisation/project/environment target IDs.
2. **Source Scan** (`scan.py`): Recursively scan `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` files under `--root` (excluding `.agents`, `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, `dist`, `build`, `coverage`), separating static `flagsmith.hasFeature("...")` calls from `DYNAMIC` patterns.
3. **Classify** (`classify.py`): Assign `KEEP`, `REVIEW`, `UNKNOWN`, or `REMOVE` (`REMOVE` strictly requires explicit `--retire` intent, zero static/dynamic source references, zero overrides, zero `code_references`, and complete project-wide environment coverage).
4. **Archival Plan** (`plan.py`): Generate a deterministic `schema_version: "1.1"` project-wide archival plan (`code_edits: []`).
5. **AST Transformation Proposal** (`transform.py`): Generate read-only before/after diffs, file hashes, and a SHA-256 `plan_digest` when `project_feature.enabled == environment_flag.enabled`, flag type is `standard`, overrides are `0`, and zero dynamic references exist.
6. **Human Transformation Approval Checkpoint**: Display diffs and `transform_plan_digest`; halt without writing any files.
7. **Branch-First Atomic Apply** (`apply.py`): Verify approval digest, `HEAD == base_commit`, clean working tree, target IDs, and pre/post file hashes; create/checkout `flagfree/retire-...` **before** atomically writing changes via `os.replace` (`--dry-run` previews without writing).
8. **Independent Verification** (`verify.py`): Confirm `HEAD == base_commit`, no unrelated edits, expected output SHA-256 hashes, AST re-parsing, zero remaining static references, dynamic warnings, and optional trusted Python `unittest` execution (`PASS` / `FAIL` / `REVIEW`).
9. **GitHub PR Creation** (`github.py`): Check `gh auth status`, `origin`, and duplicate/closed-unmerged PRs; stage **only** approved files, commit, push to `flagfree/retire-...` (never `main` or `--force`), and open a PR with plan digest and verification evidence.
10. **Wait for Human PR Merge**: Poll `gh pr view`; block archival until `normalized_state == "MERGED"`.
11. **Separate Project-Wide Archival Approval**: Rebuild/verify post-cleanup archival state, disclose project-wide impact, and require `--archival-approval <DIGEST> --confirm-separate-archival` (rejecting reuse of the transformation digest).
12. **Project-Wide Flagsmith Archival** (`archive.py`): Re-run 13 pre-archive gates and project-wide environment coverage (`REVIEW` exit 2 on incomplete coverage, enabled flag, overrides, or `code_references > 0`), then execute **only** `flagsmith feature update <flag> --archive` (never `delete`, `--yes`, or `--no-input`).
13. **Post-Archive Verification**: Re-fetch `flagsmith feature list --json` and `--include-archived --json` to record `PASS` or `FAIL` (never auto-unarchives on mismatch).
14. **Tamper-Evident Audit Log** (`audit.py`): Append secret-redacted, SHA-256 hash-chained JSONL records and update the external checkpoint file.

## 5. Flagsmith Integration & Identity Validation

Verified against **Flagsmith CLI v2.0.0** across project, organisation, environment, feature, and flag layers:

- **Context & target IDs (read-only)**: `flagsmith config --json` (in-memory only; SDK keys discarded), `flagsmith organisation list --json`, `flagsmith project list --json`, `flagsmith environment list --json`.
- **Authoritative numeric ID validation**: `inventory.py` resolves organisation, project, and environment targets authoritatively by positive integer `id` (`project.value`, `organisation.value`, and verified environment-to-project ownership), failing closed if any numeric ID or project/organisation mapping conflicts. If a server display name (`project list` / `organisation list`) differs from a local CLI config display-name hint while numeric IDs match, FlagFree records a non-blocking warning (propagated to `classification-report.json`) rather than falsely failing.
- **Multi-environment coverage (in-memory API keys)**: `inventory.py` collects `flagsmith feature list --json` and active-environment `flagsmith flag list --json`. To inspect **every** environment in the target project before allowing archival, `fetch_project_environment_coverage()` extracts each environment record's `api_key` from `flagsmith environment list --json` and invokes `subprocess.run(["flagsmith", "flag", "list", "--json", "-e", environment_key], ..., shell=False)`. Environment `api_key` values are **never** persisted in inventories, plans, or audit logs, no shell is spawned, recorded command labels are sanitized to `flagsmith flag list --json -e <REDACTED>`, and passed secrets are scrubbed from CLI error strings. *(Subprocess caveat: because `-e` passes the key on the child command line, it is temporarily visible in the OS process argument list while that short-lived `flagsmith` CLI call executes; see Section 7.)*
- **Reversible project-level archival**: `flagsmith feature update <feature> --archive` (reversible via `--unarchive`, verified against `flagsmith feature list --include-archived --json`; distinct from destructive `flagsmith feature delete`, which FlagFree never executes).

## 6. Installation & Using FlagFree in Your Repository

### Prerequisites & Setup

- **Python**: Tested on **Python 3.12+** (`3.12.8`); installer scripts require **Python >= 3.10** (standard library only; no `pip` dependencies).
- **Node.js & npm**: Tested on **Node.js v22+** (`v22.20.0`); `install.py` requires **Node.js >= 20** with `npm` on `PATH` for pinned AST parsing (`recast@0.24.3`, `@babel/parser@8.1.3`).
- **CLIs**: `git`, **Flagsmith CLI v2.0.0** (`flagsmith`), and **GitHub CLI** (`gh`) on `PATH`.
- **Auth**: Configure Flagsmith (`flagsmith login` / `flagsmith init`, keeping `flagsmith.json` gitignored) and GitHub (`gh auth login`, checked with `gh auth status`).

For local development inside this repository:

```powershell
Push-Location ".agents/skills/flagfree/scripts"
npm ci
Pop-Location
```

### Installing into a Separate Target Repository

**Windows (PowerShell):**

```powershell
.\install.ps1 -Target "C:\path\to\your-app"
.\install.ps1 -Action update -Target "C:\path\to\your-app"
.\install.ps1 -Action uninstall -Target "C:\path\to\your-app"
```

**Cross-platform (Python — supports `install`, `update`, `uninstall`, `--skip-npm-ci`, `--force`):**

```bash
python .agents/skills/flagfree/scripts/install.py install --target /path/to/your-app
python .agents/skills/flagfree/scripts/install.py update --target /path/to/your-app
python .agents/skills/flagfree/scripts/install.py uninstall --target /path/to/your-app
```

The installer copies only the clean skill bundle (`SKILL.md`, `references/`, `assets/contracts/`, `scripts/`), runs `npm ci` inside `<target>/.agents/skills/flagfree/scripts`, writes `.flagfree-install.json`, and appends exclusions (`flagsmith.json`, `inventory.json`, `scan-report.json`, `classification-report.json`, `.flagfree-state/`, `flagfree-audit.jsonl`, `node_modules/`, `.env*`) to `<target>/.gitignore`. Local credentials, audit logs, and runtime state are never copied.

After installing, commit `.gitignore` and `.agents/skills/flagfree/` (never `node_modules/`, `flagsmith.json`, or `.flagfree-state/`), configure `flagsmith init` locally, and open the repository in **Google Antigravity IDE** for automatic skill discovery.

### Quickstart: End-to-End CLI Walkthrough

Run from your target repository using `.agents/skills/flagfree/scripts/flagfree.py` (inside the FlagFree source repo, root [flagfree.py](flagfree.py) delegates to the same orchestrator). FlagFree separates **referenced-flag cleanup** (AST code removal -> PR -> merge -> archival) from **already-unreferenced flag archival planning**:

#### A. Code-Referenced Flag Cleanup (`prepare` -> PR -> Post-Merge Archival)

Do **not** pass `--retire` when preparing a flag that still has source references (`prepare` classifies it as `KEEP` while generating the AST `transform-plan.json`, and `resume` automatically re-classifies it with retirement intent once the cleanup PR merges):

```powershell
# 1. Prepare: inventory + environment coverage, scan source, classify, and propose AST edits.
#    Stops at `AWAITING_TRANSFORMATION_APPROVAL` and prints `transform_plan_digest`.
python .agents/skills/flagfree/scripts/flagfree.py prepare `
  --root . `
  --flag legacy_promo `
  --state-dir .flagfree-state

# 2. Transformation approval: apply AST edits on a dedicated flagfree/retire-... branch, verify, and open PR.
#    (Stops at `AWAITING_PR_MERGE` with the PR URL and branch name.)
python .agents/skills/flagfree/scripts/flagfree.py resume `
  --state-dir .flagfree-state `
  --root . `
  --expected-repo OWNER/REPO `
  --transformation-approval <TRANSFORM_DIGEST>

# 3. PR merge gate: re-running before the PR is merged keeps pausing at `AWAITING_PR_MERGE`.
#    After a human merges the PR on GitHub and you update your local base branch, run resume again
#    to re-classify post-cleanup code as `REMOVE` and obtain `archival_plan_digest` (`AWAITING_ARCHIVAL_APPROVAL`).
python .agents/skills/flagfree/scripts/flagfree.py resume `
  --state-dir .flagfree-state `
  --root . `
  --expected-repo OWNER/REPO `
  --transformation-approval <TRANSFORM_DIGEST>

# 4. Separate archival approval: execute reversible project-wide archival across ALL Flagsmith environments.
python .agents/skills/flagfree/scripts/flagfree.py resume `
  --state-dir .flagfree-state `
  --root . `
  --expected-repo OWNER/REPO `
  --transformation-approval <TRANSFORM_DIGEST> `
  --archival-approval <ARCHIVAL_DIGEST> `
  --confirm-separate-archival

# 5. Inspect workflow artifacts and verify the hash-chained JSONL audit trail & checkpoint.
python .agents/skills/flagfree/scripts/flagfree.py status --state-dir .flagfree-state
```

*(Note: `resume` also accepts `--flag <FLAG_NAME>`, `--pr-ref <REF>`, `--base-branch <BRANCH>`, and `--run-tests`.)*

#### B. Already-Unreferenced Flag Planning (`prepare --retire` + `guard.py`)

When a flag already has zero static/dynamic source references, pass `--retire <FLAG_NAME>` to `prepare` (without `--retire`, `classify.py` marks an unreferenced flag `UNKNOWN` and `prepare` stops at `STOPPED_UNKNOWN`):

```powershell
# Classify as `REMOVE`, build a canonical v1.1 `archival-plan.json` (`READY_FOR_APPROVAL`),
# and verify its SHA-256 digest and base commit without mutating Flagsmith:
python .agents/skills/flagfree/scripts/flagfree.py prepare `
  --root . `
  --flag unused_flag `
  --state-dir .flagfree-state `
  --retire unused_flag

python .agents/skills/flagfree/scripts/guard.py `
  --plan .flagfree-state/archival-plan.json `
  --verify-approval <ARCHIVAL_DIGEST> `
  --current-commit <HEAD_SHA> `
  --expected-project-id <PROJECT_ID> `
  --expected-environment-id <ENV_ID>
```

Because `unused_flag` needs no code edits (`transform-plan.json` records `NO_TRANSFORMATIONS`), `prepare` stops cleanly at `STOPPED_REMOVE`: `flagfree.py resume` enforces post-merge PR evidence (`--pr-ref` matching a merged cleanup PR) and refuses to auto-archive without a merged PR reference.

## 7. Safety Model, AST Scope & Security Limitations

- **Three separate human checkpoints** ([safety-rules.md](.agents/skills/flagfree/references/safety-rules.md)): (1) AST source-transformation digest (`apply.py --approval`), (2) human GitHub PR review & merge (never auto-merged), and (3) separate post-merge archival approval (`archive.py --archival-approval <DIGEST> --confirm-separate-archival`). Reusing the transformation digest for archival is rejected.
- **Distinct plan `feature_id` binding**:
  - **AST transformation plans** (`schema_version: "1.0"`, `plan_type: "code_transformation"`): single-flag plans binding `flag.feature_id` alongside `base_commit` and `target`.
  - **Archival plans** (`schema_version: "1.1"`): multi-flag cleanup plans binding `feature_id` on every flag and action (`flags[].feature_id`, `actions[].feature_id`) alongside `base_commit` and `target`.
- **Project-wide archival gating**: Archiving a Flagsmith feature affects every environment in the project. If `fetch_project_environment_coverage()` cannot inspect every project environment via in-memory `-e <api_key>`, or finds `enabled=True`, nonzero overrides, or `code_references > 0` in any environment, `archive.py` refuses archival with an actionable `REVIEW` result (exit 2).
- **Conservative SDK & AST rules** ([ast-transformation.md](.agents/skills/flagfree/references/ast-transformation.md)):
  - *Supported*: `if (flagsmith.hasFeature("flag")) { ... } [else { ... }]` (including unreachable trailing statement pruning after terminating branches), `!flagsmith.hasFeature("flag")`, simple ternaries (`cond ? a : b`), and simple JSX child conditionals (`{cond && <Comp />}`, `{cond ? <A /> : <B />}` / `null`) across `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`.
  - *Refused / Marked `DYNAMIC` (`REVIEW`)*: Dynamic flag keys (`flagsmith.hasFeature(flagName)`), template literals, aliased clients (`const f = flagsmith`), destructuring (`const { hasFeature } = flagsmith`), optional chaining (`flagsmith?.hasFeature(...)`), bracket lookups, unsupported SDK methods, wrapper functions receiving `flagsmith`, compound expressions, lexical scope collisions, conflicting project vs. environment `enabled` booleans, nonzero overrides, and multivariate flags.
- **Security limitations**:
  - **Subprocess argument visibility during environment polling**: `inventory.py` passes each environment's `api_key` via `flagsmith flag list --json -e <environment_key>` using `shell=False`, never writes it to disk, and redacts it from command labels/errors; however, while that `flagsmith` child process is running, `-e <api_key>` is temporarily present in OS process arguments (`argv`) and can be observed by same-user or privileged process-monitoring tools on the host.
  - **Local audit chain vs. remote attacker**: A local JSONL hash chain plus checkpoint detects accidental corruption, single-file tampering, and truncation, not an attacker with write access to both files on the same host (replicate to WORM storage for compliance).
  - **Interactive Flagsmith CLI prompts**: `archive.py` omits `--yes` and `--no-input`; if CLI prompts block in a non-interactive shell, archival fails closed.
  - **Unit/demo mocking**: Automated unit tests and `demo/run_demo.py` mock Flagsmith and GitHub mutations to avoid altering live infrastructure.

## 8. Reproducible Mocked Demo

Run the integrated lifecycle demo in one command (uses a temporary directory and mocked providers; never touches Toggle Wars or live GitHub):

```powershell
python demo/run_demo.py
```

The demo exercises `legacy_promo` (AST cleanup -> unapproved refusal -> approved apply -> verify -> mock PR -> unmerged refusal -> post-merge separate archival approval -> mock archive -> post-archive verify), `keep_checkout_banner` (`KEEP`), `ambiguous_experiment` (`REVIEW` via nonzero `segment_overrides` & `code_references`), and hash-chained audit/checkpoint verification.

### Observed Mocked Demo Metrics

These metrics come from the mocked demo (`demo/run_demo.py`), **not** live production Flagsmith archival or real GitHub API mutations:
- **Mocked CLI calls**: `71`
- **Audit events written**: `5` (hash-chained + checkpoint-verified)
- **Observed Antigravity IDE runtimes (4 model runs)**: `5.07–5.52 s` (standalone `python demo/measure_run.py` measures local Python runtime directly)
- **Final workflow status / Verification**: `COMPLETED` / `PASS`

## 9. Testing & Verification Evidence

### Unit & Integration Test Suite (`136` Tests Passing)

```powershell
python -m unittest discover -s tests -v
```

- Verified **136 tests passing (`OK`)** across all 14 `tests/test_*.py` modules, covering inventory collection, numeric target identity validation & display-name warnings, conservative static/dynamic scanning, classification rules, v1.1 plan validation/digests, AST transformations & subprocess timeout handling, atomic apply/rollback, independent verification, GitHub PR safety gates, post-merge archival & project-wide coverage refusals, hash-chained audit integrity, installer portability, and the `flagfree.py` orchestrator (with mocked Flagsmith/GitHub providers).
- *(Note: `verify.py --run-tests` runs only the trusted Python `unittest` command when a `tests/` directory exists; JS/TS target repositories should run their own test suite manually prior to PR merge.)*

### Clean-Clone Verification

Verified in a fresh `git clone` with no local credentials or pre-existing state:
- `npm ci` in `.agents/skills/flagfree/scripts` installed pinned `recast@0.24.3` and `@babel/parser@8.1.3` cleanly.
- `python -m unittest discover -s tests` passed (`136` tests, `OK`).
- `python demo/run_demo.py` (`COMPLETED` / `PASS`, `71` mocked CLI calls, `5` valid audit events) and `python demo/measure_run.py` (`null` token counts) executed cleanly.

### Separate-Repository Controlled-Environment Acceptance Testing

FlagFree was installed and exercised in a separate developer repository using the portable installer. The installed skill was discovered and read in Google Antigravity IDE. The acceptance work covered scanning, dynamic-reference handling, AST planning, approval enforcement, branch creation, verification, local merge, audit integrity, and simulated archival safety paths.

Flagsmith CLI and GitHub operations were mocked for the acceptance tests. No production flags were archived and no real GitHub pull request was created.

## 10. Agent Model Compatibility and Token Measurements

FlagFree's mocked integrated lifecycle (`demo/run_demo.py` / `flagfree.py`) was exercised in **Google Antigravity IDE** across four separate, fresh conversations covering different models and reasoning modes:

| Model | Mode | Uncached input | Cached input | Output | Total reported tokens | Runtime | Result |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Gemini 4 Hydrogen | High | 23,743 | 47,189 | 1,126 | 72,058 | 5.22 s | PASS |
| GPT-OSS 120B | Medium | 23,085 | 34,176 | 1,103 | 58,364 | 5.07 s | PASS |
| Claude Opus 4.6 | Thinking | 22,594 | 97,255 | 1,550 | 121,399 | 5.14 s | PASS |
| Claude Sonnet 4.6 | Thinking | 23,031 | 147,997 | 1,734 | 172,762 | 5.52 s | PASS |

### Important Measurement Qualifications

- **Separate observed runs**: The original Gemini run and the GPT-OSS 120B, Claude Opus 4.6, and Claude Sonnet 4.6 runs each executed in separate fresh conversations. These are observed executions, not a standardized cross-provider benchmark.
- **Token breakdown**: `Total reported tokens = Uncached input + Cached input + Output`. Cached input is reported separately because prompt-caching policies, accounting, and tokenization differ by model provider.
- **Claude Opus 4.6 conservative total**: Uses the conservative calculation excluding ambiguous step 19, which combined Git status verification with transcript inspection.
- **Claude recalculation**: Both Claude Opus 4.6 and Claude Sonnet 4.6 totals were recalculated from their original conversation transcripts to exclude pure transcript-inspection and reporting turns.
- **GPT-OSS 120B recoverable errors**: The GPT-OSS 120B transcript recorded two recoverable invalid-output events during execution before the workflow recovered, completed (`COMPLETED`), and passed post-archive verification (`PASS`).
- **Not a cost or quality ranking**: A lower total token count does not imply the cheapest or best model across providers (per-token pricing, cached-read discounts, latency, and recovery behavior vary).
- **Simulated workflow outcome**: All four runs executed the safe mocked demo workflow (`COMPLETED`) and passed post-archive verification (`PASS`), without mutating real Flagsmith projects or GitHub repositories.

### Measurement Method

- Per-turn token counters were collected from Antigravity's transcript telemetry across each separate conversation and summed across the demo execution turns; unrelated telemetry-inspection and reporting turns were excluded.
- Local workspace scripts cannot read provider API token telemetry directly. Run the reproducible execution harness ([docs/token-measurement.md](docs/token-measurement.md)) to measure wall-clock runtime, mocked CLI calls, and audit events locally (`token_counts` fields are reported explicitly as `null`):

```powershell
python demo/measure_run.py
```

## 11. Project Roadmap

- Cross-file alias/dataflow tracking for dynamic Flagsmith wrappers
- Support for additional verified Flagsmith SDK methods (e.g., `getValue`) and React SDK hooks
- Remote WORM / signed CI artifact sink for audit checkpoints
- Native JS/TS test-runner allowlist configuration for `verify.py`
