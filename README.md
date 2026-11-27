# FlagFree

Evidence-based, approval-gated **Flagsmith** feature flag retirement engine and AI agent skill.

---

## 1. Problem

Engineering teams adopt feature flags for progressive rollouts and experiments, then leave retired flags scattered across application code and Flagsmith projects long after launches finish. Manual cleanup is slow and error-prone: removing the wrong branch breaks production, while archiving a flag still referenced in code or segment rules causes unexpected runtime behavior.

## 2. Why Stale Feature Flags Are Dangerous

- **Dead-branch drift**: Untested fallback paths accumulate technical debt and complicate refactoring.
- **Configuration divergence**: Project-level defaults and environment-level flag states (e.g., Development vs. Production) frequently differ, making naive "disabled = unused" assumptions unsafe.
- **Premature archival**: Archiving a flag in Flagsmith before source code cleanup merges to main can break live code paths.
- **Unresolved dynamic lookups**: Calls like `flagsmith.hasFeature(flagName)` or Flagsmith segment/identity overrides cannot be safely retired by simple static heuristics.

## 3. What FlagFree Does

FlagFree pairs conservative static/AST analysis with deterministic SHA-256 plan digests, explicit human approvals, GitHub pull requests, post-merge Flagsmith archival, and tamper-evident JSONL audit logging:

- **Read-only discovery & project-wide coverage** (`inventory.py`, `scan.py`, `classify.py`)
- **Two distinct deterministic plans**:
  - Canonical **archival plan** (`schema_version: "1.1"`, `plan.py` + `guard.py`, `code_edits: []`, `scope: "project_wide"`)
  - Canonical **AST code-transformation plan** (`plan_type: "code_transformation"`, `transform.py` using `recast@0.24.3` + `@babel/parser@8.1.3`)
- **Branch-first approval-gated application & independent verification** (`apply.py`, `verify.py`)
- **Safe GitHub selective commit, PR, and merge-state inspection** (`github.py`)
- **Post-merge project-wide Flagsmith archival & verification** (`archive.py`)
- **Append-only SHA-256 hash-chained audit trail with external checkpoints** (`audit.py`)
- **Portable orchestrator** (`.agents/skills/flagfree/scripts/flagfree.py` + root `flagfree.py`), **installer** (`install.ps1` / `.agents/skills/flagfree/scripts/install.py`), and **Antigravity Skill** (`.agents/skills/flagfree/SKILL.md`)

## 4. Architecture

```text
FlagFree/
├── flagfree.py                                # Root delegating wrapper to portable orchestrator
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
│       ├── scan.py                            # Conservative JS/TS source scanner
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
│   ├── run_demo.py                            # Repeatable one-command integrated demo
│   └── measure_run.py                         # Reproducible runtime/CLI measurement harness
├── docs/
│   └── token-measurement.md                   # Token & execution measurement methodology
└── tests/                                     # Unit & integration test suite (unittest)
    ├── test_apply.py, test_archive.py, test_ast_transform.py, test_audit.py, ...
    ├── test_classify.py, test_flagfree.py, test_guard.py, test_install.py, ...
    └── test_inventory.py, test_inventory_identity.py, test_plan.py, test_scan.py, ...
```

## 5. End-to-End Workflow

1. **Inventory** (`inventory.py`): Collect project features, environment flags, and non-secret organisation/project/environment target IDs.
2. **Source Scan** (`scan.py`): Conservatively scan `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` for `flagsmith.hasFeature(...)`, preserving `STATIC` vs `DYNAMIC` uncertainty.
3. **Classify** (`classify.py`): Classify each flag as `KEEP`, `REVIEW`, `UNKNOWN`, or `REMOVE` (strictly requiring explicit `--retire` intent plus zero references/overrides).
4. **Plan Generation** (`plan.py`): Generate a deterministic `schema_version: "1.1"` archival plan (`code_edits: []`).
5. **AST Transformation Proposal** (`transform.py`): Generate exact before/after diffs and per-file SHA-256 hashes when project and environment states agree (`standard` flag, 0 overrides, 0 dynamic references).
6. **Human Approval Checkpoint**: Present SHA-256 digests and diffs; stop without modifying anything.
7. **Apply** (`apply.py`): Verify exact approval digest, `HEAD == base_commit`, clean working tree, target identity, and file hashes; atomically write approved files (`--dry-run` previews without writing).
8. **Verify** (`verify.py`): Independently verify `HEAD`, working tree scope, output hashes, AST re-parsing, zero static references, and optional trusted Python tests (`PASS` / `FAIL` / `REVIEW`).
9. **GitHub PR** (`github.py`): Check for duplicate/closed-unmerged PRs, create `flagfree/retire-...` branch, stage ONLY approved files, commit, push (no force push, never `main`), and create PR via `gh`.
10. **Wait for PR Merge**: Inspect PR state via `gh pr view`; block archival until `normalized_state == "MERGED"`.
11. **Separate Archival Approval**: Require explicit `--archival-approval` + `--confirm-separate-archival` distinct from transformation approval.
12. **Archive** (`archive.py`): Execute ONLY `flagsmith feature update <flag> --archive` (never `delete`, `--yes`, or `--no-input`).
13. **Post-Archive Verification**: Re-fetch `flagsmith feature list --json` and `flagsmith feature list --include-archived --json` to confirm `PASS`, `FAIL`, or `REVIEW` (never auto-unarchives).
14. **Audit** (`audit.py`): Append secret-redacted, SHA-256 hash-chained JSONL events and update the external checkpoint.

Use `flagfree.py prepare`, `flagfree.py resume`, and `flagfree.py status` to coordinate the lifecycle from a single CLI.

## 6. Flagsmith Integration & Verified CLI Commands

Verified against **Flagsmith CLI v2.0.0**:

- Context & target IDs (read-only): `flagsmith config --json` (in-memory only; SDK keys redacted), `flagsmith organisation list --json`, `flagsmith project list --json`, `flagsmith environment list --json`
- Feature & flag discovery (read-only): `flagsmith feature list --json`, `flagsmith feature list --include-archived --json`, `flagsmith flag list --json`
- Reversible archival: `flagsmith feature update <feature> --archive` (reversible via `--unarchive`; distinct from `flagsmith feature delete`)

## 7. Installation Prerequisites

- **Python**: 3.12+ (uses Python standard library only; no `pip` dependencies required)
- **Node.js**: v22+ and `npm` (for AST parsing via `recast@0.24.3` + `@babel/parser@8.1.3`)
- **Git**: `git` CLI on `PATH`
- **Flagsmith CLI**: v2.0.0 (`flagsmith` on `PATH`) for live discovery/archival
- **GitHub CLI**: `gh` on `PATH` for PR creation/inspection

Install the pinned Node AST dependencies:

```powershell
Push-Location ".agents/skills/flagfree/scripts"
npm ci
Pop-Location
```

## 8. Setup & Authentication

1. Authenticate Flagsmith CLI and bind project/environment locally (`flagsmith login` / `flagsmith init`, keeping `flagsmith.json` gitignored—never commit SDK keys).
2. Authenticate GitHub CLI (`gh auth login`) and verify with `gh auth status`.
3. Never place API keys, environment SDK keys, or access tokens in plans or audit logs (`guard.py`, `inventory.py`, and `audit.py` reject or redact secrets).

## 9. Installing FlagFree Into a Separate Application Repository

Tested with **Google Antigravity IDE / CLI** (skill discovery via `.agents/skills/*/SKILL.md`). Other coding agents/IDEs may not automatically discover `.agents/skills/` and have not been verified.

### Install from FlagFree root

**Windows (PowerShell):**

```powershell
.\install.ps1 -Target "C:\path\to\your-app"
```

**Cross-platform (Python):**

```bash
python .agents/skills/flagfree/scripts/install.py install --target /path/to/your-app
```

This copies the self-contained skill (`SKILL.md`, `references/`, `assets/contracts/`, `scripts/`), runs `npm ci` inside `<target>/.agents/skills/flagfree/scripts`, and appends runtime/secret exclusions to `<target>/.gitignore`. Local credentials (`flagsmith.json`), `node_modules/`, inventory files, scan reports, and audit logs are **never** copied into the target repository.

### Update or Uninstall

```powershell
# Update installed skill files and refresh pinned npm dependencies
.\install.ps1 -Action update -Target "C:\path\to\your-app"

# Remove FlagFree skill from the target repository without touching application source
.\install.ps1 -Action uninstall -Target "C:\path\to\your-app"
```

After installing:
1. Commit `.gitignore` and `.agents/skills/flagfree/` (never `node_modules/`, `flagsmith.json`, or generated state artifacts).
2. Configure Flagsmith CLI locally in your target repo (`flagsmith login` / `flagsmith init`, keeping `flagsmith.json` untracked).
3. Open the target repository in **Antigravity**, which discovers `.agents/skills/flagfree/SKILL.md` automatically.
4. Run via your Antigravity session or directly with `.agents/skills/flagfree/scripts/flagfree.py prepare --root . --flag <FLAG_NAME> --state-dir .flagfree-state`.

## 10. Approval, Project-Wide Archival & Safety Model

- **Three separate human checkpoints**:
  1. Source transformation approval (`apply.py --approval <TRANSFORM_DIGEST>`) — creates a dedicated non-protected branch (`flagfree/retire-...`) **before** writing any source edits
  2. GitHub PR human review & merge (never auto-merged)
  3. Separate post-merge Flagsmith archival approval (`archive.py --archival-approval <ARCHIVAL_DIGEST> --confirm-separate-archival`)
- **Project-wide archival impact**: Flagsmith archival (`flagsmith feature update <flag> --archive`) is **project-wide** across **every** environment in the project, not only the active CLI environment. FlagFree inspects all project environments (`flagsmith environment list --json` and `flagsmith flag list --json -e <REDACTED>` in memory) and returns an actionable `REVIEW` refusal if full coverage cannot be established or if any environment still has overrides, `code_references > 0`, or the flag enabled.
- **Conservative SDK scanning**: Direct literal `flagsmith.hasFeature("...")` calls are tracked statically; aliases (`const f = flagsmith`), destructuring (`const { hasFeature } = flagsmith`), optional chaining (`flagsmith?.hasFeature(...)`), bracket access, unsupported SDK methods, and indirect wrapper calls passing `flagsmith` are marked `DYNAMIC` and trigger `REVIEW`.
- **Classification alone (`REMOVE`) never authorizes code edits or Flagsmith mutations.**
- **Reusing transformation approval digest as archival approval is explicitly rejected.**
- **Every plan binds to `base_commit`, non-secret `target` IDs, `feature_id`, and canonical SHA-256 digests.**

## 11. Demo Instructions

Run the repeatable, fully mocked integrated lifecycle demo in one command (uses a temporary directory; never touches Toggle Wars or GitHub):

```powershell
python demo/run_demo.py
```

The demo exercises:
- `legacy_promo` (AST code cleanup -> approval refusal -> approved apply -> verify -> mock PR -> unmerged refusal -> separate archival approval -> mock archive -> post-archive verification)
- `keep_checkout_banner` (`KEEP`)
- `ambiguous_experiment` (`REVIEW` due to nonzero `segment_overrides` & `code_references`)
- Hash-chained audit log + external checkpoint verification

## 12. Supported AST Transformations & Limitations

Implemented in [`ast_transform.mjs`](.agents/skills/flagfree/scripts/ast_transform.mjs) using `recast@0.24.3` + `@babel/parser@8.1.3` across `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`:
- **Supported**:
  - `if (flagsmith.hasFeature("flag")) { ... } [else { ... }]` (including `else if`)
  - Negated static checks (`!flagsmith.hasFeature("flag")`)
  - Simple ternary expressions (`cond ? a : b`)
  - Simple JSX child conditionals (`{cond && <Comp />}` and `{cond ? <A /> : <B />}` / `null`)
- **Refused / Unsupported**:
  - Dynamic arguments (`flagsmith.hasFeature(flagName)`, template literals)
  - Compound boolean expressions (`flagsmith.hasFeature("x") && isAdmin`), standalone assignments, optional chaining (`flagsmith?.hasFeature(...)`), or aliased references
  - Conflicting `project_feature.enabled` vs. `environment_flag.enabled`, unknown environment state, nonzero overrides, or multivariate flags
  - Cross-file/alias dataflow resolution is not implemented (fails closed)

## 13. Testing

Run the full `unittest` suite:

```powershell
python -m unittest discover -s tests -v
```

*(Note: `verify.py --run-tests` runs only the trusted Python `unittest` command; JS/TS target repositories should run their own test suite manually prior to PR merge.)*

## 14. Token Measurement

See [docs/token-measurement.md](docs/token-measurement.md) and run:

```powershell
python demo/measure_run.py
```

Exact provider API token counters are not exposed by the IDE/CLI runtime to local scripts; the harness records exact wall-clock time, CLI/tool call counts, and audit event counts without fabricating token numbers.

## 15. Security Limitations

- **Local audit chain vs. remote attacker**: A local JSONL hash chain plus a local checkpoint file catches accidental corruption, single-file tampering, and log truncation, but an attacker with write access to both files on the same machine could rewrite both. Replicate checkpoints or audit logs to an external append-only/WORM store for production compliance.
- **Interactive Flagsmith CLI confirmation**: `archive.py` intentionally omits `--yes` and `--no-input`; in non-interactive shells, if Flagsmith CLI prompts for confirmation, archival fails closed rather than bypassing prompts.
- **Mocked remote tests**: Unit tests and the integrated demo mock Flagsmith and GitHub mutations to avoid altering live infrastructure.

## 16. Project Roadmap

- Cross-file alias/dataflow tracking for dynamic Flagsmith wrappers
- Support for additional verified Flagsmith SDK methods (e.g., `getValue`) and React SDK hooks
- Remote WORM / signed CI artifact sink for audit checkpoints
- Native JS/TS test-runner allowlist configuration for `verify.py`
