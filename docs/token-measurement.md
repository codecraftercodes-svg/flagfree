# Token & Execution Efficiency Measurement

## Procedure

Run the reproducible measurement harness:

```powershell
python demo/measure_run.py
```

## What Is Measured Directly vs. What Is Not Exposed

| Metric | Source | Availability |
| :--- | :--- | :--- |
| Agent / model name | Active conversation setting (`Gemini 4 Hydrogen (High)`) or `standalone-python-cli` | Recorded explicitly |
| Input / Output / Cached tokens | LLM provider API telemetry | **Not exposed** by Antigravity IDE/CLI to local scripts (`null`) |
| Tool / CLI calls (`flagsmith`, `gh`, `git`, `node`) | `MockProviders.cli_calls` + subprocess execution | Measured directly |
| Wall-clock run time (seconds) | `time.perf_counter()` around `run_integrated_demo()` | Measured directly |
| Audit event count | `audit.verify_audit_chain()` | Measured directly |

## Baseline vs. Optimized Workflow Comparison

- **Manual per-script baseline**: An operator or agent invoking each script manually runs up to 11 separate CLI commands (`inventory.py`, `scan.py`, `classify.py`, `plan.py`, `guard.py`, `transform.py`, `apply.py`, `verify.py`, `github.py`, `archive.py`, `audit.py`) and reads intermediate JSON files between turns.
- **Orchestrated workflow (`flagfree.py`)**: Consolidates stages 1–5 into `flagfree.py prepare` and post-approval stages into `flagfree.py resume`, eliminating intermediate file-wiring commands while keeping every approval and PR-merge gate intact.
- **Limitation**: Because exact provider token counts are unavailable from the local runtime, FlagFree does not claim unmeasured LLM token savings or extrapolate token counts from output line counts.
