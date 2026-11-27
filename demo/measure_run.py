"""Reproducible measurement harness for FlagFree integrated workflow execution.

Measures actual wall-clock runtime, subprocess/CLI call counts, and artifact
byte sizes without inventing LLM token numbers.

Usage:
    python demo/measure_run.py
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from demo import run_demo  # noqa: E402


def measure_integrated_run(*, model_label: str = "standalone-python-cli") -> dict:
    """Run the integrated demo and report real observable execution metrics."""
    started = time.perf_counter()
    demo_result = run_demo.run_integrated_demo()
    elapsed = round(time.perf_counter() - started, 4)

    return {
        "measurement_type": "reproducible_integrated_demo",
        "agent_or_model": model_label,
        "token_counts": {
            "available_to_workspace_script": False,
            "input_tokens": None,
            "output_tokens": None,
            "cached_tokens": None,
            "limitation": (
                "Exact model input/output/cached token counts are not exposed by "
                "the Antigravity IDE/CLI runtime to workspace Python scripts and "
                "are intentionally reported as null rather than estimated."
            ),
        },
        "observed_execution": {
            "total_runtime_seconds": elapsed,
            "mocked_cli_calls": demo_result["mocked_cli_call_count"],
            "audit_events_written": demo_result["audit_chain"]["event_count"],
            "final_status": demo_result["final_status"],
            "post_archive_outcome": demo_result["post_archive_outcome"],
        },
    }


if __name__ == "__main__":
    print(json.dumps(measure_integrated_run(), indent=2))
