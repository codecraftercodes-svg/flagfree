"""Root convenience wrapper delegating to `.agents/skills/flagfree/scripts/flagfree.py`."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

_SCRIPTS_DIR = Path(__file__).resolve().parent / ".agents" / "skills" / "flagfree" / "scripts"
_IMPL_PATH = _SCRIPTS_DIR / "flagfree.py"

if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

_spec = importlib.util.spec_from_file_location("_flagfree_skill_orchestrator", _IMPL_PATH)
if _spec is None or _spec.loader is None:
    raise ImportError(f"Unable to load canonical orchestrator from {_IMPL_PATH}")
_impl = importlib.util.module_from_spec(_spec)
sys.modules["_flagfree_skill_orchestrator"] = _impl
_spec.loader.exec_module(_impl)

OrchestratorError = _impl.OrchestratorError
build_parser = _impl.build_parser
main = _impl.main
prepare_workflow = _impl.prepare_workflow
resume_workflow = _impl.resume_workflow
workflow_status = _impl.workflow_status

# Re-export submodules used in tests / demos that monkeypatch flagfree.*
apply_mod = _impl.apply_mod
archive_mod = _impl.archive_mod
audit = _impl.audit
classify = _impl.classify
github = _impl.github
guard = _impl.guard
inventory_mod = _impl.inventory_mod
plan_mod = _impl.plan_mod
scan = _impl.scan
transform = _impl.transform
verify_mod = _impl.verify_mod


if __name__ == "__main__":
    raise SystemExit(main())
