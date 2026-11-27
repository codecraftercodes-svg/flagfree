"""Unit tests for FlagFree's conservative source-code scanner (scripts/scan.py)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = (
    Path(__file__).resolve().parents[1] / ".agents" / "skills" / "flagfree" / "scripts"
)
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import scan  # noqa: E402


class ScanTests(unittest.TestCase):
    """Test conservative static/dynamic Flagsmith detection and safety boundaries."""

    def _write(self, root: Path, rel_path: str, content: str) -> Path:
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def test_static_and_dynamic_detection_with_line_column_and_relative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "src/checkout.js",
                (
                    "export function run(flagsmith, flagName) {\n"
                    '  const a = flagsmith.hasFeature("show_demo_button");\n'
                    "  const b = flagsmith.hasFeature(flagName);\n"
                    "  return a && b;\n"
                    "}\n"
                ),
            )

            report = scan.build_scan_report(root)

            self.assertEqual(report["schema_version"], "0.1")
            self.assertEqual(len(report["references"]), 1)
            self.assertEqual(len(report["dynamic_references"]), 1)

            static_ref = report["references"][0]
            self.assertEqual(static_ref["file"], "src/checkout.js")
            self.assertEqual(static_ref["line"], 2)
            self.assertEqual(static_ref["column"], 13)
            self.assertEqual(static_ref["method"], "flagsmith.hasFeature")
            self.assertEqual(static_ref["flag_name"], "show_demo_button")
            self.assertEqual(static_ref["reference_type"], "STATIC")
            self.assertIn('flagsmith.hasFeature("show_demo_button")', static_ref["snippet"])

            dynamic_ref = report["dynamic_references"][0]
            self.assertEqual(dynamic_ref["file"], "src/checkout.js")
            self.assertEqual(dynamic_ref["line"], 3)
            self.assertEqual(dynamic_ref["column"], 13)
            self.assertEqual(dynamic_ref["method"], "flagsmith.hasFeature")
            self.assertIsNone(dynamic_ref["flag_name"])
            self.assertEqual(dynamic_ref["reference_type"], "DYNAMIC")

    def test_multiple_references_in_one_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "app.ts",
                (
                    "const x = flagsmith.hasFeature('alpha_flag') && "
                    'flagsmith.hasFeature("beta_flag");\n'
                    "const y = flagsmith.hasFeature(getDynamicName());\n"
                ),
            )

            report = scan.build_scan_report(root)
            self.assertEqual(
                [ref["flag_name"] for ref in report["references"]],
                ["alpha_flag", "beta_flag"],
            )
            self.assertEqual(len(report["dynamic_references"]), 1)
            self.assertEqual(report["references"][0]["line"], 1)
            self.assertEqual(report["references"][1]["line"], 1)
            self.assertGreater(
                report["references"][1]["column"],
                report["references"][0]["column"],
            )

    def test_comment_and_string_literal_handling_and_unrelated_code_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "comments.js",
                (
                    '// flagsmith.hasFeature("line_comment_flag")\n'
                    '/* flagsmith.hasFeature("block_comment_flag") */\n'
                    'const docExample = \'flagsmith.hasFeature("inside_string")\';\n'
                    'function helper() { return otherClient.hasFeature("not_flagsmith"); }\n'
                    'const active = flagsmith.hasFeature("real_flag");\n'
                ),
            )

            report = scan.build_scan_report(root)
            self.assertEqual(len(report["references"]), 1)
            self.assertEqual(report["references"][0]["flag_name"], "real_flag")
            self.assertEqual(report["dynamic_references"], [])

    def test_supported_extensions_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
                self._write(
                    root,
                    f"src/file{ext}",
                    f'flagsmith.hasFeature("flag_{ext.lstrip(".")}");\n',
                )
            # Unsupported extensions must be ignored
            self._write(root, "src/notes.md", 'flagsmith.hasFeature("ignored_md");\n')
            self._write(root, "src/data.json", '{"x": "flagsmith.hasFeature(\\"ignored_json\\")"}\n')
            self._write(root, "src/script.py", 'flagsmith.hasFeature("ignored_py")\n')

            report = scan.build_scan_report(root)
            detected_files = sorted(ref["file"] for ref in report["references"])
            self.assertEqual(
                detected_files,
                [
                    "src/file.cjs",
                    "src/file.js",
                    "src/file.jsx",
                    "src/file.mjs",
                    "src/file.ts",
                    "src/file.tsx",
                ],
            )

    def test_excluded_directories_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for excluded in (
                ".git",
                ".venv",
                "venv",
                "node_modules",
                "__pycache__",
                "dist",
                "build",
                "coverage",
            ):
                self._write(
                    root,
                    f"{excluded}/ignored.js",
                    'flagsmith.hasFeature("should_be_skipped");\n',
                )
            self._write(root, "src/included.js", 'flagsmith.hasFeature("kept_flag");\n')

            report = scan.build_scan_report(root)
            self.assertEqual(len(report["references"]), 1)
            self.assertEqual(report["references"][0]["file"], "src/included.js")
            self.assertEqual(report["references"][0]["flag_name"], "kept_flag")

    def test_oversized_files_are_skipped_and_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "src/huge.js",
                'const pad = "' + ("a" * 500) + '";\nflagsmith.hasFeature("too_big");\n',
            )
            self._write(root, "src/small.js", 'flagsmith.hasFeature("small_flag");\n')

            report = scan.build_scan_report(root, max_file_size=128)
            self.assertEqual([r["flag_name"] for r in report["references"]], ["small_flag"])
            self.assertEqual(len(report["skipped_files"]), 1)
            self.assertEqual(report["skipped_files"][0]["path"], "src/huge.js")
            self.assertEqual(report["skipped_files"][0]["reason"], "file_too_large")
            self.assertGreater(len(report["warnings"]), 0)

    def test_missing_scan_directory_handled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist"
            with self.assertRaises(scan.ScanRootError):
                scan.build_scan_report(missing)
            self.assertEqual(scan.main(["--root", str(missing)]), 1)

    def test_json_report_output_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "app"
            out_file = Path(tmp) / "reports" / "scan-report.json"
            self._write(root, "index.js", 'flagsmith.hasFeature("cli_flag");\n')

            exit_code = scan.main(["--root", str(root), "--output", str(out_file)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_file.is_file())

            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], "0.1")
            self.assertEqual(len(payload["references"]), 1)
            self.assertEqual(payload["references"][0]["file"], "index.js")
            self.assertEqual(payload["references"][0]["flag_name"], "cli_flag")

    def test_aliases_destructuring_optional_chaining_and_wrappers_mark_dynamic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "src/alias.js",
                (
                    "export function evaluateAlias(flagsmith) {\n"
                    "  const client = flagsmith;\n"
                    '  return client.hasFeature("aliased_flag");\n'
                    "}\n"
                ),
            )
            self._write(
                root,
                "src/destructure.js",
                (
                    "export function evaluateDestructure(flagsmith) {\n"
                    "  const { hasFeature } = flagsmith;\n"
                    '  return hasFeature("destructured_flag");\n'
                    "}\n"
                ),
            )
            self._write(
                root,
                "src/wrapper.js",
                (
                    "function checkFlag(client, name) { return Boolean(client); }\n"
                    "export function run(flagsmith) {\n"
                    '  const a = flagsmith?.hasFeature("optional_flag");\n'
                    '  const b = flagsmith.getValue("value_flag");\n'
                    '  return a || b || checkFlag(flagsmith, "wrapped_flag");\n'
                    "}\n"
                ),
            )

            report = scan.build_scan_report(root)
            self.assertEqual(report["references"], [])
            reasons = {item.get("reason") for item in report["dynamic_references"]}
            self.assertIn("sdk_alias", reasons)
            self.assertIn("aliased_sdk_call", reasons)
            self.assertIn("sdk_destructuring", reasons)
            self.assertIn("aliased_sdk_method_call", reasons)
            self.assertIn("optional_chaining_sdk_call", reasons)
            self.assertIn("unsupported_sdk_method", reasons)
            self.assertIn("indirect_wrapper_call", reasons)


if __name__ == "__main__":
    unittest.main()
