"""Unit tests for FlagFree's AST-based transformation planner (scripts/transform.py)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT_DIR / ".agents" / "skills" / "flagfree" / "scripts"
FIXTURES_DIR = ROOT_DIR / "demo" / "transform-fixtures"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import transform  # noqa: E402


def _make_inventory(
    *,
    flag_name: str = "promo_banner",
    feature_id: int = 305010,
    project_enabled: bool | None = True,
    env_enabled: bool | None = True,
    feature_type: str = "standard",
    segment_overrides: int = 0,
    identity_overrides: int = 0,
) -> dict:
    return {
        "schema_version": "0.1",
        "target": {
            "provider": "flagsmith",
            "organisation": {"id": 42135, "name": "Toggle Wars"},
            "project": {"id": 56426, "name": "Toggle Wars"},
            "environment": {"id": 120700, "name": "Development"},
        },
        "features": [
            {
                "name": flag_name,
                "project_feature": {
                    "id": feature_id,
                    "type": feature_type,
                    "default_value": None,
                    "enabled": project_enabled,
                },
                "environment_flag": {
                    "type": feature_type,
                    "description": "",
                    "enabled": env_enabled,
                    "value": None,
                    "segment_overrides": segment_overrides,
                    "identity_overrides": identity_overrides,
                    "code_references": 1,
                    "lifecycle_stage": "stale",
                },
            }
        ],
        "unmatched_project_features": [],
        "unmatched_environment_flags": [],
    }


class TransformTests(unittest.TestCase):
    """Test AST transformations, comment preservation, safety refusals, and plans."""

    def test_safe_true_branch_preserves_comments_and_unwraps_consequent(self) -> None:
        source = (FIXTURES_DIR / "safe_true_branch.js").read_text(encoding="utf-8")
        inv = _make_inventory(flag_name="promo_banner", project_enabled=True, env_enabled=True)

        plan = transform.build_transformation_plan(
            inv,
            "promo_banner",
            {"safe_true_branch.js": source},
            "abc1234def5678",
        )

        self.assertEqual(plan["plan_type"], "code_transformation")
        self.assertEqual(plan["summary"]["total_transformations"], 1)
        self.assertEqual(plan["transformations"][0]["pattern"], "if_statement")
        self.assertEqual(plan["transformations"][0]["retained_branch"], "consequent")

        diff = plan["file_diffs"][0]["unified_diff"]
        self.assertIn('-  if (flagsmith.hasFeature("promo_banner")) {', diff)
        self.assertIn('+  return "Welcome to our spring sale!";', diff)
        self.assertNotIn("-// Header comment must remain intact", diff)

        # Verify comments are preserved in full AST transform output
        ast_res = transform.transform_source(
            source, file_path="safe_true_branch.js", flag_name="promo_banner", flag_value=True
        )
        self.assertIn("// Header comment must remain intact", ast_res["source"])
        self.assertIn("// Comment before flag check", ast_res["source"])
        self.assertNotIn("Welcome!", ast_res["source"])

    def test_safe_false_branch_removes_if_without_else(self) -> None:
        source = (FIXTURES_DIR / "safe_false_branch.js").read_text(encoding="utf-8")
        inv = _make_inventory(flag_name="free_shipping", project_enabled=False, env_enabled=False)

        plan = transform.build_transformation_plan(
            inv,
            "free_shipping",
            {"safe_false_branch.js": source},
            "abc1234def5678",
        )

        self.assertEqual(plan["summary"]["total_transformations"], 1)
        self.assertEqual(plan["transformations"][0]["retained_branch"], "removed")
        ast_res = transform.transform_source(
            source, file_path="safe_false_branch.js", flag_name="free_shipping", flag_value=False
        )
        self.assertNotIn("hasFeature", ast_res["source"])
        self.assertNotIn("cost = 0;", ast_res["source"])
        self.assertIn("return cost;", ast_res["source"])

    def test_negated_condition_handles_true_and_false(self) -> None:
        source = (FIXTURES_DIR / "negated_condition.js").read_text(encoding="utf-8")

        res_true = transform.transform_source(
            source, file_path="negated_condition.js", flag_name="new_onboarding", flag_value=True
        )
        self.assertEqual(res_true["transformations"][0]["pattern"], "negated_if_statement")
        self.assertEqual(res_true["transformations"][0]["retained_branch"], "removed")
        self.assertNotIn("legacy setup", res_true["source"])
        self.assertIn('return "Ready";', res_true["source"])

        res_false = transform.transform_source(
            source, file_path="negated_condition.js", flag_name="new_onboarding", flag_value=False
        )
        self.assertEqual(res_false["transformations"][0]["retained_branch"], "consequent")
        self.assertIn("Please complete legacy setup", res_false["source"])

    def test_ternary_expression_simplifies_to_active_branch(self) -> None:
        source = (FIXTURES_DIR / "ternary_expression.js").read_text(encoding="utf-8")

        res_true = transform.transform_source(
            source, file_path="ternary_expression.js", flag_name="express_checkout", flag_value=True
        )
        self.assertEqual(res_true["transformations"][0]["pattern"], "ternary_expression")
        self.assertIn('return "Buy Now";', res_true["source"])
        self.assertNotIn('"Checkout"', res_true["source"])

        res_false = transform.transform_source(
            source, file_path="ternary_expression.js", flag_name="express_checkout", flag_value=False
        )
        self.assertIn('return "Checkout";', res_false["source"])
        self.assertNotIn('"Buy Now"', res_false["source"])

    def test_jsx_conditional_rendering_supported_for_true_and_false(self) -> None:
        source = (FIXTURES_DIR / "jsx_conditional.jsx").read_text(encoding="utf-8")

        res_true = transform.transform_source(
            source, file_path="jsx_conditional.jsx", flag_name="promo_banner", flag_value=True
        )
        self.assertEqual(len(res_true["transformations"]), 2)
        self.assertIn("<PromoBanner />", res_true["source"])
        self.assertIn("<NewFooter />", res_true["source"])
        self.assertNotIn("<LegacyFooter />", res_true["source"])
        self.assertNotIn("hasFeature", res_true["source"])

        res_false = transform.transform_source(
            source, file_path="jsx_conditional.jsx", flag_name="promo_banner", flag_value=False
        )
        self.assertNotIn("<PromoBanner />", res_false["source"])
        self.assertNotIn("<NewFooter />", res_false["source"])
        self.assertIn("<LegacyFooter />", res_false["source"])

    def test_typescript_tsx_syntax_and_other_flags_preserved(self) -> None:
        tsx_src = (
            "type Props = { flagsmith: { hasFeature: (n: string) => boolean } };\n"
            "export const Banner = ({ flagsmith }: Props) => {\n"
            '  const other = flagsmith.hasFeature("unrelated_flag");\n'
            '  if (flagsmith.hasFeature("promo_banner")) {\n'
            "    return <div>{other ? 'A' : 'B'}</div>;\n"
            "  }\n"
            "  return null;\n"
            "};\n"
        )
        # Note: unrelated_flag in assignment does NOT affect promo_banner; wait - audit checks non-target flag only if dynamic!
        res = transform.transform_source(
            tsx_src, file_path="Banner.tsx", flag_name="promo_banner", flag_value=True
        )
        self.assertTrue(res["transformed"])
        self.assertIn("type Props =", res["source"])
        self.assertIn('flagsmith.hasFeature("unrelated_flag")', res["source"])
        self.assertNotIn("promo_banner", res["source"])

    def test_refuses_dynamic_reference_in_source_and_scan_report(self) -> None:
        dyn_src = (FIXTURES_DIR / "dynamic_refusal.js").read_text(encoding="utf-8")
        inv = _make_inventory(flag_name="promo_banner", project_enabled=True, env_enabled=True)

        with self.assertRaises(transform.TransformRefusalError):
            transform.build_transformation_plan(
                inv,
                "promo_banner",
                {"dynamic_refusal.js": dyn_src},
                "abc1234",
            )

        safe_src = (FIXTURES_DIR / "safe_true_branch.js").read_text(encoding="utf-8")
        scan_report = {
            "dynamic_references": [
                {"file": "src/other.js", "line": 4, "flag_name": None}
            ]
        }
        with self.assertRaises(transform.TransformRefusalError):
            transform.build_transformation_plan(
                inv,
                "promo_banner",
                {"safe_true_branch.js": safe_src},
                "abc1234",
                scan_report=scan_report,
            )

    def test_refuses_unknown_environment_value_and_project_env_conflict(self) -> None:
        safe_src = (FIXTURES_DIR / "safe_true_branch.js").read_text(encoding="utf-8")

        unknown_env_inv = _make_inventory(
            flag_name="promo_banner", project_enabled=True, env_enabled=None
        )
        with self.assertRaises(transform.TransformRefusalError):
            transform.build_transformation_plan(
                unknown_env_inv,
                "promo_banner",
                {"safe_true_branch.js": safe_src},
                "abc1234",
            )

        conflict_inv = _make_inventory(
            flag_name="promo_banner", project_enabled=False, env_enabled=True
        )
        with self.assertRaises(transform.TransformRefusalError):
            transform.build_transformation_plan(
                conflict_inv,
                "promo_banner",
                {"safe_true_branch.js": safe_src},
                "abc1234",
            )

    def test_refuses_overrides_and_multivariate_flags(self) -> None:
        safe_src = (FIXTURES_DIR / "safe_true_branch.js").read_text(encoding="utf-8")

        for kwargs in (
            {"segment_overrides": 1},
            {"identity_overrides": 2},
            {"feature_type": "multivariate"},
        ):
            with self.subTest(kwargs=kwargs):
                inv = _make_inventory(flag_name="promo_banner", **kwargs)
                with self.assertRaises(transform.TransformRefusalError):
                    transform.build_transformation_plan(
                        inv,
                        "promo_banner",
                        {"safe_true_branch.js": safe_src},
                        "abc1234",
                    )

    def test_refuses_unsupported_syntax_and_scope_collisions(self) -> None:
        unsupported_src = (FIXTURES_DIR / "unsupported_syntax_refusal.js").read_text(
            encoding="utf-8"
        )
        inv = _make_inventory(flag_name="promo_banner", project_enabled=True, env_enabled=True)

        with self.assertRaises(transform.TransformRefusalError):
            transform.build_transformation_plan(
                inv,
                "promo_banner",
                {"unsupported_syntax_refusal.js": unsupported_src},
                "abc1234",
            )

        for bad_src in (
            'const enabled = flagsmith.hasFeature("promo_banner");',
            'if (flagsmith?.hasFeature("promo_banner")) { foo(); }',
            'const fn = flagsmith.hasFeature; fn("promo_banner");',
            'const msg = "outer"; if (flagsmith.hasFeature("promo_banner")) { const msg = "inner"; }',
        ):
            with self.subTest(bad_src=bad_src):
                with self.assertRaises(transform.TransformRefusalError):
                    transform.transform_source(
                        bad_src,
                        file_path="bad.js",
                        flag_name="promo_banner",
                        flag_value=True,
                    )

    def test_transformation_plan_digest_approval_and_no_source_writes(self) -> None:
        inv = _make_inventory(flag_name="promo_banner", project_enabled=True, env_enabled=True)
        cls_report = {
            "schema_version": "0.1",
            "classifications": [
                {"flag_name": "promo_banner", "classification": "REMOVE"}
            ],
        }
        original_src = (FIXTURES_DIR / "safe_true_branch.js").read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src_dir = tmp_dir / "src"
            src_dir.mkdir()
            target_file = src_dir / "safe_true_branch.js"
            target_file.write_text(original_src, encoding="utf-8")

            inv_path = tmp_dir / "inventory.json"
            cls_path = tmp_dir / "classification.json"
            plan_path = tmp_dir / "transform-plan.json"
            inv_path.write_text(json.dumps(inv), encoding="utf-8")
            cls_path.write_text(json.dumps(cls_report), encoding="utf-8")

            exit_code = transform.main(
                [
                    "--inventory",
                    str(inv_path),
                    "--flag",
                    "promo_banner",
                    "--root",
                    str(src_dir),
                    "--base-commit",
                    "5404fc8173c6cbaf2b7f42d8c1a13dc3e48ed183",
                    "--classification",
                    str(cls_path),
                    "--output",
                    str(plan_path),
                ]
            )
            self.assertEqual(exit_code, 0)

            # Confirm source file on disk was NOT modified
            self.assertEqual(target_file.read_text(encoding="utf-8"), original_src)

            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            self.assertEqual(plan["plan_type"], "code_transformation")
            self.assertTrue(plan["approval"]["requires_explicit_approval"])
            self.assertFalse(plan["approval"]["classification_sufficient"])
            self.assertEqual(plan["parser"]["name"], "recast+@babel/parser")

            digest = plan["approval"]["plan_digest"]
            self.assertEqual(
                transform.verify_transformation_plan(
                    plan,
                    approval_digest=digest,
                    current_commit="5404fc8173c6cbaf2b7f42d8c1a13dc3e48ed183",
                ),
                digest,
            )

            # Tampered plan rejected
            tampered = copy.deepcopy(plan)
            tampered["flag"]["verified_state"]["retained_branch"] = False
            with self.assertRaises(transform.TransformRefusalError):
                transform.verify_transformation_plan(tampered, approval_digest=digest)

            # Classification alone cannot bypass explicit approval requirement
            weak = copy.deepcopy(plan)
            weak["approval"]["classification_sufficient"] = True
            with self.assertRaises(transform.TransformRefusalError):
                transform.verify_transformation_plan(weak, approval_digest=digest)

    def test_refuses_sdk_alias_destructuring_and_wrapper_calls(self) -> None:
        cases = (
            (
                "alias",
                "export function f(flagsmith) {\n  const c = flagsmith;\n  if (c.hasFeature('promo_banner')) return 1;\n  return 0;\n}\n",
            ),
            (
                "destructuring",
                "export function f(flagsmith) {\n  const { hasFeature } = flagsmith;\n  if (hasFeature('promo_banner')) return 1;\n  return 0;\n}\n",
            ),
            (
                "wrapper",
                "export function f(flagsmith) {\n  if (helper(flagsmith, 'promo_banner')) return 1;\n  return 0;\n}\n",
            ),
        )
        for label, src in cases:
            with self.subTest(label=label):
                with self.assertRaises(transform.TransformRefusalError):
                    transform.transform_source(
                        src,
                        file_path="unsafe.js",
                        flag_name="promo_banner",
                        flag_value=True,
                    )

    def test_hanging_ast_helper_times_out_cleanly_and_excludes_agents_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            hanging_helper = tmp_dir / "hang_helper.mjs"
            # Simulate a stalled stdin/parser helper process that refuses to exit
            hanging_helper.write_text(
                "setTimeout(() => {}, 60000);\nprocess.stdin.resume();\n",
                encoding="utf-8",
            )
            with self.assertRaises(transform.TransformExecutionError) as ctx:
                transform.transform_source(
                    "export const ok = 1;\n",
                    file_path="src/app.js",
                    flag_name="promo_banner",
                    flag_value=False,
                    timeout=0.3,
                    helper_path=hanging_helper,
                )
            self.assertIn("timed out", str(ctx.exception).lower())
            self.assertIn("failing closed", str(ctx.exception).lower())

            with self.assertRaises(transform.TransformInputError):
                transform.resolve_ast_timeout(0)
            with self.assertRaises(transform.TransformInputError):
                transform.resolve_ast_timeout(-1.5)

            # Verify .agents/ skill files are never treated as target application code
            app_root = tmp_dir / "target_app"
            (app_root / ".agents" / "skills" / "flagfree" / "scripts").mkdir(parents=True)
            (app_root / ".agents" / "skills" / "flagfree" / "scripts" / "ast_transform.mjs").write_text(
                "// internal skill script\n", encoding="utf-8"
            )
            (app_root / "src").mkdir()
            (app_root / "src" / "app.js").write_text("export const x = 1;\n", encoding="utf-8")
            collected = transform._collect_source_files(app_root)
            self.assertEqual(list(collected.keys()), ["src/app.js"])

            # Verify ast_transform.mjs internal watchdog also terminates if stdin hangs unclosed
            proc = transform.subprocess.Popen(
                ["node", str(transform.AST_HELPER_PATH)],
                stdin=transform.subprocess.PIPE,
                stdout=transform.subprocess.PIPE,
                stderr=transform.subprocess.PIPE,
                env={**transform.os.environ, "FLAGFREE_AST_TIMEOUT_MS": "250"},
            )
            try:
                rc = proc.wait(timeout=5)
                stderr_bytes = proc.stderr.read() if proc.stderr else b""
            finally:
                if proc.stdin:
                    proc.stdin.close()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            self.assertEqual(rc, 124)
            self.assertIn(b"timed out", stderr_bytes.lower())


if __name__ == "__main__":
    unittest.main()
