"""Regression tests for FlagFree AST transformation engine (transform.py + ast_transform.mjs)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

SCRIPTS_DIR = (
    Path(__file__).resolve().parents[1] / ".agents" / "skills" / "flagfree" / "scripts"
)
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import transform  # noqa: E402


def _synthetic_inventory(flag_name: str, *, enabled: bool, feature_id: int = 1001) -> dict:
    return {
        "schema_version": "0.1",
        "features": [
            {
                "name": flag_name,
                "project_feature": {
                    "id": feature_id,
                    "type": "standard",
                    "enabled": enabled,
                },
                "environment_flag": {
                    "type": "standard",
                    "enabled": enabled,
                    "segment_overrides": 0,
                    "identity_overrides": 0,
                    "code_references": 1,
                },
            }
        ],
        "target": {
            "provider": "flagsmith",
            "organisation": {"id": 10, "name": "Test Org"},
            "project": {"id": 20, "name": "Test Project"},
            "environment": {"id": 30, "name": "Development"},
        },
    }


class TestAstTransformation(unittest.TestCase):
    """Verify AST branch selection, safe dead-code removal, and safety refusals."""

    def test_if_with_return_and_fallback_true_removes_unreachable_fallback(self) -> None:
        src = (
            "export function price(basePrice, discountedPrice, flagsmith) {\n"
            '  if (flagsmith.hasFeature("example")) {\n'
            "    return discountedPrice;\n"
            "  }\n"
            "  return basePrice;\n"
            "}\n"
        )
        res = transform.transform_source(
            src,
            file_path="src/pricing.js",
            flag_name="example",
            flag_value=True,
        )
        expected = (
            "export function price(basePrice, discountedPrice, flagsmith) {\n"
            "  return discountedPrice;\n"
            "}\n"
        )
        self.assertTrue(res["transformed"])
        self.assertEqual(res["source"], expected)

    def test_if_with_return_and_fallback_false_keeps_fallback(self) -> None:
        src = (
            "export function price(basePrice, discountedPrice, flagsmith) {\n"
            '  if (flagsmith.hasFeature("example")) {\n'
            "    return discountedPrice;\n"
            "  }\n"
            "  return basePrice;\n"
            "}\n"
        )
        res = transform.transform_source(
            src,
            file_path="src/pricing.js",
            flag_name="example",
            flag_value=False,
        )
        expected = (
            "export function price(basePrice, discountedPrice, flagsmith) {\n"
            "  return basePrice;\n"
            "}\n"
        )
        self.assertTrue(res["transformed"])
        self.assertEqual(res["source"], expected)

    def test_throw_break_continue_terminate_and_drop_unreachable_trailing(self) -> None:
        throw_src = (
            "export function guard(flagsmith) {\n"
            '  if (flagsmith.hasFeature("kill_switch")) {\n'
            '    throw new Error("Disabled");\n'
            "  }\n"
            '  const fallback = "ok";\n'
            "  return fallback;\n"
            "}\n"
        )
        res_throw = transform.transform_source(
            throw_src, file_path="src/guard.js", flag_name="kill_switch", flag_value=True
        )
        self.assertEqual(
            res_throw["source"],
            "export function guard(flagsmith) {\n"
            '  throw new Error("Disabled");\n'
            "}\n",
        )

        loop_src = (
            "export function processItems(items, flagsmith) {\n"
            "  for (const item of items) {\n"
            '    if (flagsmith.hasFeature("skip_rest")) {\n'
            "      continue;\n"
            "    }\n"
            "    consume(item);\n"
            "  }\n"
            "}\n"
        )
        res_loop = transform.transform_source(
            loop_src, file_path="src/loop.js", flag_name="skip_rest", flag_value=True
        )
        self.assertEqual(
            res_loop["source"],
            "export function processItems(items, flagsmith) {\n"
            "  for (const item of items) {\n"
            "    continue;\n"
            "  }\n"
            "}\n",
        )

        break_src = (
            "export function findItem(items, flagsmith) {\n"
            "  for (const item of items) {\n"
            '    if (flagsmith.hasFeature("halt")) {\n'
            "      break;\n"
            "    }\n"
            "    consume(item);\n"
            "  }\n"
            "}\n"
        )
        res_break = transform.transform_source(
            break_src, file_path="src/break.js", flag_name="halt", flag_value=True
        )
        self.assertEqual(
            res_break["source"],
            "export function findItem(items, flagsmith) {\n"
            "  for (const item of items) {\n"
            "    break;\n"
            "  }\n"
            "}\n",
        )

    def test_non_terminating_branch_does_not_remove_subsequent_code(self) -> None:
        src = (
            "export function applyFee(total, flagsmith) {\n"
            '  if (flagsmith.hasFeature("extra_fee")) {\n'
            "    total += 5;\n"
            "  }\n"
            "  return total;\n"
            "}\n"
        )
        res = transform.transform_source(
            src, file_path="src/fee.js", flag_name="extra_fee", flag_value=True
        )
        self.assertEqual(
            res["source"],
            "export function applyFee(total, flagsmith) {\n"
            "  total += 5;\n"
            "  return total;\n"
            "}\n",
        )

    def test_conditional_return_inside_branch_preserves_fallback_return(self) -> None:
        src = (
            "export function decide(cond, flagsmith) {\n"
            '  if (flagsmith.hasFeature("gate")) {\n'
            "    if (cond) {\n"
            "      return 1;\n"
            "    }\n"
            "  }\n"
            "  return 2;\n"
            "}\n"
        )
        res = transform.transform_source(
            src, file_path="src/decide.js", flag_name="gate", flag_value=True
        )
        self.assertIn("return 2;", res["source"])
        self.assertIn("if (cond)", res["source"])

    def test_hoisted_function_and_var_declarations_are_preserved(self) -> None:
        src = (
            "export function compute(flagsmith) {\n"
            '  if (flagsmith.hasFeature("fast_path")) {\n'
            "    return helper();\n"
            "  }\n"
            "  return 0;\n"
            "  function helper() {\n"
            "    return 42;\n"
            "  }\n"
            "}\n"
        )
        res = transform.transform_source(
            src, file_path="src/hoist.js", flag_name="fast_path", flag_value=True
        )
        self.assertNotIn("return 0;", res["source"])
        self.assertIn("return helper();", res["source"])
        self.assertIn("function helper()", res["source"])

        var_src = (
            "export function withVar(flagsmith) {\n"
            "  x = 1;\n"
            '  if (flagsmith.hasFeature("early")) {\n'
            "    return x;\n"
            "  }\n"
            "  var x;\n"
            "  return 99;\n"
            "}\n"
        )
        res_var = transform.transform_source(
            var_src, file_path="src/var_hoist.js", flag_name="early", flag_value=True
        )
        self.assertIn("var x;", res_var["source"])
        self.assertNotIn("return 99;", res_var["source"])

    def test_if_else_ternary_and_negated_conditions(self) -> None:
        if_else_src = (
            "export function mode(flagsmith) {\n"
            '  if (flagsmith.hasFeature("v2")) {\n'
            '    return "v2";\n'
            "  } else {\n"
            '    return "v1";\n'
            "  }\n"
            "}\n"
        )
        self.assertEqual(
            transform.transform_source(
                if_else_src, file_path="src/m.js", flag_name="v2", flag_value=True
            )["source"],
            'export function mode(flagsmith) {\n  return "v2";\n}\n',
        )
        self.assertEqual(
            transform.transform_source(
                if_else_src, file_path="src/m.js", flag_name="v2", flag_value=False
            )["source"],
            'export function mode(flagsmith) {\n  return "v1";\n}\n',
        )

        neg_src = (
            "export function legacy(flagsmith) {\n"
            '  if (!flagsmith.hasFeature("new_ui")) {\n'
            '    return "legacy";\n'
            "  }\n"
            '  return "modern";\n'
            "}\n"
        )
        self.assertEqual(
            transform.transform_source(
                neg_src, file_path="src/n.js", flag_name="new_ui", flag_value=False
            )["source"],
            'export function legacy(flagsmith) {\n  return "legacy";\n}\n',
        )
        self.assertEqual(
            transform.transform_source(
                neg_src, file_path="src/n.js", flag_name="new_ui", flag_value=True
            )["source"],
            'export function legacy(flagsmith) {\n  return "modern";\n}\n',
        )

        ternary_src = (
            "export function label(flagsmith) {\n"
            '  return !flagsmith.hasFeature("beta") ? "stable" : "beta";\n'
            "}\n"
        )
        self.assertEqual(
            transform.transform_source(
                ternary_src, file_path="src/t.js", flag_name="beta", flag_value=True
            )["source"],
            'export function label(flagsmith) {\n  return "beta";\n}\n',
        )
        self.assertEqual(
            transform.transform_source(
                ternary_src, file_path="src/t.js", flag_name="beta", flag_value=False
            )["source"],
            'export function label(flagsmith) {\n  return "stable";\n}\n',
        )

    def test_jsx_logical_and_and_jsx_ternary(self) -> None:
        jsx_src = (
            "export function Page({ flagsmith }) {\n"
            "  return (\n"
            "    <div>\n"
            '      {flagsmith.hasFeature("banner") && <Banner />}\n'
            '      {flagsmith.hasFeature("banner") ? <NewFooter /> : <OldFooter />}\n'
            "    </div>\n"
            "  );\n"
            "}\n"
        )
        res_true = transform.transform_source(
            jsx_src, file_path="src/Page.jsx", flag_name="banner", flag_value=True
        )
        self.assertIn("<Banner />", res_true["source"])
        self.assertIn("<NewFooter />", res_true["source"])
        self.assertNotIn("<OldFooter />", res_true["source"])

        res_false = transform.transform_source(
            jsx_src, file_path="src/Page.jsx", flag_name="banner", flag_value=False
        )
        self.assertNotIn("<Banner />", res_false["source"])
        self.assertNotIn("<NewFooter />", res_false["source"])
        self.assertIn("<OldFooter />", res_false["source"])

        jsx_null_src = (
            "export function Opt({ flagsmith }) {\n"
            "  return (\n"
            "    <div>\n"
            '      {flagsmith.hasFeature("promo") ? <Promo /> : null}\n'
            "    </div>\n"
            "  );\n"
            "}\n"
        )
        res_null = transform.transform_source(
            jsx_null_src, file_path="src/Opt.jsx", flag_name="promo", flag_value=False
        )
        self.assertNotIn("<Promo />", res_null["source"])
        self.assertNotIn("null", res_null["source"])

    def test_multiple_references_consistent_and_unrelated_code_comments_untouched(self) -> None:
        src = (
            "// Top-level module comment stays intact\n"
            'export function checkout(flagsmith) {\n'
            "  // Keep this comment above checkout mode\n"
            '  const mode = flagsmith.hasFeature("exp") ? "v2" : "v1";\n'
            '  const other = flagsmith.hasFeature("unrelated_flag") ? "on" : "off";\n'
            '  if (flagsmith.hasFeature("exp")) {\n'
            "    return { mode, other, tier: 2 };\n"
            "  }\n"
            "  return { mode, other, tier: 1 };\n"
            "}\n"
            "\n"
            "// Unrelated helper comment\n"
            "export function untouched(x) {\n"
            "  return x + 1;\n"
            "}\n"
        )
        res_true = transform.transform_source(
            src, file_path="src/multi.js", flag_name="exp", flag_value=True
        )
        self.assertIn("// Top-level module comment stays intact", res_true["source"])
        self.assertIn("// Keep this comment above checkout mode", res_true["source"])
        self.assertIn("// Unrelated helper comment", res_true["source"])
        self.assertIn('const mode = "v2";', res_true["source"])
        self.assertIn('flagsmith.hasFeature("unrelated_flag")', res_true["source"])
        self.assertIn("return { mode, other, tier: 2 };", res_true["source"])
        self.assertNotIn("tier: 1", res_true["source"])
        self.assertIn("export function untouched(x) {\n  return x + 1;\n}", res_true["source"])

    def test_unsafe_constructs_are_refused(self) -> None:
        unsafe_cases = [
            ("dynamic_arg", "export const f = (flagsmith, k) => flagsmith.hasFeature(k);"),
            ("aliased_client", "export function f(flagsmith) { const fs = flagsmith; return fs.hasFeature('x'); }"),
            ("destructured_sdk", "export function f(flagsmith) { const { hasFeature } = flagsmith; return hasFeature('x'); }"),
            ("optional_chaining", "export const f = (flagsmith) => flagsmith?.hasFeature('x') ? 1 : 2;"),
            ("indirect_wrapper", "export const f = (flagsmith) => wrap(flagsmith, 'x');"),
            ("compound_expr", "export function f(flagsmith, ok) { if (flagsmith.hasFeature('x') && ok) return 1; return 0; }"),
            ("unsupported_method", "export const f = (flagsmith) => flagsmith.getValue('x');"),
            (
                "lexical_collision",
                "export function f(flagsmith) {\n  const rate = 1;\n  if (flagsmith.hasFeature('x')) {\n    const rate = 2;\n    return rate;\n  }\n  return rate;\n}\n",
            ),
            (
                "unbraced_nested_if",
                "export function f(flagsmith, ok) {\n  if (ok) if (flagsmith.hasFeature('x')) return 1;\n  return 0;\n}\n",
            ),
        ]
        inv = _synthetic_inventory("x", enabled=True)
        for label, src in unsafe_cases:
            with self.subTest(case=label):
                with self.assertRaises(transform.TransformRefusalError):
                    transform.build_transformation_plan(
                        inv, "x", {f"src/{label}.js": src}, "0" * 40
                    )


if __name__ == "__main__":
    unittest.main()
