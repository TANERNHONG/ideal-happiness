"""The safe mathematical language: numerical values, row scope, gaps and rejected code."""
from __future__ import annotations

import json
import math
from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_math as maths


class PipelineMath(unittest.TestCase):
    def calculate(self, expression, rows=None, columns=None, metadata=None, **options):
        rows = rows if rows is not None else [{"value": 1}, {"value": 2}, {"value": 4}]
        columns = columns if columns is not None else list(rows[0]) if rows else ["value"]
        output, schema, meta = maths.execute({"expression": expression, **options}, rows, columns, metadata)
        return [row[options.get("output_column", "result")] for row in output], output, schema, meta

    def test_arithmetic_real_roots_logs_and_constant_broadcast(self):
        values, rows, schema, _ = self.calculate('col("value") ** 2 + 2 * value - 1')
        self.assertEqual(values, [2, 7, 23])
        self.assertEqual(schema, ["value", "result"])
        self.assertEqual(rows[0]["value"], 1)
        for expression, expected in (("add(2,3)", 5), ("subtract(3,2)", 1), ("multiply(2,3)", 6), ("divide(6,3)", 2),
                                     ("power(3,2)", 9), ("root(-8,3)", -2), ("root(-8,-3)", -.5), ("root(16,2)", 4),
                                     ("sqrt(9)", 3), ("cbrt(-27)", -3), ("reciprocal(4)", .25), ("ln(e)", 1),
                                     ("log(e)", 1), ("log10(100)", 2), ("log2(8)", 3), ("log_base(8,2)", 3),
                                     ("exp(0)", 1), ("expm1(0)", 0), ("log1p(0)", 0), ("tau/(2*pi)", 1), ("17 // 5 + 17 % 5", 5)):
            with self.subTest(expression=expression):
                values, _, _, _ = self.calculate(expression)
                np.testing.assert_allclose(values, [expected] * 3)

    def test_trigonometry_angles_hyperbolic_and_rounding_families(self):
        checks = (("sin(pi/2)", 1), ("cos(pi)", -1), ("tan(pi/4)", 1), ("asin(1)", math.pi/2),
                  ("acos(-1)", math.pi), ("atan(1)", math.pi/4), ("atan2(1,1)", math.pi/4),
                  ("degrees(pi)", 180), ("radians(180)", math.pi), ("hypot(3,4)", 5),
                  ("sinh(0)", 0), ("cosh(0)", 1), ("tanh(0)", 0), ("asinh(0)", 0), ("acosh(1)", 0), ("atanh(0)", 0),
                  ("abs(-3)", 3), ("sign(-3)", -1), ("floor(-1.2)", -2), ("ceil(-1.2)", -1), ("trunc(-1.2)", -1),
                  ("round(2.5)", 2), ("round(3.5)", 4), ("round(123.456,2)", 123.46), ("clip(12,0,10)", 10),
                  ("minimum(3,4)", 3), ("maximum(3,4)", 4))
        for expression, expected in checks:
            with self.subTest(expression=expression):
                values, _, _, _ = self.calculate(expression)
                np.testing.assert_allclose(values, [expected] * 3, atol=1e-12)

    def test_row_reducers_combine_selected_columns_and_column_scope_flattens_cells(self):
        rows = [{"x": 1, "y": 3}, {"x": 3, "y": 5}]
        for expression, expected in (("sum(x,y)", [4, 8]), ("mean(x,y)", [2, 4]), ("median(x,y)", [2, 4]),
                                     ("min(x,y)", [1, 3]), ("max(x,y)", [3, 5]), ("product(x,y)", [3, 15]),
                                     ("std(x,y)", [1, 1]), ("variance(x,y)", [1, 1])):
            with self.subTest(expression=expression):
                values, _, _, _ = self.calculate(expression, rows)
                np.testing.assert_allclose(values, expected)
        values, _, schema, meta = self.calculate("mean(x,y)", rows, scope="column", metadata={"label_column": "target", "source": "auth", "_raw_rows": ["private"], "truncated": True})
        self.assertEqual(values, [3])
        self.assertEqual(schema, ["result"])
        self.assertEqual(set(meta), {"math", "truncated"})
        self.assertTrue(meta["truncated"])
        for expression, expected in (("sum(value)", 7), ("product(value)", 8), ("std(value)", np.std([1, 2, 4])), ("variance(value)", np.var([1, 2, 4]))):
            with self.subTest(expression=expression):
                values, _, _, _ = self.calculate(expression, scope="column")
                np.testing.assert_allclose(values, [expected])
        with self.assertRaisesRegex(ValueError, "one scalar"):
            self.calculate("value + 1", scope="column")

    def test_rolling_trailing_windows_include_current_row_with_population_variance(self):
        rows = [{"x": x, "y": 1} for x in [1, 3, 5, 7]]
        values, _, _, meta = self.calculate("mean(x+y)", rows, scope="rolling", window="2", min_periods="1")
        self.assertEqual(values, [2, 3, 5, 7])
        self.assertEqual(meta["math"]["order"], "existing input row order; trailing window includes current row")
        for expression, expected in (("sum(x)", [1, 4, 8, 12]), ("median(x)", [1, 2, 4, 6]),
                                     ("min(x)", [1, 1, 3, 5]), ("max(x)", [1, 3, 5, 7]), ("product(x)", [1, 3, 15, 35]),
                                     ("std(x)", [0, 1, 1, 1]), ("variance(x)", [0, 1, 1, 1])):
            with self.subTest(expression=expression):
                values, _, _, _ = self.calculate(expression, rows, scope="rolling", window="2")
                np.testing.assert_allclose(values, expected)
        values, _, _, meta = self.calculate("mean(value)", scope="rolling", window="3", min_periods="3")
        self.assertEqual(values, [None, None, 7/3])
        self.assertEqual(meta["math"]["invalid_rows"], 0)
        self.assertEqual(meta["math"]["warmup_rows"], 2)

    def test_lag_differences_and_cumulative_operations_preserve_input_order(self):
        for expression, expected in (("lag(value)", [None, 1, 2]), ("diff(value)", [None, 1, 2]),
                                     ("lag(value,2)", [None, None, 1]), ("cumsum(value)", [1, 3, 7]), ("cumprod(value)", [1, 2, 8])):
            with self.subTest(expression=expression):
                values, _, _, _ = self.calculate(expression)
                self.assertEqual(values, expected)
        values, _, _, meta = self.calculate("lag(value)", [{"value": 2}, {"value": None}, {"value": 4}], invalid="null")
        self.assertEqual(values, [None, 2, None])
        self.assertEqual(meta["math"]["invalid_rows"], 1)
        self.assertEqual(meta["math"]["warmup_rows"], 1)
        with self.assertRaisesRegex(ValueError, "row or rolling"):
            maths.configuration({"expression": "sum(lag(value))", "scope": "column"})

    def test_missing_domain_division_and_overflow_fail_at_useful_row(self):
        cases = [("value + 1", [{"value": 1}, {"value": None}]), ("value + 1", [{"value": ""}]),
                 ("value + 1", [{"value": "not-numeric"}]), ("value + 1", [{"value": True}]),
                 ("sqrt(value)", [{"value": -1}]), ("ln(value)", [{"value": 0}]),
                 ("1/value", [{"value": 0}]), ("exp(value)", [{"value": 1000}]),
                 ("value ** 1000000000", [{"value": 1e100}])]
        for expression, rows in cases:
            with self.subTest(expression=expression, rows=rows):
                with self.assertRaisesRegex(ValueError, "input row"):
                    self.calculate(expression, rows)
        for expression in ("root(-4,2)", "root(4,0)", "root(4,10001)", "log_base(4,1)", "log_base(4,-2)", "acos(2)", "atanh(1)", "tan(pi/2)", "atan2(0,0)", "clip(2,4,1)"):
            with self.subTest(expression=expression):
                with self.assertRaisesRegex(ValueError, "scalar calculation"):
                    self.calculate(expression)

    def test_invalid_nulls_propagate_through_reducers_and_cannot_be_cancelled(self):
        rows = [{"value": 1}, {"value": -1}, {"value": 4}]
        values, _, _, meta = self.calculate("sqrt(value)", rows, invalid="null")
        self.assertEqual(values, [1, None, 2])
        self.assertEqual(meta["math"]["invalid_rows"], 1)
        for expression, scope in (("sum(sqrt(value))", "column"), ("sqrt(value) ** 0", "row"), ("sum(sqrt(value))", "rolling")):
            with self.subTest(expression=expression, scope=scope):
                with self.assertRaisesRegex(ValueError, "Invalid mathematical"):
                    self.calculate(expression, rows, scope=scope)
        values, _, _, meta = self.calculate("sum(sqrt(value))", rows, scope="column", invalid="null")
        self.assertEqual(values, [None])
        self.assertEqual(meta["math"]["invalid_rows"], 1)
        values, _, _, _ = self.calculate("sum(sqrt(value))", rows, scope="rolling", window="2", invalid="null")
        self.assertEqual(values, [1, None, None])
        values, _, _, _ = self.calculate("value ** 0", [{"value": None}], invalid="null")
        self.assertEqual(values, [None])
        self.assertNotIn("NaN", json.dumps(self.calculate("sqrt(value)", rows, invalid="null")[1], allow_nan=False))

    def test_columns_with_spaces_collisions_and_leakage_protections(self):
        original = [{"numeric value": 1, "result": 10}, {"numeric value": 3, "result": 20}]
        before = json.dumps(original)
        values, _, _, _ = self.calculate('col("numeric value") + 1', original, overwrite="yes")
        self.assertEqual(values, [2, 4])
        self.assertEqual(json.dumps(original), before)
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.calculate('col("numeric value") + 1', original)
        for expression, output in (("target + 1", "result"), ('col("target") + 1', "result"), ("value + 1", "target"), ("value + 1", "__split"), ('col("__split")', "result"), ("label_name", "result")):
            with self.subTest(expression=expression, output=output):
                with self.assertRaisesRegex(ValueError, "protected|split marker|Labels"):
                    self.calculate(expression, [{"value": 1, "target": 0, "label_name": "normal", "__split": "train"}], metadata={"label_column": "target"}, output_column=output, overwrite="yes")
        _, _, _, meta = self.calculate("value+1", metadata={"source": "fixture", "label_column": "target", "truncated": True})
        self.assertEqual(meta["source"], "fixture")
        self.assertEqual(meta["label_column"], "target")
        self.assertTrue(meta["truncated"])

    def test_expression_imports_arbitrary_code_and_non_math_syntax_are_rejected(self):
        attacks = ['__import__("os").system("anything")', 'open("file")', "value.__class__", "value[0]", "[value for value in x]",
                   "(lambda: 1)()", "{1: 2}", "[1, 2]", "value if True else 1", "value > 1", "sum(x=1)", "*value",
                   'col(value)', 'col("x", "y")', "True", '"text"', "1e999", "10 ** (10 ** (10 ** 100))"]
        for expression in attacks[:-1]:
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError): maths.configuration({"expression": expression})
        # Huge nested powers remain fixed-width floats and fail instead of allocating arbitrary-size integers.
        with self.assertRaises(ValueError): self.calculate(attacks[-1])

    def test_settings_arity_and_resource_bounds(self):
        cases = [{"expression": "x" * 2001}, {"expression": "+".join(["value"] * 80)}, {"expression": "abs(" * 31 + "value" + ")" * 31},
                 {"expression": "sum()"}, {"expression": "sin(1,2)"}, {"expression": "mean(x,y)", "scope": "rolling"},
                 {"expression": "value", "scope": "python"}, {"expression": "value", "output_column": "bad name"},
                 {"expression": "value", "invalid": "ignore"}, {"expression": "value", "overwrite": "automatic"},
                 {"expression": "mean(value)", "scope": "rolling", "window": "0"},
                 {"expression": "mean(value)", "scope": "rolling", "window": "10001"},
                 {"expression": "mean(value)", "scope": "rolling", "window": "2", "min_periods": "3"}]
        for settings in cases:
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError): maths.configuration(settings)
        for expression in ("round(value,13)", "round(value,1.2)", "round(value,value)", "lag(value,0)", "diff(value,10001)"):
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError): self.calculate(expression)
        with self.assertRaisesRegex(ValueError, "row-window"):
            self.calculate("sum(value)", [{"value": 1}] * 501, scope="rolling", window="10000")

    def test_catalog_function_examples_all_execute_in_expected_scope(self):
        catalog = maths.catalog()
        self.assertEqual(len({item["id"] for item in catalog["functions"]}), len(catalog["functions"]))
        self.assertEqual({item["id"] for item in catalog["constants"]}, {"pi", "e", "tau"})
        for entry in catalog["functions"]:
            with self.subTest(function=entry["id"]):
                # 0.5 belongs to every example's overlapping real domain, including atanh/log/acosh exception below.
                value = 2 if entry["id"] == "acosh" else .5
                result, _, _, _ = self.calculate(entry["example"], [{"value": value}])
                self.assertEqual(len(result), 1)
        catalog["functions"].clear()
        self.assertTrue(maths.catalog()["functions"], "Catalog callers must not mutate the backend allowlist.")


if __name__ == "__main__":
    unittest.main()
