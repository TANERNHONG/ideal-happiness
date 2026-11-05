"""Real SciPy results, study-design gates and multi-input graph execution on fabricated tables."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np
from scipy import stats

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_studio as studio
from service import pipeline_statistics as statistical


def node(node_id, kind, **config):
    return {"id": node_id, "kind": kind, "label": node_id, "config": config}


def table_node(node_id, columns):
    content = io.StringIO()
    writer = csv.writer(content)
    writer.writerow(columns)
    writer.writerows(zip(*columns.values()))
    return node(node_id, "csv", csv=content.getvalue())


def config(refs, **options):
    return {"samples": json.dumps([{"nodeId": source, "column": column} for source, column in refs]),
            "design_confirmed": "yes", "assumption_policy": "warn", **options}


def document(kind, tables, refs, **options):
    sources = [table_node(source, columns) for source, columns in tables.items()]
    return {"version": 1, "id": "statistical-fixture", "name": "Fabricated statistical fixture",
            "nodes": [*sources, node("test", kind, **config(refs, **options)), node("result", "output")],
            "edges": [*({"id": f"input-{i}", "from": source["id"], "to": "test"} for i, source in enumerate(sources)),
                      {"id": "output", "from": "test", "to": "result"}]}


class StatisticalBlocks(unittest.TestCase):
    def run_flow(self, flow, **options):
        result = studio.run(flow, persist=False, **options)
        self.assertTrue(result["valid"], result["issues"])
        output = next(item for item in result["results"] if item["nodeId"] == "test")
        self.assertEqual(output["columns"], ["p_value"])
        self.assertEqual(len(output["sample"]), 1)
        self.assertEqual(list(output["sample"][0]), ["p_value"])
        self.assertTrue(0 <= output["sample"][0]["p_value"] <= 1)
        self.assertIn("not the probability that the null hypothesis is true", output["meta"]["statistical_test"]["interpretation"])
        return output["sample"][0]["p_value"], output["meta"]["statistical_test"], result

    def test_two_sources_ttest_returns_one_scalar_probability_matching_welch(self):
        a, b = [1, 2, 4, 6, 9], [2, 4, 5, 7, 10, 12]
        flow = document("t_test", {"left": {"value": a}, "right": {"value": b}}, [("left", "value"), ("right", "value")])
        p, detail, result = self.run_flow(flow)
        expected = stats.ttest_ind(a, b, equal_var=False)
        self.assertAlmostEqual(p, expected.pvalue)
        self.assertAlmostEqual(detail["statistic"], expected.statistic)
        self.assertAlmostEqual(detail["df"], expected.df)
        self.assertEqual(detail["sample_sizes"], [5, 6])
        self.assertEqual(result["rows"], [{"p_value": p}])

    def test_one_source_two_columns_and_student_one_sided_variant(self):
        a, b = [1, 2, 4, 6, 9], [2, 4, 5, 7, 10]
        p, detail, _ = self.run_flow(document("t_test", {"data": {"before": a, "after": b}}, [("data", "before"), ("data", "after")], variant="student", alternative="less"))
        self.assertAlmostEqual(p, stats.ttest_ind(a, b, equal_var=True, alternative="less").pvalue)
        self.assertTrue(any(item["name"] == "Equal variances" for item in detail["diagnostics"]))

    def test_anova_reads_three_columns_from_two_datasets_and_enforces_three_groups(self):
        a, b, c = [1, 2, 4, 6, 9], [2, 4, 5, 7, 10], [8, 9, 11, 14, 18]
        tables = {"first": {"a": a, "b": b}, "second": {"c": c}}
        refs = [("first", "a"), ("first", "b"), ("second", "c")]
        p, detail, _ = self.run_flow(document("anova", tables, refs))
        self.assertAlmostEqual(p, stats.f_oneway(a, b, c, equal_var=False).pvalue)
        self.assertEqual(detail["groups"], 3)
        standard, _, _ = self.run_flow(document("anova", tables, refs, variant="standard"))
        self.assertAlmostEqual(standard, stats.f_oneway(a, b, c).pvalue)
        invalid = studio.run(document("anova", {"first": {"a": a, "b": b}}, refs[:2]), persist=False)
        self.assertFalse(invalid["valid"])
        self.assertEqual(invalid["results"], [])
        self.assertIn("at least 3", invalid["issues"][0]["message"])

    def test_mann_whitney_independent_samples_match_exact_rank_test(self):
        a, b = [1, 3, 5, 7, 9], [2, 4, 6, 8, 10, 12]
        p, detail, _ = self.run_flow(document("mann_whitney", {"a": {"x": a}, "b": {"x": b}}, [("a", "x"), ("b", "x")]))
        self.assertAlmostEqual(p, stats.mannwhitneyu(a, b, method="exact").pvalue)
        self.assertIn("distribution", detail["null_hypothesis"])
        self.assertIn("median", detail["location_interpretation"])

    def test_mann_whitney_ties_use_corrected_asymptotic_and_need_review_if_small(self):
        a, b = [1, 1, 2, 3, 4], [1, 2, 4, 5, 6]
        flow = document("mann_whitney", {"data": {"a": a, "b": b}}, [("data", "a"), ("data", "b")])
        p, detail, _ = self.run_flow(flow)
        self.assertAlmostEqual(p, stats.mannwhitneyu(a, b, method="asymptotic").pvalue)
        self.assertTrue(any(item["status"] == "warning" for item in detail["diagnostics"]))
        flow["nodes"][-2]["config"]["assumption_policy"] = "strict"
        failed = studio.run(flow, persist=False)
        self.assertFalse(failed["valid"])
        self.assertIn("Ties", failed["issues"][0]["message"])

    def test_wilcoxon_related_measurements_match_signed_rank(self):
        a, b = [5, 8, 12, 14, 20, 23], [4, 6, 9, 10, 14, 15]
        p, detail, _ = self.run_flow(document("wilcoxon", {"data": {"before": a, "after": b}}, [("data", "before"), ("data", "after")]))
        self.assertAlmostEqual(p, stats.wilcoxon(np.array(a) - np.array(b)).pvalue)
        self.assertEqual(detail["nonzero_pairs"], 6)
        self.assertIn("symmetric", detail["null_hypothesis"])

    def test_unbalanced_small_mann_sample_requires_review_of_bounded_asymptotic_method(self):
        flow = document("mann_whitney", {"a": {"x": [1, 3]}, "b": {"x": list(range(10, 70))}}, [("a", "x"), ("b", "x")], assumption_policy="strict")
        result = studio.run(flow, persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("exact calculation was bounded", result["issues"][0]["message"])
        flow["nodes"][-2]["config"]["assumption_policy"] = "warn"
        p, detail, _ = self.run_flow(flow)
        self.assertAlmostEqual(p, stats.mannwhitneyu([1, 3], list(range(10, 70)), method="asymptotic").pvalue)
        self.assertTrue(any(item["name"] == "Small-sample approximation" and item["status"] == "warning" for item in detail["diagnostics"]))

    def test_paired_ttest_jointly_omits_missing_rows_without_changing_alignment(self):
        flow = document("t_test", {"a": {"value": [1, None, 5, 8, 9]}, "b": {"value": [0, 2, 4, None, 6]}}, [("a", "value"), ("b", "value")], variant="paired", missing="omit")
        p, detail, _ = self.run_flow(flow)
        self.assertAlmostEqual(p, stats.ttest_rel([1, 5, 9], [0, 4, 6]).pvalue)
        self.assertEqual(detail["sample_sizes"], [3, 3])
        self.assertEqual([item["omitted"] for item in detail["samples"]], [2, 2])
        flow["nodes"][-2]["config"]["missing"] = "reject"
        result = studio.run(flow, persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("Missing values", result["issues"][0]["message"])

    def test_pairing_mismatch_is_rejected_instead_of_zipping_shorter_column(self):
        for kind, extra in (("t_test", {"variant": "paired"}), ("wilcoxon", {}), ("chi_square", {})):
            with self.subTest(kind=kind):
                result = studio.run(document(kind, {"a": {"value": [1, 2, 3]}, "b": {"value": [2, 4, 6, 8]}}, [("a", "value"), ("b", "value")], **extra), persist=False)
                self.assertFalse(result["valid"])
                self.assertIn("same number of rows", result["issues"][0]["message"])

    def test_kruskal_matches_tie_corrected_omnibus_rank_result(self):
        a, b, c = [1, 2, 4, 6, 9], [2, 4, 5, 7, 10], [8, 9, 11, 14, 18]
        p, detail, _ = self.run_flow(document("kruskal_wallis", {"data": {"a": a, "b": b, "c": c}}, [("data", "a"), ("data", "b"), ("data", "c")], assumption_policy="strict"))
        self.assertAlmostEqual(p, stats.kruskal(a, b, c).pvalue)
        self.assertEqual(detail["df"], 2)
        self.assertIn("post-hoc", detail["location_interpretation"])

    def test_chi_square_counts_and_categorical_observations_have_same_result(self):
        observed = np.array([[20, 30], [25, 25]])
        p, detail, _ = self.run_flow(document("chi_square", {"data": {"a": observed[:, 0], "b": observed[:, 1]}}, [("data", "a"), ("data", "b")], chi_mode="contingency", assumption_policy="strict"))
        expected = stats.chi2_contingency(observed, correction=False)
        self.assertAlmostEqual(p, expected.pvalue)
        np.testing.assert_allclose(detail["expected_frequencies"], expected.expected_freq)
        self.assertEqual(detail["df"], 1)
        x, y = [], []
        for i in range(2):
            for j in range(2):
                x.extend([f"row-{i}"] * observed[i, j])
                y.extend([f"col-{j}"] * observed[i, j])
        categorical, _, _ = self.run_flow(document("chi_square", {"data": {"x": x, "y": y}}, [("data", "x"), ("data", "y")], assumption_policy="strict"))
        self.assertAlmostEqual(categorical, p)
        corrected, _, _ = self.run_flow(document("chi_square", {"data": {"a": observed[:, 0], "b": observed[:, 1]}}, [("data", "a"), ("data", "b")], chi_mode="contingency", correction="yes"))
        self.assertAlmostEqual(corrected, stats.chi2_contingency(observed).pvalue)

    def test_chi_square_sparse_cells_need_review_and_invalid_counts_never_run(self):
        sparse = document("chi_square", {"data": {"a": [1, 0], "b": [0, 1]}}, [("data", "a"), ("data", "b")], chi_mode="contingency", assumption_policy="strict")
        result = studio.run(sparse, persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("expected counts", result["issues"][0]["message"])
        for counts in ([1.5, 4], [-1, 4], [0, 0]):
            with self.subTest(counts=counts):
                result = studio.run(document("chi_square", {"data": {"a": counts, "b": [3, 4]}}, [("data", "a"), ("data", "b")], chi_mode="contingency"), persist=False)
                self.assertFalse(result["valid"])

    def test_design_confirmation_and_invalid_sample_references_prevent_execution(self):
        base = document("t_test", {"data": {"a": [1, 2, 3], "b": [3, 4, 6]}}, [("data", "a"), ("data", "b")])
        for edit in (lambda c: c.update(design_confirmed="no"), lambda c: c.update(alpha="NaN"), lambda c: c.update(alpha="1"),
                     lambda c: c.update(missing="silently_coerce"), lambda c: c.update(samples='[{"nodeId":"elsewhere","column":"a"},{"nodeId":"data","column":"b"}]'),
                     lambda c: c.update(samples='[{"nodeId":"data","column":"a"},{"nodeId":"data","column":"a"}]')):
            with self.subTest(edit=edit):
                flow = json.loads(json.dumps(base))
                edit(flow["nodes"][-2]["config"])
                with mock.patch.object(studio, "REGISTRY", {kind: mock.Mock(side_effect=AssertionError("must not execute")) for kind in studio.REGISTRY}):
                    result = studio.run(flow, persist=False)
                self.assertFalse(result["valid"])
                self.assertEqual(result["results"], [])

    def test_chi_square_bounds_category_grid_and_never_omits_missing_counts(self):
        flow = document("chi_square", {"data": {"a": list(range(101)), "b": list(range(101))}}, [("data", "a"), ("data", "b")])
        with mock.patch.object(statistical.stats.contingency, "expected_freq", side_effect=AssertionError("must reject before allocation")):
            result = studio.run(flow, persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("10,000 cells", result["issues"][0]["message"])
        counts = document("chi_square", {"data": {"a": [20, None, 30], "b": [25, 10, 15]}}, [("data", "a"), ("data", "b")], chi_mode="contingency", missing="omit")
        result = studio.run(counts, persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("cannot be missing", result["issues"][0]["message"])
        oversized = document("chi_square", {"data": {"a": [10] * 5001, "b": [20] * 5001}}, [("data", "a"), ("data", "b")], chi_mode="contingency")
        result = studio.run(oversized, mode="full", persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("10,000 cells", result["issues"][0]["message"])

    def test_numeric_rejection_and_undefined_degenerate_results(self):
        for values in ([1, "wrong", 3], [1, "inf", 3], [None, None, None], [1, 1, 1]):
            with self.subTest(values=values):
                result = studio.run(document("t_test", {"data": {"a": values, "b": [2, 2, 2]}}, [("data", "a"), ("data", "b")]), persist=False)
                self.assertFalse(result["valid"])
        for value in (True, float("inf"), {"x": 1}):
            with self.subTest(value=value):
                artifacts = {"data": studio.Artifact([{"a": value, "b": 1}, {"a": 2, "b": 3}, {"a": 4, "b": 5}])}
                with self.assertRaises(ValueError): statistical.execute("t_test", config([("data", "a"), ("data", "b")]), artifacts)

    def test_strict_normality_and_variance_checks_run_before_main_test(self):
        a, b = [0] * 9 + [100], [1] * 9 + [200]
        flow = document("t_test", {"data": {"a": a, "b": b}}, [("data", "a"), ("data", "b")], assumption_policy="strict")
        with mock.patch.object(statistical.stats, "ttest_ind", side_effect=AssertionError("Main test must not run")):
            result = studio.run(flow, persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("normality", result["issues"][0]["message"])
        _, detail, _ = self.run_flow(document("t_test", {"data": {"a": a, "b": b}}, [("data", "a"), ("data", "b")]))
        self.assertTrue(any(item["status"] == "warning" for item in detail["diagnostics"]))
        a, b = list(range(12)), [value * 100 for value in range(12)]
        with mock.patch.object(statistical.stats, "ttest_ind", side_effect=AssertionError("Main test must not run")):
            result = studio.run(document("t_test", {"data": {"a": a, "b": b}}, [("data", "a"), ("data", "b")], variant="student", assumption_policy="strict"), persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("unequal variances", result["issues"][0]["message"])

    def test_multi_input_failure_skips_test_and_all_descendants(self):
        flow = document("t_test", {"a": {"x": [1, 2, 3]}, "b": {"x": [2, 4, 6]}}, [("a", "x"), ("b", "x")])
        flow["nodes"][1]["config"]["csv"] = "x\n1,2"
        result = studio.run(flow, storage="memory", persist=False)
        self.assertEqual([item["status"] for item in result["results"]], ["passed", "failed", "skipped", "skipped"])
        self.assertEqual(result["rows"], [])

    def test_targeted_multi_input_run_uses_all_ancestors_and_retains_test(self):
        flow = document("anova", {"a": {"x": [1, 2, 4, 6, 9], "y": [2, 4, 5, 7, 10]}, "b": {"z": [8, 9, 11, 14, 18]}}, [("a", "x"), ("a", "y"), ("b", "z")])
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(studio, "RUNS", Path(scratch) / "runs"):
            result = studio.run(flow, storage="memory", stop_at="test")
            self.assertTrue(result["valid"], result["issues"])
            self.assertEqual(result["order"], ["a", "b", "test"])
            self.assertTrue(all(item["retained"] for item in result["results"]))
            self.assertEqual(studio.output(result["id"], "test")["columns"], ["p_value"])
            self.assertEqual(len(studio.output(result["id"], "test")["rows"]), 1)

    def test_memory_branch_keeps_shared_parent_until_each_statistical_consumer_finishes(self):
        flow = document("t_test", {"data": {"a": [1, 2, 4, 6, 9], "b": [2, 4, 5, 7, 10]}}, [("data", "a"), ("data", "b")])
        flow["nodes"].insert(-1, node("other", "mann_whitney", **config([("data", "a"), ("data", "b")])))
        flow["edges"].append({"id": "shared", "from": "data", "to": "other"})
        result = studio.run(flow, storage="memory", persist=False)
        self.assertTrue(result["valid"], result["issues"])
        self.assertEqual({item["nodeId"] for item in result["results"] if item["status"] == "passed"}, {"data", "test", "other", "result"})


if __name__ == "__main__":
    unittest.main()
