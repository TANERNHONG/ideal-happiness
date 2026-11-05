"""Stable row operations and bounded split-aware summaries on fabricated tables."""
from __future__ import annotations

import copy
import math
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_tables as tables


class TableOperations(unittest.TestCase):
    def rows(self, rows, source_columns=None, metadata=None, **config):
        source_columns = source_columns if source_columns is not None else list(dict.fromkeys(column for row in rows for column in row))
        return tables.execute("rows", config, rows, source_columns, metadata)

    def summary(self, rows, source_columns=None, metadata=None, **config):
        source_columns = source_columns if source_columns is not None else list(dict.fromkeys(column for row in rows for column in row))
        return tables.execute("summary", {"columns": "x", **config}, rows, source_columns, metadata)

    def test_numeric_multi_key_sort_is_stable_and_keeps_original_values(self):
        rows = [{"id": "a", "x": "10", "y": "1"}, {"id": "b", "x": "2", "y": "2"},
                {"id": "c", "x": "2", "y": "1"}, {"id": "d", "x": "2", "y": "1"}]
        output, columns, meta = self.rows(rows, operation="sort", sort_type="numeric", columns="x,y")
        self.assertEqual([row["id"] for row in output], ["c", "d", "b", "a"])
        self.assertEqual([row["x"] for row in output], ["2", "2", "2", "10"])
        self.assertEqual(columns, ["id", "x", "y"])
        self.assertEqual(meta["table_transform"]["output_rows"], 4)

    def test_missing_sort_order_does_not_flip_with_descending_values(self):
        rows = [{"id": "empty", "x": " "}, {"id": "a", "x": 1}, {"id": "null", "x": None}, {"id": "b", "x": 2}]
        for nulls, expected in [("first", ["empty", "null", "b", "a"]), ("last", ["b", "a", "empty", "null"])]:
            output, _, _ = self.rows(rows, operation="sort", sort_type="numeric", columns="x", ascending="no", nulls=nulls)
            self.assertEqual([row["id"] for row in output], expected)

    def test_datetime_sort_compares_utc_and_retains_input_spelling(self):
        rows = [{"id": "later", "time": "2026-11-04T10:00:00+08:00"},
                {"id": "equal-first", "time": "2026-11-04T09:00:00+08:00"},
                {"id": "equal-second", "time": "2026-11-04T01:00:00Z"}]
        output, _, _ = self.rows(rows, operation="sort", columns="time", sort_type="datetime")
        self.assertEqual([row["id"] for row in output], ["equal-first", "equal-second", "later"])
        self.assertEqual(output[0]["time"], rows[1]["time"])

    def test_sort_rejects_invalid_numeric_or_datetime_keys(self):
        for kind, bad in [("numeric", True), ("numeric", "unknown"), ("numeric", float("inf")), ("datetime", "tomorrowish"), ("datetime", 12345)]:
            with self.subTest(kind=kind, bad=bad), self.assertRaises(ValueError):
                self.rows([{"x": bad}], operation="sort", columns="x", sort_type=kind)

    def test_slice_preserves_schema_for_zero_limit_and_beyond_end(self):
        for config in [{"offset": "1", "limit": "0"}, {"offset": "20", "limit": "2"}]:
            output, columns, _ = self.rows([{"x": 1}, {"x": 2}], operation="slice", **config)
            self.assertEqual(output, [])
            self.assertEqual(columns, ["x"])
        output, _, _ = self.rows([{"x": 1}, {"x": 2}, {"x": 3}], operation="slice", offset="1.0", limit="1e0")
        self.assertEqual(output, [{"x": 2}])

    def test_slice_and_sample_ignore_stale_hidden_column_settings(self):
        rows = [{"x": index, "other": "preserved"} for index in range(4)]
        for operation, settings in [("slice", {"offset": "1", "limit": "2"}), ("sample", {"size": "2", "seed": "42"})]:
            expected = self.rows(rows, operation=operation, **settings)
            for stale_columns in ["old_missing_column", "x,x"]:
                with self.subTest(operation=operation, columns=stale_columns):
                    tables.configuration("rows", {"operation": operation, "columns": stale_columns, **settings})
                    actual = self.rows(rows, operation=operation, columns=stale_columns, **settings)
                    self.assertEqual(actual, expected)

    def test_sampling_is_reproducible_and_returned_in_original_position_order(self):
        rows = [{"position": index} for index in range(20)]
        first, _, meta = self.rows(rows, operation="sample", size="8", seed="42")
        second, _, _ = self.rows(rows, operation="sample", size="8", seed="42")
        other, _, _ = self.rows(rows, operation="sample", size="8", seed="43")
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        positions = [row["position"] for row in first]
        self.assertEqual(positions, sorted(set(positions)))
        self.assertEqual(meta["table_transform"]["seed"], 42)
        with self.assertRaisesRegex(ValueError, "exceeds"):
            self.rows(rows, operation="sample", size="21")
        repeated, _, _ = self.rows(rows, operation="sample", size="30", replacement="yes")
        self.assertEqual(len(repeated), 30)
        self.assertEqual([row["position"] for row in repeated], sorted(row["position"] for row in repeated))
        self.assertLess(len({row["position"] for row in repeated}), 30)

    def test_deduplicate_can_keep_first_last_or_remove_all_duplicates_in_subset(self):
        rows = [{"id": "a", "x": 1}, {"id": "b", "x": 2}, {"id": "c", "x": 1}]
        for keep, expected in [("first", ["a", "b"]), ("last", ["b", "c"]), ("none", ["b"])]:
            output, _, _ = self.rows(rows, operation="deduplicate", columns="x", keep=keep)
            self.assertEqual([row["id"] for row in output], expected)
        unchanged, _, _ = self.rows(rows, operation="deduplicate")
        self.assertEqual(unchanged, rows)

    def test_drop_missing_treats_null_nan_and_blank_strings_as_missing(self):
        rows = [{"id": 0, "x": None}, {"id": 1, "x": float("nan")}, {"id": 2, "x": ""}, {"id": 3, "x": "  "}, {"id": 4, "x": 0}, {"id": 5, "x": False}]
        output, _, _ = self.rows(rows, operation="drop_missing", columns="x")
        self.assertEqual([row["id"] for row in output], [4, 5])

    def test_fill_uses_only_the_explicit_typed_constant(self):
        rows = [{"x": None, "other": ""}, {"x": " ", "other": "unchanged"}, {"x": 0, "other": None}]
        text, _, _ = self.rows(rows, operation="fill_missing", columns="x", value="0")
        self.assertEqual([row["x"] for row in text], ["0", "0", 0])
        numeric, _, meta = self.rows(rows, operation="fill_missing", columns="x", value="2.5", value_type="number")
        self.assertEqual([row["x"] for row in numeric], [2.5, 2.5, 0])
        self.assertEqual(numeric[0]["other"], "")
        self.assertEqual(meta["table_transform"]["filled_values"], 2)

    def test_trim_changes_strings_only_and_protects_labels_and_split_markers(self):
        rows = [{"x": "  a  "}, {"x": 4}, {"x": False}, {"x": None}]
        trimmed, _, _ = self.rows(rows, operation="trim", columns="x")
        self.assertEqual([row["x"] for row in trimmed], ["a", 4, False, None])
        for operation in ["trim", "fill_missing"]:
            for column in ["target", "label_name", "__split"]:
                with self.subTest(operation=operation, column=column), self.assertRaisesRegex(ValueError, "label|Split"):
                    self.rows([{column: " a "}], metadata={"label_column": "target"}, operation=operation, columns=column)
        with self.assertRaises(ValueError):
            self.rows([{"x": float("inf")}], operation="trim", columns="x")

    def test_row_operations_keep_metadata_and_do_not_mutate_inputs(self):
        rows = [{"x": " b ", "nested": {"original": True}}, {"x": " a ", "nested": {"original": True}}]
        metadata = {"label_column": "target", "_source": {"path": "fabricated"}, "truncated": True}
        before, before_meta = copy.deepcopy(rows), copy.deepcopy(metadata)
        output, _, complete = self.rows(rows, metadata=metadata, operation="trim", columns="x")
        output[0]["nested"]["original"] = False
        self.assertEqual(rows, before)
        self.assertEqual(metadata, before_meta)
        self.assertEqual(complete["_source"], metadata["_source"])
        self.assertTrue(complete["truncated"])

    def test_grouped_summary_respects_splits_missing_keys_and_first_seen_order(self):
        rows = [{"server": "b", "tag": None, "x": 2, "__split": "train"},
                {"server": "a", "tag": "ok", "x": 4, "__split": "test"},
                {"server": "b", "tag": " ", "x": 6, "__split": "train"},
                {"server": "b", "tag": None, "x": 100, "__split": "test"}]
        output, columns, meta = self.summary(rows, group_by="server,tag", aggregations="mean,count")
        self.assertEqual(columns, ["server", "tag", "__split", "summary__x__mean", "summary__x__count"])
        self.assertEqual([(row["server"], row["__split"]) for row in output], [("b", "train"), ("a", "test"), ("b", "test")])
        self.assertEqual([row["summary__x__mean"] for row in output], [4, 4, 100])
        self.assertEqual([row["summary__x__count"] for row in output], [2, 1, 1])
        self.assertIsNone(output[0]["tag"])
        self.assertTrue(meta["table_transform"]["respect_split"])

    def test_summary_can_explicitly_combine_splits_or_measure_a_numeric_group_key(self):
        rows = [{"x": 1, "__split": "train"}, {"x": 3, "__split": "test"}]
        output, _, _ = self.summary(rows, respect_split="no", aggregations="mean")
        self.assertEqual(output, [{"summary__x__mean": 2}])
        output, _, _ = self.summary([{"x": 2}, {"x": 2}, {"x": 3}], group_by="x", aggregations="sum,count")
        self.assertEqual(output, [{"x": 2, "summary__x__sum": 4, "summary__x__count": 2}, {"x": 3, "summary__x__sum": 3, "summary__x__count": 1}])

    def test_empty_summary_schema_and_empty_count_sum_semantics(self):
        output, columns, _ = self.summary([], source_columns=["x"], aggregations="count,sum,mean,std")
        self.assertEqual(output, [{"summary__x__count": 0, "summary__x__sum": None, "summary__x__mean": None, "summary__x__std": None}])
        self.assertEqual(len(columns), 4)
        grouped, schema, _ = self.summary([], source_columns=["g", "x"], group_by="g", aggregations="count,sum")
        self.assertEqual(grouped, [])
        self.assertEqual(schema, ["g", "summary__x__count", "summary__x__sum"])
        omitted, _, _ = self.summary([{"x": None}, {"x": ""}], aggregations="count,sum,mean", missing="omit")
        self.assertEqual(omitted, [{"summary__x__count": 0, "summary__x__sum": None, "summary__x__mean": None}])

    def test_summary_counts_nonmissing_values_and_rejects_other_invalid_measurements(self):
        result, _, _ = self.summary([{"x": "1"}, {"x": None}, {"x": 3}], aggregations="count,sum,median,min,max", missing="omit")
        self.assertEqual(result, [{"summary__x__count": 2, "summary__x__sum": 4, "summary__x__median": 2, "summary__x__min": 1, "summary__x__max": 3}])
        for bad in [True, "not numeric", float("inf")]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.summary([{"x": bad}], missing="omit")
        with self.assertRaisesRegex(ValueError, "missing"):
            self.summary([{"x": None}])

    def test_population_and_sample_variance_have_explicit_degrees_of_freedom(self):
        for ddof, variance in [("0", 1), ("1", 2)]:
            result, _, _ = self.summary([{"x": 1}, {"x": 3}], aggregations="std,var", ddof=ddof)
            self.assertAlmostEqual(result[0]["summary__x__var"], variance)
            self.assertAlmostEqual(result[0]["summary__x__std"], math.sqrt(variance))
        result, _, _ = self.summary([{"x": 2}], aggregations="std,var", ddof="1")
        self.assertEqual(result[0], {"summary__x__std": None, "summary__x__var": None})

    def test_large_finite_means_and_standard_deviations_work_but_overflow_is_rejected(self):
        result, _, _ = self.summary([{"x": 1e308}, {"x": 1e308}], aggregations="mean,std")
        self.assertEqual(result[0], {"summary__x__mean": 1e308, "summary__x__std": 0})
        result, _, _ = self.summary([{"x": -1e308}, {"x": 1e308}], aggregations="mean,std")
        self.assertEqual(result[0], {"summary__x__mean": 0, "summary__x__std": 1e308})
        with self.assertRaisesRegex(ValueError, "overflow"):
            self.summary([{"x": 1e308}, {"x": 1e308}], aggregations="sum")
        with self.assertRaisesRegex(ValueError, "overflow"):
            self.summary([{"x": -1e308}, {"x": 1e308}], aggregations="var")

    def test_summaries_clear_lineage_labels_and_models_but_preserve_truncation(self):
        metadata = {"label_column": "target", "unique_labels": ["a"], "_raw_rows": [{"secret": "fabricated"}], "_model": "fake", "feature_names": ["x"], "truncated": True}
        before = copy.deepcopy(metadata)
        _, _, complete = self.summary([{"x": 1}], metadata=metadata)
        self.assertEqual(set(complete), {"truncated", "table_transform"})
        self.assertEqual(metadata, before)
        self.assertTrue(complete["truncated"])
        for column in ["target", "label_name", "__split"]:
            with self.assertRaises(ValueError):
                self.summary([{column: 1}], metadata=metadata, columns=column)

    def test_metadata_target_is_allowed_as_a_group_but_not_a_measurement(self):
        output, _, _ = self.summary([{"target": "a", "x": 1}, {"target": "a", "x": 3}], metadata={"label_column": "target"}, group_by="target", aggregations="mean")
        self.assertEqual(output, [{"target": "a", "summary__x__mean": 2}])

    def test_validation_checks_applicable_settings_names_and_finite_values(self):
        invalid = [("rows", {"operation": "sort"}), ("rows", {"operation": "slice", "offset": "-1"}),
                   ("rows", {"operation": "sample", "size": "1.5"}), ("rows", {"operation": "sample", "seed": "4294967296"}),
                   ("rows", {"operation": "deduplicate", "keep": "all"}), ("rows", {"operation": "trim", "columns": "x,x"}),
                   ("rows", {"operation": "fill_missing", "columns": "x", "value_type": "number", "value": "Infinity"}),
                   ("summary", {"columns": "x", "prefix": "bad name"}), ("summary", {"columns": "x", "aggregations": "mean,mean"}),
                   ("summary", {"columns": "x", "aggregations": "mode"}), ("summary", {"columns": "x", "aggregations": "std", "ddof": "2"}),
                   ("summary", {"columns": "x", "respect_split": "maybe"})]
        for kind, config in invalid:
            with self.subTest(kind=kind, config=config), self.assertRaises(ValueError):
                tables.configuration(kind, config)
        tables.configuration("rows", {"operation": "slice", "sort_type": "stale irrelevant setting"})
        with self.assertRaisesRegex(ValueError, "Missing columns"):
            self.rows([{"x": 1}], operation="sort", columns="absent")
        with self.assertRaisesRegex(ValueError, "collide"):
            self.summary([{"x": 1, "X": 2}], columns="x,X")

    def test_output_budgets_apply_before_copy_or_aggregation_and_allow_small_slices(self):
        rows = [{"g": str(index), "x": index} for index in range(4)]
        with mock.patch.object(tables, "MAX_CELLS", 5):
            output, _, _ = self.rows(rows, operation="slice", limit="1")
            self.assertEqual(len(output), 1)
            with self.assertRaisesRegex(ValueError, "five million"):
                self.rows(rows, operation="sample", size="10", replacement="yes")
        with mock.patch.object(tables, "MAX_CELLS", 12), mock.patch.object(tables, "_measure", side_effect=AssertionError("must not aggregate")):
            with self.assertRaisesRegex(ValueError, "five million"):
                self.summary(rows, group_by="g", aggregations="sum,mean,count")

    def test_empty_sources_keep_schema_for_row_operations(self):
        for config in [{"operation": "sort", "columns": "x"}, {"operation": "slice"}, {"operation": "sample", "size": "0"},
                       {"operation": "deduplicate"}, {"operation": "drop_missing"}, {"operation": "fill_missing", "columns": "x"}, {"operation": "trim", "columns": "x"}]:
            output, columns, _ = self.rows([], source_columns=["x"], **config)
            self.assertEqual(output, [])
            self.assertEqual(columns, ["x"])


if __name__ == "__main__":
    unittest.main()
