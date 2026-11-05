"""Sliding windows preserve row identity and calculate only causal grouped features."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_windows as windows


class PipelineWindows(unittest.TestCase):
    def calculate(self, rows, metadata=None, schema=None, **options):
        return windows.execute({"columns": "value", **options}, rows, schema if schema is not None else list(rows[0]) if rows else ["value"], metadata)

    def test_row_windows_include_current_row_and_preserve_original_records(self):
        rows = [{"id": i, "value": value, "note": "kept"} for i, value in enumerate([1, 2, 3, 4])]
        before = json.dumps(rows)
        output, columns, meta = self.calculate(rows, aggregations="count,sum,mean,median,min,max,std,var", window="2")
        self.assertEqual(json.dumps(rows), before)
        self.assertEqual([row["id"] for row in output], [0, 1, 2, 3])
        self.assertEqual([row["window__value__mean"] for row in output], [1, 1.5, 2.5, 3.5])
        self.assertEqual([row["window__value__sum"] for row in output], [1, 3, 5, 7])
        self.assertEqual([row["window__value__count"] for row in output], [1, 2, 2, 2])
        self.assertEqual([row["window__value__std"] for row in output], [0, .5, .5, .5])
        self.assertEqual([row["window__value__var"] for row in output], [0, .25, .25, .25])
        self.assertEqual(len(columns), len(rows[0]) + 8)
        self.assertEqual(meta["table_transform"]["warmup_rows"], 0)

    def test_interleaved_groups_and_expanding_windows_use_independent_existing_order(self):
        rows = [{"group": group, "value": value} for group, value in [("a", 2), ("b", 10), ("a", 4), ("b", 20), ("a", 8)]]
        output, _, _ = self.calculate(rows, group_by="group", window="2")
        self.assertEqual([row["window__value__mean"] for row in output], [2, 10, 3, 15, 6])
        output, _, meta = self.calculate(rows, group_by="group", mode="expanding", aggregations="sum,mean", step="999", window="invalid")
        self.assertEqual([row["window__value__sum"] for row in output], [2, 10, 6, 30, 14])
        self.assertAlmostEqual(output[-1]["window__value__mean"], 14/3)
        self.assertEqual(meta["table_transform"]["step"], 1)

    def test_time_windows_are_left_open_right_closed_and_restore_unsorted_input(self):
        rows = [{"timestamp": "2026-01-01T00:03:00Z", "value": 8, "id": "late"},
                {"timestamp": "2026-01-01T00:00:00Z", "value": 2, "id": "early"},
                {"timestamp": "2026-01-01T00:01:00Z", "value": 4, "id": "middle"}]
        output, _, meta = self.calculate(rows, mode="time", duration="2min", aggregations="mean,count", step="invalid")
        self.assertEqual([row["id"] for row in output], ["late", "early", "middle"])
        self.assertEqual([row["window__value__mean"] for row in output], [8, 2, 3])
        self.assertEqual([row["window__value__count"] for row in output], [1, 1, 2])
        self.assertTrue(any("exact left boundary" in note for note in meta["table_transform"]["notes"]))

    def test_equal_timestamps_do_not_include_future_ties_and_groups_stay_separate(self):
        rows = [{"timestamp": "2026-01-01T00:00:00+00:00", "value": 2, "group": "a"},
                {"timestamp": "2026-01-01T08:00:00+08:00", "value": 8, "group": "a"},
                {"timestamp": "2026-01-01T00:00:00Z", "value": 100, "group": "b"},
                {"timestamp": "2026-01-01T00:00:00Z", "value": 20, "group": "a"}]
        output, _, _ = self.calculate(rows, mode="time", duration="1s", group_by="group", aggregations="mean,count")
        self.assertEqual([row["window__value__mean"] for row in output], [2, 5, 100, 10])
        self.assertEqual([row["window__value__count"] for row in output], [1, 2, 1, 3])

    def test_minimum_periods_and_row_step_keep_warmup_and_skipped_records(self):
        rows = [{"group": group, "value": value} for group, value in [("a", 1), ("b", 10), ("a", 3), ("b", 20), ("a", 5)]]
        output, _, meta = self.calculate(rows, group_by="group", window="3", min_periods="2", step="2", aggregations="mean,count,sum")
        self.assertEqual([row["window__value__mean"] for row in output], [None, None, None, None, 3])
        self.assertEqual(output[-1]["window__value__count"], 3)
        self.assertEqual(meta["table_transform"]["warmup_rows"], 2)
        self.assertEqual(meta["table_transform"]["skipped_rows"], 2)

    def test_missing_omission_counts_valid_observations_separately_for_each_column(self):
        rows = [{"x": 1, "y": None}, {"x": None, "y": 4}, {"x": 3, "y": 6}]
        with self.assertRaisesRegex(ValueError, "missing value"):
            self.calculate(rows, columns="x,y")
        output, _, meta = self.calculate(rows, columns="x,y", aggregations="sum,count,mean", missing="omit", window="3", min_periods="2")
        self.assertEqual([row["window__x__count"] for row in output], [None, None, 2])
        self.assertEqual([row["window__y__count"] for row in output], [None, None, 2])
        self.assertEqual(output[-1]["window__x__mean"], 2)
        self.assertEqual(output[-1]["window__y__mean"], 5)
        self.assertEqual(meta["table_transform"]["warmup_rows"], 2)
        for value in ("bad", "NaN", "inf", float("inf"), True):
            with self.subTest(value=value):
                with self.assertRaises(ValueError): self.calculate([{"value": value}], missing="omit")

    def test_standard_deviation_ddof_has_legitimate_insufficient_data_nulls(self):
        rows = [{"value": 1}, {"value": 3}, {"value": 5}]
        output, _, meta = self.calculate(rows, ddof="1", aggregations="std,var", window="2")
        self.assertIsNone(output[0]["window__value__std"])
        self.assertIsNone(output[0]["window__value__var"])
        self.assertAlmostEqual(output[1]["window__value__std"], np.sqrt(2))
        self.assertEqual(output[1]["window__value__var"], 2)
        self.assertEqual(meta["table_transform"]["warmup_rows"], 1)

    def test_existing_split_markers_partition_windows_by_default(self):
        rows = [{"value": value, "__split": split} for value, split in [(2, "train"), (10, "test"), (4, "train"), (20, "validation"), (30, "test")]]
        output, _, meta = self.calculate(rows, mode="expanding", metadata={"label_column": "target", "truncated": True})
        self.assertEqual([row["window__value__mean"] for row in output], [2, 10, 3, 20, 20])
        self.assertTrue(meta["table_transform"]["split_partitioned"])
        self.assertEqual(meta["label_column"], "target")
        self.assertTrue(meta["truncated"])
        output, _, _ = self.calculate(rows, mode="expanding", respect_split="no")
        self.assertEqual(output[1]["window__value__mean"], 6)

    def test_missing_group_keys_form_their_own_group_and_bad_group_keys_fail(self):
        rows = [{"group": None, "value": 2}, {"group": "a", "value": 100}, {"group": float("nan"), "value": 4}]
        output, _, _ = self.calculate(rows, group_by="group")
        self.assertEqual([row["window__value__mean"] for row in output], [2, 100, 3])
        for group in ([], {}, float("inf"), float("-inf")):
            with self.subTest(group=group):
                with self.assertRaisesRegex(ValueError, "Group column"):
                    self.calculate([{"group": group, "value": 1}], group_by="group")

    def test_empty_input_preserves_original_and_generated_schema(self):
        output, schema, meta = self.calculate([], schema=["timestamp", "value"], mode="time", aggregations="mean,count")
        self.assertEqual(output, [])
        self.assertEqual(schema, ["timestamp", "value", "window__value__mean", "window__value__count"])
        self.assertEqual(meta["table_transform"]["warmup_rows"], 0)

    def test_invalid_timestamps_and_duration_bounds_fail_before_result(self):
        for timestamp in ("not a date", "2026-02-30T00:00:00Z", None, 1700000000, True, "2500-01-01T00:00:00Z", "1677-09-22T00:00:00Z"):
            with self.subTest(timestamp=timestamp):
                with self.assertRaisesRegex(ValueError, "[Tt]imestamp"):
                    self.calculate([{"timestamp": timestamp, "value": 1}], mode="time", duration="365d")
        output, _, _ = self.calculate([{"timestamp": datetime(2026, 1, 1, tzinfo=timezone.utc), "value": 2}], mode="time", duration=".5h")
        self.assertEqual(output[0]["window__value__mean"], 2)
        for duration in ("0s", "-1min", "1month", "366d", "1e3s", "0.00000001ms", "infinitys", "0.000001000000000000000000000000000001ms"):
            with self.subTest(duration=duration):
                with self.assertRaises(ValueError): windows.configuration({"columns": "value", "mode": "time", "duration": duration})

    def test_output_collisions_and_label_split_protections(self):
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.calculate([{"value": 2, "WINDOW__VALUE__MEAN": 10}])
        for options in ({"columns": "target"}, {"group_by": "target"}, {"columns": "__split"}):
            with self.subTest(options=options):
                with self.assertRaisesRegex(ValueError, "[Ll]abel|split"):
                    self.calculate([{"value": 1, "target": 0, "__split": "train"}], metadata={"label_column": "target"}, **options)
        with self.assertRaisesRegex(ValueError, "also be numeric"):
            windows.configuration({"columns": "value", "group_by": "value"})

    def test_configuration_limits_and_output_cell_budget(self):
        cases = [{"mode": "unknown"}, {"columns": ""}, {"columns": "x,X"}, {"columns": ",".join(f"x{i}" for i in range(51))},
                 {"aggregations": "median,median"}, {"aggregations": "arbitrary_python"}, {"window": "0"}, {"window": "10001"},
                 {"window": "2", "min_periods": "3"}, {"step": "0"}, {"aggregations": "std", "ddof": "2"}, {"missing": "ignore"},
                 {"prefix": "bad prefix"}, {"respect_split": "automatic"}]
        for options in cases:
            with self.subTest(options=options):
                with self.assertRaises(ValueError): windows.configuration({"columns": "value", **options})
        self.assertEqual(windows.configuration({"columns": "value", "aggregations": "mean", "ddof": "stale"})["ddof"], 0)
        schema = ["value", *(f"kept{i}" for i in range(50))]
        with self.assertRaisesRegex(ValueError, "million"):
            self.calculate([{"value": 1}] * 100_000, schema=schema)

    def test_numeric_overflow_is_not_mislabeled_as_warmup_or_serialized_as_nan(self):
        with self.assertRaisesRegex(ValueError, "overflowed|unstable"):
            self.calculate([{"value": 1e308}, {"value": 1e308}], aggregations="sum", window="2")
        output, _, _ = self.calculate([{"value": None}, {"value": 2}], missing="omit", aggregations="mean,count,sum")
        self.assertEqual(output[0]["window__value__mean"], None)
        self.assertNotIn("NaN", json.dumps(output, allow_nan=False))


if __name__ == "__main__":
    unittest.main()
