"""Registered row/window/summary graphs, contract preservation and artifact inspection."""
from __future__ import annotations

import copy
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np
from scipy import sparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_studio as studio


def node(node_id, kind, **config):
    return {"id": node_id, "kind": kind, "label": node_id, "config": config}


def chain(*nodes):
    return {"version": 1, "id": "table-integration", "name": "Fabricated table manipulation", "nodes": list(nodes),
            "edges": [{"id": f"edge-{i}", "from": previous["id"], "to": current["id"]}
                      for i, (previous, current) in enumerate(zip(nodes, nodes[1:]))]}


SOURCE = "timestamp,host,value,target,__split\n" + "\n".join([
    "2026-11-01T00:03:00Z,a,8,a,train",
    "2026-11-01T00:01:00Z,b,100,b,train",
    "2026-11-01T00:00:00Z,a,2,a,train",
    "2026-11-01T00:01:00Z,a,4,a,train",
    "2026-11-01T00:04:00Z,a,16,a,test",
])


class TableIntegration(unittest.TestCase):
    @staticmethod
    def item(result, node_id):
        return next(item for item in result["results"] if item["nodeId"] == node_id)

    def test_sort_time_window_and_grouped_summary_keep_splits_and_retained_schema(self):
        document = chain(node("source", "csv", csv=SOURCE),
                         node("labels", "labels", column="target", mapping='{"a":"first","b":"second"}'),
                         node("sort", "rows", operation="sort", columns="timestamp", sort_type="datetime"),
                         node("window", "window", mode="time", timestamp_column="timestamp", duration="2min",
                              columns="value", aggregations="mean,count", group_by="host"),
                         node("summary", "summary", columns="window__value__mean", aggregations="mean,count", group_by="host"),
                         node("output", "output"))
        original = copy.deepcopy(document)
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(studio, "RUNS", Path(folder) / "runs"):
            result = studio.run(document, storage="retained")
            self.assertTrue(result["valid"], result["issues"])
            window = studio.output(result["id"], "window")
            np.testing.assert_allclose([row["window__value__mean"] for row in window["rows"]], [2, 100, 3, 8, 16])
            self.assertEqual([row["target"] for row in window["rows"]], ["a", "b", "a", "a", "a"])
            output = studio.output(result["id"], "output")["rows"]
            self.assertEqual([(row["host"], row["__split"]) for row in output], [("a", "train"), ("b", "train"), ("a", "test")])
            np.testing.assert_allclose([row["summary__window__value__mean__mean"] for row in output], [13 / 3, 100, 16])
            self.assertEqual([row["summary__window__value__mean__count"] for row in output], [3, 1, 1])
            saved = studio.run_info(result["id"])
            self.assertNotIn("label_column", self.item(saved, "output")["meta"])
            self.assertEqual(self.item(saved, "output")["meta"]["table_transform"]["kind"], "summary")
            with closing(sqlite3.connect(Path(folder) / "runs" / result["id"] / "window.sqlite")) as database:
                self.assertEqual(database.execute('SELECT window__value__mean FROM data').fetchall(), [(2,), (100,), (3,), (8,), (16,)])
        self.assertEqual(document, original)

    def test_time_window_restores_input_order_and_excludes_left_boundary(self):
        document = chain(node("source", "csv", csv=SOURCE),
                         node("window", "window", mode="time", timestamp_column="timestamp", duration="2min",
                              columns="value", aggregations="mean", group_by="host"), node("output", "output"))
        result = studio.run(document, persist=False)
        self.assertTrue(result["valid"], result["issues"])
        np.testing.assert_allclose([row["window__value__mean"] for row in result["rows"]], [8, 100, 2, 3, 16])
        self.assertEqual([row["value"] for row in result["rows"]], ["8", "100", "2", "4", "16"])

    def test_row_operations_compose_and_preserve_original_cell_values(self):
        document = chain(node("source", "csv", csv="x,tag\n10,a\n2,b\n2,c\n,d"),
                         node("sort", "rows", operation="sort", columns="x", sort_type="numeric"),
                         node("dedup", "rows", operation="deduplicate", columns="x"),
                         node("drop", "rows", operation="drop_missing", columns="x"),
                         node("slice", "rows", operation="slice", offset="1", limit="1"), node("output", "output"))
        result = studio.run(document, persist=False)
        self.assertTrue(result["valid"], result["issues"])
        self.assertEqual(result["rows"], [{"x": "10", "tag": "a"}])
        self.assertEqual([item["rows"] for item in result["results"]], [4, 4, 3, 2, 1, 1])

    def test_rows_and_windows_preserve_events_but_summary_has_table_contract(self):
        document = chain(node("source", "raw", text="one\ntwo"), node("parse", "parse", method="manual"),
                         node("sort", "rows", operation="sort", columns="line_number", sort_type="numeric"),
                         node("window", "window", columns="line_number", aggregations="mean"),
                         node("summary", "summary", columns="window__line_number__mean", aggregations="mean"))
        checked = studio.validate(document)
        self.assertTrue(checked["valid"], checked["issues"])
        self.assertEqual(checked["contracts"]["sort"], "events")
        self.assertEqual(checked["contracts"]["window"], "events")
        self.assertEqual(checked["contracts"]["summary"], "table")

    def test_invalid_configuration_creates_no_run_artifacts_and_bad_data_skips_descendants(self):
        for kind, config in (("window", {"window": "0", "columns": "value"}),
                             ("rows", {"operation": "slice", "offset": "-1"}),
                             ("summary", {"columns": "value", "aggregations": "unsupported"})):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as folder, mock.patch.object(studio, "RUNS", Path(folder) / "runs"):
                result = studio.run(chain(node("source", "csv", csv="value\n1"), node("bad", kind, **config)))
                self.assertFalse(result["valid"])
                self.assertEqual(result["results"], [])
                self.assertFalse(studio.RUNS.exists())
        result = studio.run(chain(node("source", "csv", csv="value\n1\ninvalid"),
                                 node("window", "window", columns="value"), node("output", "output")), persist=False)
        self.assertFalse(result["valid"])
        self.assertEqual([item["status"] for item in result["results"]], ["passed", "failed", "skipped"])

    def test_new_table_operations_refuse_to_silently_change_saved_feature_matrices(self):
        artifact = studio.Artifact([{"value": 1}], ["value"], "features", matrix=sparse.eye(1))
        for kind, handler in (("window", studio._window), ("rows", studio._table_operation), ("summary", studio._table_operation)):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "Build features"):
                handler(node("operation", kind, columns="value"), artifact, {})


if __name__ == "__main__":
    unittest.main()
