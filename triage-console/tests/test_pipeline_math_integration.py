"""Maths, scaling and encoding through registered Studio graphs and retained artifacts."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_studio as studio


def node(node_id, kind, **config):
    return {"id": node_id, "kind": kind, "label": node_id, "config": config}


def chain(*nodes):
    return {"version": 1, "id": "math-integration", "name": "Fabricated transformations", "nodes": list(nodes),
            "edges": [{"id": f"edge-{i}", "from": before["id"], "to": after["id"]}
                      for i, (before, after) in enumerate(zip(nodes, nodes[1:]))]}


class MathIntegration(unittest.TestCase):
    @staticmethod
    def item(result, node_id):
        return next(item for item in result["results"] if item["nodeId"] == node_id)

    def test_derived_numeric_column_scales_on_train_then_encodes_without_test_categories(self):
        document = chain(
            node("source", "csv", csv="x,y,kind,__split\n3,4,red,train\n5,12,blue,train\n8,15,green,test"),
            node("math", "math", expression='sqrt(col("x") ** 2 + col("y") ** 2)', output_column="magnitude"),
            node("scale", "scale", operation="minmax_scale", columns="magnitude"),
            node("encode", "encode", operation="one_hot", columns="kind"),
            node("output", "output"),
        )
        original = copy.deepcopy(document)
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(studio, "RUNS", Path(folder) / "runs"):
            result = studio.run(document, storage="retained")
            self.assertTrue(result["valid"], result["issues"])
            rows = studio.output(result["id"], "output")["rows"]
            np.testing.assert_allclose([row["magnitude"] for row in rows], [0, 1, 1.5])
            self.assertEqual([(row["kind__red"], row["kind__blue"]) for row in rows], [(1, 0), (0, 1), (0, 0)])
            self.assertNotIn("kind__green", rows[0])
            self.assertEqual([row["__split"] for row in rows], ["train", "train", "test"])
            saved = studio.run_info(result["id"])
            self.assertIn("math", self.item(saved, "output")["meta"])
            self.assertIn("magnitude", self.item(saved, "output")["columns"])
            self.assertEqual(studio.output(result["id"], "math")["rows"][0]["magnitude"], 5)
        self.assertEqual(document, original)

    def test_column_aggregation_has_one_row_and_no_stale_target_or_split_metadata(self):
        document = chain(node("source", "csv", csv="x,target,__split\n1,a,train\n2,b,train\n3,a,test"),
                         node("labels", "labels", column="target", mapping='{"a":"first","b":"second"}'),
                         node("math", "math", expression='sum(col("x"))', scope="column", output_column="total"),
                         node("output", "output"))
        result = studio.run(document, persist=False)
        self.assertTrue(result["valid"], result["issues"])
        self.assertEqual(result["rows"], [{"total": 6}])
        self.assertEqual(self.item(result, "math")["columns"], ["total"])
        self.assertNotIn("label_column", self.item(result, "math")["meta"])

    def test_unsafe_formula_fails_validation_before_run_artifacts_are_created(self):
        document = chain(node("source", "csv", csv="x\n1"),
                         node("math", "math", expression='__import__("os").getcwd()', output_column="bad"))
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(studio, "RUNS", Path(folder) / "runs"):
            result = studio.run(document)
            self.assertFalse(result["valid"])
            self.assertEqual(result["results"], [])
            self.assertFalse(studio.RUNS.exists())

    def test_numeric_domain_failure_skips_descendants_and_never_saves_nonfinite_json(self):
        document = chain(node("source", "csv", csv="x\n1\n0"),
                         node("math", "math", expression='1 / col("x")', output_column="inverse"),
                         node("output", "output"))
        result = studio.run(document, persist=False)
        self.assertFalse(result["valid"])
        self.assertEqual([item["status"] for item in result["results"]], ["passed", "failed", "skipped"])
        json.dumps(result, allow_nan=False)
        document["nodes"][1]["config"]["invalid"] = "null"
        result = studio.run(document, persist=False)
        self.assertTrue(result["valid"], result["issues"])
        self.assertEqual([row["inverse"] for row in result["rows"]], [1, None])
        json.dumps(result, allow_nan=False)

    def test_catalog_points_to_registered_math_handler_and_shared_function_library(self):
        entry = studio.catalog()["executors"]["math"]
        self.assertEqual(entry["id"], "studio.math")
        self.assertEqual(entry["handler"], "service.pipeline_studio._math")
        functions = studio.catalog()["math_functions"]["functions"]
        self.assertTrue({"sqrt", "log", "sin", "abs", "floor", "ceil", "mean"}.issubset({item["id"] for item in functions}))


if __name__ == "__main__":
    unittest.main()
