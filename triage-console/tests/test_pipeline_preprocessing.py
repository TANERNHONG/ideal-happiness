"""Known-value normalization, training-only encodings and bounded table artifacts."""
from __future__ import annotations

import copy
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_preprocessing as preprocessing
from service import pipeline_studio as studio


def node(node_id, kind, **config):
    return {"id": node_id, "kind": kind, "label": node_id, "config": config}


def document(kind, source_columns, rows, **config):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(source_columns)
    writer.writerows(rows)
    return {"version": 1, "id": "preprocess-fixture", "name": "Fabricated preprocessing fixture",
            "nodes": [node("source", "csv", csv=output.getvalue()), node("step", kind, **config), node("result", "output", name="Result")],
            "edges": [{"id": "source-step", "from": "source", "to": "step"}, {"id": "step-result", "from": "step", "to": "result"}]}


class Preprocessing(unittest.TestCase):
    def run_flow(self, flow):
        result = studio.run(flow, persist=False, mode="full")
        self.assertTrue(result["valid"], result["issues"])
        step = next(item for item in result["results"] if item["nodeId"] == "step")
        return step["sample"], step["meta"], result

    def test_minmax_defaults_use_training_range_and_allow_held_out_extrapolation(self):
        flow = document("scale", ["x", "__split"], [[0, "train"], [10, "train"], [20, "test"]], columns="x")
        rows, meta, _ = self.run_flow(flow)
        np.testing.assert_allclose([row["x"] for row in rows], [0, 1, 2])
        self.assertEqual(meta["scaling"]["parameters"]["data_min"], [0])
        self.assertEqual(meta["scaling"]["parameters"]["data_max"], [10])
        self.assertFalse(meta["scaling"]["clip"])
        self.assertEqual(meta["scaling"]["training_rows"], 2)

    def test_minmax_custom_range_and_explicit_clipping(self):
        flow = document("scale", ["x", "__split"], [[0, "train"], [10, "train"], [20, "test"]], columns="x", range_min="-1", range_max="1")
        rows, _, _ = self.run_flow(flow)
        np.testing.assert_allclose([row["x"] for row in rows], [-1, 1, 3])
        flow["nodes"][1]["config"]["clip"] = "yes"
        rows, _, _ = self.run_flow(flow)
        np.testing.assert_allclose([row["x"] for row in rows], [-1, 1, 1])

    def test_learned_scalers_match_known_training_statistics(self):
        cases = {"standard_scale": [-1, 1, 7], "robust_scale": [-1, 1, 7], "maxabs_scale": [0, 1, 4]}
        for operation, expected in cases.items():
            with self.subTest(operation=operation):
                rows, meta, _ = self.run_flow(document("scale", ["x", "__split"], [[0, "train"], [2, "train"], [8, "test"]], operation=operation, columns="x"))
                np.testing.assert_allclose([row["x"] for row in rows], expected)
                self.assertEqual(meta["fit_scope"], "training rows only")
        rows, _, _ = self.run_flow(document("scale", ["x", "__split"], [[-2, "train"], [4, "train"], [8, "test"]], operation="maxabs_scale", columns="x"))
        np.testing.assert_allclose([row["x"] for row in rows], [-.5, 1, 2])

    def test_constant_training_columns_remain_finite_with_recorded_fallback(self):
        for operation in ["minmax_scale", "standard_scale", "robust_scale", "maxabs_scale"]:
            with self.subTest(operation=operation):
                rows, meta, _ = self.run_flow(document("scale", ["x", "__split"], [[5, "train"], [5, "train"], [6, "test"]], operation=operation, columns="x"))
                self.assertTrue(np.isfinite([row["x"] for row in rows]).all())
                self.assertEqual(meta["scaling"]["constant_columns"], ["x"])
                if operation != "maxabs_scale": np.testing.assert_allclose([row["x"] for row in rows], [0, 0, 1])

    def test_row_l1_and_l2_normalization_are_stateless_and_keep_zero_rows(self):
        for operation, expected in (("l1_normalize", [3 / 7, 4 / 7]), ("l2_normalize", [.6, .8])):
            rows, meta, _ = self.run_flow(document("scale", ["x", "y"], [[3, 4], [0, 0]], operation=operation, columns="x,y"))
            np.testing.assert_allclose([rows[0]["x"], rows[0]["y"]], expected)
            self.assertEqual([rows[1]["x"], rows[1]["y"]], [0, 0])
            self.assertTrue(all("__split" not in row for row in rows))
            self.assertEqual(meta["scaling"]["training_rows"], 0)
            self.assertEqual(meta["scaling"]["zero_rows"], 1)

    def test_row_normalization_avoids_overflow_for_large_finite_measurements(self):
        rows, _, _ = self.run_flow(document("scale", ["x", "y"], [[1e308, -1e308]], operation="l2_normalize", columns="x,y"))
        np.testing.assert_allclose([rows[0]["x"], rows[0]["y"]], [2 ** -.5, -(2 ** -.5)])

    def test_learned_methods_materialize_the_existing_training_only_split(self):
        rows, meta, _ = self.run_flow(document("scale", ["x"], [[i] for i in range(10)], columns="x"))
        self.assertEqual([row["__split"] for row in rows], ["train"] * 7 + ["test"] * 3)
        np.testing.assert_allclose([row["x"] for row in rows], np.arange(10) / 6)
        self.assertEqual(meta["scaling"]["training_rows"], 7)

    def test_normalization_rejects_missing_non_numeric_nonfinite_and_boolean_inputs(self):
        for bad in [None, "", "bad", float("nan"), float("inf"), True]:
            with self.subTest(bad=bad):
                artifact = studio.Artifact([{"x": 1}, {"x": bad}])
                with self.assertRaises(ValueError):
                    studio._scale(node("scale", "scale", operation="l1_normalize", columns="x"), artifact, {})

    def test_static_settings_fail_before_any_operator_runs(self):
        cases = [("scale", {"operation": "zscore_guess"}), ("scale", {"range_min": "1", "range_max": "1"}),
                 ("scale", {"range_min": "NaN"}), ("scale", {"clip": "maybe"}), ("scale", {"columns": "x,x"}),
                 ("scale", {"columns": "__split"}), ("scale", {"columns": "x", "label_column": "x"}),
                 ("encode", {"operation": "binary_guess"}), ("encode", {"unknown_policy": "guess"}),
                 ("encode", {"missing_policy": "guess"}), ("encode", {"operation": "ordinal_encode", "category_order": "{}"}),
                 ("encode", {"operation": "ordinal_encode", "category_order": '{"x":["one","one"]}'})]
        for kind, settings in cases:
            with self.subTest(kind=kind, settings=settings):
                flow = document(kind, ["x"], [[1], [2]], **settings)
                with mock.patch.object(studio, "REGISTRY", {name: mock.Mock(side_effect=AssertionError("must not execute")) for name in studio.REGISTRY}):
                    result = studio.run(flow, persist=False)
                self.assertFalse(result["valid"])
                self.assertEqual(result["results"], [])

    def test_input_artifacts_configs_targets_and_split_markers_are_protected(self):
        artifact = studio.Artifact([{"x": 1, "target": "a", "__split": "train"}, {"x": 3, "target": "b", "__split": "test"}], meta={"label_column": "target"})
        before = copy.deepcopy(artifact.rows)
        for kind in ["scale", "encode"]:
            configured = node("step", kind, columns="x")
            saved_config = copy.deepcopy(configured)
            studio.REGISTRY[kind](configured, artifact, {})
            self.assertEqual(artifact.rows, before)
            self.assertEqual(configured, saved_config)
            for column in ["target", "__split"]:
                with self.assertRaisesRegex(ValueError, "target|split"):
                    studio.REGISTRY[kind](node("step", kind, columns=column, label_column="decoy"), artifact, {})

    def test_one_hot_uses_training_categories_and_keeps_existing_column_names(self):
        rows, meta, _ = self.run_flow(document("encode", ["group", "__split"], [["beta", "train"], ["alpha", "train"], ["unseen", "test"]], columns="group"))
        self.assertEqual(set(rows[0]), {"__split", "group__alpha", "group__beta"})
        self.assertEqual([rows[2]["group__alpha"], rows[2]["group__beta"]], [0, 0])
        self.assertEqual([entry["category"] for entry in meta["encoding"]["mappings"]["group"]], ["alpha", "beta"])
        self.assertEqual(meta["encoding"]["unknown_counts"], {"group": 1})

    def test_label_encoding_is_deterministic_and_marks_unseen_values(self):
        rows, meta, _ = self.run_flow(document("encode", ["group", "__split"], [["beta", "train"], ["alpha", "train"], ["new", "test"]], operation="label_encode", columns="group"))
        self.assertEqual([row["group"] for row in rows], [1, 0, -1])
        self.assertEqual([(entry["category"], entry["code"]) for entry in meta["encoding"]["mappings"]["group"]], [("alpha", 0), ("beta", 1)])

    def test_ordinal_encoding_uses_declared_ranks_but_only_training_observed_categories(self):
        settings = {"operation": "ordinal_encode", "columns": "group", "category_order": '{"group":["low","medium","high"]}'}
        rows, meta, _ = self.run_flow(document("encode", ["group", "__split"], [["high", "train"], ["low", "train"], ["medium", "test"]], **settings))
        self.assertEqual([row["group"] for row in rows], [2, 0, -1])
        self.assertEqual({entry["category"] for entry in meta["encoding"]["mappings"]["group"]}, {"low", "high"})
        settings["category_order"] = '{"group":["low","medium"]}'
        result = studio.run(document("encode", ["group", "__split"], [["high", "train"], ["low", "train"], ["medium", "test"]], **settings), persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("every training category", result["issues"][0]["message"])

    def test_frequency_encoding_uses_training_proportions_and_unknown_zero(self):
        rows, meta, _ = self.run_flow(document("encode", ["group", "__split"], [["a", "train"], ["a", "train"], ["b", "train"], ["new", "test"], ["b", "test"]], operation="frequency_encode", columns="group"))
        np.testing.assert_allclose([row["group"] for row in rows], [2 / 3, 2 / 3, 1 / 3, 0, 1 / 3])
        self.assertEqual({entry["category"] for entry in meta["encoding"]["mappings"]["group"]}, {"a", "b"})

    def test_unknown_category_error_policy_applies_to_every_encoding(self):
        for operation in preprocessing.ENCODE_OPERATIONS:
            flow = document("encode", ["group", "__split"], [["a", "train"], ["b", "train"], ["new", "test"]], operation=operation, columns="group", unknown_policy="error", category_order='{"group":["a","b","new"]}')
            result = studio.run(flow, persist=False)
            self.assertFalse(result["valid"], operation)
            self.assertIn("not observed during training", result["issues"][0]["message"])

    def test_missing_category_is_distinct_from_literal_missing_token(self):
        rows, meta, _ = self.run_flow(document("encode", ["group", "__split"], [[None, "train"], ["~missing", "train"], ["alpha", "train"], [None, "test"]], columns="group", missing_policy="as_category"))
        self.assertEqual(rows[0]["group__~missing"], 1)
        self.assertEqual(rows[1]["group__%7Emissing"], 1)
        self.assertEqual(rows[1]["group__~missing"], 0)
        self.assertEqual(rows[3]["group__~missing"], 1)
        mappings = meta["encoding"]["mappings"]["group"]
        self.assertTrue(any(entry["is_missing"] and entry["category"] is None for entry in mappings))
        self.assertTrue(any(not entry["is_missing"] and entry["category"] == "~missing" for entry in mappings))

    def test_missing_categories_are_rejected_by_default_including_held_out_rows(self):
        result = studio.run(document("encode", ["group", "__split"], [["a", "train"], [None, "test"]], columns="group"), persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("missing categories", result["issues"][0]["message"])

    def test_generated_names_cannot_overwrite_existing_or_other_generated_columns(self):
        cases = [(["group", "group__alpha", "__split"], [["alpha", "original", "train"]], "group"),
                 (["group", "group__a", "__split"], [["a__b", "b", "train"]], "group,group__a")]
        for columns, rows, selected in cases:
            result = studio.run(document("encode", columns, rows, columns=selected), persist=False)
            self.assertFalse(result["valid"])
            self.assertIn("collide", result["issues"][0]["message"])

    def test_category_and_output_cell_budgets_are_checked_before_expansion(self):
        result = studio.run(document("encode", ["group", "__split"], [[str(i), "train"] for i in range(501)], columns="group"), persist=False, mode="full")
        self.assertFalse(result["valid"])
        self.assertIn("500 training categories", result["issues"][0]["message"])
        columns = [f"c{i}" for i in range(5)] + ["__split"]
        rows = [[f"value-{i}" for _ in range(5)] + ["train"] for i in range(5)]
        with mock.patch.object(preprocessing, "MAX_CELLS", 40):
            result = studio.run(document("encode", columns, rows, columns=",".join(columns[:-1])), persist=False)
        self.assertFalse(result["valid"])
        self.assertIn("five million", result["issues"][0]["message"])

    def test_generic_preprocess_exposes_the_same_extended_operations(self):
        for operation in ["maxabs_scale", "l1_normalize", "l2_normalize", "label_encode", "ordinal_encode", "frequency_encode"]:
            flow = document("preprocess", ["x", "__split"], [[1, "train"], [2, "train"], [3, "test"]], operation=operation, columns="x", category_order='{"x":[1,2,3]}')
            _, meta, _ = self.run_flow(flow)
            self.assertEqual(meta["preprocessing"], operation)

    def test_memory_mode_retains_terminal_outputs_and_not_encoding_intermediates(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(studio, "RUNS", Path(folder) / "runs"):
            flow = document("encode", ["group", "__split"], [["a", "train"], ["b", "train"], ["new", "test"]], columns="group")
            result = studio.run(flow, storage="memory")
            self.assertTrue(result["valid"], result["issues"])
            saved = studio.run_info(result["id"])
            intermediate = next(item for item in saved["results"] if item["nodeId"] == "step")
            self.assertFalse(intermediate["retained"])
            self.assertEqual(intermediate["meta"], {})
            self.assertEqual(studio.output(result["id"], "result")["total"], 3)
            self.assertEqual(len(studio.output(result["id"], "result")["rows"]), 3)


if __name__ == "__main__":
    unittest.main()
