"""The random database generates seeded, typed tables in memory and lets Pipeline Studio read them, never change them."""
from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from service import pipeline_studio as studio, random_db  # noqa: E402

COLUMNS = [{"name": "word", "type": "string"}, {"name": "score", "type": "integer", "min": -5, "max": 5}]


class RandomDatabase(unittest.TestCase):
    def tearDown(self):
        for table in random_db.tables()["tables"]:
            random_db.drop(table["name"])

    def test_word_list_has_2000_unique_plain_words(self):
        self.assertEqual(len(random_db.WORDS), 2000)
        self.assertEqual(len(set(random_db.WORDS)), 2000)
        self.assertTrue(all(re.fullmatch(r"[a-z]+", word) for word in random_db.WORDS))

    def test_columns_follow_their_type_and_integer_range(self):
        table = random_db.generate({"name": "typed", "rows": 500, "columns": COLUMNS, "seed": 7})
        rows = random_db.query("SELECT word, score, typeof(word) AS wt, typeof(score) AS st FROM typed", 1000)["rows"]
        self.assertEqual(len(rows), 500)
        self.assertEqual(table["columns"][1], {"name": "score", "type": "integer", "min": -5, "max": 5})
        self.assertTrue(all(row["wt"] == "text" and row["word"] in random_db.WORDS for row in rows))
        self.assertTrue(all(row["st"] == "integer" and -5 <= row["score"] <= 5 for row in rows))
        self.assertEqual({row["score"] for row in rows}, set(range(-5, 6)))

    def test_same_seed_rebuilds_the_same_table_and_replaces_it(self):
        first = random_db.generate({"name": "seeded", "rows": 50, "columns": COLUMNS, "seed": 42})["preview"]["rows"]
        again = random_db.generate({"name": "SEEDED", "rows": 50, "columns": COLUMNS, "seed": 42})
        self.assertTrue(again["replaced"])
        self.assertEqual(again["preview"]["rows"], first)
        self.assertEqual([table["name"] for table in random_db.tables()["tables"]], ["SEEDED"])
        other = random_db.generate({"name": "seeded", "rows": 50, "columns": COLUMNS, "seed": 43})["preview"]["rows"]
        self.assertNotEqual(other, first)

    def test_missing_seed_is_chosen_and_reported(self):
        table = random_db.generate({"name": "unseeded", "rows": 3, "columns": COLUMNS})
        self.assertIsInstance(table["seed"], int)
        rebuilt = random_db.generate({"name": "unseeded", "rows": 3, "columns": COLUMNS, "seed": table["seed"]})
        self.assertEqual(rebuilt["preview"]["rows"], table["preview"]["rows"])

    def test_invalid_requests_are_refused_before_any_table_exists(self):
        cases = [
            {"name": "1bad", "rows": 1, "columns": COLUMNS},
            {"name": "ok", "rows": 0, "columns": COLUMNS},
            {"name": "ok", "rows": random_db.MAX_ROWS + 1, "columns": COLUMNS},
            {"name": "ok", "rows": 1, "columns": []},
            {"name": "ok", "rows": 1, "columns": [{"name": "a", "type": "float"}]},
            {"name": "ok", "rows": 1, "columns": [{"name": "a", "type": "string"}, {"name": "A", "type": "integer"}]},
            {"name": "ok", "rows": 1, "columns": [{"name": "a", "type": "integer", "min": 9, "max": 1}]},
            {"name": "ok", "rows": 1, "columns": [{"name": 'a" TEXT); DROP TABLE x; --', "type": "string"}]},
            {"name": "sqlite_master", "rows": 1, "columns": COLUMNS},
            {"name": "ok", "rows": 100_000, "columns": [{"name": f"c{i}", "type": "integer"} for i in range(21)]},
        ]
        for spec in cases:
            with self.subTest(spec=str(spec)[:80]):
                with self.assertRaises(ValueError):
                    random_db.generate(spec)
        self.assertEqual(random_db.tables()["tables"], [])

    def test_queries_only_read(self):
        random_db.generate({"name": "kept", "rows": 10, "columns": COLUMNS, "seed": 1})
        for statement in ("DELETE FROM kept", "DROP TABLE kept", "INSERT INTO kept VALUES ('x', 1)", "SELECT 1; DELETE FROM kept"):
            with self.subTest(statement=statement):
                with self.assertRaises(ValueError):
                    random_db.query(statement, 10)
        self.assertEqual(random_db.query("SELECT COUNT(*) AS n FROM kept", 10)["rows"], [{"n": 10}])

    def test_drop_removes_the_table(self):
        random_db.generate({"name": "gone", "rows": 2, "columns": COLUMNS, "seed": 1})
        self.assertEqual(random_db.drop("GONE"), {"dropped": "gone"})
        with self.assertRaises(ValueError):
            random_db.query("SELECT * FROM gone", 10)
        with self.assertRaises(ValueError):
            random_db.preview("gone")

    def test_pipeline_studio_database_block_reads_random_tables(self):
        random_db.generate({"name": "studio_input", "rows": 40, "columns": COLUMNS, "seed": 3})
        draft = {"version": 1, "id": "made-up-flow", "name": "Random input", "edges": [],
                 "nodes": [{"id": "source", "kind": "database", "label": "source",
                            "config": {"database": "random", "query": "SELECT word, score FROM studio_input WHERE score > 0"}}]}
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(studio, "RUNS", Path(folder)):
            result = studio.run(draft, storage="memory", persist=False)
        self.assertTrue(result["valid"], result["issues"])
        expected = random_db.query("SELECT word, score FROM studio_input WHERE score > 0", 1000)["rows"]
        self.assertEqual(result["results"][0]["rows"], len(expected))
        self.assertEqual(result["rows"], expected[:20])


if __name__ == "__main__":
    unittest.main()
