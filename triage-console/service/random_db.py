"""Random database: development tables generated with Python's random module and held only in memory.

A table is a name, a row count and typed columns (string or integer). Strings are drawn from a curated list of
2,000 English words (random_words.txt); integers are drawn uniformly between each column's minimum and maximum.
Generation is seeded, so the same request rebuilds the same table. Nothing is written to disk: the tables live in
one in-memory SQLite database and disappear when the service stops.

Pipeline Studio's Database query block reads them (database: random) through a separate connection that the SQL
guard makes read-only, exactly like the console's SQL page.
"""
from __future__ import annotations

import random
import re
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import sql_guard

WORDS: tuple[str, ...] = tuple(Path(__file__).with_name("random_words.txt").read_text(encoding="utf-8").split())
MAX_ROWS = 100_000
MAX_COLUMNS = 50
MAX_CELLS = 2_000_000              # rows × columns per table, about two seconds to generate
MAX_TABLES = 20
INT_BOUND = 2 ** 53                # integers stay exact in the browser as well as in SQLite
MAX_SEED = 2 ** 63 - 1
TYPES = {"string": "TEXT", "integer": "INTEGER"}
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")

# One named, shared-cache database per process: the writer keeps it alive, the reader only ever reads it.
_URI = f"file:dad-random-{uuid.uuid4().hex}?mode=memory&cache=shared"
_lock = threading.RLock()
_writer = sqlite3.connect(_URI, uri=True, check_same_thread=False)
_reader = sqlite3.connect(_URI, uri=True, check_same_thread=False)
sql_guard.harden(_reader)
_tables: dict[str, dict] = {}      # lower-case name -> description (SQLite names ignore case)


def _name(value, label: str) -> str:
    text = str(value or "").strip()
    if not NAME.fullmatch(text) or text.lower().startswith("sqlite_"):
        raise ValueError(f"{label} must start with a letter or underscore and use only letters, digits and underscores (at most 63).")
    return text


def _integer(value, label: str, low: int, high: int) -> int:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a whole number.") from None
    if not low <= number <= high:
        raise ValueError(f"{label} must be between {low:,} and {high:,}.")
    return number


def _columns(value) -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_COLUMNS:
        raise ValueError(f"Add between 1 and {MAX_COLUMNS} columns.")
    columns = []
    for i, column in enumerate(value, 1):
        if not isinstance(column, dict):
            raise ValueError(f"Column {i} is not a column description.")
        name = _name(column.get("name"), f"Column {i} name")
        kind = column.get("type")
        if kind not in TYPES:
            raise ValueError(f"Column {name} must be a string or an integer.")
        item = {"name": name, "type": kind}
        if kind == "integer":
            item["min"] = _integer(column.get("min", 0), f"{name} minimum", -INT_BOUND, INT_BOUND)
            item["max"] = _integer(column.get("max", 1000), f"{name} maximum", -INT_BOUND, INT_BOUND)
            if item["min"] > item["max"]:
                raise ValueError(f"{name}: the minimum is larger than the maximum.")
        columns.append(item)
    if len({column["name"].lower() for column in columns}) != len(columns):
        raise ValueError("Column names must be unique (ignoring case).")
    return columns


def _describe(entry: dict) -> dict:
    return {key: entry[key] for key in ("name", "rows", "columns", "seed", "created_at")}


def _read(statement: str, parameters=(), limit: int = 100) -> dict:
    with _lock:
        started = time.monotonic()
        _reader.set_progress_handler(lambda: int(time.monotonic() - started > 30), 10_000)
        try:
            cursor = _reader.execute(statement, parameters)
            try:
                columns = [column[0] for column in cursor.description]
                rows = cursor.fetchmany(limit + 1)
            finally:
                cursor.close()
        except sqlite3.Error as error:                 # e.g. "no such table": the query's fault, said plainly
            raise ValueError(str(error)) from None
    return {"columns": columns, "rows": [dict(zip(columns, row)) for row in rows[:limit]], "truncated": len(rows) > limit}


def generate(spec: dict) -> dict:
    """Create (or replace) a table from {name, rows, columns: [{name, type, min?, max?}], seed?}."""
    spec = spec if isinstance(spec, dict) else {}
    name = _name(spec.get("name"), "Table name")
    rows = _integer(spec.get("rows"), "Rows", 1, MAX_ROWS)
    columns = _columns(spec.get("columns"))
    if rows * len(columns) > MAX_CELLS:
        raise ValueError(f"Keep rows × columns at or below {MAX_CELLS:,}; this table would have {rows * len(columns):,} values.")
    seed = spec.get("seed")
    seed = random.randrange(MAX_SEED) if seed in (None, "") else _integer(seed, "Seed", 0, MAX_SEED)
    rng = random.Random(seed)
    draws = [(lambda: rng.choice(WORDS)) if column["type"] == "string" else
             (lambda low=column["min"], high=column["max"]: rng.randint(low, high)) for column in columns]
    data = [tuple(draw() for draw in draws) for _ in range(rows)]
    schema = ", ".join(f'"{column["name"]}" {TYPES[column["type"]]}' for column in columns)
    with _lock:
        if name.lower() not in _tables and len(_tables) >= MAX_TABLES:
            raise ValueError(f"The random database holds at most {MAX_TABLES} tables. Drop one first.")
        old = _tables.pop(name.lower(), None)
        if old:
            _writer.execute(f'DROP TABLE "{old["name"]}"')
        _writer.execute(f'CREATE TABLE "{name}" ({schema})')
        _writer.executemany(f'INSERT INTO "{name}" VALUES ({", ".join("?" * len(columns))})', data)
        _writer.commit()
        _tables[name.lower()] = {"name": name, "rows": rows, "columns": columns, "seed": seed,
                                 "created_at": datetime.now(timezone.utc).isoformat()}
        return {**_describe(_tables[name.lower()]), "replaced": bool(old), "preview": preview(name)}


def tables() -> dict:
    with _lock:
        return {"tables": [_describe(entry) for entry in _tables.values()], "words": len(WORDS),
                "limits": {"rows": MAX_ROWS, "columns": MAX_COLUMNS, "cells": MAX_CELLS, "tables": MAX_TABLES}}


def preview(name: str, limit: int = 100) -> dict:
    with _lock:
        entry = _tables.get(str(name).lower())
        if not entry:
            raise ValueError(f"There is no random table named {name!r}.")
        return _read(f'SELECT * FROM "{entry["name"]}"', limit=max(1, min(int(limit), 1000)))


def drop(name: str) -> dict:
    with _lock:
        entry = _tables.pop(str(name).lower(), None)
        if not entry:
            raise ValueError(f"There is no random table named {name!r}.")
        _writer.execute(f'DROP TABLE "{entry["name"]}"')
        _writer.commit()
    return {"dropped": entry["name"]}


def query(text: str, max_rows: int) -> dict:
    """A read-only query over the random tables, as the Database query block runs it."""
    return _read(sql_guard.check(text), limit=max_rows)
