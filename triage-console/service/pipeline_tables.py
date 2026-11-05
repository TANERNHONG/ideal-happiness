"""Bounded row operations and grouped numeric summaries for Pipeline Studio."""
from __future__ import annotations

import copy
from datetime import date, datetime
import math
import re

import numpy as np
import pandas as pd


MAX_ROWS = 100_000
MAX_CELLS = 5_000_000
ROW_OPERATIONS = frozenset({"sort", "slice", "sample", "deduplicate", "drop_missing", "fill_missing", "trim"})
AGGREGATIONS = frozenset({"count", "sum", "mean", "median", "min", "max", "std", "var"})


def _list(value):
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def _unique_list(value, label):
    result = _list(value)
    if len(set(result)) != len(result):
        raise ValueError(f"Choose each {label} only once.")
    return result


def _integer(value, name, maximum=MAX_ROWS):
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        number = float("nan")
    if isinstance(value, bool) or not math.isfinite(number) or not number.is_integer() or not 0 <= number <= maximum:
        raise ValueError(f"{name} must be an integer between 0 and {maximum:,}.")
    return int(number)


def _choice(config, key, choices, default):
    value = config.get(key, default)
    if not isinstance(value, str) or value not in choices:
        raise ValueError(f"Choose a valid {key.replace('_', ' ')}.")
    return value


def _missing(value):
    return value is None or value is pd.NA or value is pd.NaT or isinstance(value, str) and not value.strip() or isinstance(value, (float, np.floating)) and math.isnan(value)


def _number(value, column):
    if isinstance(value, (bool, np.bool_)):
        raise ValueError(f"Column {column!r} contains a boolean; select numeric measurements.")
    try:
        result = float(value)
    except (ValueError, TypeError, OverflowError):
        raise ValueError(f"Column {column!r} contains a non-numeric value.") from None
    if not math.isfinite(result):
        raise ValueError(f"Column {column!r} contains a non-finite value.")
    return result


def configuration(kind, config):
    """Validate only the settings applicable to the selected operation."""
    if kind == "rows":
        operation = _choice(config, "operation", ROW_OPERATIONS, "sort")
        columns = [] if operation in {"slice", "sample"} else _unique_list(config.get("columns"), "column")
        if operation in {"sort", "fill_missing", "trim"} and not columns:
            raise ValueError("Choose columns for this row operation.")
        if operation in {"fill_missing", "trim"} and {"__split", "label_name"}.intersection(columns):
            raise ValueError("Split markers and derived label names cannot be changed by row operations.")
        if operation == "sort":
            _choice(config, "sort_type", {"text", "numeric", "datetime"}, "text")
            _choice(config, "ascending", {"yes", "no"}, "yes")
            _choice(config, "nulls", {"first", "last"}, "last")
        elif operation == "slice":
            _integer(config.get("offset", "0"), "Offset")
            _integer(config.get("limit", "100"), "Row limit")
        elif operation == "sample":
            _integer(config.get("size", "100"), "Sample size")
            _integer(config.get("seed", "42"), "Random seed", 2 ** 32 - 1)
            _choice(config, "replacement", {"yes", "no"}, "no")
        elif operation == "deduplicate":
            _choice(config, "keep", {"first", "last", "none"}, "first")
        elif operation == "fill_missing":
            if _choice(config, "value_type", {"text", "number"}, "text") == "number":
                _number(config.get("value", "0"), "fill value")
        return operation
    if kind != "summary":
        raise ValueError("Choose row operations or a grouped summary.")
    columns = _unique_list(config.get("columns"), "column")
    if not columns:
        raise ValueError("Choose numeric columns to summarize.")
    if {"__split", "label_name"}.intersection(columns):
        raise ValueError("Split markers and derived labels cannot be numeric summary inputs.")
    _unique_list(config.get("group_by"), "grouping column")
    aggregations = _unique_list(config.get("aggregations", "mean,count"), "aggregation")
    if not aggregations or any(value not in AGGREGATIONS for value in aggregations):
        raise ValueError("Choose supported summary aggregations: count, sum, mean, median, min, max, std or var.")
    _choice(config, "missing", {"error", "omit"}, "error")
    if {"std", "var"}.intersection(aggregations):
        _choice(config, "ddof", {"0", "1"}, "0")
    _choice(config, "respect_split", {"yes", "no"}, "yes")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,59}", config.get("prefix", "summary")):
        raise ValueError("Output prefix must be an identifier of at most 60 letters, digits or underscores, starting with a letter or underscore.")
    return "summary"


def _require(selected, available):
    missing = [column for column in selected if column not in available]
    if missing:
        raise ValueError("Missing columns: " + ", ".join(missing))


def _protected(metadata):
    return {"__split", "label_name", metadata.get("label_column", ""), metadata.get("label_name", "")}


def _date_keys(values, column):
    result = []
    for value in values:
        if _missing(value):
            result.append(None)
            continue
        if not isinstance(value, (str, date, datetime, np.datetime64, pd.Timestamp)):
            raise ValueError(f"Column {column!r} needs unambiguous datetime values; numeric timestamp units are not inferred.")
        try:
            parsed = pd.to_datetime(value, utc=True, errors="raise")
        except (ValueError, TypeError, OverflowError):
            raise ValueError(f"Column {column!r} contains an invalid datetime.") from None
        if pd.isna(parsed):
            raise ValueError(f"Column {column!r} contains an invalid datetime.")
        result.append(parsed)
    return result


def _rows(config, rows, columns, metadata):
    operation = config.get("operation", "sort")
    selected = list(columns) if operation in {"slice", "sample"} else _list(config.get("columns")) or list(columns)
    _require(selected, columns)
    if operation in {"fill_missing", "trim"} and _protected(metadata).intersection(selected):
        raise ValueError("Row operations cannot change target labels, derived label names or split markers.")
    indices = list(range(len(rows)))
    extra = {}
    notes = "Row values and their metadata are preserved."
    if operation == "sort":
        kind = config.get("sort_type", "text")
        ascending = config.get("ascending", "yes") == "yes"
        extra.update(sort_type=kind, ascending=ascending, nulls=config.get("nulls", "last"))
        keys = {}
        for column in selected:
            raw = [row.get(column) for row in rows]
            if kind == "numeric":
                keys[column] = [None if _missing(value) else _number(value, column) for value in raw]
            elif kind == "datetime":
                keys[column] = _date_keys(raw, column)
            else:
                if any(not _missing(value) and isinstance(value, (dict, list, tuple, set)) for value in raw):
                    raise ValueError("Text sorting needs scalar column values.")
                keys[column] = [None if _missing(value) else str(value) for value in raw]
        for column in reversed(selected):
            absent = [index for index in indices if keys[column][index] is None]
            present = sorted((index for index in indices if keys[column][index] is not None), key=lambda index: keys[column][index], reverse=not ascending)
            indices = absent + present if config.get("nulls", "last") == "first" else present + absent
        notes = "Stable multi-column sort; equal keys retain source order. Null placement is independent of sort direction. Original column values are retained; datetimes are compared in UTC."
    elif operation == "slice":
        offset, limit = _integer(config.get("offset", "0"), "Offset"), _integer(config.get("limit", "100"), "Row limit")
        indices = indices[offset:offset + limit]
        extra.update(offset=offset, limit=limit)
    elif operation == "sample":
        size, seed = _integer(config.get("size", "100"), "Sample size"), _integer(config.get("seed", "42"), "Random seed", 2 ** 32 - 1)
        replacement = config.get("replacement", "no") == "yes"
        if size and (not rows or not replacement and size > len(rows)):
            raise ValueError("Sample size exceeds the available rows; reduce it or explicitly allow replacement.")
        indices = sorted(np.random.default_rng(seed).choice(len(rows), size=size, replace=replacement).tolist()) if size else []
        extra.update(seed=seed, size=size, replacement=replacement)
        notes = "Deterministic random row selection returned in original source-position order, including repeated positions when replacement is enabled."
    elif operation == "deduplicate":
        extra["keep"] = config.get("keep", "first")
        frame = pd.DataFrame([{column: row.get(column) for column in selected} for row in rows], columns=selected)
        try:
            duplicate = frame.duplicated(keep=False if config.get("keep", "first") == "none" else config.get("keep", "first"))
        except TypeError:
            raise ValueError("Deduplication needs scalar values in the selected columns.") from None
        indices = [index for index, repeated in enumerate(duplicate) if not repeated]
        notes = "Pandas duplicate-row equality and missing-value semantics on the selected columns; different literal strings (including blank strings) remain distinct. Use Trim first to normalize surrounding whitespace."
    elif operation == "drop_missing":
        indices = [index for index, row in enumerate(rows) if not any(_missing(row.get(column)) for column in selected)]
        notes = "Drops rows with a null, NaN or blank string in any selected column."
    if len(indices) * len(columns) > MAX_CELLS:
        raise ValueError("Reduce the table output to at most five million cells.")
    output = [copy.deepcopy(rows[index]) for index in indices]
    if operation == "fill_missing":
        replacement = _number(config.get("value", "0"), "fill value") if config.get("value_type", "text") == "number" else config.get("value", "0")
        filled = 0
        for row in output:
            for column in selected:
                if _missing(row.get(column)):
                    row[column] = replacement
                    filled += 1
        extra["filled_values"] = filled
        notes = "Only missing cells in selected columns are filled with the explicit constant; no distributional statistics are fitted."
    elif operation == "trim":
        for row in output:
            for column in selected:
                value = row.get(column)
                if isinstance(value, str):
                    row[column] = value.strip()
                elif not _missing(value) and (isinstance(value, (dict, list, tuple, set)) or isinstance(value, (float, np.floating)) and not math.isfinite(value)):
                    raise ValueError("Trim accepts strings and other finite scalar values only.")
        notes = "Trims surrounding whitespace from strings only; other finite scalar values and nulls are retained."
    complete = {**metadata, "table_transform": {"kind": "rows", "operation": operation, "input_rows": len(rows), "output_rows": len(output), "columns": selected, "notes": notes, **extra}}
    return output, list(columns), complete


def _measure(values, aggregation, ddof):
    size = len(values)
    if aggregation == "count":
        return size
    if not size:
        return None
    if aggregation == "min": return min(values)
    if aggregation == "max": return max(values)
    if aggregation == "sum":
        try:
            result = math.fsum(values)
        except OverflowError:
            raise ValueError("A summary sum overflowed; reduce the magnitude of its measurements.") from None
    elif aggregation == "median":
        ordered = sorted(values)
        result = ordered[size // 2] if size % 2 else ordered[size // 2 - 1] / 2 + ordered[size // 2] / 2
    else:
        maximum = max(abs(value) for value in values)
        scaled = [value / maximum for value in values] if maximum else values
        center = math.fsum(scaled) / size
        if aggregation == "mean":
            result = center * maximum if maximum else 0.0
        elif size <= ddof:
            return None
        else:
            deviation = math.sqrt(math.fsum((value - center) ** 2 for value in scaled) / (size - ddof)) * maximum
            result = deviation if aggregation == "std" else deviation * deviation
    if not math.isfinite(result):
        raise ValueError("A numeric summary overflowed; reduce the magnitude of its measurements.")
    return result


def _group_value(value, column):
    if _missing(value):
        return None
    if isinstance(value, (dict, list, tuple, set)) or isinstance(value, (float, np.floating)) and not math.isfinite(value):
        raise ValueError(f"Grouping column {column!r} needs finite scalar category values.")
    try:
        hash(value)
    except TypeError:
        raise ValueError(f"Grouping column {column!r} needs scalar category values.") from None
    return value


def _summary(config, rows, columns, metadata):
    selected, groups = _list(config["columns"]), _list(config.get("group_by"))
    _require([*selected, *groups], columns)
    if _protected(metadata).intersection(selected):
        raise ValueError("Target labels, derived label names and split markers cannot be numeric summary inputs. They may be grouping columns.")
    if config.get("respect_split", "yes") == "yes" and "__split" in columns and "__split" not in groups:
        groups.append("__split")
    aggregations, prefix = _list(config.get("aggregations", "mean,count")), config.get("prefix", "summary")
    generated = [f"{prefix}__{column}__{aggregation}" for column in selected for aggregation in aggregations]
    output_columns = groups + generated
    if len(set(column.casefold() for column in output_columns)) != len(output_columns):
        raise ValueError("Summary output column names collide when compared without case; change the prefix or selected columns.")
    if len(rows) * len(selected) > MAX_CELLS:
        raise ValueError("Reduce the summary input to at most five million selected numeric cells.")
    memberships = {(): []} if not groups else {}
    for index, row in enumerate(rows):
        key = tuple(_group_value(row.get(column), column) for column in groups)
        memberships.setdefault(key, []).append(index)
    if len(memberships) * len(output_columns) > MAX_CELLS:
        raise ValueError("Reduce grouping columns or aggregations to keep the output within five million cells.")
    numeric = {}
    for column in selected:
        values = []
        for row in rows:
            value = row.get(column)
            if _missing(value):
                if config.get("missing", "error") == "error":
                    raise ValueError(f"Column {column!r} has missing values; explicitly choose Omit to summarize available measurements.")
                values.append(None)
            else:
                values.append(_number(value, column))
        numeric[column] = values
    ddof = int(config.get("ddof", "0")) if {"std", "var"}.intersection(aggregations) else 0
    output = []
    for group, indices in memberships.items():
        result = dict(zip(groups, group))
        for column in selected:
            values = [numeric[column][index] for index in indices if numeric[column][index] is not None]
            for aggregation in aggregations:
                result[f"{prefix}__{column}__{aggregation}"] = _measure(values, aggregation, ddof)
        output.append(result)
    complete = {key: value for key, value in metadata.items() if key == "truncated"}
    complete["table_transform"] = {"kind": "summary", "columns": selected, "aggregations": aggregations, "group_by": groups,
                                   "input_rows": len(rows), "output_rows": len(output), "ddof": ddof, "respect_split": config.get("respect_split", "yes") == "yes",
                                   "generated_columns": generated,
                                   "notes": "Groups retain first-seen order. Missing grouping keys form a group. Counts count non-missing numeric values; empty sums and undefined statistics are null. No model, label or source-lineage metadata is carried into the summary."}
    return output, output_columns, complete


def execute(kind, config, rows, columns, metadata=None):
    """Return output rows, schema and complete metadata without mutating inputs."""
    configuration(kind, config)
    if len(rows) > MAX_ROWS:
        raise ValueError("Table operations accept at most 100,000 input rows.")
    if len(set(columns)) != len(columns):
        raise ValueError("Input table columns must be unique.")
    metadata = metadata or {}
    output = _rows(config, rows, columns, metadata) if kind == "rows" else _summary(config, rows, columns, metadata)
    if len(output[0]) > MAX_ROWS or len(output[0]) * len(output[1]) > MAX_CELLS:
        raise ValueError("Reduce the table output to at most 100,000 rows and five million cells.")
    return output
