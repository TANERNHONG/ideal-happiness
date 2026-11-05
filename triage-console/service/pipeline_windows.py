"""Causal row-count, elapsed-time and expanding windows over bounded tables."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation, localcontext
import math
import re

import numpy as np
import pandas as pd


AGGREGATIONS = frozenset({"count", "sum", "mean", "median", "min", "max", "std", "var"})
MAX_ROWS = 100_000
MAX_CELLS = 5_000_000
_DURATION = re.compile(r"^(\d+(?:\.\d+)?|\.\d+)(ms|s|min|h|d)$")
_UNITS = {"ms": 1_000_000, "s": 1_000_000_000, "min": 60_000_000_000,
          "h": 3_600_000_000_000, "d": 86_400_000_000_000}


def _fields(value, label, limit=50, required=False):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be comma-separated column names.")
    names = [part.strip() for part in value.split(",") if part.strip()]
    if required and not names: raise ValueError(f"Choose at least one {label.lower()}.")
    if len(names) > limit: raise ValueError(f"Choose at most {limit} {label.lower()}.")
    if len({name.casefold() for name in names}) != len(names):
        raise ValueError(f"{label} must be distinct, including letter case.")
    if any(len(name) > 1000 for name in names):
        raise ValueError(f"{label} names must be at most 1,000 characters.")
    return names


def _integer(value, name, minimum, maximum):
    try: number = float(value)
    except (TypeError, ValueError, OverflowError): number = math.nan
    if not math.isfinite(number) or not number.is_integer() or not minimum <= number <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}.")
    return int(number)


def _duration(value):
    matched = _DURATION.fullmatch(value) if isinstance(value, str) and len(value) <= 48 else None
    if not matched:
        raise ValueError("Time duration must be a positive number followed by ms, s, min, h or d, for example 5min.")
    try:
        with localcontext() as context:
            context.prec = 80  # Preserve every digit of the bounded 48-character decimal, including sub-ns tails.
            nanoseconds = Decimal(matched[1]) * _UNITS[matched[2]]
    except InvalidOperation:
        raise ValueError("The time duration is invalid.") from None
    if not nanoseconds.is_finite() or nanoseconds < 1 or nanoseconds > 365 * _UNITS["d"] or nanoseconds != nanoseconds.to_integral_value():
        raise ValueError("Time duration must be a whole number of nanoseconds, from 1 ns through 365 days.")
    return int(nanoseconds)


def configuration(config):
    """Validate settings before table access; return the normalized execution plan."""
    mode = config.get("mode", "rows")
    if mode not in {"rows", "time", "expanding"}:
        raise ValueError("Choose row-count, elapsed-time or expanding windows.")
    columns = _fields(config.get("columns", ""), "Numeric columns", required=True)
    aggregations = _fields(config.get("aggregations", "mean"), "Aggregations", 8, required=True)
    if set(aggregations) - AGGREGATIONS:
        raise ValueError("Window aggregations are count, sum, mean, median, min, max, std and var.")
    group_by = _fields(config.get("group_by", ""), "Group columns")
    if {column.casefold() for column in columns} & {column.casefold() for column in group_by}:
        raise ValueError("Grouping columns cannot also be numeric aggregation columns.")
    if any(column.casefold() in {"__split", "label_name"} for column in columns):
        raise ValueError("The __split marker and label_name are protected and cannot be summarized as numeric features.")
    prefix = config.get("prefix", "window")
    if not isinstance(prefix, str) or len(prefix) > 60 or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", prefix):
        raise ValueError("The output prefix must be a valid identifier of at most 60 characters.")
    for name, choices, default in (("missing", {"error", "omit"}, "error"), ("respect_split", {"yes", "no"}, "yes")):
        if config.get(name, default) not in choices:
            raise ValueError(f"Invalid {name.replace('_', ' ')} for sliding windows.")
    uses_ddof = bool({"std", "var"}.intersection(aggregations))
    if uses_ddof and config.get("ddof", "0") not in {"0", "1"}:
        raise ValueError("Sliding-window degrees of freedom must be 0 or 1.")
    window = _integer(config.get("window", "3"), "Row window", 1, 10_000) if mode == "rows" else None
    minimum = _integer(config.get("min_periods", "1"), "Minimum periods", 1, window if mode == "rows" else MAX_ROWS)
    step = _integer(config.get("step", "1"), "Row step", 1, 10_000) if mode == "rows" else 1
    duration, duration_ns, timestamp = None, None, None
    if mode == "time":
        duration = config.get("duration", "5min")
        duration_ns = _duration(duration)
        timestamp = config.get("timestamp_column", "timestamp")
        if not isinstance(timestamp, str) or not timestamp.strip() or len(timestamp) > 1000:
            raise ValueError("Choose a timestamp column for elapsed-time windows.")
        if timestamp.casefold() in {column.casefold() for column in columns}:
            raise ValueError("The timestamp column cannot also be summarized as a numeric feature.")
    return {"mode": mode, "columns": columns, "aggregations": aggregations, "group_by": group_by,
            "prefix": prefix, "window": window, "duration": duration, "duration_ns": duration_ns,
            "timestamp_column": timestamp, "min_periods": minimum, "step": step,
            "ddof": int(config.get("ddof", "0")) if uses_ddof else 0, "missing": config.get("missing", "error"),
            "respect_split": config.get("respect_split", "yes") == "yes"}


def _missing(value):
    return value is None or value is pd.NA or value is pd.NaT or isinstance(value, str) and not value.strip() or isinstance(value, (float, np.floating)) and math.isnan(value)


def _group_key(value, name, row_number):
    if value is None or value is pd.NA or value is pd.NaT or isinstance(value, (float, np.floating)) and math.isnan(value):
        return ("missing", None)
    if isinstance(value, (float, np.floating)) and not math.isfinite(value):
        raise ValueError(f"Group column {name!r} contains a non-finite value at input row {row_number}.")
    try: hash(value)
    except (TypeError, ValueError):
        raise ValueError(f"Group column {name!r} contains an unhashable value at input row {row_number}.") from None
    if isinstance(value, (bool, np.bool_)): return ("boolean", bool(value))
    if isinstance(value, (int, float, np.integer, np.floating)): return ("number", value)
    return (type(value).__name__, value)


def _timestamps(rows, name, duration_ns):
    values = [row.get(name) for row in rows]
    for i, value in enumerate(values):
        if _missing(value) or isinstance(value, (bool, int, float, np.number)):
            raise ValueError(f"Timestamp column {name!r} needs date/time objects or ISO date/time text; raw numeric timestamps have ambiguous units. Invalid value at input row {i + 1}.")
    try:
        parsed = pd.DatetimeIndex(pd.to_datetime(values, utc=True, format="mixed", errors="coerce")).as_unit("ns")
    except (ValueError, TypeError, OverflowError):
        raise ValueError(f"Timestamp column {name!r} contains an invalid or out-of-range date/time.") from None
    if parsed.isna().any():
        position = int(np.flatnonzero(parsed.isna())[0]) + 1
        raise ValueError(f"Timestamp column {name!r} contains an invalid date/time at input row {position}.")
    integers = parsed.asi8
    if len(integers) and int(integers.min()) - duration_ns <= np.iinfo(np.int64).min:
        raise ValueError("A timestamp minus the requested duration falls outside the supported nanosecond date range.")
    return parsed


def execute(config, rows, columns, metadata=None):
    """Return copied rows in original order, extended schema and complete metadata."""
    spec = configuration(config)
    metadata = dict(metadata or {})
    if any(not isinstance(column, str) for column in columns):
        raise ValueError("Sliding windows need text column names.")
    required = [*spec["columns"], *spec["group_by"]]
    if spec["mode"] == "time": required.append(spec["timestamp_column"])
    absent = [column for column in dict.fromkeys(required) if column not in columns]
    if absent: raise ValueError("Missing sliding-window input columns: " + ", ".join(absent))
    target = metadata.get("label_column")
    protected = {str(target).casefold(), "label_name"} if target else set()
    if protected.intersection(column.casefold() for column in required):
        raise ValueError("Label columns cannot be read, grouped or summarized as sliding-window features; this would leak target information.")
    generated = [f"{spec['prefix']}__{column}__{aggregation}" for column in spec["columns"] for aggregation in spec["aggregations"]]
    input_names = {column.casefold() for column in columns}
    if len({column.casefold() for column in generated}) != len(generated) or input_names.intersection(column.casefold() for column in generated):
        raise ValueError("A sliding-window output column already exists (case-insensitive comparison). Change the prefix or selected columns; outputs cannot overwrite existing fields.")
    count = len(rows)
    if count > MAX_ROWS or count * (len(columns) + len(generated)) > MAX_CELLS:
        raise ValueError("Sliding windows support up to 100,000 rows and five million total input/output cells.")
    values = np.empty((count, len(spec["columns"])), dtype=float)
    omitted = [0] * len(spec["columns"])
    for row_i, row in enumerate(rows):
        for col_i, column in enumerate(spec["columns"]):
            value = row.get(column)
            if _missing(value):
                if spec["missing"] == "error":
                    raise ValueError(f"Numeric column {column!r} has a missing value at input row {row_i + 1}. Fill it or explicitly choose Omit missing values.")
                values[row_i, col_i] = np.nan
                omitted[col_i] += 1
                continue
            if isinstance(value, (bool, np.bool_)):
                raise ValueError(f"Numeric column {column!r} has a boolean at input row {row_i + 1}; explicit numeric measurements are required.")
            try: number = float(value)
            except (TypeError, ValueError, OverflowError):
                raise ValueError(f"Numeric column {column!r} has a non-numeric value at input row {row_i + 1}.") from None
            if not math.isfinite(number):
                raise ValueError(f"Numeric column {column!r} has a non-finite value at input row {row_i + 1}.")
            values[row_i, col_i] = number
    partition_columns = [*spec["group_by"]]
    split_partitioned = spec["respect_split"] and "__split" in columns
    if split_partitioned and "__split" not in partition_columns: partition_columns.append("__split")
    groups = {}
    for i, row in enumerate(rows):
        key = tuple(_group_key(row.get(column), column, i + 1) for column in partition_columns)
        groups.setdefault(key, []).append(i)
    times = _timestamps(rows, spec["timestamp_column"], spec["duration_ns"]) if spec["mode"] == "time" else None
    output_rows = [{**row, **dict.fromkeys(generated)} for row in rows]
    warmup = np.zeros(count, dtype=bool)
    skipped = np.zeros(count, dtype=bool)
    for positions in groups.values():
        if times is not None: positions = sorted(positions, key=lambda i: int(times.asi8[i]))
        positions = np.asarray(positions, dtype=int)
        eligible = np.arange(len(positions)) % spec["step"] == 0
        skipped[positions[~eligible]] = True
        for col_i, column in enumerate(spec["columns"]):
            data = pd.Series(values[positions, col_i], index=times.take(positions) if times is not None else None, dtype=float)
            if spec["mode"] == "time":
                window = data.rolling(pd.Timedelta(spec["duration_ns"], unit="ns"), min_periods=1, closed="right")
            elif spec["mode"] == "expanding": window = data.expanding(min_periods=1)
            else: window = data.rolling(spec["window"], min_periods=1)
            valid = window.count().fillna(0).to_numpy()
            for aggregation in spec["aggregations"]:
                enough = valid >= spec["min_periods"]
                if aggregation in {"std", "var"}: enough &= valid > spec["ddof"]
                with np.errstate(all="ignore"):
                    result = valid if aggregation == "count" else getattr(window, aggregation)(ddof=spec["ddof"]).to_numpy() if aggregation in {"std", "var"} else getattr(window, aggregation)().to_numpy()
                invalid = eligible & enough & ~np.isfinite(result)
                if invalid.any():
                    position = int(positions[np.flatnonzero(invalid)[0]]) + 1
                    raise ValueError(f"Sliding {aggregation} for {column!r} is non-finite at input row {position}; the numeric calculation overflowed or is unstable. Reduce numeric magnitudes before windowing.")
                warmup[positions[eligible & ~enough]] = True
                name = f"{spec['prefix']}__{column}__{aggregation}"
                for local in np.flatnonzero(eligible & enough):
                    output_rows[int(positions[local])][name] = int(result[local]) if aggregation == "count" else float(result[local])
    notes = ["Original input rows, fields and order are preserved.",
             "Minimum periods counts valid numeric observations separately for each selected column; missing-value omission never drops a row.",
             f"Standard deviation and variance use ddof={spec['ddof']} ({'population' if spec['ddof'] == 0 else 'sample'}); insufficient degrees of freedom produce null."]
    if spec["mode"] == "time":
        notes.extend(["Timestamps are normalized to UTC; date/time text without an offset is interpreted as UTC.",
                      "Each group is sorted stably by timestamp for calculation, then original row order is restored.",
                      "Each elapsed-time interval is (timestamp-duration, timestamp], excluding its exact left boundary. Equal-time rows include only earlier rows in stable input order and the current row."])
    else: notes.append("Each group uses its existing row order; rows are never implicitly sorted.")
    if spec["mode"] == "rows" and spec["step"] > 1:
        notes.append(f"Step {spec['step']} calculates at zero-based group positions 0, {spec['step']}, …; skipped rows remain in the output with null generated fields.")
    if split_partitioned: notes.append("Windows are partitioned by each existing __split value as well as explicit grouping columns; no window mixes split partitions.")
    elif not spec["respect_split"]: notes.append("Split partitioning was explicitly disabled; review cross-partition leakage before using these features for modelling.")
    if any(omitted): notes.append(f"Missing numeric values were explicitly omitted per column; counts by selected column: {dict(zip(spec['columns'], omitted))}.")
    details = {"kind": "window", "mode": spec["mode"], "columns": spec["columns"], "aggregations": spec["aggregations"],
               "group_by": spec["group_by"], "min_periods": spec["min_periods"], "step": spec["step"], "ddof": spec["ddof"],
               "respect_split": spec["respect_split"], "split_partitioned": split_partitioned, "input_rows": count, "output_rows": count,
               "generated_columns": generated, "warmup_rows": int(warmup.sum()), "skipped_rows": int(skipped.sum()), "notes": notes}
    if spec["mode"] == "rows": details["window"] = spec["window"]
    if spec["mode"] == "time": details.update(duration=spec["duration"], timestamp_column=spec["timestamp_column"])
    metadata["table_transform"] = details
    return output_rows, [*columns, *generated], metadata
