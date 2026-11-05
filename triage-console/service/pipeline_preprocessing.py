"""Training-only table scaling and categorical encoding for Pipeline Studio."""
from __future__ import annotations

import json
import math
from collections import Counter

import numpy as np
import pandas as pd


SCALE_OPERATIONS = frozenset({"minmax_scale", "standard_scale", "robust_scale", "maxabs_scale", "l1_normalize", "l2_normalize"})
ENCODE_OPERATIONS = frozenset({"one_hot", "label_encode", "ordinal_encode", "frequency_encode"})
MAX_CATEGORIES = 500
MAX_CELLS = 5_000_000


def _columns(text):
    return [column.strip() for column in str(text or "").split(",") if column.strip()]


def _missing(value):
    return value is None or value is pd.NA or value is pd.NaT or isinstance(value, str) and not value.strip() or isinstance(value, (float, np.floating)) and math.isnan(value)


def _category(value):
    if _missing(value):
        return (True, "")
    if isinstance(value, (dict, list, tuple, set)) or isinstance(value, (float, np.floating)) and not math.isfinite(value):
        raise ValueError("Categorical encoding needs finite scalar values; objects and arrays are not categories.")
    return (False, str(value))


def _orders(config):
    try:
        order = json.loads(config.get("category_order", "{}"))
    except (TypeError, ValueError):
        raise ValueError("Category order must be a JSON object mapping column names to ordered category arrays.") from None
    if not isinstance(order, dict) or len(order) > 500:
        raise ValueError("Category order must map column names to ordered category arrays.")
    result = {}
    for column, values in order.items():
        if not isinstance(column, str) or not column.strip() or not isinstance(values, list) or not values or len(values) > MAX_CATEGORIES:
            raise ValueError("Each ordinal column needs an ordered array of 1–500 distinct categories.")
        keys = [_category(value) for value in values]
        if len(set(keys)) != len(keys):
            raise ValueError(f"Ordinal category order for {column!r} contains duplicate categories.")
        result[column] = keys
    return result


def configuration(kind, config):
    """Validate static settings before a run creates an artifact folder."""
    default = "minmax_scale" if kind == "scale" else "one_hot"
    operation = config.get("operation", default)
    allowed = SCALE_OPERATIONS if kind == "scale" else ENCODE_OPERATIONS if kind == "encode" else SCALE_OPERATIONS | ENCODE_OPERATIONS
    if operation not in allowed:
        raise ValueError("Choose a supported normalization operation." if kind == "scale" else "Choose a supported categorical encoding operation.")
    columns = _columns(config.get("columns"))
    if len(columns) != len(set(columns)):
        raise ValueError("Select each preprocessing column only once.")
    if "__split" in columns:
        raise ValueError("The __split marker cannot be normalized or encoded.")
    label = config.get("label_column", "")
    if label and label in columns:
        raise ValueError("Preprocessing cannot fit or transform the target label column.")
    if operation == "minmax_scale":
        try:
            lower, upper = float(config.get("range_min", "0")), float(config.get("range_max", "1"))
        except (TypeError, ValueError):
            raise ValueError("Min–max range limits must be finite numbers with minimum below maximum.") from None
        if not math.isfinite(lower) or not math.isfinite(upper) or lower >= upper or not math.isfinite(upper - lower):
            raise ValueError("Min–max range limits must be finite numbers with minimum below maximum.")
        if config.get("clip", "no") not in {"yes", "no"}:
            raise ValueError("Choose whether to clip min–max values to the fitted range.")
    if operation in ENCODE_OPERATIONS:
        if config.get("unknown_policy", "use_unknown") not in {"use_unknown", "error"}:
            raise ValueError("Choose a supported unknown-category policy.")
        if config.get("missing_policy", "error") not in {"error", "as_category"}:
            raise ValueError("Choose whether missing categories are rejected or represented separately.")
        if operation == "ordinal_encode":
            orders = _orders(config)
            if not orders or columns and any(column not in orders for column in columns):
                raise ValueError("Provide an explicit ordered category array for every ordinal column.")
    return operation


def _training(frame):
    if "__split" not in frame:
        mask = np.arange(len(frame)) < max(1, int(len(frame) * .7))
        frame["__split"] = np.where(mask, "train", "test")
    elif not frame["__split"].isin(["train", "validation", "test"]).all():
        raise ValueError("Split markers must be train, validation or test before fitting preprocessing.")
    mask = frame["__split"].eq("train").to_numpy()
    if not mask.any():
        raise ValueError("No training rows. Check the chronological split.")
    return mask


def _numeric(frame, columns):
    for column in columns:
        if any(isinstance(value, (bool, np.bool_)) for value in frame[column]):
            raise ValueError(f"Numeric normalization rejects boolean values in {column!r}.")
    values = frame[columns].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=float)
    if not np.isfinite(values).all():
        raise ValueError("Impute missing values and remove non-numeric or infinite values before normalization.")
    return values


def transform(frame, config, operation, label=""):
    """Return a new frame and portable fitted parameters; never mutate an input table."""
    frame = frame.copy(deep=True)
    columns = _columns(config.get("columns"))
    protected = {"__split", label, config.get("label_column", "")}
    if any(column in protected for column in columns):
        raise ValueError("Preprocessing cannot fit or transform the target label column or __split marker.")
    missing = [column for column in columns if column not in frame]
    if missing:
        raise ValueError("Missing columns: " + ", ".join(missing))
    if not columns:
        columns = [column for column in frame if column not in protected and
                   (operation in ENCODE_OPERATIONS or pd.to_numeric(frame[column], errors="coerce").notna().any())]
    if not columns:
        raise ValueError("Choose columns to preprocess.")
    if len(frame) * len(frame.columns) > MAX_CELLS:
        raise ValueError("Reduce the output to at most five million table cells.")
    if operation in {"l1_normalize", "l2_normalize"}:
        values = _numeric(frame, columns)
        maximum = np.max(np.abs(values), axis=1) if len(frame) else np.zeros(0)
        scaled = values / np.where(maximum == 0, 1, maximum)[:, None]
        norm = np.sum(np.abs(scaled), axis=1) if operation == "l1_normalize" else np.sqrt(np.sum(scaled * scaled, axis=1))
        frame[columns] = scaled / np.where(norm == 0, 1, norm)[:, None]
        detail = {"operation": operation, "columns": columns, "training_rows": 0, "parameters": {"norm": "l1" if operation == "l1_normalize" else "l2"},
                  "zero_rows": int(np.sum(maximum == 0)), "notes": "Each row is normalized independently across the selected columns; zero rows remain zero. No statistics are fitted and no split is added."}
        return frame, {"preprocessing": operation, "fit_scope": "each row independently; no fitting", "scaling": detail}
    train = _training(frame)
    if len(frame) * len(frame.columns) > MAX_CELLS:
        raise ValueError("Reduce the output to at most five million table cells.")
    if operation in SCALE_OPERATIONS:
        from sklearn.preprocessing import MaxAbsScaler, MinMaxScaler, RobustScaler, StandardScaler
        values = _numeric(frame, columns)
        if operation == "minmax_scale":
            lower, upper = float(config.get("range_min", "0")), float(config.get("range_max", "1"))
            scaler = MinMaxScaler(feature_range=(lower, upper), clip=config.get("clip", "no") == "yes")
        else:
            scaler = {"standard_scale": StandardScaler, "robust_scale": RobustScaler, "maxabs_scale": MaxAbsScaler}[operation]()
        scaler.fit(values[train])
        transformed = scaler.transform(values)
        parameters = {}
        for name in ("mean_", "scale_", "var_", "center_", "data_min_", "data_max_", "data_range_", "min_", "max_abs_"):
            if hasattr(scaler, name):
                parameter = np.asarray(getattr(scaler, name), dtype=float)
                if not np.isfinite(parameter).all():
                    raise ValueError("The fitted normalization parameters are non-finite; reduce the magnitude of the input values.")
                parameters[name.removesuffix("_")] = parameter.tolist()
        if not np.isfinite(transformed).all():
            raise ValueError("Normalization produced non-finite values; review the input magnitudes and range.")
        frame[columns] = transformed
        constants = [column for column, constant in zip(columns, np.all(values[train] == values[train][0], axis=0)) if constant]
        detail = {"operation": operation, "columns": columns, "training_rows": int(train.sum()), "parameters": parameters,
                  "constant_columns": constants, "notes": "Fitted only on training rows. Constant training columns use the scaler's unit-scale fallback; held-out values can still differ."}
        if operation == "minmax_scale":
            detail.update(feature_range=[lower, upper], clip=config.get("clip", "no") == "yes")
            detail["notes"] += " Held-out values may fall outside the configured range when clipping is off."
        return frame, {"preprocessing": operation, "fit_scope": "training rows only", "scaling": detail}
    return _encode(frame, columns, train, config, operation)


def _encode(frame, columns, train, config, operation):
    unknown_policy, missing_policy = config.get("unknown_policy", "use_unknown"), config.get("missing_policy", "error")
    orders = _orders(config) if operation == "ordinal_encode" else {}
    keys, categories, mappings, unknown_counts = {}, {}, {}, {}
    generated, generated_by_column = [], {}
    for column in columns:
        keys[column] = [_category(value) for value in frame[column]]
        if missing_policy == "error" and any(key[0] for key in keys[column]):
            raise ValueError(f"Column {column!r} has missing categories; choose As category to represent missing values explicitly.")
        fitted = sorted({key for key, is_train in zip(keys[column], train) if is_train})
        if len(fitted) > MAX_CATEGORIES:
            raise ValueError(f"Column {column!r} has more than 500 training categories; use hashing or fewer categories.")
        categories[column] = fitted
        if operation == "ordinal_encode":
            if column not in orders or any(key not in orders[column] for key in fitted):
                raise ValueError(f"The explicit category order for {column!r} must cover every training category.")
            mapping = {key: orders[column].index(key) for key in fitted}
        else:
            mapping = {key: i for i, key in enumerate(fitted)}
        unknown_counts[column] = sum(key not in mapping for key in keys[column])
        if unknown_policy == "error" and unknown_counts[column]:
            raise ValueError(f"Column {column!r} contains categories not observed during training.")
        mappings[column] = mapping
        if operation == "one_hot":
            # Escape the reserved missing token and percent characters without changing existing simple names.
            names = [f"{column}__" + ("~missing" if key[0] else key[1].replace("%", "%25").replace("~", "%7E")) for key in fitted]
            generated.extend(names)
            generated_by_column[column] = names
    if operation == "one_hot":
        retained = [column for column in frame if column not in columns]
        if len(generated) != len(set(generated)) or set(generated).intersection(retained):
            raise ValueError("Generated encoding column names collide with another output column. Rename input columns or categories first.")
        if len(frame) * (len(retained) + len(generated)) > MAX_CELLS:
            raise ValueError("Reduce categories or rows to keep the encoded output within five million table cells.")
    detail = {"operation": operation, "columns": columns, "training_rows": int(train.sum()), "unknown_policy": unknown_policy,
              "missing_policy": missing_policy, "unknown_counts": unknown_counts, "mappings": {},
              "notes": "Mappings use training-observed categories only. Declared ordinal categories absent from training remain unknown. Missing values use a separate category that cannot collide with literal values."}
    generated_values = {}
    for column in columns:
        fitted, mapping = categories[column], mappings[column]
        total = int(train.sum())
        counts = Counter(value for value, is_train in zip(keys[column], train) if is_train)
        frequencies = {key: counts[key] / total for key in fitted}
        entries = []
        for key in fitted:
            entry = {"category": None if key[0] else key[1], "is_missing": key[0], "code": mapping[key], "frequency": frequencies[key]}
            if operation == "one_hot":
                entry["output_column"] = generated_by_column[column][mapping[key]]
            entries.append(entry)
        detail["mappings"][column] = entries
        if operation == "one_hot":
            for key, name in zip(fitted, generated_by_column[column]):
                generated_values[name] = np.fromiter((int(value == key) for value in keys[column]), dtype=np.int64, count=len(frame))
        elif operation == "frequency_encode":
            frame[column] = [frequencies.get(value, 0.0) for value in keys[column]]
        else:
            frame[column] = [mapping.get(value, -1) for value in keys[column]]
    if operation == "one_hot":
        frame = pd.concat([frame.drop(columns=columns), pd.DataFrame(generated_values, index=frame.index)], axis=1)
    return frame, {"preprocessing": operation, "fit_scope": "training rows only", "encoding": detail}
