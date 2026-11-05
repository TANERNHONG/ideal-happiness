"""A small real-number formula language; no Python evaluation or arbitrary calls.

Every expression is interpreted from a bounded AST. Invalid intermediates travel
with their values so a later reducer or x**0 cannot conceal missing/domain errors.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re

import numpy as np
import pandas as pd


CATALOG = json.loads((Path(__file__).resolve().parents[1] / "shared" / "math-functions.json").read_text(encoding="utf-8"))
CONSTANTS = {entry["id"]: float(entry["value"]) for entry in CATALOG["constants"]}
REDUCERS = {"sum": np.sum, "mean": np.mean, "median": np.median, "min": np.min, "max": np.max,
            "product": np.prod, "std": np.std, "variance": np.var}
UNARY = {"sqrt": np.sqrt, "cbrt": np.cbrt, "reciprocal": np.reciprocal, "exp": np.exp, "expm1": np.expm1,
         "ln": np.log, "log": np.log, "log10": np.log10, "log2": np.log2, "log1p": np.log1p,
         "sin": np.sin, "cos": np.cos, "tan": np.tan, "asin": np.arcsin, "acos": np.arccos, "atan": np.arctan,
         "sinh": np.sinh, "cosh": np.cosh, "tanh": np.tanh, "asinh": np.arcsinh, "acosh": np.arccosh, "atanh": np.arctanh,
         "radians": np.radians, "degrees": np.degrees, "abs": np.abs, "sign": np.sign, "floor": np.floor, "ceil": np.ceil, "trunc": np.trunc}
BINARY = {"add": np.add, "subtract": np.subtract, "multiply": np.multiply, "divide": np.divide,
          "power": np.power, "minimum": np.minimum, "maximum": np.maximum, "hypot": np.hypot, "atan2": np.arctan2}
OPERATORS = {ast.Add: np.add, ast.Sub: np.subtract, ast.Mult: np.multiply, ast.Div: np.divide,
             ast.FloorDiv: np.floor_divide, ast.Mod: np.remainder, ast.Pow: np.power}
ORDERED = {"lag", "diff", "cumsum", "cumprod"}
FUNCTIONS = {entry["id"] for entry in CATALOG["functions"]}


def catalog():
    """Return portable picker metadata without exposing the parsed expression AST."""
    return json.loads(json.dumps(CATALOG))


def _integer(value, label, minimum, maximum):
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"{label} must be an integer between {minimum} and {maximum}.") from None
    if not math.isfinite(number) or not number.is_integer() or not minimum <= number <= maximum:
        raise ValueError(f"{label} must be an integer between {minimum} and {maximum}.")
    return int(number)


def configuration(config):
    """Validate settings and syntax without reading tables or evaluating code."""
    expression = config.get("expression", "")
    if not isinstance(expression, str) or not expression.strip() or len(expression) > 2000:
        raise ValueError("Enter a mathematical expression of at most 2,000 characters.")
    scope = config.get("scope", "row")
    if scope not in {"row", "column", "rolling"}:
        raise ValueError("Choose row, column or rolling scope.")
    if config.get("invalid", "error") not in {"error", "null"}:
        raise ValueError("Choose Error or Null for invalid mathematical values.")
    if config.get("overwrite", "no") not in {"no", "yes"}:
        raise ValueError("Choose whether an existing output column may be overwritten.")
    output = config.get("output_column", "result")
    if not isinstance(output, str) or len(output) > 120 or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", output):
        raise ValueError("The output column must be a valid identifier of at most 120 characters.")
    if output == "__split":
        raise ValueError("The split marker __split is protected and cannot be a mathematical output.")
    window, min_periods = 3, 1
    if scope == "rolling":
        window = _integer(config.get("window", "3"), "Rolling window", 1, 10_000)
        min_periods = _integer(config.get("min_periods", "1"), "Minimum periods", 1, window)
    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise ValueError("The mathematical expression has invalid syntax.") from None
    if sum(1 for _ in ast.walk(tree)) > 200:
        raise ValueError("The mathematical expression is limited to 200 syntax nodes.")
    references = []

    def check(node, depth=0):
        if depth > 30:
            raise ValueError("The mathematical expression is limited to 30 nested levels.")
        if isinstance(node, ast.Expression): return check(node.body, depth + 1)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
                raise ValueError('Only real numeric constants and col("column name") strings are supported.')
            try: finite = math.isfinite(float(node.value))
            except (ValueError, OverflowError): finite = False
            if not finite: raise ValueError("Mathematical constants must be finite real numbers.")
            return
        if isinstance(node, ast.Name):
            if node.id.startswith("__"):
                raise ValueError('Reserved names are not allowed; use col("column name") for ordinary data columns.')
            if node.id not in CONSTANTS: references.append(node.id)
            return
        if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:
            check(node.left, depth + 1)
            check(node.right, depth + 1)
            return
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            return check(node.operand, depth + 1)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in FUNCTIONS and not node.keywords:
            name, count = node.func.id, len(node.args)
            if name == "col":
                if count != 1 or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str) or not node.args[0].value.strip() or len(node.args[0].value) > 1000:
                    raise ValueError('col requires one literal column name, for example col("value").')
                references.append(node.args[0].value)
                return
            minimum, maximum = (1, 20) if name in REDUCERS else (1, 1) if name in UNARY or name in {"cumsum", "cumprod"} else (1, 2) if name in {"round", "lag", "diff"} else (3, 3) if name == "clip" else (2, 2)
            if not minimum <= count <= maximum:
                raise ValueError(f"{name} expects {minimum}" + (f"–{maximum}" if maximum != minimum else "") + " arguments.")
            if scope == "rolling" and name in REDUCERS and count != 1:
                raise ValueError(f"Rolling {name} needs one expression; combine columns first, for example {name}(x + y).")
            if scope == "column" and name in ORDERED:
                raise ValueError(f"{name} uses row order and is available in row or rolling scope.")
            for arg in node.args: check(arg, depth + 1)
            return
        raise ValueError("Use numeric arithmetic, column names and listed mathematical functions only. Attributes, indexing, comparisons, containers and arbitrary calls are not supported.")

    check(tree)
    references = list(dict.fromkeys(references))
    if "__split" in references:
        raise ValueError("The split marker __split cannot be consumed as a mathematical feature.")
    return {"expression": expression, "tree": tree, "scope": scope, "output_column": output, "window": window,
            "min_periods": min_periods, "invalid": config.get("invalid", "error"), "overwrite": config.get("overwrite", "no"), "references": references}


@dataclass
class _Value:
    data: np.ndarray
    gaps: np.ndarray
    bad: np.ndarray


class _Interpreter:
    def __init__(self, spec, rows):
        self.spec, self.rows, self.cache = spec, rows, {}
        self.size = len(rows)

    def value(self, data, gaps=False, bad=False, label="expression"):
        data, gaps, bad = np.broadcast_arrays(np.asarray(data, dtype=float), np.asarray(gaps, dtype=bool), np.asarray(bad, dtype=bool))
        bad = bad | (~np.isfinite(data) & ~gaps)
        gaps = gaps & ~bad
        if self.spec["invalid"] == "error" and np.any(bad):
            where = f" at input row {int(np.flatnonzero(bad)[0]) + 1}" if bad.ndim else " in a scalar calculation"
            raise ValueError(f"Invalid mathematical value in {label}{where}: missing/non-numeric input, real-domain violation, division by zero or overflow. Correct the input/expression or explicitly choose Null for invalid values.")
        return _Value(np.where(bad | gaps, np.nan, data), gaps, bad)

    def column(self, name):
        if name not in self.cache:
            data = []
            for row in self.rows:
                value = row.get(name)
                if value is None or isinstance(value, (bool, np.bool_)) or isinstance(value, str) and not value.strip():
                    data.append(np.nan)
                else:
                    try: data.append(float(value))
                    except (TypeError, ValueError, OverflowError): data.append(np.nan)
            self.cache[name] = self.value(data, label=f"column {name!r}")
        return self.cache[name]

    @staticmethod
    def flags(args):
        if not args: return False, False
        gaps = np.broadcast_arrays(*(arg.gaps for arg in args))
        bad = np.broadcast_arrays(*(arg.bad for arg in args))
        return np.logical_or.reduce(gaps), np.logical_or.reduce(bad)

    def evaluate(self, node):
        if isinstance(node, ast.Expression): return self.evaluate(node.body)
        if isinstance(node, ast.Constant): return self.value(float(node.value))
        if isinstance(node, ast.Name): return self.value(CONSTANTS[node.id]) if node.id in CONSTANTS else self.column(node.id)
        if isinstance(node, ast.UnaryOp):
            arg = self.evaluate(node.operand)
            return self.value(-arg.data if isinstance(node.op, ast.USub) else arg.data, arg.gaps, arg.bad, "unary arithmetic")
        if isinstance(node, ast.BinOp):
            left, right = self.evaluate(node.left), self.evaluate(node.right)
            gaps, bad = self.flags([left, right])
            with np.errstate(all="ignore"):
                result = OPERATORS[type(node.op)](left.data, right.data)
            return self.value(result, gaps, bad, type(node.op).__name__)
        name = node.func.id
        if name == "col": return self.column(node.args[0].value)
        args = [self.evaluate(arg) for arg in node.args]
        if name in REDUCERS: return self.reduce(name, args)
        if name in ORDERED: return self.ordered(name, args)
        gaps, bad = self.flags(args)
        data = [arg.data for arg in args]
        with np.errstate(all="ignore"):
            if name in UNARY:
                result = UNARY[name](*data)
                if name == "tan": result = np.where(np.abs(np.cos(data[0])) < 1e-15, np.nan, result)
            elif name in BINARY:
                result = BINARY[name](*data)
                if name == "atan2": result = np.where((data[0] == 0) & (data[1] == 0), np.nan, result)
            elif name == "root":
                radicand, degree = np.broadcast_arrays(*data)
                allowed = (degree != 0) & (np.abs(degree) <= 10_000) & ((radicand >= 0) | ((degree == np.rint(degree)) & (np.remainder(np.abs(degree), 2) == 1)))
                result = np.where(allowed, np.sign(radicand) * np.power(np.abs(radicand), np.divide(1., degree)), np.nan)
            elif name == "log_base":
                result = np.where((data[0] > 0) & (data[1] > 0) & (data[1] != 1), np.log(data[0]) / np.log(data[1]), np.nan)
            elif name == "clip":
                result = np.where(data[1] <= data[2], np.clip(data[0], data[1], data[2]), np.nan)
            elif name == "round":
                digits = self.scalar_integer(args[1], "Round digits", -12, 12) if len(args) == 2 else 0
                result = np.round(data[0], decimals=digits)
            else: raise ValueError("Unsupported mathematical function.")
        return self.value(result, gaps, bad, name)

    def scalar_integer(self, value, label, minimum, maximum):
        if value.data.ndim or np.any(value.bad) or np.any(value.gaps):
            raise ValueError(f"{label} must be one constant integer, not a data column.")
        return _integer(float(value.data), label, minimum, maximum)

    def vector(self, value):
        return _Value(*(np.full(self.size, part.item(), dtype=part.dtype) if part.ndim == 0 else part for part in (value.data, value.gaps, value.bad)))

    def reduce(self, name, args):
        scope = self.spec["scope"]
        if scope == "column":
            data = np.concatenate([np.ravel(arg.data) for arg in args])
            if not len(data): raise ValueError("A column reduction needs at least one input value.")
            gaps = any(np.any(arg.gaps) for arg in args)
            bad = any(np.any(arg.bad) for arg in args)
            with np.errstate(all="ignore"): result = REDUCERS[name](data)
            return self.value(result, gaps, bad, name)
        if scope == "row":
            data = np.stack(np.broadcast_arrays(*(arg.data for arg in args)))
            gaps, bad = self.flags(args)
            with np.errstate(all="ignore"): result = REDUCERS[name](data, axis=0)
            return self.value(result, gaps, bad, name)
        arg = self.vector(args[0])
        window, minimum = self.spec["window"], self.spec["min_periods"]
        series = pd.Series(arg.data, dtype=float)
        rolling = series.rolling(window, min_periods=minimum)
        with np.errstate(all="ignore"):
            if name in {"std", "variance"}: result = (rolling.std(ddof=0) if name == "std" else rolling.var(ddof=0)).to_numpy()
            elif name == "product": result = rolling.apply(np.prod, raw=True).to_numpy()
            else: result = getattr(rolling, name)().to_numpy()
        bad = pd.Series(arg.bad).rolling(window, min_periods=1).max().fillna(0).to_numpy(dtype=bool)
        gaps = ~np.isfinite(result) & ~bad
        # A populated window with no intentional gaps must not conceal overflow as a warm-up.
        count = pd.Series(~arg.gaps).rolling(window, min_periods=1).sum().to_numpy()
        gaps &= count < minimum
        return self.value(result, gaps, bad, f"rolling {name}")

    def ordered(self, name, args):
        arg = self.vector(args[0])
        if name in {"lag", "diff"}:
            periods = self.scalar_integer(args[1], "Periods", 1, 10_000) if len(args) == 2 else 1
            data = np.full(self.size, np.nan)
            gaps, bad = np.ones(self.size, dtype=bool), np.zeros(self.size, dtype=bool)
            if periods < self.size:
                data[periods:] = arg.data[:-periods]
                gaps[periods:], bad[periods:] = arg.gaps[:-periods], arg.bad[:-periods]
            if name == "diff":
                with np.errstate(all="ignore"): data = arg.data - data
                gaps, bad = gaps | arg.gaps, bad | arg.bad
        else:
            with np.errstate(all="ignore"): data = np.cumsum(arg.data) if name == "cumsum" else np.cumprod(arg.data)
            gaps, bad = np.maximum.accumulate(arg.gaps), np.maximum.accumulate(arg.bad)
        return self.value(data, gaps, bad, name)


def execute(config, rows, columns, metadata=None):
    """Return copied output rows, their schema and complete portable metadata."""
    spec = configuration(config)
    metadata = dict(metadata or {})
    if len(rows) > 100_000 or len(rows) * len(spec["references"]) > 5_000_000:
        raise ValueError("Maths supports up to 100,000 rows and five million referenced numeric cells.")
    missing = [name for name in spec["references"] if name not in columns]
    if missing: raise ValueError("Missing mathematical input columns: " + ", ".join(missing))
    protected = {"__split", metadata.get("label_column", "")}
    if metadata.get("label_column"): protected.add("label_name")
    if protected.intersection(spec["references"]):
        raise ValueError("Labels and split markers cannot be consumed as mathematical features; this would leak target information.")
    output = spec["output_column"]
    if output in protected:
        raise ValueError("Labels and split markers are protected and cannot be overwritten by mathematics.")
    if output in columns and spec["overwrite"] != "yes":
        raise ValueError(f"Output column {output!r} already exists. Choose another name or explicitly enable overwriting.")
    if spec["scope"] == "rolling" and len(rows) * spec["window"] > 5_000_000:
        raise ValueError("Reduce the rolling window or row count to at most five million row-window cells.")
    interpreter = _Interpreter(spec, rows)
    result = interpreter.evaluate(spec["tree"])
    if spec["scope"] == "column":
        if result.data.ndim != 0:
            raise ValueError("Column scope must reduce to one scalar value; wrap columns in a reducer such as mean(value).")
        values = [None if bool(result.bad) or bool(result.gaps) else float(result.data)]
        output_rows, output_columns = [{output: values[0]}], [output]
        output_meta = {"truncated": bool(metadata.get("truncated"))}
        invalid_rows, warmup_rows = int(bool(result.bad)), int(bool(result.gaps))
    else:
        result = interpreter.vector(result)
        if result.data.shape != (len(rows),): raise ValueError("A row formula must produce exactly one value per input row.")
        values = [None if bad or gap else float(value) for value, bad, gap in zip(result.data, result.bad, result.gaps)]
        output_rows = [{**row, output: value} for row, value in zip(rows, values)]
        output_columns = [*columns] if output in columns else [*columns, output]
        output_meta = metadata
        invalid_rows, warmup_rows = int(np.count_nonzero(result.bad)), int(np.count_nonzero(result.gaps))
    summary = {"expression": spec["expression"], "scope": spec["scope"], "output_column": output,
               "input_rows": len(rows), "rows": len(output_rows), "used_columns": spec["references"],
               "invalid_rows": invalid_rows, "null_rows": sum(value is None for value in values), "warmup_rows": warmup_rows,
               "invalid": spec["invalid"], "std_ddof": 0}
    if spec["scope"] == "rolling": summary.update(window=spec["window"], min_periods=spec["min_periods"], order="existing input row order; trailing window includes current row")
    output_meta["math"] = summary
    return output_rows, output_columns, output_meta
