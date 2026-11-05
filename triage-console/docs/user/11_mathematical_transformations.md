# Maths, normalization and encoding

Pipeline Studio provides **Maths formula**, **Normalize & standardize** and **Encode categories** blocks in the
transformation library. The maths library has 55 entries and three constants. These blocks operate on a connected
table. Use a Filter block beforehand when only selected rows should be included.

## Apply a mathematical function

Choose **Maths formula**, connect its input, then enter a formula and the output column's name. The function
library groups operations by purpose and provides examples. A column reference is written as `col("name")`;
simple column names can also be used directly. Use `col("name")` for names containing spaces or colliding with
function or constant names.

| Family | Examples |
|---|---|
| Arithmetic | Addition, subtraction, multiplication, division, remainder and floor division |
| Powers and roots | `power`, `root`, `sqrt`, `cbrt`, `reciprocal`, `exp`, `expm1` |
| Logarithms | Natural log, base-10 log, base-2 log, `log1p` and a chosen logarithm base |
| Angles | Sine, cosine, tangent, their inverses, `atan2`, degree/radian conversion |
| Hyperbolic | Hyperbolic sine, cosine, tangent and their inverses |
| Values and rounding | Absolute value, sign, floor, ceiling, truncation, rounding, clipping, minimum and maximum |
| Summaries | Sum, product, mean, median, minimum, maximum, population standard deviation and variance |
| Across rows | Trailing-window summaries, lag, differences and cumulative operations |

The constants `pi`, `e` and `tau` are available. Trigonometric inputs use radians: for degrees, use a formula such
as `sin(radians(col("angle_degrees")))`. Square roots and logarithms operate on real values: a negative square
root or a nonpositive logarithm is an invalid calculation. Odd integer roots can represent negative values.

## Choose which rows a formula uses

| Scope | Meaning | Example |
|---|---|---|
| Each row | Combine columns within each row and append the result. | `col("price") * col("quantity")` |
| Whole column | Reduce the supplied rows to one output row. | `sum(col("amount"))` |
| Rolling window | Use the current row and earlier rows in a trailing window. | `mean(col("reading"))` with a window of 3 |

In row scope, `mean(col("a"), col("b"))` computes a mean across two columns of the same row. In whole-column
scope, it summarizes the selected values across rows. In rolling scope, a summary takes one expression, such as
`mean(col("a") + col("b"))`, and summarizes that expression over the trailing window.

Rolling calculations use the input's current order. Sort or prepare the input beforehand when row order represents
time. Set the window and minimum observations explicitly. Population standard deviation and variance use a divisor
of N. A whole-column formula must produce one scalar value; a formula that still produces one value per input row
belongs in row scope.

Initial rolling windows with too few observations, and the initial rows before a lag is available, return `null`.
These expected gaps are distinguished from invalid input and mathematical errors. Lag and difference periods are
positive integers; cumulative operations follow the input row order.

By default, invalid numeric input, division by zero, domain errors and overflow stop execution with an explanation.
The alternative policy writes `null` for invalid results and reports their count. It does not replace an invalid
value with zero. New output names avoid changing original data; overwriting an existing column requires choosing
the overwrite option. Label and split-marker protections still apply.

## Normalize and standardize

Select the numeric columns to transform. The block offers:

| Method | Transformation |
|---|---|
| Min–max | Maps the training minimum and maximum to the selected output range, normally 0 to 1. |
| Standardization | Subtracts the training mean and divides by its population standard deviation. |
| Robust scaling | Uses the training median and interquartile range. |
| Maximum absolute value | Divides by the largest absolute training value. |
| L1 row normalization | Divides selected values of each row by their sum of absolute values. |
| L2 row normalization | Divides selected values of each row by their Euclidean norm. |

Learned scaling parameters use rows marked `__split=train`. When no split is supplied, the first 70% of the current
row order is used for training and the remainder for testing; prepare the order beforehand for time-dependent data.
Row normalization is independent for each row and needs no fitted
statistics or generated split.

Held-out min–max values can fall outside the configured range when they exceed the training extremes. Enable
clipping when bounding the result is intentional. Constant columns and zero-norm rows are handled explicitly.
Impute missing values before scaling; nonnumeric and nonfinite measurements are rejected. Identified target labels
and split markers cannot be selected as input features.

## Encode categories

Choose the categorical columns and an encoding:

| Encoding | Result | Unseen category with the default policy |
|---|---|---|
| One-hot | One indicator column per training category. | All indicators for that source column are zero. |
| Label codes | A deterministic integer code per training category. | `-1` |
| Ordered categories | Integer ranks using an explicit order for each column. | `-1` |
| Training frequency | The category's proportion among training rows. | `0` |

Mappings and frequencies are learned from training rows only. Categories that appear solely in held-out rows do
not expand the feature schema. Choose the error policy if an unseen value should stop the run instead.

For ordered categories, supply a JSON object such as `{"size": ["small", "medium", "large"]}`. It must cover
every observed training category without duplicates. A declared category absent from training remains unseen for
this run. Label codes impose an arbitrary numeric order; use one-hot for nominal features when that order would
mislead a model.

Missing categories either stop the run or become a separate category, according to the chosen policy. They are
kept distinct from literal category text. Generated column-name collisions and excessive feature expansion stop
the operation. Training mappings and scaling parameters are retained in result metadata for inspection.

These blocks encode input features. Use **Assign labels** to attach meanings to a supervised target column.

## Runs and limits

The same configured block runs on a sample and on the supplied full input. Sample results describe the sample;
rolling and cumulative results depend on the preceding rows present in that run. Inspect the result and its
metadata before using it downstream.

The formula language accepts registered mathematical operations and column references. It cannot import modules,
run arbitrary program code, read files or make network requests. Existing Studio row limits and bounded feature
expansion still apply.

Reference implementations: [NumPy mathematics](https://numpy.org/doc/stable/reference/routines.math.html),
[min–max scaling](https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.MinMaxScaler.html),
[standardization](https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.StandardScaler.html),
[row normalization](https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.Normalizer.html),
[one-hot encoding](https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.OneHotEncoder.html),
and [ordinal encoding](https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.OrdinalEncoder.html).
