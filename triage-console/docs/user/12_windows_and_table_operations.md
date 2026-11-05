# Sliding windows and common table operations

Pipeline Studio includes **Sliding window**, **Row operations** and **Group & summarize** in the transformation
library. Connect a table, select the columns and settings, and inspect a sample before running the supplied full
input. These blocks complement the existing Filter rows, Transform columns and Maths formula blocks.

## Sliding windows

A sliding window adds summaries of nearby preceding observations to each row. It keeps the original columns and
row order. Select one or more numeric columns and aggregations such as `mean,sum,count`.

| Mode | Which observations are included? | Useful for |
|---|---|---|
| Fixed rows | The current row and up to the configured number of preceding rows in the same group. | Moving averages, local variability and recent counts. |
| Elapsed time | Observations after the lower time boundary and up to the current observation. | Activity in the last five minutes even when observations arrive irregularly. |
| Expanding | All observations from the start of the current group through the current row. | Running totals, cumulative averages and variability to date. |

The fixed-row window size includes the current row. With values `2, 4, 8` and a window of 2, the moving means are
`2, 3, 6` when the minimum observations setting is 1. Earlier rows never read later rows.

For elapsed time, choose a timestamp column and a duration such as `30s`, `5min` or `1h`. Durations use fixed units
of milliseconds, seconds, minutes, hours or days, with a maximum of 365 days. Positive decimal durations such as
`0.5s` are supported when they resolve to whole nanoseconds. These are elapsed durations, not calendar months.
Timestamps are interpreted in UTC. Naive timestamps are treated as UTC; add the intended timezone before this
block if the input records local wall-clock times.

Time windows sort observations within each group, calculate using `(current time − duration, current time]`, and
restore the original input order. For a two-minute duration, an event exactly two minutes earlier is excluded.
Equal timestamps follow their original input order so a later row at the same time cannot affect an earlier row.
For fixed-row and expanding modes, the input order itself defines which rows precede another: use Row operations
to sort first when needed.

## Groups, partitions and window settings

**Group by columns** keeps separate histories for each host, user or other key combination. Interleaved rows from
different groups do not share a window. Missing grouping keys form groups rather than silently disappearing.

**Keep data splits separate** is enabled by default. When a `__split` column exists, training, validation and test
rows use separate histories even for the same host. No split marker is created when absent. Disable this option
only when preceding context across a split boundary is intended; windows remain causal within their ordering.

- **Minimum observations** controls when a result becomes available. Initial insufficient windows produce `null`.
- **Step rows**, available for fixed-row windows, calculates every Nth position separately within each group.
  Original rows remain present; positions skipped by the step have `null` window outputs.
- **Aggregations** supports `count`, `sum`, `mean`, `median`, `min`, `max`, `std` and `var` for each selected column.
  Count means nonmissing numeric observations in that column. Standard deviation and variance use the selected
  degrees of freedom, normally 0 for population statistics or 1 for sample statistics.
- **Missing numeric values** either stops the block or omits missing measurements from each aggregation. Omission
  does not accept nonnumeric text, booleans or infinite values. Minimum observations applies to usable measurements.

Generated names use the output prefix, source column and aggregation, for example `window__value__mean`.
Collisions with existing columns stop execution; original columns are not overwritten. Identified target labels
and split markers cannot be aggregated into model features.

## Common row operations

| Operation | Behaviour |
|---|---|
| Sort | Stable ordering by one or more columns, with text, numeric or datetime interpretation, ascending/descending direction and missing-value placement. Original values remain unchanged. |
| Slice | Skip the configured number of rows, then keep up to the limit. Offset 0 starts at the first row; limit 0 returns an empty table. |
| Sample | Choose a reproducible number of rows using a seed, optionally with replacement. Selected rows are returned in original order. |
| Remove duplicates | Compare selected columns or the complete row; keep the first, keep the last, or remove every repeated occurrence. |
| Drop missing | Remove a row when a selected column is missing; blank column selection checks the complete row. |
| Fill missing | Replace missing cells in selected columns with a constant text or number. Use the preprocessing imputer for training-fitted mean or median replacement. |
| Trim text | Remove leading and trailing whitespace from string cells in selected columns, leaving other values unchanged. |

Sampling without replacement cannot request more rows than are present. A fixed seed makes the selection
repeatable for the same supplied input; it does not make a small sample representative of the full dataset.
Missing values include nulls, numeric NaNs and blank text. Filling and trimming cannot modify identified labels
or split markers.

## Group and summarize

This block reduces a table to one row per group, instead of appending a value to each original row. Select numeric
columns, aggregations and optional grouping columns. Without grouping columns it produces one overall summary;
when split separation is enabled, existing training/validation/test markers also form groups.

For example, group by `host` and aggregate `value` with `mean,count` to produce `host`, `summary__value__mean`
and `summary__value__count`. Multiple grouping columns and multiple measures can be selected together.

Groups retain their first-seen order and include missing grouping keys. Under omission, an all-missing group has
count 0 and null numeric summaries; its sum is not presented as an observed zero. Sample variance and standard
deviation are null when the group has insufficient observations for the selected degrees of freedom. An empty
global table has count 0 and null numeric summaries; an empty grouped table has no groups.

Summaries carry their own output schema and remove inherited target/provenance metadata from the earlier
observation-level table. They retain the input's truncation warning and record the grouping and aggregation
settings. Use **Assign labels** again if a summary table will have its own supervised target.

## Inspect results

Result details show the operation, input/output row counts, selected columns, grouping, window settings and
generated columns. Warm-up and skipped-step results are distinguished in window metadata. Retained outputs can
be reopened through Run history like any other block output.

Sample runs contain only their supplied rows. Window history and group totals can change when the full input is
used. The blocks check input size and the resulting table's cell count before allocating feature expansions.
Apply these transformations before a saved feature matrix is built.

Implementation references: [pandas rolling windows](https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.rolling.html),
[expanding windows](https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.expanding.html),
[grouping](https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.groupby.html),
[stable sorting](https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.sort_values.html), and
[sampling](https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.sample.html).
