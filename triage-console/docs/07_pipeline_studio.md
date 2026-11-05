# Pipeline Studio

Pipeline Studio introduces a visual development platform in the same repository as Project DAD. Its purpose is to
compose independent data-processing steps, inspect a small sanity-check run, then run the complete flow. It begins as
an Advanced-mode page under **Develop**. The earlier Prepare and Detect pages now sit last in the menu, under
**Legacy**, while the Studio takes over their work.

## Current implementation

The browser provides a block library, a canvas of nodes and connections, block settings, graph validation, sample
results and portable JSON drafts. It supports multiple selections, group moves and deletes with Undo, collapsible
panels and minimap navigation. Drafts and panel preferences stay in browser storage.

Sample and full runs execute through the local Python service. The 35 registered operators cover table and raw-log
sources, parsing, transformations, statistical tests, preprocessing, labels, generic models, evaluation, Sigma and
DAD phase adapters.
A successful sample enables **Full run** for the current draft. Editing the draft clears its results. Run history
reopens a completed run's exact flow and available outputs; Undo restores the previous browser draft.

## Boundaries

| Part | Responsibility |
|---|---|
| Flow model (`web/src/pipeline-flow.ts`) | Versioned draft structure, block definitions, typed connections, configuration checks and deterministic offline table preview for tests. |
| Studio page (`web/src/tabs/pipelines.ts`) | Canvas interaction, settings, run submission and polling, output inspection, draft import/export and completed run history. |
| Service routes (`service/server.py`) | Validate documents and access, start background jobs, and expose validation, runs, labels, history and retained outputs under `/api/studio/`. |
| Registered operators (`service/pipeline_studio.py`) | Plan dependency order, execute known adapters, skip descendants of failed blocks, and save artifacts separately from analyst data. |
| DAD adapters | Reuse the existing parser, observation builder, saved feature preprocessing and trained detectors. Evidence and summary reports describe the supplied input only. |

The flow model does not depend on review labels, report storage or the console's selected log type. This keeps the
platform useful for a generic query-and-transform flow as well as a DAD analysis flow.

## Execution and artifacts

Each run records its flow, mode, storage choice, dependency order, per-block status, row counts, columns, timings
and errors under `triage-console/var/pipelines/runs/<run-id>/`. Retained outputs include JSON Lines, schema and
metadata, and a SQLite table for inspection. Empty tables retain their columns. Label metadata follows column renames
so preprocessing and models continue to exclude the target from their features.

**Retain intermediates** saves every successful block's output. **In memory** saves initial inputs and terminal
outputs and releases intermediate tables after their final consumer finishes. The completed manifest omits previews
and metadata for unretained intermediates; their row counts and statuses remain available. This is a storage choice,
not an assurance that source text is absent from the saved flow or initial inputs.

Console and local SQLite sources use the existing SQL password, query guard and read-only connections. The generated
Random database requires no SQL password. API and LLM parsers contact only the endpoints configured in their blocks;
bearer credentials are read from named service environment variables.

The UI prevents concurrent run submission and label discovery for its current draft. Asynchronous history responses
are discarded when their dialog closes or the draft changes. Navigating away does not cancel a server job.

## Mathematical, numerical and categorical transformations

The `math` operator evaluates a bounded mathematical formula through `service/pipeline_math.py`. Its function
picker and backend allowlist share `shared/math-functions.json`: 55 function entries and the constants `pi`, `e`
and `tau`. Expressions are interpreted from a validated syntax tree; no arbitrary Python evaluation is used.
Arithmetic, powers, roots, logarithms, trigonometry, rounding, reducers and ordered operations are available.

Row and rolling scopes preserve rows and append a derived column. Whole-column scope returns a scalar in one row
and clears inherited target/provenance metadata. All three output the generic table contract. Domain errors and
invalid intermediate values cannot be hidden by subsequent reducers; explicit null handling and expected warm-up
gaps are recorded separately. Window sizes, expression complexity and referenced table sizes are bounded.

The `scale` and `encode` operators reuse `service/pipeline_preprocessing.py` through the existing preprocessing
adapter. Learned statistics and category mappings are fitted on training rows only; L1/L2 row norms are stateless.
Parameters, category mappings and unknown counts stay with the output metadata. Named targets and split markers
are protected, and one-hot expansion is checked for collisions and the five-million-cell budget before allocation.
The generic preprocessing block retains these operations for existing drafts. See the
[maths and preprocessing guide](user/11_mathematical_transformations.md) for the user-facing settings.

## Sliding windows and common table operations

The `window` adapter delegates to `service/pipeline_windows.py`; `rows` and `summary` delegate to
`service/pipeline_tables.py`. Each accepts one table input. Row operations and windows retain the upstream table or
event contract. Summaries return a generic grouped table and discard obsolete observation-level target and
provenance metadata. All refuse an already-built feature matrix so table edits cannot silently desynchronize it.

Windows add one feature for each selected column/aggregation combination. Row-count, elapsed-time and expanding
modes support grouping and optional partitioning by existing `__split` values. Elapsed-time windows use stable UTC
timestamp ordering, exclude the exact left boundary, respect original order among timestamp ties, and restore
source row order. Fixed-row stepping keeps every row with nulls at skipped positions. Numeric minimum periods,
variance degrees of freedom, missing-value omission, generated-name collisions and output-size bounds are explicit.

Row operations cover stable sorting, slicing, seeded sampling, subset deduplication, missing-value removal or
constant filling, and text trimming. Summaries provide multiple numeric measures and grouping keys without mixing
existing split partitions by default. Portable operation details are retained under `meta.table_transform` and
displayed with the block result. See [windows and table operations](user/12_windows_and_table_operations.md).

## Statistical transformations and multiple inputs

Six operators (`t_test`, `anova`, `mann_whitney`, `wilcoxon`, `kruskal_wallis`, `chi_square`) accept multiple upstream
table connections. Other processing blocks retain their single-input contract. The planner waits for every parent,
skips a test when any parent fails, and includes every ancestor in a targeted run. Memory-mode release waits for
the final consumer of each parent, including skipped consumers.

The `samples` setting is a JSON array of `{nodeId, column}` references to directly connected inputs. Repeating a
source with different columns is allowed; duplicate column references and unused connected sources are rejected.
This permits, for example, an ANOVA with two columns from one dataset and a third column from another.

`service/pipeline_statistics.py` validates each test's configuration and runs its SciPy implementation. Invalid
inputs always fail. Required study-design confirmation covers properties the program cannot infer from rows.
Assumption checks run before the inferential test: strict mode blocks failed or unavailable required diagnostics;
reviewed-warning mode reports those concerns with the result. Tests never substitute a fabricated probability.

The output is one row with a `p_value` column, contract `metrics`. `meta.statistical_test` retains the statistic,
method, sample references and sizes, null hypothesis, decision, diagnostic details and relevant degrees of freedom
or contingency frequencies. Normal output blocks preserve this metadata. See the
[statistical test guide](user/10_statistical_tests.md) for the six input designs and interpretation limits.

## Sample and full execution

Sample runs use up to 1,000 source rows; full local runs use up to 100,000 rows. Both use the same registered
operators, and sample truncation is reported. The table preview normally displays the first 20 rows; **View saved
output** loads a larger bounded preview. A full run means the supplied input within these limits.

Small previews cannot promise parity for context-dependent operations such as sessions or complete time windows.
Firewall observation adapters therefore accept individual events only. AUTH and OSSEC feature/detection adapters
require compatible saved training bundles. Generic preprocessing fits statistics and categories on training rows;
supervised evaluation uses held-out rows. Unlabelled anomaly summaries describe workload, not detection accuracy.

Imported JSON is configuration data. It must never become arbitrary Python, JavaScript or shell execution. Real
execution belongs to registered adapters with validated settings and the existing service's authorization checks.

## Remaining work

Active-run recovery, cancellation, durable independently saved flow versions, reusable subflows and scheduling are
not implemented. Completed run history is limited to the 30 most recent readable manifests. Legacy pages remain
available while their workflows are migrated.

## Verification

From the repository root, run `.venv\Scripts\python.exe -m unittest discover -s triage-console/tests -p test_pipeline_*.py -q`
for registered execution, maths, preprocessing, comparisons against SciPy and multi-input regression checks.
From `triage-console/web`, run `npm.cmd run test:studio` and `npm.cmd run build`, then run
`.venv\Scripts\python.exe triage-console\tests\browser_pipeline_studio.py` from the repository root.
The browser check uses fabricated API inputs and isolated run artifacts.
