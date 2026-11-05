# Pipeline Studio

Open **Advanced → Develop → Pipeline Studio** to build a flow from connected blocks.
Flows run through the console's local execution service, with results available for each block.
The earlier Prepare and Detect pages remain available under **Legacy** while the platform develops.

## Build a flow

1. Start with the example flow, or create a blank draft.
2. Drag a block from the library onto the canvas. Blocks represent sources, transformations,
   checks, detection steps and outputs. Click a block in the library to read what it does in the panel on the
   right, and add it from there with **Add to canvas**.
3. Connect an output to the next block's input. A block's input and output types show which steps fit together.
4. Select a block to change its name and settings in the panel beside the canvas.
5. Check the flow, then choose **Preview sample**. Inspect each step's results before changing it.
6. After a successful sample, choose **Full run** to process the supplied input within the local row limits.

The first example demonstrates a small sanity check: take a table, transform or filter it,
check the result and inspect the output. The block library also introduces the existing DAD phases as building blocks;
each one names the step it performs, such as *Log lines → events* for classification. These adapters use the existing
pipeline code; feature and detector blocks need compatible trained bundles on this computer.

The **Supervised learning · 6 labels** template demonstrates training and held-out evaluation on generated CSV rows.
Select **Assign labels**, choose **Discover & name labels**, and enter a meaning for each distinct target value.
The scan reads the upstream input rather than just the rows displayed in the preview. Editing is paused while a run
or label scan finishes. Closing the scan dialog does not cancel its background job.

Collapse the block library, the configuration panel or the preview with the arrows in their headers to give the
canvas more room. The Studio remembers which panels you closed in this browser. To move around a large flow, drag the
canvas, or click or drag in the minimap at its lower right.

## Select several blocks

| To | Do this |
|---|---|
| Add a block to the selection, or take it out | Shift-click, Ctrl-click or ⌘-click it |
| Select every block a box touches | Shift-drag (or Ctrl-drag) on an empty part of the canvas |
| Select every block | Ctrl+A (⌘A) |
| Move the selection | Drag any selected block, or use the arrow keys (Shift for larger steps) |
| Delete the selection | Delete or Backspace, or **Delete N blocks** in the panel on the right |
| Clear the selection | Escape, or click an empty part of the canvas |

A single Undo reverses a group move or a group delete, including the connections that were removed with the blocks.

## Use generated test data

The **Database query** block reads the tables you create on **Advanced → Develop → Random database**:
set *Database* to `random` and query a table by name, for example `SELECT * FROM people WHERE age > 60`.
These tables hold generated values only, so the Studio does not ask for the SQL password to read them.

## What a preview does

Use **Sliding window**, **Row operations** and **Group & summarize** for grouped moving statistics, elapsed-time
windows, sorting, slicing, sampling, duplicate/missing-value handling and grouped summaries. See
[windows and table operations](12_windows_and_table_operations.md) for examples and ordering rules.

For numerical and categorical transformations, use **Maths formula**, **Normalize & standardize** or **Encode
categories**. The [maths and preprocessing guide](11_mathematical_transformations.md) explains formulas applied
per row, across a column or over rolling windows, plus scaling and category mappings fitted on training data.

The transformation library also includes t-test, ANOVA, Mann–Whitney U, Wilcoxon signed-rank, Kruskal–Wallis and
chi-square blocks. Each accepts selected columns from one or more connected datasets and checks its own input
requirements and assumptions. See [Statistical tests](10_statistical_tests.md) for the study designs, conditions
for execution and result interpretation.

Validation checks the graph and block settings, including broken connections, incompatible data types and cycles.
A sample run executes the configured blocks on the local service, using up to **1,000 source rows**. A full local run
handles up to **100,000 rows**. Its result shows
whether the chosen check passes for those rows; it does not establish that the same check passes on a complete dataset.

The **Sample SQL** block reads the fabricated `sample_events` table. Use **Database query** for live read-only SQL
against `console`, `random`, or a local SQLite file path. Console and local-file queries ask for the existing SQL
password. API sources and LLM parsers use their configured endpoints.

The preview normally shows the first 20 rows of a block's output. Choose **View saved output** for a larger preview of
a retained result. **Checks** explains validation or execution errors; **Run log** lists every block's status. A failed
block skips its downstream steps. Editing the flow clears the displayed run results.

Truncation is reported. A sample cannot establish the behaviour of a complete session or time window, and firewall
observation blocks accept individual events only. Generic preprocessing learns its statistics from training rows;
supervised evaluation measures held-out rows. Unlabelled anomaly summaries describe flagged workload rather than
attack detection accuracy. Scheduling and cancellation are not available yet.

## Storage and run history

Choose pipeline storage in **Settings**:

- **Retain intermediates** saves every successful block's output for later inspection.
- **In memory** saves the first inputs and final outputs. Intermediate previews are available during the current
  visit, but those rows and their metadata are absent when reopening the completed run.

**Run history** lists up to 30 completed runs and reopens their saved flow, results and retained outputs. Undo restores
the previous browser draft. Runs and artifacts are stored locally under `triage-console/var/pipelines/runs/`.
Navigating away does not stop a server job; return to Run history after it finishes.

## Keep and share a draft

Drafts are kept in this browser on this computer. They are separate from reports, review labels and the console's
SQLite database. Completed runs also keep the flow they executed. Export a draft as JSON to keep a portable copy,
and import that JSON to continue editing it. **Edit JSON** provides the same document checks in an editor.
Browser storage can be cleared, so export work you want to keep.

A draft records blocks, settings, positions and connections, including any CSV text you entered. It does not include
trained models or execution results. Inspect the CSV contents, paths and query text before sharing the JSON.

## Where this is heading

Future increments include active-run recovery, cancellation, reusable subflows, saved flow versions and scheduling.
The development platform shares this repository with DAD, but the flow definition and graph rules are kept separate
from the analyst's review workflow.

See [Pipeline Studio design](../07_pipeline_studio.md) for the integration plan.
