// Portable pipeline documents, operator metadata and a bounded offline sample executor.
// Live sources, parsers and ML operators execute through the Studio backend, never in this module.

export type BlockKind = "sql" | "csv" | "api" | "database" | "raw" | "parse" | "classify" | "transform" | "filter" | "aggregate" | "preprocess" | "observations" | "features" | "labels" | "detect" | "unsupervised" | "supervised" | "sigma" | "check" | "evaluate" | "evidence" | "report" | "output" | "t_test" | "anova" | "mann_whitney" | "wilcoxon" | "kruskal_wallis" | "chi_square" | "math" | "scale" | "encode" | "window" | "rows" | "summary";
export const STATISTICAL_KINDS = new Set<BlockKind>(["t_test", "anova", "mann_whitney", "wilcoxon", "kruskal_wallis", "chi_square"]);
export type DataContract = "table" | "events" | "observations" | "features" | "alerts" | "labelled_table" | "predictions" | "metrics" | "evidence" | "report";
export type BlockCategory = "Sources & Parsing" | "Preprocessing & Features" | "Models" | "Evaluation" | "Outputs";
export type SampleValue = string | number | boolean | null;
export type SampleRow = Record<string, SampleValue>;
export interface PipelineNode { id: string; kind: BlockKind; x: number; y: number; label: string; config: Record<string, string> }
export interface StatisticalSample { nodeId: string; column: string }
export interface PipelineEdge { id: string; from: string; to: string }
export interface PipelineDraft { version: 1; id: string; name: string; nodes: PipelineNode[]; edges: PipelineEdge[] }
export interface BlockDefinition { kind: BlockKind; label: string; category: BlockCategory; icon: string; description: string; input: DataContract | null; output: DataContract; executor: string; step?: string }
export interface BlockField { key: string; label: string; type: "text" | "textarea" | "select" | "number"; options?: { value: string; label: string }[]; help?: string; maxLength?: number }
export interface FlowIssue { severity: "error" | "warning"; nodeId?: string; message: string }
export interface ValidationResult { valid: boolean; issues: FlowIssue[]; order: string[] }
export interface PreviewResult { nodeId: string; rows: number; columns: string[]; sample: SampleRow[]; message: string; status: "passed" | "failed" | "skipped" }
export interface PipelinePreview extends ValidationResult { results: PreviewResult[]; rows: SampleRow[] }

export const BLOCKS: BlockDefinition[] = [
  {"kind": "sql", "label": "Sample SQL", "category": "Sources & Parsing", "icon": "query-sql", "description": "Query the example event table to develop a flow locally.", "input": null, "output": "table", "executor": "studio.sql"},
  {"kind": "csv", "label": "CSV table", "category": "Sources & Parsing", "icon": "table", "description": "Read a CSV table with named columns.", "input": null, "output": "table", "executor": "studio.csv"},
  {"kind": "api", "label": "API request", "category": "Sources & Parsing", "icon": "globe", "description": "Fetch JSON records from an HTTP API using a GET request.", "input": null, "output": "table", "executor": "studio.api"},
  {"kind": "database", "label": "Database query", "category": "Sources & Parsing", "icon": "query-sql", "description": "Run a read-only SQL query against the console, the random database or a local SQLite file.", "input": null, "output": "table", "executor": "studio.database"},
  {"kind": "raw", "label": "Raw log lines", "category": "Sources & Parsing", "icon": "paste", "description": "Bring raw text into the flow before choosing how to parse it.", "input": null, "output": "table", "executor": "studio.raw"},
  {"kind": "parse", "label": "Parse & classify", "category": "Sources & Parsing", "icon": "patterns", "description": "Use built-in, manual, regex or LLM-assisted classification.", "input": "table", "output": "events", "executor": "studio.parse"},
  {"kind": "classify", "label": "Classify events", "category": "Sources & Parsing", "icon": "patterns", "description": "Reuse Project DAD's raw-log classification.", "input": "table", "output": "events", "executor": "studio.classify", "step": "Log lines → events"},
  {"kind": "transform", "label": "Transform columns", "category": "Preprocessing & Features", "icon": "settings", "description": "Select or rename columns without writing code.", "input": "table", "output": "table", "executor": "studio.transform"},
  {"kind": "filter", "label": "Filter rows", "category": "Preprocessing & Features", "icon": "filter", "description": "Keep rows that match a condition.", "input": "table", "output": "table", "executor": "studio.filter"},
  {"kind": "aggregate", "label": "Group & count", "category": "Preprocessing & Features", "icon": "chart", "description": "Count rows for each value of a column.", "input": "table", "output": "table", "executor": "studio.aggregate"},
  {kind: "window", label: "Sliding window", category: "Preprocessing & Features", icon: "sliding-window", description: "Add trailing row, time or expanding-window statistics. Keep groups and data splits separate, and preserve original rows and order.", input: "table", output: "table", executor: "studio.window"},
  {kind: "rows", label: "Row operations", category: "Preprocessing & Features", icon: "row-operations", description: "Sort, slice, sample, deduplicate, remove missing rows, fill missing cells or trim text using explicit column settings.", input: "table", output: "table", executor: "studio.rows"},
  {kind: "summary", label: "Group & summarize", category: "Preprocessing & Features", icon: "group-summary", description: "Replace a table with grouped counts and numeric summaries. Keep train, validation and test groups separate by default.", input: "table", output: "table", executor: "studio.summary"},
  {kind: "math", label: "Maths formula", category: "Preprocessing & Features", icon: "math-function", description: "Build a formula from math functions and data columns. Calculate per row, summarize a column, or use a trailing rolling window.", input: "table", output: "table", executor: "studio.math"},
  {kind: "scale", label: "Normalize & standardize", category: "Preprocessing & Features", icon: "normalize-scale", description: "Scale numeric features using training rows, or normalize each row to unit L1 or L2 length. Preserve target labels.", input: "table", output: "table", executor: "studio.scale"},
  {kind: "encode", label: "Encode categories", category: "Preprocessing & Features", icon: "encode-category", description: "Learn one-hot, label, ordinal or frequency encodings from training rows. Choose how to handle missing and unseen categories.", input: "table", output: "table", executor: "studio.encode"},
  {"kind": "preprocess", "label": "Preprocess & encode", "category": "Preprocessing & Features", "icon": "matrix", "description": "Clean, impute, scale, encode or split a table for modelling.", "input": "table", "output": "table", "executor": "studio.preprocess"},
  {"kind": "observations", "label": "Build observations", "category": "Preprocessing & Features", "icon": "session", "description": "Group events into sessions, windows or daily behaviour.", "input": "events", "output": "observations", "executor": "studio.observations", "step": "Events → sessions & windows"},
  {"kind": "features", "label": "Build features", "category": "Preprocessing & Features", "icon": "matrix", "description": "Apply preprocessing and prepare model-ready features.", "input": "observations", "output": "features", "executor": "studio.features", "step": "Sessions → feature matrix"},
  {"kind": "labels", "label": "Assign labels", "category": "Preprocessing & Features", "icon": "sign", "description": "Map column values to target labels for training or evaluation.", "input": "table", "output": "labelled_table", "executor": "studio.labels"},
  {kind: "t_test", label: "t-test", category: "Preprocessing & Features", icon: "stat-t-test", description: "Compare the means of two numeric samples. Choose Welch, equal-variance Student, or paired measurements; return one p-value.", input: "table", output: "metrics", executor: "studio.t_test"},
  {kind: "anova", label: "ANOVA", category: "Preprocessing & Features", icon: "stat-anova", description: "Compare means across at least three independent numeric groups. Welch allows unequal variances; standard ANOVA checks equal variances.", input: "table", output: "metrics", executor: "studio.anova"},
  {kind: "mann_whitney", label: "Mann–Whitney U test", category: "Preprocessing & Features", icon: "stat-mann-whitney", description: "Compare ranks in two independent numeric or ordinal samples. A median comparison additionally needs similarly shaped distributions.", input: "table", output: "metrics", executor: "studio.mann_whitney"},
  {kind: "wilcoxon", label: "Wilcoxon signed-rank test", category: "Preprocessing & Features", icon: "stat-wilcoxon", description: "Test paired numeric differences against zero. Rows must represent matching pairs and differences need a symmetric distribution.", input: "table", output: "metrics", executor: "studio.wilcoxon"},
  {kind: "kruskal_wallis", label: "Kruskal–Wallis test", category: "Preprocessing & Features", icon: "stat-kruskal", description: "Compare ranks across independent numeric or ordinal groups. Five or more values per group support the chi-square approximation; a significant result does not identify which groups differ.", input: "table", output: "metrics", executor: "studio.kruskal_wallis"},
  {kind: "chi_square", label: "Chi-square test", category: "Preprocessing & Features", icon: "stat-chi-square", description: "Test independence of categorical variables from two row-aligned columns or a contingency table of non-negative integer counts. Expected frequencies are checked first.", input: "table", output: "metrics", executor: "studio.chi_square"},
  {"kind": "detect", "label": "Detect anomalies", "category": "Models", "icon": "models", "description": "Score features with the existing trained detectors.", "input": "features", "output": "alerts", "executor": "studio.detect", "step": "Features → anomaly scores"},
  {"kind": "unsupervised", "label": "Unsupervised model", "category": "Models", "icon": "models", "description": "Fit an anomaly detector to selected numeric features.", "input": "table", "output": "predictions", "executor": "studio.unsupervised"},
  {"kind": "supervised", "label": "Supervised model", "category": "Models", "icon": "target", "description": "Train a classifier with labelled rows and a held-out test split.", "input": "table", "output": "predictions", "executor": "studio.supervised"},
  {"kind": "sigma", "label": "Sigma rules", "category": "Models", "icon": "sigma", "description": "Match structured events against a Sigma rule.", "input": "events", "output": "alerts", "executor": "studio.sigma"},
  {"kind": "check", "label": "Sanity check", "category": "Evaluation", "icon": "check-circle", "description": "Check required columns, non-empty values and row counts.", "input": "table", "output": "table", "executor": "studio.check"},
  {"kind": "evaluate", "label": "Evaluate results", "category": "Evaluation", "icon": "chart", "description": "Measure classification, regression, clustering or anomaly results.", "input": "predictions", "output": "metrics", "executor": "studio.evaluate"},
  {"kind": "evidence", "label": "Trace evidence", "category": "Outputs", "icon": "session", "description": "Resolve alert lineage back to original log lines.", "input": "alerts", "output": "evidence", "executor": "studio.evidence", "step": "Alerts → source log lines"},
  {"kind": "report", "label": "Build report", "category": "Outputs", "icon": "reports", "description": "Turn evidence into a pipeline report artifact.", "input": "evidence", "output": "report", "executor": "studio.report", "step": "Evidence → report"},
  {"kind": "output", "label": "Table output", "category": "Outputs", "icon": "table", "description": "Inspect and keep the resulting table.", "input": "table", "output": "table", "executor": "studio.output"},
 ];
const BROWSER_KINDS = new Set<BlockKind>(["sql", "csv", "transform", "filter", "aggregate", "check", "output"]);
export const BACKEND_KINDS = new Set<BlockKind>(BLOCKS.filter((block) => !BROWSER_KINDS.has(block.kind)).map((block) => block.kind));
const PASSTHROUGH_KINDS = new Set<BlockKind>(["transform", "filter", "preprocess", "scale", "encode", "window", "rows", "check", "output"]);

export const TABLE_TRANSFORM_KINDS = new Set<BlockKind>(["window", "rows", "summary"]);
export const TABLE_AGGREGATIONS = ["count", "sum", "mean", "median", "min", "max", "std", "var"];
export const ROW_OPERATIONS = [
  { value: "sort", label: "Sort rows" }, { value: "slice", label: "Take a row range" }, { value: "sample", label: "Sample rows reproducibly" },
  { value: "deduplicate", label: "Remove duplicate rows" }, { value: "drop_missing", label: "Drop rows with missing values" },
  { value: "fill_missing", label: "Fill missing cells" }, { value: "trim", label: "Trim text whitespace" },
];
const tableColumnsField: BlockField = { key: "columns", label: "Columns", type: "text", help: "Comma-separated exact column names. Numeric windows and summaries require selected measurement columns." };
const tableGroupingField: BlockField = { key: "group_by", label: "Group by columns", type: "text", help: "Optional comma-separated keys, for example host,username. Each group is calculated independently." };
const tableAggregationFields: BlockField[] = [
  { key: "aggregations", label: "Aggregations", type: "text", help: "Choose comma-separated functions: count, sum, mean, median, min, max, std, var. Count means non-missing numeric observations." },
  { key: "missing", label: "Missing numeric values", type: "select", options: [{ value: "error", label: "Require complete numeric values" }, { value: "omit", label: "Omit missing observations" }], help: "Non-numeric and infinite values are rejected. With omission, each column uses its own observed values." },
  { key: "ddof", label: "Variance degrees of freedom", type: "select", options: [{ value: "0", label: "Population · divide by n" }, { value: "1", label: "Sample · divide by n − 1" }], help: "Applies to std and var. Too few observations give an empty result." },
  { key: "prefix", label: "Output prefix", type: "text", help: "Generated columns use prefix__column__aggregation; existing columns cannot be overwritten." },
  { key: "respect_split", label: "Keep data splits separate", type: "select", options: [{ value: "yes", label: "Keep training, validation and test separate" }, { value: "no", label: "Combine split periods explicitly" }], help: "When __split exists, the default computes each split independently to avoid combining training and held-out data." },
];

export const SCALE_OPERATIONS = [
  { value: "minmax_scale", label: "Min-max normalization" }, { value: "standard_scale", label: "Standardize · mean 0, variance 1" },
  { value: "robust_scale", label: "Robust · median and interquartile range" }, { value: "maxabs_scale", label: "Maximum absolute value" },
  { value: "l1_normalize", label: "L1 · row absolute sum equals 1" }, { value: "l2_normalize", label: "L2 · row Euclidean length equals 1" },
];
export const ENCODING_OPERATIONS = [
  { value: "one_hot", label: "One-hot indicator columns" }, { value: "label_encode", label: "Label codes · unordered categories" },
  { value: "ordinal_encode", label: "Ordinal codes · explicit category order" }, { value: "frequency_encode", label: "Training category frequencies" },
];
const labelPreservationField: BlockField = { key: "label_column", label: "Label column to preserve", type: "text", help: "Optional target column. Targets, assigned labels and split markers are excluded from feature transformations." };
const scalingFields: BlockField[] = [
  { key: "range_min", label: "Range minimum", type: "number", help: "Min-max output range fitted from training rows; the minimum must be less than the maximum." },
  { key: "range_max", label: "Range maximum", type: "number" },
  { key: "clip", label: "Clip to output range", type: "select", options: [{ value: "no", label: "Allow held-out values beyond the range" }, { value: "yes", label: "Clip to the selected range" }] },
];
const encodingFields: BlockField[] = [
  { key: "unknown_policy", label: "Unknown categories", type: "select", options: [{ value: "use_unknown", label: "Use unknown values" }, { value: "error", label: "Stop for an unknown category" }], help: "A category absent from training becomes -1 in label/ordinal codes, 0 in frequency encoding, or all-zero one-hot indicators." },
  { key: "missing_policy", label: "Missing categories", type: "select", options: [{ value: "error", label: "Require complete category values" }, { value: "as_category", label: "Treat missing values as a category" }] },
  { key: "category_order", label: "Category order JSON", type: "textarea", help: 'For ordinal encoding, provide every selected column with an ordered list, for example {"priority":["low","medium","high"]}. Order is chosen explicitly, never inferred.' },
];

const alternativeField: BlockField = { key: "alternative", label: "Alternative hypothesis", type: "select", options: [
  { value: "two-sided", label: "Two-sided difference" }, { value: "less", label: "First sample is less" }, { value: "greater", label: "First sample is greater" },
] };
function statisticalFields(...specific: BlockField[]): BlockField[] {
  return [
    { key: "samples", label: "Sample columns JSON", type: "textarea", help: "Choose columns from directly connected source blocks. Each entry is a nodeId and column; each connected input must be used." },
    ...specific,
    { key: "alpha", label: "Significance level", type: "number", help: "A threshold strictly between 0 and 1, usually 0.05. A p-value is not the probability that the null hypothesis is true." },
    { key: "missing", label: "Missing values", type: "select", options: [{ value: "reject", label: "Require complete data" }, { value: "omit", label: "Omit missing observations" }], help: "Paired tests omit both values of an incomplete pair together. Infinite or non-numeric measurements are rejected." },
    { key: "design_confirmed", label: "Study design confirmed", type: "select", options: [{ value: "no", label: "Not confirmed" }, { value: "yes", label: "I have verified the study design" }], help: "Verify independent observations for independent tests, matching row order for paired or categorical measurements even across different source datasets, and the stated distributional assumptions. These cannot be established from a table alone." },
    { key: "assumption_policy", label: "Assumption checks", type: "select", options: [{ value: "strict", label: "Require checks before testing" }, { value: "warn", label: "Reviewed warnings" }], help: "Strict mode stops when the implemented assumption checks fail or cannot be completed. Diagnostics never prove that an assumption holds; review the data and study design." },
  ];
}

export const BLOCK_FIELDS: Record<BlockKind, BlockField[]> = {
  window: [
    { key: "mode", label: "Window mode", type: "select", options: [{ value: "rows", label: "Trailing row window" }, { value: "time", label: "Trailing time window" }, { value: "expanding", label: "Expanding from the first group row" }] },
    tableColumnsField, tableGroupingField,
    { key: "window", label: "Window rows", type: "number", help: "Number of rows in the trailing window, including the current row." },
    { key: "duration", label: "Window duration", type: "text", maxLength: 48, help: "Positive duration: ms, s, min, h or d, for example 5min or .5s. Maximum 365 days; fractions must resolve to whole nanoseconds. The interval is (timestamp − duration, timestamp]." },
    { key: "timestamp_column", label: "Timestamp column", type: "text", help: "Timestamps are read in UTC. Each group's time window is computed in stable time order, then original row order is restored." },
    { key: "min_periods", label: "Minimum observations", type: "number", help: "Require this many observed values per column before a statistic is produced. Initial rows remain in the table with empty outputs." },
    { key: "step", label: "Step rows", type: "number", help: "Compute every nth row within each group, starting at the first row. Other rows are retained with empty outputs." },
    ...tableAggregationFields,
  ],
  rows: [
    { key: "operation", label: "Row operation", type: "select", options: ROW_OPERATIONS },
    { ...tableColumnsField, help: "Required for sort, fill and trim. Blank uses every column for duplicate and missing-row checks." },
    { key: "sort_type", label: "Sort values as", type: "select", options: [{ value: "text", label: "Text" }, { value: "numeric", label: "Numbers" }, { value: "datetime", label: "UTC date and time" }] },
    { key: "ascending", label: "Sort direction", type: "select", options: [{ value: "yes", label: "Ascending" }, { value: "no", label: "Descending" }] },
    { key: "nulls", label: "Missing sort values", type: "select", options: [{ value: "last", label: "Put missing values last" }, { value: "first", label: "Put missing values first" }] },
    { key: "offset", label: "Offset", type: "number", help: "Number of initial rows to skip." },
    { key: "limit", label: "Row limit", type: "number", help: "Maximum rows to keep after the offset. Zero keeps no rows." },
    { key: "size", label: "Sample size", type: "number" }, { key: "seed", label: "Random seed", type: "number", help: "The same input, size and seed select the same rows. Selected rows retain their original order." },
    { key: "replacement", label: "Sample with replacement", type: "select", options: [{ value: "no", label: "Select each row at most once" }, { value: "yes", label: "Allow repeated rows" }] },
    { key: "keep", label: "Duplicate rows to keep", type: "select", options: [{ value: "first", label: "Keep the first occurrence" }, { value: "last", label: "Keep the last occurrence" }, { value: "none", label: "Remove every repeated occurrence" }] },
    { key: "value", label: "Fill value", type: "text" }, { key: "value_type", label: "Fill value type", type: "select", options: [{ value: "text", label: "Text" }, { value: "number", label: "Number" }] },
  ],
  summary: [tableColumnsField, tableGroupingField, ...tableAggregationFields],
  math: [
    { key: "expression", label: "Formula", type: "textarea", maxLength: 2000, help: 'Use functions, arithmetic and column names, or col("column name") for any exact column name. Trigonometric angles are in radians unless converted.' },
    { key: "scope", label: "Calculation scope", type: "select", options: [{ value: "row", label: "Each row · append a derived column" }, { value: "column", label: "Whole column · return one summary row" }, { value: "rolling", label: "Rolling window · append a derived column" }] },
    { key: "output_column", label: "Output column", type: "text" },
    { key: "window", label: "Window rows", type: "number", help: "Trailing window including the current row. Row order determines the window; sort the input first if time order matters." },
    { key: "min_periods", label: "Minimum window observations", type: "number", help: "Output stays empty until the window contains this many observations." },
    { key: "invalid", label: "Invalid numeric results", type: "select", options: [{ value: "error", label: "Stop on an invalid result" }, { value: "null", label: "Keep the row with an empty result" }], help: "Real-valued domains apply: for example, square root requires non-negative values and logarithms require positive values." },
    { key: "overwrite", label: "Existing output column", type: "select", options: [{ value: "no", label: "Require a new column name" }, { value: "yes", label: "Replace the existing column" }] },
  ],
  scale: [{ key: "operation", label: "Scaling method", type: "select", options: SCALE_OPERATIONS },
    { key: "columns", label: "Columns", type: "text", help: "Comma-separated numeric feature columns; blank selects eligible numeric columns." }, labelPreservationField, ...scalingFields],
  encode: [{ key: "operation", label: "Encoding method", type: "select", options: ENCODING_OPERATIONS },
    { key: "columns", label: "Columns", type: "text", help: "Comma-separated category columns; blank encodes all eligible non-target columns." }, labelPreservationField, ...encodingFields],
  t_test: statisticalFields({ key: "variant", label: "t-test variant", type: "select", options: [{ value: "welch", label: "Welch · independent, unequal variances" }, { value: "student", label: "Student · independent, equal variances" }, { value: "paired", label: "Paired · matching measurements" }], help: "Normality is checked within each independent group, or on paired differences. Student additionally checks equal variances." }, alternativeField),
  anova: statisticalFields({ key: "variant", label: "ANOVA variant", type: "select", options: [{ value: "welch", label: "Welch · unequal variances" }, { value: "standard", label: "Standard · equal variances" }], help: "Requires at least three independent sample columns. Checks normality per group; standard ANOVA additionally checks equal variances." }),
  mann_whitney: statisticalFields(alternativeField),
  wilcoxon: statisticalFields(alternativeField),
  kruskal_wallis: statisticalFields(),
  chi_square: statisticalFields({ key: "chi_mode", label: "Chi-square input", type: "select", options: [{ value: "categorical", label: "Two categorical columns" }, { value: "contingency", label: "Contingency count columns" }], help: "Categorical columns must describe the same observations in matching row order. A contingency table needs at least two rows and two columns of non-negative integer counts, with no zero margins." }, { key: "correction", label: "Continuity correction", type: "select", options: [{ value: "no", label: "Pearson · no correction" }, { value: "yes", label: "Yates · when degrees of freedom is 1" }], help: "Expected frequencies are checked before testing. Sparse tables may need an exact test instead." }),
  "sql": [
    {
      "key": "query",
      "label": "Query",
      "type": "textarea",
      "help": "Offline preview supports SELECT columns FROM sample_events with optional WHERE column = literal and LIMIT."
    }
  ],
  "csv": [
    {
      "key": "csv",
      "label": "CSV data",
      "type": "textarea",
      "maxLength": 1000000,
      "help": "The first row supplies column names. Offline preview is limited to 1,000 rows."
    }
  ],
  "api": [
    {
      "key": "url",
      "label": "Request URL",
      "type": "text",
      "help": "HTTP(S) JSON endpoint. This block uses GET."
    },
    {
      "key": "records_path",
      "label": "Records path",
      "type": "text",
      "help": "Dot-separated path to a JSON array; blank uses a top-level array."
    },
    {
      "key": "token_env",
      "label": "Bearer-token environment variable",
      "type": "text"
    }
  ],
  "database": [
    {
      "key": "database",
      "label": "Database",
      "type": "text",
      "help": "console, random, or the path of a local SQLite database."
    },
    {
      "key": "query",
      "label": "Read-only SQL",
      "type": "textarea"
    }
  ],
  "raw": [
    {
      "key": "text",
      "label": "Raw log text",
      "type": "textarea",
      "maxLength": 1000000
    },
    {
      "key": "month",
      "label": "Log month",
      "type": "text",
      "help": "YYYY-MM; used when raw lines omit their year."
    },
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    }
  ],
  "parse": [
    {
      "key": "method",
      "label": "Parsing method",
      "type": "select",
      "options": [
        {
          "value": "builtin",
          "label": "Built-in log parser"
        },
        {
          "value": "manual",
          "label": "Manual classification map"
        },
        {
          "value": "regex",
          "label": "Named-capture regular expression"
        },
        {
          "value": "auto_regex",
          "label": "Automatic REGEX discovery"
        },
        {
          "value": "llm",
          "label": "LLM classification"
        },
        {
          "value": "llm_regex",
          "label": "LLM-generated regular expression"
        }
      ]
    },
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    },
    {
      "key": "month",
      "label": "Log month",
      "type": "text",
      "help": "YYYY-MM; used when raw lines omit their year."
    },
    {
      "key": "regex",
      "label": "Parsing regular expression",
      "type": "textarea",
      "help": "Use named capture groups for extracted columns."
    },
    {
      "key": "event_type",
      "label": "Event type",
      "type": "text"
    },
    {
      "key": "classifications",
      "label": "Manual classifications JSON",
      "type": "textarea",
      "help": "A JSON mapping of matched values to classification labels."
    },
    {
      "key": "prompt",
      "label": "Parsing instruction",
      "type": "textarea"
    },
    {
      "key": "provider",
      "label": "LLM provider",
      "type": "select",
      "options": [
        {
          "value": "local",
          "label": "Local model"
        },
        {
          "value": "api",
          "label": "API provider"
        }
      ]
    },
    {
      "key": "endpoint",
      "label": "Model endpoint",
      "type": "text"
    },
    {
      "key": "model",
      "label": "Model",
      "type": "text"
    },
    {
      "key": "token_env",
      "label": "API token environment variable",
      "type": "text",
      "help": "Name of a server environment variable; never put an API token in the pipeline JSON."
    }
  ],
  "transform": [
    {
      "key": "operation",
      "label": "Operation",
      "type": "select",
      "options": [
        {
          "value": "select",
          "label": "Select columns"
        },
        {
          "value": "rename",
          "label": "Rename a column"
        }
      ]
    },
    {
      "key": "columns",
      "label": "Columns to keep",
      "type": "text",
      "help": "Comma-separated names; used by Select columns."
    },
    {
      "key": "column",
      "label": "Original column",
      "type": "text",
      "help": "Used by Rename a column."
    },
    {
      "key": "new_name",
      "label": "New column name",
      "type": "text"
    }
  ],
  "filter": [
    {
      "key": "field",
      "label": "Column",
      "type": "text"
    },
    {
      "key": "operator",
      "label": "Condition",
      "type": "select",
      "options": [
        {
          "value": "equals",
          "label": "Equals"
        },
        {
          "value": "not_equals",
          "label": "Does not equal"
        },
        {
          "value": "contains",
          "label": "Contains"
        },
        {
          "value": "greater_than",
          "label": "Greater than"
        },
        {
          "value": "less_than",
          "label": "Less than"
        }
      ]
    },
    {
      "key": "value",
      "label": "Value",
      "type": "text"
    }
  ],
  "aggregate": [
    {
      "key": "group_by",
      "label": "Group by column",
      "type": "text"
    }
  ],
  "preprocess": [
    {
      "key": "operation",
      "label": "Operation",
      "type": "select",
      "options": [
        {
          "value": "drop_duplicates",
          "label": "Remove duplicate rows"
        },
        {
          "value": "drop_missing",
          "label": "Remove missing values"
        },
        {
          "value": "impute",
          "label": "Fill missing values"
        },
        {
          "value": "standard_scale",
          "label": "Standard scaling"
        },
        {
          "value": "robust_scale",
          "label": "Robust scaling"
        },
        {
          "value": "minmax_scale",
          "label": "Min-max scaling"
        },
        ...SCALE_OPERATIONS.filter((option) => ["maxabs_scale", "l1_normalize", "l2_normalize"].includes(option.value)),
        {
          "value": "one_hot",
          "label": "One-hot encode categories"
        },
        ...ENCODING_OPERATIONS.filter((option) => option.value !== "one_hot"),
        {
          "value": "hash_text",
          "label": "Hash text features"
        },
        {
          "value": "hash_sequence",
          "label": "Hash sequence features"
        },
        {
          "value": "time_features",
          "label": "Extract time features"
        },
        {
          "value": "chronological_split",
          "label": "Chronological split"
        }
      ]
    },
    {
      "key": "columns",
      "label": "Columns",
      "type": "text",
      "help": "Comma-separated column names; blank selects suitable columns automatically."
    },
    {
      "key": "strategy",
      "label": "Imputation strategy",
      "type": "select",
      "options": [
        {
          "value": "median",
          "label": "Median"
        },
        {
          "value": "mean",
          "label": "Mean"
        },
        {
          "value": "most_frequent",
          "label": "Most frequent"
        },
        {
          "value": "constant",
          "label": "Constant"
        }
      ]
    },
    {
      "key": "fill_value",
      "label": "Constant fill value",
      "type": "text"
    },
    {
      "key": "label_column",
      "label": "Label column to preserve",
      "type": "text"
    },
    {
      "key": "text_column",
      "label": "Text column",
      "type": "text"
    },
    {
      "key": "sequence_column",
      "label": "Sequence column",
      "type": "text"
    },
    {
      "key": "timestamp_column",
      "label": "Timestamp column",
      "type": "text"
    },
    {
      "key": "train_fraction",
      "label": "Training fraction",
      "type": "number"
    },
    {
      "key": "validation_fraction",
      "label": "Validation fraction",
      "type": "number"
    },
    {
      "key": "hash_features",
      "label": "Hash features",
      "type": "number"
    },
    ...scalingFields, ...encodingFields,
  ],
  "check": [
    {
      "key": "min_rows",
      "label": "Minimum rows",
      "type": "number"
    },
    {
      "key": "required_columns",
      "label": "Required columns",
      "type": "text",
      "help": "Comma-separated names; required values must be present in every row."
    }
  ],
  "classify": [
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    },
    {
      "key": "month",
      "label": "Log month",
      "type": "text",
      "help": "YYYY-MM; used when raw lines omit their year."
    }
  ],
  "observations": [
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    },
    {
      "key": "view",
      "label": "Observation view",
      "type": "select",
      "options": [
        {
          "value": "individual",
          "label": "Individual events"
        },
        {
          "value": "sessions",
          "label": "Sessions / episodes"
        },
        {
          "value": "host_5min",
          "label": "Five-minute windows"
        },
        {
          "value": "host_behavior_1d",
          "label": "Daily behaviour"
        }
      ]
    }
  ],
  "features": [
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    }
  ],
  "detect": [
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    },
    {
      "key": "detector",
      "label": "Detector",
      "type": "select",
      "options": [
        {
          "value": "isolation_forest",
          "label": "Isolation Forest"
        },
        {
          "value": "robust",
          "label": "Robust deviation"
        },
        {
          "value": "novelty",
          "label": "Novelty"
        },
        {
          "value": "model_zoo",
          "label": "Model zoo"
        }
      ]
    }
  ],
  "sigma": [
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    },
    {
      "key": "yaml",
      "label": "Sigma rule YAML",
      "type": "textarea"
    }
  ],
  "labels": [
    {
      "key": "column",
      "label": "Source column",
      "type": "text"
    },
    {
      "key": "mapping",
      "label": "Label mapping JSON",
      "type": "textarea",
      "help": "Give existing column values readable label names. Original values are preserved for training."
    }
  ],
  "unsupervised": [
    {
      "key": "algorithm",
      "label": "Algorithm",
      "type": "select",
      "options": [
        {
          "value": "isolation_forest",
          "label": "Isolation Forest"
        },
        {
          "value": "local_outlier_factor",
          "label": "Local Outlier Factor"
        },
        {
          "value": "one_class_svm_rbf",
          "label": "One-class SVM / RBF"
        },
        {
          "value": "one_class_svm_linear",
          "label": "One-class SVM / linear"
        },
        {
          "value": "elliptic_envelope",
          "label": "Elliptic envelope"
        },
        {
          "value": "gaussian_mixture",
          "label": "Gaussian mixture"
        },
        {
          "value": "knn_distance",
          "label": "kNN distance"
        },
        {
          "value": "kmeans_distance",
          "label": "k-means distance"
        },
        {
          "value": "pca_reconstruction",
          "label": "PCA reconstruction"
        },
        {
          "value": "svd_reconstruction",
          "label": "SVD reconstruction"
        },
        {
          "value": "hbos",
          "label": "HBOS"
        },
        {
          "value": "ecod",
          "label": "ECOD"
        },
        {
          "value": "autoencoder",
          "label": "Autoencoder"
        },
        {
          "value": "robust",
          "label": "Robust deviation"
        },
        {
          "value": "novelty",
          "label": "Novelty"
        }
      ]
    },
    {
      "key": "columns",
      "label": "Columns",
      "type": "text",
      "help": "Comma-separated column names; blank selects suitable columns automatically."
    },
    {
      "key": "contamination",
      "label": "Expected anomaly fraction",
      "type": "number"
    }
  ],
  "supervised": [
    {
      "key": "algorithm",
      "label": "Algorithm",
      "type": "select",
      "options": [
        {
          "value": "random_forest",
          "label": "Random forest"
        },
        {
          "value": "logistic_regression",
          "label": "Logistic regression"
        },
        {
          "value": "gradient_boosting",
          "label": "Gradient boosting"
        }
      ]
    },
    {
      "key": "label_column",
      "label": "Label column",
      "type": "text"
    },
    {
      "key": "features",
      "label": "Feature columns",
      "type": "text",
      "help": "Comma-separated; blank uses suitable numeric columns."
    },
    {
      "key": "test_fraction",
      "label": "Test fraction",
      "type": "number"
    }
  ],
  "evaluate": [
    {
      "key": "method",
      "label": "Evaluation method",
      "type": "select",
      "options": [
        {
          "value": "classification",
          "label": "Classification"
        },
        {
          "value": "regression",
          "label": "Regression"
        },
        {
          "value": "clustering",
          "label": "Clustering"
        },
        {
          "value": "anomaly",
          "label": "Anomaly detection"
        }
      ]
    },
    {
      "key": "label_column",
      "label": "True-label column",
      "type": "text"
    },
    {
      "key": "prediction_column",
      "label": "Prediction column",
      "type": "text"
    },
    {
      "key": "score_column",
      "label": "Score column",
      "type": "text"
    }
  ],
  "evidence": [
    {
      "key": "source",
      "label": "Log source",
      "type": "select",
      "options": [
        {
          "value": "auth",
          "label": "Authentication"
        },
        {
          "value": "ossec",
          "label": "OSSEC"
        },
        {
          "value": "pf",
          "label": "PF"
        },
        {
          "value": "ipf",
          "label": "IPFilter"
        }
      ]
    }
  ],
  "report": [
    {
      "key": "title",
      "label": "Report title",
      "type": "text"
    }
  ],
  "output": [
    {
      "key": "name",
      "label": "Output name",
      "type": "text"
    }
  ]
};

export const SAMPLE_EVENTS: SampleRow[] = [
  { timestamp: "2026-07-14 09:00:00", host: "sample-host-01", event_type: "SSH_LOGIN_ACCEPTED", username: "sample-operator", source_ip: "192.0.2.10" },
  { timestamp: "2026-07-14 09:01:00", host: "sample-host-01", event_type: "SSH_LOGIN_FAILED", username: "sample-guest", source_ip: "192.0.2.20" },
  { timestamp: "2026-07-14 09:01:05", host: "sample-host-01", event_type: "SSH_LOGIN_FAILED", username: "sample-guest", source_ip: "192.0.2.20" },
  { timestamp: "2026-07-14 09:01:10", host: "sample-host-01", event_type: "SSH_LOGIN_FAILED", username: "sample-guest", source_ip: "192.0.2.20" },
  { timestamp: "2026-07-14 09:02:00", host: "sample-host-02", event_type: "SSH_LOGIN_ACCEPTED", username: "sample-backup", source_ip: "192.0.2.30" },
  { timestamp: "2026-07-14 09:03:00", host: "sample-host-02", event_type: "SSH_DISCONNECTED", username: "sample-backup", source_ip: "192.0.2.30" },
  { timestamp: "2026-07-14 09:04:00", host: "sample-host-03", event_type: "SSH_LOGIN_FAILED", username: "sample-visitor", source_ip: "192.0.2.40" },
  { timestamp: "2026-07-14 09:05:00", host: "sample-host-03", event_type: "SSH_LOGIN_ACCEPTED", username: "sample-operator", source_ip: "192.0.2.10" },
  { timestamp: "2026-07-14 09:06:00", host: "sample-host-01", event_type: "SSH_DISCONNECTED", username: "sample-operator", source_ip: "192.0.2.10" },
  { timestamp: "2026-07-14 09:07:00", host: "sample-host-02", event_type: "SSH_LOGIN_FAILED", username: "sample-visitor", source_ip: "192.0.2.40" },
  { timestamp: "2026-07-14 09:08:00", host: "sample-host-03", event_type: "SSH_DISCONNECTED", username: "sample-operator", source_ip: "192.0.2.10" },
  { timestamp: "2026-07-14 09:09:00", host: "sample-host-02", event_type: "SSH_LOGIN_ACCEPTED", username: "sample-backup", source_ip: "192.0.2.30" },
];

const STATISTICAL_DEFAULTS = { samples: "[]", alpha: "0.05", missing: "reject", design_confirmed: "no", assumption_policy: "strict" };
const DEFAULTS: Record<BlockKind, Record<string, string>> = {
  window: { mode: "rows", columns: "value", aggregations: "mean", group_by: "", window: "3", duration: "5min", timestamp_column: "timestamp", min_periods: "1", step: "1", ddof: "0", missing: "error", prefix: "window", respect_split: "yes" },
  rows: { operation: "sort", columns: "", sort_type: "text", ascending: "yes", nulls: "last", offset: "0", limit: "100", size: "100", seed: "42", replacement: "no", keep: "first", value: "0", value_type: "text" },
  summary: { group_by: "", columns: "value", aggregations: "mean,count", missing: "error", ddof: "0", prefix: "summary", respect_split: "yes" },
  math: { expression: 'col("value") + 1', scope: "row", output_column: "result", window: "3", min_periods: "1", invalid: "error", overwrite: "no" },
  scale: { operation: "minmax_scale", columns: "", label_column: "", range_min: "0", range_max: "1", clip: "no" },
  encode: { operation: "one_hot", columns: "", label_column: "", unknown_policy: "use_unknown", missing_policy: "error", category_order: "{}" },
  t_test: { ...STATISTICAL_DEFAULTS, variant: "welch", alternative: "two-sided" },
  anova: { ...STATISTICAL_DEFAULTS, variant: "welch" },
  mann_whitney: { ...STATISTICAL_DEFAULTS, alternative: "two-sided" },
  wilcoxon: { ...STATISTICAL_DEFAULTS, alternative: "two-sided" },
  kruskal_wallis: { ...STATISTICAL_DEFAULTS },
  chi_square: { ...STATISTICAL_DEFAULTS, chi_mode: "categorical", correction: "no" },
  sql: { query: "SELECT timestamp, host, event_type, username, source_ip\nFROM sample_events\nLIMIT 100" },
  csv: { csv: "host,event_type,lines\nsample-host-01,SSH_LOGIN_FAILED,3\nsample-host-02,SSH_LOGIN_ACCEPTED,1\nsample-host-03,SSH_LOGIN_FAILED,1" },
  api: { url: "", records_path: "", token_env: "" },
  database: { database: "console", query: "SELECT * FROM reviews LIMIT 100" },
  raw: { text: "Jul 14 09:01:00 sample-host-01 sshd[1234]: Failed password for invalid user sample-guest from 192.0.2.20 port 50123 ssh2\nJul 14 09:02:00 sample-host-01 sshd[1235]: Accepted publickey for sample-operator from 192.0.2.10 port 50124 ssh2", month: "2026-07", source: "auth" },
  parse: { method: "builtin", source: "auth", month: "2026-07", regex: "^(?P<event_type>\\S+)\\s+(?P<message>.*)$", event_type: "CUSTOM_EVENT", classifications: "{}", prompt: "Classify each log line and extract its timestamp, host and event type.", provider: "local", endpoint: "http://127.0.0.1:11434", model: "qwen2.5:3b-instruct", token_env: "" },
  transform: { operation: "select", columns: "timestamp, host, event_type, username, source_ip", column: "host", new_name: "server" },
  filter: { field: "event_type", operator: "equals", value: "SSH_LOGIN_FAILED" },
  aggregate: { group_by: "host" },
  preprocess: { operation: "drop_duplicates", columns: "", strategy: "median", fill_value: "0", label_column: "label", text_column: "raw_message", sequence_column: "event_type", timestamp_column: "timestamp", train_fraction: "0.7", validation_fraction: "0.15", hash_features: "64", range_min: "0", range_max: "1", clip: "no", unknown_policy: "use_unknown", missing_policy: "error", category_order: "{}" },
  check: { min_rows: "1", required_columns: "timestamp, host, event_type" },
  classify: { source: "auth", month: "2026-07" }, observations: { source: "auth", view: "sessions" }, features: { source: "auth" },
  detect: { source: "auth", detector: "isolation_forest" }, evidence: { source: "auth" },
  sigma: { source: "auth", yaml: "title: Studio failed login\nstatus: experimental\nlogsource:\n  category: authentication\ndetection:\n  selection:\n    event_type: SSH_LOGIN_FAILED\n  condition: selection\nlevel: medium" },
  labels: { column: "event_type", mapping: '{"SSH_LOGIN_FAILED": "Failed login", "SSH_LOGIN_ACCEPTED": "Accepted login"}' },
  unsupervised: { algorithm: "isolation_forest", columns: "", contamination: "0.05" },
  supervised: { algorithm: "random_forest", label_column: "label", features: "", test_fraction: "0.25" },
  evaluate: { method: "classification", label_column: "label", prediction_column: "prediction", score_column: "score" },
  report: { title: "Pipeline investigation" }, output: { name: "Failed login sample" },
};

export function blockOf(kind: BlockKind): BlockDefinition { return BLOCKS.find((block) => block.kind === kind)!; }
/** The editor permits passthrough recipes between phases; validateDraft resolves their upstream contracts. */
export function compatible(from: BlockKind, to: BlockKind): boolean {
  const output = blockOf(from)?.output, input = blockOf(to)?.input;
  return Boolean(input && output && (input === output || input === "table" && output !== "report" || PASSTHROUGH_KINDS.has(from) && input !== "report"));
}
let nextId = 0;
function identifier(prefix: string): string { return `${prefix}-${globalThis.crypto?.randomUUID?.() ?? `${Date.now().toString(36)}-${++nextId}`}`; }
export function createNode(kind: BlockKind, x: number, y: number): PipelineNode {
  return { id: identifier(kind), kind, x, y, label: blockOf(kind).label, config: { ...DEFAULTS[kind] } };
}
export function emptyDraft(): PipelineDraft { return { version: 1, id: identifier("flow"), name: "Untitled pipeline", nodes: [], edges: [] }; }
export function starterDraft(): PipelineDraft {
  const kinds: BlockKind[] = ["sql", "filter", "check", "output"];
  const nodes = kinds.map((kind, index) => ({ ...createNode(kind, 64 + Math.min(index, 2) * 280, index === 3 ? 288 : 80), id: `starter-${kind}` }));
  return { version: 1, id: identifier("flow"), name: "Authentication sanity check", nodes,
    edges: nodes.slice(1).map((node, i) => ({ id: `starter-edge-${i}`, from: nodes[i].id, to: node.id })) };
}

/** Read an untrusted saved/imported document without requiring a finished or runnable graph. */
export function parseDraft(value: unknown): PipelineDraft {
  const object = (input: unknown, label: string): Record<string, unknown> => {
    if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error(`${label} must be an object.`);
    return input as Record<string, unknown>;
  };
  const text = (input: unknown, label: string, max: number): string => {
    if (typeof input !== "string" || input.length > max) throw new Error(`${label} must be text of at most ${max.toLocaleString("en")} characters.`);
    return input;
  };
  const id = (input: unknown, label: string): string => {
    const result = text(input, label, 120);
    if (!result || !/^[A-Za-z0-9_-]+$/.test(result)) throw new Error(`${label} must contain letters, digits, underscores or hyphens.`);
    return result;
  };
  const data = object(value, "Pipeline draft");
  if (data.version !== 1) throw new Error("This pipeline document version is not supported.");
  if (!Array.isArray(data.nodes) || data.nodes.length > 100) throw new Error("A draft can contain at most 100 blocks.");
  if (!Array.isArray(data.edges) || data.edges.length > 200) throw new Error("A draft can contain at most 200 connections.");
  const nodes = data.nodes.map((entry, index): PipelineNode => {
    const node = object(entry, `Block ${index + 1}`), kind = node.kind as BlockKind;
    if (!BLOCKS.some((definition) => definition.kind === kind)) throw new Error(`Block ${index + 1} has an unsupported type.`);
    for (const key of ["x", "y"]) {
      if (typeof node[key] !== "number" || !Number.isFinite(node[key]) || Math.abs(node[key] as number) > 100_000) throw new Error(`Block ${index + 1} has an invalid ${key} coordinate.`);
    }
    const raw = object(node.config, `Block ${index + 1} settings`), settings = Object.entries(raw);
    if (settings.length > 40) throw new Error(`Block ${index + 1} has too many settings.`);
    const config = Object.fromEntries(settings.map(([key, setting]) => [text(key, "Setting name", 80), text(setting, `Setting ${key.slice(0, 80)}`, kind === "csv" && key === "csv" || kind === "raw" && key === "text" ? 1_000_000 : 20_000)]));
    return { id: id(node.id, "Block ID"), kind, x: node.x as number, y: node.y as number, label: text(node.label, "Block name", 120), config };
  });
  const edges = data.edges.map((entry, index): PipelineEdge => {
    const edge = object(entry, `Connection ${index + 1}`);
    return { id: id(edge.id, "Connection ID"), from: id(edge.from, "Connection source"), to: id(edge.to, "Connection target") };
  });
  const nodeIds = new Set(nodes.map((node) => node.id)), edgeIds = new Set(edges.map((edge) => edge.id));
  if (nodeIds.size !== nodes.length) throw new Error("Block IDs must be unique.");
  if (edgeIds.size !== edges.length) throw new Error("Connection IDs must be unique.");
  if (edges.some((edge) => !nodeIds.has(edge.from) || !nodeIds.has(edge.to))) throw new Error("A connection points to a missing block.");
  return { version: 1, id: id(data.id, "Pipeline ID"), name: text(data.name, "Pipeline name", 120), nodes, edges };
}

const columnsOf = (rows: SampleRow[]): string[] => [...new Set(rows.flatMap((row) => Object.keys(row)))];
const list = (value: string | undefined): string[] => (value ?? "").split(",").map((item) => item.trim()).filter(Boolean);
const fieldName = /^[A-Za-z_][A-Za-z0-9_]*$/;
const isAdapter = (kind: BlockKind) => BACKEND_KINDS.has(kind);
function requireColumns(columns: string[], available: string[], context: string): void {
  const missing = columns.filter((column) => !available.includes(column));
  if (missing.length) throw new Error(`${context}: missing column${missing.length === 1 ? "" : "s"} ${missing.join(", ")}.`);
}

interface ParsedSql { columns: string[] | null; where?: { field: string; value: SampleValue }; limit: number }
function parseSql(query: string): ParsedSql {
  const expression = query.trim().replace(/;\s*$/, "");
  const match = /^SELECT\s+(\*|[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)\s+FROM\s+sample_events(?:\s+WHERE\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*('(?:[^']|'')*'|-?\d+(?:\.\d+)?|NULL|TRUE|FALSE))?(?:\s+LIMIT\s+(\d+))?\s*$/i.exec(expression);
  if (!match) throw new Error("Sample SQL supports SELECT columns FROM sample_events with optional WHERE column = literal and LIMIT. Other SQL needs the future database adapter.");
  let where: ParsedSql["where"];
  if (match[2]) {
    const literal = match[3];
    const value: SampleValue = literal.startsWith("'") ? literal.slice(1, -1).replace(/''/g, "'") : /^null$/i.test(literal) ? null : /^true$/i.test(literal) ? true : /^false$/i.test(literal) ? false : Number(literal);
    where = { field: match[2], value };
  }
  const limit = match[4] === undefined ? 1000 : Number(match[4]);
  if (!Number.isSafeInteger(limit) || limit < 0 || limit > 1000) throw new Error("Sample SQL LIMIT must be between 0 and 1,000.");
  return { columns: match[1] === "*" ? null : list(match[1]), where, limit };
}

interface Table { rows: SampleRow[]; columns: string[] }
function csvTable(text: string, maxRows = 1000): Table {
  if (text.length > 1_000_000) throw new Error("CSV is limited to 1 MB.");
  const records: string[][] = [];
  let row: string[] = [], value = "", quoted = false, closed = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      if (quoted && text[i + 1] === '"') { value += '"'; i++; }
      else if (quoted) { quoted = false; closed = true; }
      else if (value === "" && !closed) quoted = true;
      else throw new Error("CSV quotes must surround an entire value.");
    } else if (ch === "," && !quoted) { row.push(value); value = ""; closed = false; }
    else if ((ch === "\n" || ch === "\r") && !quoted) {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(value); if (row.length > 1 || row.some((cell) => cell !== "")) records.push(row); row = []; value = ""; closed = false;
    } else if (closed && !quoted) throw new Error("CSV has text after a closing quote.");
    else value += ch;
  }
  if (quoted) throw new Error("CSV contains an unclosed quoted value.");
  row.push(value); if (row.length > 1 || row.some((cell) => cell !== "")) records.push(row);
  if (!records.length) throw new Error("CSV needs a header row.");
  const columns = records.shift()!.map((column) => column.trim());
  if (columns.some((column) => !column) || new Set(columns).size !== columns.length) throw new Error("CSV column names must be non-empty and unique.");
  if (records.length > maxRows) throw new Error(`CSV exceeds this execution's ${maxRows.toLocaleString("en")}-row limit.`);
  const rows = records.map((values, i) => {
    if (values.length !== columns.length) throw new Error(`CSV row ${i + 2} has ${values.length} values; expected ${columns.length}.`);
    return Object.fromEntries(columns.map((column, at) => [column, values[at]])) as SampleRow;
  });
  return { rows, columns };
}

/** Sample references name direct upstream blocks; columns are resolved against their real artifacts by Python. */
export function statisticalSamples(node: PipelineNode): StatisticalSample[] {
  let value: unknown;
  try { value = JSON.parse(node.config.samples ?? "[]"); }
  catch { throw new Error("Sample columns must be valid JSON."); }
  if (!Array.isArray(value) || value.length > 20) throw new Error("Choose at most 20 sample columns as a JSON array.");
  const samples = value.map((entry: unknown) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) throw new Error("Each sample needs a source block and column.");
    const sample = entry as Record<string, unknown>;
    if (Object.keys(sample).length !== 2 || !Object.hasOwn(sample, "nodeId") || !Object.hasOwn(sample, "column")) throw new Error("Each sample must contain only its source nodeId and column.");
    if (typeof sample.nodeId !== "string" || !/^[A-Za-z0-9_-]{1,120}$/.test(sample.nodeId)
      || typeof sample.column !== "string" || !sample.column.trim() || sample.column.length > 1000) throw new Error("Each sample needs a valid source block ID and non-empty column name.");
    return { nodeId: sample.nodeId, column: sample.column };
  });
  if (new Set(samples.map((sample) => JSON.stringify([sample.nodeId, sample.column]))).size !== samples.length) throw new Error("Select each source column only once.");
  return samples;
}

export function fieldApplicable(node: PipelineNode, key: string): boolean {
  const operation = node.config.operation;
  if (node.kind === "window") {
    if (["window", "step"].includes(key)) return node.config.mode === "rows";
    if (["duration", "timestamp_column"].includes(key)) return node.config.mode === "time";
  }
  if ((node.kind === "window" || node.kind === "summary") && key === "ddof") return (node.config.aggregations || "").split(",").some((aggregation) => ["std", "var"].includes(aggregation.trim()));
  if (node.kind === "rows") {
    if (["sort_type", "ascending", "nulls"].includes(key)) return operation === "sort";
    if (["offset", "limit"].includes(key)) return operation === "slice";
    if (["size", "seed", "replacement"].includes(key)) return operation === "sample";
    if (key === "keep") return operation === "deduplicate";
    if (["value", "value_type"].includes(key)) return operation === "fill_missing";
    if (key === "columns") return !["slice", "sample"].includes(operation);
  }
  if (node.kind === "math" && ["window", "min_periods"].includes(key)) return node.config.scope === "rolling";
  if (["preprocess", "scale", "encode"].includes(node.kind)) {
    if (["range_min", "range_max", "clip"].includes(key)) return operation === "minmax_scale";
    if (key === "category_order") return operation === "ordinal_encode";
    if (["unknown_policy", "missing_policy"].includes(key)) return ENCODING_OPERATIONS.some((item) => item.value === operation);
  }
  if (node.kind === "preprocess") {
    if (key === "strategy") return operation === "impute";
    if (key === "fill_value") return operation === "impute" && node.config.strategy === "constant";
    if (key === "text_column") return operation === "hash_text";
    if (key === "sequence_column") return operation === "hash_sequence";
    if (key === "timestamp_column") return ["time_features", "chronological_split"].includes(operation);
    if (["train_fraction", "validation_fraction"].includes(key)) return operation === "chronological_split";
    if (key === "hash_features") return ["hash_text", "hash_sequence"].includes(operation);
    if (key === "columns") return !["hash_text", "hash_sequence", "time_features", "chronological_split"].includes(operation);
  }
  return true;
}

function configIssues(node: PipelineNode): string[] {
  const c = node.config, errors: string[] = [];
  const required = (key: string, label: string) => { if (!c[key]?.trim()) errors.push(`${label} is required.`); };
  const jsonObject = (key: string, label: string) => {
    try {
      const value: unknown = JSON.parse(c[key] ?? "");
      if (!value || typeof value !== "object" || Array.isArray(value)) errors.push(`${label} must be a JSON object.`);
    } catch { errors.push(`${label} must be valid JSON.`); }
  };
  const fraction = (key: string, label: string, minimum: number, maximum: number) => {
    if (!c[key]?.trim() || !Number.isFinite(Number(c[key])) || Number(c[key]) < minimum || Number(c[key]) > maximum) errors.push(`${label} must be between ${minimum} and ${maximum}.`);
  };
  const url = (key: string, label: string) => {
    try { if (!["http:", "https:"].includes(new URL(c[key]).protocol)) throw new Error(); }
    catch { errors.push(`${label} must be an HTTP or HTTPS URL.`); }
  };
  if (!node.label.trim()) errors.push("Give this block a name.");
  const whole = (key: string, label: string, minimum: number, maximum: number) => {
    if (!c[key]?.trim() || !Number.isSafeInteger(Number(c[key])) || Number(c[key]) < minimum || Number(c[key]) > maximum) errors.push(`${label} must be a whole number from ${minimum.toLocaleString("en")} to ${maximum.toLocaleString("en")}.`);
  };
  if (TABLE_TRANSFORM_KINDS.has(node.kind)) {
    const columns = (c.columns || "").split(",").map((column) => column.trim()).filter(Boolean);
    const groups = (c.group_by || "").split(",").map((column) => column.trim()).filter(Boolean);
    if (fieldApplicable(node, "columns") && (new Set(columns).size !== columns.length || columns.length > 50)) errors.push("Choose at most 50 distinct columns.");
    if (node.kind !== "rows") {
      if (!columns.length) errors.push("Choose at least one numeric column.");
      if (new Set(groups).size !== groups.length || groups.length > 50) errors.push("Choose at most 50 distinct grouping columns.");
      if (columns.some((column) => ["__split", "label_name"].includes(column))) errors.push("Numeric transformations cannot use target-label or split-marker columns.");
      if (node.kind === "window" && columns.some((column) => groups.includes(column))) errors.push("Window measurements and grouping columns must be different.");
      const aggregations = (c.aggregations || "").split(",").map((aggregation) => aggregation.trim()).filter(Boolean);
      if (!aggregations.length || aggregations.length > 8 || new Set(aggregations).size !== aggregations.length || aggregations.some((aggregation) => !TABLE_AGGREGATIONS.includes(aggregation))) errors.push("Choose distinct aggregations from count, sum, mean, median, min, max, std and var.");
      if (!/^[A-Za-z_][A-Za-z0-9_]{0,59}$/.test(c.prefix || "")) errors.push("Output prefix must be an identifier of at most 60 characters.");
    }
    if (node.kind === "rows") {
      if (["sort", "fill_missing", "trim"].includes(c.operation) && !columns.length) errors.push("Choose columns for this row operation.");
      if (["fill_missing", "trim"].includes(c.operation) && columns.some((column) => ["__split", "label_name"].includes(column))) errors.push("Filling and trimming cannot change target-label or split-marker columns.");
      if (c.operation === "slice") { whole("offset", "Offset", 0, 100000); whole("limit", "Row limit", 0, 100000); }
      if (c.operation === "sample") { whole("size", "Sample size", 0, 100000); whole("seed", "Random seed", 0, 4294967295); }
      if (c.operation === "fill_missing" && c.value_type === "number" && (!c.value?.trim() || !Number.isFinite(Number(c.value)))) errors.push("A numeric fill value must be a finite number.");
    }
    if (node.kind === "window") {
      if (c.mode === "rows") { whole("window", "Window rows", 1, 10000); whole("step", "Step rows", 1, 10000); }
      whole("min_periods", "Minimum observations", 1, c.mode === "rows" && Number.isSafeInteger(Number(c.window)) ? Number(c.window) : 100000);
      if (c.mode === "time") {
        required("timestamp_column", "Timestamp column");
        try {
          const duration = c.duration || "";
          const match = /^(\d+(?:\.\d+)?|\.\d+)(ms|s|min|h|d)$/.exec(duration);
          if (!match || duration.length > 48) throw new Error();
          const [integer, fraction = ""] = match[1].split(".");
          const units: Record<string, bigint> = { ms: 1000000n, s: 1000000000n, min: 60000000000n, h: 3600000000000n, d: 86400000000000n };
          const numerator = BigInt(`${integer || "0"}${fraction}`) * units[match[2]], denominator = 10n ** BigInt(fraction.length);
          if (numerator % denominator || numerator / denominator < 1n || numerator / denominator > 365n * units.d) throw new Error();
        } catch { errors.push("Window duration must be positive ms, s, min, h or d, at least one whole nanosecond and at most 365 days."); }
      }
    }
  }
  if (node.kind === "math") {
    required("expression", "Formula");
    if ((c.expression?.length ?? 0) > 2000) errors.push("Formula must contain at most 2,000 characters.");
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,119}$/.test(c.output_column || "") || c.output_column === "__split") errors.push("Output column must be an identifier of at most 120 characters and cannot be __split.");
    if (c.scope === "rolling") {
      const window = Number(c.window), minimum = Number(c.min_periods);
      if (!c.window?.trim() || !Number.isSafeInteger(window) || window < 1 || window > 10000) errors.push("Window rows must be a whole number from 1 to 10,000.");
      if (!c.min_periods?.trim() || !Number.isSafeInteger(minimum) || minimum < 1 || minimum > window) errors.push("Minimum window observations must be a whole number from 1 to the window size.");
    }
  }
  if (["preprocess", "scale", "encode"].includes(node.kind)) {
    if ([...SCALE_OPERATIONS, ...ENCODING_OPERATIONS].some((operation) => operation.value === c.operation)) {
      const columns = (c.columns || "").split(",").map((column) => column.trim()).filter(Boolean);
      if (new Set(columns).size !== columns.length) errors.push("Select each preprocessing column only once.");
      if (columns.includes("__split") || c.label_column && columns.includes(c.label_column)) errors.push("Preprocessing cannot transform the target label column or __split marker.");
    }
    if (c.operation === "minmax_scale") {
      const minimum = c.range_min ?? "0", maximum = c.range_max ?? "1";
      if (!minimum.trim() || !maximum.trim() || !Number.isFinite(Number(minimum)) || !Number.isFinite(Number(maximum)) || Number(minimum) >= Number(maximum)) errors.push("Range minimum and maximum must be finite numbers, with minimum less than maximum.");
    }
    if (c.operation === "ordinal_encode") {
      try {
        const order: unknown = JSON.parse(c.category_order ?? "{}");
        if (!order || typeof order !== "object" || Array.isArray(order) || !Object.keys(order).length || Object.keys(order).length > 500) throw new Error();
        for (const [column, values] of Object.entries(order)) {
          if (!column.trim() || !Array.isArray(values) || !values.length || values.length > 500 || values.some((value) => value !== null && !["string", "number", "boolean"].includes(typeof value) || typeof value === "number" && !Number.isFinite(value))) throw new Error();
          const keys = values.map((value) => value === null || typeof value === "string" && !value.trim() ? "missing:" : `category:${value === true ? "True" : value === false ? "False" : String(value)}`);
          if (new Set(keys).size !== keys.length) throw new Error();
        }
        const columns = (c.columns || "").split(",").map((column) => column.trim()).filter(Boolean);
        if (columns.some((column) => !(column in order))) throw new Error();
      } catch { errors.push("Category order must map each selected column to a non-empty ordered list of 1–500 distinct scalar categories."); }
    }
  }
  if (STATISTICAL_KINDS.has(node.kind)) {
    try {
      const samples = statisticalSamples(node), count = samples.length;
      const exactlyTwo = ["t_test", "mann_whitney", "wilcoxon"].includes(node.kind) || node.kind === "chi_square" && c.chi_mode === "categorical";
      if (exactlyTwo && count !== 2) errors.push("This test requires exactly two sample columns.");
      else if (node.kind === "anova" && count < 3) errors.push("ANOVA requires at least three sample columns.");
      else if (!exactlyTwo && node.kind !== "anova" && count < 2) errors.push("This test requires at least two sample columns.");
    } catch (error) { errors.push(error instanceof Error ? error.message : String(error)); }
    if (!c.alpha?.trim() || !Number.isFinite(Number(c.alpha)) || Number(c.alpha) <= 0 || Number(c.alpha) >= 1) errors.push("Significance level must be strictly between 0 and 1.");
    if (c.design_confirmed !== "yes") errors.push("Confirm the study design and required independent observations or matching pairs before testing.");
  }
  if (node.kind === "sql") { try { parseSql(c.query ?? ""); } catch (error) { errors.push(String((error as Error).message)); } }
  if (node.kind === "csv") { try { csvTable(c.csv ?? "", 100_000); } catch (error) { errors.push(String((error as Error).message)); } }
  if (node.kind === "api") url("url", "API address");
  if (node.kind === "database") { required("database", "Database"); required("query", "Read-only SQL query"); }
  if (node.kind === "raw") required("text", "Raw log text");
  if (["raw", "classify"].includes(node.kind) || node.kind === "parse" && c.method === "builtin") {
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(c.month ?? "")) errors.push("Log month must use YYYY-MM.");
  }
  if (node.kind === "parse") {
    if (c.method === "regex") required("regex", "Parsing regular expression");
    if (c.method === "manual") jsonObject("classifications", "Manual classifications");
    if (["llm", "llm_regex"].includes(c.method)) { required("prompt", "Parsing instruction"); required("model", "Model"); url("endpoint", "Model endpoint"); }
  }
  if (c.token_env && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(c.token_env)) errors.push("The token setting must name a server environment variable.");
  if (node.kind === "filter") {
    required("field", "Filter column");
    if (!["equals", "not_equals", "contains", "greater_than", "less_than"].includes(c.operator)) errors.push("Choose a filter condition.");
    if (["greater_than", "less_than"].includes(c.operator) && (!c.value?.trim() || !Number.isFinite(Number(c.value)))) errors.push("A numeric filter needs a numeric value.");
  }
  if (node.kind === "transform") {
    if (c.operation === "select") required("columns", "Columns to keep");
    else if (c.operation === "rename") { required("column", "Original column"); required("new_name", "New column name"); }
    else errors.push("Choose a column transformation.");
  }
  if (node.kind === "aggregate") { required("group_by", "Grouping column"); if (c.group_by === "count") errors.push("Choose a grouping column other than count; count is the output measure."); }
  if (node.kind === "check") {
    if (!c.min_rows?.trim() || !Number.isSafeInteger(Number(c.min_rows)) || Number(c.min_rows) < 0 || Number(c.min_rows) > 100_000) errors.push("Minimum rows must be a whole number from 0 to 100,000.");
  }
  if (node.kind === "preprocess") {
    if (["hash_text", "hash_sequence"].includes(c.operation)) {
      required(c.operation === "hash_text" ? "text_column" : "sequence_column", c.operation === "hash_text" ? "Text column" : "Sequence column");
      if (!Number.isInteger(Number(c.hash_features)) || Number(c.hash_features) < 8 || Number(c.hash_features) > 4096) errors.push("Hash features must be a whole number from 8 to 4,096.");
    }
    if (["time_features", "chronological_split"].includes(c.operation)) required("timestamp_column", "Timestamp column");
    if (c.operation === "chronological_split") {
      fraction("train_fraction", "Training fraction", 0.1, 0.9);
      if (!c.validation_fraction?.trim() || !Number.isFinite(Number(c.validation_fraction)) || Number(c.validation_fraction) < 0 || Number(c.train_fraction) + Number(c.validation_fraction) >= 1) errors.push("Validation fraction must be non-negative and leave a non-empty test split.");
    }
  }
  if (node.kind === "sigma") required("yaml", "Sigma rule");
  if (node.kind === "labels") { required("column", "Source column"); jsonObject("mapping", "Label mapping"); }
  if (node.kind === "unsupervised") fraction("contamination", "Expected anomaly fraction", 0.001, 0.5);
  if (node.kind === "supervised") { required("label_column", "Label column"); fraction("test_fraction", "Test fraction", 0.1, 0.5); }
  if (node.kind === "evaluate") {
    if (["classification", "regression"].includes(c.method)) required("label_column", "True-label column");
    if (c.method === "anomaly") required("score_column", "Score column");
    else required("prediction_column", "Prediction column");
  }
  if (node.kind === "output") required("name", "Output name");
  if (node.kind === "report") required("title", "Report title");
  for (const field of BLOCK_FIELDS[node.kind]) {
    const applicable = fieldApplicable(node, field.key)
      && !(node.kind === "parse" && field.key === "provider" && !["llm", "llm_regex"].includes(c.method))
      && !(node.kind === "parse" && field.key === "source" && c.method !== "builtin");
    const legacyDefault = node.kind === "preprocess" && ["clip", "unknown_policy", "missing_policy"].includes(field.key) ? DEFAULTS.preprocess[field.key] : undefined;
    if (applicable && field.type === "select" && field.options && !field.options.some((option) => option.value === (c[field.key] ?? legacyDefault))) errors.push(`Choose a valid ${field.label.toLowerCase()}.`);
  }
  return [...new Set(errors)];
}

export function validateDraft(draft: PipelineDraft): ValidationResult {
  const issues: FlowIssue[] = [];
  const error = (message: string, nodeId?: string) => issues.push({ severity: "error", message, nodeId });
  const warning = (message: string, nodeId?: string) => issues.push({ severity: "warning", message, nodeId });
  if (!draft.name.trim()) error("Give the pipeline a name.");
  if (!draft.nodes.length) error("Add a source block to start a pipeline.");
  const byId = new Map<string, PipelineNode>();
  for (const node of draft.nodes) {
    if (byId.has(node.id)) error("Block IDs must be unique.", node.id);
    byId.set(node.id, node);
    if (!blockOf(node.kind)) { error("This draft contains an unknown block type.", node.id); continue; }
    if (!Number.isFinite(node.x) || !Number.isFinite(node.y)) error("Block coordinates must be finite numbers.", node.id);
    for (const message of configIssues(node)) error(message, node.id);
  }
  const incoming = new Map(draft.nodes.map((node) => [node.id, [] as string[]]));
  const outgoing = new Map(draft.nodes.map((node) => [node.id, [] as string[]]));
  const edgeIds = new Set<string>(), pairs = new Set<string>();
  for (const edge of draft.edges) {
    if (edgeIds.has(edge.id)) error("Connection IDs must be unique.");
    edgeIds.add(edge.id);
    const from = byId.get(edge.from), to = byId.get(edge.to), pair = `${edge.from}\u0000${edge.to}`;
    if (!from || !to) { error("A connection points to a missing block."); continue; }
    if (pairs.has(pair)) error("Remove the duplicate connection.", edge.to);
    pairs.add(pair);
    incoming.get(edge.to)!.push(edge.from); outgoing.get(edge.from)!.push(edge.to);
    if (from.id === to.id) error("A block cannot connect to itself.", to.id);
  }
  for (const node of draft.nodes) {
    const definition = blockOf(node.kind);
    if (!definition) continue;
    const inputs = incoming.get(node.id)!;
    if (definition.input && (STATISTICAL_KINDS.has(node.kind) ? inputs.length < 1 : inputs.length !== 1)) error(inputs.length ? "This block accepts one incoming connection. Merge blocks are not available yet." : "Connect an upstream block to this input.", node.id);
    if (!definition.input && inputs.length) error("Source blocks cannot have incoming connections.", node.id);
    if (STATISTICAL_KINDS.has(node.kind)) {
      try {
        const samples = statisticalSamples(node);
        if (samples.some((sample) => !inputs.includes(sample.nodeId))) error("Every sample must reference a directly connected input block.", node.id);
        if (inputs.some((source) => !samples.some((sample) => sample.nodeId === source))) error("Choose at least one sample column from every connected input block, or remove the unused connection.", node.id);
      } catch { /* malformed sample settings are reported by configIssues */ }
    }
    if (!outgoing.get(node.id)!.length && !["output", "report"].includes(node.kind)) warning("This branch has no output block.", node.id);
  }
  if (draft.nodes.length) {
    const connected = new Set<string>(), queue = [draft.nodes[0].id];
    while (queue.length) {
      const id = queue.shift()!; if (connected.has(id)) continue; connected.add(id);
      queue.push(...incoming.get(id)!, ...outgoing.get(id)!);
    }
    if (connected.size !== byId.size) warning("The canvas has disconnected branches. Connect them or keep each workflow in its own draft.");
  }
  const degree = new Map([...incoming].map(([id, entries]) => [id, entries.length]));
  const ready = draft.nodes.filter((node) => degree.get(node.id) === 0).map((node) => node.id), order: string[] = [];
  while (ready.length) {
    const id = ready.shift()!; order.push(id);
    for (const target of outgoing.get(id)!) { degree.set(target, degree.get(target)! - 1); if (degree.get(target) === 0) ready.push(target); }
  }
  if (order.length !== byId.size) error("The pipeline contains a cycle. Connections must flow in one direction.");
  // Row-preserving recipes retain the upstream phase contract rather than erasing events or features.
  const contracts = new Map<string, DataContract>();
  for (const id of order) {
    const node = byId.get(id)!, definition = blockOf(node.kind);
    if (!definition) continue;
    const source = incoming.get(id)?.[0], upstream = source ? contracts.get(source) : undefined;
    contracts.set(id, PASSTHROUGH_KINDS.has(node.kind) && upstream ? upstream : definition.output);
  }
  for (const edge of draft.edges) {
    const from = byId.get(edge.from), to = byId.get(edge.to);
    if (!from || !to || !blockOf(to.kind)) continue;
    const output = contracts.get(from.id), input = blockOf(to.kind).input;
    if (output && !(input === output || input === "table" && output !== "report")) error(`${from.label} outputs ${output}; ${to.label} needs ${input ?? "no input"}.`, to.id);
  }
  return { valid: !issues.some((issue) => issue.severity === "error"), issues, order };
}

function execute(node: PipelineNode, upstream?: Table): { table: Table; message: string } {
  const c = node.config;
  if (node.kind === "sql") {
    const query = parseSql(c.query);
    const columns = query.columns ?? columnsOf(SAMPLE_EVENTS);
    requireColumns([...columns, ...(query.where ? [query.where.field] : [])], columnsOf(SAMPLE_EVENTS), "SQL query");
    const rows = SAMPLE_EVENTS.filter((row) => !query.where || row[query.where.field] === query.where.value).slice(0, query.limit)
      .map((row) => Object.fromEntries(columns.map((column) => [column, row[column]])));
    return { table: { rows, columns }, message: `${rows.length} rows from the built-in sample database.` };
  }
  if (node.kind === "csv") { const table = csvTable(c.csv); return { table, message: `${table.rows.length} rows parsed from the configured CSV.` }; }
  if (!upstream) throw new Error("No upstream sample data is available.");
  const rows = upstream.rows.map((row) => ({ ...row })), available = upstream.columns;
  if (node.kind === "filter") {
    requireColumns([c.field], available, "Filter");
    const kept = rows.filter((row) => {
      const value = row[c.field];
      if (c.operator === "equals") return String(value ?? "") === c.value;
      if (c.operator === "not_equals") return String(value ?? "") !== c.value;
      if (c.operator === "contains") return String(value ?? "").includes(c.value);
      if (value === null || String(value).trim() === "" || !Number.isFinite(Number(value))) return false;
      return c.operator === "greater_than" ? Number(value) > Number(c.value) : Number(value) < Number(c.value);
    });
    return { table: { rows: kept, columns: available }, message: `Kept ${kept.length} of ${rows.length} rows.` };
  }
  if (node.kind === "transform") {
    if (c.operation === "select") {
      const columns = list(c.columns); requireColumns(columns, available, "Select columns");
      if (new Set(columns).size !== columns.length) throw new Error("Select each column only once.");
      return { table: { rows: rows.map((row) => Object.fromEntries(columns.map((column) => [column, row[column]]))), columns }, message: `Selected ${columns.length} columns.` };
    }
    requireColumns([c.column], available, "Rename column");
    if (!fieldName.test(c.new_name)) throw new Error("The new column name must start with a letter or underscore and contain only letters, digits or underscores.");
    if (c.column !== c.new_name && available.includes(c.new_name)) throw new Error(`Column ${c.new_name} already exists.`);
    const columns = available.map((column) => column === c.column ? c.new_name : column);
    return { table: { rows: rows.map((row) => Object.fromEntries(available.map((column) => [column === c.column ? c.new_name : column, row[column]]))), columns }, message: `Renamed ${c.column} to ${c.new_name}.` };
  }
  if (node.kind === "aggregate") {
    requireColumns([c.group_by], available, "Group & count");
    const groups = new Map<string, { value: SampleValue; count: number }>();
    for (const row of rows) {
      const value = row[c.group_by], key = JSON.stringify(value), group = groups.get(key);
      if (group) group.count++; else groups.set(key, { value, count: 1 });
    }
    return { table: { rows: [...groups.values()].map((group) => ({ [c.group_by]: group.value, count: group.count })), columns: [c.group_by, "count"] }, message: `${rows.length} rows grouped into ${groups.size} values.` };
  }
  if (node.kind === "check") {
    const required = list(c.required_columns); requireColumns(required, available, "Sanity check");
    if (rows.length < Number(c.min_rows)) throw new Error(`Sanity check expected at least ${c.min_rows} rows; received ${rows.length}.`);
    const empty = rows.filter((row) => required.some((column) => row[column] === null || String(row[column]).trim() === "")).length;
    if (empty) throw new Error(`Sanity check found ${empty} rows with empty required values.`);
    return { table: { rows, columns: available }, message: `${rows.length} rows passed; ${required.length} required columns have values.` };
  }
  if (node.kind === "output") return { table: { rows, columns: available }, message: `${c.name}: ${rows.length} sample rows ready to inspect.` };
  throw new Error("This phase adapter is not connected to the pipeline runner yet.");
}

export function previewDraft(draft: PipelineDraft): PipelinePreview {
  const validation = validateDraft(draft), issues = [...validation.issues], results: PreviewResult[] = [];
  if (!validation.valid) return { ...validation, results, rows: [] };
  const tables = new Map<string, Table>(), nodes = new Map(draft.nodes.map((node) => [node.id, node]));
  for (const id of validation.order) {
    const node = nodes.get(id)!, incoming = draft.edges.filter((edge) => edge.to === id);
    if (isAdapter(node.kind) || incoming.some((edge) => !tables.has(edge.from))) {
      const message = isAdapter(node.kind) ? "This operator requires backend execution; the offline sample preview did not run it." : "Upstream block did not produce sample data.";
      if (isAdapter(node.kind)) issues.push({ severity: "warning", nodeId: id, message });
      results.push({ nodeId: id, rows: 0, columns: [], sample: [], status: "skipped", message });
      continue;
    }
    try {
      const { table, message } = execute(node, incoming.length ? tables.get(incoming[0].from) : undefined);
      tables.set(id, table);
      results.push({ nodeId: id, rows: table.rows.length, columns: table.columns, sample: table.rows.slice(0, 20), status: "passed", message });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      issues.push({ severity: "error", nodeId: id, message });
      results.push({ nodeId: id, rows: 0, columns: [], sample: [], status: "failed", message });
    }
  }
  const leaves = validation.order.filter((id) => !draft.edges.some((edge) => edge.from === id));
  const rows = leaves.flatMap((id) => tables.get(id)?.rows ?? []);
  return { valid: !issues.some((issue) => issue.severity === "error"), issues, order: validation.order, results, rows };
}
