import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { BACKEND_KINDS, BLOCK_FIELDS, BLOCKS, ENCODING_OPERATIONS, ROW_OPERATIONS, SCALE_OPERATIONS, SAMPLE_EVENTS, STATISTICAL_KINDS, TABLE_TRANSFORM_KINDS, compatible, createNode, emptyDraft, fieldApplicable, parseDraft, previewDraft, starterDraft, statisticalSamples, validateDraft } from "../src/pipeline-flow.ts";

function chain(kinds) {
  const draft = emptyDraft();
  draft.nodes = kinds.map((kind, i) => ({ ...createNode(kind, i * 280, 100), id: `node-${i}` }));
  draft.edges = draft.nodes.slice(1).map((node, i) => ({ id: `edge-${i}`, from: draft.nodes[i].id, to: node.id }));
  return draft;
}
const errors = (draft) => validateDraft(draft).issues.filter((issue) => issue.severity === "error").map((issue) => issue.message).join("\n");

function statisticalFlow(kind, refs = [["source-a", "x"], ["source-b", "x"]]) {
  const draft = emptyDraft();
  const sources = ["source-a", "source-b"].map((id, i) => ({ ...createNode("csv", i * 280, 0), id,
    config: { csv: "x,y\n1,2\n2,4\n3,5\n4,8\n5,9\n6,10" } }));
  const statistic = { ...createNode(kind, 560, 100), id: "test" };
  statistic.config.samples = JSON.stringify(refs.map(([nodeId, column]) => ({ nodeId, column })));
  statistic.config.design_confirmed = "yes";
  draft.nodes = [...sources, statistic, { ...createNode("output", 840, 100), id: "result" }];
  draft.edges = [{ id: "source-a-test", from: "source-a", to: "test" }, { id: "source-b-test", from: "source-b", to: "test" },
    { id: "test-result", from: "test", to: "result" }];
  return draft;
}

test("starter executes in dependency order and leaves its inputs unchanged", () => {
  const draft = starterDraft(), before = JSON.stringify(draft), sample = JSON.stringify(SAMPLE_EVENTS), result = previewDraft(draft);
  assert.equal(result.valid, true);
  assert.deepEqual(result.order, draft.nodes.map((node) => node.id));
  assert.deepEqual(result.results.map((step) => step.rows), [12, 5, 5, 5]);
  assert.ok(result.results.every((step) => step.status === "passed"));
  assert.ok(result.rows.every((row) => row.event_type === "SSH_LOGIN_FAILED"));
  assert.equal(JSON.stringify(draft), before);
  assert.equal(JSON.stringify(SAMPLE_EVENTS), sample);
});

test("SELECT supports projection, equality, escaped literals and LIMIT", () => {
  const draft = chain(["sql", "output"]);
  draft.nodes[0].config.query = "SELECT host, event_type FROM sample_events WHERE event_type = 'SSH_LOGIN_FAILED' LIMIT 2;";
  const result = previewDraft(draft);
  assert.equal(result.valid, true);
  assert.equal(result.rows.length, 2);
  assert.deepEqual(Object.keys(result.rows[0]), ["host", "event_type"]);
  draft.nodes[0].config.query = "SELECT * FROM sample_events WHERE username = 'sample''operator' LIMIT 2";
  assert.equal(previewDraft(draft).rows.length, 0);
});

test("unsupported SQL and writes are refused", () => {
  for (const query of ["DELETE FROM sample_events", "SELECT * FROM other_table", "SELECT * FROM sample_events; DROP TABLE sample_events", "SELECT * FROM sample_events JOIN users ON 1=1", "SELECT * FROM sample_events LIMIT 1001", "SELECT * FROM sample_events ORDER BY host"]) {
    const draft = chain(["sql", "output"]); draft.nodes[0].config.query = query;
    assert.equal(validateDraft(draft).valid, false, query);
    assert.equal(previewDraft(draft).results.length, 0, query);
  }
});

test("empty query results retain column schema for downstream checks", () => {
  const draft = starterDraft(); draft.nodes[0].config.query = "SELECT * FROM sample_events LIMIT 0"; draft.nodes[2].config.min_rows = "0";
  const result = previewDraft(draft);
  assert.equal(result.valid, true); assert.equal(result.rows.length, 0); assert.ok(result.results[3].columns.includes("event_type"));
});

test("missing SQL columns fail and downstream blocks are skipped", () => {
  const draft = chain(["sql", "output"]); draft.nodes[0].config.query = "SELECT nonexistent FROM sample_events";
  const result = previewDraft(draft);
  assert.equal(result.valid, false); assert.equal(result.results[0].status, "failed"); assert.equal(result.results[1].status, "skipped");
  assert.match(result.results[0].message, /missing column/);
});

test("CSV supports quoted commas, escaped quotes, newlines and aggregation", () => {
  const draft = chain(["csv", "aggregate", "output"]);
  draft.nodes[0].config.csv = 'host,note\r\nsample-host-01,"a,b"\r\nsample-host-01,"a ""quoted"" value"\r\nsample-host-02,"two\nlines"';
  const result = previewDraft(draft);
  assert.equal(result.valid, true);
  assert.deepEqual(result.rows, [{ host: "sample-host-01", count: 2 }, { host: "sample-host-02", count: 1 }]);
  assert.equal(result.results[0].sample[1].note, 'a "quoted" value');
});

test("malformed CSV does not silently lose columns", () => {
  for (const csv of ['host,host\na,b', 'host,note\na', 'host,note\na,"unfinished', 'host,note\na,"closed"extra']) {
    const draft = chain(["csv", "output"]); draft.nodes[0].config.csv = csv; assert.equal(validateDraft(draft).valid, false);
  }
});

test("transform checks rename collisions and preserves selected column order", () => {
  const draft = chain(["sql", "transform", "output"]); draft.nodes[1].config = { operation: "select", columns: "event_type, host" };
  let result = previewDraft(draft); assert.equal(result.valid, true); assert.deepEqual(result.results[1].columns, ["event_type", "host"]);
  draft.nodes[1].config = { operation: "rename", column: "host", new_name: "server" };
  result = previewDraft(draft); assert.equal(result.valid, true); assert.equal(result.rows[0].server, "sample-host-01"); assert.equal(result.rows[0].host, undefined);
  draft.nodes[1].config.new_name = "event_type"; assert.equal(previewDraft(draft).valid, false);
});

test("sanity-check failures stop their downstream branch", () => {
  const draft = starterDraft(); draft.nodes[2].config.min_rows = "6";
  let result = previewDraft(draft); assert.equal(result.valid, false); assert.equal(result.results[2].status, "failed"); assert.equal(result.results[3].status, "skipped");
  const blank = chain(["csv", "check", "output"]); blank.nodes[0].config.csv = "host,note\nsample-host-01,"; blank.nodes[1].config = { min_rows: "1", required_columns: "host, note" };
  result = previewDraft(blank); assert.equal(result.valid, false); assert.match(result.results[1].message, /empty required values/);
  blank.nodes[0].config.csv = "host,note\n,";
  result = previewDraft(blank); assert.equal(result.valid, false); assert.match(result.results[1].message, /empty required values/);
});

test("numeric filters do not interpret empty cells as zero", () => {
  const draft = chain(["csv", "filter", "output"]); draft.nodes[0].config.csv = "host,lines\nsample-host-01,\nsample-host-02,2\nsample-host-03,10";
  draft.nodes[1].config = { field: "lines", operator: "greater_than", value: "3" };
  assert.deepEqual(previewDraft(draft).rows, [{ host: "sample-host-03", lines: "10" }]);
});

test("cycles, missing inputs, multiple inputs, missing blocks and duplicate edges are detected", () => {
  const cycle = chain(["filter", "check"]); cycle.edges.push({ id: "back", from: "node-1", to: "node-0" }); assert.match(errors(cycle), /cycle/);
  assert.match(errors(chain(["filter"])), /upstream/);
  const multi = chain(["sql", "check"]); multi.nodes.push({ ...createNode("sql", 0, 0), id: "second-source" }); multi.edges.push({ id: "extra", from: "second-source", to: "node-1" }); assert.match(errors(multi), /one incoming/);
  const missing = chain(["sql", "output"]); missing.edges[0].from = "gone"; assert.match(errors(missing), /missing block/);
  const duplicate = chain(["sql", "output"]); duplicate.edges.push({ ...duplicate.edges[0], id: "second-edge" }); assert.match(errors(duplicate), /duplicate connection/);
});

test("phase contracts reject wrong inputs and previews never invent detections", () => {
  assert.equal(compatible("sql", "detect"), false); assert.equal(compatible("classify", "observations"), true); assert.match(errors(chain(["sql", "detect"])), /needs features/);
  const result = previewDraft(chain(["sql", "classify", "observations", "features", "detect", "evidence", "report"]));
  assert.equal(result.valid, true); assert.equal(result.results[0].status, "passed"); assert.ok(result.results.slice(1).every((step) => step.status === "skipped"));
  assert.deepEqual(result.rows, []); assert.ok(result.issues.some((issue) => issue.severity === "warning"));
});

test("disconnected workflows are disclosed and empty drafts are incomplete", () => {
  const draft = starterDraft(); draft.nodes.push(createNode("csv", 0, 0)); assert.ok(validateDraft(draft).issues.some((issue) => /disconnected/.test(issue.message)));
  assert.equal(validateDraft(emptyDraft()).valid, false);
});

test("parseDraft restores by value and permits incomplete drafts", () => {
  const draft = starterDraft(), restored = parseDraft(JSON.parse(JSON.stringify(draft))); assert.deepEqual(restored, draft);
  restored.nodes[0].config.query = ""; assert.notEqual(draft.nodes[0].config.query, ""); assert.deepEqual(parseDraft(emptyDraft()).nodes, []);
  const unfinished = starterDraft(); unfinished.nodes[2].config = {}; assert.equal(validateDraft(parseDraft(unfinished)).valid, false);
});

test("parseDraft bounds versions, counts, strings, coordinates, kinds and setting types", () => {
  const edits = [
    (draft) => { draft.version = 2; }, (draft) => { draft.nodes = Array(101).fill(draft.nodes[0]); }, (draft) => { draft.edges = Array(201).fill(draft.edges[0]); },
    (draft) => { draft.name = "x".repeat(121); }, (draft) => { draft.nodes[0].x = Infinity; }, (draft) => { draft.nodes[0].y = 100001; },
    (draft) => { draft.nodes[0].kind = "execute-code"; }, (draft) => { draft.nodes[0].config.query = "x".repeat(20001); }, (draft) => { draft.nodes[0].config.query = {}; },
    (draft) => { draft.nodes[0].id = "<script>"; },
  ];
  for (const edit of edits) { const draft = starterDraft(); edit(draft); assert.throws(() => parseDraft(draft)); }
  assert.throws(() => parseDraft(null)); assert.throws(() => parseDraft([])); assert.equal(new Set(BLOCKS.map((block) => block.kind)).size, BLOCKS.length);
});

test("the execution catalog covers sources, parsing, preprocessing, models, evaluation and outputs", () => {
  assert.deepEqual([...new Set(BLOCKS.map((block) => block.category))], ["Sources & Parsing", "Preprocessing & Features", "Models", "Evaluation", "Outputs"]);
  for (const block of BLOCKS) {
    assert.equal(block.executor, `studio.${block.kind}`);
    assert.ok(Array.isArray(BLOCK_FIELDS[block.kind]));
    assert.equal(parseDraft(chain([block.kind])).nodes[0].kind, block.kind);
  }
  for (const kind of ["api", "database", "raw", "parse", "preprocess", "sigma", "labels", "unsupervised", "supervised", "evaluate"]) assert.equal(BACKEND_KINDS.has(kind), true);
  for (const kind of ["sql", "csv", "transform", "filter", "aggregate", "check", "output"]) assert.equal(BACKEND_KINDS.has(kind), false);
});

test("model workflows connect and offline preview explicitly defers backend execution", () => {
  const supervised = chain(["csv", "preprocess", "labels", "supervised", "evaluate", "output"]);
  assert.ok(Object.values(JSON.parse(supervised.nodes[2].config.mapping)).every((meaning) => typeof meaning === "string"));
  assert.equal(validateDraft(supervised).valid, true);
  assert.equal(validateDraft(supervised).issues.filter((issue) => issue.severity === "warning").length, 0);
  const result = previewDraft(supervised);
  assert.equal(result.valid, true);
  assert.equal(result.results[0].status, "passed");
  assert.ok(result.results.slice(1).every((step) => step.status === "skipped"));
  assert.match(result.results[1].message, /requires backend execution/);
  const unsupervised = chain(["csv", "unsupervised", "check", "evaluate", "output"]);
  unsupervised.nodes[3].config.method = "anomaly";
  assert.equal(validateDraft(unsupervised).valid, true);
});

test("row-preserving recipes retain phase contracts but do not invent them", () => {
  assert.equal(compatible("filter", "observations"), true);
  assert.equal(validateDraft(chain(["raw", "classify", "filter", "check", "preprocess", "observations", "features", "detect"])).valid, true);
  assert.match(errors(chain(["sql", "filter", "observations"])), /outputs table.*needs events/);
  assert.match(errors(chain(["sql", "preprocess", "detect"])), /outputs table.*needs features/);
});

test("source configuration checks addresses, environment names, log dates and SQL presence", () => {
  const api = chain(["api", "output"]);
  assert.match(errors(api), /HTTP or HTTPS/);
  api.nodes[0].config.url = "https://example.invalid/records";
  api.nodes[0].config.token_env = "STUDIO_API_TOKEN";
  assert.equal(validateDraft(api).valid, true);
  api.nodes[0].config.url = "file:///private/file";
  assert.equal(validateDraft(api).valid, false);
  api.nodes[0].config.url = "https://example.invalid/records"; api.nodes[0].config.token_env = "secret token value";
  assert.match(errors(api), /environment variable/);
  const raw = chain(["raw", "output"]); raw.nodes[0].config.month = "2026-13"; assert.match(errors(raw), /YYYY-MM/);
  raw.nodes[0].config.month = "2026-07"; raw.nodes[0].config.text = ""; assert.match(errors(raw), /Raw log text is required/);
  const db = chain(["database", "output"]); db.nodes[0].config.query = ""; assert.match(errors(db), /SQL query is required/);
});

test("manual, regex and LLM parsers validate only their applicable settings", () => {
  const draft = chain(["raw", "parse", "output"]), parser = draft.nodes[1];
  parser.config = { method: "manual", classifications: '{"failure": "LOGIN_FAILED"}' };
  assert.equal(validateDraft(draft).valid, true);
  parser.config.classifications = "[]"; assert.match(errors(draft), /JSON object/);
  parser.config = { method: "regex", regex: "(?P<message>.*)" }; assert.equal(validateDraft(draft).valid, true);
  parser.config.regex = ""; assert.match(errors(draft), /regular expression is required/);
  parser.config = { method: "auto_regex" }; assert.equal(validateDraft(draft).valid, true);
  parser.config = { method: "llm", provider: "api", endpoint: "https://example.invalid/v1", model: "example-model", prompt: "Classify these rows", token_env: "EXAMPLE_MODEL_TOKEN" };
  assert.equal(validateDraft(draft).valid, true);
  parser.config.endpoint = ""; assert.match(errors(draft), /Model endpoint/);
});

test("preprocessing validates split fractions and feature dimensions", () => {
  const draft = chain(["csv", "preprocess", "output"]), config = draft.nodes[1].config;
  config.operation = "chronological_split"; config.train_fraction = "0.8"; config.validation_fraction = "0.3";
  assert.match(errors(draft), /leave a non-empty test split/);
  config.validation_fraction = "0.1"; assert.equal(validateDraft(draft).valid, true);
  config.operation = "hash_text"; config.hash_features = "1"; assert.match(errors(draft), /Hash features/);
  config.hash_features = "128"; assert.equal(validateDraft(draft).valid, true);
  config.operation = "drop_duplicates"; delete config.strategy; assert.equal(validateDraft(draft).valid, true);
});

test("modelling and evaluation reject invalid fractions or missing labels", () => {
  const unsupervised = chain(["csv", "unsupervised", "output"]);
  unsupervised.nodes[1].config.contamination = "0"; assert.match(errors(unsupervised), /anomaly fraction/);
  unsupervised.nodes[1].config.contamination = "0.51"; assert.match(errors(unsupervised), /anomaly fraction/);
  const supervised = chain(["csv", "supervised", "evaluate", "output"]);
  supervised.nodes[1].config.label_column = ""; assert.match(errors(supervised), /Label column is required/);
  supervised.nodes[1].config.label_column = "label"; supervised.nodes[1].config.test_fraction = "1"; assert.match(errors(supervised), /Test fraction/);
  supervised.nodes[1].config.test_fraction = "0.25"; supervised.nodes[2].config.label_column = ""; assert.match(errors(supervised), /True-label column is required/);
});

test("large source payloads can import while ordinary settings remain bounded", () => {
  const raw = chain(["raw", "output"]); raw.nodes[0].config.text = "x".repeat(1_000_000); assert.equal(parseDraft(raw).nodes[0].config.text.length, 1_000_000);
  raw.nodes[0].config.text += "x"; assert.throws(() => parseDraft(raw));
  const csv = chain(["csv", "output"]); csv.nodes[0].config.csv = "host\n" + "sample-host\n".repeat(1001);
  assert.equal(parseDraft(csv).nodes[0].kind, "csv"); assert.equal(validateDraft(csv).valid, true);
  const result = previewDraft(csv); assert.equal(result.valid, false); assert.match(result.results[0].message, /1,000-row limit/);
});

test("imports refuse duplicate identities and invisible connections", () => {
  const node = starterDraft(); node.nodes[1].id = node.nodes[0].id; assert.throws(() => parseDraft(node), /Block IDs must be unique/);
  const edge = starterDraft(); edge.edges[1].id = edge.edges[0].id; assert.throws(() => parseDraft(edge), /Connection IDs must be unique/);
  const dangling = starterDraft(); dangling.edges.push({ id: "invisible", from: "gone-from", to: "gone-to" }); assert.throws(() => parseDraft(dangling), /missing block/);
});

test("numeric configuration boundaries agree with the backend execution limits", () => {
  const supervised = chain(["csv", "supervised", "output"]);
  for (const value of ["0.1", "0.5"]) { supervised.nodes[1].config.test_fraction = value; assert.equal(validateDraft(supervised).valid, true); }
  for (const value of ["0.09", "0.51"]) { supervised.nodes[1].config.test_fraction = value; assert.equal(validateDraft(supervised).valid, false); }
  const unsupervised = chain(["csv", "unsupervised", "output"]);
  unsupervised.nodes[1].config.contamination = "0.001"; assert.equal(validateDraft(unsupervised).valid, true);
  unsupervised.nodes[1].config.contamination = "0.0009"; assert.equal(validateDraft(unsupervised).valid, false);
  const preprocessing = chain(["csv", "preprocess", "output"]), config = preprocessing.nodes[1].config;
  config.operation = "hash_text"; config.hash_features = "8"; assert.equal(validateDraft(preprocessing).valid, true);
  config.hash_features = "7"; assert.equal(validateDraft(preprocessing).valid, false);
  config.operation = "chronological_split"; config.validation_fraction = "0";
  for (const value of ["0.1", "0.9"]) { config.train_fraction = value; assert.equal(validateDraft(preprocessing).valid, true); }
  for (const value of ["0.09", "0.91"]) { config.train_fraction = value; assert.equal(validateDraft(preprocessing).valid, false); }
  const sanity = starterDraft(); sanity.nodes[2].config.min_rows = "100000";
  assert.equal(validateDraft(sanity).valid, true); assert.equal(previewDraft(sanity).valid, false);
  sanity.nodes[2].config.min_rows = "100001"; assert.equal(validateDraft(sanity).valid, false);
});

test("six statistical transformations have distinct icons, fields and explicit backend execution", () => {
  const kinds = ["t_test", "anova", "mann_whitney", "wilcoxon", "kruskal_wallis", "chi_square"];
  assert.deepEqual([...STATISTICAL_KINDS], kinds);
  assert.equal(new Set(kinds.map((kind) => BLOCKS.find((block) => block.kind === kind).icon)).size, 6);
  for (const kind of kinds) {
    const block = BLOCKS.find((entry) => entry.kind === kind), node = createNode(kind, 0, 0);
    assert.equal(block.category, "Preprocessing & Features");
    assert.equal(block.input, "table"); assert.equal(block.output, "metrics");
    assert.equal(block.executor, `studio.${kind}`); assert.equal(BACKEND_KINDS.has(kind), true);
    assert.equal(node.config.assumption_policy, "strict"); assert.equal(node.config.design_confirmed, "no");
    assert.deepEqual(statisticalSamples(node), []);
    for (const key of ["samples", "alpha", "missing", "design_confirmed", "assumption_policy"]) assert.ok(BLOCK_FIELDS[kind].some((field) => field.key === key));
  }
});

test("statistical nodes accept multiple dataset inputs and ANOVA requires three sample columns", () => {
  for (const kind of ["t_test", "mann_whitney", "wilcoxon", "kruskal_wallis", "chi_square"]) {
    const draft = statisticalFlow(kind), validation = validateDraft(draft);
    assert.equal(validation.valid, true, `${kind}: ${errors(draft)}`);
    assert.deepEqual(validation.order, ["source-a", "source-b", "test", "result"]);
    assert.deepEqual(parseDraft(draft), draft);
  }
  const anova = statisticalFlow("anova");
  assert.match(errors(anova), /at least three sample columns/);
  anova.nodes[2].config.samples = JSON.stringify([{ nodeId: "source-a", column: "x" }, { nodeId: "source-a", column: "y" }, { nodeId: "source-b", column: "x" }]);
  assert.equal(validateDraft(anova).valid, true, errors(anova));
});

test("several selected sample columns may come from a single connected dataset", () => {
  const draft = statisticalFlow("t_test", [["source-a", "x"], ["source-a", "y"]]);
  draft.nodes.splice(1, 1); draft.edges = draft.edges.filter((edge) => edge.from !== "source-b");
  assert.equal(validateDraft(draft).valid, true, errors(draft));
  draft.nodes[1].config.variant = "paired";
  assert.equal(validateDraft(draft).valid, true, errors(draft));
});

test("sample selection rejects duplicate, missing, indirect and unused source references", () => {
  const settings = ["not json", "{}", "[null]", '[{"nodeId":"source-a","column":""}]',
    JSON.stringify([{ nodeId: "source-a", column: "x", hidden: "unsupported setting" }, { nodeId: "source-b", column: "x" }]),
    JSON.stringify([{ nodeId: "source-a", column: "x" }, { nodeId: "source-a", column: "x" }]),
    JSON.stringify([{ nodeId: "source-a", column: "x" }, { nodeId: "not-connected", column: "x" }]),
    JSON.stringify([{ nodeId: "source-a", column: "x" }, { nodeId: "source-a", column: "y" }]),
    JSON.stringify(Array.from({ length: 21 }, (_, i) => ({ nodeId: "source-a", column: `x${i}` }))),
  ];
  for (const samples of settings) {
    const draft = statisticalFlow("t_test"); draft.nodes[2].config.samples = samples;
    assert.equal(validateDraft(draft).valid, false, samples);
  }
  const indirect = statisticalFlow("t_test");
  indirect.nodes.push({ ...createNode("filter", 300, 100), id: "intermediate" });
  indirect.edges[0].to = "intermediate"; indirect.edges.push({ id: "intermediate-test", from: "intermediate", to: "test" });
  assert.match(errors(indirect), /directly connected input/);
  const unused = statisticalFlow("t_test", [["source-a", "x"], ["source-a", "y"]]);
  assert.match(errors(unused), /every connected input/);
});

test("statistical settings require a confirmed design, valid options and a bounded significance level", () => {
  for (const [key, value] of [["alpha", "0"], ["alpha", "1"], ["alpha", "NaN"], ["alpha", "Infinity"], ["alpha", ""],
    ["missing", "guess"], ["variant", "z-test"], ["alternative", "either"], ["assumption_policy", "ignore"], ["design_confirmed", "no"]]) {
    const draft = statisticalFlow("t_test"); draft.nodes[2].config[key] = value;
    assert.equal(validateDraft(draft).valid, false, `${key}=${value}`);
  }
  const draft = statisticalFlow("t_test"); draft.nodes[2].config.design_confirmed = "no";
  assert.match(errors(draft), /Confirm the study design/);
  for (const variant of ["welch", "student", "paired"]) { draft.nodes[2].config.variant = variant; draft.nodes[2].config.design_confirmed = "yes"; assert.equal(validateDraft(draft).valid, true); }
  const chi = statisticalFlow("chi_square"); chi.nodes[2].config.chi_mode = "contingency";
  assert.equal(validateDraft(chi).valid, true); chi.nodes[2].config.chi_mode = "raw scores"; assert.equal(validateDraft(chi).valid, false);
});

test("multi-input statistical branches still enforce graph contracts and cycle prevention", () => {
  const draft = statisticalFlow("t_test");
  draft.edges.push({ id: "cycle", from: "test", to: "source-a" });
  assert.match(errors(draft), /cycle/);
  const incompatible = statisticalFlow("t_test");
  incompatible.nodes[0] = { ...createNode("report", 0, 0), id: "source-a" };
  assert.match(errors(incompatible), /outputs report.*needs table/);
  const ordinary = chain(["csv", "check"]); ordinary.nodes.push({ ...createNode("csv", 0, 0), id: "second-source" });
  ordinary.edges.push({ id: "second-input", from: "second-source", to: ordinary.nodes[1].id });
  assert.match(errors(ordinary), /one incoming connection/);
});

test("offline previews never invent test probabilities or downstream results", () => {
  const draft = statisticalFlow("t_test"), before = JSON.stringify(draft), result = previewDraft(draft);
  assert.equal(result.valid, true);
  assert.deepEqual(result.results.map((entry) => entry.status), ["passed", "passed", "skipped", "skipped"]);
  assert.match(result.results[2].message, /requires backend execution/);
  assert.deepEqual(result.rows, []); assert.equal(JSON.stringify(draft), before);
  assert.ok(result.issues.some((issue) => issue.nodeId === "test" && issue.severity === "warning"));
});

test("math, normalization and encoding blocks share the transformation catalog and defer numeric execution", () => {
  for (const kind of ["math", "scale", "encode"]) {
    const draft = chain(["csv", kind, "output"]);
    assert.equal(validateDraft(draft).valid, true, kind);
    assert.equal(BACKEND_KINDS.has(kind), true);
    assert.equal(BLOCKS.find((block) => block.kind === kind).category, "Preprocessing & Features");
    assert.equal(parseDraft(draft).nodes[1].kind, kind);
    const preview = previewDraft(draft);
    assert.equal(preview.valid, true);
    assert.deepEqual(preview.results.map((item) => item.status), ["passed", "skipped", "skipped"]);
    assert.deepEqual(preview.rows, []);
    assert.match(preview.results[1].message, /requires backend execution/);
  }
  assert.equal(new Set(["math", "scale", "encode"].map((kind) => BLOCKS.find((block) => block.kind === kind).icon)).size, 3);
});

test("the function library documents every real function with an editable example and domain guidance", () => {
  const catalog = JSON.parse(readFileSync(new URL("../../shared/math-functions.json", import.meta.url), "utf8"));
  assert.ok(catalog.functions.length >= 50);
  assert.equal(new Set(catalog.functions.map((item) => item.id)).size, catalog.functions.length);
  for (const entry of catalog.functions) {
    for (const key of ["id", "label", "category", "signature", "example", "description"]) assert.equal(typeof entry[key], "string", `${entry.id}.${key}`);
    assert.ok(entry.signature.startsWith(`${entry.id}(`));
    assert.ok(entry.example.includes(`${entry.id}(`));
  }
  assert.deepEqual(catalog.constants.map((item) => item.id), ["pi", "e", "tau"]);
  assert.ok(catalog.functions.some((item) => /radians/i.test(item.description)));
});

test("math validates names, formula limits, scope and only applicable rolling-window settings", () => {
  const draft = chain(["csv", "math", "output"]), node = draft.nodes[1];
  node.config.expression = 'sqrt(col("signal level")) + sin(pi / 2)';
  assert.equal(validateDraft(draft).valid, true);
  node.config.window = "bad"; node.config.min_periods = "bad";
  assert.equal(fieldApplicable(node, "window"), false);
  assert.equal(validateDraft(draft).valid, true);
  node.config.scope = "rolling";
  assert.equal(fieldApplicable(node, "window"), true);
  assert.match(errors(draft), /Window rows/);
  node.config.window = "3"; node.config.min_periods = "4";
  assert.match(errors(draft), /Minimum window observations/);
  node.config.min_periods = "2"; assert.equal(validateDraft(draft).valid, true);
  for (const value of ["0", "1.5", "10001"]) { node.config.window = value; assert.equal(validateDraft(draft).valid, false); }
  node.config.window = "3";
  for (const value of ["", "__split", "a b", "x".repeat(121)]) { node.config.output_column = value; assert.equal(validateDraft(draft).valid, false); }
  node.config.output_column = "adjusted_value";
  node.config.expression = ""; assert.match(errors(draft), /Formula is required/);
  node.config.expression = "x".repeat(2001); assert.match(errors(draft), /2,000/);
  node.config.expression = 'col("value")'; node.config.invalid = "guess"; assert.match(errors(draft), /invalid numeric results/);
  node.config.invalid = "error"; node.config.overwrite = "maybe"; assert.match(errors(draft), /existing output column/);
});

test("normalization offers six methods, validates ranges and protects label and split columns", () => {
  const draft = chain(["csv", "scale", "output"]), node = draft.nodes[1];
  assert.equal(SCALE_OPERATIONS.length, 6);
  for (const method of SCALE_OPERATIONS) { node.config.operation = method.value; assert.equal(validateDraft(draft).valid, true, method.value); }
  node.config.operation = "minmax_scale";
  node.config.range_min = "1"; node.config.range_max = "1"; assert.match(errors(draft), /minimum less than maximum/);
  node.config.range_min = "NaN"; assert.equal(validateDraft(draft).valid, false);
  node.config.operation = "l2_normalize"; node.config.clip = "invalid";
  assert.equal(fieldApplicable(node, "range_min"), false);
  assert.equal(validateDraft(draft).valid, true);
  node.config.columns = "x,x"; assert.match(errors(draft), /only once/);
  node.config.columns = "__split"; assert.match(errors(draft), /split marker/);
  node.config.columns = "target"; node.config.label_column = "target"; assert.match(errors(draft), /target label/);
});

test("categorical encoders require valid policies and explicit unique ordinal orders", () => {
  const draft = chain(["csv", "encode", "output"]), node = draft.nodes[1];
  assert.equal(ENCODING_OPERATIONS.length, 4);
  node.config.category_order = "not json";
  assert.equal(fieldApplicable(node, "category_order"), false);
  assert.equal(validateDraft(draft).valid, true);
  node.config.operation = "ordinal_encode"; node.config.columns = "priority";
  assert.equal(fieldApplicable(node, "category_order"), true);
  for (const value of ["[]", "{}", '{"priority":[]}', '{"priority":["low","low"]}', '{"priority":[null,""]}', '{"other":["low"]}']) {
    node.config.category_order = value; assert.equal(validateDraft(draft).valid, false, value);
  }
  node.config.category_order = '{"priority":["low","medium","high"]}'; assert.equal(validateDraft(draft).valid, true);
  node.config.category_order = '{"priority":[1,2,3,null]}'; assert.equal(validateDraft(draft).valid, true);
  node.config.unknown_policy = "ignore"; assert.match(errors(draft), /unknown categories/);
  node.config.unknown_policy = "use_unknown"; node.config.missing_policy = "guess"; assert.match(errors(draft), /missing categories/);
});

test("generic preprocessing keeps old drafts valid while exposing only relevant new settings", () => {
  const draft = chain(["csv", "preprocess", "output"]), node = draft.nodes[1];
  delete node.config.clip; delete node.config.unknown_policy; delete node.config.missing_policy;
  for (const operation of ["standard_scale", "minmax_scale", "maxabs_scale", "l1_normalize", "l2_normalize", "one_hot", "label_encode", "frequency_encode"]) {
    node.config.operation = operation; assert.equal(validateDraft(draft).valid, true, operation);
  }
  node.config.operation = "drop_duplicates";
  assert.equal(fieldApplicable(node, "strategy"), false);
  assert.equal(fieldApplicable(node, "hash_features"), false);
  assert.equal(fieldApplicable(node, "unknown_policy"), false);
  node.config.operation = "impute"; node.config.strategy = "constant";
  assert.equal(fieldApplicable(node, "fill_value"), true);
  node.config.strategy = "median"; assert.equal(fieldApplicable(node, "fill_value"), false);
});

test("scalers and encoders preserve event contracts while whole-column maths remains tabular", () => {
  const preserving = chain(["raw", "parse", "scale", "encode", "observations", "features", "detect"]);
  assert.equal(validateDraft(preserving).valid, true);
  const collapsing = chain(["raw", "parse", "math", "observations"]);
  collapsing.nodes[2].config.scope = "column";
  assert.match(errors(collapsing), /outputs table.*needs events/);
  assert.equal(compatible("scale", "observations"), true);
  assert.equal(compatible("encode", "observations"), true);
  assert.equal(compatible("math", "observations"), false);
});

test("window, row operations and grouped summaries register distinct blocks and defer real results", () => {
  const icons = new Set();
  for (const kind of TABLE_TRANSFORM_KINDS) {
    const draft = chain(["csv", kind, "output"]);
    if (kind === "rows") draft.nodes[1].config.columns = "value";
    assert.equal(validateDraft(draft).valid, true, kind);
    assert.equal(BACKEND_KINDS.has(kind), true);
    assert.equal(parseDraft(draft).nodes[1].kind, kind);
    icons.add(BLOCKS.find((block) => block.kind === kind).icon);
    const preview = previewDraft(draft);
    assert.deepEqual(preview.results.map((step) => step.status), ["passed", "skipped", "skipped"]);
    assert.deepEqual(preview.rows, []);
  }
  assert.equal(icons.size, 3);
});

test("row windows bound widths, steps and minimum observations without validating unused time settings", () => {
  const draft = chain(["csv", "window", "output"]), node = draft.nodes[1];
  node.config.duration = "not a duration"; node.config.timestamp_column = "";
  assert.equal(validateDraft(draft).valid, true);
  assert.equal(fieldApplicable(node, "window"), true);
  assert.equal(fieldApplicable(node, "duration"), false);
  for (const key of ["window", "step"]) {
    for (const value of ["0", "1.5", "10001", ""]) {
      const before = node.config[key]; node.config[key] = value;
      assert.equal(validateDraft(draft).valid, false, `${key}=${value}`); node.config[key] = before;
    }
  }
  node.config.min_periods = "4"; assert.match(errors(draft), /Minimum observations/);
  node.config.min_periods = "3"; assert.equal(validateDraft(draft).valid, true);
  node.config.mode = "expanding"; node.config.window = "bad"; node.config.step = "0";
  node.config.min_periods = "100000"; assert.equal(validateDraft(draft).valid, true);
  assert.equal(fieldApplicable(node, "step"), false);
  node.config.min_periods = "100001"; assert.equal(validateDraft(draft).valid, false);
});

test("time windows accept exact positive fixed durations and require a timestamp column", () => {
  const draft = chain(["csv", "window", "output"]), node = draft.nodes[1];
  node.config.mode = "time"; node.config.window = "bad"; node.config.step = "bad";
  for (const duration of ["5min", ".5s", "1.5h", "0.000001ms", "365d"]) {
    node.config.duration = duration; assert.equal(validateDraft(draft).valid, true, duration);
  }
  for (const duration of ["0s", "-1s", "1month", "1e3s", "0.0000001ms", "365.000001d", "366d", "1", ""]) {
    node.config.duration = duration; assert.match(errors(draft), /Window duration/, duration);
  }
  node.config.duration = "2min"; node.config.timestamp_column = "";
  assert.match(errors(draft), /Timestamp column is required/);
  assert.equal(fieldApplicable(node, "timestamp_column"), true);
  assert.equal(fieldApplicable(node, "step"), false);
});

test("window and summary measurements, aggregations and output prefixes are explicit and bounded", () => {
  for (const kind of ["window", "summary"]) {
    const draft = chain(["csv", kind, "output"]), node = draft.nodes[1];
    for (const columns of ["", "value,value", "__split", "label_name", Array.from({ length: 51 }, (_, i) => `x${i}`).join(",")]) {
      node.config.columns = columns; assert.equal(validateDraft(draft).valid, false, `${kind}:${columns}`);
    }
    node.config.columns = "value";
    for (const aggregations of ["", "mean,mean", "average", "sum,count,eval"]) {
      node.config.aggregations = aggregations; assert.match(errors(draft), /distinct aggregations/);
    }
    node.config.aggregations = "count,sum,mean,median,min,max,std,var";
    assert.equal(validateDraft(draft).valid, true);
    for (const prefix of ["", "bad-name", "1numeric", "p".repeat(61)]) {
      node.config.prefix = prefix; assert.match(errors(draft), /Output prefix/);
    }
    node.config.prefix = "result"; node.config.group_by = "host,host";
    assert.match(errors(draft), /distinct grouping columns/);
  }
});

test("statistical conventions and split policies apply only where relevant", () => {
  const draft = chain(["csv", "window", "output"]), node = draft.nodes[1];
  node.config.ddof = "unused";
  assert.equal(fieldApplicable(node, "ddof"), false);
  assert.equal(validateDraft(draft).valid, true);
  node.config.aggregations = "mean,std";
  assert.equal(fieldApplicable(node, "ddof"), true);
  assert.match(errors(draft), /variance degrees of freedom/);
  node.config.ddof = "1"; assert.equal(validateDraft(draft).valid, true);
  node.config.missing = "guess"; assert.match(errors(draft), /missing numeric values/);
  node.config.missing = "omit"; node.config.respect_split = "maybe"; assert.match(errors(draft), /keep data splits separate/);
});

test("row operations validate selected operation settings and preserve unused settings", () => {
  const draft = chain(["csv", "rows", "output"]), node = draft.nodes[1];
  assert.match(errors(draft), /Choose columns/);
  for (const operation of ROW_OPERATIONS) {
    node.config.operation = operation.value; node.config.columns = "value";
    assert.equal(validateDraft(draft).valid, true, operation.value);
  }
  node.config.operation = "slice"; node.config.columns = ""; node.config.sort_type = "unused"; node.config.value_type = "unused";
  assert.equal(validateDraft(draft).valid, true);
  for (const key of ["offset", "limit"]) {
    node.config[key] = "0"; assert.equal(validateDraft(draft).valid, true);
    node.config[key] = "100001"; assert.equal(validateDraft(draft).valid, false); node.config[key] = "0";
  }
  node.config.operation = "sample";
  node.config.seed = "4294967295"; node.config.size = "0"; assert.equal(validateDraft(draft).valid, true);
  for (const seed of ["-1", "1.5", "4294967296"]) { node.config.seed = seed; assert.equal(validateDraft(draft).valid, false, seed); }
  node.config.seed = "42"; node.config.size = "100001"; assert.equal(validateDraft(draft).valid, false);
  node.config.operation = "made_up"; assert.match(errors(draft), /valid row operation/);
});

test("row cell changes protect split and target columns and numeric fills reject non-finite values", () => {
  const draft = chain(["csv", "rows", "output"]), node = draft.nodes[1];
  for (const operation of ["fill_missing", "trim"]) {
    node.config.operation = operation;
    for (const columns of ["", "__split", "label_name"]) { node.config.columns = columns; assert.equal(validateDraft(draft).valid, false); }
  }
  node.config.operation = "fill_missing"; node.config.columns = "value"; node.config.value_type = "number";
  for (const value of ["", "NaN", "Infinity", "not numeric"]) { node.config.value = value; assert.match(errors(draft), /finite number/); }
  node.config.value = "-1.5"; assert.equal(validateDraft(draft).valid, true);
  node.config.value_type = "text"; node.config.value = ""; assert.equal(validateDraft(draft).valid, true);
});

test("row/window phase contracts remain intact while summaries collapse to tables and single inputs stay enforced", () => {
  const preserving = chain(["raw", "parse", "window", "rows", "observations"]);
  preserving.nodes.find((node) => node.kind === "rows").config.columns = "host";
  assert.equal(validateDraft(preserving).valid, true);
  const summary = chain(["raw", "parse", "summary", "observations"]);
  assert.match(errors(summary), /outputs table.*needs events/);
  assert.equal(compatible("window", "observations"), true);
  assert.equal(compatible("rows", "observations"), true);
  assert.equal(compatible("summary", "observations"), false);
  const window = chain(["csv", "window", "output"]);
  window.nodes[1].config.group_by = "value"; assert.match(errors(window), /must be different/);
  const grouped = chain(["csv", "summary", "output"]);
  grouped.nodes[1].config.group_by = "value"; assert.equal(validateDraft(grouped).valid, true);
  const secondSource = { ...createNode("csv", 0, 0), id: "second-source" };
  grouped.nodes.push(secondSource); grouped.edges.push({ id: "second-input", from: secondSource.id, to: grouped.nodes[1].id });
  assert.match(errors(grouped), /one incoming/);
});
