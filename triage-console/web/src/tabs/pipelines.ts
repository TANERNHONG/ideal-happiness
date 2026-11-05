// Adjacent development workspace. Portable flow documents are planned here and executed by registered Python
// operators; the existing console's review data and trained DAD models are independent from experiment artifacts.
import "../pipeline-studio.css";
import { clear, h, svg, table, type Child } from "../dom";
import { icon } from "../icons";
import { api, qs } from "../api";
import { sqlApi } from "../sql-lock";
import { state } from "../state";
import mathCatalog from "../../../shared/math-functions.json";
import {
  BLOCKS, BLOCK_FIELDS, ENCODING_OPERATIONS, ROW_OPERATIONS, SCALE_OPERATIONS, STATISTICAL_KINDS, TABLE_TRANSFORM_KINDS, blockOf, compatible, createNode, emptyDraft, fieldApplicable, parseDraft, starterDraft, validateDraft,
  type BlockDefinition, type BlockKind, type PipelineDraft, type PipelineNode, type PipelinePreview, type PreviewResult,
} from "../pipeline-flow";

const STORAGE_KEY = "dad.pipeline-studio.draft.v1";
const LAYOUT_KEY = "dad.pipeline-studio.layout.v1";
type Panel = "library" | "inspector" | "bottom";
const PANEL_NAMES: Record<Panel, string> = { library: "Block library", inspector: "Configuration", bottom: "Preview" };
const NODE_WIDTH = 210;
const PORT_Y = 52;     // ports sit level with the block title; the CSS places the circles from --ps-port-y
const PORT_GAP = 7;    // a port circle's radius plus a hair: connections start and end at its edge
const clone = (value: PipelineDraft): PipelineDraft => structuredClone(value);
const snap = (n: number) => Math.round(n / 16) * 16;
type BottomTab = "preview" | "validation" | "log";
type StudioResult = Omit<PipelinePreview, "results"> & { id?: string; storage?: string; mode?: string; seconds?: number; bytes_saved?: number;
  results: (PreviewResult & { meta?: Record<string, unknown>; retained?: boolean; executor?: string; seconds?: number })[] };
type StatisticalSample = { nodeId: string; column: string };
type StatisticalDetail = { name?: string; statistic?: number; p_value?: number; method?: string; alpha?: number; reject_null?: boolean;
  sample_sizes?: number[]; null_hypothesis?: string; interpretation?: string; df?: number;
  diagnostics?: { name: string; status: string; message: string; p_value?: number }[]; expected_frequencies?: number[][] };
type MathEntry = { id: string; label: string; category: string; signature: string; example: string; description: string };
const MATH_ENTRIES: MathEntry[] = [...mathCatalog.functions, ...mathCatalog.constants.map((item) => ({ ...item, category: "Constants", signature: item.id, example: item.id }))];

function selectedSamples(node: PipelineNode): StatisticalSample[] {
  try {
    const value: unknown = JSON.parse(node.config.samples || "[]");
    return Array.isArray(value) ? value.filter((sample): sample is StatisticalSample => !!sample && typeof sample === "object"
      && typeof sample.nodeId === "string" && typeof sample.column === "string") : [];
  } catch { return []; }
}

function readDraft(): { draft: PipelineDraft; error: string } {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    return { draft: saved ? parseDraft(JSON.parse(saved)) : starterDraft(), error: "" };
  } catch {
    return { draft: starterDraft(), error: "The saved draft could not be opened. A sample flow is shown; import a JSON copy to recover another draft." };
  }
}

// Collapsed panels are a per-browser preference; without storage every panel simply starts open.
function readLayout(): Record<Panel, boolean> {
  try {
    const saved = JSON.parse(localStorage.getItem(LAYOUT_KEY) ?? "{}") as Partial<Record<Panel, unknown>>;
    return { library: saved.library === true, inspector: saved.inspector === true, bottom: saved.bottom === true };
  } catch {
    return { library: false, inspector: false, bottom: false };
  }
}

const stepOf = (block: BlockDefinition) => block.step ? `Project DAD · ${block.step}` : `${block.category} block`;

function dadTemplate(): PipelineDraft {
  const draft = emptyDraft();
  draft.name = "Project DAD · from logs to evidence";
  const kinds: BlockKind[] = ["raw", "classify", "observations", "features", "detect", "evidence", "report"];
  draft.nodes = kinds.map((kind, i) => createNode(kind, 64 + (i % 4) * 280, 96 + Math.floor(i / 4) * 224));
  draft.edges = draft.nodes.slice(1).map((node, i) => ({ id: `dad-edge-${i}`, from: draft.nodes[i].id, to: node.id }));
  return draft;
}

function supervisedTemplate(): PipelineDraft {
  const draft = emptyDraft();
  draft.name = "Six labels · train and evaluate";
  const kinds: BlockKind[] = ["csv", "labels", "supervised", "evaluate"];
  draft.nodes = kinds.map((kind, i) => createNode(kind, 64 + Math.min(i, 2) * 280, i === 3 ? 288 : 80));
  draft.nodes[0].config.csv = "signal_a,signal_b,target\n" + Array.from({ length: 120 }, (_, i) => `${i % 6 * 10 + i % 3},${i % 6 * 2 + i % 2},${i % 6}`).join("\n");
  draft.nodes[1].config = { column: "target", mapping: "{}" };
  draft.nodes[2].config = { algorithm: "random_forest", label_column: "target", features: "signal_a,signal_b", test_fraction: "0.2" };
  draft.nodes[3].config = { method: "classification", label_column: "target", prediction_column: "prediction", score_column: "score" };
  draft.edges = draft.nodes.slice(1).map((node, i) => ({ id: `supervised-edge-${i}`, from: draft.nodes[i].id, to: node.id }));
  return draft;
}

export function renderPipelines(main: HTMLElement): void {
  const loaded = readDraft();
  let draft = loaded.draft;
  let selected = draft.nodes[0]?.id ?? "";                     // the block the configuration panel shows
  const picked = new Set<string>(selected ? [selected] : []);   // every selected block, including `selected`
  let selectedEdge = "";
  let libraryKind: BlockKind | "" = "";
  const collapsed = readLayout();
  let connecting = "";
  let search = "";
  let category = "All";
  let bottomTab: BottomTab = "preview";
  let validation: ReturnType<typeof validateDraft> | null = null;
  let preview: StudioResult | null = null;
  let running = false;
  let runningNode = "";
  let portDragging = false;
  let resultNode = "";
  let storageFailed = false;
  let revision = 0;
  const history: PipelineDraft[] = [];
  const future: PipelineDraft[] = [];
  const view = { x: 40, y: 30, zoom: 0.75 };
  const nodes = new Map<string, HTMLElement>();
  const markerId = `ps-arrow-${Math.random().toString(36).slice(2)}`;

  const notice = h("div", { class: "ps-notice", role: "status", "aria-live": "polite", hidden: !loaded.error }, loaded.error);
  const library = h("div", { class: "ps-library-list" });
  const inspector = h("aside", { class: "ps-inspector", "aria-label": "Block settings" });
  const connections = svg("svg", { class: "ps-edges", width: 2400, height: 1600, "aria-label": "Pipeline connections" });
  const nodeLayer = h("div", { class: "ps-node-layer" });
  const world = h("div", { class: "ps-world" }, connections, nodeLayer);
  const canvas = h("div", { class: "ps-canvas", tabindex: "0", role: "region", "aria-label": "Pipeline canvas. Drag blocks to move; drag the background to pan. Use the zoom controls to change scale." }, world);
  const emptyCanvas = h("div", { class: "ps-canvas-empty" });
  const canvasHint = h("div", { class: "ps-canvas-hint", "aria-live": "polite" });
  const mini = svg("svg", { class: "ps-minimap", width: 112, height: 68, "aria-label": "Flow overview", role: "img" });
  const zoomLabel = h("span", {}, "75%");
  const zoomBar = h("div", { class: "ps-zoom" }, action("Zoom out", "minus", () => zoomTo(view.zoom - 0.1), true), zoomLabel, action("Zoom in", "plus", () => zoomTo(view.zoom + 0.1), true));
  const bottom = h("section", { class: "ps-bottom", "aria-label": "Pipeline preview and validation" });
  const footer = h("div", { class: "ps-footer" });
  const draftState = h("span", { class: "ps-draft-state" }, "Browser draft");
  const graphState = h("span", { class: "ps-summary-chip" }, "Not checked");
  const undoButton = action("Undo", "history", undo, true);
  const redoButton = action("Redo", "refresh", redo, true);
  const name = h("input", { class: "ps-flow-name", value: draft.name, "aria-label": "Pipeline name", maxlength: 120 });
  name.addEventListener("change", () => commit(() => { draft.name = name.value.trim() || "Untitled pipeline"; }, false));

  function action(label: string, glyph: string, run: () => void, small = false): HTMLButtonElement {
    return h("button", { type: "button", class: small ? "icon-btn" : "btn", title: label, "aria-label": label, onclick: run }, icon(glyph, 16), small ? null : label);
  }

  // A collapsed side panel becomes a rail: its toggle fills the rail and names the panel vertically.
  const toggles = Object.fromEntries((Object.keys(PANEL_NAMES) as Panel[]).map((panel) => [panel,
    h("button", { type: "button", class: "ps-collapse", "data-panel": panel, onclick: () => setCollapsed(panel, !collapsed[panel]) },
      icon("collapse", 14), panel === "bottom" ? null : h("span", { class: "ps-rail-label", "aria-hidden": "true" }, PANEL_NAMES[panel]))])) as Record<Panel, HTMLButtonElement>;

  function setCollapsed(panel: Panel, value: boolean): void {
    collapsed[panel] = value;
    studio.classList.toggle(`ps-${panel}-collapsed`, value);
    const label = `${value ? "Show" : "Hide"} ${PANEL_NAMES[panel].toLowerCase()}`;
    toggles[panel].setAttribute("aria-expanded", String(!value));
    toggles[panel].setAttribute("aria-label", label);
    toggles[panel].title = label;
    try { localStorage.setItem(LAYOUT_KEY, JSON.stringify(collapsed)); } catch { /* the layout still works for this visit */ }
  }

  function showBottom(tab: BottomTab): void {
    bottomTab = tab;
    if (collapsed.bottom) setCollapsed("bottom", false);
  }

  function announce(message: string, bad = false): void {
    notice.hidden = false;
    notice.classList.toggle("error", bad);
    notice.textContent = message;
  }

  function persist(): void {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(draft));
      storageFailed = false;
    } catch {
      storageFailed = true;
      announce("Browser storage is unavailable or full. Export JSON to keep this draft.", true);
    }
    draftState.textContent = storageFailed ? "Not saved · export JSON" : "Saved in this browser";
  }

  function resetResults(): void {
    validation = null;
    preview = null;
    resultNode = "";
  }

  function remember(before = clone(draft)): void {
    revision++;
    history.push(before);
    if (history.length > 50) history.shift();
    future.length = 0;
  }

  function commit(change: () => void, redrawInspector = true): void {
    if (running) return announce("Wait for the active run to finish before editing the flow.");
    remember();
    change();
    resetResults();
    persist();
    draw(redrawInspector);
  }

  function undo(): void {
    if (running) return;
    const previous = history.pop();
    if (!previous) return;
    revision++;
    future.push(clone(draft));
    draft = previous;
    resetResults();
    keepSelection();
    persist();
    draw();
  }

  function redo(): void {
    if (running) return;
    const next = future.pop();
    if (!next) return;
    revision++;
    history.push(clone(draft));
    draft = next;
    resetResults();
    keepSelection();
    persist();
    draw();
  }

  function selectOnly(id: string): void {
    selected = id;
    picked.clear();
    if (id) picked.add(id);
  }

  /** After undo or redo, keep only the selected blocks that still exist. */
  function keepSelection(): void {
    for (const id of picked) if (!draft.nodes.some((node) => node.id === id)) picked.delete(id);
    if (!picked.has(selected)) selected = [...picked].at(-1) ?? "";
  }

  function replaceDraft(next: PipelineDraft): boolean {
    if (running) { announce("Wait for the active task to finish before replacing its flow."); return false; }
    remember();
    draft = next;
    selectOnly(draft.nodes[0]?.id ?? "");
    selectedEdge = connecting = "";
    resetResults();
    persist();
    draw();
    requestAnimationFrame(fit);
    return true;
  }

  const templates = h("select", { class: "ps-template", "aria-label": "Load a pipeline template" },
    h("option", { value: "" }, "Templates"),
    h("option", { value: "sanity" }, "Sample sanity check"),
    h("option", { value: "supervised" }, "Supervised learning · 6 labels"),
    h("option", { value: "dad" }, "Project DAD phases"),
    h("option", { value: "blank" }, "Blank canvas"));
  templates.addEventListener("change", () => {
    if (!templates.value) return;
    const replaced = replaceDraft(templates.value === "dad" ? dadTemplate() : templates.value === "supervised" ? supervisedTemplate() : templates.value === "blank" ? emptyDraft() : starterDraft());
    templates.value = "";
    if (replaced) announce("Template loaded. Undo restores your previous flow.");
  });
  const importer = h("input", { type: "file", accept: ".json,application/json", hidden: true, "aria-label": "Import pipeline JSON file" });
  importer.addEventListener("change", () => void importDraft());

  async function importDraft(): Promise<void> {
    const file = importer.files?.[0];
    if (!file) return;
    try {
      if (file.size > 1_000_000) throw new Error("Choose a pipeline JSON file smaller than 1 MB.");
      if (replaceDraft(parseDraft(JSON.parse(await file.text())))) announce(`Opened ${file.name}. The draft is saved in this browser.`);
    } catch (error) {
      announce(error instanceof Error ? error.message : "This pipeline file could not be opened.", true);
    }
    importer.value = "";
  }

  function exportDraft(): void {
    const executable = { ...draft, execution: { engine: "studio.python.v1", operators: Object.fromEntries(draft.nodes.map((node) => [node.id, blockOf(node.kind).executor])) } };
    const url = URL.createObjectURL(new Blob([JSON.stringify(executable, null, 2) + "\n"], { type: "application/json" }));
    const filename = draft.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 70) || "pipeline";
    const link = h("a", { href: url, download: `${filename}.pipeline.json` });
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    announce("Pipeline exported as JSON. It contains your blocks and settings, with no execution results.");
  }

  function checkFlow(): void {
    validation = validateDraft(draft);
    showBottom("validation");
    draw();
    announce(validation.valid ? "Flow structure checked. Preview a sample to check its data." : "The flow needs attention. Select an issue below to find its block.", !validation.valid);
  }

  async function waitJob<T>(job: string): Promise<T> {
    for (;;) {
      const item = await api<{ status: string; error: string; result: T; steps: { step: string; detail: string }[] }>(`/api/analyze/job${qs({ id: job })}`);
      if (!canvas.isConnected) throw new Error("The run continues in the background. Open Run history to inspect its result.");
      const current = item.steps.at(-1);
      if (current && current.step !== runningNode) { runningNode = current.step; drawNodes(); drawEdges(); }
      if (item.status === "done") return item.result;
      if (item.status === "failed") throw new Error(item.error);
      await new Promise((resolve) => window.setTimeout(resolve, 450));
    }
  }

  async function studioRequest<T>(path: string, body: Record<string, unknown>): Promise<T> {
    // Generated random tables need no SQL password; the console's database and local SQLite files do.
    return draft.nodes.some((node) => node.kind === "database" && (node.config.database || "console") !== "random") ? sqlApi<T>(path, body) : api<T>(path, { body });
  }

  async function execute(mode: "sample" | "full"): Promise<void> {
    if (running) return;
    flushInspector();
    validation = validateDraft(draft);
    if (!validation.valid) { showBottom("validation"); draw(); announce("Resolve the flow checks before execution.", true); return; }
    running = true;
    runningNode = "";
    drawInspector();
    drawFooter();
    announce(mode === "sample" ? "Running the flow on a bounded sample…" : "Running the full supplied input…");
    try {
      const started = await studioRequest<{ job?: string; validation?: ReturnType<typeof validateDraft> }>("/api/studio/run", { draft, mode });
      if (started.validation) { validation = started.validation; showBottom("validation"); draw(); return; }
      preview = await waitJob<StudioResult>(started.job!);
      showBottom(preview.valid ? "preview" : "validation");
      resultNode = preview.results.filter((result) => result.status === "passed").at(-1)?.nodeId ?? "";
      draw();
      announce(!preview.valid ? "Sample preview found an issue. Review the checks below."
        : `${mode === "sample" ? "Sample" : "Full"} run complete · ${preview.seconds ?? 0}s · ${preview.storage === "memory" ? "intermediates in memory" : "outputs retained"}. Select a block to inspect its output.`, !preview.valid);
    } catch (error) {
      announce(error instanceof Error ? error.message : "The flow could not run.", true);
    } finally {
      running = false;
      runningNode = "";
      if (canvas.isConnected) { drawNodes(); drawEdges(); drawInspector(); drawFooter(); }
    }
  }

  function runPreview(): void { void execute("sample"); }

  function flushInspector(): void {
    const active = document.activeElement;
    if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement || active instanceof HTMLSelectElement) active.blur();
  }

  function modal(title: string, body: Child, actions: Child = null): HTMLDialogElement {
    const dialog = h("dialog", { class: "ps-dialog", "aria-label": title }, h("div", { class: "ps-dialog-head" }, h("h2", {}, title),
      action("Close dialog", "close", () => dialog.close(), true)), h("div", { class: "ps-dialog-body" }, body), h("div", { class: "ps-dialog-actions" }, actions));
    dialog.addEventListener("close", () => dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
    return dialog;
  }

  function editJson(): void {
    flushInspector();
    const editor = h("textarea", { class: "ps-json", value: JSON.stringify(draft, null, 2), spellcheck: "false", "aria-label": "Pipeline JSON", maxlength: 1_000_000 });
    const errors = h("div", { role: "alert" });
    const dialog = modal("Pipeline JSON", h("div", {}, h("p", { class: "small muted" }, "Edit blocks, configuration and connections directly. Applying JSON runs the same document checks as importing a file."), editor, errors),
      action("Apply JSON", "check", () => { try { if (replaceDraft(parseDraft(JSON.parse(editor.value)))) { dialog.close(); announce("Pipeline JSON applied."); } } catch (error) { errors.textContent = String(error); } }));
  }

  async function labelDialog(node: PipelineNode): Promise<void> {
    if (running) return announce("Wait for the active task to finish before discovering labels.");
    flushInspector();
    if (!node.config.column) return announce("Choose the label column before scanning.", true);
    const scannedRevision = revision;
    running = true;
    drawInspector();
    drawFooter();
    const content = h("div", {}, h("p", {}, "Scanning the upstream data for distinct labels…"));
    const dialog = modal("Discover & name labels", content);
    try {
      const started = await studioRequest<{ job: string }>("/api/studio/labels", { draft, node_id: node.id, column: node.config.column });
      const result = await waitJob<{ values: string[]; rows: number; truncated: boolean }>(started.job);
      if (!dialog.open || !canvas.isConnected) return;
      const mapping = JSON.parse(node.config.mapping || "{}") as Record<string, string>;
      const inputs = result.values.map((value) => ({ value, input: h("input", { value: mapping[value] ?? "", placeholder: "What does this label mean?", "aria-label": `Meaning of label ${value}`, maxlength: 200 }) }));
      const save = action("Save label meanings", "check", () => {
        if (running || revision !== scannedRevision || !draft.nodes.includes(node)) {
          clear(content, h("p", { class: "error" }, "The flow changed after this scan. Close this dialog and discover its labels again."));
          return;
        }
        commit(() => { node.config.mapping = JSON.stringify(Object.fromEntries(inputs.map(({ value, input }) => [value, input.value]))); });
        dialog.close();
        announce(`Named ${result.values.length} labels from ${node.config.column}.`);
      });
      clear(content, h("p", {}, `Found ${result.values.length} distinct labels across ${result.rows.toLocaleString()} rows in “${node.config.column}”: `,
        h("strong", {}, result.values.join(", "))), result.truncated ? h("p", { class: "error" }, "The upstream source was truncated. These values may not cover the complete dataset.") : null,
        inputs.map(({ value, input }) => h("label", { class: "ps-label-row" }, h("code", {}, value), input)), save);
    } catch (error) { if (dialog.open) clear(content, h("div", { class: "error" }, error instanceof Error ? error.message : String(error))); }
    finally { running = false; runningNode = ""; if (canvas.isConnected) { drawNodes(); drawEdges(); drawInspector(); drawFooter(); } }
  }

  async function runHistory(): Promise<void> {
    if (running) return announce("Wait for the active task to finish before opening another run.");
    const content = h("div", {}, "Loading runs…");
    const dialog = modal("Run history", content);
    try {
      const result = await api<{ runs: { id: string; name: string; valid: boolean; mode: string; storage: string; seconds: number; created_at: string }[] }>("/api/studio/runs");
      clear(content, result.runs.length ? result.runs.map((run) => h("button", { class: "ps-history-row", type: "button", onclick: async () => {
        const requestedRevision = revision;
        try {
          const saved = await api<StudioResult & { draft: PipelineDraft }>(`/api/studio/run${qs({ id: run.id })}`);
          if (!dialog.open || !canvas.isConnected) return;
          if (revision !== requestedRevision) { announce("The draft changed while the run was opening. Choose the saved run again.", true); return; }
          if (!replaceDraft(parseDraft(saved.draft))) return;
          preview = saved;
          showBottom("preview");
          resultNode = saved.results.at(-1)?.nodeId ?? "";
          draw();
          dialog.close();
        } catch (error) { announce(String(error), true); }
      } }, icon(run.valid ? "check-circle" : "alert", 16), h("strong", {}, run.name), h("span", {}, `${run.mode} · ${run.storage} · ${run.seconds}s`),
        h("time", {}, new Date(run.created_at).toLocaleString()))) : h("p", {}, "Run a flow to start its history."));
    } catch (error) { clear(content, h("p", { class: "error" }, String(error))); }
  }

  function addBlock(kind: BlockKind, x?: number, y?: number): void {
    if (draft.nodes.length >= 100) return announce("This draft can hold up to 100 blocks.", true);
    const rect = canvas.getBoundingClientRect();
    const node = createNode(kind,
      snap(x ?? (rect.width / 2 - view.x) / view.zoom - NODE_WIDTH / 2 + (draft.nodes.length % 3) * 24),
      snap(y ?? (rect.height / 2 - view.y) / view.zoom - 54 + (draft.nodes.length % 3) * 24));
    commit(() => { draft.nodes.push(node); selectOnly(node.id); selectedEdge = connecting = ""; });
    announce(`${blockOf(kind).label} added. Connect its ports to another block.`);
  }

  function removeNodes(ids: string[] = [...picked]): void {
    if (!ids.length) return;
    const gone = new Set(ids);
    const label = ids.length === 1 ? draft.nodes.find((node) => node.id === ids[0])?.label ?? "Block" : `${ids.length} blocks`;
    commit(() => {
      draft.nodes = draft.nodes.filter((node) => !gone.has(node.id));
      draft.edges = draft.edges.filter((edge) => !gone.has(edge.from) && !gone.has(edge.to));
      selectOnly("");
      selectedEdge = connecting = "";
    });
    announce(`${label} removed. Undo is available.`);
  }

  function connect(from: string, to: string): void {
    const source = draft.nodes.find((node) => node.id === from);
    const target = draft.nodes.find((node) => node.id === to);
    if (!source || !target || source.id === target.id) return announce("Choose a different block for this connection.", true);
    if (!blockOf(source.kind).output || !blockOf(target.kind).input) return announce("This port cannot receive that connection.", true);
    if (!compatible(source.kind, target.kind)) {
      return announce(`${source.label} outputs ${blockOf(source.kind).output}; ${target.label} needs ${blockOf(target.kind).input}. Choose matching ports.`, true);
    }
    if (draft.edges.some((edge) => edge.from === from && edge.to === to)) return announce("These blocks are already connected.");
    if (!STATISTICAL_KINDS.has(target.kind) && draft.edges.some((edge) => edge.to === to)) return announce("This block already has an input. Remove its existing connection first.", true);
    const edge = { id: crypto.randomUUID(), from, to };
    const proposed = { ...draft, edges: [...draft.edges, edge] };
    const cycle = validateDraft(proposed).issues.find((issue) => issue.severity === "error" && /cycle|circular/i.test(issue.message));
    if (cycle) return announce("That connection would create a cycle. Connect blocks in one direction.", true);
    commit(() => { draft.edges.push(edge); connecting = ""; selectOnly(to); selectedEdge = ""; });
    announce(`${source.label} connected to ${target.label}.`);
  }

  function choose(id: string): void {
    flushInspector();
    selectOnly(id);
    selectedEdge = "";
    if (preview?.results.some((result) => result.nodeId === id)) resultNode = id;
    drawSelection();
    drawInspector();
    drawBottom();
    drawMap();
  }

  /** Shift-, Ctrl- or ⌘-click adds a block to the selection, or takes it out. */
  function toggleNode(id: string): void {
    flushInspector();
    if (picked.has(id)) picked.delete(id);
    else picked.add(id);
    selected = picked.has(id) ? id : [...picked].at(-1) ?? "";
    selectedEdge = connecting = libraryKind = "";
    drawSelection();
    drawInspector();
    drawHints();
    drawMap();
  }

  function drawLibrary(): void {
    const matches = BLOCKS.filter((block) => (category === "All" || block.category === category)
      && `${block.label} ${block.description} ${block.step ?? ""}`.toLowerCase().includes(search.toLowerCase()));
    const sections = [...new Set(matches.map((block) => block.category))];
    clear(library, matches.length ? sections.map((section) => h("div", { class: "ps-category" }, h("h3", {}, section),
      matches.filter((block) => block.category === section).map((block) => {
        // Tiles carry only a name; selecting one explains it in the configuration panel.
        const button = h("button", { type: "button", class: "ps-library-block", draggable: "true", "data-kind": block.kind,
          "data-category": block.category, "aria-pressed": String(libraryKind === block.kind), onclick: () => showBlockInfo(block.kind) },
        h("span", { class: "ps-block-icon" }, icon(block.icon, 20)), h("strong", {}, block.label));
        button.addEventListener("dragstart", (event) => {
          event.dataTransfer?.setData("application/x-dad-block", block.kind);
          if (event.dataTransfer) event.dataTransfer.effectAllowed = "copy";
        });
        return button;
      }))) : h("p", { class: "small muted", style: { padding: "16px" } }, "No matching blocks. Try another search."));
  }

  function showBlockInfo(kind: BlockKind): void {
    flushInspector();
    libraryKind = kind;
    selectOnly("");
    selectedEdge = connecting = "";
    if (collapsed.inspector) setCollapsed("inspector", false);
    drawSelection();
    drawInspector();
    drawHints();
    drawMap();
  }

  function nodeDetail(node: PipelineNode): string {
    if (node.kind === "window") return `${node.config.mode === "time" ? node.config.duration : node.config.mode === "expanding" ? "Expanding" : `${node.config.window} rows`} · ${node.config.aggregations || "choose statistics"}`;
    if (node.kind === "rows") return ROW_OPERATIONS.find((operation) => operation.value === node.config.operation)?.label || "Choose a row operation";
    if (node.kind === "summary") return `${node.config.group_by || "All rows"} · ${node.config.aggregations || "choose statistics"}`;
    if (node.kind === "math") return node.config.expression || "Choose a function and input columns";
    if (node.kind === "scale" || node.kind === "encode") return BLOCK_FIELDS[node.kind][0].options?.find((option) => option.value === node.config.operation)?.label || blockOf(node.kind).description;
    if (STATISTICAL_KINDS.has(node.kind)) {
      const samples = selectedSamples(node);
      const sources = new Set(samples.map((sample) => sample.nodeId).filter(Boolean));
      return `${samples.filter((sample) => sample.nodeId && sample.column).length} columns · ${sources.size} sources → p-value`;
    }
    if (node.kind === "sql") return node.config.query?.replace(/\s+/g, " ") || "Choose columns from a table";
    if (node.kind === "filter") return `${node.config.field || "field"} ${{ equals: "=", not_equals: "≠", contains: "contains", greater_than: ">", less_than: "<" }[node.config.operator] || node.config.operator || "="} ${node.config.value || "…"}`;
    if (node.kind === "check") return `At least ${node.config.min_rows || "1"} row · required columns`;
    if (node.kind === "output") return node.config.name || "Inspect the resulting table";
    return blockOf(node.kind).description;
  }

  function drawNodes(): void {
    nodes.clear();
    clear(nodeLayer, draft.nodes.map((node, index) => {
      const block = blockOf(node.kind);
      const result = preview?.results.find((item) => item.nodeId === node.id);
      const issue = validation?.issues.find((item) => item.nodeId === node.id && item.severity === "error");
      const status = runningNode === node.id ? "Executing…" : result ? result.status === "passed" ? `${result.rows} rows · ${result.retained ? "saved" : "in memory"}` : result.status === "skipped" ? "Upstream failed" : "Check failed"
        : issue ? "Needs attention" : block.step ?? `${block.input ?? "source"} → ${block.output ?? "output"}`;
      const el = h("div", { class: `ps-node${picked.has(node.id) ? " selected" : ""}`, "data-id": node.id, "data-category": block.category,
        "data-status": runningNode === node.id ? "running" : result?.status ?? (issue ? "failed" : "idle"), tabindex: "0", role: "group", "aria-label": `${node.label}. ${block.label} block.`,
        style: { left: `${node.x}px`, top: `${node.y}px` } },
      h("div", { class: "ps-node-category" }, block.category, h("span", { class: "ps-node-index" }, String(index + 1).padStart(2, "0"))),
      h("div", { class: "ps-node-top" }, h("span", { class: "ps-block-icon" }, icon(block.icon, 20)), h("strong", { class: "ps-node-title" }, node.label)),
      h("div", { class: "ps-node-detail", title: nodeDetail(node) }, nodeDetail(node)),
      h("div", { class: "ps-node-status" }, result?.status === "passed" ? icon("check-circle", 12) : issue ? icon("alert", 12) : icon("table", 12), status));
      if (block.input) el.append(h("button", { type: "button", class: `ps-port in${STATISTICAL_KINDS.has(node.kind) ? " ps-port-multiple" : ""}`, title: STATISTICAL_KINDS.has(node.kind) ? "Input: one or more datasets; choose columns in settings" : `Input: ${block.input}`, "aria-label": `Connect input of ${node.label}`,
        onclick: (event: Event) => { event.stopPropagation(); if (connecting) connect(connecting, node.id); else { choose(node.id); announce("Choose an output port first, or use Connect from in Block settings."); } } }));
      if (block.output) el.append(h("button", { type: "button", class: `ps-port out${connecting === node.id ? " armed" : ""}`, title: `Output: ${block.output}`, "aria-label": `Connect output of ${node.label}`,
        onpointerdown: (event: PointerEvent) => beginPortDrag(event, node.id),
        onclick: (event: Event) => { event.stopPropagation(); if (portDragging) return; connecting = connecting === node.id ? "" : node.id; choose(node.id); drawSelection(); drawHints(); } }));
      el.addEventListener("pointerdown", (event) => beginNodeDrag(event, node, el));
      el.addEventListener("keydown", (event) => {
        if (event.target !== el) return;
        const direction: Record<string, [number, number]> = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
        if (direction[event.key]) {
          event.preventDefault();
          const [dx, dy] = direction[event.key];
          const moving = picked.has(node.id) ? draft.nodes.filter((item) => picked.has(item.id)) : [node];
          commit(() => moving.forEach((item) => { item.x += dx * (event.shiftKey ? 64 : 16); item.y += dy * (event.shiftKey ? 64 : 16); }), false);
          nodes.get(node.id)?.focus();
        } else if (event.key === "Enter") { choose(node.id); inspector.querySelector<HTMLInputElement>("input")?.focus(); }
      });
      nodes.set(node.id, el);
      return el;
    }));
    emptyCanvas.hidden = draft.nodes.length > 0;
    if (!draft.nodes.length) clear(emptyCanvas, icon("pipelines", 32), h("strong", {}, "Start with a source"), h("p", {}, "Drag a block here, or choose one from the library."),
      action("Add SQL query", "query-sql", () => addBlock("sql")));
  }

  function beginNodeDrag(event: PointerEvent, node: PipelineNode, el: HTMLElement): void {
    if (running || event.button !== 0 || (event.target as Element).closest("button")) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.shiftKey || event.ctrlKey || event.metaKey) return toggleNode(node.id);
    // Dragging any selected block moves the whole selection; an unselected block is selected on its own first.
    const inGroup = picked.has(node.id) && picked.size > 1;
    if (!inGroup) choose(node.id);
    el = nodes.get(node.id) ?? el;
    const moving = draft.nodes.filter((item) => picked.has(item.id));
    const starts = new Map(moving.map((item) => [item.id, { x: item.x, y: item.y }]));
    const before = clone(draft), startX = event.clientX, startY = event.clientY;
    let moved = false;
    el.setPointerCapture(event.pointerId);
    moving.forEach((item) => nodes.get(item.id)?.classList.add("dragging"));
    const move = (next: PointerEvent) => {
      if (Math.hypot(next.clientX - startX, next.clientY - startY) < 3 && !moved) return;
      moved = true;
      const dx = snap((next.clientX - startX) / view.zoom), dy = snap((next.clientY - startY) / view.zoom);
      for (const item of moving) {
        const start = starts.get(item.id)!, box = nodes.get(item.id);
        item.x = start.x + dx;
        item.y = start.y + dy;
        if (box) { box.style.left = `${item.x}px`; box.style.top = `${item.y}px`; }
      }
      drawEdges();
      drawMap();
    };
    const end = () => {
      el.removeEventListener("pointermove", move);
      el.removeEventListener("pointerup", end);
      el.removeEventListener("pointercancel", end);
      moving.forEach((item) => nodes.get(item.id)?.classList.remove("dragging"));
      if (moved) { remember(before); persist(); drawFooter(); }
      else if (inGroup) choose(node.id);                       // a plain click inside a selection picks that block alone
      nodes.get(node.id)?.focus();
    };
    el.addEventListener("pointermove", move);
    el.addEventListener("pointerup", end);
    el.addEventListener("pointercancel", end);
  }

  function beginPortDrag(event: PointerEvent, from: string): void {
    if (running || event.button !== 0) return;
    event.stopPropagation();
    const start = { x: event.clientX, y: event.clientY };
    canvas.setPointerCapture(event.pointerId);
    const move = (next: PointerEvent) => {
      if (!portDragging && Math.hypot(next.clientX - start.x, next.clientY - start.y) < 4) return;
      portDragging = true;
      connecting = from;
      drawSelection();
      drawHints();
      const node = draft.nodes.find((item) => item.id === from)!;
      const rect = canvas.getBoundingClientRect();
      const x = (next.clientX - rect.left - view.x) / view.zoom, y = (next.clientY - rect.top - view.y) / view.zoom;
      const x1 = node.x + NODE_WIDTH + PORT_GAP, y1 = node.y + PORT_Y;
      connections.append(svg("path", { class: "ps-edge connect-draft", d: `M ${x1} ${y1} C ${x1 + 80} ${y1}, ${x - 80} ${y}, ${x} ${y}`, fill: "none" }));
    };
    const end = (next: PointerEvent) => {
      canvas.removeEventListener("pointermove", move);
      canvas.removeEventListener("pointerup", end);
      canvas.removeEventListener("pointercancel", end);
      if (portDragging) {
        const target = document.elementFromPoint(next.clientX, next.clientY)?.closest<HTMLElement>(".ps-port.in")?.closest<HTMLElement>(".ps-node");
        if (target?.dataset.id) connect(from, target.dataset.id);
        else announce("Drop onto a compatible input port, or click the input to finish connecting.");
        drawEdges();
      }
      window.setTimeout(() => { portDragging = false; }, 0);
    };
    canvas.addEventListener("pointermove", move);
    canvas.addEventListener("pointerup", end);
    canvas.addEventListener("pointercancel", end);
  }

  function drawSelection(): void {
    nodes.forEach((el, id) => {
      el.classList.toggle("selected", picked.has(id));
      el.querySelector(".ps-port.out")?.classList.toggle("armed", id === connecting);
    });
    studio.classList.toggle("ps-multi", picked.size > 1);
    drawEdges();
  }

  function drawEdges(): void {
    const byId = new Map(draft.nodes.map((node) => [node.id, node]));
    clear(connections, svg("defs", {}, svg("marker", { id: markerId, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 5, markerHeight: 5, orient: "auto-start-reverse" },
      svg("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "currentColor" }))));
    draft.edges.forEach((edge) => {
      const from = byId.get(edge.from), to = byId.get(edge.to);
      if (!from || !to) return;
      // From the edge of the output circle to the edge of the input circle, so the arrowhead meets the port.
      const x1 = from.x + NODE_WIDTH + PORT_GAP, y1 = from.y + PORT_Y, x2 = to.x - PORT_GAP, y2 = to.y + PORT_Y;
      const bend = Math.max(64, Math.abs(x2 - x1) * 0.45);
      const d = `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`;
      const hit = svg("path", { class: "ps-edge-hit", d, fill: "none", stroke: "transparent", "stroke-width": 18, "pointer-events": "stroke", tabindex: "0", role: "button",
        "aria-label": `Connection from ${from.label} to ${to.label}` });
      const select = () => { selectedEdge = edge.id; selectOnly(""); connecting = ""; drawSelection(); drawInspector(); drawHints(); };
      hit.addEventListener("click", (event) => { event.stopPropagation(); select(); });
      hit.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(); } });
      connections.append(hit, svg("path", { class: `ps-edge${selectedEdge === edge.id ? " selected" : ""}${picked.has(edge.from) || picked.has(edge.to) || edge.from === runningNode ? " active" : ""}`, d, fill: "none", "marker-end": `url(#${markerId})`, "pointer-events": "none" }));
    });
  }

  function contractSection(block: BlockDefinition): HTMLElement {
    return h("div", { class: "ps-inspector-section" }, h("h3", {}, "Data contract"), h("div", { class: "ps-contract" }, h("span", {}, block.input ?? "Source"), icon("arrow", 12), h("span", {}, block.output ?? "Result")),
      h("code", { class: "ps-executor" }, block.executor),
      h("p", { class: "small muted" }, "Registered Python execution · sample and full runs use the same operator."));
  }

  function mathLibrary(node?: PipelineNode): HTMLElement {
    const search = h("input", { type: "search", placeholder: "Find a function…", "aria-label": "Search math functions" });
    const category = h("select", { "aria-label": "Math function category" }, h("option", { value: "" }, "All categories"),
      [...new Set(MATH_ENTRIES.map((entry) => entry.category))].map((name) => h("option", { value: name }, name)));
    const functions = h("select", { size: 5, class: "ps-math-functions", "aria-label": "Math function" });
    const description = h("div", { class: "ps-math-function-detail" });
    const panel = h("div", { class: "ps-inspector-section ps-math-library" }, h("h3", {}, "Function library"),
      h("p", { class: "small muted" }, `${mathCatalog.functions.length} functions and ${mathCatalog.constants.length} constants. Choose a function to read its inputs, example and domain.`),
      search, category, functions, description);
    let chosen = MATH_ENTRIES.find((entry) => entry.id === "sqrt") ?? MATH_ENTRIES[0];
    const setFormula = (value: string, insert = false) => {
      if (!node || running) return;
      const editor = inspector.querySelector<HTMLTextAreaElement>('textarea[aria-label="Formula"]');
      if (!editor) return;
      if (insert) editor.setRangeText(value, editor.selectionStart, editor.selectionEnd, "end");
      else editor.value = value;
      commit(() => { node.config.expression = editor.value; }, false);
      editor.focus();
    };
    const show = () => clear(description, h("strong", {}, chosen.label), h("code", {}, chosen.signature),
      h("p", {}, chosen.description), h("div", { class: "ps-math-example" }, h("span", {}, "Example"), h("code", {}, chosen.example)),
      node ? h("button", { type: "button", class: "btn small", disabled: running, onclick: () => setFormula(chosen.example) }, icon("copy", 13), "Use example")
        : h("p", { class: "small muted" }, "Add this block to the canvas to write a formula or use an example."));
    const filter = () => {
      const query = search.value.toLowerCase();
      const matches = MATH_ENTRIES.filter((entry) => (!category.value || entry.category === category.value)
        && `${entry.id} ${entry.label} ${entry.signature} ${entry.description}`.toLowerCase().includes(query));
      if (!matches.includes(chosen)) chosen = matches[0];
      clear(functions, matches.map((entry) => h("option", { value: entry.id, selected: entry === chosen }, `${entry.label} · ${entry.signature}`)));
      if (chosen) show(); else clear(description, h("p", { class: "small muted" }, "No functions match this search."));
    };
    search.addEventListener("input", filter);
    category.addEventListener("change", filter);
    functions.addEventListener("change", () => { chosen = MATH_ENTRIES.find((entry) => entry.id === functions.value)!; show(); });
    filter();
    if (node) {
      const parent = draft.edges.find((edge) => edge.to === node.id)?.from;
      const columns = parent ? sourceColumns(parent) : [];
      const column = columns.length ? h("select", { "aria-label": "Formula column", disabled: running },
        h("option", { value: "" }, "Choose an input column"), columns.map((name) => h("option", { value: name }, name)))
        : h("input", { "aria-label": "Formula column", placeholder: "Exact input column name", disabled: running });
      panel.append(h("div", { class: "ps-math-column" }, h("label", { class: "ps-field" }, h("span", {}, "Column reference"), column),
        h("button", { type: "button", class: "btn small", disabled: running, onclick: () => { if (column.value) setFormula(`col(${JSON.stringify(column.value)})`, true); } }, icon("plus", 13), "Insert column reference")));
    }
    return panel;
  }

  function transformationGuide(node: PipelineNode): HTMLElement {
    const operation = node.config.operation;
    const isEncoding = node.kind === "encode" || ["one_hot", "label_encode", "ordinal_encode", "frequency_encode"].includes(operation);
    const rowNorm = ["l1_normalize", "l2_normalize"].includes(operation);
    return h("div", { class: "ps-inspector-section ps-transformation-guide" }, h("h3", {}, node.kind === "math" ? "How the formula runs" : "How values are fitted"),
      node.kind === "math" ? h("p", {}, node.config.scope === "column"
        ? "Column scope returns one summary row. Reducers such as mean and sum summarize their complete input columns."
        : node.config.scope === "rolling" ? "Rolling reducers use the current row and preceding rows within the selected window. Output stays empty during the initial observations required by the window."
          : "Row scope calculates one result for each input row. Reducers combine their arguments within the current row.")
        : h("p", {}, rowNorm ? "Each row is normalized independently across the selected columns. Zero rows remain zero. No fitted statistics or new time split are needed."
          : "Statistics and category mappings are fitted on training rows only. Existing train/validation/test markers are respected; without them, the earlier 70% of rows is used for training."),
      node.kind === "math" ? h("p", { class: "small muted" }, 'Use col("column name") for exact column names. Regular names can also be written directly. Trigonometric functions use radians. Numeric/domain errors stop the run unless empty results are explicitly selected.')
        : isEncoding ? h("p", { class: "small muted" }, "Targets and split markers are preserved. Unseen categories use the selected unknown policy. Ordinal order must cover training categories; a declared category absent from training still counts as unknown.")
          : h("p", { class: "small muted" }, operation === "minmax_scale" ? "Held-out values can fall outside the chosen range when clipping is off. Target labels and split markers are preserved."
            : "Choose numeric feature columns. Missing, non-numeric and infinite values must be cleaned first. Target labels and split markers are preserved."));
  }

  function tableTransformGuide(node: PipelineNode): HTMLElement {
    const config = node.config;
    const rowHelp: Record<string, string> = {
      sort: "Sort by the selected columns in their listed order. Choose text, numeric or UTC date/time comparisons; original cell values are preserved. Rows tied on all sort keys keep their input order.",
      slice: "Skip the offset from the beginning of the input, then keep up to the row limit. An offset of 0 starts with the first row; a row limit of 0 returns an empty table with its columns preserved.",
      sample: "Choose rows reproducibly using the sample size and random seed. Selected rows are returned in original input order. Sampling with replacement can repeat a row.",
      deduplicate: "Compare the selected columns, or every column when the selection is blank. Keep the first or last row in each duplicate group, or remove all rows that have a duplicate.",
      drop_missing: "Remove rows containing a missing value in any selected column, or any column when the selection is blank. Missing values include empty or whitespace-only text.",
      fill_missing: "Replace missing cells in the selected columns with an explicit text or numeric value. Original row order and other values are preserved. Target labels and the split marker are protected.",
      trim: "Remove leading and trailing whitespace from text cells in the selected columns. Numeric cells are preserved. Target labels and the split marker are protected.",
    };
    const split = config.respect_split === "no" ? "Split periods are explicitly combined. This can mix training and held-out data."
      : "When __split exists, training, validation and test periods are handled separately. No split is created.";
    return h("div", { class: "ps-inspector-section ps-transformation-guide" }, h("h3", {}, "How rows are handled"),
      h("p", {}, node.kind === "rows" ? rowHelp[config.operation] || "Choose an operation to see its row behavior."
        : node.kind === "summary" ? "Each group becomes one output row with the selected numeric summaries. Leave grouping columns blank for a whole-table summary. Data-split keys are retained by default."
          : config.mode === "time" ? "Each group's timestamps are interpreted in UTC and sorted stably for calculation. A trailing window includes (timestamp − duration, timestamp], using only already-seen rows for equal timestamps. Results are restored to original input order."
            : config.mode === "expanding" ? "Each row uses all preceding observations in its group and the current row. Input order determines the calculation; sort the table first when chronological order matters."
              : "Each row uses the current row and preceding rows within its group's selected window. Input order determines the calculation. Step rows evaluates every nth group row; all original rows remain in the output."),
      node.kind !== "rows" ? h("p", { class: "small muted" }, split) : null,
      node.kind === "window" ? h("p", { class: "small muted" }, "Initial windows with too few observed values and rows skipped by a step keep empty statistics. Missing-value omission counts observed values separately for each measurement column; no future observations are used.") : null,
      node.kind === "summary" ? h("p", { class: "small muted" }, "Count reports non-missing numeric observations. Standard deviation and variance use the selected population or sample convention. Group summaries carry group keys and statistics; they do not represent individual source observations.") : null);
  }

  function tableColumnPicker(node: PipelineNode): HTMLElement | null {
    const parent = draft.edges.find((edge) => edge.to === node.id)?.from;
    const columns = parent ? sourceColumns(parent) : [];
    if (!columns.length || !fieldApplicable(node, "columns")) return null;
    const selectedColumn = h("select", { "aria-label": "Available input column", disabled: running }, h("option", { value: "" }, "Choose an input column"),
      columns.map((column) => h("option", { value: column }, column)));
    const add = (key: "columns" | "group_by") => {
      if (!selectedColumn.value || running) return;
      const current = (node.config[key] || "").split(",").map((column) => column.trim()).filter(Boolean);
      if (current.includes(selectedColumn.value)) return;
      commit(() => { node.config[key] = [...current, selectedColumn.value].join(","); });
    };
    return h("div", { class: "ps-inspector-section ps-table-columns" }, h("h3", {}, "Available columns"), selectedColumn,
      h("div", { class: "ps-table-column-actions" }, h("button", { type: "button", class: "btn small", disabled: running, onclick: () => add("columns") }, icon("plus", 13), "Add column"),
        node.kind !== "rows" ? h("button", { type: "button", class: "btn small", disabled: running, onclick: () => add("group_by") }, icon("plus", 13), "Add grouping column") : null));
  }

  function transformationResult(meta: Record<string, unknown>, kind?: BlockKind): HTMLElement | null {
    const tableTransform = meta.table_transform as Record<string, unknown> | undefined;
    if (tableTransform && (kind && TABLE_TRANSFORM_KINDS.has(kind) || !meta.math && !meta.scaling && !meta.encoding)) {
      const title = tableTransform.kind === "window" ? "Sliding window" : tableTransform.kind === "summary" ? "Group & summarize" : "Row operations";
      const list = (value: unknown) => Array.isArray(value) ? value.map(String).join(", ") : "";
      return h("section", { class: "ps-processing-result ps-table-transform-result", "aria-label": "Table transformation result" }, h("h3", {}, title),
        h("p", { class: "small" }, `${tableTransform.input_rows ?? 0} input rows → ${tableTransform.output_rows ?? 0} output rows`),
        tableTransform.operation || tableTransform.mode ? h("p", { class: "small muted" }, String(tableTransform.operation ?? tableTransform.mode)) : null,
        tableTransform.kind === "window" ? h("p", { class: "small muted" }, `Initial or incomplete windows: ${tableTransform.warmup_rows ?? 0} rows · Skipped by step: ${tableTransform.skipped_rows ?? 0} rows`) : null,
        list(tableTransform.group_by) ? h("p", { class: "small muted" }, `Groups: ${list(tableTransform.group_by)}`) : null,
        typeof tableTransform.notes === "string" ? h("p", { class: "small muted" }, tableTransform.notes) : null,
        list(tableTransform.generated_columns) ? h("details", {}, h("summary", {}, "Generated columns"), h("p", { class: "small mono" }, list(tableTransform.generated_columns))) : null);
    }
    const math = meta.math as Record<string, unknown> | undefined;
    if (math && (kind === "math" || !meta.scaling && !meta.encoding)) return h("section", { class: "ps-processing-result", "aria-label": "Math calculation result" }, h("h3", {}, "Maths formula"),
      h("code", { class: "ps-math-result-expression" }, String(math.expression ?? "")), h("p", { class: "small" }, `${math.scope} calculation → ${math.output_column}`),
      h("p", { class: "small muted" }, `Invalid results: ${math.invalid_rows ?? 0} · Empty results: ${math.null_rows ?? 0} · Initial window rows: ${math.warmup_rows ?? 0}`));
    const isEncoding = kind === "encode" || kind !== "scale" && ["one_hot", "label_encode", "ordinal_encode", "frequency_encode"].includes(String(meta.preprocessing)) || !meta.scaling;
    const detail = (isEncoding ? meta.encoding : meta.scaling) as Record<string, unknown> | undefined;
    if (!detail) return null;
    const columns = Array.isArray(detail.columns) ? detail.columns.map(String) : [];
    const parameters = detail.parameters && typeof detail.parameters === "object" ? detail.parameters as Record<string, unknown> : {};
    const entries = Object.entries(parameters).filter(([_name, value]) => Array.isArray(value));
    return h("section", { class: "ps-processing-result", "aria-label": "Preprocessing result" }, h("h3", {}, isEncoding ? "Category encoding" : "Normalization and standardization"),
      h("p", { class: "small" }, `${String(meta.fit_scope ?? "")} · ${detail.training_rows ?? 0} training rows`),
      h("p", { class: "small muted" }, `Columns: ${columns.join(", ")}`), typeof detail.notes === "string" ? h("p", { class: "small muted" }, detail.notes) : null,
      entries.length ? h("details", {}, h("summary", {}, "Fitted parameters"), table(["Column", ...entries.map(([name]) => name.replace(/_/g, " "))],
        columns.map((column, i) => [column, ...entries.map(([_name, values]) => String((values as unknown[])[i] ?? "—"))]))) : null,
      detail.mappings && typeof detail.mappings === "object" ? h("details", {}, h("summary", {}, "Learned category mappings"),
        table(["Column", "Category", "Code", "Training frequency"], Object.entries(detail.mappings).flatMap(([column, rows]) => Array.isArray(rows)
          ? rows.slice(0, 20).map((entry) => [column, entry.is_missing ? "(missing)" : String(entry.category), String(entry.code), String(entry.frequency)]) : []).slice(0, 100)),
        h("p", { class: "small muted" }, "Showing up to 20 categories per column and 100 mappings in total.")) : null);
  }

  function resultTransformationKind(nodeId: string): BlockKind | undefined {
    const seen = new Set<string>();
    let current = draft.nodes.find((node) => node.id === nodeId);
    while (current && !seen.has(current.id)) {
      seen.add(current.id);
      if (["math", "scale", "encode"].includes(current.kind) || TABLE_TRANSFORM_KINDS.has(current.kind)) return current.kind;
      if (current.kind === "preprocess" && [...SCALE_OPERATIONS, ...ENCODING_OPERATIONS].some((operation) => operation.value === current!.config.operation)) return current.kind;
      const parents = draft.edges.filter((edge) => edge.to === current!.id);
      if (parents.length !== 1) return undefined;
      current = draft.nodes.find((node) => node.id === parents[0].from);
    }
    return undefined;
  }

  function statisticalGuide(kind: BlockKind, config: Record<string, string> = {}): HTMLElement {
    const paired = kind === "wilcoxon" || kind === "t_test" && config.variant === "paired";
    const descriptions: Record<string, [string, string, string]> = {
      t_test: ["Compare two population means.", "Exactly two numeric columns, from one or two datasets. Independent samples may have different lengths; paired samples must match row for row.",
        paired ? "Check normality of the paired differences. Confirm that each row is the same subject or matched unit, and that pairs are independent."
          : config.variant === "student" ? "Check each group's normality and equal population variances. Confirm independent observations and groups."
            : "Welch's test allows unequal variances. Check each group's normality and confirm independent observations and groups."],
      anova: ["Compare the means of three or more independent groups.", "At least three numeric columns, across one or more datasets. Each column is one group; group lengths may differ.",
        config.variant === "standard" ? "Check each group's normality and equal population variances. Confirm independent observations and groups."
          : "Welch's ANOVA allows unequal variances. Check each group's normality and confirm independent observations and groups."],
      mann_whitney: ["Compare the distributions of two independent groups using ranks.", "Exactly two numeric or ordinal columns. The independent groups may have different lengths.",
        "Confirm independent observations and groups. Normality is unnecessary. A median-shift interpretation also requires similarly shaped distributions; ties affect the calculation method."],
      wilcoxon: ["Test whether the distribution of paired differences is symmetric about zero.", "Exactly two numeric columns with equal row counts and verified row-by-row pairing. Missing pairs are omitted together if requested.",
        "Confirm genuine matched pairs, independent pairs and a symmetric distribution of their differences. Normality is unnecessary; zero differences and tied ranks affect the method."],
      kruskal_wallis: ["Compare independent group distributions using ranks.", "At least two numeric or ordinal columns; five or more observations per group support the chi-square approximation.",
        "Confirm independent observations and groups. Normality is unnecessary. Interpreting the result as a median difference requires similar group shapes; a significant result does not identify which group differs."],
      chi_square: ["Test association between categorical variables.", config.chi_mode === "contingency"
        ? "Select two or more count columns forming a contingency table with at least two rows. Counts must be non-negative integers, with no empty row or column totals."
        : "Select exactly two categorical columns. Each matched row describes one independent observation; categories are counted into a contingency table.",
        "Confirm independent observations and meaningful categories. Expected cell counts are checked before Pearson's approximation; sparse tables need another method, such as Fisher's exact test for a 2 × 2 table."],
    };
    const [purpose, inputs, assumptions] = descriptions[kind];
    return h("div", { class: "ps-inspector-section ps-stat-guide" }, h("h3", {}, "Before this test"),
      h("p", {}, purpose), h("p", {}, h("strong", {}, "Inputs. "), inputs), h("p", {}, h("strong", {}, "Assumptions. "), assumptions),
      h("p", { class: "small muted" }, "Strict checks stop the test when a required diagnostic fails or cannot be checked. A non-significant diagnostic does not prove an assumption. Confirm the study design yourself."));
  }

  function sourceColumns(nodeId: string, seen = new Set<string>()): string[] {
    const saved = preview?.results.find((item) => item.nodeId === nodeId)?.columns;
    if (saved?.length) return saved;
    if (seen.has(nodeId)) return [];
    seen.add(nodeId);
    const node = draft.nodes.find((item) => item.id === nodeId);
    if (!node) return [];
    if (STATISTICAL_KINDS.has(node.kind)) return ["p_value"];
    if (node.kind === "raw") return ["line_number", "raw_message"];
    if (node.kind === "csv") {
      const text = node.config.csv || "", columns: string[] = [];
      let value = "", quoted = false;
      for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (ch === '"') {
          if (quoted && text[i + 1] === '"') { value += '"'; i++; } else quoted = !quoted;
        } else if (!quoted && (ch === "," || ch === "\n" || ch === "\r")) {
          columns.push(value); value = "";
          if (ch !== ",") return columns.filter(Boolean);
        } else value += ch;
      }
      return [...columns, value].filter(Boolean);
    }
    const parent = draft.edges.find((edge) => edge.to === nodeId)?.from;
    if (!parent) return [];
    const columns = sourceColumns(parent, seen);
    if (node.kind === "rows") return columns;
    if (node.kind === "window" || node.kind === "summary") {
      const measurements = (node.config.columns || "").split(",").map((column) => column.trim()).filter(Boolean);
      const aggregations = (node.config.aggregations || "").split(",").map((aggregation) => aggregation.trim()).filter(Boolean);
      const generated = measurements.flatMap((column) => aggregations.map((aggregation) => `${node.config.prefix}__${column}__${aggregation}`));
      if (node.kind === "window") return columns.length ? [...new Set([...columns, ...generated])] : [];
      const groups = (node.config.group_by || "").split(",").map((column) => column.trim()).filter(Boolean);
      if (node.config.respect_split !== "no" && columns.includes("__split") && !groups.includes("__split")) groups.push("__split");
      return [...new Set([...groups, ...generated])];
    }
    if (node.kind === "math") return node.config.scope === "column" ? [node.config.output_column] : columns.length ? [...new Set([...columns, node.config.output_column])].filter(Boolean) : [];
    if (node.kind === "scale" || node.kind === "encode" && node.config.operation !== "one_hot") return columns;
    if (node.kind === "aggregate") return [node.config.group_by, "count"].filter(Boolean);
    if (node.kind === "transform") {
      if (node.config.operation === "select") return (node.config.columns || "").split(",").map((column) => column.trim()).filter(Boolean);
      if (node.config.operation === "rename") return columns.map((column) => column === node.config.column ? node.config.new_name : column);
    }
    return ["filter", "check", "output", "labels"].includes(node.kind) ? columns : [];
  }

  function sampleEditor(node: PipelineNode): HTMLElement {
    const parents = draft.edges.filter((edge) => edge.to === node.id).map((edge) => draft.nodes.find((item) => item.id === edge.from)!).filter(Boolean);
    const minimum = node.kind === "anova" ? 3 : 2;
    const exactlyTwo = ["t_test", "mann_whitney", "wilcoxon"].includes(node.kind) || node.kind === "chi_square" && node.config.chi_mode !== "contingency";
    const configured = selectedSamples(node);
    const samples = configured.length ? configured : Array.from({ length: minimum }, (_, i) => ({ nodeId: parents[Math.min(i, parents.length - 1)]?.id ?? "", column: "" }));
    const save = (next: StatisticalSample[]) => commit(() => { node.config.samples = JSON.stringify(next); });
    return h("div", { class: "ps-inspector-section ps-stat-samples" }, h("h3", {}, "Data columns"),
      h("p", { class: "small muted" }, `${exactlyTwo ? "Choose exactly two" : `Choose at least ${minimum}`} columns. One source may supply several columns. Connect additional sources below.`),
      !parents.length ? h("p", { class: "ps-stat-empty" }, "Connect a dataset to choose its columns.") : null,
      samples.map((sample, i) => {
        const source = h("select", { "aria-label": `Sample ${i + 1} source`, disabled: running }, h("option", { value: "" }, "Choose a connected source"),
          sample.nodeId && !parents.some((parent) => parent.id === sample.nodeId) ? h("option", { value: sample.nodeId, selected: true }, "Disconnected source") : null,
          parents.map((parent) => h("option", { value: parent.id, selected: parent.id === sample.nodeId }, `${parent.label} · ${String(draft.nodes.indexOf(parent) + 1).padStart(2, "0")}`)));
        const columns = sourceColumns(sample.nodeId);
        const column = columns.length ? h("select", { "aria-label": `Sample ${i + 1} column`, disabled: running }, h("option", { value: "" }, "Choose a column"),
          sample.column && !columns.includes(sample.column) ? h("option", { value: sample.column, selected: true }, `${sample.column} (not in schema)`) : null,
          columns.map((name) => h("option", { value: name, selected: name === sample.column }, name)))
          : h("input", { "aria-label": `Sample ${i + 1} column`, placeholder: "Exact column name", value: sample.column, disabled: running, maxlength: 200 });
        source.addEventListener("change", () => save(samples.map((item, at) => at === i ? { nodeId: source.value, column: "" } : item)));
        column.addEventListener("change", () => save(samples.map((item, at) => at === i ? { ...item, column: column.value } : item)));
        const remove = action(`Remove sample ${i + 1}`, "close", () => save(samples.filter((_item, at) => at !== i)), true);
        remove.disabled = running || samples.length <= minimum;
        return h("div", { class: "ps-stat-sample" }, h("div", { class: "ps-stat-sample-head" }, h("strong", {}, `Sample ${i + 1}`), !exactlyTwo || samples.length > minimum ? remove : null),
          h("label", { class: "ps-field" }, h("span", {}, "Source"), source), h("label", { class: "ps-field" }, h("span", {}, "Column"), column));
      }), !exactlyTwo ? h("button", { type: "button", class: "btn small", disabled: running || samples.length >= 20,
        onclick: () => save([...samples, { nodeId: parents[0]?.id ?? "", column: "" }]) }, icon("plus", 13), "Add data column") : null);
  }

  function statisticalResult(detail: StatisticalDetail): HTMLElement {
    const number = (value: unknown) => typeof value === "number" && Number.isFinite(value) ? value === 0 ? "0" : Math.abs(value) < 0.0001 ? value.toExponential(4) : Number(value.toPrecision(6)).toString() : "—";
    return h("section", { class: "ps-stat-result", "aria-label": "Statistical test result" },
      h("div", { class: "ps-stat-result-head" }, h("div", {}, h("span", { class: "ps-eyebrow" }, detail.name || "Statistical test"),
        h("div", { class: "ps-stat-pvalue" }, h("span", {}, "p-value"), h("strong", {}, number(detail.p_value)))),
      h("div", { class: "ps-stat-result-facts" }, h("span", {}, `Statistic: ${number(detail.statistic)}`), h("span", {}, `α: ${number(detail.alpha)}`),
        detail.df !== undefined ? h("span", {}, `Degrees of freedom: ${number(detail.df)}`) : null,
        detail.sample_sizes ? h("span", {}, `Sample sizes: ${detail.sample_sizes.join(", ")}`) : null)),
      detail.method ? h("p", { class: "small muted" }, detail.method) : null,
      h("p", { class: "ps-stat-decision" }, detail.reject_null ? "Evidence against the null hypothesis at the chosen α." : "Insufficient evidence to reject the null hypothesis at the chosen α."),
      detail.null_hypothesis ? h("p", { class: "small" }, h("strong", {}, "Null hypothesis. "), detail.null_hypothesis) : null,
      detail.interpretation ? h("p", { class: "small" }, detail.interpretation) : null,
      h("p", { class: "small muted" }, "The p-value measures how extreme these data are under the null hypothesis; it is not the probability that the null is true. A non-significant result does not establish equality.",
        preview?.mode === "sample" ? " This result describes the bounded sample used in this run." : ""),
      detail.diagnostics?.length ? h("div", { class: "ps-stat-diagnostics" }, h("h3", {}, "Assumption checks"), detail.diagnostics.map((check) =>
        h("div", { class: `ps-stat-diagnostic ${check.status}`, "data-status": check.status }, icon(["pass", "passed"].includes(check.status) ? "check-circle" : "info", 15),
          h("div", {}, h("strong", {}, check.name), h("span", { class: "ps-stat-check-status" }, check.status.replace(/_/g, " ")),
            h("p", {}, check.message), check.p_value !== undefined ? h("small", {}, `Diagnostic p-value: ${number(check.p_value)}`) : null)))) : null,
      detail.expected_frequencies?.length ? h("details", { class: "ps-stat-expected" }, h("summary", {}, "Expected cell counts"),
        table(detail.expected_frequencies[0].slice(0, 8).map((_value, i) => `Column ${i + 1}`), detail.expected_frequencies.slice(0, 10).map((row) => row.slice(0, 8).map(number))),
        detail.expected_frequencies.length > 10 || detail.expected_frequencies[0].length > 8 ? h("p", { class: "small muted" }, "Showing the first 10 rows and 8 columns.") : null) : null);
  }

  function drawInspector(): void {
    const node = draft.nodes.find((item) => item.id === selected);
    const edge = draft.edges.find((item) => item.id === selectedEdge);
    if (node || edge || picked.size) libraryKind = "";
    library.querySelectorAll<HTMLElement>(".ps-library-block").forEach((tile) => tile.setAttribute("aria-pressed", String(tile.dataset.kind === libraryKind)));
    const head = h("div", { class: "ps-panel-head" }, h("span", { class: "ps-eyebrow" }, libraryKind ? "Block" : picked.size > 1 ? "Selection" : PANEL_NAMES.inspector), toggles.inspector);
    if (picked.size > 1) {
      const chosen = draft.nodes.filter((item) => picked.has(item.id));
      clear(inspector, head,
        h("div", { class: "ps-selection-head" }, h("span", { class: "ps-block-icon" }, icon("pipelines", 22)),
          h("div", {}, h("strong", {}, `${chosen.length} blocks`),
            h("div", { class: "ps-selection-subtitle" }, `${draft.edges.filter((item) => picked.has(item.from) && picked.has(item.to)).length} connections between them`))),
        h("div", { class: "ps-inspector-section ps-picked" }, chosen.map((item) => h("button", { type: "button", class: "ps-picked-row", "data-category": blockOf(item.kind).category,
          onclick: () => { choose(item.id); centerNode(item.id); } }, h("span", { class: "ps-block-icon" }, icon(blockOf(item.kind).icon, 14)), h("span", {}, item.label)))),
        h("div", { class: "ps-inspector-section" }, h("button", { type: "button", class: "btn ps-delete", onclick: () => removeNodes() }, icon("trash", 15), `Delete ${chosen.length} blocks`)));
      return;
    }
    if (libraryKind) {
      const block = blockOf(libraryKind);
      const add = action("Add to canvas", "plus", () => addBlock(block.kind));
      add.classList.add("primary");
      clear(inspector, head,
        h("div", { class: "ps-selection-head", "data-category": block.category }, h("span", { class: "ps-block-icon" }, icon(block.icon, 22)),
          h("div", {}, h("strong", {}, block.label), h("div", { class: "ps-selection-subtitle" }, stepOf(block)))),
        h("div", { class: "ps-inspector-section" }, h("p", { class: "ps-block-about" }, block.description), add),
        block.kind === "math" ? mathLibrary() : null,
        TABLE_TRANSFORM_KINDS.has(block.kind) ? tableTransformGuide(createNode(block.kind, 0, 0)) : null,
        STATISTICAL_KINDS.has(block.kind) ? statisticalGuide(block.kind) : null,
        contractSection(block));
      return;
    }
    if (!node) {
      clear(inspector, head, edge ? h("div", { class: "ps-inspector-section" }, h("h3", {}, "Connection"),
        h("p", { class: "small" }, `${draft.nodes.find((n) => n.id === edge.from)?.label} → ${draft.nodes.find((n) => n.id === edge.to)?.label}`),
        action("Remove connection", "trash", () => commit(() => { draft.edges = draft.edges.filter((e) => e.id !== edge.id); selectedEdge = ""; })))
        : h("div", { class: "ps-empty-inspector" }, icon("settings", 28), h("strong", {}, "Make it your flow"), h("p", {}, "Select a block to change its settings, inspect its ports, or connect it to another step."),
          h("a", { href: "#/docs/app/08_pipeline_studio" }, "Open the Studio guide ", icon("arrow", 13))));
      return;
    }
    const block = blockOf(node.kind);
    const title = h("input", { value: node.label, maxlength: 100, "aria-label": "Block name", disabled: running });
    title.addEventListener("change", () => commit(() => { node.label = title.value.trim() || block.label; }, false));
    const fields = BLOCK_FIELDS[node.kind].filter((field) => {
      if (!fieldApplicable(node, field.key)) return false;
      if (STATISTICAL_KINDS.has(node.kind) && field.key === "samples") return false;
      if (node.kind === "parse") {
        const method = node.config.method;
        if (field.key === "regex") return method === "regex";
        if (field.key === "classifications") return method === "manual";
        if (["provider", "endpoint", "model", "token_env", "prompt"].includes(field.key)) return method === "llm" || method === "llm_regex";
      }
      return true;
    }).map((field) => {
      let control: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
      if (field.type === "select") control = h("select", { "aria-label": field.label }, (field.options ?? []).map((option) => h("option", { value: option.value, selected: node.config[field.key] === option.value }, option.label)));
      else if (field.type === "textarea") control = h("textarea", { rows: field.key === "query" ? 7 : 4, value: node.config[field.key] ?? "", spellcheck: "false", "aria-label": field.label, maxlength: field.maxLength ?? 20000 });
      else control = h("input", { type: field.type === "number" ? "number" : "text", value: node.config[field.key] ?? "", "aria-label": field.label, maxlength: field.maxLength ?? 20000 });
      control.disabled = running;
      control.addEventListener("change", () => commit(() => { node.config[field.key] = control.value; }, ["method", "variant", "chi_mode", "scope", "operation", "strategy", "mode", "aggregations"].includes(field.key)));
      return h("label", { class: "ps-field" }, h("span", {}, field.label), control, field.help ? h("small", {}, field.help) : null);
    });
    const incoming = draft.edges.filter((item) => item.to === node.id);
    const outgoing = draft.edges.filter((item) => item.from === node.id);
    const candidates = draft.nodes.filter((other) => other.id !== node.id && compatible(other.kind, node.kind) && !incoming.some((edge) => edge.from === other.id));
    const from = h("select", { "aria-label": "Connect from block", disabled: running }, h("option", { value: "" }, "Choose an upstream block"), candidates.map((other) => h("option", { value: other.id }, other.label)));
    const connectButton = action("Connect", "link", () => { if (from.value) connect(from.value, node.id); else announce("Choose an upstream block first."); });
    clear(inspector, head,
      h("div", { class: "ps-selection-head", "data-category": block.category }, h("span", { class: "ps-block-icon" }, icon(block.icon, 22)),
        h("div", {}, h("strong", {}, block.label), h("div", { class: "ps-selection-subtitle" }, stepOf(block)))),
      h("div", { class: "ps-inspector-section" }, h("label", { class: "ps-field" }, h("span", {}, "Block name"), title), fields),
      node.kind === "math" ? mathLibrary(node) : null,
      ["math", "scale", "encode"].includes(node.kind) ? transformationGuide(node) : null,
      TABLE_TRANSFORM_KINDS.has(node.kind) ? tableColumnPicker(node) : null,
      TABLE_TRANSFORM_KINDS.has(node.kind) ? tableTransformGuide(node) : null,
      STATISTICAL_KINDS.has(node.kind) ? sampleEditor(node) : null,
      STATISTICAL_KINDS.has(node.kind) ? statisticalGuide(node.kind, node.config) : null,
      node.kind === "csv" || node.kind === "raw" ? h("div", { class: "ps-inspector-section" }, action("Import file", "upload", () => {
        const file = h("input", { type: "file", accept: node.kind === "csv" ? ".csv,text/csv" : ".log,.txt,text/plain" });
        file.addEventListener("change", async () => {
          const chosen = file.files?.[0]; if (!chosen) return;
          if (chosen.size > 1_000_000) return announce("Choose an input file smaller than 1 MB for this local release.", true);
          const text = await chosen.text(); commit(() => { node.config[node.kind === "csv" ? "csv" : "text"] = text; });
        });
        file.click();
      })) : null,
      node.kind === "labels" ? h("div", { class: "ps-inspector-section" }, action("Discover & name labels", "sign", () => void labelDialog(node))) : null,
      node.kind === "evaluate" ? h("div", { class: "ps-inspector-section ps-metric-guide" }, h("h3", {}, "What is measured"),
        h("p", {}, node.config.method === "classification" ? "Accuracy · balanced accuracy · precision · recall · F1 · confusion matrix · ROC AUC and average precision for binary scores."
          : node.config.method === "regression" ? "MAE · MSE · RMSE · R²"
            : node.config.method === "clustering" ? "Silhouette · Davies–Bouldin · Calinski–Harabasz"
              : "Flagged share · score percentiles. These describe workload, not attack detection accuracy.")) : null,
      contractSection(block),
      h("div", { class: "ps-inspector-section" }, h("h3", {}, "Connections"),
        [...incoming, ...outgoing].map((connection) => h("div", { class: "ps-connection-row" }, h("span", {}, incoming.includes(connection) ? `From ${draft.nodes.find((other) => other.id === connection.from)?.label}` : `To ${draft.nodes.find((other) => other.id === connection.to)?.label}`),
          action("Remove connection", "close", () => commit(() => { draft.edges = draft.edges.filter((item) => item.id !== connection.id); }), true))),
        (!incoming.length || STATISTICAL_KINDS.has(node.kind)) && block.input ? h("div", { class: "ps-connect-form" }, from, connectButton) : null,
        !incoming.length && !outgoing.length ? h("p", { class: "small muted" }, "Click an output port, then the next block’s input port.") : null),
      h("div", { class: "ps-inspector-section" }, h("button", { type: "button", class: "btn ps-delete", onclick: () => removeNodes([node.id]) }, icon("trash", 15), "Delete block")));
  }

  function drawBottom(): void {
    const allIssues = preview?.issues ?? validation?.issues ?? [];
    const errors = allIssues.filter((issue) => issue.severity === "error").length;
    const tabs: [BottomTab, string, string][] = [["preview", "Data preview", "table"], ["validation", "Checks", "check-circle"], ["log", "Run log", "list-checks"]];
    const bar = h("div", { class: "ps-bottom-tabs" }, h("div", { class: "ps-tab-list", role: "tablist", "aria-label": "Preview views" }, tabs.map(([id, label, glyph]) => h("button", {
      type: "button", class: bottomTab === id ? "active" : "", role: "tab", "aria-selected": String(bottomTab === id),
      onclick: () => { showBottom(id); drawBottom(); } }, icon(glyph === "list-checks" ? "audit" : glyph, 14), label,
    id === "validation" && allIssues.length ? h("span", { class: "ps-summary-chip" }, allIssues.length) : null))),
    h("span", { class: "ps-preview-scope" }, preview ? `${preview.mode ?? "Sample"} · ${preview.storage === "memory" ? "In memory" : "Outputs retained"}` : "No run yet"),
    toggles.bottom);
    let content: Child;
    if (bottomTab === "validation") {
      content = !validation && !preview ? h("div", { class: "ps-bottom-empty" }, icon("check-circle", 26), h("strong", {}, "Check before you run"),
        h("p", {}, "Find missing settings, incompatible data and circular connections."), action("Check flow", "check-circle", checkFlow))
        : h("div", { class: "ps-issues" }, h("div", { class: `ps-issue ${errors ? "error" : "pass"}` }, icon(errors ? "alert" : "check-circle", 16),
          h("strong", {}, errors ? `${errors} issue${errors === 1 ? "" : "s"} to resolve` : preview ? "Execution checks passed" : "Flow structure is valid")),
        allIssues.map((issue) => h("button", { type: "button", class: `ps-issue ${issue.severity}`, onclick: () => { if (issue.nodeId) { choose(issue.nodeId); centerNode(issue.nodeId); } } },
          icon(issue.severity === "error" ? "alert" : "info", 14), h("span", {}, issue.message), issue.nodeId ? icon("arrow", 13) : null)),
        !allIssues.length ? h("p", { class: "small muted" }, "All configured blocks have compatible inputs and outputs. Sample execution checks row contents separately.") : null);
    } else if (bottomTab === "log") {
      content = !preview ? h("div", { class: "ps-bottom-empty" }, icon("history", 25), h("strong", {}, "A run you can follow"), h("p", {}, "Run a sample to see the result of each step."))
        : h("div", { class: "ps-run-log" }, preview.results.map((result, i) => h("div", { class: "ps-log-row" }, h("span", { class: "mono muted" }, String(i + 1).padStart(2, "0")),
          icon(result.status === "passed" ? "check-circle" : result.status === "failed" ? "alert" : "clock", 16),
          h("strong", {}, draft.nodes.find((node) => node.id === result.nodeId)?.label ?? result.nodeId), h("span", {}, result.message), h("span", { class: "mono" }, `${result.rows} rows`))));
    } else if (!preview?.results.length) {
      content = h("div", { class: "ps-bottom-empty" }, icon("table", 28), h("strong", {}, "A small run. A clearer picture."),
        h("p", {}, "Execute a bounded sample and inspect each block before a full run."), action("Preview sample", "play", runPreview));
    } else {
      const result = preview.results.find((item) => item.nodeId === resultNode) ?? preview.results.at(-1)!;
      const pickers = h("div", { class: "ps-result-list", "aria-label": "Choose a block’s sample output" }, preview.results.map((item) => h("button", {
        type: "button", class: item.nodeId === result.nodeId ? "active" : "", onclick: () => { resultNode = item.nodeId; drawBottom(); } },
      draft.nodes.find((node) => node.id === item.nodeId)?.label ?? "Block", h("span", {}, item.rows))));
      content = h("div", {}, pickers, h("div", { class: "ps-preview-summary" }, h("strong", {}, `${result.rows} rows`), h("span", {}, `${result.columns.length} columns`),
        h("span", {}, result.status === "passed" ? result.retained ? "Output saved" : "Preview in memory" : result.message),
        result.meta?.feature_count ? h("span", {}, `${result.meta.feature_count} feature columns`) : null,
        preview.id && result.retained ? action("View saved output", "data", () => void api<{ rows: typeof result.sample; columns: string[] }>(`/api/studio/output${qs({ run: preview!.id!, node: result.nodeId })}`)
          .then((data) => { result.sample = data.rows; result.columns = data.columns; drawBottom(); }).catch((error) => announce(String(error), true))) : null),
      result.meta?.statistical_test && typeof result.meta.statistical_test === "object" ? statisticalResult(result.meta.statistical_test as StatisticalDetail) : null,
      result.meta ? transformationResult(result.meta, resultTransformationKind(result.nodeId)) : null,
      result.columns.length ? table(result.columns, result.sample.map((row) => result.columns.map((column) => String(row[column] ?? "—"))), { class: "ps-table" })
        : h("p", { class: "small muted", style: { padding: "16px" } }, result.message));
    }
    clear(bottom, bar, h("div", { class: "ps-preview-body", role: "tabpanel" }, content));
  }

  function drawHints(): void {
    const source = draft.nodes.find((node) => node.id === connecting);
    canvasHint.textContent = source ? `Connect ${source.label} → click a matching input port · Esc to cancel` : "Drag to arrange · Shift-drag to select · click ports to connect · drag the canvas to pan";
  }

  function drawFooter(): void {
    undoButton.disabled = running || history.length === 0;
    redoButton.disabled = running || future.length === 0;
    previewButton.disabled = running;
    fullRun.disabled = running || !preview?.valid;
    fullRun.title = !preview?.valid ? "Complete a successful sample run before the full run." : "Run the same operators over the full supplied input.";
    templates.disabled = running;
    historyButton.disabled = running;
    name.disabled = running;
    inspector.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>("input, textarea, select").forEach((control) => { control.disabled = running; });
    name.value = draft.name;
    const issues = preview?.issues ?? validation?.issues;
    graphState.textContent = issues ? issues.some((issue) => issue.severity === "error") ? "Needs attention"
      : preview?.results.some((result) => result.status === "skipped") ? "Partial preview" : "Checks passed" : "Not checked";
    graphState.classList.toggle("pass", !!issues && !issues.some((issue) => issue.severity === "error"));
    clear(footer, h("span", {}, `${draft.nodes.length} blocks`, h("span", { class: "ps-footer-dot" }, "·"), `${draft.edges.length} connections`),
      h("span", {}, state.settings.pipeline_storage === "memory" ? "In memory · first inputs & final outputs saved" : "Each block output retained", h("span", { class: "ps-footer-dot" }, "·"),
        h("a", { href: "#/settings" }, "Storage settings")));
  }

  function drawMap(): void {
    const x0 = Math.min(0, ...draft.nodes.map((node) => node.x)) - 32;
    const y0 = Math.min(0, ...draft.nodes.map((node) => node.y)) - 32;
    const width = Math.max(800, ...draft.nodes.map((node) => node.x + NODE_WIDTH + 64)) - x0;
    const height = Math.max(420, ...draft.nodes.map((node) => node.y + 160)) - y0;
    mini.setAttribute("viewBox", `${x0} ${y0} ${width} ${height}`);
    const byId = new Map(draft.nodes.map((node) => [node.id, node]));
    clear(mini, draft.edges.map((edge) => {
      const a = byId.get(edge.from), b = byId.get(edge.to);
      return a && b ? svg("line", { x1: a.x + NODE_WIDTH, y1: a.y + PORT_Y, x2: b.x, y2: b.y + PORT_Y, stroke: "var(--muted)", "stroke-width": 7 }) : null;
    }), draft.nodes.map((node) => svg("rect", { x: node.x, y: node.y, width: NODE_WIDTH, height: 112, fill: picked.has(node.id) ? "var(--brand)" : "var(--muted)", opacity: picked.has(node.id) ? 1 : 0.45 })),
    svg("rect", { class: "ps-minimap-view", x: -view.x / view.zoom, y: -view.y / view.zoom, width: canvas.clientWidth / view.zoom, height: canvas.clientHeight / view.zoom,
      fill: "var(--text)", "fill-opacity": 0.06, stroke: "var(--text)", "stroke-width": 5, "stroke-opacity": 0.4 }));
  }

  function transform(): void {
    world.style.transform = `translate(${view.x}px, ${view.y}px) scale(${view.zoom})`;
    zoomLabel.textContent = `${Math.round(view.zoom * 100)}%`;
    canvas.style.backgroundSize = `${24 * view.zoom}px ${24 * view.zoom}px`;
    canvas.style.backgroundPosition = `${view.x}px ${view.y}px`;
    drawMap();
  }

  function zoomTo(next: number): void {
    const zoom = Math.max(0.3, Math.min(1.5, next));
    const x = canvas.clientWidth / 2, y = canvas.clientHeight / 2;
    view.x = x - (x - view.x) * zoom / view.zoom;
    view.y = y - (y - view.y) * zoom / view.zoom;
    view.zoom = zoom;
    transform();
  }

  function fit(): void {
    if (!canvas.isConnected) return;
    const x0 = Math.min(...draft.nodes.map((node) => node.x), 0);
    const y0 = Math.min(...draft.nodes.map((node) => node.y), 0);
    const width = Math.max(400, ...draft.nodes.map((node) => node.x + NODE_WIDTH)) - x0;
    const height = Math.max(260, ...draft.nodes.map((node) => node.y + 136)) - y0;
    // Fit above the floating zoom bar, hint and minimap so they never cover a block.
    const bottom = canvas.getBoundingClientRect().bottom;
    const reserved = Math.max(0, ...[zoomBar, canvasHint, mini].map((el) => bottom - el.getBoundingClientRect().top)) + 16;
    const room = Math.max(120, canvas.clientHeight - reserved - 24);
    view.zoom = Math.max(0.3, Math.min(1, (canvas.clientWidth - 70) / width, room / height));
    view.x = (canvas.clientWidth - width * view.zoom) / 2 - x0 * view.zoom;
    view.y = 24 + (room - height * view.zoom) / 2 - y0 * view.zoom;
    transform();
  }

  function centerNode(id: string): void {
    const node = draft.nodes.find((item) => item.id === id);
    if (!node) return;
    view.x = canvas.clientWidth / 2 - (node.x + NODE_WIDTH / 2) * view.zoom;
    view.y = canvas.clientHeight / 2 - (node.y + 60) * view.zoom;
    transform();
  }

  function draw(redrawInspector = true): void {
    drawNodes();
    drawEdges();
    if (redrawInspector) drawInspector();
    drawBottom();
    drawHints();
    drawFooter();
    transform();
  }

  canvas.addEventListener("dragover", (event) => {
    if (!event.dataTransfer?.types.includes("application/x-dad-block")) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "copy";
    canvas.classList.add("dropping");
  });
  canvas.addEventListener("dragleave", () => canvas.classList.remove("dropping"));
  canvas.addEventListener("drop", (event) => {
    event.preventDefault();
    canvas.classList.remove("dropping");
    const kind = event.dataTransfer?.getData("application/x-dad-block");
    if (!BLOCKS.some((block) => block.kind === kind)) return;
    const rect = canvas.getBoundingClientRect();
    addBlock(kind as BlockKind, (event.clientX - rect.left - view.x) / view.zoom, (event.clientY - rect.top - view.y) / view.zoom);
  });
  // Shift-, Ctrl- or ⌘-drag on the background draws a selection box; it adds every block it touches.
  function beginMarquee(event: PointerEvent): void {
    const rect = canvas.getBoundingClientRect(), from = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    const before = new Set(picked);
    const box = h("div", { class: "ps-marquee" });
    canvas.append(box);
    canvas.setPointerCapture(event.pointerId);
    const move = (next: PointerEvent) => {
      const to = { x: next.clientX - rect.left, y: next.clientY - rect.top };
      const left = Math.min(from.x, to.x), top = Math.min(from.y, to.y), width = Math.abs(to.x - from.x), height = Math.abs(to.y - from.y);
      Object.assign(box.style, { left: `${left}px`, top: `${top}px`, width: `${width}px`, height: `${height}px` });
      const x0 = (left - view.x) / view.zoom, y0 = (top - view.y) / view.zoom, x1 = (left + width - view.x) / view.zoom, y1 = (top + height - view.y) / view.zoom;
      picked.clear();
      before.forEach((id) => picked.add(id));
      for (const node of draft.nodes) {
        const tall = nodes.get(node.id)?.offsetHeight ?? 112;
        if (node.x < x1 && node.x + NODE_WIDTH > x0 && node.y < y1 && node.y + tall > y0) picked.add(node.id);
      }
      nodes.forEach((el, id) => el.classList.toggle("selected", picked.has(id)));
    };
    const end = () => {
      canvas.removeEventListener("pointermove", move);
      canvas.removeEventListener("pointerup", end);
      canvas.removeEventListener("pointercancel", end);
      box.remove();
      if (!picked.has(selected)) selected = [...picked].at(-1) ?? "";
      selectedEdge = connecting = libraryKind = "";
      drawSelection();
      drawInspector();
      drawHints();
      drawMap();
    };
    canvas.addEventListener("pointermove", move);
    canvas.addEventListener("pointerup", end);
    canvas.addEventListener("pointercancel", end);
  }

  canvas.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || (event.target as Element).closest(".ps-node, button, .ps-edge-hit, .ps-minimap, .ps-zoom")) return;
    if (event.shiftKey || event.ctrlKey || event.metaKey) return beginMarquee(event);
    const x = view.x, y = view.y, startX = event.clientX, startY = event.clientY;
    let moved = false;
    canvas.setPointerCapture(event.pointerId);
    const move = (next: PointerEvent) => {
      if (Math.hypot(next.clientX - startX, next.clientY - startY) > 3) moved = true;
      if (moved) { view.x = x + next.clientX - startX; view.y = y + next.clientY - startY; transform(); }
    };
    const end = () => {
      canvas.removeEventListener("pointermove", move);
      canvas.removeEventListener("pointerup", end);
      canvas.removeEventListener("pointercancel", end);
      if (!moved) { selectOnly(""); selectedEdge = connecting = libraryKind = ""; drawSelection(); drawInspector(); drawHints(); drawMap(); }
    };
    canvas.addEventListener("pointermove", move);
    canvas.addEventListener("pointerup", end);
    canvas.addEventListener("pointercancel", end);
  });
  // The minimap navigates: drag its viewport frame, or press elsewhere to centre the view there and keep dragging.
  mini.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    // Redrawing the map detaches the pressed frame, so the canvas could no longer tell this press from a pan.
    event.preventDefault();
    event.stopPropagation();
    const toWorld =(at: PointerEvent) => new DOMPoint(at.clientX, at.clientY).matrixTransform(mini.getScreenCTM()!.inverse());
    const halfW = canvas.clientWidth / view.zoom / 2, halfH = canvas.clientHeight / view.zoom / 2;
    const centre = { x: (canvas.clientWidth / 2 - view.x) / view.zoom, y: (canvas.clientHeight / 2 - view.y) / view.zoom };
    const start = toWorld(event);
    const grab = Math.abs(start.x - centre.x) <= halfW && Math.abs(start.y - centre.y) <= halfH ? { x: start.x - centre.x, y: start.y - centre.y } : { x: 0, y: 0 };
    const move = (next: PointerEvent) => {
      const at = toWorld(next);
      view.x = canvas.clientWidth / 2 - (at.x - grab.x) * view.zoom;
      view.y = canvas.clientHeight / 2 - (at.y - grab.y) * view.zoom;
      transform();
    };
    const end = () => {
      mini.removeEventListener("pointermove", move);
      mini.removeEventListener("pointerup", end);
      mini.removeEventListener("pointercancel", end);
      mini.classList.remove("dragging");
    };
    mini.setPointerCapture(event.pointerId);
    mini.classList.add("dragging");
    move(event);
    mini.addEventListener("pointermove", move);
    mini.addEventListener("pointerup", end);
    mini.addEventListener("pointercancel", end);
  });
  // Opening or closing a panel resizes the canvas; keep the same part of the flow in the middle.
  let canvasSize = { width: 0, height: 0 };
  const resized = new ResizeObserver(() => {
    if (!canvas.isConnected) return resized.disconnect();
    const { clientWidth: width, clientHeight: height } = canvas;
    if (!width || !height) return;
    if (canvasSize.width) { view.x += (width - canvasSize.width) / 2; view.y += (height - canvasSize.height) / 2; transform(); }
    canvasSize = { width, height };
  });
  resized.observe(canvas);
  canvas.addEventListener("wheel", (event) => {
    if (!event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    zoomTo(view.zoom * (event.deltaY < 0 ? 1.1 : 0.9));
  }, { passive: false });

  const searchBox = h("input", { type: "search", placeholder: "Find a block…", "aria-label": "Search blocks" });
  searchBox.addEventListener("input", () => { search = searchBox.value; drawLibrary(); });
  const categories = h("select", { "aria-label": "Block category" }, ["All", ...new Set(BLOCKS.map((block) => block.category))].map((value) => h("option", { value }, value === "All" ? "All blocks" : value)));
  categories.addEventListener("change", () => { category = categories.value; drawLibrary(); });
  const previewButton = action("Preview sample", "play", runPreview);
  previewButton.classList.add("primary");
  const fullRun = h("button", { type: "button", class: "btn", disabled: true, title: "Complete a sample run before the full run.", onclick: () => void execute("full") }, icon("play", 14), "Full run");
  const historyButton = action("Run history", "history", () => void runHistory());
  const studio = h("div", { class: "ps-studio" },
    h("div", { class: "ps-toolbar" }, h("div", { class: "ps-name-area" }, h("span", { class: "ps-eyebrow" }, "WORKSPACE / LOCAL DRAFT"), name, draftState),
      h("div", { class: "ps-toolbar-actions" }, templates, action("Import JSON", "upload", () => importer.click()), action("Export JSON", "download", exportDraft),
        action("Edit JSON", "patterns", editJson), historyButton,
        action("Save draft", "check", () => { persist(); if (!storageFailed) announce("Draft saved in this browser. Export JSON to share or back it up."); }))),
    h("div", { class: "ps-body" }, h("aside", { class: "ps-library", "aria-label": "Block library" },
      h("div", { class: "ps-panel-head" }, h("span", { class: "ps-eyebrow" }, PANEL_NAMES.library), toggles.library),
      h("div", { class: "ps-search" }, searchBox, categories), library,
      h("div", { class: "ps-library-foot" }, icon("grip", 13), "Drag a block onto the canvas")),
    h("section", { class: "ps-canvas-wrap", "aria-label": "Visual flow editor" },
      h("div", { class: "ps-canvas-head" }, h("span", {}, icon("pipelines", 15), "Flow canvas"), h("div", { class: "ps-canvas-actions" }, graphState, undoButton, redoButton,
        action("Fit flow", "fullscreen-exit", fit, true))), canvas), inspector), bottom, footer);
  canvas.append(emptyCanvas, canvasHint, mini, zoomBar);
  (Object.keys(PANEL_NAMES) as Panel[]).forEach((panel) => setCollapsed(panel, collapsed[panel]));
  studio.style.setProperty("--ps-port-y", `${PORT_Y}px`);
  studio.addEventListener("keydown", (event) => {
    const editing = (event.target as Element).closest("input, textarea, select, [contenteditable=true]");
    if (event.key === "Escape") {
      if (!connecting && picked.size && !editing) { selectOnly(""); drawInspector(); drawMap(); }
      connecting = "";
      drawSelection();
      drawHints();
    }
    if (editing) return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "z") { event.preventDefault(); event.shiftKey ? redo() : undo(); }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a" && draft.nodes.length) {
      event.preventDefault();
      draft.nodes.forEach((node) => picked.add(node.id));
      if (!selected) selected = draft.nodes[0].id;
      selectedEdge = connecting = libraryKind = "";
      drawSelection();
      drawInspector();
      drawMap();
    }
    if ((event.key === "Delete" || event.key === "Backspace") && picked.size) { event.preventDefault(); removeNodes(); }
  });
  clear(main,
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Pipeline Studio")), h("span", { class: "ps-prototype" }, "DEVELOPMENT")),
    h("div", { class: "ps-page-intro" }, h("p", {}, "Build a flow. Check a sample. Follow the data."),
      h("div", { class: "ps-header-actions" }, action("Check flow", "check-circle", checkFlow), previewButton, fullRun)),
    h("div", { class: "ps-mode-note" }, icon("info", 14), "Compose sources, parsing, features and models. Check a sample first, then run the supplied input. Click a block to inspect its settings and output."),
    notice, studio, importer);
  drawLibrary();
  draw();
  requestAnimationFrame(fit);
}
