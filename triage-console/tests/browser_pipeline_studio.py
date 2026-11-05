r"""Isolated Edge check of Pipeline Studio against the production web build.

Run from the project root:
    .venv\Scripts\python.exe triage-console\tests\browser_pipeline_studio.py

Serves web/dist on a free localhost port. Job API fixtures execute the registered table operators against
fabricated inputs, with run manifests and artifacts confined to a temporary directory. Unexpected API or external
requests fail the check. No console service, user database, trained model or original log is opened. Screenshots
go to var/checks/pipeline-studio; exported test JSON is kept in a temporary folder.
"""
from __future__ import annotations

import functools
import json
import sys
import tempfile
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect, sync_playwright


APP = Path(__file__).resolve().parents[1]
DIST = APP / "web" / "dist"
ARTIFACTS = APP / "var" / "checks" / "pipeline-studio"
STORAGE_KEY = "dad.pipeline-studio.draft.v1"
SETTINGS = {
    "language": "en", "theme": "light", "font_family": "inter", "font_installed": "", "font_scale": 1,
    "display_name": "Sample analyst", "llm_endpoint": "http://127.0.0.1:11434", "llm_model": "sample-model",
    "feature_set": "selected", "animations": "none", "animation_pack": "transit", "console_mode": "advanced",
    "dashboard_layout": None, "review_filter_seconds": 120, "retention_months": 12, "pipeline_storage": "retained",
}
CATALOG = {"sources": {"auth": {"label": "Authentication", "prefix": "authlog", "method": "baseline", "views": []}}}


class StaticFiles(SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


def run() -> dict:
    if not (DIST / "index.html").is_file():
        raise RuntimeError("Build the web application first: cd triage-console/web; npm.cmd run build")
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(APP))
    from service import pipeline_studio as studio

    handler = functools.partial(StaticFiles, directory=str(DIST))
    http = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server_thread = threading.Thread(target=http.serve_forever, daemon=True)
    server_thread.start()
    origin = f"http://127.0.0.1:{http.server_port}"
    unexpected: list[str] = []
    requests: list[str] = []
    errors: list[str] = []
    passed: list[str] = []
    screenshots: list[str] = []
    jobs: dict[str, dict] = {}
    holds = {"labels": False, "history": False}
    pending_history: list[tuple] = []
    # The test deliberately cannot reach live database, HTTP, LLM or DAD adapters.
    fixture_kinds = {"sql", "csv", "transform", "filter", "aggregate", "check", "output", "labels",
                     "t_test", "anova", "mann_whitney", "wilcoxon", "kruskal_wallis", "chi_square", "math", "scale", "encode",
                     "window", "rows", "summary"}

    def response(route):
        request = route.request
        parsed = urlparse(request.url)
        if parsed.scheme not in ("http", "https"):
            route.continue_()
            return
        if f"{parsed.scheme}://{parsed.netloc}" != origin:
            unexpected.append(f"External request: {request.method} {request.url}")
            route.abort()
            return
        if not parsed.path.startswith("/api/"):
            route.continue_()
            return
        key = f"{request.method} {parsed.path}"
        requests.append(key)
        payloads = {
            "GET /api/settings": SETTINGS,
            "GET /api/catalog": CATALOG,
            "GET /api/llm/models": {"online": False, "models": ["sample-model"], "installed": [], "endpoint": "", "error": ""},
            "POST /api/usage": {"ok": True},
        }
        try:
            if key == "POST /api/studio/run":
                body = request.post_data_json
                if any(node["kind"] not in fixture_kinds for node in body["draft"]["nodes"]):
                    raise ValueError("Browser fixtures accept only isolated table operators.")
                checked = studio.validate(body["draft"])
                if not checked["valid"]:
                    route.fulfill(status=200, json={"validation": checked})
                    return
                result = studio.run(body["draft"], mode=body["mode"], storage="retained")
                job = f"fixture-{len(jobs) + 1}"
                jobs[job] = {"result": result, "polls": 0, "step": result["order"][-1], "kind": "run"}
                route.fulfill(status=200, json={"job": job})
                return
            if key == "POST /api/studio/labels":
                body = request.post_data_json
                if any(node["kind"] not in fixture_kinds | {"supervised", "evaluate"} for node in body["draft"]["nodes"]):
                    raise ValueError("Label fixtures accept only isolated table/model recipes.")
                result = studio.discover_labels(body["draft"], body["node_id"], body["column"])
                job = f"fixture-{len(jobs) + 1}"
                jobs[job] = {"result": result, "polls": 0, "step": body["node_id"], "kind": "labels"}
                route.fulfill(status=200, json={"job": job})
                return
            query = parse_qs(parsed.query)
            if key == "GET /api/analyze/job":
                job = jobs[query["id"][0]]
                job["polls"] += 1
                result = job["result"]
                route.fulfill(status=200, json={
                    "status": "running" if job["polls"] == 1 or job["kind"] == "labels" and holds["labels"] else "done",
                    "error": "", "result": result,
                    "steps": [{"step": job["step"], "detail": "Executing fixture flow"}],
                })
                return
            if key == "GET /api/studio/runs":
                route.fulfill(status=200, json=studio.history())
                return
            if key == "GET /api/studio/run":
                saved = studio.run_info(query["id"][0])
                if holds["history"]:
                    pending_history.append((route, saved))
                else:
                    route.fulfill(status=200, json=saved)
                return
            if key == "GET /api/studio/output":
                route.fulfill(status=200, json=studio.output(query["run"][0], query["node"][0]))
                return
        except Exception as error:
            unexpected.append(f"Fixture failed for {key}: {error}")
            route.fulfill(status=500, json={"error": str(error)})
            return
        if key not in payloads:
            unexpected.append(key)
            route.fulfill(status=500, json={"error": f"Unexpected API request in isolated check: {key}"})
            return
        route.fulfill(status=200, json=payloads[key])

    try:
        with tempfile.TemporaryDirectory(prefix="dad-studio-browser-") as scratch, \
                patch.object(studio, "RUNS", Path(scratch) / "runs"), \
                patch.object(studio, "load_settings", return_value=SETTINGS), sync_playwright() as playwright:
            browser = playwright.chromium.launch(channel="msedge", headless=True)
            try:
                context = browser.new_context(viewport={"width": 1600, "height": 1050}, accept_downloads=True,
                                              reduced_motion="reduce", color_scheme="light")
                page = context.new_page()
                page.set_default_timeout(10_000)
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.route("**/*", response)

                def screenshot(name: str) -> None:
                    target = ARTIFACTS / name
                    page.screenshot(path=str(target), full_page=True)
                    screenshots.append(str(target))
                    print(f"Screenshot: {target}", flush=True)

                def draft() -> dict:
                    return page.evaluate("key => JSON.parse(localStorage.getItem(key))", STORAGE_KEY)

                def nodes(count: int, edges: int | None = None) -> None:
                    expect(page.locator(".ps-node")).to_have_count(count)
                    if edges is not None:
                        expect(page.locator(".ps-edge")).to_have_count(edges)

                def preview() -> None:
                    page.get_by_role("button", name="Preview sample", exact=True).first.click()
                    expect(page.get_by_role("button", name="Preview sample", exact=True).first).to_be_enabled()

                def choose(node_id: str) -> None:
                    page.locator(f'.ps-node[data-id="{node_id}"] .ps-node-title').click()

                def connect_from(node_id: str) -> None:
                    page.get_by_label("Connect from block", exact=True).select_option(node_id)
                    page.locator(".ps-inspector").get_by_role("button", name="Connect", exact=True).click()

                def add_from_library(kind: str, search: str) -> None:
                    page.get_by_label("Search blocks", exact=True).fill(search)
                    page.locator(f'.ps-library-block[data-kind="{kind}"]').click()
                    page.locator(".ps-inspector").get_by_role("button", name="Add to canvas", exact=True).click()
                    page.get_by_label("Search blocks", exact=True).fill("")

                def apply_document(document: dict) -> None:
                    page.get_by_role("button", name="Edit JSON", exact=True).click()
                    page.get_by_role("textbox", name="Pipeline JSON", exact=True).fill(json.dumps(document))
                    page.get_by_role("button", name="Apply JSON", exact=True).click()
                    expect(page.get_by_role("dialog", name="Pipeline JSON", exact=True)).to_have_count(0)

                try:
                    page.goto(f"{origin}/#/pipelines", wait_until="networkidle")
                    expect(page.get_by_role("heading", name="Pipeline Studio", exact=True)).to_be_visible()
                    expect(page.locator('.nav-group[aria-label="Develop"] > a[href="#/pipelines"]')).to_be_visible()
                    expect(page.locator('.nav-group[aria-label="Legacy"] > a[href="#/datasets"]')).to_be_visible()
                    expect(page.locator('.nav-group[aria-label="Legacy"] > a[href="#/analyze"]')).to_be_visible()
                    nodes(4, 3)
                    expect(page.get_by_role("button", name="Full run", exact=True)).to_be_disabled()
                    preview()
                    expect(page.locator(".ps-preview-summary strong")).to_have_text("5 rows")
                    expect(page.locator(".ps-preview-body tbody tr")).to_have_count(5)
                    expect(page.get_by_role("button", name="Full run", exact=True)).to_be_enabled()
                    screenshot("01-studio-light.png")
                    passed.append("Advanced and Legacy navigation; job-driven registered operators return five sample rows")

                    page.get_by_role("button", name="Full run", exact=True).click()
                    expect(page.locator(".ps-notice")).to_contain_text("Full run complete")
                    expect(page.locator(".ps-preview-summary strong")).to_have_text("5 rows")
                    page.get_by_role("button", name="View saved output", exact=True).click()
                    expect(page.locator(".ps-preview-body tbody tr")).to_have_count(5)
                    assert {job["result"]["mode"] for job in jobs.values()} == {"sample", "full"}
                    passed.append("Successful sample enables full execution and retained output can be reopened")

                    choose("starter-sql")
                    original_query = page.get_by_label("Query", exact=True).input_value()
                    page.get_by_label("Query", exact=True).fill("DELETE FROM sample_events")
                    page.get_by_label("Query", exact=True).press("Tab")
                    preview()
                    expect(page.locator(".ps-issues")).to_contain_text("Sample SQL supports SELECT")
                    expect(page.locator(".ps-canvas-head")).to_contain_text("Needs attention")
                    page.get_by_role("button", name="Undo", exact=True).click()
                    expect(page.get_by_label("Query", exact=True)).to_have_value(original_query)
                    preview()
                    expect(page.locator(".ps-preview-summary strong")).to_have_text("5 rows")
                    passed.append("Unsupported SQL rejected and Undo restores executable settings")

                    choose("starter-check")
                    page.get_by_label("Minimum rows", exact=True).fill("6")
                    page.get_by_label("Minimum rows", exact=True).press("Tab")
                    preview()
                    expect(page.locator('.ps-node[data-id="starter-check"]')).to_have_attribute("data-status", "failed")
                    expect(page.locator('.ps-node[data-id="starter-output"]')).to_have_attribute("data-status", "skipped")
                    expect(page.get_by_role("button", name="Full run", exact=True)).to_be_disabled()
                    expect(page.locator(".ps-issues")).to_contain_text("6")
                    page.get_by_role("tab", name="Run log", exact=True).click()
                    expect(page.locator(".ps-run-log")).to_contain_text("Upstream block failed")
                    page.get_by_role("button", name="Undo", exact=True).click()
                    preview()
                    expect(page.locator(".ps-preview-summary strong")).to_have_text("5 rows")
                    passed.append("A real execution check failure skips its downstream branch and prevents full execution")

                    before = next(node for node in draft()["nodes"] if node["id"] == "starter-sql")
                    block = page.locator('.ps-node[data-id="starter-sql"] .ps-node-top')
                    box = block.bounding_box()
                    assert box, "Source block has no draggable bounding box"
                    start = (box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
                    page.mouse.move(*start)
                    page.mouse.down()
                    page.mouse.move(start[0] + 64, start[1] - 40, steps=8)
                    page.mouse.up()
                    after = next(node for node in draft()["nodes"] if node["id"] == "starter-sql")
                    assert (after["x"], after["y"]) != (before["x"], before["y"]), "Pointer drag did not move the block"
                    page.reload(wait_until="networkidle")
                    expect(page.locator(".ps-node")).to_have_count(4)
                    restored = next(node for node in draft()["nodes"] if node["id"] == "starter-sql")
                    assert (restored["x"], restored["y"]) == (after["x"], after["y"]), "Block position was not restored"

                    choose("starter-sql")
                    page.locator('.ps-node[data-id="starter-filter"] .ps-node-top').click(modifiers=["Shift"])
                    expect(page.locator(".ps-node.selected")).to_have_count(2)
                    expect(page.locator(".ps-inspector")).to_contain_text("2 blocks")
                    group_before = draft()
                    block = page.locator('.ps-node[data-id="starter-sql"] .ps-node-top')
                    box = block.bounding_box()
                    assert box, "Selected source has no bounding box"
                    start = (box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
                    page.mouse.move(*start)
                    page.mouse.down()
                    page.mouse.move(start[0] + 48, start[1] + 32, steps=8)
                    page.mouse.up()
                    group_after = draft()
                    deltas = []
                    for node_id in ("starter-sql", "starter-filter"):
                        before_node = next(node for node in group_before["nodes"] if node["id"] == node_id)
                        after_node = next(node for node in group_after["nodes"] if node["id"] == node_id)
                        deltas.append((after_node["x"] - before_node["x"], after_node["y"] - before_node["y"]))
                    assert deltas[0] == deltas[1] and deltas[0] != (0, 0), f"Group move changed relative positions: {deltas}"
                    page.get_by_role("button", name="Undo", exact=True).click()
                    assert draft() == group_before, "One Undo did not reverse the entire group move"
                    page.locator(".ps-canvas").focus()
                    page.keyboard.press("Control+a")
                    expect(page.locator(".ps-node.selected")).to_have_count(4)
                    page.keyboard.press("Delete")
                    nodes(0, 0)
                    page.get_by_role("button", name="Undo", exact=True).click()
                    nodes(4, 3)
                    assert draft() == group_before, "Group-delete Undo did not restore nodes and connections"
                    passed.append("Shift selection, group movement, select all and group deletion each undo as one change")

                    for panel in ("block library", "configuration", "preview"):
                        page.get_by_role("button", name=f"Hide {panel}", exact=True).click()
                        expect(page.get_by_role("button", name=f"Show {panel}", exact=True)).to_have_attribute("aria-expanded", "false")
                    page.reload(wait_until="networkidle")
                    expect(page.locator(".ps-library-list")).to_be_hidden()
                    expect(page.locator(".ps-preview-body")).to_be_hidden()
                    for panel in ("block library", "configuration", "preview"):
                        expect(page.get_by_role("button", name=f"Show {panel}", exact=True)).to_be_visible()
                        page.get_by_role("button", name=f"Show {panel}", exact=True).click()
                    expect(page.get_by_label("Search blocks", exact=True)).to_be_visible()
                    passed.append("All three panels collapse and retain their state after a page reload")

                    choose("starter-sql")
                    page.get_by_role("button", name="Delete block", exact=True).click()
                    nodes(3, 2)
                    page.get_by_role("button", name="Undo", exact=True).click()
                    nodes(4, 3)
                    passed.append("Pointer drag persists across reload; deleting a block removes edges and can be undone")

                    page.get_by_label("Load a pipeline template", exact=True).select_option("blank")
                    nodes(0, 0)
                    add_from_library("sql", "SQL query")
                    add_from_library("check", "Sanity check")
                    nodes(2, 0)
                    page.get_by_role("button", name="Check flow", exact=True).first.click()
                    expect(page.locator(".ps-issues")).to_contain_text("Connect an upstream block to this input")
                    sql_id = next(node["id"] for node in draft()["nodes"] if node["kind"] == "sql")
                    check_id = next(node["id"] for node in draft()["nodes"] if node["kind"] == "check")
                    connect_from(sql_id)
                    add_from_library("output", "Table output")
                    connect_from(check_id)
                    nodes(3, 2)
                    preview()
                    expect(page.locator(".ps-preview-summary strong")).to_have_text("12 rows")
                    expect(page.locator(".ps-node[data-status=passed]")).to_have_count(3)
                    passed.append("Blank flow: add blocks, detect missing input, connect through inspector and preview twelve rows")

                    portable = draft()
                    with page.expect_download() as download_info:
                        page.get_by_role("button", name="Export JSON", exact=True).click()
                    export = Path(scratch) / "roundtrip.pipeline.json"
                    download_info.value.save_as(export)
                    exported = json.loads(export.read_text(encoding="utf-8"))
                    execution = exported.pop("execution")
                    assert exported == portable, "Export does not match edited draft"
                    assert execution == {"engine": "studio.python.v1", "operators": {
                        node["id"]: f"studio.{node['kind']}" for node in portable["nodes"]
                    }}, "Export omitted registered execution metadata"
                    page.get_by_label("Load a pipeline template", exact=True).select_option("blank")
                    nodes(0)
                    page.get_by_label("Import pipeline JSON file", exact=True).set_input_files(str(export))
                    nodes(3, 2)
                    assert draft() == portable, "Import changed the exported graph"
                    page.get_by_label("Import pipeline JSON file", exact=True).set_input_files({
                        "name": "invalid.pipeline.json", "mimeType": "application/json", "buffer": b'{"version":999}',
                    })
                    expect(page.locator(".ps-notice")).to_contain_text("not supported")
                    assert draft() == portable, "Invalid import overwrote the current graph"
                    passed.append("JSON export/import round trip and invalid-import preservation")

                    page.get_by_label("Load a pipeline template", exact=True).select_option("blank")
                    page.get_by_role("button", name="Run history", exact=True).click()
                    expect(page.get_by_role("dialog", name="Run history", exact=True)).to_be_visible()
                    expect(page.locator(".ps-history-row")).to_have_count(len(jobs))
                    page.locator(".ps-history-row").first.click()
                    expect(page.get_by_role("dialog", name="Run history", exact=True)).to_have_count(0)
                    nodes(3, 2)
                    assert draft() == portable, "Run history did not restore the executed draft"
                    expect(page.locator(".ps-preview-summary strong")).to_have_text("12 rows")
                    passed.append("Run history restores its executed draft and retained result from isolated manifests")

                    holds["history"] = True
                    page.get_by_role("button", name="Run history", exact=True).click()
                    page.locator(".ps-history-row").first.click()
                    expect(page.get_by_role("dialog", name="Run history", exact=True)).to_be_visible()
                    assert pending_history, "History fixture did not hold its response"
                    page.get_by_role("button", name="Close dialog", exact=True).click()
                    page.get_by_label("Load a pipeline template", exact=True).select_option("blank")
                    add_from_library("csv", "CSV table")
                    current = draft()
                    holds["history"] = False
                    for route, saved in pending_history:
                        route.fulfill(status=200, json=saved)
                    pending_history.clear()
                    page.wait_for_timeout(100)
                    assert draft() == current, "A closed history dialog replaced a newer draft"
                    nodes(1, 0)
                    passed.append("A delayed history response cannot replace a draft after its dialog is closed")

                    page.get_by_label("Load a pipeline template", exact=True).select_option("supervised")
                    label_id = next(node["id"] for node in draft()["nodes"] if node["kind"] == "labels")
                    choose(label_id)
                    holds["labels"] = True
                    page.get_by_role("button", name="Discover & name labels", exact=True).click()
                    expect(page.get_by_role("dialog", name="Discover & name labels", exact=True)).to_be_visible()
                    scan_draft = draft()
                    page.get_by_role("button", name="Close dialog", exact=True).click()
                    expect(page.get_by_role("button", name="Preview sample", exact=True).first).to_be_disabled()
                    expect(page.get_by_label("Load a pipeline template", exact=True)).to_be_disabled()
                    expect(page.get_by_role("button", name="Run history", exact=True)).to_be_disabled()
                    expect(page.get_by_label("Pipeline name", exact=True)).to_be_disabled()
                    expect(page.get_by_label("Block name", exact=True)).to_be_disabled()
                    expect(page.get_by_label("Source column", exact=True)).to_be_disabled()
                    holds["labels"] = False
                    expect(page.get_by_role("button", name="Preview sample", exact=True).first).to_be_enabled()
                    expect(page.get_by_label("Load a pipeline template", exact=True)).to_be_enabled()
                    expect(page.get_by_label("Block name", exact=True)).to_be_enabled()
                    expect(page.get_by_label("Source column", exact=True)).to_be_enabled()
                    expect(page.get_by_role("button", name="Run history", exact=True)).to_be_enabled()
                    expect(page.get_by_role("dialog", name="Discover & name labels", exact=True)).to_have_count(0)
                    assert draft() == scan_draft, "A closed label scan mutated its draft"
                    assert jobs[next(reversed(jobs))]["result"]["values"] == ["0", "1", "2", "3", "4", "5"]
                    passed.append("Closing a pending six-label scan keeps editing locked until completion and discards its dialog result")

                    stat_kinds = ("t_test", "anova", "mann_whitney", "wilcoxon", "kruskal_wallis", "chi_square")
                    paths = []
                    for kind in stat_kinds:
                        tile = page.locator(f'.ps-library-block[data-kind="{kind}"]')
                        expect(tile).to_have_count(1)
                        paths.append(tile.locator("svg").evaluate("svg => svg.innerHTML"))
                    assert len(set(paths)) == 6, "Statistical tests must have distinct diagram icons"
                    document = {
                        "version": 1, "id": "statistical-browser-fixture", "name": "Two datasets, statistical columns",
                        "nodes": [
                            {"id": "stats-a", "kind": "csv", "label": "First dataset", "x": 48, "y": 64,
                             "config": {"csv": "control,third\n" + "\n".join(f"{i},{i + 10}" for i in range(1, 13))}},
                            {"id": "stats-b", "kind": "csv", "label": "Second dataset", "x": 48, "y": 272,
                             "config": {"csv": "treatment\n" + "\n".join(str(i + 5) for i in range(1, 13))}},
                            {"id": "stats-test", "kind": "t_test", "label": "Compare means", "x": 384, "y": 144,
                             "config": {"samples": "[]", "variant": "welch", "alpha": "0.05", "alternative": "two-sided",
                                        "missing": "reject", "design_confirmed": "no", "assumption_policy": "strict"}},
                        ],
                        "edges": [{"id": "stats-edge-a", "from": "stats-a", "to": "stats-test"}],
                    }
                    apply_document(document)
                    choose("stats-test")
                    expect(page.locator(".ps-stat-guide")).to_contain_text("Exactly two numeric columns")
                    connect_from("stats-b")
                    nodes(3, 2)
                    page.get_by_label("Sample 1 source", exact=True).select_option("stats-a")
                    page.get_by_label("Sample 1 column", exact=True).select_option("control")
                    page.get_by_label("Sample 2 source", exact=True).select_option("stats-b")
                    page.get_by_label("Sample 2 column", exact=True).select_option("treatment")
                    preview()
                    expect(page.locator(".ps-issues")).to_contain_text("study design")
                    page.get_by_label("Study design confirmed", exact=True).select_option("yes")
                    preview()
                    expect(page.get_by_role("region", name="Statistical test result", exact=True)).to_be_visible()
                    expect(page.locator(".ps-preview-summary strong")).to_have_text("1 rows")
                    expect(page.locator(".ps-stat-diagnostics")).to_contain_text("Normality")
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and len(result["rows"]) == 1
                    assert set(result["rows"][0]) == {"p_value"} and 0 <= result["rows"][0]["p_value"] <= 1
                    assert result["results"][-1]["meta"]["statistical_test"]["sample_sizes"] == [12, 12]
                    screenshot("04-statistical-t-test.png")
                    passed.append("Six distinct statistical icons; two-source t-test requires study confirmation and outputs one p-value with diagnostics")

                    document = draft()
                    document["nodes"][-1]["kind"] = "anova"
                    document["nodes"][-1]["label"] = "Compare three means"
                    document["nodes"][-1]["config"].pop("alternative")
                    apply_document(document)
                    choose("stats-test")
                    preview()
                    expect(page.locator(".ps-issues")).to_contain_text("three")
                    page.get_by_role("button", name="Add data column", exact=True).click()
                    page.get_by_label("Sample 3 source", exact=True).select_option("stats-a")
                    page.get_by_label("Sample 3 column", exact=True).select_option("third")
                    preview()
                    expect(page.locator(".ps-stat-result")).to_contain_text("Welch one-way ANOVA")
                    expect(page.get_by_role("button", name="Add data column", exact=True)).to_be_enabled()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and result["results"][-1]["meta"]["statistical_test"]["sample_sizes"] == [12, 12, 12]
                    screenshot("05-statistical-anova.png")
                    passed.append("ANOVA rejects two columns, then executes three selected columns across two datasets")

                    math_document = {
                        "version": 1, "id": "math-browser-fixture", "name": "Mathematical transformations",
                        "nodes": [
                            {"id": "math-source", "kind": "csv", "label": "Measurements", "x": 48, "y": 80,
                             "config": {"csv": "x,y,kind,__split\n3,4,red,train\n5,12,blue,train\n8,15,green,test"}},
                            {"id": "formula", "kind": "math", "label": "Magnitude", "x": 352, "y": 80,
                             "config": {"expression": 'sqrt(col("x") ** 2 + col("y") ** 2)', "scope": "row",
                                        "output_column": "magnitude", "window": "3", "min_periods": "1",
                                        "invalid": "error", "overwrite": "no"}},
                            {"id": "math-output", "kind": "output", "label": "Math output", "x": 656, "y": 80,
                             "config": {"name": "Mathematical result"}},
                        ],
                        "edges": [{"id": "math-edge-1", "from": "math-source", "to": "formula"},
                                  {"id": "math-edge-2", "from": "formula", "to": "math-output"}],
                    }
                    apply_document(math_document)
                    choose("formula")
                    page.get_by_label("Search math functions", exact=True).fill("sqrt")
                    page.get_by_label("Math function", exact=True).select_option("sqrt")
                    page.get_by_role("button", name="Use example", exact=True).click()
                    expect(page.get_by_label("Formula", exact=True)).to_have_value('sqrt(col("value"))')
                    page.get_by_label("Formula", exact=True).fill('sqrt(col("x") ** 2 + col("y") ** 2)')
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["magnitude"] for row in result["rows"]] == [5, 13, 17]
                    expect(page.get_by_role("region", name="Math calculation result", exact=True)).to_contain_text("magnitude")
                    expect(page.get_by_role("button", name="Use example", exact=True)).to_be_enabled()
                    screenshot("06-math-function-library.png")
                    passed.append("Math function library inserts examples and computes a derived column from multiple input columns")

                    page.get_by_label("Calculation scope", exact=True).select_option("rolling")
                    page.get_by_label("Formula", exact=True).fill('mean(col("x"))')
                    page.get_by_label("Window rows", exact=True).fill("2")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["magnitude"] for row in result["rows"]] == [3, 4, 6.5]
                    page.get_by_label("Calculation scope", exact=True).select_option("column")
                    expect(page.get_by_label("Window rows", exact=True)).to_have_count(0)
                    page.get_by_label("Formula", exact=True).fill('sum(col("x"))')
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and result["rows"] == [{"magnitude": 16}]
                    passed.append("Rolling calculations use trailing rows and whole-column formulas produce one scalar output row")

                    page.get_by_label("Calculation scope", exact=True).select_option("row")
                    page.get_by_label("Formula", exact=True).fill('1 / (col("x") - 3)')
                    preview()
                    expect(page.locator(".ps-issues")).to_contain_text("Invalid mathematical value")
                    result = jobs[next(reversed(jobs))]["result"]
                    assert [item["status"] for item in result["results"]] == ["passed", "failed", "skipped"]
                    page.get_by_label("Invalid numeric results", exact=True).select_option("null")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and result["rows"][0]["magnitude"] is None
                    passed.append("Invalid math stops downstream processing by default; explicit null policy retains rows and reports invalid results")

                    combined = json.loads(json.dumps(math_document))
                    combined["nodes"].insert(2, {"id": "normalizer", "kind": "scale", "label": "Normalize magnitude", "x": 656, "y": 80,
                        "config": {"operation": "minmax_scale", "columns": "magnitude", "label_column": "",
                                   "range_min": "0", "range_max": "1", "clip": "no"}})
                    combined["nodes"].insert(3, {"id": "encoder", "kind": "encode", "label": "Encode kind", "x": 656, "y": 288,
                        "config": {"operation": "one_hot", "columns": "kind", "label_column": "",
                                   "unknown_policy": "use_unknown", "missing_policy": "error", "category_order": "{}"}})
                    combined["nodes"][-1]["x"], combined["nodes"][-1]["y"] = 352, 288
                    combined["edges"] = [{"id": f"combined-{i}", "from": before["id"], "to": after["id"]}
                                         for i, (before, after) in enumerate(zip(combined["nodes"], combined["nodes"][1:]))]
                    apply_document(combined)
                    choose("encoder")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["magnitude"] for row in result["rows"]] == [0, 1, 1.5]
                    assert [(row["kind__red"], row["kind__blue"]) for row in result["rows"]] == [(1, 0), (0, 1), (0, 0)]
                    assert "kind__green" not in result["rows"][0], "Held-out category leaked into the encoding schema"
                    expect(page.get_by_role("region", name="Preprocessing result", exact=True)).to_contain_text("Category encoding")
                    screenshot("07-scaling-and-encoding.png")
                    page.get_by_label("Encoding method", exact=True).select_option("label_encode")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["kind"] for row in result["rows"]] == [1, 0, -1]
                    choose("normalizer")
                    page.get_by_label("Clip to output range", exact=True).select_option("yes")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["magnitude"] for row in result["rows"]] == [0, 1, 1]
                    passed.append("Math, training-fitted min–max scaling, optional clipping, one-hot and label encoding work together without held-out leakage")

                    windows_document = {
                        "version": 1, "id": "window-browser-fixture", "name": "Grouped sliding windows",
                        "nodes": [
                            {"id": "window-source", "kind": "csv", "label": "Time observations", "x": 48, "y": 80,
                             "config": {"csv": "timestamp,host,value,__split\n"
                                 "2026-11-01T00:03:00Z,a,8,train\n2026-11-01T00:01:00Z,b,100,train\n"
                                 "2026-11-01T00:00:00Z,a,2,train\n2026-11-01T00:01:00Z,a,4,train\n"
                                 "2026-11-01T00:04:00Z,a,16,test"}},
                            {"id": "row-tools", "kind": "rows", "label": "Sort observations", "x": 352, "y": 80,
                             "config": {"operation": "sort", "columns": "timestamp", "sort_type": "datetime", "ascending": "yes", "nulls": "last",
                                        "offset": "0", "limit": "100", "size": "2", "seed": "42", "replacement": "no", "keep": "first", "value": "0", "value_type": "text"}},
                            {"id": "windows", "kind": "window", "label": "Recent activity", "x": 656, "y": 80,
                             "config": {"mode": "rows", "columns": "value", "aggregations": "mean,sum,count", "group_by": "host",
                                        "window": "2", "duration": "2min", "timestamp_column": "timestamp", "min_periods": "1", "step": "1",
                                        "ddof": "0", "missing": "error", "prefix": "window", "respect_split": "yes"}},
                            {"id": "window-output", "kind": "output", "label": "Window result", "x": 656, "y": 288, "config": {"name": "Moving statistics"}},
                        ], "edges": [],
                    }
                    windows_document["edges"] = [{"id": f"window-chain-{i}", "from": before["id"], "to": after["id"]}
                                                 for i, (before, after) in enumerate(zip(windows_document["nodes"], windows_document["nodes"][1:]))]
                    apply_document(windows_document)
                    choose("windows")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["window__value__mean"] for row in result["rows"]] == [2, 100, 3, 6, 16]
                    assert [row["value"] for row in result["rows"]] == ["2", "100", "4", "8", "16"]
                    expect(page.get_by_role("region", name="Table transformation result", exact=True)).to_contain_text("Sliding window")
                    screenshot("08-grouped-sliding-windows.png")
                    passed.append("Stable datetime sorting and grouped row windows preserve observations and isolate training/test histories")

                    page.get_by_label("Step rows", exact=True).fill("2")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["window__value__mean"] for row in result["rows"]] == [2, 100, None, 6, 16]
                    page.get_by_label("Window mode", exact=True).select_option("time")
                    expect(page.get_by_label("Step rows", exact=True)).to_have_count(0)
                    expect(page.get_by_label("Window rows", exact=True)).to_have_count(0)
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["window__value__mean"] for row in result["rows"]] == [2, 100, 3, 8, 16]
                    page.get_by_label("Window mode", exact=True).select_option("expanding")
                    expect(page.get_by_label("Window duration", exact=True)).to_have_count(0)
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    expected_means = [2, 100, 3, 14 / 3, 16]
                    assert result["valid"] and all(abs(row["window__value__mean"] - expected) < 1e-12 for row, expected in zip(result["rows"], expected_means))
                    passed.append("Window step positions retain null gaps; elapsed-time boundaries and expanding histories use only preceding data")

                    summarized = draft()
                    summarized["nodes"].insert(-1, {"id": "group-summary", "kind": "summary", "label": "Summarize each host", "x": 352, "y": 288,
                        "config": {"group_by": "host", "columns": "value", "aggregations": "mean,sum,count", "missing": "error",
                                   "ddof": "0", "prefix": "summary", "respect_split": "yes"}})
                    summarized["edges"] = [{"id": f"summary-chain-{i}", "from": before["id"], "to": after["id"]}
                                           for i, (before, after) in enumerate(zip(summarized["nodes"], summarized["nodes"][1:]))]
                    apply_document(summarized)
                    choose("group-summary")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [(row["host"], row["__split"]) for row in result["rows"]] == [("a", "train"), ("b", "train"), ("a", "test")]
                    assert [row["summary__value__sum"] for row in result["rows"]] == [14, 100, 16]
                    assert [row["summary__value__count"] for row in result["rows"]] == [3, 1, 1]
                    expect(page.get_by_role("region", name="Table transformation result", exact=True)).to_contain_text("Group & summarize")
                    screenshot("09-grouped-summary.png")
                    passed.append("Group & summarize reduces observations to one row per host and split with explicit aggregate columns")

                    choose("row-tools")
                    page.get_by_label("Row operation", exact=True).select_option("slice")
                    expect(page.get_by_label("Sort values as", exact=True)).to_have_count(0)
                    page.get_by_label("Offset", exact=True).fill("1")
                    page.get_by_label("Row limit", exact=True).fill("2")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["summary__value__sum"] for row in result["rows"]] == [100, 2]
                    page.get_by_label("Row operation", exact=True).select_option("deduplicate")
                    page.get_by_label("Columns", exact=True).fill("host")
                    preview()
                    result = jobs[next(reversed(jobs))]["result"]
                    assert result["valid"] and [row["summary__value__sum"] for row in result["rows"]] == [8, 100]
                    page.get_by_label("Row operation", exact=True).select_option("sample")
                    preview()
                    first_sample = jobs[next(reversed(jobs))]["result"]["rows"]
                    preview()
                    assert jobs[next(reversed(jobs))]["result"]["rows"] == first_sample
                    passed.append("Row operation settings switch correctly between slicing, subset deduplication and deterministic sampling")

                    page.get_by_label("Load a pipeline template", exact=True).select_option("dad")
                    nodes(7, 6)
                    page.get_by_role("button", name="Check flow", exact=True).first.click()
                    expect(page.locator(".ps-canvas-head")).to_contain_text("Checks passed")
                    expect(page.locator(".ps-inspector")).to_contain_text("studio.raw")
                    passed.append("Project DAD template exposes seven registered steps without running live adapters")

                    page.get_by_label("Load a pipeline template", exact=True).select_option("sanity")
                    preview()
                    SETTINGS["theme"] = "dark"
                    page.reload(wait_until="networkidle")
                    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
                    preview()
                    screenshot("02-studio-dark.png")
                    page.set_viewport_size({"width": 390, "height": 844})
                    page.reload(wait_until="networkidle")
                    expect(page.locator(".ps-node")).to_have_count(4)
                    screenshot("03-studio-mobile.png")
                    dimensions = page.evaluate("({width: innerWidth, content: document.scrollingElement.scrollWidth})")
                    assert dimensions["content"] <= dimensions["width"] + 1, f"Mobile page overflows horizontally: {dimensions}"
                    expect(page.get_by_label("Search blocks", exact=True)).to_be_visible()
                    passed.append("Dark appearance and 390-pixel mobile layout without page horizontal overflow")

                    assert not errors, f"Browser script errors: {errors}"
                    assert not unexpected, f"Unexpected live or external requests: {unexpected}"
                    assert all(job["polls"] >= 2 for job in jobs.values()), "A run did not poll through its pending state"
                    passed.append("No browser errors, unexpected APIs or access to user databases, trained models or external services")
                    return {"passed": passed, "screenshots": screenshots, "mocked_api_requests": sorted(set(requests))}
                except BaseException:
                    screenshot("failure.png")
                    print(json.dumps({"passed_before_failure": passed, "browser_errors": errors, "unexpected_requests": unexpected}, indent=2), flush=True)
                    raise
                finally:
                    context.close()
            finally:
                browser.close()
    finally:
        http.shutdown()
        http.server_close()
        server_thread.join(timeout=5)
        SETTINGS["theme"] = "light"


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
