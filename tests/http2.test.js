"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const filename = join(__dirname, "../src/app/server/ui/app.js");
const script = new vm.Script(readFileSync(filename, "utf8"), { filename });

function loadUI() {
    class Element {
        dataset = {};
        classList = { add() {} };
        children = [];
        append(...nodes) { this.children.push(...nodes); }
        replaceChildren(...nodes) { this.children = nodes; }
        hasChildNodes() { return this.children.length > 0; }
        get textContent() { return this.children.map(node => node.textContent).join(" "); }
        set textContent(text) { this.children = [{ textContent: text }]; }
        setAttribute() {}
        addEventListener() {}
    }
    const panels = { "h2-content": new Element(), "h3-content": new Element() };
    const ui = vm.createContext({
        Error,
        Node: Element,
        TextEncoder,
        URLSearchParams,
        document: {
            addEventListener() {},
            createElement: () => new Element(),
            getElementById: id => panels[id],
        },
        window: { matchMedia: () => ({}) },
    });
    script.runInContext(ui);
    return ui;
}

function request(id, path, priority) {
    return {
        direction: "ClientToServer", frame_type: "Headers", stream_id: id, flags: { raw: 4 },
        headers: [
            { name: ":method", value: "GET" },
            { name: ":path", value: path },
            { name: "priority", value: priority },
        ],
    };
}

test("HTTP/2 request headers and priority probes use the current opening block", () => {
    const ui = loadUI();
    const path = "/api/all?connection=reuse";
    const opening = request(1, path, "u=1");
    opening.headers.push({ name: "priority", value: "i" });
    const events = [
        opening,
        request(3, path, "u=2"),
        { ...opening, direction: "ServerToClient", headers: [{ name: ":status", value: "200" }] },
        { ...opening, headers: [{ name: "priority", value: "u=7" }], flags: { raw: 5 } },
    ];
    const data = { http2: { current_stream_id: 1, events } };
    assert.equal(ui.getRequestHeaders(data, path)[2].value, "u=1");
    const probe = ui.extractHttp2PriorityObservation(data, path);
    assert.equal(probe.streamId, 1);
    assert.equal(probe.priorityHeader, "u=1, i");
    assert.throws(() => ui.extractHttp2PriorityObservation(data, "/other"), /not captured/);

    delete data.http2.current_stream_id;
    assert.equal(ui.getRequestHeaders(data, path).length, 0);
    data.http2 = { sent_frames: [opening, request(3, "/other", "u=2")] };
    assert.equal(ui.extractHttp2PriorityObservation(data, path).streamId, 1);
    data.http2.current_stream_id = null;
    assert.equal(ui.getRequestHeaders(data, path).length, 0);
    assert.throws(() => ui.extractHttp2PriorityObservation(data, path), /not captured/);
});

test("a failed probe replaces the previous timeline without changing the report used for copy and download", async () => {
    const ui = loadUI();
    const state = vm.runInContext("state", ui);
    const panel = ui.document.getElementById("h2-content");
    const scenario = { id: "fetch-auto", kind: "fetch" };
    const initial = {
        http2: {
            current_stream_id: 1, events: [request(1, "/original", "u=1")],
            streams: [{ stream_id: 1, method: "GET", path: "/original", event_indices: [0] }],
        },
    };
    const original = JSON.stringify(initial);
    state.data = state.jsonData = initial;
    ui.showToast = assert.fail;
    ui.captureFetchPriorityProbe = async path => ({
        http2: {
            current_stream_id: 3, events: [request(3, path, "u=2")],
            streams: [{ stream_id: 3, method: "GET", path, event_indices: [0] }],
        },
    });
    await ui.runPriorityProbe("http2", scenario);
    assert.equal(state.h2SelectedStreamId, 3);
    assert.match(panel.textContent, /Stream 3 timeline/);

    const truncated = {
        ...state.h2ProbeTimeline, current_stream_id: null,
        capture_truncated: true, capture: { client: "frame_limit" },
    };
    ui.showToast = () => {};
    ui.captureFetchPriorityProbe = async () => ({ http2: truncated });
    await ui.runPriorityProbe("http2", scenario);
    assert.equal(state.priorityProbes.http2.get(scenario.id).status, "error");
    assert.equal(state.h2SelectedStreamId, null);
    assert.match(panel.textContent, /Latest priority probe/);
    assert.match(panel.textContent, /Client frame limit/);
    assert.match(panel.textContent, /Current request unavailable/);
    assert.doesNotMatch(panel.textContent, /Stream 3 timeline/);

    ui.captureFetchPriorityProbe = async () => { throw new Error("Probe timed out"); };
    await ui.runPriorityProbe("http2", scenario);
    assert.match(panel.textContent, /Probe timed out/);
    assert.match(panel.textContent, /Stream 1 timeline/);
    assert.doesNotMatch(panel.textContent, /Latest priority probe|Client frame limit/);
    assert.equal(JSON.stringify(state.jsonData), original);
    assert.equal(JSON.stringify(state.data), original);
});

test("a capture ending before the first request still displays the connection and its limit", () => {
    const ui = loadUI();
    const settings = { frame_type: "Settings", stream_id: 0, settings: [] };
    const http2 = {
        current_stream_id: null, capture_truncated: true, capture: { client: "header_limit" },
        sent_frames: [settings], events: [{ ...settings, direction: "ClientToServer" }], streams: [],
    };
    ui.renderHttp2(http2);
    const content = ui.document.getElementById("h2-content").textContent;
    assert.match(content, /Not available/);
    assert.match(content, /Client header limit/);
    assert.match(content, /No HTTP\/2 request streams were captured/);
    assert.match(content, /Settings/);
    assert.equal(ui.getRequestHeaders({ http2 }).length, 0);
});

test("stream selection skips priority-only targets and shows directional capture limits", () => {
    const ui = loadUI();
    const state = vm.runInContext("state", ui);
    const streams = [
        { stream_id: 1, method: "GET", event_indices: [0], client_wire_bytes: 12, server_wire_bytes: 5 },
        { stream_id: 3, method: "GET", event_indices: [1] },
        { stream_id: 5, event_indices: [2], priority: { updates: [{ value: "" }] } },
    ];
    const events = [
        request(1, "/current", "i"), request(3, "/other", "u=2"),
        { frame_type: "PriorityUpdate", stream_id: 0, prioritized_stream_id: 5, priority: "" },
    ];
    const http2 = { streams, events, current_stream_id: 1, capture_truncated: true, capture: { server: "byte_limit" } };
    const content = [];
    ui.createSection = () => ({ append: element => content.push(element) });
    ui.renderHttp2EventTimeline = () => {};
    ui.createTable = (_, rows) => rows;
    ui.renderHttp2Streams(http2);
    assert.equal(state.h2SelectedStreamId, 1);
    assert.match(content[0].textContent, /Server byte limit/);
    const rows = content[1];
    assert.equal(rows[0].cells[5], "12 B / ≥5 B");
    assert.equal(rows[2].cells[2].textContent, "Default (updated)");
    assert.equal(rows[2].cells.at(-1).textContent, "No request seen");
    state.h2SelectedStreamId = null;
    http2.current_stream_id = null;
    ui.renderHttp2Streams(http2);
    assert.equal(state.h2SelectedStreamId, null);
    delete http2.current_stream_id;
    ui.renderHttp2Streams(http2);
    assert.equal(state.h2SelectedStreamId, 3);
    state.h2ProbeTimeline = http2;
    state.h2SelectedStreamId = null;
    ui.renderHttp2Streams(http2);
    assert.equal(state.h2SelectedStreamId, null);
});

test("only a server NO_ERROR after a completed response can stop an unfinished upload", () => {
    const ui = loadUI();
    const end = { direction: "ServerToClient", frame_type: "Data", flags: { raw: 1 } };
    const reset = { direction: "ServerToClient", frame_type: "RstStream", error_code: { id: 0 } };
    function label(...events) {
        const stream = { reset: true, event_indices: events.map((_, index) => index) };
        return ui.createHttp2StreamState(stream, events).textContent;
    }
    assert.equal(label(end, reset), "Response sent · NO_ERROR");
    assert.equal(label({ ...end, frame_type: "Headers" }, reset), "Response sent · NO_ERROR");
    assert.equal(label(reset, end), "Reset");
    assert.equal(label(end, { ...reset, error_code: { id: 8 } }), "Reset");
    assert.equal(label(end, { ...reset, direction: "ClientToServer" }), "Reset");
    assert.equal(label({ ...end, direction: "ClientToServer" }, end, reset), "Reset");
    assert.equal(ui.http2FrameName({ frame_type: "Unknown", type_id: 3 }), "RstStream");
});

test("summary and navigation count both directions with a sent_frames fallback", () => {
    const ui = loadUI();
    const data = JSON.parse(readFileSync(join(__dirname, "data/chrome_152.json"), "utf8"));
    const counts = {};
    ui.setText = (id, text) => { counts[id] = text; };
    for (const frames of [data.http2.events, data.http2.sent_frames]) {
        ui.renderSummary(data);
        ui.renderNavigationCounts(data, ui.getRequestHeaders(data));
        assert.equal(counts["summary-frames"], String(frames.length));
        assert.equal(counts["h2-count"], String(frames.length));
        delete data.http2.events;
    }
});
