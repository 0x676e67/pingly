"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const filename = join(__dirname, "../src/app/server/ui/app.js");
const script = new vm.Script(readFileSync(filename, "utf8"), { filename });

function loadUI() {
    const ui = vm.createContext({
        TextEncoder,
        URLSearchParams,
        document: { addEventListener() {} },
        window: { matchMedia: () => ({}) },
    });
    script.runInContext(ui);
    return ui;
}

function requestHeaders(path, priority) {
    return [
        { name: ":path", value: path },
        { name: "priority", value: priority },
        { name: "sec-fetch-mode", value: "cors" },
    ];
}

function clientHeaders(headers) {
    return { direction: "ClientToServer", frame_type: "Headers", headers };
}

test("a full timeline preserves the current priority and the selected stream", async () => {
    const ui = loadUI();
    const state = vm.runInContext("state", ui);
    state.data = {};
    state.h3SelectedStreamId = "4";
    ui.refreshPriorityProbeViews = () => {};
    ui.showToast = assert.fail;
    ui.captureFetchPriorityProbe = async (path) => ({
        http3: {
            current_stream_id: 8,
            capture_truncated: true,
            headers: { headers: requestHeaders(path, "u=4") },
            streams: [{ stream_id: 4, path, event_indices: [0] }],
            events: [clientHeaders(requestHeaders(path, "u=1"))],
        },
    });

    await ui.runPriorityProbe("http3", { id: "fetch-auto", kind: "fetch" });

    const probe = state.priorityProbes.http3.get("fetch-auto");
    assert.equal(probe.status, "ok");
    assert.equal(probe.observation.priorityHeader, "u=4");
    assert.equal(probe.observation.requestContext, "cors / empty");
    assert.equal(probe.observation.streamId, null);
    assert.equal(state.h3SelectedStreamId, "4");
});

test("concurrent requests to the same path use the current stream, including stream zero", () => {
    const ui = loadUI();
    const path = "/api/all?connection=reuse";
    const current = requestHeaders(path, "u=1");
    const later = requestHeaders(path, "u=4");
    later[2].value = "navigate";
    const http3 = {
        current_stream_id: 0,
        headers: { headers: current },
        streams: [
            { stream_id: 0, path, event_indices: [0] },
            { stream_id: 4, path, event_indices: [1] },
        ],
        events: [clientHeaders(current), clientHeaders(later)],
    };
    const probe = ui.extractHttp3PriorityObservation({ http3 }, path);
    assert.equal(probe.priorityHeader, "u=1");
    assert.equal(probe.requestContext, "cors / empty");
    assert.equal(probe.streamId, 0);

    delete http3.current_stream_id;
    const legacy = ui.extractHttp3PriorityObservation({ http3 }, path);
    assert.equal(legacy.priorityHeader, "u=1");
    assert.equal(legacy.streamId, null);

    delete http3.headers;
    assert.throws(
        () => ui.extractHttp3PriorityObservation({ http3 }, path),
        /matching HTTP\/3 HEADERS frame was not captured/
    );
});

test("a probe updates the timeline and preserves the original JSON and download", async () => {
    const ui = loadUI();
    const state = vm.runInContext("state", ui);
    const refs = vm.runInContext("refs", ui);
    const path = "/api/all?connection=reuse";
    const initial = { http3: { headers: { headers: requestHeaders(path, "u=1") } } };
    const original = JSON.stringify(initial, null, 2);
    state.data = initial;
    refs.json = { removeAttribute() {} };
    refs.copyJsonButton = {};
    ui.syncJsonRouteOptions = () => {};
    ui.showJsonResponse("/api/all", initial);
    ui.refreshPriorityProbeViews = () => {};
    ui.showToast = assert.fail;
    const id = "9007199254740996";
    ui.captureFetchPriorityProbe = async (path) => {
        const headers = requestHeaders(path, "u=4");
        return {
            http3: {
                current_stream_id: id,
                headers: { headers },
                streams: [{ stream_id: id, path, event_indices: [0] }],
                events: [clientHeaders(headers)],
            },
        };
    };

    await ui.runPriorityProbe("http3", { id: "fetch-high", kind: "fetch" });
    assert.equal(refs.json.textContent, original);
    assert.equal(JSON.stringify(state.jsonData, null, 2), original);
    assert.equal(state.h3SelectedStreamId, id);
    assert.equal(state.h3ProbeTimeline.current_stream_id, id);

    let download;
    ui.Blob = Blob;
    ui.URL = {
        createObjectURL(blob) {
            download = blob;
            return "blob:report";
        },
        revokeObjectURL() {},
    };
    ui.document.createElement = () => ({ click() {}, remove() {} });
    ui.document.body = { append() {} };
    ui.showToast = () => {};
    ui.downloadJson();
    assert.equal(await download.text(), original + "\n");
});

test("truncated payload counts are lower bounds and empty captures are unknown", () => {
    const ui = loadUI();
    assert.equal(ui.capturedByteSize(0, true), "Unknown");
    assert.equal(ui.capturedByteSize(99, true), "≥99 B");
    assert.equal(ui.capturedByteSize(0, false), "0 B");
    assert.equal(ui.capturedByteSize(99, undefined), "99 B");
});

test("HTTP/3 distinguishes a cancelled response from a completed one on the same connection", () => {
    const ui = loadUI();
    ui.document.createElement = () => ({ append() {}, setAttribute() {}, addEventListener() {} });
    ui.renderHttp3EventTimeline = () => {};
    let labels;
    ui.createTable = (_, rows) => {
        labels = Array.from(rows, (row) => row.cells.at(-1).textContent);
    };

    const ended = { client_ended: true, server_ended: true };
    const cancelled = { direction: "ClientToServer", event_type: "StopSending", error_code: 0x10c };
    ui.renderHttp3Streams({
        streams: [
            { ...ended, stream_id: 0, event_indices: [0, 1] },
            { ...ended, stream_id: 4, event_indices: [2, 3] },
            { ...ended, stream_id: 8, event_indices: [4, 5] },
            { ...ended, stream_id: 12, event_indices: [6, 7], reset: true },
        ],
        events: [
            { direction: "ClientToServer", event_type: "Finished" },
            cancelled,
            { direction: "ServerToClient", event_type: "StopSending", error_code: 0x100 },
            { direction: "ServerToClient", event_type: "Finished" },
            { direction: "ClientToServer", event_type: "Finished" },
            { ...cancelled, error_code: 0x10e },
            { direction: "ClientToServer", event_type: "Reset", error_code: 0x10c },
            cancelled,
        ],
    });
    assert.deepEqual(labels, ["Cancelled", "Complete", "Stopped", "Reset"]);
});

test("a probe rejects current headers from a different request", () => {
    const ui = loadUI();
    const data = { http3: { headers: { headers: requestHeaders("/api/all?nonce=old", "u=1") } } };
    data.http3.streams = [{ stream_id: 0, path: "/api/all?nonce=new", event_indices: [0] }];
    data.http3.events = [clientHeaders(requestHeaders("/api/all?nonce=new", "u=2"))];
    assert.throws(
        () => ui.extractHttp3PriorityObservation(data, "/api/all?nonce=new"),
        /matching HTTP\/3 HEADERS frame was not captured/
    );
});

test("a captured stream keeps its ID and opening priority even with trailers", () => {
    const ui = loadUI();
    const path = "/api/all?nonce=probe";
    const data = {
        http3: {
            streams: [{ stream_id: 0, path, event_indices: [0, 1] }],
            events: [
                clientHeaders([...requestHeaders(path, "u=2"), { name: "priority", value: "i" }]),
                clientHeaders([{ name: "priority", value: "u=7" }]),
            ],
        },
    };
    const probe = ui.extractHttp3PriorityObservation(data, path);
    assert.equal(probe.priorityHeader, "u=2, i");
    assert.equal(probe.streamId, 0);
});
