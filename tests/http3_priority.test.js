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
            headers: { headers: requestHeaders(path, "u=4") },
            streams: [{ stream_id: 4, path: "/", event_indices: [0] }],
            events: [clientHeaders(requestHeaders("/", "u=1"))],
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

test("a probe rejects current headers from a different request", () => {
    const ui = loadUI();
    const data = { http3: { headers: { headers: requestHeaders("/api/all?nonce=old", "u=1") } } };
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
                clientHeaders(requestHeaders(path, "u=2")),
                clientHeaders([{ name: "priority", value: "u=7" }]),
            ],
        },
    };
    const probe = ui.extractHttp3PriorityObservation(data, path);
    assert.equal(probe.priorityHeader, "u=2");
    assert.equal(probe.streamId, 0);
});
