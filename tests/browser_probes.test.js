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
        URL,
        URLSearchParams,
        document: { addEventListener() {} },
        window: { matchMedia: () => ({}) },
    });
    script.runInContext(ui);
    return ui;
}

test("only navigation opens the text report and keeps the protocol and timeline", () => {
    const ui = loadUI();
    for (const protocol of ["http2", "http3"]) {
        for (const id of ["navigation", "fetch-high", "fetch-auto", "fetch-low"]) {
            const path = ui.createPriorityProbePath(protocol, id);
            const url = new URL(path, "https://localhost");
            assert.equal(url.pathname, id === "navigation" ? "/api/priority/navigation" : "/api/all");
            assert.equal(url.searchParams.get("priority_protocol"), protocol);
            assert.equal(url.searchParams.get("priority_probe"), id);
            assert.equal(url.searchParams.get("connection"), "reuse");
        }
    }
});

test("navigation reads the finished popup once and rejects malformed reports promptly", async () => {
    const ui = loadUI();
    const path = ui.createPriorityProbePath("http2", "navigation");
    const timers = new Set();
    const popup = {
        location: {
            replace(url) {
                Object.assign(this, { pathname: url, search: "" });
            },
        },
        close() { this.closed = true; },
        document: { readyState: "complete", body: {} },
    };
    Object.assign(ui.window, {
        open: () => popup,
        setTimeout(fn) { timers.add(fn); return fn; },
        setInterval(fn) { timers.add(fn); return fn; },
        clearInterval(fn) { timers.delete(fn); },
        clearTimeout(fn) { timers.delete(fn); },
    });
    for (const valid of [true, false]) {
        popup.closed = false;
        const report = { field: "</pre><script> & {}" };
        popup.document.body.textContent = (valid ? "" : "error ") + JSON.stringify(report);
        const result = ui.captureNavigationPriorityProbe(path);
        const [navigate, poll] = timers;
        navigate();
        poll();
        if (valid) {
            assert.equal((await result).field, report.field);
        } else {
            await assert.rejects(result, /invalid report/);
        }
        assert.equal(popup.closed, true);
        assert.equal(timers.size, 0);
    }
});

test("the WebSocket inspector distinguishes the preferred and negotiated HTTP versions", () => {
    const ui = loadUI();
    const refs = vm.runInContext("refs", ui);
    const { websocket } = vm.runInContext("state", ui);
    function element() {
        return {
            dataset: {},
            classList: { toggle() {} },
            setAttribute() {},
            replaceChildren() {},
        };
    }
    ui.document.createElement = element;
    ui.window.location = new URL("https://localhost/");
    ui.renderWebSocketComposer = ui.renderWebSocketMessages = ui.renderWebSocketAnalysis = () => {};
    Object.assign(refs, {
        websocketStatus: element(),
        websocketStatusDot: element(),
        websocketStatusLabel: element(),
        websocketTransportNotice: element(),
        websocketConnectButton: element(),
        websocketTransportButtons: [],
        websocketUrl: element(),
    });
    for (const [preference, version, label, mismatch] of [
        ["http1", "HTTP/2.0", "HTTP/2", true],
        ["http2", "HTTP/2.0", "HTTP/2", false],
        ["http1", "HTTP/1.1", "HTTP/1.1", false],
        ["http2", "HTTP/1.1", "HTTP/1.1", true],
    ]) {
        ui.setWebSocketTransport(preference);
        assert.equal(ui.receiveWebSocketConnectionInfo(JSON.stringify({
            type: "connected",
            http_version: version,
        })), true);
        assert.equal(websocket.transport, preference);
        assert.equal(websocket.httpVersion, version);
        assert.ok(refs.websocketStatusLabel.textContent.includes(label));
        assert.equal(refs.websocketTransportNotice.hidden, !mismatch);
        if (mismatch) {
            assert.match(refs.websocketTransportNotice.textContent, /HTTP\/1\.1/);
            assert.match(refs.websocketTransportNotice.textContent, /HTTP\/2/);
        }
    }
    ui.setWebSocketTransport("http1");
    assert.equal(refs.websocketTransportNotice.hidden, true);
    assert.equal(refs.websocketStatusLabel.textContent, "Ready");
});
