"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const filename = join(__dirname, "../src/app/server/ui/app.js");
const ui = vm.createContext({
    TextEncoder,
    document: { addEventListener() {} },
    window: { matchMedia: () => ({}) },
});
new vm.Script(readFileSync(filename, "utf8"), { filename }).runInContext(ui);

function sample(name) {
    return JSON.parse(readFileSync(join(__dirname, "data", name + ".json"), "utf8"));
}

function settings(...pairs) {
    const variants = {
        1: "HeaderTableSize", 2: "EnablePush", 3: "MaxConcurrentStreams", 4: "InitialWindowSize",
        5: "MaxFrameSize", 6: "MaxHeaderListSize", 8: "EnableConnectProtocol", 9: "NoRfc7540Priorities",
    };
    return {
        frame_type: "Settings", stream_id: 0, length: pairs.length * 6,
        settings: pairs.map(([id, value]) => ({ [variants[id] ?? "Unknown"]: { id, value } })),
    };
}

function request(id, ...names) {
    return {
        frame_type: "Headers", stream_id: id, flags: { raw: 4 },
        headers: names.map(name => ({ name, value: "private" })),
    };
}

function report(...frames) {
    return {
        http_version: "HTTP/2.0",
        tls: { tls_version_negotiated: "TLSv1_3" },
        http2: { sent_frames: frames },
    };
}

function compare(a, b) {
    return ui.compareReports(ui.projectReport(a), ui.projectReport(b));
}

test("the built-in example shows the first SETTINGS difference in either order", () => {
    const [a, b] = ui.exampleReports();
    const result = ui.compareReports(a, b);
    assert.equal(result.incomplete, false);
    assert.equal(result.first.label, "HTTP/2 SETTINGS #3");
    assert.equal(result.first.left, "4 = 6291456 · INITIAL_WINDOW_SIZE");
    assert.equal(result.first.right, "4 = 2097152 · INITIAL_WINDOW_SIZE");
    const swapped = ui.compareReports(b, a);
    assert.equal(swapped.first.label, result.first.label);
    assert.equal(swapped.first.left, result.first.right);
    assert.equal(swapped.first.right, result.first.left);
});

test("legacy sent_frames and directional events agree for the Chrome fixtures", () => {
    const old = sample("chrome_150");
    const recent = sample("chrome_152");
    for (const left of [old, recent]) {
        const result = compare(left, recent);
        assert.equal(result.first, null);
        assert.equal(result.incomplete, false);
    }
    const projected = ui.projectReport(recent);
    assert.equal(projected.settings.length, 4);
    assert.equal(projected.settings[0], "1 = 65536 · HEADER_TABLE_SIZE");
    assert.equal(projected.received.length, 5);
    assert.equal(projected.streams.size, 1);
    assert.equal(projected.streamId, 1);
    assert.equal(compare(old, sample("firefox")).first.label, "HTTP/2 SETTINGS #3");
});

test("read older sent_frames exports with no SETTINGS stream ID, flag lists and string fields", () => {
    const initial = settings([2, 0], [4, 32]);
    delete initial.stream_id;
    const opening = request(1, ":method", ":authority", ":path", "accept", "accept");
    const current = report(settings([2, false], [4, 32]), opening);
    const old = report(initial, {
        ...opening,
        flags: ["EndStream (0x1)", "EndHeaders (0x4)"],
        headers: [
            ":method: GET", ":authority: private:443", ":path: /private",
            "cookie: private", "accept: private", "authorization: private",
            "x-private: accept: private", "accept: private",
        ],
    }, { ...opening, headers: ["cookie: :method: GET"] });
    const intermediate = report(initial, {
        ...opening,
        flags: [{ id: 1, name: "EndStream" }, { id: 4, name: "EndHeaders" }],
    });
    for (const data of [old, intermediate]) {
        const result = compare(data, current);
        assert.equal(result.first, null);
        assert.equal(result.incomplete, false);
        const projected = ui.projectReport(data);
        assert.equal(projected.streams.size, 1);
        assert.doesNotMatch(JSON.stringify([...projected.streams]), /private|cookie|authorization|GET/);
    }
    old.http2.sent_frames[1].headers[3] = "te: private";
    assert.equal(compare(current, old).first.label, "Request headers #1");
    old.http2.sent_frames[1].flags = ["EndStream (0x1)"];
    assert.equal(compare(current, old).incomplete, true);
    assert.equal(compare(current, old).first, null);
});

test("only older sent_frames can omit the connection ID of a non-empty SETTINGS frame", () => {
    const initial = settings([1, 42]);
    delete initial.stream_id;
    const data = report(initial);
    assert.equal(ui.projectReport(data).settings?.length, 1);
    data.http2.events = [{ ...initial, direction: "ClientToServer" }];
    assert.equal(ui.projectReport(data).settings, null);
    assert.equal(ui.projectReport(report({ ...initial, stream_id: 3 })).settings, null);
    const empty = settings();
    delete empty.stream_id;
    assert.equal(ui.projectReport(report(empty)).settings, null);
});

test("compare negotiated protocols first, then ordered settings, pseudo-headers and allowed names", () => {
    const left = report(settings([4, 5], [4, 7]), request(1, ":method", ":path", "accept", "te"));
    const right = report(settings([4, 5], [4, 8]), request(3, ":path", ":method", "te", "accept"));
    right.tls.tls_version_negotiated = "TLSv1_2";
    right.http_version = "HTTP/1.1";
    assert.equal(compare(left, right).first.label, "Negotiated TLS");
    right.tls = left.tls;
    assert.equal(compare(left, right).first.label, "HTTP version");
    right.http_version = left.http_version;
    assert.equal(compare(left, right).first.label, "HTTP/2 SETTINGS #2");
    right.http2.sent_frames[0] = left.http2.sent_frames[0];
    assert.equal(compare(left, right).first.label, "Pseudo-headers #1");
    right.http2.sent_frames[1] = request(3, ":method", ":path", "accept", "accept", "te");
    assert.equal(compare(left, right).first.label, "Request headers #2");
    right.http2.sent_frames[1] = request(3, ":method", ":path", "accept", "te", "te");
    assert.equal(compare(left, right).first.label, "Request headers #3");
});

test("exclude server frames, ACK, later settings, and trailers, keeping empty initial settings", () => {
    const first = request(1, ":method", "accept");
    const data = report(settings([4, 9]), request(3, ":method", "te"));
    data.http2.events = [
        { ...settings([4, 10]), direction: "ServerToClient" },
        { ...request(1, ":status", "te"), direction: "ServerToClient" },
        ...[{ ...settings(), ack: true }, settings(), settings([4, 1]), first, request(1, "te")]
            .map(frame => ({ ...frame, direction: "ClientToServer" })),
    ];
    const result = compare(data, report(settings(), first));
    assert.equal(result.first, null);
    assert.equal(result.incomplete, false);
    assert.equal(result.groups[1].rows[0].left, "Empty");
    assert.equal(ui.projectReport(data).settings.length, 0);
    assert.equal(compare(data, report(settings([4, 0]), first)).first.label, "HTTP/2 SETTINGS #1");
});

test("missing initial SETTINGS cannot be replaced by later updates or a malformed ACK", () => {
    const headers = request(1, ":method", "accept");
    const reference = report(settings([1, 64]), headers);
    for (const frames of [
        [headers, settings([1, 128])],
        [{ ...settings([1, 32]), ack: true }, settings([1, 128]), headers],
        [{ ...settings(), stream_id: 1, ack: true }, settings([1, 128]), headers],
    ]) {
        const result = compare(reference, report(...frames));
        assert.equal(result.incomplete, true);
        assert.equal(result.first, null);
        assert.equal(result.groups[1].rows[0].right, null);
    }
});

test("a SETTINGS update after WINDOW_UPDATE cannot replace an omitted initial frame", () => {
    const windowUpdate = { frame_type: "WindowUpdate", length: 4, increment: 1048576 };
    const update = settings([1, 8192]);
    delete update.stream_id;
    const headers = request(1, ":method", ":path", "accept");
    const legacy = report(windowUpdate, update, headers);
    const withEmpty = report(settings(), windowUpdate, settings([1, 4096]), headers);

    const result = compare(withEmpty, legacy);
    assert.equal(result.first, null);
    assert.equal(result.incomplete, true);
    assert.equal(result.groups[1].rows[0].left, "Empty");
    assert.equal(result.groups[1].rows[0].right, null);

    const different = report(windowUpdate, update, request(1, ":method", ":path", "te"));
    assert.equal(compare(withEmpty, different).first.label, "Request headers #1");
});

test("a pseudo-header after a visible or hidden regular field invalidates the header block", () => {
    const reference = report(settings(), request(1, ":method", ":path", "accept"));
    const current = report();
    current.http2.events = [settings(), request(1, ":method", "accept", ":path")]
        .map(frame => ({ ...frame, direction: "ClientToServer" }));
    const legacy = report(settings(), {
        ...request(1),
        flags: ["EndHeaders (0x4)"],
        headers: [":method: GET", "cookie: private", ":path: /", "accept: private"],
    });

    for (const data of [current, legacy]) {
        const result = compare(reference, data);
        assert.equal(result.first, null);
        assert.equal(result.incomplete, true);
        assert.equal(result.groups[2].rows[0].right, null);
        assert.equal(result.groups[3].rows[0].right, null);
    }
});

test("unknown and repeated request pseudo-headers make only that block unavailable", () => {
    const reference = report(settings(), request(1, ":method", ":path", "accept"));
    for (const extra of [":unknown", ":method", ":path"]) {
        const opening = request(1, ":method", ":path", extra, "accept");
        const current = report();
        current.http2.events = [settings(), opening]
            .map(frame => ({ ...frame, direction: "ClientToServer" }));
        const legacy = report(settings(), {
            ...opening,
            headers: [":method: GET", ":path: /", extra + ": private", "accept: private"],
        });
        for (const data of [current, legacy]) {
            const result = compare(reference, data);
            assert.equal(result.first, null);
            assert.equal(result.incomplete, true);
            assert.equal(result.groups[1].rows[0].right, "Empty");
            assert.equal(result.groups[2].rows[0].right, null);
            assert.equal(result.groups[3].rows[0].right, null);
        }
    }
});

test("select reused request streams independently, without comparing their IDs", () => {
    const left = ui.projectReport(report(settings(), request(1, ":method", "te"), request(3, ":method", "accept")));
    const right = ui.projectReport(report(settings(), request(7, ":method", "accept"), request(9, ":method", "te")));
    assert.equal(left.streamId, null);
    assert.equal(right.streamId, null);
    assert.equal(ui.compareReports(left, right).incomplete, true);
    left.streamId = 3;
    right.streamId = 7;
    assert.equal(ui.compareReports(left, right).first, null);
    assert.equal(ui.compareReports(left, right).incomplete, false);
    right.streamId = 9;
    assert.equal(ui.compareReports(left, right).first.label, "Request headers #1");
});

test("a damaged request on another stream cannot silently select the previous request", () => {
    const left = ui.projectReport(report(settings(), request(1, ":method", "accept")));
    for (const damaged of [
        request(3, ":path", "te"),
        { ...request(3, ":method"), headers: null },
        request(null, ":method"),
    ]) {
        const right = ui.projectReport(report(settings(), request(1, ":method", "te"), damaged));
        assert.equal(right.streamId, null);
        assert.equal(ui.compareReports(left, right).first, null);
        assert.equal(ui.compareReports(left, right).incomplete, true);
        right.streamId = 1;
        assert.equal(ui.compareReports(left, right).first.label, "Request headers #1");
    }
});

test("missing or incomplete fields never imply equality or hide later confirmed differences", () => {
    const left = report(settings([1, 42]), request(1, ":method", "accept"));
    const invalid = report({ ...settings([1, 11]), length: 12 }, request(3, ":method", "te"));
    invalid.tls = { tls_version: "TLSv1_2", cipher_suites: ["private"] };
    assert.equal(ui.projectReport(invalid).tls, null);
    assert.equal(ui.projectReport(invalid).settings, null);
    assert.equal(compare(left, invalid).first.label, "Request headers #1");
    for (const frame of [request(1, "te"), { ...request(1, ":method"), truncated: true },
        { ...request(1, ":method"), flags: { raw: 1 } }]) {
        const result = compare(left, report(settings([1, 42]), frame));
        assert.equal(result.incomplete, true);
        assert.equal(result.first, null);
    }
    const continued = { ...request(1, ":method", "accept"), flags: { raw: 1 },
        continuations: [{ stream_id: 1, flags: { raw: 4 } }] };
    assert.equal(compare(left, report(settings([1, 42]), continued)).incomplete, false);
});

test("damaged event metadata does not hide negotiated differences or fall back to stale frames", () => {
    const left = report(settings([4, 11]), request(1, ":method", "accept"));
    const damaged = report(settings([4, 22]), request(3, ":method", "te"));
    damaged.http2.events = [{ ...settings([4, 33]), direction: null }];
    damaged.tls.tls_version_negotiated = "TLSv1_2";
    const result = compare(left, damaged);
    assert.equal(result.first.label, "Negotiated TLS");
    assert.equal(result.incomplete, true);
    assert.equal(ui.projectReport(damaged).settings, null);
    assert.equal(ui.projectReport(damaged).streams.size, 0);
});

test("a missing server frame type keeps client SETTINGS and request streams comparable", () => {
    const reference = sample("chrome_152");
    const damaged = sample("chrome_152");
    const events = damaged.http2.events;
    delete events.find(frame => frame.direction === "ServerToClient").frame_type;
    const projected = ui.projectReport(damaged);
    assert.equal(projected.received, null);
    assert.equal(projected.streamId, 1);
    const same = compare(reference, damaged);
    assert.equal(same.first, null);
    assert.equal(same.incomplete, false);

    const initial = events.find(frame => frame.direction === "ClientToServer");
    initial.settings[0].HeaderTableSize.value = 1024;
    const result = compare(reference, damaged);
    assert.equal(result.first.label, "HTTP/2 SETTINGS #1");
    assert.equal(result.first.right, "1 = 1024 · HEADER_TABLE_SIZE");
    assert.equal(result.incomplete, false);
});

test("a missing client frame type preserves server context without trusting later client frames", () => {
    const data = report(settings([4, 11]), request(1, ":method"));
    data.http2.events = [
        { ...settings([4, 22]), direction: "ServerToClient" },
        { direction: "ClientToServer" },
        { ...settings([4, 33]), direction: "ClientToServer" },
        { ...request(3, ":method"), direction: "ClientToServer" },
    ];
    const projected = ui.projectReport(data);
    assert.equal(projected.received?.[0], "4 = 22 · INITIAL_WINDOW_SIZE");
    assert.equal(projected.settings, null);
    assert.equal(projected.streams.size, 0);
});

test("retain only allowlisted metadata and discard raw field values, identifiers and arbitrary labels", () => {
    const headers = request(1, ":method", ":authority", ":path", "accept", "cookie", "authorization",
        "proxy-authorization", "x-private", "set-cookie", "x-api-key", "accept");
    const data = report(settings([1, 12]), headers);
    data.address = data.user_agent = data.body = data.tls.client_random = "private";
    data.tls.tls_version_negotiated = data.http_version = "private";
    data.http2.sent_frames[0].settings = [{ private: { id: 42, value: "private" } }];
    const safe = ui.projectReport(data);
    assert.equal(safe.tls, null);
    assert.equal(safe.http, null);
    assert.equal(safe.settings, null);
    assert.deepEqual(Array.from(safe.streams.get(1).headers), ["accept", "accept"]);
    assert.doesNotMatch(JSON.stringify(safe, (_, v) => v?.entries && v?.get ? [...v] : v),
        /private|cookie|authorization|api-key/i);
    data.http2.sent_frames[0].settings = [{ private: { id: 42, value: 123 } }];
    assert.equal(ui.projectReport(data).settings, null);
    data.http2.sent_frames[0] = settings([42, 123]);
    assert.equal(ui.projectReport(data).settings[0], "42 = 123");
});

test("reject invalid documents and malformed frame collections", () => {
    for (const data of [null, [], {}, "private", { http2: { events: "private" } },
        { http2: { sent_frames: [null] } }, { http2: { events: [settings()] } },
        { http2: { events: [{ direction: "ServerToClient" }] } },
        { http_version: "HTTP/2.0", http2: "private" }]) {
        assert.throws(() => ui.projectReport(data), /Pingly/);
    }
});

test("an HTTP/3 report contributes only the negotiated versions", () => {
    const h3 = sample("h3_chrome");
    const h2 = sample("chrome_152");
    h3.http2 = h2.http2;
    const result = compare(h2, h3);
    assert.equal(result.first.label, "HTTP version");
    assert.equal(result.first.right, "HTTP/3.0");
    assert.equal(result.incomplete, true);
    assert.equal(ui.projectReport(h3).streams.size, 0);
    assert.equal(ui.projectReport(h3).settings, null);
});

test("oversize sections are unavailable without silently comparing a prefix", () => {
    const data = report(settings(...Array(2049).fill([4, 1])),
        request(1, ":method", ...Array(2048).fill("accept")));
    const result = compare(data, data);
    assert.equal(result.incomplete, true);
    assert.equal(result.first, null);
    assert.equal(result.groups[1].rows[0].left, null);
    assert.equal(result.groups[3].rows[0].right, null);
});

test("file errors never expose the filename, parse input or file reader errors", async () => {
    const file = { name: "private", size: 10, text: async () => '{"private":' };
    assert.match((await ui.readCompareFile(file)).error, /^Invalid JSON/);
    file.text = async () => "[]";
    assert.match((await ui.readCompareFile(file)).error, /Pingly/);
    file.text = async () => { throw new Error("private"); };
    const failed = await ui.readCompareFile(file);
    assert.match(failed.error, /read/);
    assert.doesNotMatch(JSON.stringify(failed), /private/);
    file.size = 8 * 1024 * 1024;
    file.text = async () => JSON.stringify(report(settings(), request(1, ":method")));
    assert.equal((await ui.readCompareFile(file)).report.streamId, 1);
    file.size++;
    file.text = assert.fail;
    assert.match((await ui.readCompareFile(file)).error, /8 MiB/);
});

test("compare the wire ID and numeric value, including boolean settings and unknown IDs", () => {
    const a = report(settings([2, false], [8, true], [65535, 4294967295]), request(1, ":method"));
    const b = report(settings([2, 0], [8, 1], [65535, 4294967295]), request(5, ":method"));
    b.http2.events = [];
    assert.equal(compare(a, b).incomplete, false);
    assert.equal(compare(a, b).first, null);
    for (const invalid of [[1, false], [-1, 2], [65536, 1], [1, -1], [4, 1.5], [4, 4294967296]]) {
        assert.equal(ui.projectReport(report(settings(invalid))).settings, null);
    }
});

test("respect per-direction capture limits and keep server context out of client results", () => {
    const data = report(settings(), request(1, ":method"));
    const server = { direction: "ServerToClient", frame_type: "Data", truncated: true };
    const client = data.http2.sent_frames.map(frame => ({ ...frame, direction: "ClientToServer" }));
    data.http2.events = [...Array(512).fill(server), ...client];
    assert.equal(compare(data, data).incomplete, false);
    data.http2.events.push(...Array(510).fill({ direction: "ClientToServer", frame_type: "Data" }));
    assert.equal(compare(data, data).incomplete, true);
    data.http2.capture_truncated = false;
    assert.equal(compare(data, data).incomplete, false);
    data.http2.capture_truncated = true;
    data.http2.capture = { server: "byte_limit" };
    assert.equal(compare(data, data).incomplete, false);
    data.http2.capture.client = "header_limit";
    assert.equal(compare(data, data).incomplete, true);
    assert.equal(ui.projectReport(data).streamId, null);
    delete data.http2.capture;
    delete data.http2.capture_truncated;
    data.http2.events.pop();
    assert.equal(compare(data, data).incomplete, false);
    client[1].flags.raw = 0;
    client[1].continuations = [{ frame_type: "Continuation", stream_id: 1, flags: { raw: 4 } }];
    assert.equal(compare(data, data).incomplete, true);
    data.http2.events = [];
    data.http2.capture_truncated = true;
    assert.equal(compare(data, data).incomplete, true);
});

test("an unmatched current request does not auto-select another stream in the comparison", () => {
    const data = report(settings(), request(1, ":method"));
    for (const id of [null, 3]) {
        data.http2.current_stream_id = id;
        assert.equal(ui.projectReport(data).streamId, null);
        assert.equal(compare(data, data).incomplete, true);
    }
});

test("a capture without the first HEADERS retains SETTINGS but cannot establish a match", () => {
    const data = report(settings([1, 42]));
    data.http2.current_stream_id = null;
    data.http2.capture_truncated = true;
    data.http2.capture = { client: "header_limit" };
    data.http2.streams = [];
    data.http2.events = data.http2.sent_frames.map(frame => ({ ...frame, direction: "ClientToServer" }));
    const projected = ui.projectReport(data);
    assert.equal(projected.partial, true);
    assert.equal(projected.streamId, null);
    assert.equal(projected.streams.size, 0);
    assert.equal(compare(data, data).incomplete, true);
    assert.equal(compare(data, report(settings([1, 64]))).first.label, "HTTP/2 SETTINGS #1");
});

test("ambiguous opening blocks and invalid continuations yield unavailable headers", () => {
    const valid = request(1, ":method", "te");
    const left = report(settings(), valid);
    for (const frames of [
        [valid, request(1, ":method", "accept")],
        [{ ...valid, flags: { raw: 0 }, continuations: [{ stream_id: 3, flags: { raw: 4 } }] }],
        [{ ...valid, flags: { raw: -1 } }],
        [{ ...valid, flags: undefined }],
        [{ ...valid, flags: { raw: 0 }, continuations: [{ frame_type: "Data", stream_id: 1, flags: { raw: 4 } }] }],
        [request(2, ":method", "accept")],
        [request(1, ":status", ":method", "te")],
        [{ ...valid, direction: "ServerToClient" }],
    ]) {
        const result = compare(left, report(settings(), ...frames));
        assert.equal(result.incomplete, true);
        assert.equal(result.first, null);
    }
});
