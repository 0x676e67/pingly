"use strict";

const VIEW_META = {
    overview: ["Current request", "Connection analysis"],
    tls: ["Client hello", "TLS analysis"],
    http: ["Header order", "HTTP request"],
    h2: ["Frame sequence", "HTTP/2 analysis"],
    h3: ["Transport parameters", "HTTP/3 analysis"],
    ws: ["Live connection", "WebSocket debugger"],
    tcp: ["Packet capture", "TCP analysis"],
    proxy: ["Cross-layer latency", "Latency analysis"],
    compare: ["TLS & HTTP/2", "Compare reports"],
    json: ["Serialized response", "Raw JSON"],
};
const VIEW_ORDER = Object.keys(VIEW_META);
const SERVER_ROUTES = /* PINGLY_ROUTES */ [];
const DEFAULT_JSON_ROUTE = "/api/all";
const CONNECTION_REUSE_PARAMETER = "connection";
const CONNECTION_REUSE_VALUE = "reuse";
const LATENCY_PATH = "/api/latency";
const WEBSOCKET_PATH = "/api/websocket";
const WEBSOCKET_PREPARE_PATHS = {
    http1: "/api/websocket/http1",
    http2: "/api/websocket/http2",
};
const WEBSOCKET_TRANSPORT_LABELS = {
    http1: "HTTP/1.1",
    http2: "HTTP/2",
};
const WEBSOCKET_PREPARE_RETRY_STATUS = 409;
const UNAVAILABLE_LABEL = "Unavailable";
const COMPARE_LABELS = ["Report A", "Report B"];
const COMPARE_FILE_LIMIT = 8 * 1024 * 1024;
const COMPARE_LIST_LIMIT = 2048;
const HTTP2_CAPTURE_MAX_FRAMES = 512; // Per direction in tracker/inspector.rs.
const HTTP2_SETTINGS = new Map([
    [1, { variant: "HeaderTableSize", name: "HEADER_TABLE_SIZE" }],
    [2, { variant: "EnablePush", name: "ENABLE_PUSH" }],
    [3, { variant: "MaxConcurrentStreams", name: "MAX_CONCURRENT_STREAMS" }],
    [4, { variant: "InitialWindowSize", name: "INITIAL_WINDOW_SIZE" }],
    [5, { variant: "MaxFrameSize", name: "MAX_FRAME_SIZE" }],
    [6, { variant: "MaxHeaderListSize", name: "MAX_HEADER_LIST_SIZE" }],
    [8, { variant: "EnableConnectProtocol", name: "ENABLE_CONNECT_PROTOCOL" }],
    [9, { variant: "NoRfc7540Priorities", name: "NO_RFC7540_PRIORITIES" }],
]);
// Store the canonical names, never slices of legacy "name: value" strings.
const COMPARE_HEADERS = new Map([
    ":method", ":scheme", ":authority", ":path", ":protocol",
    "accept", "accept-encoding", "accept-language", "cache-control", "content-encoding",
    "content-length", "content-type", "dnt", "if-modified-since", "if-none-match",
    "pragma", "priority", "range", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "sec-gpc",
    "te", "upgrade-insecure-requests", "user-agent",
].map(name => [name, name]));
const JSON_ROUTE_FEEDBACK_MS = 300;
const PRIORITY_PROBE_TIMEOUT_MS = 10_000;
const PRIORITY_PROBE_SETTLE_MS = 250;
const H3_REQUEST_CANCELLED = 0x10c;
const WEBSOCKET_DEFAULT_MAX_MESSAGE_SIZE = 256 * 1024;
const WEBSOCKET_HISTORY_LIMIT = 100;
const WEBSOCKET_TEXT_PREVIEW_LIMIT = 4096;
const WEBSOCKET_BINARY_PREVIEW_LIMIT = 512;
const UTF8_ENCODER = new TextEncoder();
const PRIORITY_PROBES = [
    {
        id: "navigation",
        label: "Navigation",
        context: "document",
        icon: "external-link",
        kind: "navigation",
    },
    {
        id: "fetch-high",
        label: "Fetch high",
        context: "fetch(high)",
        icon: "arrow-up",
        kind: "fetch",
        priority: "high",
    },
    {
        id: "fetch-auto",
        label: "Fetch auto",
        context: "fetch(auto)",
        icon: "minus",
        kind: "fetch",
        priority: "auto",
    },
    {
        id: "fetch-low",
        label: "Fetch low",
        context: "fetch(low)",
        icon: "arrow-down",
        kind: "fetch",
        priority: "low",
    },
];

// Blink assigns a baseline from the resource type before applying loading hints. Source:
// <https://chromium.googlesource.com/chromium/src/+/HEAD/third_party/blink/renderer/platform/loader/fetch/resource_fetcher.cc>
const CHROMIUM_RESOURCE_DEFAULTS = [
    { resource: "CSS / font", blink: "VeryHigh", net: "HIGHEST", weight: 256 },
    { resource: "fetch() / XSL / script", blink: "High", net: "MEDIUM", weight: 220 },
    { resource: "Manifest", blink: "Medium", net: "LOW", weight: 183 },
    { resource: "Image / media / SVG", blink: "Low", net: "LOWEST", weight: 147 },
    {
        resource: "Prefetch / speculation / dictionary",
        blink: "VeryLow",
        net: "IDLE",
        weight: 110,
    },
];

// Chromium maps Blink priorities to net priorities, then through the legacy SPDY scale. Sources:
// <https://chromium.googlesource.com/chromium/src/+/HEAD/third_party/blink/renderer/platform/exported/web_url_request.cc>
// <https://chromium.googlesource.com/chromium/src/+/HEAD/net/spdy/spdy_http_utils.cc>
const CHROMIUM_PRIORITY_BY_WEIGHT = new Map([
    [256, "VeryHigh / HIGHEST"],
    [220, "High / MEDIUM"],
    [183, "Medium / LOW"],
    [147, "Low / LOWEST"],
    [110, "VeryLow / IDLE"],
    [74, "THROTTLED"],
]);
const HTTP2_UNKNOWN_FRAME_NAMES = new Map([
    [0x00, "Data"],
    [0x03, "RstStream"],
    [0x05, "PushPromise"],
    [0x06, "Ping"],
    [0x07, "GoAway"],
    [0x0a, "AltSvc"],
    [0x0c, "Origin"],
    [0x10, "PriorityUpdate"],
]);

const state = {
    data: null,
    jsonData: null,
    jsonRoute: DEFAULT_JSON_ROUTE,
    jsonLoadingRoute: null,

    priorityProbes: {
        http2: new Map(),
        http3: new Map(),
    },
    priorityProbeRunning: new Set(),
    h2SelectedStreamId: null,
    h2ProbeTimeline: null,
    h3SelectedStreamId: null,
    h3ProbeTimeline: null,
    proxyAnalysis: null,
    proxyError: "",
    proxyProgress: 0,
    proxyRunning: false,
    proxySamplesCompleted: 0,
    proxySamplesTotal: 0,
    proxySocket: null,
    proxyTimer: null,
    websocket: {
        address: "",
        closeRequested: false,
        error: "",
        headers: [],
        httpVersion: "",
        maxMessageSize: WEBSOCKET_DEFAULT_MAX_MESSAGE_SIZE,
        messages: [],
        mode: "text",
        prepareController: null,
        receivedConnectionInfo: false,
        socket: null,
        status: "idle",
        tls: null,
        transport: "http1",
    },
    activeView: "overview",
    controller: null,
    jsonController: null,
};

const refs = {};
const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
const desktopLayout = window.matchMedia("(min-width: 768px)");
let toastTimer;
let followsSystemTheme = true;

document.addEventListener("DOMContentLoaded", init);

function init() {
    refs.loading = document.getElementById("loading-state");
    refs.error = document.getElementById("error-state");
    refs.errorMessage = document.getElementById("error-message");
    refs.workspace = document.getElementById("analysis-workspace");
    refs.summary = document.getElementById("connection-summary");
    refs.capturedAt = document.getElementById("captured-at");
    refs.status = document.getElementById("capture-status");
    refs.statusLabel = document.getElementById("capture-status-label");
    refs.statusDot = document.getElementById("capture-status-dot");
    refs.themeButton = document.getElementById("theme-button");

    refs.downloadButton = document.getElementById("download-button");
    refs.retryButton = document.getElementById("retry-button");

    refs.copyJsonButton = document.getElementById("copy-json-button");
    refs.json = document.getElementById("json-content");
    refs.jsonRoutes = document.getElementById("json-route-options");
    refs.jsonRouteLabel = document.getElementById("json-route-label");
    refs.toast = document.getElementById("toast");
    refs.main = document.getElementById("main-content");
    refs.sidebar = document.getElementById("analysis-sidebar");
    refs.sidebarToggle = document.getElementById("sidebar-toggle");
    refs.sidebarBackdrop = document.getElementById("analysis-sidebar-backdrop");
    refs.navItems = Array.from(document.querySelectorAll("[data-view]"));
    refs.panels = Array.from(document.querySelectorAll("[data-panel]"));
    refs.websocketStatus = document.getElementById("websocket-status");
    refs.websocketStatusDot = document.getElementById("websocket-status-dot");
    refs.websocketStatusLabel = document.getElementById("websocket-status-label");
    refs.websocketTransportNotice = document.getElementById("websocket-transport-notice");
    refs.websocketUrl = document.getElementById("websocket-url");
    refs.websocketConnectButton = document.getElementById("websocket-connect-button");
    refs.websocketAnalysis = document.getElementById("websocket-analysis-content");
    refs.websocketModeButtons = Array.from(
        document.querySelectorAll("[data-websocket-mode]")
    );
    refs.websocketTransportButtons = Array.from(
        document.querySelectorAll("[data-websocket-transport]")
    );
    refs.websocketInput = document.getElementById("websocket-message-input");
    refs.websocketInputSize = document.getElementById("websocket-message-size");
    refs.websocketSendButton = document.getElementById("websocket-send-button");
    refs.websocketClearButton = document.getElementById("websocket-clear-button");
    refs.websocketMessageLog = document.getElementById("websocket-message-log");
    refs.websocketMessageCount = document.getElementById("websocket-message-count");

    renderJsonRouteOptions();
    initCompare();
    bindEvents();
    restoreTheme();
    refs.websocketUrl.textContent = websocketUrl();
    renderWebSocket();

    const initialView = window.location.hash.slice(1);
    if (VIEW_ORDER.includes(initialView)) {
        state.activeView = initialView;
    }
    activateView(state.activeView, false);
    paintIcons();
    syncSidebarLayout();
}

function bindEvents() {
    refs.navItems.forEach(function (item) {
        item.addEventListener("click", function () {
            const mobile = !desktopLayout.matches;

            activateView(item.dataset.view, true);
            setMobileSidebar(false);

            if (mobile) {
                refs.main.focus();
            }
        });

        item.addEventListener("keydown", function (event) {
            if (!["ArrowDown", "ArrowRight", "ArrowUp", "ArrowLeft"].includes(event.key)) {
                return;
            }

            event.preventDefault();
            const direction = event.key === "ArrowDown" || event.key === "ArrowRight" ? 1 : -1;
            const current = VIEW_ORDER.indexOf(item.dataset.view);
            const next = (current + direction + VIEW_ORDER.length) % VIEW_ORDER.length;
            activateView(VIEW_ORDER[next], true);
            refs.navItems[next].focus();
        });
    });

    refs.retryButton.addEventListener("click", fetchAnalysis);

    refs.downloadButton.addEventListener("click", downloadJson);
    refs.copyJsonButton.addEventListener("click", function () {
        if (state.jsonData !== null) {
            copyText(JSON.stringify(state.jsonData, null, 2), refs.copyJsonButton);
        }
    });
    refs.jsonRoutes.addEventListener("click", function (event) {
        const button = event.target.closest("[data-json-route]");
        if (button) {
            void selectJsonRoute(button.dataset.jsonRoute);
        }
    });
    refs.themeButton.addEventListener("click", toggleTheme);
    refs.sidebarToggle.addEventListener("click", function () {
        const opening = !refs.sidebar.classList.contains("is-open");
        setMobileSidebar(opening);

        if (opening) {
            const activeItem = refs.navItems.find(function (item) {
                return item.dataset.view === state.activeView;
            });
            activeItem?.focus();
        }
    });
    refs.sidebarBackdrop.addEventListener("click", function () {
        setMobileSidebar(false);
        refs.sidebarToggle.focus();
    });
    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape" && refs.sidebar.classList.contains("is-open")) {
            setMobileSidebar(false);
            refs.sidebarToggle.focus();
        }
    });
    systemTheme.addEventListener("change", syncSystemTheme);
    desktopLayout.addEventListener("change", syncSidebarLayout);
    window.addEventListener("resize", syncSidebarLayout, { passive: true });
    window.addEventListener("hashchange", function () {
        activateView(window.location.hash.slice(1) || "overview", false);
    });
    window.addEventListener("load", syncSidebarLayout, { once: true });
    window.addEventListener("beforeunload", closeWebSocketForUnload);

    refs.websocketConnectButton.addEventListener("click", toggleWebSocket);
    refs.websocketSendButton.addEventListener("click", sendWebSocketMessage);
    refs.websocketClearButton.addEventListener("click", clearWebSocketMessages);
    refs.websocketInput.addEventListener("input", renderWebSocketComposer);
    refs.websocketInput.addEventListener("keydown", function (event) {
        if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
            event.preventDefault();
            sendWebSocketMessage();
        }
    });
    refs.websocketModeButtons.forEach(function (button) {
        button.addEventListener("click", function () {
            setWebSocketMode(button.dataset.websocketMode);
        });
    });
    refs.websocketTransportButtons.forEach(function (button) {
        button.addEventListener("click", function () {
            setWebSocketTransport(button.dataset.websocketTransport);
        });
    });
}

function syncSidebarLayout() {
    setMobileSidebar(refs.sidebar.classList.contains("is-open"));
}

function setMobileSidebar(open) {
    const mobile = !desktopLayout.matches;
    const visible = mobile && open;

    refs.sidebar.classList.toggle("is-open", visible);
    refs.sidebarToggle.setAttribute("aria-expanded", String(visible));
    refs.sidebarToggle.setAttribute(
        "aria-label",
        visible ? "Close analysis navigation" : "Open analysis navigation"
    );
    refs.sidebarToggle.title = visible
        ? "Close analysis navigation"
        : "Open analysis navigation";
    refs.sidebar.toggleAttribute("inert", mobile && !visible);

    if (mobile) {
        refs.sidebar.setAttribute("aria-hidden", String(!visible));
    } else {
        refs.sidebar.removeAttribute("aria-hidden");
    }

    refs.sidebarBackdrop.hidden = !visible;
    document.body.classList.toggle("mobile-sidebar-open", visible);
}

function restoreTheme() {
    let theme;

    try {
        const stored = window.localStorage.getItem("pingly-theme");
        if (stored === "light" || stored === "dark") {
            theme = stored;
        }
    } catch (_) {
        // The system preference remains available when storage is blocked.
    }

    followsSystemTheme = theme === undefined;
    applyTheme(theme ?? preferredSystemTheme());
}

function preferredSystemTheme() {
    return systemTheme.matches ? "dark" : "light";
}

function syncSystemTheme() {
    if (followsSystemTheme) {
        applyTheme(preferredSystemTheme());
    }
}

function toggleTheme() {
    const current = document.documentElement.dataset.theme;
    const next = current === "dark" ? "light" : "dark";
    followsSystemTheme = false;
    applyTheme(next);

    try {
        window.localStorage.setItem("pingly-theme", next);
    } catch (_) {
        // The theme still applies when storage is unavailable.
    }
}

function applyTheme(theme) {
    if (typeof window.applyPinglyTheme === "function") {
        window.applyPinglyTheme(theme);
    } else {
        document.documentElement.dataset.theme = theme;
        document.documentElement.style.colorScheme = theme;
    }

    refs.themeButton.setAttribute(
        "aria-label",
        theme === "dark" ? "Use light theme" : "Use dark theme"
    );
    refs.themeButton.title = refs.themeButton.getAttribute("aria-label");

    const currentIcon = refs.themeButton.querySelector("[data-lucide]");
    if (currentIcon) {
        currentIcon.remove();
    }

    const icon = document.createElement("i");
    icon.className = "icon";
    icon.dataset.lucide = theme === "dark" ? "sun" : "moon";
    icon.setAttribute("aria-hidden", "true");
    refs.themeButton.append(icon);
    paintIcons();
}

function paintIcons() {
    if (!window.lucide || typeof window.lucide.createIcons !== "function") {
        return;
    }

    try {
        window.lucide.createIcons();
    } catch (_) {
        // Text labels and accessible names remain available without the icons.
    }
}

function setStatus(label, mode) {
    refs.statusLabel.textContent = label;
    refs.status.dataset.state = mode || "loading";
    refs.statusDot.classList.toggle("status-dot-animated", mode !== "error" && mode !== "local");
}

function showLoading() {
    refs.loading.hidden = false;
    refs.error.hidden = true;
    refs.workspace.hidden = true;
    setStatus("Analyzing", "");
}

function showError(error) {
    refs.loading.hidden = true;
    refs.workspace.hidden = true;
    refs.error.hidden = false;
    refs.errorMessage.textContent = error instanceof Error
        ? error.message
        : "The analysis response could not be loaded.";
    setStatus(UNAVAILABLE_LABEL, "error");
    paintIcons();
}

async function fetchAnalysis() {
    cancelJsonRequest();

    if (state.controller) {
        state.controller.abort();
    }

    const controller = new AbortController();
    state.controller = controller;
    showLoading();

    const requestPath = withConnectionReuse(DEFAULT_JSON_ROUTE);
    try {
        const response = await fetch(requestPath, {
            cache: "no-store",
            signal: controller.signal,
        });

        if (!response.ok) {
            throw new Error("The server returned HTTP " + response.status + ".");
        }

        const data = await response.json();
        if (!controller.signal.aborted) {
            loadAnalysis(data, requestPath);
        }
    } catch (error) {
        if (controller.signal.aborted || error?.name === "AbortError") {
            return;
        }
        showError(error);
    } finally {
        if (state.controller === controller) {
            state.controller = null;
        }
    }
}

function loadAnalysis(data, requestPath) {
    if (!isObject(data)) {
        showError(new Error("The response is not a Pingly analysis object."));
        return;
    }

    resetProxyProbe();
    recordCurrentPriorityProbes(data, requestPath);
    state.h2SelectedStreamId = null;
    state.h2ProbeTimeline = null;
    state.h3SelectedStreamId = data.http3?.current_stream_id?.toString() ?? null;
    state.h3ProbeTimeline = null;
    state.data = data;
    refs.loading.hidden = true;
    refs.error.hidden = true;
    refs.workspace.hidden = false;
    refs.downloadButton.disabled = false;

    const headers = getRequestHeaders(data, requestPath);
    renderSummary(data);
    renderNavigationCounts(data, headers);
    renderOverview(data);
    renderTls(data.tls);
    renderHttp(data, headers);
    renderHttp2(data.http2);
    renderHttp3(data.http3, data.tls);
    renderTcp(data.tcp);
    renderProxy();
    showJsonResponse(DEFAULT_JSON_ROUTE, data);

    const now = new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "medium",
    }).format(new Date());
    refs.capturedAt.textContent = "Captured " + now;

    activateView(state.activeView, false);
    paintIcons();
}

function jsonRouteLabel(path) {
    const name = path.slice("/api/".length);
    const httpVersion = /^http(\d+)$/.exec(name);

    if (httpVersion) {
        return "HTTP/" + httpVersion[1];
    }

    if (name === "all") {
        return "All";
    }

    return name.length <= 3 ? name.toUpperCase() : name;
}

function renderJsonRouteOptions() {
    const fragment = document.createDocumentFragment();

    SERVER_ROUTES.filter(function (route) {
        return route.path.startsWith("/api/") && route.method === "ANY";
    }).forEach(function (route) {
        const button = create("button", "nav-link flex-shrink-0 px-2");
        const spinner = create(
            "span",
            "spinner-border spinner-border-sm json-route-spinner"
        );
        spinner.setAttribute("aria-hidden", "true");
        button.append(
            create("span", "json-route-option-label", jsonRouteLabel(route.path)),
            spinner
        );
        button.type = "button";
        button.dataset.jsonRoute = route.path;
        button.title = route.path + " - " + route.purpose + " - " + route.availability;
        button.setAttribute("aria-pressed", "false");
        fragment.append(button);
    });

    refs.jsonRoutes.replaceChildren(fragment);
    syncJsonRouteOptions();
}

function syncJsonRouteOptions() {
    refs.jsonRouteLabel.textContent = state.jsonRoute;
    if (state.jsonLoadingRoute) {
        refs.jsonRoutes.setAttribute("aria-busy", "true");
    } else {
        refs.jsonRoutes.removeAttribute("aria-busy");
    }

    refs.jsonRoutes.querySelectorAll("[data-json-route]").forEach(function (button) {
        const active = button.dataset.jsonRoute === state.jsonRoute;
        const loading = button.dataset.jsonRoute === state.jsonLoadingRoute;
        button.classList.toggle("active", active);
        button.classList.toggle("is-loading", loading);
        button.disabled = loading;
        button.setAttribute("aria-pressed", String(active));
        if (loading) {
            button.setAttribute("aria-busy", "true");
        } else {
            button.removeAttribute("aria-busy");
        }
    });
}

function cancelJsonRequest() {
    const controller = state.jsonController;
    state.jsonController = null;
    state.jsonLoadingRoute = null;

    if (controller) {
        controller.abort();
    }

    refs.json.removeAttribute("aria-busy");
    syncJsonRouteOptions();
}

function showJsonResponse(path, data) {
    state.jsonRoute = path;
    state.jsonData = data;
    refs.json.textContent = JSON.stringify(data, null, 2);
    refs.json.removeAttribute("aria-busy");
    refs.copyJsonButton.disabled = false;
    syncJsonRouteOptions();
}

async function selectJsonRoute(path) {
    const knownRoute = SERVER_ROUTES.some(function (route) {
        return route.path === path &&
            route.path.startsWith("/api/") &&
            route.method === "ANY";
    });
    if (!knownRoute) {
        return;
    }

    cancelJsonRequest();

    const controller = new AbortController();
    state.jsonController = controller;
    state.jsonRoute = path;
    state.jsonLoadingRoute = path;
    state.jsonData = null;
    refs.copyJsonButton.disabled = true;
    refs.json.setAttribute("aria-busy", "true");
    refs.json.textContent = "Loading " + path + "...";
    syncJsonRouteOptions();
    const feedbackDelay = new Promise(function (resolve) {
        window.setTimeout(resolve, JSON_ROUTE_FEEDBACK_MS);
    });

    try {
        await new Promise(function (resolve) {
            window.requestAnimationFrame(resolve);
        });

        if (controller.signal.aborted) {
            return;
        }

        const response = await fetch(withConnectionReuse(path), {
            cache: "no-store",
            signal: controller.signal,
        });

        if (!response.ok) {
            throw new Error("The server returned HTTP " + response.status + ".");
        }

        const data = await response.json();
        if (state.jsonController === controller) {
            showJsonResponse(path, data);
            await feedbackDelay;
        }
    } catch (error) {
        if (error && error.name === "AbortError") {
            return;
        }

        if (state.jsonController === controller) {
            const message = error instanceof Error
                ? error.message
                : "The route response could not be loaded.";
            refs.json.textContent = "Unable to load " + path + "." + String.fromCharCode(10, 10) + message;
            showToast("Could not load " + path);
            await feedbackDelay;
        }
    } finally {
        if (state.jsonController === controller) {
            state.jsonController = null;
            state.jsonLoadingRoute = null;
            refs.json.removeAttribute("aria-busy");
            syncJsonRouteOptions();
        }
    }
}

function renderSummary(data) {
    const frames = getHttp2Frames(data.http2);
    const http3Frames = getHttp3FrameCount(data.http3);

    setText("summary-address", valueOr(data.address, UNAVAILABLE_LABEL));
    setText(
        "summary-http",
        [data.method, data.http_version].filter(Boolean).join(" / ") || UNAVAILABLE_LABEL
    );
    setText(
        "summary-tls",
        data.tls && data.tls.tls_version_negotiated
            ? data.tls.tls_version_negotiated
            : UNAVAILABLE_LABEL
    );
    setText("summary-frames", String(frames.length + http3Frames));
}

function renderNavigationCounts(data, headers) {
    const ciphers = data.tls && Array.isArray(data.tls.cipher_suites)
        ? data.tls.cipher_suites
        : [];
    const frames = getHttp2Frames(data.http2);
    const http3Settings = getHttp3Settings(data.http3);
    const packets = isObject(data.tcp) && Array.isArray(data.tcp.packets)
        ? data.tcp.packets
        : [];

    setText("tls-count", String(ciphers.length));
    setText("http-count", String(headers.length));
    setText("h2-count", String(frames.length));
    setText("h3-count", String(http3Settings.length));
    setText("websocket-count", String(webSocketDataMessageCount()));
    setText("tcp-count", String(packets.length));
}

function activateView(view, updateHash) {
    if (!VIEW_ORDER.includes(view)) {
        return;
    }

    state.activeView = view;
    refs.navItems.forEach(function (item) {
        const active = item.dataset.view === view;
        item.classList.toggle("active", active);
        item.setAttribute("aria-selected", String(active));
        item.tabIndex = active ? 0 : -1;
    });

    refs.panels.forEach(function (panel) {
        panel.hidden = panel.dataset.panel !== view;
    });

    const meta = VIEW_META[view];
    setText("view-eyebrow", meta[0]);
    setText("view-title", meta[1]);

    const local = view === "compare";
    refs.summary.hidden = local;
    refs.capturedAt.hidden = local;
    refs.downloadButton.hidden = local;
    if (local) {
        state.controller?.abort();
        refs.loading.hidden = true;
        refs.error.hidden = true;
        refs.workspace.hidden = false;
        setStatus("Local files", "local");
    } else if (state.data) {
        setStatus("Live", "live");
    } else if (!state.controller || state.controller.signal.aborted) {
        void fetchAnalysis();
    }

    if (updateHash) {
        window.history.replaceState(null, "", "#" + view);
    }
}

function renderOverview(data) {
    const root = document.getElementById("overview-content");
    const tls = isObject(data.tls) ? data.tls : {};
    const http2 = isObject(data.http2) ? data.http2 : {};
    const http3 = isObject(data.http3) ? data.http3 : {};

    const fingerprintItems = [
        fingerprintItem("JA4", tls.ja4, tls.ja4_r),
        fingerprintItem("JA3", tls.ja3_hash, tls.ja3),
        fingerprintItem("HTTP/2", http2.h2_text_hash, http2.h2_text),
        fingerprintItem(
            "Akamai HTTP/2",
            http2.akamai_fingerprint_hash,
            http2.akamai_fingerprint
        ),
        fingerprintItem(
            "HTTP/3",
            http3.h3_text_hash,
            http3.h3_text
        ),
    ].filter(function (item) {
        return item.primary || item.source;
    });

    const request = createSection("Connection", "Request details", "");
    request.append(
        createDetailGrid([
            ["Remote address", valueOr(data.address, UNAVAILABLE_LABEL), true],
            ["Method", valueOr(data.method, UNAVAILABLE_LABEL), true],
            ["HTTP version", valueOr(data.http_version, UNAVAILABLE_LABEL), true],
            [
                "Negotiated TLS",
                valueOr(tls.tls_version_negotiated, UNAVAILABLE_LABEL),
                true,
            ],
            ["Client TLS record", valueOr(tls.tls_version, UNAVAILABLE_LABEL), true],
            ["ALPN", extractAlpn(tls).join(", ") || "Not offered", true],
            [
                "Supported TLS",
                extractSupportedVersions(tls).join(", ") || UNAVAILABLE_LABEL,
                true,
            ],
            ["User-Agent", valueOr(data.user_agent, UNAVAILABLE_LABEL), false],
        ])
    );

    const sections = [];
    if (fingerprintItems.length > 0) {
        sections.push(createFingerprintSection("Client identity", fingerprintItems));
    }
    sections.push(request, createServerRoutesSection());
    root.replaceChildren(...sections);
}

function createServerRoutesSection() {
    const section = createSection(
        "API",
        "Server routes",
        SERVER_ROUTES.length + " routes"
    );
    const rows = SERVER_ROUTES.map(function (route) {
        let path;
        if (route.method === "WS") {
            path = create("code", "font-monospace fw-semibold", route.path);
        } else {
            path = create("a", "font-monospace fw-semibold", route.path);
            path.href = route.path;
            path.target = "_blank";
            path.rel = "noreferrer";
        }

        return {
            cells: [
                create(
                    "code",
                    "badge font-monospace route-method",
                    route.method === "ANY" ? "Any except CONNECT" : route.method
                ),
                path,
                route.purpose,
                route.availability,
            ],
        };
    });
    section.append(
        createTable(["Method", "Path", "Purpose", "Availability"], rows, [])
    );
    return section;
}

function fingerprintItem(label, primary, source) {
    return {
        label: label,
        primary: primary,
        source: source,
    };
}

function createFingerprintSection(title, items) {
    const section = createSection("Fingerprints", title, "");
    const grid = create("div", "row g-3");
    let columnClass = "col-12 col-xl-6";

    if (items.length >= 4) {
        columnClass = "col-12 col-lg-6";
    } else if (items.length === 3) {
        columnClass = "col-12 col-md-6 col-xl-4";
    } else if (items.length === 2) {
        columnClass = "col-12 col-md-6";
    }

    items.forEach(function (item) {
        const column = create("div", columnClass);
        column.append(createFingerprintCard(item));
        grid.append(column);
    });

    section.append(grid);
    return section;
}

function createFingerprintCard(item) {
    const primary = item.primary;
    const source = item.source;
    const card = create("article", "card fingerprint-card");
    const body = create("div", "card-body p-3 fingerprint-card-body");
    const header = create("div", "d-flex align-items-center gap-2 mb-2");
    header.append(
        create(
            "h3",
            "badge mb-0 fingerprint-label",
            item.label
        )
    );

    if (primary) {
        const actions = create("div", "ms-auto flex-shrink-0");
        actions.append(
            createCopyButton(String(primary), "Copy " + item.label + " fingerprint")
        );
        header.append(actions);
    } else {
        card.classList.add("opacity-50");
    }

    const value = create("div", "fingerprint-value-box");
    value.append(createFingerprintValue(item.label, valueOr(primary, "Not available")));
    body.append(header, value);

    if (source && source !== primary) {
        const sourceBlock = create("div", "mt-3 pt-3 border-top fingerprint-source");
        sourceBlock.append(
            create(
                "div",
                "text-secondary small fw-medium",
                "Source string"
            )
        );
        const row = create("div", "d-flex align-items-start gap-2 mt-2");
        row.append(
            create(
                "code",
                "font-monospace small text-break flex-fill user-select-all",
                String(source)
            ),
            createCopyButton(
                String(source),
                "Copy " + item.label + " source string"
            )
        );
        sourceBlock.append(row);
        body.append(sourceBlock);
    }

    card.append(body);
    return card;
}

function createFingerprintValue(label, value) {
    const text = String(value);
    const chunks = label === "JA4" ? text.split("_") : [];

    if (chunks.length === 3) {
        const grouped = create(
            "div",
            "d-flex flex-wrap align-items-center gap-1 font-monospace fw-semibold user-select-all"
        );
        chunks.forEach(function (chunk, index) {
            if (index > 0) {
                grouped.append(create("span", "text-secondary", "_"));
            }
            grouped.append(create("code", "text-body text-break", chunk));
        });
        return grouped;
    }

    return create(
        "code",
        "d-block font-monospace fw-semibold text-body text-break user-select-all",
        text
    );
}

function renderTls(tls) {
    const root = document.getElementById("tls-content");
    if (!isObject(tls)) {
        root.replaceChildren(createEmptyState("TLS data is unavailable", "shield-off"));
        return;
    }

    root.replaceChildren(...createTlsSections(tls));
}

function createTlsSections(tls) {
    const handshake = createSection("TLS", "Handshake", "");
    handshake.append(
        createDetailGrid([
            ["Record version", valueOr(tls.tls_version, UNAVAILABLE_LABEL), true],
            [
                "Negotiated version",
                valueOr(tls.tls_version_negotiated, UNAVAILABLE_LABEL),
                true,
            ],
            ["Client random", valueOr(tls.client_random, UNAVAILABLE_LABEL), false],
            ["Session ID", valueOr(tls.session_id, "Not provided"), false],
            [
                "Compression",
                Array.isArray(tls.compression_algorithms)
                    ? tls.compression_algorithms.join(", ")
                    : UNAVAILABLE_LABEL,
                true,
            ],
            ["ALPN", extractAlpn(tls).join(", ") || "Not offered", true],
        ])
    );

    const fingerprints = createFingerprintSection("TLS signatures", [
        fingerprintItem("JA4", tls.ja4, tls.ja4_r),
        fingerprintItem("JA3", tls.ja3_hash, tls.ja3),
    ]);

    const suites = Array.isArray(tls.cipher_suites) ? tls.cipher_suites : [];
    const cipherSection = createSection(
        "Client hello",
        "Cipher suites",
        suites.length + " entries"
    );
    if (suites.length === 0) {
        cipherSection.append(createEmptyState("No cipher suites were captured", "list-x"));
    } else {
        const rows = suites.map(function (suite, index) {
            const id = isObject(suite) ? suite.id : null;
            const name = isObject(suite) ? suite.name : String(suite);
            return {
                className: String(name).toUpperCase() === "GREASE" ? "table-active" : "",
                cells: [
                    String(index + 1),
                    id === null || id === undefined ? "-" : String(id),
                    id === null || id === undefined ? "-" : formatHex(id),
                    valueOr(name, "Other"),
                ],
            };
        });
        cipherSection.append(
            createTable(["#", "ID", "Hex", "Name"], rows, ["text-secondary text-center", "", "", ""])
        );
    }

    const extensions = Array.isArray(tls.extensions) ? tls.extensions : [];
    const extensionSection = createSection(
        "Client hello",
        "Extensions",
        extensions.length + " entries"
    );
    if (extensions.length === 0) {
        extensionSection.append(createEmptyState("No TLS extensions were captured", "list-x"));
    } else {
        extensionSection.append(renderProtocolItems(extensions, "extension"));
    }

    return [handshake, fingerprints, cipherSection, extensionSection];
}

function renderProtocolItems(items, kind) {
    const list = create("div", "list-group mb-3 protocol-list");

    items.forEach(function (item, index) {
        const normalized = kind === "extension"
            ? normalizeExtension(item)
            : {
                name: valueOr(item.frame_type, "Unknown"),
                payload: item,
                id: null,
            };
        const details = create("details", "list-group-item p-0 protocol-item");
        const summary = create(
            "summary",
            "d-flex align-items-center gap-2 p-3 cursor-pointer protocol-summary"
        );
        summary.append(
            create("span", "badge bg-secondary-lt text-secondary", padIndex(index + 1)),
            create("span", "fw-semibold text-break", normalized.name)
        );

        const meta = create("span", "ms-auto text-secondary font-monospace small text-end");
        if (normalized.id !== null && normalized.id !== undefined) {
            meta.textContent = "ID " + normalized.id + " / " + formatHex(normalized.id);
        } else if (kind === "frame") {
            meta.textContent =
                "stream " + valueOr(item.stream_id, "-") +
                " / " + valueOr(item.length, 0) + " bytes";
        }
        summary.append(meta);
        details.append(summary);

        const body = create("div", "border-top bg-body-tertiary p-3 protocol-body");
        const payload = kind === "extension"
            ? withoutKey(normalized.payload, "value")
            : withoutKeys(item, ["frame_type", "stream_id", "length"]);
        body.append(createValueNode(payload));
        details.append(body);
        list.append(details);
    });

    return list;
}

function normalizeExtension(extension) {
    if (!isObject(extension)) {
        return {
            name: "unknown",
            payload: extension,
            id: null,
        };
    }

    const name = Object.keys(extension)[0] || "unknown";
    const payload = extension[name];

    return {
        name: name,
        payload: payload,
        id: isObject(payload) && payload.value !== undefined ? payload.value : null,
    };
}

function extractSupportedVersions(tls) {
    const extension = findExtension(tls, "supported_versions");
    if (!extension || !isObject(extension.data)) {
        return [];
    }

    const versions = extension.data.versions;
    if (!Array.isArray(versions)) {
        return [];
    }

    return versions.map(function (version) {
        return isObject(version) ? valueOr(version.name, version.id) : String(version);
    });
}

function extractAlpn(tls) {
    const extension = findExtension(tls, "application_layer_protocol_negotiation");
    return extension && Array.isArray(extension.data) ? extension.data.map(String) : [];
}

function findExtension(tls, name) {
    if (!tls || !Array.isArray(tls.extensions)) {
        return null;
    }

    for (const extension of tls.extensions) {
        if (isObject(extension) && Object.prototype.hasOwnProperty.call(extension, name)) {
            return extension[name];
        }
    }

    return null;
}

function renderHttp(data, headers) {
    const root = document.getElementById("http-content");
    const source = getHeaderSource(data);

    const request = createSection("Request", "Request line", source);
    request.append(
        createDetailGrid([
            ["Method", valueOr(data.method, UNAVAILABLE_LABEL), true],
            ["HTTP version", valueOr(data.http_version, UNAVAILABLE_LABEL), true],
            ["Header source", source || UNAVAILABLE_LABEL, true],
            ["User-Agent", valueOr(data.user_agent, UNAVAILABLE_LABEL), false],
        ])
    );

    const headerSection = createSection(
        source || "HTTP",
        "Header order",
        headers.length + " entries"
    );
    if (headers.length === 0) {
        headerSection.append(createEmptyState("Headers for this request are unavailable", "rows-3"));
    } else {
        headerSection.append(renderHeaderTable(headers));
    }

    root.replaceChildren(request, headerSection);
}

function getHeaderSource(data) {
    if (Array.isArray(data.http1)) {
        return "HTTP/1";
    }

    if (isObject(data.http1) && Array.isArray(data.http1.headers)) {
        return "HTTP/1";
    }

    if (getHttp3Headers(data.http3).length > 0) {
        return "HTTP/3";
    }

    if (isObject(data.http2)) {
        return "HTTP/2";
    }

    return "";
}

function getRequestHeaders(data, requestPath) {
    if (Array.isArray(data.http1)) {
        return normalizeHeaders(data.http1);
    }

    if (isObject(data.http1) && Array.isArray(data.http1.headers)) {
        return normalizeHeaders(data.http1.headers);
    }

    const http3Headers = getHttp3Headers(data.http3);
    if (http3Headers.length > 0) {
        return normalizeHeaders(http3Headers);
    }

    return findHttp2Request(data.http2, requestPath)?.headers ?? [];
}

function findHttp2Request(http2, path) {
    const id = http2?.current_stream_id;
    // An explicit null means the server could not identify this request.
    if (id === null) {
        return null;
    }

    // Older reports lack a request ID. Only use an unambiguous opening field section.
    let match = null;
    for (const frame of getHttp2ClientFrames(http2)) {
        if (frame.frame_type !== "Headers" || !Array.isArray(frame.headers) ||
            (id !== undefined && frame.stream_id !== id)) {
            continue;
        }
        const headers = normalizeHeaders(frame.headers);
        if (!headerValue(headers, ":method") ||
            (path != null && headerValue(headers, ":path") !== path)) {
            continue;
        }
        if (match) {
            return null;
        }
        match = { frame, headers };
    }
    return match;
}

function normalizeHeaders(headers) {
    return headers.map(function (header) {
        if (isObject(header)) {
            return {
                name: valueOr(header.name, ""),
                value: valueOr(header.value, ""),
            };
        }

        const text = String(header);
        const separator = text.startsWith(":") ? text.indexOf(":", 1) : text.indexOf(":");
        if (separator < 0) {
            return {
                name: "",
                value: text,
            };
        }

        return {
            name: text.slice(0, separator),
            value: text.slice(separator + 1).trim(),
        };
    });
}

function renderHeaderTable(headers) {
    const rows = headers.map(function (header, index) {
        const name = valueOr(header.name, "");
        return {
            className: name.startsWith(":") ? "table-active" : "",
            cells: [
                String(index + 1),
                create(
                    "code",
                    "font-monospace fw-semibold text-body text-break",
                    name || "(unnamed)"
                ),
                createValueNode(valueOr(header.value, "")),
            ],
        };
    });

    return createTable(
        ["#", "Name", "Value"],
        rows,
        ["text-secondary text-center", "", ""]
    );
}

function renderHttp2(http2) {
    const root = document.getElementById("h2-content");
    if (!isObject(http2)) {
        root.replaceChildren(createEmptyState("HTTP/2 data is unavailable", "network"));
        return;
    }

    const fingerprint = createFingerprintSection("HTTP/2 fingerprint", [
        fingerprintItem("HTTP/2", http2.h2_text_hash, http2.h2_text),
        fingerprintItem(
            "Akamai HTTP/2",
            http2.akamai_fingerprint_hash,
            http2.akamai_fingerprint
        ),
    ]);

    const timeline = state.h2ProbeTimeline ?? http2;
    const frames = getHttp2Frames(timeline);
    const events = getHttp2Events(timeline);
    const streamSection = renderHttp2Streams(timeline);
    const frameSection = createSection(
        state.h2ProbeTimeline ? "Latest priority probe" :
            events.length > 0 ? "Bidirectional connection" : "Client connection",
        events.length > 0 ? "All frames" : "Sent frames",
        frames.length + " entries"
    );
    if (events.length > 0) {
        frameSection.append(renderHttp2EventTimeline(events, events.map(function (_, index) {
            return index;
        })));
    } else if (frames.length === 0) {
        frameSection.append(createEmptyState("No HTTP/2 frames were captured", "network"));
    } else {
        frameSection.append(renderFrames(frames));
    }

    root.replaceChildren(
        fingerprint,
        streamSection,
        renderPriorityProbeSection("http2"),
        renderChromiumResourcePrioritySection(),
        frameSection
    );
}

function renderHttp2Streams(http2) {
    const events = getHttp2Events(http2);
    const streams = getHttp2Streams(http2);
    const section = createSection(
        state.h2ProbeTimeline ? "Latest priority probe" : "Bidirectional timeline",
        "Streams",
        events.length + " captured events"
    );

    const capture = http2.capture;
    if (capture) {
        const reasons = [];
        if (capture.client) {
            reasons.push("Client " + capture.client.replaceAll("_", " "));
        }
        if (capture.server) {
            reasons.push("Server " + capture.server.replaceAll("_", " "));
        }
        section.append(create(
            "p",
            "bg-warning-lt text-warning rounded-2 p-3 mb-3",
            ["Incomplete capture", ...reasons].join(" · ") + ". Some events and stream endings may be missing."
        ));
    }

    if (streams.length === 0) {
        section.append(createEmptyState("No HTTP/2 request streams were captured", "git-branch"));
        return section;
    }

    let selectedId = state.h2SelectedStreamId;
    if (selectedId === null && !state.h2ProbeTimeline) {
        selectedId = http2.current_stream_id;
    }
    const selected = selectedId === undefined
        ? streams.findLast(stream => stream.method) ?? streams[0]
        : streams.find(stream => stream.stream_id === selectedId);
    state.h2SelectedStreamId = selected?.stream_id ?? null;

    const rows = streams.map(function (stream) {
        const streamId = Number(stream.stream_id);
        const active = streamId === state.h2SelectedStreamId;
        const button = create(
            "button",
            active ? "btn btn-primary btn-sm font-monospace" :
                "btn btn-outline-secondary btn-sm font-monospace",
            String(streamId)
        );
        button.type = "button";
        button.title = "Show stream " + streamId;
        button.setAttribute("aria-pressed", String(active));
        button.addEventListener("click", function () {
            state.h2SelectedStreamId = streamId;
            renderHttp2(state.data.http2);
            paintIcons();
        });

        return {
            className: active ? "table-active" : "",
            cells: [
                button,
                createHttp2RequestTarget(stream),
                monoPriorityValue(http2DeclaredPriority(stream.priority)),
                monoPriorityValue(http2LegacyPriority(stream.priority)),
                String(Array.isArray(stream.event_indices) ? stream.event_indices.length : 0),
                capturedByteSize(stream.client_wire_bytes, capture?.client) + " / " +
                    capturedByteSize(stream.server_wire_bytes, capture?.server),
                createHttp2StreamState(stream, events),
            ],
        };
    });
    section.append(
        createTable(
            ["Stream", "Request", "Declared priority", "Legacy", "Events", "Client / server", "State"],
            rows,
            ["", "", "", "", "text-center", "", ""]
        )
    );

    if (!selected) {
        section.append(createEmptyState(
            "Current request unavailable. Select a stream to inspect its timeline.",
            "git-branch"
        ));
        return section;
    }

    const timelineHeading = create(
        "div",
        "d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3"
    );
    timelineHeading.append(
        create("h3", "h4 mb-0", "Stream " + selected.stream_id + " timeline"),
        create(
            "span",
            "text-secondary small font-monospace",
            createHttp2RequestLabel(selected)
        )
    );
    section.append(timelineHeading);

    const eventIndices = Array.isArray(selected.event_indices) ? selected.event_indices : [];
    section.append(renderHttp2EventTimeline(events, eventIndices));
    return section;
}

function createHttp2RequestTarget(stream) {
    const wrapper = create("div", "d-flex flex-column gap-1");
    wrapper.append(
        create("span", "fw-semibold text-break", valueOr(stream.path, "Unknown target")),
        create("span", "text-secondary small font-monospace", valueOr(stream.method, "-"))
    );
    return wrapper;
}

function createHttp2RequestLabel(stream) {
    return valueOr(stream.method, "-") + " " + valueOr(stream.path, "Unknown target");
}

function http2DeclaredPriority(priority) {
    if (!isObject(priority)) {
        return "-";
    }

    const updates = Array.isArray(priority.updates) ? priority.updates : [];
    if (updates.length > 0) {
        const value = updates[updates.length - 1].value;
        return (value === "" ? "Default" : value) + " (updated)";
    }
    return valueOr(priority.header, "-");
}

function http2LegacyPriority(priority) {
    if (!isObject(priority) || !isObject(priority.legacy)) {
        return "-";
    }

    const legacy = priority.legacy;
    return "w=" + valueOr(legacy.weight, "-") +
        " dep=" + valueOr(legacy.depends_on, "-") +
        (Number(legacy.exclusive) === 1 ? " exclusive" : "");
}

// A server can end the response before stopping the upload with NO_ERROR.
// <https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1>
function http2StoppedUpload(stream, events) {
    let responseEnded = false;
    for (const index of stream.event_indices) {
        const event = events[index];
        if (event.frame_type === "RstStream") {
            return responseEnded && event.direction === "ServerToClient" && event.error_code.id === 0;
        }
        if ((event.frame_type === "Headers" || event.frame_type === "Data") && (event.flags.raw & 0x01)) {
            if (event.direction === "ClientToServer") {
                return false;
            }
            responseEnded = true;
        }
    }
    return false;
}

function createHttp2StreamState(stream, events) {
    if (stream.reset && http2StoppedUpload(stream, events)) {
        return create("span", "badge bg-orange-lt text-orange", "Response sent · NO_ERROR");
    }
    if (!stream.reset && !stream.method) {
        return create("span", "badge bg-secondary-lt text-secondary", "No request seen");
    }
    return createHttpStreamState(stream);
}

function createHttpStreamState(stream) {
    let label = "Open";
    let className = "badge bg-secondary-lt text-secondary";
    if (stream.reset) {
        label = "Reset";
        className = "badge bg-red-lt text-red";
    } else if (stream.client_ended && stream.server_ended) {
        label = "Complete";
        className = "badge bg-green-lt text-green";
    } else if (stream.client_ended) {
        label = "Request sent";
        className = "badge bg-azure-lt text-azure";
    } else if (stream.server_ended) {
        label = "Response sent";
        className = "badge bg-orange-lt text-orange";
    }
    return create("span", className, label);
}

function renderHttp2EventTimeline(events, eventIndices) {
    const list = create("div", "list-group mb-3 protocol-list");

    eventIndices.forEach(function (eventIndex) {
        const event = events[eventIndex];
        if (!isObject(event)) {
            return;
        }

        const details = create("details", "list-group-item p-0 protocol-item");
        const summary = create(
            "summary",
            "d-flex flex-wrap align-items-center gap-2 p-3 cursor-pointer protocol-summary"
        );
        const clientToServer = event.direction === "ClientToServer";
        const direction = create(
            "span",
            clientToServer ? "badge bg-azure-lt text-azure" :
                "badge bg-orange-lt text-orange",
            clientToServer ? "Client sent" : "Server sent"
        );
        direction.title = clientToServer ? "Client to server" : "Server to client";
        summary.append(
            direction,
            create("span", "badge bg-secondary-lt text-secondary", padIndex(eventIndex + 1)),
            create("span", "fw-semibold text-break", http2FrameName(event))
        );

        const meta = create("span", "ms-auto text-secondary font-monospace small text-end");
        meta.textContent = "+" + formatElapsedMicros(event.elapsed_us) +
            " / " + (event.stream_id === 0 ? "connection" : "stream " + valueOr(event.stream_id, "-")) +
            " / " + valueOr(event.length, 0) + " bytes";
        summary.append(meta);
        details.append(summary);

        const body = create("div", "border-top bg-body-tertiary p-3 protocol-body");
        body.append(createValueNode(withoutKeys(event, [
            "direction",
            "elapsed_us",
            "frame_type",
            "stream_id",
            "length",
        ])));
        details.append(body);
        list.append(details);
    });

    if (!list.hasChildNodes()) {
        list.append(createEmptyState("No events were retained for this stream", "network"));
    }
    return list;
}

function http2FrameName(frame) {
    const name = frame.frame_type === "Unknown"
        ? HTTP2_UNKNOWN_FRAME_NAMES.get(Number(frame.type_id)) ||
            "Unknown " + formatHex(valueOr(frame.type_id, 0))
        : valueOr(frame.frame_type, "Unknown frame");
    return name === "Ping" && (Number(frame.flags) & 0x01) !== 0
        ? "Ping (ACK)"
        : name;
}

function formatElapsedMicros(value) {
    const micros = Number(value);
    if (!Number.isFinite(micros) || micros < 0) {
        return "-";
    }
    return micros < 1000 ? Math.round(micros) + " us" : (micros / 1000).toFixed(2) + " ms";
}

function renderHttp3(http3, tls) {
    const root = document.getElementById("h3-content");
    if (!isObject(http3)) {
        root.replaceChildren(createEmptyState("HTTP/3 data is unavailable", "radio-tower"));
        return;
    }

    const settings = getHttp3Settings(http3);
    const headers = getHttp3Headers(http3);
    const transportParameters = getHttp3TransportParameters(tls);
    const streamSection = renderHttp3Streams(state.h3ProbeTimeline ?? http3);
    const fingerprint = createFingerprintSection("HTTP/3 fingerprint", [
        fingerprintItem(
            "HTTP/3",
            http3.h3_text_hash,
            http3.h3_text
        ),
    ]);

    const settingsSection = createSection(
        "Control stream",
        "SETTINGS",
        http3FrameMeta(http3.settings, settings.length)
    );
    if (settings.length === 0) {
        settingsSection.append(
            createEmptyState("No HTTP/3 settings were captured", "sliders-horizontal")
        );
    } else {
        settingsSection.append(createValueNode(settings));
    }

    const headersSection = createSection(
        "Request stream",
        "QPACK headers",
        http3FrameMeta(http3.headers, headers.length)
    );
    if (headers.length === 0) {
        headersSection.append(
            createEmptyState("No HTTP/3 headers were captured", "rows-3")
        );
    } else {
        headersSection.append(renderHeaderTable(normalizeHeaders(headers)));
    }

    const transportSection = createSection(
        "QUIC handshake",
        "Transport parameters",
        transportParameters.length + " entries"
    );
    if (transportParameters.length === 0) {
        transportSection.append(
            createEmptyState("No QUIC transport parameters were captured", "radio-tower")
        );
    } else {
        transportSection.append(createValueNode(transportParameters));
    }

    root.replaceChildren(
        fingerprint,
        streamSection,
        renderPriorityProbeSection("http3"),
        settingsSection,
        headersSection,
        transportSection
    );
}

function renderHttp3Streams(http3) {
    const events = getHttp3Events(http3);
    const streams = getHttp3Streams(http3);
    const section = createSection(
        state.h3ProbeTimeline ? "Latest priority probe" : "QUIC timeline",
        "Request streams",
        events.length + " captured events"
    );

    if (http3.capture_truncated) {
        section.append(create(
            "p",
            "bg-warning-lt text-warning rounded-2 p-3 mb-3",
            "Capture limit reached. Some events are missing. Byte counts are lower bounds."
        ));
    }

    if (streams.length === 0) {
        section.append(createEmptyState("No HTTP/3 request streams were captured", "git-branch"));
        return section;
    }

    let selected = streams.find(function (stream) {
        return String(stream.stream_id) === state.h3SelectedStreamId;
    });
    if (!selected) {
        selected = streams[streams.length - 1];
        state.h3SelectedStreamId = String(selected.stream_id);
    }

    const rows = streams.map(function (stream) {
        const streamId = String(stream.stream_id);
        const active = streamId === state.h3SelectedStreamId;
        const button = create(
            "button",
            active ? "btn btn-primary btn-sm font-monospace" :
                "btn btn-outline-secondary btn-sm font-monospace",
            streamId
        );
        button.type = "button";
        button.title = "Show stream " + streamId;
        button.setAttribute("aria-pressed", String(active));
        button.addEventListener("click", function () {
            state.h3SelectedStreamId = streamId;
            renderHttp3(state.data.http3, state.data.tls);
            paintIcons();
        });

        return {
            className: active ? "table-active" : "",
            cells: [
                button,
                createHttp2RequestTarget(stream),
                monoPriorityValue(http3DeclaredPriority(stream.priority)),
                String(Array.isArray(stream.event_indices) ? stream.event_indices.length : 0),
                capturedByteSize(stream.client_payload_bytes, http3.capture_truncated) + " / " +
                    capturedByteSize(stream.server_payload_bytes, http3.capture_truncated),
                createHttp3StreamState(stream, events),
            ],
        };
    });
    section.append(
        createTable(
            ["Stream", "Request", "Declared priority", "Events", "Client / server", "State"],
            rows,
            ["", "", "", "text-center", "", ""]
        )
    );

    const timelineHeading = create(
        "div",
        "d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3"
    );
    timelineHeading.append(
        create("h3", "h4 mb-0", "Stream " + selected.stream_id + " timeline"),
        create(
            "span",
            "text-secondary small font-monospace",
            createHttp2RequestLabel(selected)
        )
    );
    section.append(timelineHeading);

    const eventIndices = Array.isArray(selected.event_indices) ? selected.event_indices : [];
    section.append(renderHttp3EventTimeline(events, eventIndices));
    return section;
}

function createHttp3StreamState(stream, events) {
    if (!stream.reset && Array.isArray(stream.event_indices)) {
        for (const index of stream.event_indices) {
            const event = events[index];
            if (event?.event_type === "StopSending" && event.direction === "ClientToServer") {
                const label = event.error_code === H3_REQUEST_CANCELLED ? "Cancelled" : "Stopped";
                return create("span", "badge bg-red-lt text-red", label);
            }
        }
    }
    return createHttpStreamState(stream);
}

function capturedByteSize(bytes, truncated) {
    if (truncated) {
        return bytes > 0 ? "≥" + bytes + " B" : "Unknown";
    }
    return formatByteSize(valueOr(bytes, 0));
}

function http3DeclaredPriority(priority) {
    if (!isObject(priority)) {
        return "-";
    }

    const updates = Array.isArray(priority.updates) ? priority.updates : [];
    if (updates.length > 0) {
        return valueOr(updates[updates.length - 1].value, "-") + " (updated)";
    }
    return valueOr(priority.header, "-");
}

function renderHttp3EventTimeline(events, eventIndices) {
    const list = create("div", "list-group mb-3 protocol-list");

    eventIndices.forEach(function (eventIndex) {
        const event = events[eventIndex];
        if (!isObject(event)) {
            return;
        }

        const details = create("details", "list-group-item p-0 protocol-item");
        const summary = create(
            "summary",
            "d-flex flex-wrap align-items-center gap-2 p-3 cursor-pointer protocol-summary"
        );
        const clientToServer = event.direction === "ClientToServer";
        const direction = create(
            "span",
            clientToServer ? "badge bg-azure-lt text-azure" :
                "badge bg-orange-lt text-orange",
            clientToServer ? "Client sent" : "Server sent"
        );
        direction.title = clientToServer ? "Client to server" : "Server to client";
        summary.append(
            direction,
            create("span", "badge bg-secondary-lt text-secondary", padIndex(eventIndex + 1)),
            create("span", "fw-semibold text-break", http3EventName(event))
        );

        const meta = create("span", "ms-auto text-secondary font-monospace small text-end");
        const length = Number.isInteger(event.length) ? " / " + event.length + " bytes" : "";
        meta.textContent = "+" + formatElapsedMicros(event.elapsed_us) + length;
        summary.append(meta);
        details.append(summary);

        const body = create("div", "border-top bg-body-tertiary p-3 protocol-body");
        body.append(createValueNode(withoutKeys(event, [
            "direction",
            "elapsed_us",
            "event_type",
            "frame_type",
            "stream_id",
            "stream_kind",
            "length",
        ])));
        details.append(body);
        list.append(details);
    });

    if (!list.hasChildNodes()) {
        list.append(createEmptyState("No events were retained for this stream", "radio-tower"));
    }
    return list;
}

function http3EventName(event) {
    if (event.event_type !== "Frame") {
        return valueOr(event.event_type, "Stream event");
    }
    return valueOr(event.frame_type, "Unknown frame");
}

function getHttp3Events(http3) {
    return isObject(http3) && Array.isArray(http3.events) ? http3.events : [];
}

function getHttp3Streams(http3) {
    return isObject(http3) && Array.isArray(http3.streams) ? http3.streams : [];
}

function getHttp3Settings(http3) {
    return isObject(http3)
        && isObject(http3.settings)
        && Array.isArray(http3.settings.settings)
        ? http3.settings.settings
        : [];
}

function getHttp3Headers(http3) {
    return isObject(http3)
        && isObject(http3.headers)
        && Array.isArray(http3.headers.headers)
        ? http3.headers.headers
        : [];
}

function getHttp3TransportParameters(tls) {
    if (!isObject(tls) || !Array.isArray(tls.extensions)) {
        return [];
    }

    for (const extension of tls.extensions) {
        if (!isObject(extension)) {
            continue;
        }

        const payload = extension.quic_transport_parameters;
        if (isObject(payload) && Array.isArray(payload.data)) {
            return payload.data;
        }
    }

    return [];
}

function getHttp3FrameCount(http3) {
    if (!isObject(http3)) {
        return 0;
    }

    const events = getHttp3Events(http3);
    return events.length > 0
        ? events.filter(function (event) { return event.event_type === "Frame"; }).length
        : Number(isObject(http3.settings)) + Number(isObject(http3.headers));
}

function http3FrameMeta(frame, entryCount) {
    const parts = [entryCount + " entries"];
    if (isObject(frame) && Number.isInteger(frame.length)) {
        parts.push(frame.length + " bytes");
    }
    return parts.join(" / ");
}

function renderPriorityProbeSection(protocol) {
    const isHttp3 = protocol === "http3";
    const section = createSection(
        "Request scenarios",
        isHttp3 ? "Request priority" : "HEADERS priority",
        isHttp3 ? "RFC 9218 field value" : "effective 1-256 / wire 0-255"
    );
    const toolbar = create(
        "div",
        "d-flex flex-column flex-lg-row align-items-lg-center justify-content-between gap-3 mb-3"
    );
    const actions = create("div", "d-flex flex-wrap gap-2");
    actions.setAttribute("role", "group");
    actions.setAttribute(
        "aria-label",
        isHttp3 ? "HTTP/3 priority probes" : "HTTP/2 priority probes"
    );

    const probeRunning = state.priorityProbeRunning.size > 0;
    PRIORITY_PROBES.forEach(function (scenario) {
        const probeId = protocol + ":" + scenario.id;
        const button = create("button", "btn btn-outline-secondary btn-sm");
        button.type = "button";
        button.title = "Capture " + scenario.label.toLowerCase() + " priority";
        button.setAttribute("aria-label", button.title);

        const running = state.priorityProbeRunning.has(probeId);
        button.disabled = probeRunning;
        if (running) {
            button.setAttribute("aria-busy", "true");
            button.append(create("span", "spinner-border spinner-border-sm"));
        } else {
            const icon = document.createElement("i");
            icon.className = "icon";
            icon.dataset.lucide = scenario.icon;
            icon.setAttribute("aria-hidden", "true");
            button.append(icon);
        }

        button.append(create("span", "", scenario.label));
        button.addEventListener("click", function () {
            runPriorityProbe(protocol, scenario);
        });
        actions.append(button);
    });

    toolbar.append(
        actions,
        create(
            "span",
            "text-secondary small",
            isHttp3 ? "Observed QPACK field section" : "Observed HEADERS payload"
        )
    );
    section.append(toolbar);

    const records = orderedPriorityProbeRecords(protocol);
    if (records.length === 0) {
        section.append(create("p", "text-secondary mb-3", "No priority samples"));
    } else {
        section.append(renderPriorityProbeTable(protocol, records));
    }

    return section;
}

function orderedPriorityProbeRecords(protocol) {
    const probes = state.priorityProbes[protocol];
    const records = [];
    const current = probes.get("current");
    if (current) {
        records.push(current);
    }

    PRIORITY_PROBES.forEach(function (scenario) {
        const record = probes.get(scenario.id);
        if (record) {
            records.push(record);
        }
    });

    return records;
}

function renderPriorityProbeTable(protocol, records) {
    const isHttp3 = protocol === "http3";
    const headers = isHttp3
        ? ["Scenario", "Request context", "RFC 9218 priority"]
        : [
            "Scenario",
            "Request context",
            "RFC 9218 priority",
            "Blink / net",
            "Weight",
            "Wire",
            "Depends",
            "Exclusive",
            "Stream",
        ];
    const rows = records.map(function (record) {
        if (record.status !== "ok") {
            const statusClass = record.status === "running"
                ? "badge bg-secondary-lt text-secondary text-wrap text-start"
                : "badge bg-red-lt text-red text-wrap text-start";
            const status = create(
                "span",
                statusClass,
                record.status === "running" ? "Capturing" : record.error
            );
            const cells = [record.label, record.context, status];
            while (cells.length < headers.length) {
                cells.push("-");
            }
            return {
                cells: cells,
            };
        }

        const observation = record.observation;
        if (isHttp3) {
            return {
                cells: [
                    create("span", "fw-semibold", record.label),
                    monoPriorityValue(observation.requestContext),
                    monoPriorityValue(observation.priorityHeader || "-"),
                ],
            };
        }

        return {
            cells: [
                create("span", "fw-semibold", record.label),
                monoPriorityValue(observation.requestContext),
                monoPriorityValue(observation.priorityHeader || "-"),
                observation.chromiumPriority,
                monoPriorityValue(observation.weight),
                monoPriorityValue(observation.wireWeight),
                monoPriorityValue(observation.dependsOn),
                monoPriorityValue(observation.exclusive),
                monoPriorityValue(observation.streamId),
            ],
        };
    });

    return createTable(headers, rows, headers.map(function () {
        return "";
    }));
}

function renderChromiumResourcePrioritySection() {
    const section = createSection(
        "Chromium baseline",
        "Resource priorities",
        "before hints and loading heuristics"
    );
    const rows = CHROMIUM_RESOURCE_DEFAULTS.map(function (entry) {
        return {
            cells: [
                entry.resource,
                monoPriorityValue(entry.blink),
                monoPriorityValue(entry.net),
                monoPriorityValue(entry.weight),
                monoPriorityValue(entry.weight - 1),
            ],
        };
    });
    const table = createTable(
        ["Resource type", "Blink", "net", "Weight", "Wire"],
        rows,
        ["", "", "", "", ""]
    );
    section.append(table);
    return section;
}

function monoPriorityValue(value) {
    const text = value === null || value === undefined ? "-" : String(value);
    return create("code", "font-monospace small text-break", text);
}

async function runPriorityProbe(protocol, scenario) {
    if (state.priorityProbeRunning.size > 0) {
        return;
    }

    const probes = state.priorityProbes[protocol];
    const probeId = protocol + ":" + scenario.id;
    const path = createPriorityProbePath(protocol, scenario.id);
    state.priorityProbeRunning.add(probeId);
    probes.set(scenario.id, {
        label: scenario.label,
        context: scenario.context,
        status: "running",
    });
    refreshPriorityProbeViews();

    let data;
    let observation;
    try {
        data = scenario.kind === "navigation"
            ? await captureNavigationPriorityProbe(path)
            : await captureFetchPriorityProbe(path, scenario.priority);
        observation = extractPriorityObservation(protocol, data, path);
        probes.set(scenario.id, {
            label: scenario.label,
            context: scenario.context,
            status: "ok",
            observation: observation,
        });
        if (protocol === "http3" && state.data && isObject(data.http3)) {
            state.h3ProbeTimeline = data.http3;
            if (observation.streamId !== null) {
                state.h3SelectedStreamId = String(observation.streamId);
            }
        }
    } catch (error) {
        const message = error instanceof Error ? error.message : "Priority probe failed";
        probes.set(scenario.id, {
            label: scenario.label,
            context: scenario.context,
            status: "error",
            error: message,
        });
        showToast(message);
    } finally {
        if (protocol === "http2" && state.data) {
            // A truncated timeline can still explain why the probe's HEADERS are missing.
            state.h2ProbeTimeline = isObject(data?.http2) ? data.http2 : null;
            state.h2SelectedStreamId = observation?.streamId ?? null;
        }
        state.priorityProbeRunning.delete(probeId);
        refreshPriorityProbeViews();
    }
}

function createPriorityProbePath(protocol, id) {
    const query = new URLSearchParams();
    query.set(CONNECTION_REUSE_PARAMETER, CONNECTION_REUSE_VALUE);
    query.set("priority_protocol", protocol);
    query.set("priority_probe", id);
    query.set("nonce", Date.now().toString(36));
    const path = id === "navigation" ? "/api/priority/navigation" : DEFAULT_JSON_ROUTE;
    return path + "?" + query.toString();
}

function withConnectionReuse(path) {
    const url = new URL(path, window.location.origin);
    url.searchParams.set(CONNECTION_REUSE_PARAMETER, CONNECTION_REUSE_VALUE);
    return url.pathname + url.search;
}

async function captureFetchPriorityProbe(path, priority) {
    // Give the previous probe time to finish before the browser schedules another request.
    await new Promise((resolve) => window.setTimeout(resolve, PRIORITY_PROBE_SETTLE_MS));

    const controller = new AbortController();
    const timeout = window.setTimeout(function () {
        controller.abort();
    }, PRIORITY_PROBE_TIMEOUT_MS);

    try {
        const response = await fetch(path, {
            cache: "no-store",
            credentials: "same-origin",
            priority: priority,
            signal: controller.signal,
        });

        if (!response.ok) {
            throw new Error("The probe returned HTTP " + response.status + ".");
        }

        return await response.json();
    } catch (error) {
        if (error && error.name === "AbortError") {
            throw new Error("The fetch priority probe timed out.");
        }
        throw error;
    } finally {
        window.clearTimeout(timeout);
    }
}

function captureNavigationPriorityProbe(path) {
    const popup = window.open(
        "about:blank",
        "_blank",
        "popup,width=680,height=720"
    );
    if (!popup) {
        return Promise.reject(new Error("The navigation probe popup was blocked."));
    }

    return new Promise(function (resolve, reject) {
        let interval;
        let navigation;
        let timeout;

        function finish(error, data) {
            window.clearInterval(interval);
            window.clearTimeout(navigation);
            window.clearTimeout(timeout);
            if (!popup.closed) {
                popup.close();
            }

            if (error) {
                reject(error);
            } else {
                resolve(data);
            }
        }

        navigation = window.setTimeout(function () {
            try {
                popup.location.replace(path);
            } catch (error) {
                finish(error);
            }
        }, PRIORITY_PROBE_SETTLE_MS);

        interval = window.setInterval(function () {
            if (popup.closed) {
                finish(new Error("The navigation probe was closed."));
                return;
            }

            let documentNode;
            try {
                const currentPath = popup.location.pathname + popup.location.search;
                if (currentPath !== path || popup.document.readyState !== "complete") {
                    return;
                }
                documentNode = popup.document;
            } catch (_) {
                // The previous document can become inaccessible during navigation.
                return;
            }

            try {
                finish(null, JSON.parse(documentNode.body.textContent));
            } catch (_) {
                finish(new Error("The navigation probe returned an invalid report."));
            }
        }, 80);

        timeout = window.setTimeout(function () {
            finish(new Error("The navigation priority probe timed out."));
        }, PRIORITY_PROBE_TIMEOUT_MS);
    });
}

function recordCurrentPriorityProbes(data, path) {
    recordCurrentPriorityProbe("http2", data, path);
    recordCurrentPriorityProbe("http3", data, path);
}

function recordCurrentPriorityProbe(protocol, data, path) {
    const probes = state.priorityProbes[protocol];
    try {
        probes.set("current", {
            label: "Current fetch",
            context: "fetch(auto)",
            status: "ok",
            observation: extractPriorityObservation(protocol, data, path),
        });
    } catch (_) {
        probes.delete("current");
    }
}

function extractPriorityObservation(protocol, data, path) {
    return protocol === "http3"
        ? extractHttp3PriorityObservation(data, path)
        : extractHttp2PriorityObservation(data, path);
}

function extractHttp2PriorityObservation(data, path) {
    const match = findHttp2Request(data.http2, path);
    if (!match) {
        throw new Error("The matching HEADERS frame was not captured.");
    }
    const { frame, headers } = match;
    const dependency = isObject(frame.priority) ? frame.priority : null;
    let weight = null;
    if (dependency) {
        weight = Number(dependency.weight);
        if (!Number.isInteger(weight) || weight < 1 || weight > 256) {
            throw new Error("The captured HTTP/2 weight is invalid.");
        }
    }

    // RFC 7540, Section 5.3.2 stores effective weight minus one on the wire:
    // <https://www.rfc-editor.org/rfc/rfc7540.html#section-5.3.2>
    const wireWeight = weight === null ? null : weight - 1;
    return {
        requestContext: priorityRequestContext(headers),
        priorityHeader: priorityFieldValue(headers),
        chromiumPriority: weight === null
            ? "Not sent"
            : valueOr(CHROMIUM_PRIORITY_BY_WEIGHT.get(weight), "Other"),
        weight: weight,
        wireWeight: wireWeight,
        dependsOn: dependency ? dependency.depends_on : null,
        exclusive: dependency ? dependency.exclusive : null,
        streamId: frame.stream_id,
    };
}

function extractHttp3PriorityObservation(data, path) {
    const http3 = data.http3;
    const currentId = http3?.current_stream_id ?? null;
    const streams = getHttp3Streams(http3);
    let headers = normalizeHeaders(getHttp3Headers(http3));
    let matchedStream;

    // Reused connections can contain several requests with the same path.
    if (currentId !== null) {
        matchedStream = streams.find(function (stream) {
            return String(stream.stream_id) === String(currentId) && stream.path === path;
        });
    } else if (headers.length === 0) {
        // Older timeline-only reports can identify a request only when the path is unique.
        const matches = streams.filter((stream) => stream.path === path);
        if (matches.length === 1) {
            matchedStream = matches[0];
        }
    }

    if (headers.length === 0 && Array.isArray(matchedStream?.event_indices)) {
        const events = getHttp3Events(http3);
        for (const eventIndex of matchedStream.event_indices) {
            const event = events[eventIndex];
            if (isObject(event)
                && event.direction === "ClientToServer"
                && event.frame_type === "Headers"
                && Array.isArray(event.headers)) {
                headers = normalizeHeaders(event.headers);
                break;
            }
        }
    }

    if (headerValue(headers, ":path") !== path) {
        throw new Error("The matching HTTP/3 HEADERS frame was not captured.");
    }

    // HTTP/3 carries the initial priority signal in the protocol-independent Priority field
    // defined by RFC 9218, Section 5:
    // <https://www.rfc-editor.org/rfc/rfc9218.html#section-5>
    return {
        requestContext: priorityRequestContext(headers),
        priorityHeader: priorityFieldValue(headers),
        streamId: matchedStream?.stream_id ?? null,
    };
}

function priorityFieldValue(headers) {
    return headers
        .filter((header) => String(header.name).toLowerCase() === "priority")
        .map((header) => header.value)
        .join(", ");
}

function priorityRequestContext(headers) {
    const fetchMode = headerValue(headers, "sec-fetch-mode") || "-";
    const fetchDestination =
        headerValue(headers, "sec-fetch-dest") || "empty";
    return fetchMode + " / " + fetchDestination;
}

function headerValue(headers, name) {
    const normalizedName = name.toLowerCase();
    const header = headers.find(function (candidate) {
        return String(candidate.name).toLowerCase() === normalizedName;
    });
    return header ? String(header.value) : "";
}

function refreshPriorityProbeViews() {
    if (!state.data) {
        return;
    }

    renderHttp2(state.data.http2);
    renderHttp3(state.data.http3, state.data.tls);
    paintIcons();
}

function renderFrames(frames) {
    const list = create("div", "list-group mb-3 protocol-list");

    frames.forEach(function (frame, index) {
        const details = create("details", "list-group-item p-0 protocol-item");
        const summary = create(
            "summary",
            "d-flex align-items-center gap-2 p-3 cursor-pointer protocol-summary"
        );
        summary.append(
            create("span", "badge bg-secondary-lt text-secondary", padIndex(index + 1)),
            create("span", "fw-semibold text-break", http2FrameName(frame))
        );

        const meta = create("span", "ms-auto text-secondary font-monospace small text-end");
        const metaParts = [
            frame.stream_id === 0 ? "connection" : "stream " + valueOr(frame.stream_id, "-"),
            valueOr(frame.length, 0) + " bytes",
        ];
        const flags = summarizeFlags(frame.flags);
        if (flags) {
            metaParts.push(flags);
        }
        meta.textContent = metaParts.join(" / ");
        summary.append(meta);
        details.append(summary);

        const body = create("div", "border-top bg-body-tertiary p-3 protocol-body");
        body.append(
            createValueNode(
                withoutKeys(frame, ["frame_type", "stream_id", "length"])
            )
        );
        details.append(body);
        list.append(details);
    });

    return list;
}

function summarizeFlags(flags) {
    if (!isObject(flags)) {
        return "";
    }

    if (Array.isArray(flags.values) && flags.values.length > 0) {
        return flags.values.map(function (flag) {
            return isObject(flag) ? valueOr(flag.name, flag.id) : String(flag);
        }).join(", ");
    }

    if (flags.raw !== undefined) {
        return "flags " + flags.raw;
    }

    return "";
}

function getHttp2Frames(http2) {
    const events = getHttp2Events(http2);
    return events.length ? events : getFrames(http2);
}

function getFrames(http2) {
    return isObject(http2) && Array.isArray(http2.sent_frames)
        ? http2.sent_frames
        : [];
}

function getHttp2Events(http2) {
    return isObject(http2) && Array.isArray(http2.events)
        ? http2.events
        : [];
}

function getHttp2ClientFrames(http2) {
    const legacy = getHttp2Events(http2).length === 0;
    return getHttp2Frames(http2).filter(frame =>
        frame.direction === "ClientToServer" || (legacy && frame.direction === undefined)
    );
}

function getHttp2Streams(http2) {
    return isObject(http2) && Array.isArray(http2.streams)
        ? http2.streams
        : [];
}

// Keep only values that can safely appear in the comparison. Imported reports
// never become live analysis data or a source for the JSON viewer and download.
function projectReport(data) {
    const tls = data?.tls?.tls_version_negotiated;
    const http = data?.http_version;
    const report = {
        tls: ["TLSv1_0", "TLSv1_1", "TLSv1_2", "TLSv1_3"].includes(tls) ? tls : null,
        http: ["HTTP/0.9", "HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0"].includes(http) ? http : null,
        settings: null,
        received: null,
        streams: new Map(),
        streamId: null,
        partial: false,
    };
    const h2 = data?.http2;
    const events = getHttp2Events(h2);
    const legacy = events.length === 0;
    let client = null;
    let server = null;
    // A missing direction invalidates both sides. A missing type affects only its sender.
    if (legacy) {
        client = typedFrames(getFrames(h2))?.filter(frame =>
            frame.direction === undefined || frame.direction === "ClientToServer"
        );
    } else if (events.every(frame =>
        frame?.direction === "ClientToServer" || frame?.direction === "ServerToClient"
    )) {
        client = typedFrames(getHttp2ClientFrames(h2));
        server = typedFrames(events.filter(frame => frame.direction === "ServerToClient"));
    }
    if ((!report.tls && !report.http && !client && !server) ||
        (h2 != null && !isObject(h2)) ||
        (h2?.events != null && !Array.isArray(h2.events)) ||
        (legacy && h2?.sent_frames != null && !Array.isArray(h2.sent_frames))) {
        throw new Error("Invalid Pingly report");
    }
    if (report.http && report.http !== "HTTP/2.0") {
        return report;
    }

    if (server) {
        report.received = initialSettings(server);
    }
    if (!client) {
        return report;
    }
    report.settings = initialSettings(client, legacy);
    if (client.length > HTTP2_CAPTURE_MAX_FRAMES) {
        report.partial = true;
        return report;
    }
    // The capture budget counts wire frames, including nested CONTINUATIONs.
    let wireFrames = client.length;
    for (const frame of client) {
        if (Array.isArray(frame.continuations)) {
            wireFrames += frame.continuations.length;
        }
        if (frame.frame_type !== "Headers") {
            continue;
        }
        const id = frame.stream_id;
        if (!Number.isInteger(id) || id < 1 || id > 0x7fffffff || id % 2 === 0 ||
            !Array.isArray(frame.headers)) {
            report.partial = true;
            continue;
        }
        if (!frame.headers.some(field => compareFieldName(field, legacy) === ":method")) {
            // Only treat a block without :method as trailers after seeing the request.
            if (!report.streams.has(id)) {
                report.partial = true;
            }
            continue;
        }
        // A duplicate opening block makes the request ambiguous. Never pick
        // a later block based on its path or its position in the capture.
        report.streams.set(id, report.streams.has(id) ? null : requestFieldOrder(frame, legacy));
    }
    // Only client frames participate in the comparison. Server frames provide context.
    const missingClientFrames = h2.capture?.client != null ||
        (h2.capture_truncated === true && !h2.capture?.server);
    // Older reports cannot distinguish an exact fit from a truncated timeline.
    const atLimit = wireFrames === HTTP2_CAPTURE_MAX_FRAMES && typeof h2.capture_truncated !== "boolean";
    const missingRequest = h2.current_stream_id !== undefined && !report.streams.has(h2.current_stream_id);
    report.partial ||= missingClientFrames || missingRequest || h2.truncated === true ||
        wireFrames > HTTP2_CAPTURE_MAX_FRAMES || atLimit;
    if (!report.partial && report.streams.size === 1) {
        report.streamId = report.streams.keys().next().value;
    }
    return report;
}

function typedFrames(frames) {
    if (!frames.length || frames.some(frame => !isObject(frame) || typeof frame.frame_type !== "string")) {
        return null;
    }
    return frames;
}

function initialSettings(frames, legacy = false) {
    for (const frame of frames) {
        // The preface starts with SETTINGS. Older exports omitted this frame when empty.
        // <https://www.rfc-editor.org/rfc/rfc9113.html#section-3.4>
        if (frame.frame_type !== "Settings") {
            return null;
        }
        if (frame.truncated || !Array.isArray(frame.settings) ||
            frame.settings.length > COMPARE_LIST_LIMIT || frame.length !== frame.settings.length * 6) {
            return null;
        }
        // Early sent_frames omitted the connection ID and only recorded non-empty SETTINGS.
        const implicitId = legacy && frame.stream_id === undefined && frame.length > 0;
        if (frame.stream_id !== 0 && !implicitId) {
            return null;
        }
        if (frame.ack === undefined || frame.ack === false) {
            return settingPairs(frame.settings);
        }
        if (frame.ack !== true || frame.length !== 0) {
            return null;
        }
    }
    return null;
}

function settingPairs(entries) {
    const settings = [];
    for (const entry of entries) {
        // The serialized enum wraps the wire pair in a variant name.
        const variants = isObject(entry) ? Object.entries(entry) : [];
        if (variants.length !== 1 || !isObject(variants[0][1])) {
            return null;
        }
        const [variant, { id, value }] = variants[0];
        const setting = HTTP2_SETTINGS.get(id);
        const numeric = typeof value === "boolean" && [2, 8, 9].includes(id) ? Number(value) : value;
        if (variant !== (setting?.variant ?? "Unknown") ||
            !Number.isInteger(id) || id < 0 || id > 0xffff ||
            !Number.isInteger(numeric) || numeric < 0 || numeric > 0xffffffff) {
            return null;
        }
        settings.push(id + " = " + numeric + (setting ? " · " + setting.name : ""));
    }
    return settings;
}

function compareFieldName(field, legacy) {
    if (legacy && typeof field === "string") {
        // Skip the leading colon of pseudo-headers. Never search inside the value.
        const end = field.indexOf(": ", 1);
        return end === -1 ? null : field.slice(0, end);
    }
    return typeof field?.name === "string" && field.name ? field.name : null;
}

function requestFieldOrder(frame, legacy) {
    const continuations = frame.continuations ?? [];
    if (frame.truncated || frame.headers.length > COMPARE_LIST_LIMIT || !Array.isArray(continuations)) {
        return null;
    }
    // END_HEADERS belongs on the last frame of the same field block.
    if (legacy && Array.isArray(frame.flags)) {
        if (continuations.length || !frame.flags.some(flag => flag === "EndHeaders (0x4)" || flag?.id === 4)) {
            return null;
        }
    } else {
        for (let i = 0; i <= continuations.length; i++) {
            const part = i === 0 ? frame : continuations[i - 1];
            const flags = part?.flags?.raw;
            if (!Number.isInteger(flags) || flags < 0 || flags > 0xff ||
                (i > 0 && part.frame_type !== undefined && part.frame_type !== "Continuation") ||
                part.stream_id !== frame.stream_id || part.truncated ||
                Boolean(flags & 0x04) !== (i === continuations.length)) {
                return null;
            }
        }
    }
    const pseudo = [];
    const headers = [];
    let sawRegularField = false;
    for (const field of frame.headers) {
        const fieldName = compareFieldName(field, legacy);
        if (fieldName === null) {
            return null;
        }
        const name = COMPARE_HEADERS.get(fieldName);
        // Request pseudo-headers must be known, unique and precede even hidden regular fields.
        // <https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3>
        if (fieldName.startsWith(":")) {
            if (sawRegularField || !name || pseudo.includes(name)) {
                return null;
            }
            pseudo.push(name);
        } else {
            sawRegularField = true;
            if (name) {
                headers.push(name);
            }
        }
    }
    return { pseudo, headers };
}

// null means the section is unavailable. An absent position in a complete
// list is undefined and can establish a difference in length.
function orderedGroup(title, left, right) {
    const count = Math.max(left?.length ?? 0, right?.length ?? 0);
    const rows = [];
    for (let i = 0; i < count; i++) {
        rows.push({
            position: "#" + (i + 1),
            left: left == null ? null : left[i],
            right: right == null ? null : right[i],
        });
    }
    if (!count) {
        rows.push({ position: "—", left: left ? "Empty" : null, right: right ? "Empty" : null });
    }
    return { title, rows, ordered: true };
}

function compareReports(left, right) {
    const a = left.streams.get(left.streamId);
    const b = right.streams.get(right.streamId);
    const groups = [
        {
            title: "Negotiation",
            rows: [
                { position: "Negotiated TLS", left: left.tls, right: right.tls },
                { position: "HTTP version", left: left.http, right: right.http },
            ],
        },
        orderedGroup("HTTP/2 SETTINGS", left.settings, right.settings),
        orderedGroup("Pseudo-headers", a?.pseudo, b?.pseudo),
        orderedGroup("Request headers", a?.headers, b?.headers),
    ];
    let first = null;
    let incomplete = left.partial || right.partial;
    for (const group of groups) {
        for (const row of group.rows) {
            if (row.left === null || row.right === null) {
                incomplete = true;
            } else if (row.left !== row.right) {
                row.different = true;
                first ??= {
                    label: group.ordered ? group.title + " " + row.position : row.position,
                    direction: group.ordered ? "Client → server" : "Connection",
                    left: row.left,
                    right: row.right,
                };
            }
        }
    }
    return { first, incomplete, groups };
}

async function readCompareFile(file) {
    if (file.size > COMPARE_FILE_LIMIT) {
        return { error: "Choose a JSON file up to 8 MiB." };
    }
    let text;
    try {
        text = await file.text();
    } catch {
        return { error: "Could not read this file. Choose it again." };
    }
    try {
        return { report: projectReport(JSON.parse(text)) };
    } catch (error) {
        // Parse errors can include excerpts of the file.
        return { error: error instanceof SyntaxError
            ? "Invalid JSON. Choose a complete report."
            : "Choose a Pingly /api/all report." };
    }
}

function exampleReports() {
    function makeReport(windowSize, fields) {
        const settings = [
            { HeaderTableSize: { id: 1, value: 65536 } },
            { EnablePush: { id: 2, value: false } },
            { InitialWindowSize: { id: 4, value: windowSize } },
            { MaxHeaderListSize: { id: 6, value: 262144 } },
        ];
        return projectReport({
            tls: { tls_version_negotiated: "TLSv1_3" },
            http_version: "HTTP/2.0",
            http2: {
                sent_frames: [
                    { frame_type: "Settings", stream_id: 0, length: settings.length * 6, settings },
                    {
                        frame_type: "Headers", stream_id: 1, flags: { raw: 5 },
                        headers: fields.map(name => ({ name })),
                    },
                ],
            },
        });
    }

    return [
        makeReport(6291456, [":method", ":authority", ":scheme", ":path", "user-agent", "accept", "accept-encoding"]),
        makeReport(2097152, [":method", ":scheme", ":authority", ":path", "accept", "user-agent", "accept-encoding"]),
    ];
}

function initCompare() {
    const container = document.getElementById("compare-sources");
    const example = document.getElementById("compare-example");
    const clear = document.getElementById("compare-clear");
    const swap = document.getElementById("compare-swap");
    const summary = document.getElementById("compare-summary");
    const results = document.getElementById("compare-results");
    const sources = COMPARE_LABELS.map(name => createCompareSource(name, update));
    swap.before(sources[0].card);
    swap.after(sources[1].card);
    setText("compare-allowed-names", [...COMPARE_HEADERS.keys()].join(", "));

    function update() {
        const empty = sources.every(source => !source.result);
        example.hidden = !empty;
        clear.hidden = empty;
        summary.replaceChildren();
        results.replaceChildren();
        const [left, right] = sources.map(source => source.result?.report);
        swap.hidden = !left || !right;
        if (left && right) {
            renderComparison(summary, results, left, right);
        }
    }

    container.addEventListener("dragover", function (event) {
        event.preventDefault();
        event.target.closest(".compare-source")?.classList.add("dragging");
    });
    container.addEventListener("dragleave", function (event) {
        const card = event.target.closest(".compare-source");
        if (card && !card.contains(event.relatedTarget)) {
            card.classList.remove("dragging");
        }
    });
    container.addEventListener("drop", function (event) {
        event.preventDefault();
        const files = event.dataTransfer.files;
        const target = sources.find(source => source.card.contains(event.target));
        target?.card.classList.remove("dragging");
        if (files.length === 1 && target) {
            void target.load(files[0]);
        } else if (files.length === 2 && sources.every(source => !source.result)) {
            void sources[0].load(files[0]);
            void sources[1].load(files[1]);
        } else {
            showToast("Drop one file per side, or clear both to load a pair.");
        }
    });

    example.addEventListener("click", function () {
        exampleReports().forEach((report, index) => sources[index].show({ report, example: true }));
        update();
        swap.focus({ preventScroll: true });
    });
    swap.addEventListener("click", function () {
        const [left, right] = sources.map(source => source.result);
        sources[0].show(right);
        sources[1].show(left);
        update();
    });
    clear.addEventListener("click", function () {
        sources.forEach(source => source.show(null));
        update();
        sources[0].card.querySelector("button").focus();
    });
}

function createCompareSource(name, onChange) {
    const card = document.getElementById("compare-source").content.firstElementChild.cloneNode(true);
    const input = card.querySelector("input");
    const button = card.querySelector("button");
    const status = card.querySelector(".compare-file-status");
    const select = card.querySelector("select");
    const source = { card, result: null, load, show };

    card.querySelector("strong").textContent = name;
    input.setAttribute("aria-label", name + " file");
    select.setAttribute("aria-label", name + " request stream");
    button.addEventListener("click", () => input.click());
    input.addEventListener("change", function () {
        const file = input.files[0];
        input.value = "";
        if (file) {
            void load(file);
        }
    });
    select.addEventListener("change", function () {
        source.result.report.streamId = select.value ? Number(select.value) : null;
        onChange();
    });

    async function load(file) {
        const pending = {};
        show(pending);
        onChange();
        const result = await readCompareFile(file);
        if (source.result !== pending) {
            return; // Replaced or cleared while the file was being read.
        }
        show(result);
        onChange();
    }

    function show(result) {
        source.result = result;
        select.hidden = true;
        select.replaceChildren();
        const report = result?.report;
        button.setAttribute("aria-label", (report ? "Replace " : "Choose ") + name + " JSON");
        if (!result) {
            card.dataset.state = "empty";
            status.textContent = "";
            return;
        }
        if (!report) {
            card.dataset.state = result.error ? "error" : "loading";
            status.textContent = result.error || "Reading report…";
            return;
        }

        card.dataset.state = "ready";
        const tls = report.tls?.replace("v", " ").replace("_", ".");
        const http = report.http?.replace(/^(HTTP\/[23])\.0$/, "$1");
        const parts = [tls, http].filter(Boolean);
        if (result.example) {
            parts.unshift("Example");
        }
        // After a swap, a manually selected stream must still be editable.
        if (report.streams.size && (report.streams.size > 1 || report.partial)) {
            parts.push(report.streams.size === 1
                ? "1 visible request stream"
                : report.streams.size + " request streams");
            select.append(new Option("Choose request stream", ""));
            for (const [id, request] of report.streams) {
                select.append(new Option("Stream " + id + (request ? "" : " (incomplete)"), id));
            }
            select.value = report.streamId === null ? "" : String(report.streamId);
            select.hidden = false;
        } else if (report.streamId !== null) {
            const complete = report.streams.get(report.streamId);
            parts.push("Stream " + report.streamId + (complete ? "" : " (incomplete)"));
        } else {
            parts.push("No HTTP/2 request stream");
        }
        if (report.partial) {
            parts.push("Capture may be incomplete");
        }
        status.textContent = parts.join(" · ");
    }

    show(null);
    return source;
}

function renderComparison(summary, results, left, right) {
    const { first, incomplete, groups } = compareReports(left, right);
    const banner = create("div", "compare-banner");
    const message = create("div");
    banner.append(message);
    if (first) {
        banner.dataset.state = "different";
        message.append(
            create("p", "page-pretitle", "First confirmed difference · " + first.direction),
            create("h2", "", first.label)
        );
        const jump = create("button", "btn btn-sm btn-outline-secondary", "Show row");
        jump.type = "button";
        jump.addEventListener("click", function () {
            const row = results.querySelector(".compare-different");
            row.tabIndex = -1;
            row.focus({ preventScroll: true });
            row.scrollIntoView({ block: "center" });
        });
        for (const [index, value] of [first.left, first.right].entries()) {
            const side = create("div");
            const code = create("code");
            code.append(compareValue(value));
            side.append(create("strong", "small", COMPARE_LABELS[index]), code);
            banner.append(side);
        }
        banner.append(jump);
    } else {
        banner.dataset.state = incomplete ? "incomplete" : "same";
        message.append(create("h2", "", incomplete ? "No confirmed difference" : "All compared fields match"));
    }
    if (incomplete) {
        const needsStream = [left, right].some(side => side.streams.size && side.streamId === null);
        message.append(create("p", "small", needsStream
            ? "Choose the matching request streams to compare headers."
            : "Incomplete comparison. Some data is missing or may be truncated."));
    }
    summary.append(banner);

    for (const group of groups) {
        const direction = group.ordered ? "Client → server" : "Connection";
        const count = group.rows.filter(row => row.different).length;
        const missing = group.rows.some(row => row.left === null || row.right === null);
        const label = count ? count + (count === 1 ? " difference" : " differences") :
            missing ? UNAVAILABLE_LABEL : "Same";
        const section = createSection(direction, group.title, label);
        section.append(compareTable(group));
        results.append(section);
    }

    if (left.received || right.received) {
        const received = create("details", "compare-received");
        received.append(
            create("summary", "", "Server → client · HTTP/2 SETTINGS (context only)"),
            compareTable(orderedGroup("Received HTTP/2 SETTINGS", left.received, right.received))
        );
        results.append(received);
    }
}

function compareValue(value) {
    if (value === null) {
        return UNAVAILABLE_LABEL;
    }
    if (!value?.includes("_")) {
        return value ?? "—";
    }
    // Allow long setting names to wrap at underscores without changing copied text.
    const fragment = document.createDocumentFragment();
    const [start, ...parts] = value.split("_");
    fragment.append(start);
    for (const part of parts) {
        fragment.append("_", create("wbr"), part);
    }
    return fragment;
}

function compareTable(group) {
    const body = group.rows.map(row => ({
        className: row.different ? "compare-different" : "",
        cells: [row.position + (row.different ? " ≠" : ""), compareValue(row.left), compareValue(row.right)],
    }));
    const table = createTable(
        [group.ordered ? "Order" : "Field", ...COMPARE_LABELS],
        body,
        ["", "font-monospace", "font-monospace"]
    );
    table.querySelector("table").setAttribute("aria-label", group.title);
    table.classList.add("compare-table");
    if (!group.ordered) {
        table.classList.add("compare-connection");
    }
    return table;
}

function renderTcp(tcp) {
    const root = document.getElementById("tcp-content");
    const analysis = isObject(tcp) ? tcp : {};
    const fingerprint = isObject(analysis.fingerprint) ? analysis.fingerprint : null;
    const packets = Array.isArray(analysis.packets) ? analysis.packets : [];
    const content = [];

    if (fingerprint) {
        const ja4t = isObject(fingerprint.ja4t) ? fingerprint.ja4t : {};
        const satori = isObject(fingerprint.satori) ? fingerprint.satori : {};
        content.push(
            createFingerprintSection("TCP client", [
                fingerprintItem("JA4T", ja4t.fingerprint, null),
                fingerprintItem("Satori", satori.fingerprint, null),
            ])
        );

        const network = isObject(fingerprint.network) ? fingerprint.network : {};
        const link = isObject(fingerprint.link) ? fingerprint.link : {};
        const networkSection = createSection(
            "Passive estimate",
            "Network characteristics",
            "Initial SYN"
        );
        networkSection.append(
            createDetailGrid([
                ["Observed hop limit", valueOr(network.observed_hop_limit, UNAVAILABLE_LABEL), true],
                ["Estimated initial hop limit", valueOr(network.initial_hop_limit, UNAVAILABLE_LABEL), true],
                ["Estimated distance", formatHopCount(network.distance_hops), true],
                ["Estimated MTU", formatMtu(link.mtu), true],
                ["Probable link", valueOr(link.kind, UNAVAILABLE_LABEL), false],
                ["Satori quirks", valueOr(satori.quirks, "None"), true],
            ])
        );
        content.push(networkSection);
    }

    if (packets.length === 0) {
        content.push(
            createEmptyState(
                "No TCP packets were captured",
                "waypoints",
                "Packet capture is available when the Linux server enables it."
            )
        );
        root.replaceChildren(...content);
        return;
    }

    const packetSection = createSection(
        "Captured connection",
        "TCP packets",
        packets.length + " entries"
    );
    packetSection.append(renderPackets(packets));
    content.push(packetSection);
    root.replaceChildren(...content);
}

function formatHopCount(value) {
    if (!hasNumericValue(value)) {
        return UNAVAILABLE_LABEL;
    }

    const count = Number(value);
    return count >= 0 ? count + (count === 1 ? " hop" : " hops") : UNAVAILABLE_LABEL;
}

function formatMtu(value) {
    if (!hasNumericValue(value)) {
        return UNAVAILABLE_LABEL;
    }

    const mtu = Number(value);
    return mtu > 0 ? mtu + " bytes" : UNAVAILABLE_LABEL;
}

function websocketUrl() {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    return protocol + "//" + window.location.host + WEBSOCKET_PATH;
}

function toggleWebSocket() {
    if (state.websocket.prepareController) {
        cancelWebSocketPreparation();
        return;
    }

    const socket = state.websocket.socket;
    if (socket &&
        [WebSocket.CONNECTING, WebSocket.OPEN].includes(socket.readyState)) {
        disconnectWebSocket();
        return;
    }

    if (!socket || socket.readyState === WebSocket.CLOSED) {
        void connectWebSocket();
    }
}

async function connectWebSocket() {
    const inspector = state.websocket;
    const current = inspector.socket;
    if (inspector.prepareController ||
        (current && current.readyState !== WebSocket.CLOSED)) {
        return;
    }

    inspector.address = "";
    inspector.closeRequested = false;
    inspector.error = "";
    inspector.headers = [];
    inspector.httpVersion = "";
    inspector.maxMessageSize = WEBSOCKET_DEFAULT_MAX_MESSAGE_SIZE;
    inspector.messages = [];
    inspector.receivedConnectionInfo = false;
    inspector.socket = null;
    inspector.tls = null;

    const controller = new AbortController();
    inspector.prepareController = controller;
    inspector.status = "preparing";
    renderWebSocket();
    appendWebSocketSystemMessage(
        "Preparing " + WEBSOCKET_TRANSPORT_LABELS[inspector.transport]
    );

    try {
        await prepareWebSocketTransport(inspector.transport, controller.signal);
    } catch (error) {
        if (inspector.prepareController !== controller) {
            return;
        }

        inspector.prepareController = null;
        inspector.error = error instanceof Error
            ? error.message
            : "Connection preparation failed";
        inspector.status = "error";
        renderWebSocketState();
        renderWebSocketComposer();
        appendWebSocketSystemMessage(inspector.error);
        return;
    }

    if (inspector.prepareController !== controller || controller.signal.aborted) {
        return;
    }
    inspector.prepareController = null;
    inspector.status = "connecting";

    let socket;
    try {
        socket = new WebSocket(websocketUrl());
    } catch (error) {
        inspector.error = error instanceof Error ? error.message : "Connection failed";
        inspector.status = "error";
        renderWebSocketState();
        renderWebSocketComposer();
        appendWebSocketSystemMessage("Connection failed");
        return;
    }

    inspector.socket = socket;
    socket.binaryType = "arraybuffer";
    renderWebSocketState();
    renderWebSocketComposer();

    socket.addEventListener("open", function () {
        if (inspector.socket !== socket) {
            return;
        }

        inspector.status = "analyzing";
        renderWebSocketState();
        renderWebSocketComposer();
        appendWebSocketSystemMessage("Connection opened");
    });
    socket.addEventListener("message", function (event) {
        void receiveWebSocketMessage(socket, event);
    });
    socket.addEventListener("error", function () {
        if (inspector.socket !== socket) {
            return;
        }
        if (inspector.closeRequested) {
            return;
        }

        inspector.error = "Connection failed";
        inspector.status = "error";
        renderWebSocketState();
        renderWebSocketComposer();
        appendWebSocketSystemMessage("Connection error");
    });
    socket.addEventListener("close", function (event) {
        if (inspector.socket !== socket) {
            return;
        }

        const closedNormally = inspector.closeRequested ||
            (event.wasClean && [1000, 1001].includes(event.code));
        inspector.socket = null;
        inspector.closeRequested = false;
        inspector.status = closedNormally ? "closed" : "error";
        inspector.error = closedNormally
            ? ""
            : event.reason || "Connection closed unexpectedly";
        renderWebSocketState();
        renderWebSocketComposer();

        const code = event.code ? " (" + event.code + ")" : "";
        const reason = event.reason ? ": " + event.reason : "";
        appendWebSocketSystemMessage("Connection closed" + code + reason);
    });
}

async function prepareWebSocketTransport(transport, signal) {
    if (!WEBSOCKET_PREPARE_PATHS[transport]) {
        throw new Error("Unknown WebSocket HTTP version");
    }

    if (transport === "http2") {
        // HTTP/2 can carry many streams on one connection. Close a reusable connection first so
        // the next capture belongs to this WebSocket handshake.
        // https://www.rfc-editor.org/rfc/rfc8441#section-1
        await requestWebSocketPreparation("http1", signal);
    }
    await requestWebSocketPreparation(transport, signal);
}

async function requestWebSocketPreparation(transport, signal) {
    const path = WEBSOCKET_PREPARE_PATHS[transport];
    for (let attempt = 0; attempt < 2; attempt += 1) {
        const response = await fetch(path, {
            cache: "no-store",
            signal: signal,
        });
        await response.arrayBuffer();

        if (response.status === WEBSOCKET_PREPARE_RETRY_STATUS && attempt === 0) {
            continue;
        }
        if (response.ok) {
            return;
        }

        const label = WEBSOCKET_TRANSPORT_LABELS[transport];
        throw new Error(
            label + " WebSocket preparation failed (HTTP " + response.status + ")"
        );
    }

    throw new Error("Could not move the WebSocket connection from HTTP/3 to TCP");
}

function cancelWebSocketPreparation() {
    const controller = state.websocket.prepareController;
    if (!controller) {
        return;
    }

    state.websocket.prepareController = null;
    state.websocket.status = "closed";
    controller.abort();
    renderWebSocketState();
    renderWebSocketComposer();
    appendWebSocketSystemMessage("Connection canceled");
}

function disconnectWebSocket() {
    const socket = state.websocket.socket;
    if (!socket ||
        ![WebSocket.CONNECTING, WebSocket.OPEN].includes(socket.readyState)) {
        return;
    }

    state.websocket.closeRequested = true;
    state.websocket.status = "closing";
    renderWebSocketState();
    renderWebSocketComposer();

    try {
        socket.close(1000, "Inspector closed");
    } catch (_) {
        state.websocket.socket = null;
        state.websocket.closeRequested = false;
        state.websocket.status = "closed";
        renderWebSocketState();
        renderWebSocketComposer();
    }
}

function closeWebSocketForUnload() {
    const socket = state.websocket.socket;
    if (!socket || socket.readyState === WebSocket.CLOSED) {
        return;
    }

    try {
        socket.close(1001, "Page closed");
    } catch (_) {
        // The page is already leaving, so no recovery is needed.
    }
}

async function receiveWebSocketMessage(socket, event) {
    if (state.websocket.socket !== socket) {
        return;
    }

    if (typeof event.data === "string") {
        if (receiveWebSocketConnectionInfo(event.data)) {
            return;
        }

        appendWebSocketTextMessage("inbound", event.data);
        return;
    }

    let data = event.data;
    if (data instanceof Blob) {
        data = await data.arrayBuffer();
        if (state.websocket.socket !== socket) {
            return;
        }
    }

    if (data instanceof ArrayBuffer) {
        appendWebSocketBinaryMessage("inbound", new Uint8Array(data));
    }
}

function receiveWebSocketConnectionInfo(value) {
    if (state.websocket.receivedConnectionInfo) {
        return false;
    }

    let event;
    try {
        event = JSON.parse(value);
    } catch (_) {
        return false;
    }

    if (!isObject(event) || event.type !== "connected") {
        return false;
    }

    const maxMessageSize = Number(event.max_message_size);
    state.websocket.address = typeof event.address === "string" ? event.address : "";
    state.websocket.headers = Array.isArray(event.headers)
        ? normalizeHeaders(event.headers)
        : [];
    state.websocket.httpVersion = typeof event.http_version === "string"
        ? event.http_version
        : "";
    state.websocket.maxMessageSize = Number.isSafeInteger(maxMessageSize) &&
        maxMessageSize > 0
        ? maxMessageSize
        : WEBSOCKET_DEFAULT_MAX_MESSAGE_SIZE;
    state.websocket.receivedConnectionInfo = true;
    state.websocket.status = "open";
    state.websocket.tls = isObject(event.tls) ? event.tls : null;
    renderWebSocketState();
    renderWebSocketComposer();
    renderWebSocketAnalysis();
    appendWebSocketSystemMessage(
        state.websocket.httpVersion
            ? "Connected over " + state.websocket.httpVersion
            : "Connection ready"
    );
    return true;
}

function sendWebSocketMessage() {
    const socket = state.websocket.socket;
    if (!socket || socket.readyState !== WebSocket.OPEN) {
        return;
    }

    let payload;
    try {
        payload = createWebSocketPayload();
        socket.send(payload.data);
    } catch (error) {
        showToast(error instanceof Error ? error.message : "Message could not be sent");
        return;
    }

    if (payload.kind === "text") {
        appendWebSocketTextMessage("outbound", payload.data, payload.bytes);
    } else {
        appendWebSocketBinaryMessage("outbound", payload.data);
    }
}

function createWebSocketPayload() {
    const value = refs.websocketInput.value;
    if (state.websocket.mode === "text") {
        const bytes = UTF8_ENCODER.encode(value).byteLength;
        validateWebSocketMessageSize(bytes);
        return { data: value, bytes: bytes, kind: "text" };
    }

    const compact = value.replace(/\s+/g, "");
    if (!/^[0-9a-f]*$/i.test(compact)) {
        throw new Error("Binary messages require hexadecimal bytes");
    }
    if (compact.length % 2 !== 0) {
        throw new Error("Hexadecimal input needs complete byte pairs");
    }

    const length = compact.length / 2;
    validateWebSocketMessageSize(length);
    const bytes = new Uint8Array(length);
    for (let index = 0; index < length; index += 1) {
        bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return { data: bytes, bytes: bytes.byteLength, kind: "binary" };
}

function validateWebSocketMessageSize(bytes) {
    if (bytes > state.websocket.maxMessageSize) {
        throw new Error(
            "Message exceeds the " +
            formatByteSize(state.websocket.maxMessageSize) +
            " limit"
        );
    }
}

function setWebSocketMode(mode) {
    if (!["text", "binary"].includes(mode) || state.websocket.mode === mode) {
        return;
    }

    state.websocket.mode = mode;
    renderWebSocketComposer();
    refs.websocketInput.focus();
}

function setWebSocketTransport(transport) {
    const inspector = state.websocket;
    const socket = inspector.socket;
    const active = inspector.prepareController ||
        (socket && socket.readyState !== WebSocket.CLOSED);
    if (!(transport in WEBSOCKET_TRANSPORT_LABELS) ||
        inspector.transport === transport ||
        active) {
        return;
    }

    inspector.error = "";
    inspector.headers = [];
    inspector.httpVersion = "";
    inspector.receivedConnectionInfo = false;
    inspector.status = "idle";
    inspector.tls = null;
    inspector.transport = transport;
    renderWebSocketState();
    renderWebSocketAnalysis();
}

function clearWebSocketMessages() {
    state.websocket.messages = [];
    renderWebSocketMessages();
}

function appendWebSocketTextMessage(direction, value, knownBytes) {
    const bytes = knownBytes ?? UTF8_ENCODER.encode(value).byteLength;
    const truncated = value.length > WEBSOCKET_TEXT_PREVIEW_LIMIT;
    appendWebSocketMessage({
        bytes: bytes,
        direction: direction,
        kind: "Text",
        preview: truncated ? value.slice(0, WEBSOCKET_TEXT_PREVIEW_LIMIT) : value,
        truncated: truncated,
    });
}

function appendWebSocketBinaryMessage(direction, value) {
    const limit = Math.min(value.byteLength, WEBSOCKET_BINARY_PREVIEW_LIMIT);
    let preview = "";
    for (let index = 0; index < limit; index += 1) {
        if (index > 0) {
            preview += " ";
        }
        preview += value[index].toString(16).padStart(2, "0");
    }

    appendWebSocketMessage({
        bytes: value.byteLength,
        direction: direction,
        kind: "Binary",
        preview: preview,
        truncated: value.byteLength > WEBSOCKET_BINARY_PREVIEW_LIMIT,
    });
}

function appendWebSocketSystemMessage(value) {
    appendWebSocketMessage({
        bytes: null,
        direction: "system",
        kind: "Event",
        preview: value,
        truncated: false,
    });
}

function appendWebSocketMessage(message) {
    state.websocket.messages.push({
        ...message,
        timestamp: Date.now(),
    });

    if (state.websocket.messages.length > WEBSOCKET_HISTORY_LIMIT) {
        state.websocket.messages.splice(
            0,
            state.websocket.messages.length - WEBSOCKET_HISTORY_LIMIT
        );
    }
    renderWebSocketMessages();
}

function renderWebSocket() {
    renderWebSocketState();
    renderWebSocketComposer();
    renderWebSocketMessages();
    renderWebSocketAnalysis();
}

function renderWebSocketState() {
    const inspector = state.websocket;
    // The WebSocket API leaves HTTP negotiation to the browser. Use the opening
    // handshake for the result and keep the user's preference for the next attempt.
    const preferred = WEBSOCKET_TRANSPORT_LABELS[inspector.transport];
    const negotiated = inspector.httpVersion === "HTTP/2.0" ? "HTTP/2" : inspector.httpVersion;
    const labels = {
        analyzing: "Analyzing connection",
        closed: "Closed",
        closing: "Closing",
        connecting: "Connecting",
        error: "Failed",
        idle: "Ready",
        open: negotiated ? "Connected · " + negotiated : "Connected",
        preparing: "Preparing " + preferred,
    };
    const mismatch = negotiated && negotiated !== preferred;
    refs.websocketTransportNotice.hidden = !mismatch;
    refs.websocketTransportNotice.textContent = mismatch
        ? "You selected " + preferred + ". The browser negotiated " + negotiated + "."
        : "";
    refs.websocketStatus.dataset.state = inspector.status;
    refs.websocketStatusLabel.textContent = labels[inspector.status] || "Ready";
    refs.websocketStatus.title = inspector.error;
    refs.websocketStatusDot.classList.toggle(
        "status-dot-animated",
        ["analyzing", "connecting", "closing", "preparing"].includes(inspector.status)
    );

    const socket = inspector.socket;
    const preparing = Boolean(inspector.prepareController);
    const connecting = socket && socket.readyState === WebSocket.CONNECTING;
    const open = socket && socket.readyState === WebSocket.OPEN;
    const closing = socket && socket.readyState === WebSocket.CLOSING;
    const label = closing
        ? "Closing"
        : preparing || connecting
            ? "Cancel"
            : open
                ? "Disconnect"
                : "Connect";
    const iconName = preparing || connecting ? "x" : open || closing ? "unplug" : "plug";
    const icon = document.createElement("i");
    icon.dataset.lucide = iconName;
    icon.setAttribute("aria-hidden", "true");
    refs.websocketConnectButton.className = open || connecting
        ? "btn btn-outline-secondary"
        : "btn btn-primary";
    refs.websocketConnectButton.disabled = Boolean(closing);
    refs.websocketConnectButton.replaceChildren(
        icon,
        create("span", "", label)
    );
    refs.websocketUrl.textContent = websocketUrl();
    refs.websocketTransportButtons.forEach(function (button) {
        const active = button.dataset.websocketTransport === inspector.transport;
        button.classList.toggle("active", active);
        button.setAttribute("aria-pressed", String(active));
        button.disabled = Boolean(
            preparing || connecting || open || closing
        );
    });
    paintIcons();
}

function renderWebSocketComposer() {
    refs.websocketModeButtons.forEach(function (button) {
        const active = button.dataset.websocketMode === state.websocket.mode;
        button.classList.toggle("active", active);
        button.setAttribute("aria-pressed", String(active));
    });

    refs.websocketInput.placeholder = state.websocket.mode === "binary"
        ? "Hex bytes"
        : "Message text";
    refs.websocketInput.maxLength = state.websocket.mode === "binary"
        ? state.websocket.maxMessageSize * 3
        : state.websocket.maxMessageSize;

    const metrics = websocketInputMetrics();
    refs.websocketInputSize.textContent = metrics.error
        ? metrics.error
        : formatByteSize(metrics.bytes) +
            " / " +
            formatByteSize(state.websocket.maxMessageSize);

    const socket = state.websocket.socket;
    refs.websocketSendButton.disabled = !socket ||
        socket.readyState !== WebSocket.OPEN ||
        Boolean(metrics.error) ||
        metrics.bytes > state.websocket.maxMessageSize;
}

function websocketInputMetrics() {
    const value = refs.websocketInput.value;
    if (state.websocket.mode === "text") {
        return { bytes: UTF8_ENCODER.encode(value).byteLength, error: "" };
    }

    const compact = value.replace(/\s+/g, "");
    if (!/^[0-9a-f]*$/i.test(compact)) {
        return { bytes: 0, error: "Invalid hex" };
    }
    if (compact.length % 2 !== 0) {
        return { bytes: 0, error: "Incomplete byte" };
    }
    return { bytes: compact.length / 2, error: "" };
}

function renderWebSocketMessages() {
    const messages = state.websocket.messages;
    const count = webSocketDataMessageCount();
    setText("websocket-count", String(count));
    refs.websocketMessageCount.textContent =
        count + (count === 1 ? " message" : " messages");
    refs.websocketClearButton.disabled = messages.length === 0;

    if (messages.length === 0) {
        refs.websocketMessageLog.replaceChildren(
            create("div", "websocket-log-empty", "No messages")
        );
        return;
    }

    const fragment = document.createDocumentFragment();
    messages.forEach(function (message) {
        const item = create("article", "websocket-message");
        item.dataset.direction = message.direction;
        const header = create("div", "websocket-message-header");
        const direction = message.direction === "inbound"
            ? "Received"
            : message.direction === "outbound"
                ? "Sent"
                : "Session";
        header.append(
            create("span", "websocket-message-direction", direction),
            create("span", "", message.kind)
        );
        if (message.bytes !== null) {
            header.append(create("span", "", formatByteSize(message.bytes)));
        }
        header.append(
            create(
                "time",
                "websocket-message-time",
                new Date(message.timestamp).toLocaleTimeString()
            )
        );
        item.append(header, create("pre", "", message.preview || "(empty message)"));
        if (message.truncated) {
            item.append(create("span", "websocket-message-note", "Preview truncated"));
        }
        fragment.append(item);
    });

    refs.websocketMessageLog.replaceChildren(fragment);
    refs.websocketMessageLog.scrollTop = refs.websocketMessageLog.scrollHeight;
}

function webSocketDataMessageCount() {
    return state.websocket.messages.filter(function (message) {
        return message.direction !== "system";
    }).length;
}

function renderWebSocketAnalysis() {
    const inspector = state.websocket;
    if (!isObject(inspector.tls)) {
        const section = createSection("Handshake", "WebSocket TLS", "");
        const message = inspector.receivedConnectionInfo
            ? "No ClientHello captured"
            : ["connecting", "analyzing"].includes(inspector.status)
                ? "Waiting for TLS analysis"
                : "Waiting for connection";
        section.append(create("p", "text-secondary mb-0", message));
        const sections = inspector.receivedConnectionInfo
            ? [
                createWebSocketConnectionSection(),
                createWebSocketHeadersSection(),
                section,
            ]
            : [section];
        refs.websocketAnalysis.replaceChildren(...sections);
        paintIcons();
        return;
    }

    refs.websocketAnalysis.replaceChildren(
        createWebSocketConnectionSection(),
        createWebSocketHeadersSection(),
        ...createTlsSections(inspector.tls)
    );
    paintIcons();
}

function createWebSocketConnectionSection() {
    const inspector = state.websocket;
    const section = createSection("WebSocket", "Connection details", "");
    section.append(
        createDetailGrid([
            ["Remote address", valueOr(inspector.address, UNAVAILABLE_LABEL), true],
            ["HTTP version", valueOr(inspector.httpVersion, UNAVAILABLE_LABEL), true],
            ["Message limit", formatByteSize(inspector.maxMessageSize), true],
        ])
    );
    return section;
}

function createWebSocketHeadersSection() {
    const inspector = state.websocket;
    const isHttp2 = inspector.httpVersion.startsWith("HTTP/2");
    const section = createSection(
        "Opening handshake",
        isHttp2 ? "Extended CONNECT headers" : "Upgrade request headers",
        inspector.headers.length + " entries"
    );

    if (inspector.headers.length === 0) {
        section.append(createEmptyState("No handshake headers were captured", "rows-3"));
    } else {
        section.append(renderHeaderTable(inspector.headers));
    }

    return section;
}

function formatByteSize(bytes) {
    if (bytes < 1024) {
        return bytes + " B";
    }
    if (bytes < 1024 * 1024) {
        return (bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0) + " KiB";
    }
    return (bytes / (1024 * 1024)).toFixed(1) + " MiB";
}

function renderProxy() {
    const root = document.getElementById("proxy-content");
    const controlSection = createSection(
        "Live measurement",
        "Browser latency probe",
        state.proxyRunning ? "In progress" : "WebSocket"
    );
    const control = create("div", "proxy-probe-control p-3 mb-4");
    const row = create("div", "d-flex flex-wrap align-items-center gap-3");
    const status = create("div", "d-flex align-items-center gap-2 flex-fill");
    const statusDot = create("span", "status-dot");
    const probeStatus = proxyProbeStatus();
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    statusDot.classList.add(probeStatus.color);
    statusDot.classList.toggle("status-dot-animated", state.proxyRunning);
    status.append(statusDot, create("span", "text-secondary", probeStatus.text));

    const button = create("button", "btn btn-primary d-inline-flex align-items-center gap-2");
    button.type = "button";
    button.disabled = state.proxyRunning;
    if (state.proxyRunning) {
        const spinner = create("span", "spinner-border spinner-border-sm");
        spinner.setAttribute("aria-hidden", "true");
        button.append(spinner, create("span", "", "Measuring"));
    } else {
        const icon = document.createElement("i");
        icon.className = "icon";
        icon.dataset.lucide = "activity";
        icon.setAttribute("aria-hidden", "true");
        button.append(icon, create("span", "", state.proxyAnalysis ? "Measure again" : "Measure latency"));
    }
    button.addEventListener("click", runProxyProbe);
    row.append(status, button);

    const progress = create("div", "proxy-progress mt-3");
    const progressBar = create("div", "proxy-progress-bar");
    const progressValue = Math.min(100, Math.max(0, state.proxyProgress));
    progress.setAttribute("role", "progressbar");
    progress.setAttribute("aria-label", "Latency measurement");
    progress.setAttribute("aria-valuemin", "0");
    progress.setAttribute("aria-valuemax", "100");
    progress.setAttribute("aria-valuenow", String(progressValue));
    progressBar.style.width = progressValue + "%";
    progress.append(progressBar);
    control.append(row, progress);
    controlSection.append(control);

    const content = [controlSection];
    if (state.proxyAnalysis) {
        content.push(...createProxyResult(state.proxyAnalysis));
    }
    root.replaceChildren(...content);
    paintIcons();
}

function proxyProbeStatus() {
    if (state.proxyError) {
        return { text: state.proxyError, color: "bg-red" };
    }
    if (state.proxyRunning) {
        const progress = state.proxySamplesTotal > 0
            ? " " + state.proxySamplesCompleted + "/" + state.proxySamplesTotal
            : "";
        return { text: "Measuring browser RTT" + progress, color: "bg-blue" };
    }
    if (state.proxyAnalysis) {
        return { text: "Measurement complete", color: "bg-green" };
    }
    return { text: "Ready", color: "bg-secondary" };
}

function createProxyResult(analysis) {
    const measurements = isObject(analysis.measurements) ? analysis.measurements : {};
    const samples = Array.isArray(measurements.application_rtt_samples_ms)
        ? measurements.application_rtt_samples_ms
        : [];
    const measurementSection = createSection(
        "Server measured",
        "Latency comparison",
        samples.length + " samples"
    );
    measurementSection.append(
        createDetailGrid([
            ["Client address", valueOr(analysis.client_address, UNAVAILABLE_LABEL), true],
            ["TCP handshake RTT", formatMilliseconds(measurements.tcp_handshake_rtt_ms), true],
            ["TLS handshake", formatMilliseconds(measurements.tls_handshake_ms), true],
            ["Browser RTT", formatMilliseconds(measurements.application_rtt_ms), true],
            ["RTT gap", formatSignedMilliseconds(measurements.rtt_gap_ms), true],
            ["Relative gap", formatPercentage(measurements.rtt_gap_percent), true],
        ]),
        createProxyChart(measurements)
    );

    const classification = valueOr(analysis.classification, "Unknown");
    const tone = proxyTone(classification);
    const confidence = valueOr(analysis.confidence, UNAVAILABLE_LABEL);
    const verdictSection = createSection("Heuristic", "Proxy signal", confidence + " confidence");
    const verdict = create(
        "article",
        "proxy-verdict proxy-verdict-" + String(classification).toLowerCase() + " p-3 mb-3"
    );
    const title = create("div", "d-flex flex-wrap align-items-center gap-2 mb-2");
    title.append(
        create("span", "badge bg-" + tone + "-lt text-" + tone, classification),
        create("strong", "", confidence + " confidence")
    );
    verdict.append(
        title,
        create("p", "mb-2", valueOr(analysis.reason, "No analysis was returned.")),
        create("p", "mb-0 text-secondary small", "Latency is an indicator, not proof of proxy use.")
    );
    verdictSection.append(verdict);

    if (samples.length > 0) {
        const sampleSection = createSection("Raw timing", "WebSocket samples", "Milliseconds");
        sampleSection.append(
            createValueNode(samples.map(function (sample) {
                return formatMilliseconds(sample);
            }))
        );
        return [measurementSection, verdictSection, sampleSection];
    }

    return [measurementSection, verdictSection];
}

function createProxyChart(measurements) {
    const values = [
        ["TCP handshake RTT", measurements.tcp_handshake_rtt_ms, "tcp"],
        ["TLS handshake", measurements.tls_handshake_ms, "tls"],
        ["Browser RTT", measurements.application_rtt_ms, "application"],
    ].filter(function (entry) {
        return hasNumericValue(entry[1]);
    });
    const chart = create("div", "proxy-chart mt-4");
    if (values.length === 0) {
        chart.append(create("span", "text-secondary", "No latency measurements"));
        return chart;
    }

    const maximum = Math.max(...values.map(function (entry) {
        return Number(entry[1]);
    }), 0.001);
    values.forEach(function (entry) {
        const row = create("div", "proxy-chart-row");
        const track = create("div", "proxy-chart-track");
        const fill = create("div", "proxy-chart-fill proxy-chart-fill-" + entry[2]);
        fill.style.width = Math.max(1, Number(entry[1]) / maximum * 100) + "%";
        track.append(fill);
        row.append(
            create("span", "text-secondary small", entry[0]),
            track,
            create("code", "font-monospace small text-end", formatMilliseconds(entry[1]))
        );
        chart.append(row);
    });
    return chart;
}

function runProxyProbe() {
    if (state.proxyRunning) {
        return;
    }

    resetProxyProbe();
    state.proxyProgress = 2;
    state.proxyRunning = true;
    renderProxy();

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(protocol + "//" + window.location.host + LATENCY_PATH);
    state.proxySocket = socket;
    state.proxyTimer = window.setTimeout(function () {
        failProxyProbe(socket, "Measurement timed out");
    }, 20_000);

    socket.addEventListener("message", function (event) {
        let message;
        try {
            message = JSON.parse(event.data);
        } catch (_) {
            failProxyProbe(socket, "Invalid probe response");
            return;
        }

        if (message.type === "probe") {
            const sequence = Number(message.sequence);
            const total = Number(message.total);
            if (!Number.isInteger(sequence) ||
                !Number.isInteger(total) ||
                sequence < 1 ||
                total < 1 ||
                sequence > total) {
                failProxyProbe(socket, "Invalid probe sequence");
                return;
            }

            socket.send(event.data);
            state.proxySamplesCompleted = sequence;
            state.proxySamplesTotal = total;
            state.proxyProgress = Math.min(90, sequence / total * 90);
            window.requestAnimationFrame(renderProxy);
            return;
        }

        if (message.type === "result" && isObject(message.analysis)) {
            clearProxyTimer();
            state.proxyAnalysis = message.analysis;
            state.proxyError = "";
            state.proxyProgress = 100;
            state.proxyRunning = false;
            renderProxy();
        }
    });
    socket.addEventListener("error", function () {
        failProxyProbe(socket, "Measurement unavailable");
    });
    socket.addEventListener("close", function () {
        clearProxyTimer();
        if (state.proxySocket === socket) {
            state.proxySocket = null;
        }
        if (state.proxyRunning) {
            failProxyProbe(socket, "Measurement disconnected");
        }
    });
}

function resetProxyProbe() {
    const socket = state.proxySocket;
    clearProxyTimer();
    state.proxySocket = null;
    state.proxyAnalysis = null;
    state.proxyError = "";
    state.proxyProgress = 0;
    state.proxyRunning = false;
    state.proxySamplesCompleted = 0;
    state.proxySamplesTotal = 0;
    socket?.close();
}

function clearProxyTimer() {
    window.clearTimeout(state.proxyTimer);
    state.proxyTimer = null;
}

function failProxyProbe(socket, message) {
    if (state.proxySocket !== socket || !state.proxyRunning) {
        return;
    }

    state.proxyRunning = false;
    state.proxyProgress = 0;
    state.proxyError = message;
    state.proxySocket = null;
    socket.close();
    renderProxy();
}

function proxyTone(classification) {
    switch (String(classification).toLowerCase()) {
        case "likely": return "red";
        case "possible": return "warning";
        case "unlikely": return "green";
        default: return "warning";
    }
}

function formatMilliseconds(value) {
    if (!hasNumericValue(value)) {
        return UNAVAILABLE_LABEL;
    }
    const numeric = Number(value);
    return numeric.toFixed(3) + " ms";
}

function formatSignedMilliseconds(value) {
    if (!hasNumericValue(value)) {
        return UNAVAILABLE_LABEL;
    }
    const numeric = Number(value);
    return (numeric > 0 ? "+" : "") + numeric.toFixed(3) + " ms";
}

function formatPercentage(value) {
    if (!hasNumericValue(value)) {
        return UNAVAILABLE_LABEL;
    }
    const numeric = Number(value);
    return numeric.toFixed(1) + "%";
}

function hasNumericValue(value) {
    return value !== null && value !== undefined && value !== "" && Number.isFinite(Number(value));
}

function renderPackets(packets) {
    const list = create("div", "list-group mb-3 protocol-list");

    packets.forEach(function (packet, index) {
        const details = create("details", "list-group-item p-0 protocol-item");
        const summary = create(
            "summary",
            "d-flex align-items-center gap-2 p-3 cursor-pointer protocol-summary"
        );
        summary.append(
            create("span", "badge bg-secondary-lt text-secondary", padIndex(index + 1)),
            create(
                "span",
                "fw-semibold text-break",
                summarizeTcpPacket(packet)
            )
        );

        const meta = create("span", "ms-auto text-secondary font-monospace small text-end");
        const endpoints =
            valueOr(packet.source, "?") +
            " to " +
            valueOr(packet.destination, "?");
        meta.textContent =
            valueOr(packet.direction, "unknown") + " / " +
            valueOr(packet.wire_length, 0) + " bytes / " +
            endpoints;
        summary.append(meta);
        details.append(summary);

        const payload = withoutKeys(packet, [
            "direction",
            "wire_length",
            "source",
            "destination",
            "timestamp_us",
        ]);
        if (packet.timestamp_us !== undefined) {
            payload.timestamp = formatPacketTime(packet.timestamp_us);
        }

        const body = create("div", "border-top bg-body-tertiary p-3 protocol-body");
        body.append(createValueNode(payload));
        details.append(body);
        list.append(details);
    });

    return list;
}

function summarizeTcpPacket(packet) {
    const tcp = isObject(packet.tcp) ? packet.tcp : {};
    const flags = isObject(tcp.flags) && Array.isArray(tcp.flags.values)
        ? tcp.flags.values
        : [];
    return flags.length > 0 ? flags.join(" + ") : "TCP packet";
}

function formatPacketTime(timestamp) {
    const numeric = Number(timestamp);
    if (!Number.isFinite(numeric)) {
        return String(timestamp);
    }

    try {
        return new Date(numeric / 1_000).toISOString();
    } catch (_) {
        return String(timestamp);
    }
}

function createValueNode(value) {
    if (value === null || value === undefined) {
        return create("span", "text-secondary font-monospace small", "null");
    }

    if (typeof value === "boolean") {
        return create(
            "span",
            value
                ? "badge bg-green-lt text-green"
                : "badge bg-red-lt text-red",
            String(value)
        );
    }

    if (typeof value === "number" || typeof value === "bigint") {
        return create("code", "font-monospace small text-break", String(value));
    }

    if (typeof value === "string") {
        if (value.length > 140) {
            return createLongValue(value);
        }
        return create("code", "font-monospace small text-break", value);
    }

    if (Array.isArray(value)) {
        return createArrayValue(value);
    }

    if (isObject(value)) {
        return createObjectValue(value);
    }

    return create("code", "font-monospace small text-break", String(value));
}

function createArrayValue(values) {
    if (values.length === 0) {
        return create("span", "text-secondary font-monospace small", "Empty");
    }

    if (values.every(isPrimitive)) {
        const tokens = create("div", "d-flex flex-wrap gap-2");
        values.forEach(function (value) {
            tokens.append(
                create(
                    "span",
                    "badge bg-blue-lt text-blue rounded-pill font-monospace text-wrap text-break protocol-token",
                    String(value)
                )
            );
        });
        return tokens;
    }

    if (values.every(isNamedValue)) {
        const rows = values.map(function (value, index) {
            const cells = [
                String(index + 1),
                value.id === undefined ? "-" : String(value.id),
                value.id === undefined ? "-" : formatHex(value.id),
                valueOr(value.name, "Other"),
            ];
            if (value.value !== undefined) {
                cells.push(createValueNode(value.value));
            }
            return {
                className: String(value.name).toUpperCase() === "GREASE"
                    ? "table-active"
                    : "",
                cells: cells,
            };
        });
        const hasValue = values.some(function (value) {
            return value.value !== undefined;
        });
        return createTable(
            hasValue
                ? ["#", "ID", "Hex", "Name", "Value"]
                : ["#", "ID", "Hex", "Name"],
            rows,
            []
        );
    }

    if (values.every(isHeaderValue)) {
        return renderHeaderTable(values);
    }

    const list = create("div", "vstack gap-3");
    values.forEach(function (value, index) {
        const item = create("div", "border rounded-2 p-3");
        item.append(
            create(
                "span",
                "text-secondary text-uppercase fw-bold small d-block mb-2",
                "Item " + (index + 1)
            ),
            createValueNode(value)
        );
        list.append(item);
    });
    return list;
}

function createObjectValue(value) {
    const entries = Object.entries(value);
    if (entries.length === 0) {
        return create("span", "text-secondary font-monospace small", "Empty");
    }

    const grid = create("dl", "list-group list-group-flush mb-0");
    entries.forEach(function (entry) {
        const row = create("div", "list-group-item px-0 py-2");
        row.append(
            create("dt", "text-secondary small fw-medium mb-1", formatKey(entry[0]))
        );
        const definition = create("dd", "mb-0 text-break");
        definition.append(createValueNode(entry[1]));
        row.append(definition);
        grid.append(row);
    });
    return grid;
}

function createLongValue(value) {
    const details = create("details", "mt-2");
    details.append(
        create(
            "summary",
            "text-secondary small fw-medium cursor-pointer",
            value.length.toLocaleString() + " characters"
        )
    );

    const row = create("div", "d-flex align-items-start gap-2 mt-2");
    row.append(
        create(
            "pre",
            "bg-body-tertiary border rounded-2 p-3 mb-0 flex-fill font-monospace small overflow-auto",
            value
        ),
        createCopyButton(value, "Copy full value")
    );
    details.append(row);
    return details;
}

function isPrimitive(value) {
    return value === null ||
        ["string", "number", "boolean", "bigint"].includes(typeof value);
}

function isNamedValue(value) {
    return isObject(value) &&
        Object.prototype.hasOwnProperty.call(value, "name") &&
        Object.prototype.hasOwnProperty.call(value, "id");
}

function isHeaderValue(value) {
    return isObject(value) &&
        Object.prototype.hasOwnProperty.call(value, "name") &&
        Object.prototype.hasOwnProperty.call(value, "value");
}

function createSection(eyebrow, title, meta) {
    const section = create("section", "mb-5 analysis-section");
    const heading = create(
        "div",
        "d-flex flex-wrap align-items-end justify-content-between gap-2 border-bottom pb-2 mb-3 section-heading"
    );
    const copy = create("div");
    copy.append(
        create("p", "page-pretitle mb-1", eyebrow),
        create("h2", "h3 mb-0", title)
    );
    heading.append(copy);

    if (meta) {
        heading.append(create("span", "text-secondary small", meta));
    }

    section.append(heading);
    return section;
}

function createDetailGrid(items) {
    const grid = create("dl", "row g-0 border rounded-2 overflow-hidden mb-4 detail-grid");

    items.forEach(function (item) {
        const row = create("div", "col-12 col-xl-6 p-3 border-bottom detail-item");
        row.append(create("dt", "text-secondary small fw-medium mb-1", item[0]));

        const definition = create("dd", "mb-0 text-break");
        if (item[2]) {
            definition.append(
                create("code", "font-monospace small text-break", String(item[1]))
            );
        } else {
            definition.append(createValueNode(item[1]));
        }

        row.append(definition);
        grid.append(row);
    });

    return grid;
}

function createTable(headers, rows, columnClasses) {
    const wrap = create("div", "table-responsive border rounded-2 mb-3 data-table-wrap");
    const table = create("table", "table table-vcenter table-hover mb-0 data-table");
    const head = document.createElement("thead");
    head.className = "data-table-head";
    const headRow = document.createElement("tr");

    headers.forEach(function (header) {
        const cell = create("th", "text-secondary text-uppercase small", header);
        cell.scope = "col";
        headRow.append(cell);
    });
    head.append(headRow);

    const body = document.createElement("tbody");
    rows.forEach(function (row) {
        const tableRow = document.createElement("tr");
        if (row.className) {
            tableRow.className = row.className;
        }

        row.cells.forEach(function (cell, index) {
            const tableCell = document.createElement("td");
            if (columnClasses[index]) {
                tableCell.className = columnClasses[index];
            }

            if (cell instanceof Node) {
                tableCell.append(cell);
            } else {
                tableCell.textContent = String(cell);
            }
            tableRow.append(tableCell);
        });
        body.append(tableRow);
    });

    table.append(head, body);
    wrap.append(table);
    return wrap;
}

function createCopyButton(value, label) {
    const button = create(
        "button",
        "btn btn-outline-secondary btn-sm p-2 flex-shrink-0"
    );
    button.type = "button";
    button.title = label;
    button.setAttribute("aria-label", label);

    const icon = document.createElement("i");
    icon.className = "icon";
    icon.dataset.lucide = "copy";
    icon.setAttribute("aria-hidden", "true");
    button.append(icon);

    button.addEventListener("click", function () {
        copyText(value, button);
    });

    return button;
}

async function copyText(value, button) {
    const text = String(value);

    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(text);
        } else {
            copyWithTextArea(text);
        }

        showToast("Copied to clipboard");
        markCopied(button);
    } catch (_) {
        try {
            copyWithTextArea(text);
            showToast("Copied to clipboard");
            markCopied(button);
        } catch (_) {
            showToast("Copy failed");
        }
    }
}

function copyWithTextArea(value) {
    const textArea = document.createElement("textarea");
    textArea.value = value;
    textArea.readOnly = true;
    textArea.style.position = "fixed";
    textArea.style.opacity = "0";
    document.body.append(textArea);
    textArea.select();

    const copied = document.execCommand("copy");
    textArea.remove();
    if (!copied) {
        throw new Error("Clipboard copy was rejected.");
    }
}

function markCopied(button) {
    if (!button) {
        return;
    }

    const label = button.getAttribute("aria-label");
    button.classList.remove("btn-outline-secondary");
    button.classList.add("btn-success");
    button.setAttribute("aria-label", "Copied");
    window.setTimeout(function () {
        button.classList.remove("btn-success");
        button.classList.add("btn-outline-secondary");
        button.setAttribute("aria-label", label);
    }, 1200);
}

function downloadJson() {
    if (!state.data) {
        return;
    }

    const date = new Date();
    const stamp = [
        date.getFullYear(),
        String(date.getMonth() + 1).padStart(2, "0"),
        String(date.getDate()).padStart(2, "0"),
        "-",
        String(date.getHours()).padStart(2, "0"),
        String(date.getMinutes()).padStart(2, "0"),
        String(date.getSeconds()).padStart(2, "0"),
    ].join("");

    const blob = new Blob([JSON.stringify(state.data, null, 2) + "\n"], {
        type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "pingly-analysis-" + stamp + ".json";
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast("Analysis downloaded");
}

function showToast(message) {
    window.clearTimeout(toastTimer);
    refs.toast.textContent = message;
    refs.toast.hidden = false;
    toastTimer = window.setTimeout(function () {
        refs.toast.hidden = true;
    }, 2200);
}

function createEmptyState(title, iconName, detail) {
    const root = create("div", "empty py-5");
    const iconWrap = create("div", "empty-icon");
    const icon = document.createElement("i");
    icon.className = "icon";
    icon.dataset.lucide = iconName;
    icon.setAttribute("aria-hidden", "true");
    iconWrap.append(icon);
    root.append(iconWrap, create("p", "empty-title", title));

    if (detail) {
        root.append(create("p", "empty-subtitle text-secondary", detail));
    }

    return root;
}

function create(tag, className, text) {
    const element = document.createElement(tag);
    if (className) {
        element.className = className;
    }
    if (text !== undefined) {
        element.textContent = String(text);
    }
    return element;
}

function setText(id, value) {
    const element = document.getElementById(id);
    if (element) {
        element.textContent = String(value);
    }
}

function valueOr(value, fallback) {
    return value === null || value === undefined || value === "" ? fallback : value;
}

function isObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function withoutKey(value, key) {
    return withoutKeys(value, [key]);
}

function withoutKeys(value, keys) {
    if (!isObject(value)) {
        return value;
    }

    const omitted = new Set(keys);
    const result = {};
    Object.entries(value).forEach(function (entry) {
        if (!omitted.has(entry[0])) {
            result[entry[0]] = entry[1];
        }
    });
    return result;
}

function formatKey(value) {
    const text = String(value).replaceAll("_", " ");
    return text.charAt(0).toUpperCase() + text.slice(1);
}

function formatHex(value) {
    let numeric;

    if (typeof value === "number") {
        if (!Number.isSafeInteger(value) || value < 0) {
            return "-";
        }
        numeric = BigInt(value);
    } else if (typeof value === "string" && /^\d+$/.test(value)) {
        numeric = BigInt(value);
    } else {
        return "-";
    }

    return "0x" + numeric.toString(16).padStart(4, "0");
}

function padIndex(value) {
    return String(value).padStart(2, "0");
}
