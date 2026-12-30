//! Request handlers for the protocol analysis endpoints.

mod ws;

#[cfg(target_os = "linux")]
use std::time::Instant;
use std::{net::SocketAddr, sync::LazyLock, time::Duration};

#[cfg(target_os = "linux")]
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::{
    body::Body,
    extract::{ConnectInfo, Query},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode, Uri},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{any, get},
    Extension, Router,
};
use axum_extra::response::ErasedJson;
#[cfg(target_os = "linux")]
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::tracker::info::{ConnectionTrack, Track, TrackInfo};
#[cfg(target_os = "linux")]
use crate::tcp::{ProxyAnalysis, TcpAnalysis, TcpCapture};
use crate::{error::Error, Result};

pub(super) const INDEX_PATH: &str = "/";
const ALL_PATH: &str = "/api/all";
const NAVIGATION_PATH: &str = "/api/priority/navigation";
const TLS_PATH: &str = "/api/tls";
const HTTP1_PATH: &str = "/api/http1";
const HTTP2_PATH: &str = "/api/http2";
const HTTP3_PATH: &str = "/api/http3";
const WEBSOCKET_PATH: &str = "/api/websocket";
pub(super) const WEBSOCKET_HTTP1_PREPARE_PATH: &str = "/api/websocket/http1";
pub(super) const WEBSOCKET_HTTP2_PREPARE_PATH: &str = "/api/websocket/http2";
const TCP_PATH: &str = "/api/tcp";
const LATENCY_PATH: &str = "/api/latency";

/// Returns whether a route exposes captured protocol analysis as an HTTP response.
pub(super) fn is_analysis_path(path: &str) -> bool {
    matches!(
        path,
        ALL_PATH | NAVIGATION_PATH | TLS_PATH | HTTP1_PATH | HTTP2_PATH | HTTP3_PATH | TCP_PATH
    )
}

#[derive(Deserialize)]
struct ConnectionOptions {
    connection: Option<ConnectionMode>,
}

#[derive(Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConnectionMode {
    Reuse,
}

/// Returns whether an analysis request explicitly asks for the connection timeline.
pub(super) fn reuses_analysis_connection(uri: &Uri) -> bool {
    Query::<ConnectionOptions>::try_from_uri(uri)
        .is_ok_and(|Query(options)| options.connection == Some(ConnectionMode::Reuse))
}

// Analysis endpoints do not inspect request bodies. Reject oversized payloads with the status
// defined by RFC 9110, Section 15.5.14:
// <https://www.rfc-editor.org/rfc/rfc9110.html#name-413-content-too-large>
pub(super) const MAX_REQUEST_BODY_SIZE: usize = 256 * 1024;
pub(super) const REQUEST_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(target_os = "linux")]
const LATENCY_PROBE_SAMPLES: u8 = 8;
#[cfg(target_os = "linux")]
const LATENCY_PROBE_INTERVAL: Duration = Duration::from_millis(25);
#[cfg(target_os = "linux")]
const LATENCY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

const UI_TEMPLATE: &str = include_str!("ui/index.html");
const UI_SCRIPT: &str = include_str!("ui/app.js");
const UI_SCRIPT_MARKER: &str = "<!-- PINGLY_SCRIPT -->";
const UI_ROUTES_MARKER: &str = "/* PINGLY_ROUTES */ []";
const ANY_METHOD: &str = "ANY";
const ALWAYS_AVAILABLE: &str = "Always";
const LINUX_CAPTURE_AVAILABLE: &str = "Linux + capture";

/// One endpoint shown in the Web UI route directory.
#[derive(Serialize)]
struct PublicRoute {
    /// HTTP method shown in the route directory.
    method: &'static str,

    /// Absolute path registered by the server.
    path: &'static str,

    /// Short description shown in the interface.
    purpose: &'static str,

    /// Runtime conditions required for the route.
    availability: &'static str,
}

const PUBLIC_ROUTES: &[PublicRoute] = &[
    PublicRoute {
        method: "GET",
        path: INDEX_PATH,
        purpose: "Protocol inspector",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: ANY_METHOD,
        path: ALL_PATH,
        purpose: "Complete analysis",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: "GET",
        path: NAVIGATION_PATH,
        purpose: "Navigation priority probe (plain text)",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: ANY_METHOD,
        path: TLS_PATH,
        purpose: "TLS analysis",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: ANY_METHOD,
        path: HTTP1_PATH,
        purpose: "HTTP/1 analysis",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: ANY_METHOD,
        path: HTTP2_PATH,
        purpose: "HTTP/2 analysis",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: ANY_METHOD,
        path: HTTP3_PATH,
        purpose: "HTTP/3 and QUIC analysis",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: "WS",
        path: WEBSOCKET_PATH,
        purpose: "WebSocket handshake and message inspector",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: "GET",
        path: WEBSOCKET_HTTP1_PREPARE_PATH,
        purpose: "Prepare an HTTP/1.1 WebSocket connection",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: "GET",
        path: WEBSOCKET_HTTP2_PREPARE_PATH,
        purpose: "Prepare an HTTP/2 WebSocket connection",
        availability: ALWAYS_AVAILABLE,
    },
    PublicRoute {
        method: ANY_METHOD,
        path: TCP_PATH,
        purpose: "TCP packet capture",
        availability: LINUX_CAPTURE_AVAILABLE,
    },
    PublicRoute {
        method: "WS",
        path: LATENCY_PATH,
        purpose: "Cross-layer latency probe",
        availability: LINUX_CAPTURE_AVAILABLE,
    },
];

static UI_DOCUMENT: LazyLock<Box<str>> = LazyLock::new(build_ui_document);

pub(super) fn limits_request_body<B>(request: &Request<B>) -> bool {
    request.method() != Method::CONNECT && is_analysis_path(request.uri().path())
}

// Compression can change the transfer bytes without changing the UI document, so the
// validator is weak across content codings. See RFC 9110, Section 8.8.3:
// <https://www.rfc-editor.org/rfc/rfc9110.html#name-entity-tag>
static UI_ETAG_TEXT: LazyLock<Box<str>> = LazyLock::new(|| {
    let digest = Sha256::digest(UI_DOCUMENT.as_bytes());
    format!("W/\"{}\"", hex::encode(digest)).into_boxed_str()
});

static UI_ETAG_VALUE: LazyLock<HeaderValue> = LazyLock::new(|| {
    HeaderValue::from_str(UI_ETAG_TEXT.as_ref())
        .unwrap_or_else(|_| HeaderValue::from_static("W/\"pingly-ui\""))
});

/// Builds the public routes and enables optional platform routes.
pub(crate) fn router(
    concurrent_limit: usize,
    #[cfg(target_os = "linux")] tcp_capture: Option<&TcpCapture>,
) -> Router {
    let analysis = Router::new()
        .route(ALL_PATH, any(track))
        .route(
            NAVIGATION_PATH,
            get(track).layer(middleware::map_response(navigation_report)),
        )
        .route(TLS_PATH, any(tls_track))
        .route(HTTP1_PATH, any(http1_track))
        .route(HTTP2_PATH, any(http2_track))
        .route(HTTP3_PATH, any(http3_track));

    #[cfg(target_os = "linux")]
    let analysis = if tcp_capture.is_some() {
        analysis.route(TCP_PATH, any(tcp_track))
    } else {
        analysis
    };

    let analysis = analysis.layer(middleware::from_fn(check_analysis_request));
    let router = Router::new()
        .route(INDEX_PATH, get(index))
        .route(
            WEBSOCKET_PATH,
            any(ws::analyze).layer(Extension(ws::Sessions::new(concurrent_limit))),
        )
        .route(WEBSOCKET_HTTP1_PREPARE_PATH, get(ws::prepare_http1))
        .route(WEBSOCKET_HTTP2_PREPARE_PATH, get(ws::prepare_http2))
        .merge(analysis);

    #[cfg(target_os = "linux")]
    let router = if let Some(capture) = tcp_capture {
        router
            .route(LATENCY_PATH, any(latency_probe))
            .layer(Extension(capture.clone()))
    } else {
        router
    };

    router
}

// Firefox opens application/json in a privileged viewer that the opener cannot read.
// Keep the same report bytes and serve this navigation as a non-executable document.
async fn navigation_report(mut response: Response) -> Response {
    if response.status().is_success() {
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

async fn check_analysis_request(request: Request<Body>, next: Next) -> Response {
    // A successful CONNECT would open a tunnel instead of returning an analysis report.
    // https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6
    if request.method() == Method::CONNECT {
        let allow = if request.uri().path() == NAVIGATION_PATH {
            "GET, HEAD"
        } else {
            "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH, TRACE"
        };
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, allow)]).into_response();
    }

    let (parts, body) = request.into_parts();

    if request_body_length_exceeds(&parts.headers) {
        return request_body_too_large();
    }

    match tokio::time::timeout(REQUEST_BODY_READ_TIMEOUT, body_within_limit(body)).await {
        Ok(Ok(true)) => next.run(Request::from_parts(parts, Body::empty())).await,
        Ok(Ok(false)) => request_body_too_large(),
        Ok(Err(error)) => {
            tracing::debug!(%error, "failed to read request body");
            request_body_read_failed()
        }
        Err(_) => request_body_timed_out(),
    }
}

pub(super) fn request_body_length_exceeds(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > MAX_REQUEST_BODY_SIZE as u64)
}

async fn body_within_limit(mut body: Body) -> std::result::Result<bool, axum::Error> {
    let mut received = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let Some(total) = received.checked_add(data.len()) else {
            return Ok(false);
        };
        if total > MAX_REQUEST_BODY_SIZE {
            return Ok(false);
        }
        received = total;
    }

    Ok(true)
}

pub(super) fn request_body_too_large() -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        "Request body exceeds the 256 KiB limit",
    )
        .into_response()
}

pub(super) fn request_body_read_failed() -> Response {
    (StatusCode::BAD_REQUEST, "Failed to read request body").into_response()
}

pub(super) fn request_body_timed_out() -> Response {
    // RFC 9110, Section 15.5.9 defines 408 for an incomplete request:
    // <https://www.rfc-editor.org/rfc/rfc9110.html#name-408-request-timeout>
    (
        StatusCode::REQUEST_TIMEOUT,
        "Request body was not received in time",
    )
        .into_response()
}

fn build_ui_document() -> Box<str> {
    let routes = serde_json::to_string(PUBLIC_ROUTES).unwrap_or_else(|_| "[]".to_owned());
    let Some((script_head, script_tail)) = UI_SCRIPT.split_once(UI_ROUTES_MARKER) else {
        return UI_TEMPLATE.into();
    };

    let mut script = String::with_capacity(UI_SCRIPT.len() + routes.len());
    script.push_str(script_head);
    script.push_str(&routes);
    script.push_str(script_tail);

    let Some((body, tail)) = UI_TEMPLATE.split_once(UI_SCRIPT_MARKER) else {
        return UI_TEMPLATE.into();
    };

    let mut document = String::with_capacity(UI_TEMPLATE.len() + script.len() + 17);
    document.push_str(body);
    document.push_str("<script>");
    document.push_str(&script);
    document.push_str("</script>");
    document.push_str(tail);
    document.into_boxed_str()
}

fn matches_ui_etag(headers: &HeaderMap) -> bool {
    for value in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(value) = value.to_str() else {
            continue;
        };

        // GET and HEAD use weak comparison for If-None-Match validators. See RFC 9110,
        // Section 13.1.2:
        // <https://www.rfc-editor.org/rfc/rfc9110.html#name-if-none-match>
        if value.split(',').any(|candidate| {
            let candidate = candidate.trim();
            let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
            let current = UI_ETAG_TEXT
                .strip_prefix("W/")
                .unwrap_or(UI_ETAG_TEXT.as_ref());

            candidate == "*" || candidate == current
        }) {
            return true;
        }
    }

    false
}

/// Serves the protocol analysis interface as a single cache-revalidated document.
pub(crate) async fn index(request_headers: HeaderMap) -> Response {
    let mut response = if matches_ui_etag(&request_headers) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let document: &'static str = UI_DOCUMENT.as_ref();
        Html(document).into_response()
    };

    let response_headers = response.headers_mut();
    response_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, no-cache"),
    );
    response_headers.insert(header::ETAG, UI_ETAG_VALUE.clone());
    response_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response_headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );

    response
}

/// Axum adds the empty body's length after the handler returns. A 304 could only
/// advertise the corresponding 200 response's length, which depends on compression.
/// https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6
pub(super) fn finalize_response(mut response: Response) -> Response {
    if response.status() == StatusCode::NOT_MODIFIED {
        response.headers_mut().remove(header::CONTENT_LENGTH);
    }
    response
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        tracing::warn!(%self, "server track error");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    }
}

fn spawn_blocking_analysis<F, R>(analysis: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let span = tracing::Span::current();

    // Blocking tasks do not automatically inherit the request's current tracing span.
    tokio::task::spawn_blocking(move || span.in_scope(analysis))
}

#[inline]
pub(crate) async fn track(
    Extension(ConnectInfo(addr)): Extension<ConnectInfo<SocketAddr>>,
    Extension(mut track): Extension<ConnectionTrack>,
    #[cfg(target_os = "linux")] tcp_capture: Option<Extension<TcpCapture>>,
    req: Request<Body>,
) -> Result<ErasedJson> {
    track.wait_for_http3_settings(addr).await;
    #[cfg(target_os = "linux")]
    let tcp_packets = if let Some(Extension(capture)) = tcp_capture {
        capture.connection_packets(addr)
    } else {
        Vec::new()
    };

    #[cfg(target_os = "linux")]
    {
        spawn_blocking_analysis(move || {
            ErasedJson::pretty(TrackInfo::new_with_tcp(
                Track::All,
                addr,
                req,
                track,
                tcp_packets,
            ))
        })
        .await
        .map_err(Error::from)
    }

    #[cfg(not(target_os = "linux"))]
    {
        spawn_blocking_analysis(move || {
            ErasedJson::pretty(TrackInfo::new(Track::All, addr, req, track))
        })
        .await
        .map_err(Error::from)
    }
}

#[inline]
pub(crate) async fn tls_track(
    Extension(ConnectInfo(addr)): Extension<ConnectInfo<SocketAddr>>,
    Extension(track): Extension<ConnectionTrack>,
    req: Request<Body>,
) -> Result<ErasedJson> {
    spawn_blocking_analysis(move || {
        ErasedJson::pretty(TrackInfo::new(Track::Tls, addr, req, track))
    })
    .await
    .map_err(Error::from)
}

#[inline]
pub(crate) async fn http1_track(
    Extension(ConnectInfo(addr)): Extension<ConnectInfo<SocketAddr>>,
    Extension(track): Extension<ConnectionTrack>,
    req: Request<Body>,
) -> Result<ErasedJson> {
    spawn_blocking_analysis(move || {
        ErasedJson::pretty(TrackInfo::new(Track::HTTP1, addr, req, track))
    })
    .await
    .map_err(Error::from)
}

#[inline]
pub(crate) async fn http2_track(
    Extension(ConnectInfo(addr)): Extension<ConnectInfo<SocketAddr>>,
    Extension(track): Extension<ConnectionTrack>,
    req: Request<Body>,
) -> Result<ErasedJson> {
    spawn_blocking_analysis(move || {
        ErasedJson::pretty(TrackInfo::new(Track::HTTP2, addr, req, track))
    })
    .await
    .map_err(Error::from)
}

#[inline]
pub(crate) async fn http3_track(
    Extension(ConnectInfo(addr)): Extension<ConnectInfo<SocketAddr>>,
    Extension(mut track): Extension<ConnectionTrack>,
    req: Request<Body>,
) -> Result<ErasedJson> {
    track.wait_for_http3_settings(addr).await;
    spawn_blocking_analysis(move || {
        ErasedJson::pretty(TrackInfo::new(Track::HTTP3, addr, req, track))
    })
    .await
    .map_err(Error::from)
}

#[inline]
#[cfg(target_os = "linux")]
pub(crate) async fn tcp_track(
    Extension(ConnectInfo(addr)): Extension<ConnectInfo<SocketAddr>>,
    Extension(capture): Extension<TcpCapture>,
) -> Result<ErasedJson> {
    let analysis = TcpAnalysis::from_packets(capture.connection_packets(addr));
    Ok(ErasedJson::pretty(analysis))
}

#[inline]
#[cfg(target_os = "linux")]
pub(crate) async fn latency_probe(
    ws: WebSocketUpgrade,
    Extension(ConnectInfo(addr)): Extension<ConnectInfo<SocketAddr>>,
    Extension(track): Extension<ConnectionTrack>,
    Extension(capture): Extension<TcpCapture>,
) -> Response {
    let tls_handshake_duration = track.tls_handshake_duration();
    ws.max_message_size(1_024)
        .max_frame_size(1_024)
        .on_upgrade(move |socket| async move {
            run_latency_probe(socket, addr, capture, tls_handshake_duration).await;
        })
}

#[cfg(target_os = "linux")]
async fn run_latency_probe(
    mut socket: WebSocket,
    addr: SocketAddr,
    capture: TcpCapture,
    tls_handshake_duration: Option<Duration>,
) {
    let mut samples = Vec::with_capacity(usize::from(LATENCY_PROBE_SAMPLES));

    for sequence in 1..=LATENCY_PROBE_SAMPLES {
        let message = LatencySocketMessage::Probe {
            sequence,
            total: LATENCY_PROBE_SAMPLES,
        };
        let Ok(payload) = serde_json::to_string(&message) else {
            tracing::debug!(%addr, "failed to serialize latency probe message");
            return;
        };

        let started = Instant::now();
        if socket
            .send(Message::Text(payload.clone().into()))
            .await
            .is_err()
        {
            tracing::debug!(%addr, "latency probe WebSocket closed while sending");
            return;
        }
        if !wait_for_probe_echo(&mut socket, &payload).await {
            tracing::debug!(%addr, sequence, "latency probe echo timed out or disconnected");
            return;
        }
        samples.push(started.elapsed());

        if sequence < LATENCY_PROBE_SAMPLES {
            tokio::time::sleep(LATENCY_PROBE_INTERVAL).await;
        }
    }

    let packets = capture.connection_packets(addr);
    let analysis = ProxyAnalysis::from_connection(addr, &packets, tls_handshake_duration, samples);
    let message = LatencySocketMessage::Result {
        analysis: &analysis,
    };
    let Ok(payload) = serde_json::to_string(&message) else {
        tracing::debug!(%addr, "failed to serialize latency analysis");
        return;
    };

    if socket.send(Message::Text(payload.into())).await.is_err() {
        tracing::debug!(%addr, "latency probe WebSocket closed before result delivery");
        return;
    }
    let _ = socket.send(Message::Close(None)).await;
}

#[cfg(target_os = "linux")]
async fn wait_for_probe_echo(socket: &mut WebSocket, expected: &str) -> bool {
    let receive = async {
        while let Some(message) = socket.next().await {
            match message {
                Ok(Message::Text(payload)) if payload.as_str() == expected => return true,
                Ok(Message::Close(_)) | Err(_) => return false,
                _ => {}
            }
        }
        false
    };

    tokio::time::timeout(LATENCY_PROBE_TIMEOUT, receive)
        .await
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum LatencySocketMessage<'a> {
    Probe { sequence: u8, total: u8 },
    Result { analysis: &'a ProxyAnalysis },
}
