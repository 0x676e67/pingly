//! Response models assembled from connection captures after a request reaches its endpoint.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::{
    body::Body,
    http::{header::USER_AGENT, uri::Scheme, HeaderValue, Method, Request},
};
use pingly::{
    h1::{Http1Head, Http1HeadBuffer, RequestHead},
    h2::{
        frame::{HeadersFlagName, HeadersFrame, StreamDependency},
        AkamaiFingerprint, Frame, Http2Fingerprint,
    },
    h3::{Frame as Http3Frame, Http3Fingerprint},
    tls::{ClientHelloHandshakeBuffer, ClientHelloParseError, TlsVersion},
};
use serde::{
    ser::{SerializeSeq, SerializeStruct},
    Serialize, Serializer,
};
use tokio_rustls::rustls::ProtocolVersion;

use super::inspector::{
    ClientHello, ClientHelloBuffer, Http2Capture, Http2CaptureStatus, Http2FrameDirection,
    Http2FrameEvent,
};
use crate::server::quic::inspect::{
    serialize_quic_varint, HeadersCapture, Http3Capture, Http3EventCapture, Http3EventData,
    Http3EventDirection, Http3StreamEvent, Http3StreamKind, SettingsCapture,
};
#[cfg(target_os = "linux")]
use crate::tcp::{CapturedPacket, TcpAnalysis};

const HTTP2_FRAME_HEADER_LENGTH: u64 = 9;

/// TLS handshake tracking information, which includes the client hello payload.
#[derive(Serialize)]
pub struct TlsTrackInfo {
    /// The unhashed JA3 string built from the ClientHello.
    ja3: Box<str>,

    /// The lowercase MD5 digest of the JA3 string.
    ja3_hash: Box<str>,

    /// The JA4 fingerprint derived from the ClientHello.
    #[serde(rename = "ja4")]
    ja4_fingerprint: Box<str>,

    /// The unhashed JA4_r representation used to inspect its input values.
    #[serde(rename = "ja4_r")]
    ja4_raw: Box<str>,

    /// Parsed ClientHello fields flattened into the TLS response object.
    #[serde(flatten)]
    client_hello: ClientHello,
}

/// TLS and opening-handshake fields collected for a WebSocket connection.
#[derive(Serialize)]
pub(in crate::server) struct WebSocketTrackInfo {
    /// ClientHello analysis for the upgraded connection.
    pub(in crate::server) tls: Option<TlsTrackInfo>,

    /// Request fields that opened the WebSocket connection.
    pub(in crate::server) headers: Option<WebSocketHeaders>,
}

/// Ordered WebSocket opening-handshake fields from HTTP/1 or HTTP/2.
pub(in crate::server) enum WebSocketHeaders {
    /// HTTP/1.1 Upgrade request fields.
    Http1(Http1TrackInfo),

    /// HTTP/2 Extended CONNECT fields retained in the captured frame list.
    Http2 {
        /// Shared HTTP/2 frame-event capture.
        capture: Http2Capture,

        /// Index of the Extended CONNECT HEADERS frame.
        event_index: usize,
    },
}

/// HTTP/1.x request header tracking information.
pub struct Http1TrackInfo {
    /// Request parsed from its raw capture during response analysis.
    request: RequestHead,
}

/// HTTP/2 tracking information, including fingerprints and a per-stream timeline.
pub struct Http2TrackInfo {
    /// A capture can end before the first request supplies fingerprint input.
    fingerprints: Option<(AkamaiFingerprint, Http2Fingerprint)>,

    /// Shared bidirectional frame capture used by all serialized HTTP/2 views.
    capture: Http2Capture,

    /// Number of events visible when response analysis began.
    event_count: usize,

    /// First missing data in each direction at the time of the snapshot.
    capture_status: Option<Http2CaptureStatus>,

    /// The request being analyzed, also when showing the full connection.
    current_stream_id: Option<u32>,

    /// Request stream selected for an ordinary API response; `None` exposes the full connection.
    stream_id: Option<u32>,
}

/// Delayed summary of one HTTP/2 request or push stream.
#[derive(Serialize)]
struct Http2StreamInfo {
    /// Stream identifier scoped to this connection.
    stream_id: u32,

    /// Request method decoded from the opening client HEADERS frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<Box<str>>,

    /// Request target decoded from the opening client HEADERS frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<Box<str>>,

    /// Priority signals associated with this stream.
    #[serde(skip_serializing_if = "Http2PriorityInfo::is_empty")]
    priority: Http2PriorityInfo,

    /// Positions of this stream's frames in the connection-level `events` array.
    event_indices: Vec<usize>,

    /// Client-to-server bytes carried directly on this stream, including frame headers.
    client_wire_bytes: u64,

    /// Server-to-client bytes carried directly on this stream, including frame headers.
    server_wire_bytes: u64,

    /// Whether an endpoint reset the stream.
    reset: bool,

    /// Whether the client sent END_STREAM or the stream was reset.
    client_ended: bool,

    /// Whether the server sent END_STREAM or the stream was reset.
    server_ended: bool,
}

impl Http2StreamInfo {
    fn new(stream_id: u32) -> Self {
        Self {
            stream_id,
            method: None,
            path: None,
            priority: Http2PriorityInfo::default(),
            event_indices: Vec::new(),
            client_wire_bytes: 0,
            server_wire_bytes: 0,
            reset: false,
            client_ended: false,
            server_ended: false,
        }
    }
}

/// Priority signals observed for one HTTP/2 stream.
#[derive(Default, Serialize)]
struct Http2PriorityInfo {
    /// Initial RFC 9218 Priority request field.
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Box<str>>,

    /// Latest deprecated RFC 7540 dependency signal.
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy: Option<Http2LegacyPriority>,

    /// RFC 9218 reprioritization signals in arrival order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    updates: Vec<Http2PriorityUpdate>,
}

impl Http2PriorityInfo {
    fn is_empty(&self) -> bool {
        self.header.is_none() && self.legacy.is_none() && self.updates.is_empty()
    }
}

/// Deprecated HTTP/2 dependency fields copied into a stream summary.
#[derive(Serialize)]
struct Http2LegacyPriority {
    /// Effective stream weight in the inclusive range 1 through 256.
    weight: u16,

    /// Parent stream in the dependency tree.
    depends_on: u32,

    /// Whether the dependency was marked exclusive.
    exclusive: u8,
}

impl From<&StreamDependency> for Http2LegacyPriority {
    fn from(priority: &StreamDependency) -> Self {
        Self {
            weight: priority.weight,
            depends_on: priority.depends_on,
            exclusive: priority.exclusive,
        }
    }
}

/// One RFC 9218 priority update associated with a target stream.
#[derive(Serialize)]
struct Http2PriorityUpdate {
    /// Time since HTTP/2 inspection began.
    elapsed_us: u64,

    /// Complete replacement Priority Field Value.
    value: Box<str>,
}

/// HTTP/3 analysis for the current request. `connection=reuse` includes the connection history.
pub struct Http3TrackInfo {
    /// Fingerprint derived from client SETTINGS and the opening request HEADERS.
    fingerprint: Http3Fingerprint,

    /// Client SETTINGS frame captured from the HTTP/3 control stream.
    settings: SettingsCapture,

    /// First HEADERS frame captured from this request stream.
    headers: HeadersCapture,

    /// Shared HTTP/3 event storage for this QUIC connection.
    events: Http3EventCapture,

    /// Initialized event slots visible when response analysis began.
    event_snapshot: Box<[usize]>,

    /// Connection limits omitted data from this timeline. Payload counts are lower bounds.
    capture_truncated: bool,
}

#[derive(Serialize)]
struct Http3StreamId(#[serde(serialize_with = "serialize_quic_varint")] u64);

/// Delayed summary of one HTTP/3 request stream.
#[derive(Serialize)]
struct Http3StreamInfo {
    /// QUIC request-stream identifier scoped to this connection.
    stream_id: Http3StreamId,

    /// Request method decoded from the opening client HEADERS frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<Box<str>>,

    /// Request target decoded from the opening client HEADERS frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<Box<str>>,

    /// RFC 9218 priority signals associated with this stream.
    #[serde(skip_serializing_if = "Http3PriorityInfo::is_empty")]
    priority: Http3PriorityInfo,

    /// Positions of this stream's frames and state changes in the connection `events` array.
    event_indices: Vec<usize>,

    /// Client frame payload bytes carried directly on this request stream.
    client_payload_bytes: u64,

    /// Server frame payload bytes carried directly on this request stream.
    server_payload_bytes: u64,

    /// Whether either direction was reset.
    reset: bool,

    /// Whether a read reported an upload FIN or reset.
    client_ended: bool,

    /// Whether the server response direction ended with FIN, reset, or STOP_SENDING.
    server_ended: bool,
}

impl Http3StreamInfo {
    fn new(stream_id: u64) -> Self {
        Self {
            stream_id: Http3StreamId(stream_id),
            method: None,
            path: None,
            priority: Http3PriorityInfo::default(),
            event_indices: Vec::new(),
            client_payload_bytes: 0,
            server_payload_bytes: 0,
            reset: false,
            client_ended: false,
            server_ended: false,
        }
    }
}

/// Priority header and subsequent updates associated with an HTTP/3 request stream.
#[derive(Default, Serialize)]
struct Http3PriorityInfo {
    /// Initial Priority request field.
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Box<str>>,

    /// PRIORITY_UPDATE values received on the client control stream.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    updates: Vec<Http3PriorityUpdate>,
}

impl Http3PriorityInfo {
    fn is_empty(&self) -> bool {
        self.header.is_none() && self.updates.is_empty()
    }
}

/// One control-stream priority update associated with a request stream.
#[derive(Serialize)]
struct Http3PriorityUpdate {
    /// Time since HTTP/3 inspection began.
    elapsed_us: u64,

    /// Complete replacement Priority Field Value.
    value: Box<str>,
}

#[derive(Clone)]
enum ClientHelloCapture {
    /// ClientHello retained with its TLS record framing on a TCP connection.
    Records(Arc<ClientHelloBuffer>),

    /// ClientHello retained directly from QUIC CRYPTO handshake bytes.
    Handshake(Arc<OnceLock<ClientHelloHandshakeBuffer>>),
}

impl ClientHelloCapture {
    fn parse(self) -> Option<Result<ClientHello, ClientHelloParseError>> {
        match self {
            Self::Records(buffer) => Some(buffer.parse()),
            Self::Handshake(capture) => capture.get().map(ClientHelloHandshakeBuffer::parse),
        }
    }
}

#[derive(Clone)]
struct Http3RequestCapture {
    /// Shared settings, events, and capture clock for one HTTP/3 connection.
    capture: Http3Capture,

    /// HEADERS belonging to the current HTTP/3 request stream.
    headers: HeadersCapture,
}

#[derive(Clone)]
struct Http2RequestCapture {
    /// Frame events shared by every request on this HTTP/2 connection.
    capture: Http2Capture,

    /// Stream selected for this request; connection-level metadata leaves it unset.
    stream_id: Option<u32>,
}

/// Borrowed HTTP/2 request pseudo-fields used to associate wire frames with Hyper requests.
///
/// Regular requests follow
/// [RFC 9113, Section 8.3.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1),
/// while CONNECT requests use the reduced set from
/// [Section 8.5](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.5).
struct Http2RequestPseudoHeaders<'a> {
    /// Required request method.
    method: &'a [u8],

    /// Target URI scheme, omitted by ordinary CONNECT.
    scheme: Option<&'a [u8]>,

    /// Target authority when supplied by the client.
    authority: Option<&'a [u8]>,

    /// Path and query, omitted by ordinary CONNECT.
    path: Option<&'a [u8]>,

    /// Extended CONNECT protocol, such as `websocket`.
    protocol: Option<&'a [u8]>,
}

impl<'a> Http2RequestPseudoHeaders<'a> {
    fn matches(&self, other: &Self) -> bool {
        // h2 validates the scheme but cannot put it in http::Uri without an authority.
        // Preserve its original spelling in the captured frame.
        let scheme_matches = match (self.scheme, other.scheme) {
            (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
            (Some(wire), None) if self.authority.is_none() => Scheme::try_from(wire).is_ok(),
            (None, None) => self.method == b"CONNECT" && self.protocol.is_none(),
            _ => false,
        };
        scheme_matches
            && self.method == other.method
            && self.authority == other.authority
            && self.path == other.path
            && self.protocol == other.protocol
    }

    fn from_frame(headers: &'a HeadersFrame) -> Option<Self> {
        // A rejected field section must not match a retry with the same first
        // values. RFC 9113 §8.3 permits each request pseudo-field only once.
        let mut method = None;
        let mut scheme = None;
        let mut authority = None;
        let mut path = None;
        let mut protocol = None;
        for field in &headers.headers {
            let slot = match field.name.as_ref() {
                b":method" => &mut method,
                b":scheme" => &mut scheme,
                b":authority" => &mut authority,
                b":path" => &mut path,
                b":protocol" => &mut protocol,
                name if name.starts_with(b":") => return None,
                _ => break,
            };
            if slot.replace(field.value.as_ref()).is_some() {
                return None;
            }
        }
        Some(Self {
            method: method?,
            scheme,
            authority,
            path,
            protocol,
        })
    }

    fn from_request<B>(request: &'a Request<B>) -> Self {
        let uri = request.uri();

        Self {
            method: request.method().as_str().as_bytes(),
            scheme: uri.scheme_str().map(str::as_bytes),
            authority: uri
                .authority()
                .map(|authority| authority.as_str().as_bytes()),
            path: uri.path_and_query().map(|path| path.as_str().as_bytes()),
            protocol: request
                .extensions()
                .get::<hyper::ext::Protocol>()
                .map(AsRef::<[u8]>::as_ref),
        }
    }
}

/// Collects TLS, HTTP/1, HTTP/2, and HTTP/3 handshake info for tracking.
#[derive(Clone, Default)]
pub struct ConnectionTrack {
    /// The TLS protocol version that was negotiated for this connection, if any.
    tls_version_negotiated: Option<ProtocolVersion>,

    /// Wall-clock time spent completing the TLS handshake after TCP accept.
    tls_handshake_duration: Option<Duration>,

    /// Raw TLS records retained until the ClientHello can be analyzed.
    client_hello: Option<ClientHelloCapture>,

    /// Raw HTTP/1 head claimed when Hyper dispatched this request.
    http1_capture: Option<Arc<Http1HeadBuffer>>,

    /// Bidirectional HTTP/2 events and the stream selected for this request.
    http2_capture: Option<Http2RequestCapture>,

    /// HTTP/3 connection events and current request HEADERS capture.
    http3_capture: Option<Http3RequestCapture>,
}

/// Tracking details collected for a single connection.
///
/// Includes the TLS, HTTP/1, HTTP/2, and HTTP/3 analysis selected for the response.
#[derive(Serialize)]
pub struct TrackInfo {
    /// Project information included in every analysis response.
    donate: &'static str,

    /// Remote peer address associated with the request.
    address: SocketAddr,

    /// HTTP version used by the request.
    http_version: String,

    /// HTTP request method.
    #[serde(serialize_with = "serialize_method")]
    method: Method,

    /// UTF-8 summary of User-Agent. The captured field retains its original bytes.
    #[serde(serialize_with = "serialize_user_agent")]
    user_agent: Option<HeaderValue>,

    /// TLS analysis requested for this response, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    tls: Option<TlsTrackInfo>,

    /// HTTP/1 header analysis requested for this response, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    http1: Option<Http1TrackInfo>,

    /// HTTP/2 frame analysis requested for this response, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    http2: Option<Http2TrackInfo>,

    /// HTTP/3 and QUIC analysis requested for this response, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    http3: Option<Http3TrackInfo>,

    /// Captured TCP packets and passive fingerprint for Linux `/api/all` responses.
    #[cfg(target_os = "linux")]
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp: Option<TcpAnalysis>,
}

/// Protocol analysis selected by an API endpoint.
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Track {
    /// Include every available protocol layer.
    All,

    /// Include TLS ClientHello analysis.
    Tls,

    /// Include ordered HTTP/1 fields.
    HTTP1,

    /// Include HTTP/2 frames and the Akamai fingerprint.
    HTTP2,

    /// Include HTTP/3 frames, fingerprint, and QUIC data.
    HTTP3,
}

impl Track {
    const fn includes_tls(self) -> bool {
        matches!(self, Track::All | Track::Tls)
    }

    const fn includes_http1(self) -> bool {
        matches!(self, Track::All | Track::HTTP1)
    }

    const fn includes_http2(self) -> bool {
        matches!(self, Track::All | Track::HTTP2)
    }

    const fn includes_http3(self) -> bool {
        matches!(self, Track::All | Track::HTTP3)
    }
}

struct ProtocolTrackInfo {
    /// Parsed TLS analysis, when requested and available.
    tls: Option<TlsTrackInfo>,

    /// Parsed HTTP/1 analysis, when requested and available.
    http1: Option<Http1TrackInfo>,

    /// HTTP/2 analysis, when requested and available.
    http2: Option<Http2TrackInfo>,

    /// HTTP/3 analysis, when requested and available.
    http3: Option<Http3TrackInfo>,
}

impl TlsTrackInfo {
    /// Computes TLS fingerprints from a parsed ClientHello.
    pub fn new(client_hello: ClientHello) -> TlsTrackInfo {
        let ja3 = client_hello.ja3();
        let ja4 = client_hello.ja4();

        TlsTrackInfo {
            ja3: ja3.raw,
            ja3_hash: ja3.hash,
            ja4_fingerprint: ja4.fingerprint,
            ja4_raw: ja4.raw,
            client_hello,
        }
    }

    /// Records the TLS version negotiated during the handshake.
    pub fn set_tls_version_negotiated(&mut self, version: Option<ProtocolVersion>) {
        self.client_hello
            .set_tls_version_negotiated(version.map(u16::from).map(TlsVersion::from));
    }
}

impl Http1TrackInfo {
    /// Wraps a parsed HTTP/1 request for response serialization.
    pub fn new(request: RequestHead) -> Http1TrackInfo {
        Http1TrackInfo { request }
    }
}

impl Serialize for Http1TrackInfo {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.request.headers.serialize(serializer)
    }
}

impl WebSocketHeaders {
    fn from_http2(capture: Http2Capture, stream_id: u32) -> Option<Self> {
        let event_index =
            capture
                .iter()
                .find_map(|(index, event)| match (&event.direction, &event.frame) {
                    (Http2FrameDirection::ClientToServer, Frame::Headers(headers))
                        if headers.stream_id == stream_id
                            && headers.is_extended_connect(b"websocket") =>
                    {
                        Some(index)
                    }
                    _ => None,
                })?;

        Some(Self::Http2 {
            capture,
            event_index,
        })
    }
}

impl Serialize for WebSocketHeaders {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Http1(info) => info.serialize(serializer),
            Self::Http2 {
                capture,
                event_index,
            } => match capture.get(*event_index).map(|event| &event.frame) {
                Some(Frame::Headers(frame)) => frame.headers.serialize(serializer),
                _ => Err(serde::ser::Error::custom(
                    "HTTP/2 WebSocket HEADERS frame is no longer available",
                )),
            },
        }
    }
}

impl Http2TrackInfo {
    /// A truncated connection history is useful even if no request HEADERS fit.
    fn new(request: Http2RequestCapture, include_connection_history: bool) -> Option<Self> {
        let Http2RequestCapture {
            capture,
            stream_id: current_stream_id,
        } = request;
        let stream_id = if include_connection_history {
            None
        } else {
            let Some(id) = current_stream_id else {
                tracing::debug!("HTTP/2 request could not be matched to its opening HEADERS frame");
                return None;
            };
            Some(id)
        };
        let event_count = capture.count();
        let capture_status = capture.status();
        let akamai =
            AkamaiFingerprint::from_frames(initial_client_frames(&capture, event_count, stream_id));
        let fingerprint =
            Http2Fingerprint::from_frames(client_frames(&capture, event_count, stream_id));
        let fingerprints = akamai.zip(fingerprint);
        if fingerprints.is_none() && (!include_connection_history || capture_status.is_none()) {
            return None;
        }

        Some(Self {
            fingerprints,
            capture,
            event_count,
            capture_status,
            current_stream_id,
            stream_id,
        })
    }
}

impl Serialize for Http2TrackInfo {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let streams = summarize_http2_streams(&self.capture, self.event_count, self.stream_id);
        let fields = 5
            + usize::from(self.capture_status.is_some())
            + 4 * usize::from(self.fingerprints.is_some());
        let mut state = serializer.serialize_struct("Http2TrackInfo", fields)?;
        state.serialize_field("current_stream_id", &self.current_stream_id)?;
        state.serialize_field("capture_truncated", &self.capture_status.is_some())?;
        if let Some(status) = &self.capture_status {
            state.serialize_field("capture", status)?;
        }
        if let Some((akamai, fingerprint)) = &self.fingerprints {
            state.serialize_field("akamai_fingerprint", &akamai.fingerprint)?;
            state.serialize_field("akamai_fingerprint_hash", &akamai.hash)?;
            state.serialize_field("h2_text", &fingerprint.h2_text)?;
            state.serialize_field("h2_text_hash", &fingerprint.h2_text_hash)?;
        }
        state.serialize_field(
            "sent_frames",
            &ClientFrameSequence {
                capture: &self.capture,
                event_count: self.event_count,
                stream_id: self.stream_id,
            },
        )?;
        state.serialize_field(
            "events",
            &Http2EventSequence {
                capture: &self.capture,
                event_count: self.event_count,
                stream_id: self.stream_id,
            },
        )?;
        state.serialize_field("streams", &streams)?;
        state.end()
    }
}

/// Client-to-server frames visible when response analysis began.
struct ClientFrameSequence<'a> {
    capture: &'a Http2Capture,
    event_count: usize,
    stream_id: Option<u32>,
}

impl Serialize for ClientFrameSequence<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let count = client_frames(self.capture, self.event_count, self.stream_id).count();
        let mut sequence = serializer.serialize_seq(Some(count))?;
        for frame in client_frames(self.capture, self.event_count, self.stream_id) {
            sequence.serialize_element(frame)?;
        }
        sequence.end()
    }
}

/// Returns the initial client frame sequence through the opening request HEADERS frame.
fn initial_client_frames(
    capture: &Http2Capture,
    event_count: usize,
    stream_id: Option<u32>,
) -> impl Iterator<Item = &Frame> {
    scoped_http2_events(capture, event_count, stream_id)
        .scan(false, |stopped, (_, event)| {
            if *stopped {
                return None;
            }
            if event.direction != Http2FrameDirection::ClientToServer {
                return Some(None);
            }

            *stopped = matches!(event.frame, Frame::Headers(_));
            Some(Some(&event.frame))
        })
        .flatten()
}

/// Returns every captured client frame in observation order.
fn client_frames(
    capture: &Http2Capture,
    event_count: usize,
    stream_id: Option<u32>,
) -> impl Iterator<Item = &Frame> {
    scoped_http2_events(capture, event_count, stream_id).filter_map(|(_, event)| {
        (event.direction == Http2FrameDirection::ClientToServer).then_some(&event.frame)
    })
}

/// Bidirectional connection timeline serialized in observation order.
struct Http2EventSequence<'a> {
    capture: &'a Http2Capture,
    event_count: usize,
    stream_id: Option<u32>,
}

impl Serialize for Http2EventSequence<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let events = scoped_http2_events(self.capture, self.event_count, self.stream_id);
        let mut sequence = serializer.serialize_seq(events.size_hint().1)?;
        for (_, event) in events {
            sequence.serialize_element(event)?;
        }
        sequence.end()
    }
}

fn summarize_http2_streams(
    capture: &Http2Capture,
    event_count: usize,
    stream_id: Option<u32>,
) -> Vec<Http2StreamInfo> {
    let mut streams = BTreeMap::<u32, Http2StreamInfo>::new();

    for (event_index, event) in scoped_http2_events(capture, event_count, stream_id) {
        let stream_id = http2_event_stream_id(&event.frame);
        if stream_id == 0 {
            continue;
        }

        let stream = streams
            .entry(stream_id)
            .or_insert_with(|| Http2StreamInfo::new(stream_id));
        stream.event_indices.push(event_index);

        let wire_bytes = if event.frame.stream_id() == stream_id {
            http2_frame_wire_bytes(&event.frame)
        } else {
            0
        };
        let ended = http2_frame_ends_direction(&event.frame);
        match event.direction {
            Http2FrameDirection::ClientToServer => {
                stream.client_wire_bytes = stream.client_wire_bytes.saturating_add(wire_bytes);
                stream.client_ended |= ended;
                update_http2_request_summary(stream, event);
            }
            Http2FrameDirection::ServerToClient => {
                stream.server_wire_bytes = stream.server_wire_bytes.saturating_add(wire_bytes);
                stream.server_ended |= ended;
            }
        }
        if http2_frame_resets_stream(&event.frame) {
            stream.reset = true;
            stream.client_ended = true;
            stream.server_ended = true;
        }
    }

    streams.into_values().collect()
}

fn scoped_http2_events(
    capture: &Http2Capture,
    event_count: usize,
    stream_id: Option<u32>,
) -> impl Iterator<Item = (usize, &Http2FrameEvent)> {
    capture
        .iter()
        .take(event_count)
        .filter(move |(_, event)| {
            stream_id.is_none_or(|stream_id| {
                let event_stream_id = http2_event_stream_id(&event.frame);
                event_stream_id == 0 || event_stream_id == stream_id
            })
        })
        .enumerate()
        .map(|(event_index, (_, event))| (event_index, event))
}

fn http2_frame_wire_bytes(frame: &Frame) -> u64 {
    let base = u64::try_from(frame.payload_len())
        .unwrap_or(u64::MAX)
        .saturating_add(HTTP2_FRAME_HEADER_LENGTH);
    let continuations = match frame {
        Frame::Headers(frame) => &frame.continuations,
        Frame::PushPromise(frame) => &frame.continuations,
        _ => return base,
    };

    continuations.iter().fold(base, |total, continuation| {
        total.saturating_add(
            u64::try_from(continuation.length)
                .unwrap_or(u64::MAX)
                .saturating_add(HTTP2_FRAME_HEADER_LENGTH),
        )
    })
}

fn update_http2_request_summary(
    stream: &mut Http2StreamInfo,
    event: &super::inspector::Http2FrameEvent,
) {
    match &event.frame {
        Frame::Headers(headers) => {
            if stream.method.is_none() && headers.header_value(b":method").is_some() {
                stream.method = http2_header_text(headers, b":method");
                stream.path = http2_header_text(headers, b":path");
                stream.priority.header = http2_priority_header(headers);
            }
            if let Some(priority) = headers.priority.as_ref() {
                stream.priority.legacy = Some(priority.into());
            }
        }
        Frame::Priority(frame) => {
            stream.priority.legacy = Some((&frame.priority).into());
        }
        Frame::PriorityUpdate(frame) => {
            stream.priority.updates.push(Http2PriorityUpdate {
                elapsed_us: event.elapsed_us,
                value: frame.priority.clone(),
            });
        }
        _ => {}
    }
}

// Initial Priority is a dictionary and can span multiple field lines (RFC 9110 §5.2).
fn http2_priority_header(headers: &HeadersFrame) -> Option<Box<str>> {
    let mut values = headers
        .headers
        .iter()
        .filter(|field| field.name.as_ref() == b"priority")
        .map(|field| std::str::from_utf8(&field.value));
    let mut combined = values.next()?.ok()?.to_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(value.ok()?);
    }
    Some(combined.into_boxed_str())
}

fn http2_event_matches_request<B>(event: &Http2FrameEvent, request: &Request<B>) -> bool {
    let Http2FrameEvent {
        direction: Http2FrameDirection::ClientToServer,
        frame: Frame::Headers(headers),
        ..
    } = event
    else {
        return false;
    };

    if !Http2RequestPseudoHeaders::from_frame(headers)
        .is_some_and(|pseudo| pseudo.matches(&Http2RequestPseudoHeaders::from_request(request)))
    {
        return false;
    }

    // A retry can arrive before h2 has written the earlier stream's rejection.
    // Hyper retains the values for each name in order, but not inter-name ordering.
    let fields = headers
        .headers
        .iter()
        .skip_while(|field| field.name.starts_with(b":"));
    let received = request.headers();
    if fields
        .clone()
        .map(|field| (field.name.as_ref(), field.value.as_ref()))
        .eq(received
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes())))
    {
        return true;
    }

    fields.clone().count() == received.len()
        && received.keys().all(|name| {
            fields
                .clone()
                .filter(|field| field.name.as_ref() == name.as_str().as_bytes())
                .map(|field| field.value.as_ref())
                .eq(received.get_all(name).iter().map(HeaderValue::as_bytes))
        })
}

fn http2_header_text(headers: &HeadersFrame, name: &[u8]) -> Option<Box<str>> {
    headers
        .header_value(name)
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(Into::into)
}

fn http2_event_stream_id(frame: &Frame) -> u32 {
    match frame {
        Frame::PriorityUpdate(frame) => frame.prioritized_stream_id,
        _ => frame.stream_id(),
    }
}

fn http2_frame_ends_direction(frame: &Frame) -> bool {
    match frame {
        Frame::Data(frame) => frame.is_end_stream(),
        Frame::Headers(frame) => frame.flags.contains(HeadersFlagName::EndStream),
        _ => false,
    }
}

fn http2_frame_resets_stream(frame: &Frame) -> bool {
    matches!(frame, Frame::RstStream(_))
}

impl Http3TrackInfo {
    /// Builds HTTP/3 analysis only after the client fingerprint inputs have been captured.
    fn new(capture: Http3RequestCapture, include_connection_history: bool) -> Option<Self> {
        let settings_capture = capture.capture.settings();
        let settings = settings_capture.get()?;
        let headers = capture.headers.get()?;
        let fingerprint = Http3Fingerprint::from_frames(settings, headers);
        let stream_id = (!include_connection_history).then_some(capture.headers.stream_id);
        let event_snapshot = capture.capture.event_snapshot(stream_id);

        Some(Self {
            fingerprint,
            settings: settings_capture,
            headers: capture.headers,
            events: capture.capture.events(),
            event_snapshot,
            capture_truncated: capture.capture.is_truncated(),
        })
    }
}

impl Serialize for Http3TrackInfo {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let streams = summarize_http3_streams(&self.events, &self.event_snapshot);
        let mut state = serializer.serialize_struct("Http3TrackInfo", 8)?;
        state.serialize_field("h3_text", &self.fingerprint.h3_text)?;
        state.serialize_field("h3_text_hash", &self.fingerprint.h3_text_hash)?;
        state.serialize_field("settings", &SettingsCaptureView(&self.settings))?;
        state.serialize_field("headers", &HeadersCaptureView(&self.headers))?;
        state.serialize_field("current_stream_id", &Http3StreamId(self.headers.stream_id))?;
        state.serialize_field("capture_truncated", &self.capture_truncated)?;
        state.serialize_field(
            "events",
            &Http3EventSequence {
                capture: &self.events,
                event_snapshot: &self.event_snapshot,
            },
        )?;
        state.serialize_field("streams", &streams)?;
        state.end()
    }
}

/// Serializes the captured SETTINGS frame.
struct SettingsCaptureView<'a>(&'a SettingsCapture);

impl Serialize for SettingsCaptureView<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_settings_capture(self.0, serializer)
    }
}

/// Serializes the opening request HEADERS frame.
struct HeadersCaptureView<'a>(&'a HeadersCapture);

impl Serialize for HeadersCaptureView<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_headers_capture(self.0, serializer)
    }
}

/// Connection events serialized in their observed order up to the response snapshot.
struct Http3EventSequence<'a> {
    capture: &'a Http3EventCapture,
    event_snapshot: &'a [usize],
}

impl Serialize for Http3EventSequence<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.event_snapshot.len()))?;
        for (_, event) in http3_snapshot_events(self.capture, self.event_snapshot) {
            sequence.serialize_element(event)?;
        }
        sequence.end()
    }
}

fn summarize_http3_streams(
    capture: &Http3EventCapture,
    event_snapshot: &[usize],
) -> Vec<Http3StreamInfo> {
    let mut streams = BTreeMap::<u64, Http3StreamInfo>::new();

    for (event_index, event) in http3_snapshot_events(capture, event_snapshot) {
        if let Http3EventData::Frame {
            frame: Http3Frame::PriorityUpdate(update),
        } = &event.event
        {
            if update.frame_type == pingly::h3::FrameType::PriorityUpdateRequest {
                let stream = streams
                    .entry(update.prioritized_element_id)
                    .or_insert_with(|| Http3StreamInfo::new(update.prioritized_element_id));
                stream.event_indices.push(event_index);
                stream.priority.updates.push(Http3PriorityUpdate {
                    elapsed_us: event.elapsed_us,
                    value: update.priority.clone(),
                });
            }
            continue;
        }

        if event.stream_kind != Http3StreamKind::Request {
            continue;
        }

        let stream = streams
            .entry(event.stream_id)
            .or_insert_with(|| Http3StreamInfo::new(event.stream_id));
        stream.event_indices.push(event_index);

        match &event.event {
            Http3EventData::Frame { frame } => {
                let payload_bytes = u64::try_from(frame.payload_len()).unwrap_or(u64::MAX);
                match event.direction {
                    Http3EventDirection::ClientToServer => {
                        stream.client_payload_bytes =
                            stream.client_payload_bytes.saturating_add(payload_bytes);
                        update_http3_request_summary(stream, frame);
                    }
                    Http3EventDirection::ServerToClient => {
                        stream.server_payload_bytes =
                            stream.server_payload_bytes.saturating_add(payload_bytes);
                    }
                }
            }
            Http3EventData::Finished => match event.direction {
                Http3EventDirection::ClientToServer => stream.client_ended = true,
                Http3EventDirection::ServerToClient => stream.server_ended = true,
            },
            Http3EventData::Reset { .. } => {
                stream.reset = true;
                match event.direction {
                    Http3EventDirection::ClientToServer => stream.client_ended = true,
                    Http3EventDirection::ServerToClient => stream.server_ended = true,
                }
            }
            Http3EventData::StopSending { .. } => match event.direction {
                Http3EventDirection::ClientToServer => stream.server_ended = true,
                Http3EventDirection::ServerToClient => stream.client_ended = true,
            },
        }
    }

    streams.into_values().collect()
}

fn http3_snapshot_events<'a>(
    capture: &'a Http3EventCapture,
    event_snapshot: &'a [usize],
) -> impl Iterator<Item = (usize, &'a Http3StreamEvent)> + 'a {
    event_snapshot
        .iter()
        .filter_map(|event_index| capture.get(*event_index))
        .enumerate()
}

fn update_http3_request_summary(stream: &mut Http3StreamInfo, frame: &Http3Frame) {
    let Http3Frame::Headers(headers) = frame else {
        return;
    };

    // The opening HEADERS always sets method. Later HEADERS are trailers, even when
    // the request omitted Priority. See <https://www.rfc-editor.org/rfc/rfc9110#section-6.5.1>.
    if stream.method.is_some() {
        return;
    }
    stream.method =
        Some(http3_header_text(headers, b":method").unwrap_or_else(|| "Unknown".into()));
    stream.path = http3_header_text(headers, b":path");
    stream.priority.header = http3_priority_header(headers);
}

// Priority is a dictionary. Combine its lines in received order within this field section.
// <https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2>
fn http3_priority_header(headers: &pingly::h3::HeadersFrame) -> Option<Box<str>> {
    let mut lines = headers
        .headers
        .iter()
        .filter(|field| field.name.as_ref() == b"priority")
        .map(|field| String::from_utf8_lossy(&field.value));
    let mut value = lines.next()?.into_owned();
    for line in lines {
        value.push_str(", ");
        value.push_str(&line);
    }
    Some(value.into_boxed_str())
}

fn http3_header_text(headers: &pingly::h3::HeadersFrame, name: &[u8]) -> Option<Box<str>> {
    headers
        .headers
        .iter()
        .find(|field| field.name.as_ref() == name)
        .map(|field| {
            String::from_utf8_lossy(&field.value)
                .into_owned()
                .into_boxed_str()
        })
}

fn serialize_settings_capture<S>(
    capture: &SettingsCapture,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match capture.get() {
        Some(frame) => frame.serialize(serializer),
        None => Err(serde::ser::Error::custom(
            "HTTP/3 SETTINGS capture is not complete",
        )),
    }
}

fn serialize_headers_capture<S>(capture: &HeadersCapture, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match capture.get() {
        Some(frame) => frame.serialize(serializer),
        None => Err(serde::ser::Error::custom(
            "HTTP/3 HEADERS capture is not complete",
        )),
    }
}

impl ConnectionTrack {
    /// Consumes this capture and builds WebSocket TLS and opening-handshake analysis.
    pub(in crate::server) fn into_websocket_info(self) -> WebSocketTrackInfo {
        let Self {
            tls_version_negotiated,
            tls_handshake_duration: _,
            client_hello,
            http1_capture,
            http2_capture,
            http3_capture: _,
        } = self;

        let headers = http1_capture
            .and_then(http1_track_info)
            .map(WebSocketHeaders::Http1)
            .or_else(|| {
                let Http2RequestCapture { capture, stream_id } = http2_capture?;
                WebSocketHeaders::from_http2(capture, stream_id?)
            });

        WebSocketTrackInfo {
            tls: tls_track_info(client_hello, tls_version_negotiated),
            headers,
        }
    }

    /// Records the TLS version negotiated during the handshake.
    #[inline]
    pub fn set_tls_version_negotiated(&mut self, version: Option<ProtocolVersion>) {
        self.tls_version_negotiated = version;
    }

    /// Records the server-observed duration of the TLS handshake.
    #[inline]
    pub fn set_tls_handshake_duration(&mut self, duration: Duration) {
        self.tls_handshake_duration = Some(duration);
    }

    /// Returns the server-observed TLS handshake duration.
    #[inline]
    #[cfg(target_os = "linux")]
    pub fn tls_handshake_duration(&self) -> Option<Duration> {
        self.tls_handshake_duration
    }

    /// Sets a ClientHello captured with TLS record framing.
    #[inline]
    pub fn set_client_hello(&mut self, client_hello: Option<ClientHelloBuffer>) {
        self.client_hello = client_hello.map(Arc::new).map(ClientHelloCapture::Records);
    }

    /// Sets a ClientHello captured from QUIC CRYPTO handshake bytes.
    #[inline]
    pub fn set_client_hello_handshake(
        &mut self,
        client_hello: Arc<OnceLock<ClientHelloHandshakeBuffer>>,
    ) {
        self.client_hello = Some(ClientHelloCapture::Handshake(client_hello));
    }

    /// Sets the raw head for this HTTP/1 request.
    #[inline]
    pub(super) fn set_http1_request_capture(&mut self, head: Http1HeadBuffer) {
        self.http1_capture = Some(Arc::new(head));
    }

    /// Sets the HTTP/2 connection capture before individual requests are selected.
    #[inline]
    pub fn set_http2_capture(&mut self, capture: Http2Capture) {
        self.http2_capture = Some(Http2RequestCapture {
            capture,
            stream_id: None,
        });
    }

    /// Sets the HTTP/3 connection timeline and current request HEADERS capture.
    #[inline]
    pub(in crate::server) fn set_http3_capture(
        &mut self,
        capture: Http3Capture,
        headers: HeadersCapture,
    ) {
        self.http3_capture = Some(Http3RequestCapture { capture, headers });
    }

    /// Control and request streams can arrive independently. Only reports that
    /// include an HTTP/3 fingerprint need the peer's SETTINGS before analysis.
    /// https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4.2
    pub(in crate::server) async fn wait_for_http3_settings(&mut self, remote_addr: SocketAddr) {
        const SETTINGS_CAPTURE_TIMEOUT: Duration = Duration::from_secs(5);
        let Some(request) = &self.http3_capture else {
            return;
        };
        if request.headers.get().is_none() {
            self.http3_capture = None;
            return;
        }
        let settings = request.capture.settings();
        if tokio::time::timeout(SETTINGS_CAPTURE_TIMEOUT, settings.wait())
            .await
            .is_err()
        {
            tracing::debug!(%remote_addr, "HTTP/3 SETTINGS capture timed out");
            self.http3_capture = None;
        }
    }

    /// Claims this request's HTTP/2 stream and returns its connection metadata.
    #[must_use]
    pub(in crate::server) fn claim_request<B>(&self, request: &Request<B>) -> Self {
        let mut track = self.clone();
        if let Some(http2) = track.http2_capture.as_mut() {
            http2.stream_id = http2
                .capture
                .claim_request_stream(|event| http2_event_matches_request(event, request));
        }
        track
    }
}

fn protocol_track_info(
    track: Track,
    connection_track: ConnectionTrack,
    include_connection_history: bool,
) -> ProtocolTrackInfo {
    let ConnectionTrack {
        tls_version_negotiated,
        tls_handshake_duration: _,
        client_hello,
        http1_capture,
        http2_capture,
        http3_capture,
    } = connection_track;

    let tls = if track.includes_tls() {
        tls_track_info(client_hello, tls_version_negotiated)
    } else {
        None
    };

    let http3 = if track.includes_http3() {
        http3_capture.and_then(|capture| {
            let info = Http3TrackInfo::new(capture, include_connection_history);
            if info.is_none() {
                tracing::debug!("HTTP/3 SETTINGS or HEADERS capture was not complete");
            }
            info
        })
    } else {
        None
    };

    let http1 = if track.includes_http1() {
        http1_capture.and_then(http1_track_info)
    } else {
        None
    };
    let http2 = if track.includes_http2() {
        http2_capture.and_then(|capture| Http2TrackInfo::new(capture, include_connection_history))
    } else {
        None
    };

    ProtocolTrackInfo {
        tls,
        http1,
        http2,
        http3,
    }
}

fn tls_track_info(
    client_hello: Option<ClientHelloCapture>,
    tls_version_negotiated: Option<ProtocolVersion>,
) -> Option<TlsTrackInfo> {
    let client_hello = match client_hello?.parse() {
        Some(client_hello) => client_hello,
        None => {
            tracing::debug!("ClientHello capture was not complete before analysis");
            return None;
        }
    };
    let mut tls = match client_hello {
        Ok(client_hello) => TlsTrackInfo::new(client_hello),
        Err(error) => {
            tracing::debug!(?error, "failed to parse captured ClientHello");
            return None;
        }
    };
    tls.set_tls_version_negotiated(tls_version_negotiated);
    Some(tls)
}

fn http1_track_info(buffer: Arc<Http1HeadBuffer>) -> Option<Http1TrackInfo> {
    match buffer.parse() {
        Ok(Http1Head::Request(request)) => Some(Http1TrackInfo::new(request)),
        Ok(Http1Head::Response(_)) => {
            tracing::debug!("request capture unexpectedly contained an HTTP/1 response");
            None
        }
        Err(error) => {
            tracing::debug!(?error, "failed to parse captured HTTP/1 request head");
            None
        }
    }
}

impl TrackInfo {
    const DONATE_MESSAGE: &'static str = "Please consider supporting Pingly to keep this API running. Visit https://github.com/0x676e67/pingly";

    /// Builds the endpoint response from request and connection metadata.
    #[inline]
    pub fn new(
        track: Track,
        addr: SocketAddr,
        req: Request<Body>,
        connection_track: ConnectionTrack,
    ) -> TrackInfo {
        #[cfg(target_os = "linux")]
        return Self::new_with_tcp(track, addr, req, connection_track, Vec::new());

        #[cfg(not(target_os = "linux"))]
        {
            let ProtocolTrackInfo {
                tls,
                http1,
                http2,
                http3,
            } = protocol_track_info(
                track,
                connection_track,
                super::super::routes::reuses_analysis_connection(req.uri()),
            );

            TrackInfo {
                donate: Self::DONATE_MESSAGE,
                address: addr,
                http_version: format!("{:?}", req.version()),
                method: req.method().clone(),
                user_agent: req.headers().get(USER_AGENT).cloned(),
                tls,
                http1,
                http2,
                http3,
            }
        }
    }

    /// Builds the endpoint response with packets captured for this TCP connection.
    #[inline]
    #[cfg(target_os = "linux")]
    pub fn new_with_tcp(
        track: Track,
        addr: SocketAddr,
        req: Request<Body>,
        connection_track: ConnectionTrack,
        tcp_packets: Vec<CapturedPacket>,
    ) -> TrackInfo {
        let ProtocolTrackInfo {
            tls,
            http1,
            http2,
            http3,
        } = protocol_track_info(
            track,
            connection_track,
            super::super::routes::reuses_analysis_connection(req.uri()),
        );

        TrackInfo {
            donate: Self::DONATE_MESSAGE,
            address: addr,
            http_version: format!("{:?}", req.version()),
            method: req.method().clone(),
            user_agent: req.headers().get(USER_AGENT).cloned(),
            tls,
            http1,
            http2,
            http3,
            #[cfg(target_os = "linux")]
            tcp: matches!(track, Track::All)
                .then(|| TcpAnalysis::from_packets(tcp_packets))
                .filter(|analysis| !analysis.is_empty()),
        }
    }
}

fn serialize_user_agent<S>(value: &Option<HeaderValue>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    value
        .as_ref()
        .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
        .serialize(serializer)
}

fn serialize_method<S>(method: &Method, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(method.as_str())
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Barrier, OnceLock},
        thread,
    };

    use axum::{
        body::Body,
        http::{Request, Version},
    };
    use pingly::{
        h1::Http1HeadBuffer,
        h2::{
            frame::{
                DataFrame, GoAwayFrame, HeaderField as Http2HeaderField, HeadersFlags,
                HeadersFrame as Http2HeadersFrame, PingFrame, PriorityUpdateFrame, RstStreamFrame,
                SettingsFrame as Http2SettingsFrame, StreamDependency, WindowUpdateFrame,
            },
            Frame as Http2Frame, FrameType as Http2FrameType,
        },
        tls::ClientHelloHandshakeBuffer,
    };
    use serde_json::json;

    use super::{
        protocol_track_info, summarize_http3_streams, ConnectionTrack, Http2TrackInfo,
        Http3EventSequence, Track, TrackInfo,
    };
    use crate::server::{
        quic::inspect::{
            CaptureParser, Http3Capture, Http3EventData, Http3EventDirection, Http3StreamEvent,
            Http3StreamKind,
        },
        tracker::inspector::{Http2Capture, Http2FrameDirection, Http2FrameEvent},
    };

    fn quic_client_hello() -> ClientHelloHandshakeBuffer {
        let transport_parameters = [0x00, 0x39, 0x00, 0x03, 0x04, 0x01, 0x20];
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        let extensions_len = u16::try_from(transport_parameters.len()).unwrap();
        body.extend_from_slice(&extensions_len.to_be_bytes());
        body.extend_from_slice(&transport_parameters);

        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut handshake = vec![1, length[1], length[2], length[3]];
        handshake.extend_from_slice(&body);
        ClientHelloHandshakeBuffer::from_bytes(handshake)
    }

    #[test]
    fn http1_capture_is_parsed_when_analysis_is_built() {
        let wire = b"GET / HTTP/1.1\r\nuSeR-aGeNt: curl\r\n\r\n";
        let mut buffer = Http1HeadBuffer::request();
        assert_eq!(buffer.extend(wire), wire.len());

        let mut connection = ConnectionTrack::default();
        connection.set_http1_request_capture(buffer);
        let http1 = protocol_track_info(Track::HTTP1, connection, false)
            .http1
            .unwrap();

        assert_eq!(
            serde_json::to_value(http1).unwrap(),
            json!([{"name": "uSeR-aGeNt", "value": "curl"}])
        );
    }

    #[test]
    fn http3_capture_is_fingerprinted_when_analysis_is_built() {
        let capture = Http3Capture::new();
        let settings = capture.settings();
        let control_id = h3::quic::StreamId::try_from(2).unwrap();
        let mut control = CaptureParser::control(
            capture.clone(),
            Http3EventDirection::ClientToServer,
            control_id,
            Some(settings),
        );
        control.inspect(&[0x00, 0x04, 0x05, 0x01, 0x80, 0x01, 0x00, 0x00]);

        let request_id = h3::quic::StreamId::try_from(0).unwrap();
        let (headers, _guard) = capture.register_request(request_id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), request_id, headers.clone());
        let mut request_wire = vec![0x01, 0x0f, 0x00, 0x00, 0xd1, 0x51, 0x0a];
        request_wire.extend_from_slice(b"/api/http3");
        request.inspect(&request_wire);
        request.finish();

        let client_hello = Arc::new(OnceLock::new());
        client_hello.set(quic_client_hello()).unwrap();

        let mut connection = ConnectionTrack::default();
        connection.set_client_hello_handshake(client_hello);
        connection.set_http3_capture(capture, headers);
        let analysis = protocol_track_info(Track::All, connection, false);
        let tls = serde_json::to_value(analysis.tls.unwrap()).unwrap();
        let http3 = analysis.http3.unwrap();
        let value = serde_json::to_value(http3).unwrap();

        assert_eq!(value["h3_text"], "1:65536|m,p");
        assert_eq!(value["h3_text_hash"], "7b9ae05c41a8dab63ad54ead553ed227");
        assert_eq!(
            value["settings"]["settings"][0]["name"],
            "QpackMaxTableCapacity"
        );
        assert_eq!(value["headers"]["headers"][1]["name"], ":path");
        assert_eq!(value["current_stream_id"], 0);
        assert_eq!(value["capture_truncated"], false);
        assert_eq!(value["streams"][0]["stream_id"], 0);
        assert_eq!(value["streams"][0]["path"], "/api/http3");
        assert!(value["events"]
            .as_array()
            .is_some_and(|events| events.len() >= 3));
        assert_eq!(
            tls["extensions"][0]["quic_transport_parameters"]["data"],
            json!([{"id": 4, "name": "initial_max_data", "value": 32}])
        );
        assert!(tls["ja4"].as_str().is_some_and(|ja4| ja4.starts_with('q')));
        assert!(tls["ja4_r"]
            .as_str()
            .is_some_and(|ja4_r| ja4_r.starts_with('q')));
        assert!(value.get("fingerprint").is_none());
        assert!(value.get("normalized_fingerprint").is_none());
        assert!(value.get("normalized_h3_text").is_none());
        assert!(value.get("normalized_h3_text_hash").is_none());
        assert!(value.get("quic_transport_parameters").is_none());
    }

    #[test]
    fn http3_request_priority_comes_only_from_opening_headers() {
        for (lines, expected) in [
            (&[][..], None),
            (&["u=4"][..], Some("u=4")),
            (&["u=2", "i"][..], Some("u=2, i")),
        ] {
            let capture = Http3Capture::new();
            let id = h3::quic::StreamId::try_from(0).unwrap();
            let (headers, _guard) = capture.register_request(id).unwrap();
            let mut request = CaptureParser::request(capture.clone(), id, headers);
            let mut opening = vec![(":method", "GET"), (":path", "/")];
            for &value in lines {
                opening.push(("priority", value));
            }
            for fields in [opening.as_slice(), &[("priority", "u=7")]] {
                let mut block = bytes::BytesMut::new();
                qpack::encode_stateless(
                    &mut block,
                    fields.iter().copied().map(qpack::HeaderField::from),
                )
                .unwrap();
                assert!(block.len() < 64);
                request.inspect(&[1, block.len() as u8]);
                request.inspect(&block);
            }

            let events = capture.events();
            let streams = summarize_http3_streams(&events, &capture.event_snapshot(None));
            assert_eq!(streams[0].event_indices, [0, 1]);
            assert_eq!(streams[0].priority.header.as_deref(), expected);
            let trailers = serde_json::to_value(events.get(1).unwrap()).unwrap();
            assert_eq!(trailers["headers"][0]["value"], "u=7");
        }
    }

    #[test]
    fn http3_history_is_opt_in_and_priority_updates_follow_their_request() {
        let capture = Http3Capture::new();
        let mut control = CaptureParser::control(
            capture.clone(),
            Http3EventDirection::ClientToServer,
            h3::quic::StreamId::try_from(2).unwrap(),
            Some(capture.settings()),
        );
        control.inspect(&[0, 4, 0]);
        let mut connection = ConnectionTrack::default();
        for id in [0u8, 4] {
            let stream_id = h3::quic::StreamId::try_from(u64::from(id)).unwrap();
            let (headers, _guard) = capture.register_request(stream_id).unwrap();
            let mut request = CaptureParser::request(capture.clone(), stream_id, headers.clone());
            request.inspect(&[1, 3, 0, 0, 0xd1, 0, 1, id]);
            control.inspect(&[0x80, 0x0f, 0x07, 0x00, 2, id, b'i']);
            connection.set_http3_capture(capture.clone(), headers);
        }

        let scoped = protocol_track_info(Track::HTTP3, connection.clone(), false);
        let scoped = serde_json::to_value(scoped.http3.unwrap()).unwrap();
        assert_eq!(scoped["current_stream_id"], 4);
        assert_eq!(scoped["events"].as_array().unwrap().len(), 4);
        assert_eq!(scoped["events"][0]["stream_id"], 2);
        assert_eq!(scoped["events"][1]["stream_id"], 4);
        assert_eq!(scoped["events"][2]["stream_id"], 4);
        assert_eq!(scoped["events"][3]["prioritized_element_id"], 4);
        assert_eq!(scoped["streams"].as_array().unwrap().len(), 1);
        assert_eq!(scoped["streams"][0]["event_indices"], json!([1, 2, 3]));

        let history = protocol_track_info(Track::All, connection, true);
        let history = serde_json::to_value(history.http3.unwrap()).unwrap();
        assert_eq!(history["current_stream_id"], 4);
        assert_eq!(history["events"].as_array().unwrap().len(), 7);
        assert_eq!(history["streams"].as_array().unwrap().len(), 2);
        assert_eq!(history["streams"][1]["event_indices"], json!([4, 5, 6]));
    }

    #[test]
    fn http3_snapshot_preserves_its_limit_status_and_current_stream_id() {
        let capture = Http3Capture::new();
        let mut control = CaptureParser::control(
            capture.clone(),
            Http3EventDirection::ClientToServer,
            h3::quic::StreamId::try_from(2).unwrap(),
            Some(capture.settings()),
        );
        control.inspect(&[0, 4, 0]);
        let id = (1u64 << 53) + 4;
        let stream_id = h3::quic::StreamId::try_from(id).unwrap();
        let (headers, _guard) = capture.register_request(stream_id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), stream_id, headers.clone());
        request.inspect(&[1, 3, 0, 0, 0xd1]);
        let mut connection = ConnectionTrack::default();
        connection.set_http3_capture(capture, headers);
        let before = protocol_track_info(Track::HTTP3, connection.clone(), true);
        for _ in 0..512 {
            request.inspect(&[0, 0]);
        }
        let after = protocol_track_info(Track::HTTP3, connection, true);
        let before = serde_json::to_value(before.http3.unwrap()).unwrap();
        let after = serde_json::to_value(after.http3.unwrap()).unwrap();
        assert_eq!(before["capture_truncated"], false);
        assert_eq!(after["capture_truncated"], true);
        assert_eq!(after["current_stream_id"], id.to_string());
        assert_eq!(after["current_stream_id"], after["streams"][0]["stream_id"]);
        assert_eq!(after["events"].as_array().unwrap().len(), 512);
    }

    #[test]
    fn http3_event_snapshot_keeps_sparse_storage_indices_dense() {
        let capture = Http3Capture::new();
        let events = capture.events();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let blocked_events = events.clone();
        let writer_entered = entered.clone();
        let writer_release = release.clone();
        let writer = thread::spawn(move || {
            blocked_events.push_with(|_| {
                writer_entered.wait();
                writer_release.wait();
                Http3StreamEvent {
                    elapsed_us: 1,
                    direction: Http3EventDirection::ClientToServer,
                    stream_id: 2,
                    stream_kind: Http3StreamKind::Control,
                    event: Http3EventData::Finished,
                }
            })
        });

        entered.wait();
        let later_index = events.push(Http3StreamEvent {
            elapsed_us: 2,
            direction: Http3EventDirection::ClientToServer,
            stream_id: 0,
            stream_kind: Http3StreamKind::Request,
            event: Http3EventData::Finished,
        });
        let snapshot = capture.event_snapshot(None);
        release.wait();
        writer.join().unwrap();

        let value = serde_json::to_value(Http3EventSequence {
            capture: &events,
            event_snapshot: &snapshot,
        })
        .unwrap();
        let streams = summarize_http3_streams(&events, &snapshot);

        assert_eq!(later_index, 1);
        assert_eq!(snapshot.as_ref(), &[1]);
        assert_eq!(value.as_array().unwrap().len(), 1);
        assert_eq!(value[0]["stream_id"], 0);
        assert_eq!(streams[0].event_indices, [0]);
    }

    #[test]
    fn http2_host_without_authority_preserves_wire_scheme_and_matches_origin_form() {
        let capture = Http2Capture::default();
        let opening = |id, fields: &[u8]| {
            capture.push(Http2FrameEvent {
                elapsed_us: 0,
                direction: Http2FrameDirection::ClientToServer,
                frame: Http2Frame::try_from((1, 5, id, fields)).unwrap(),
            });
        };
        // Only the last request has a valid pseudo-field section.
        opening(1, b"\x82\x84\x0f\x17\x0bexample.org");
        opening(3, b"\x82\x87\x87\x84\x0f\x17\x0bexample.org");
        opening(5, b"\x82\x87\x84\x0f\x17\x0bexample.org\x88");
        opening(7, b"\x82\x87\x84\x0f\x17\x0bexample.org");
        let mut connection = ConnectionTrack::default();
        connection.set_http2_capture(capture);
        for (uri, host, matched) in [
            ("https://example.org/", "example.org", false),
            ("/", "other.example", false),
            ("/", "example.org", true),
        ] {
            let request = Request::get(uri)
                .version(Version::HTTP_2)
                .header("host", host)
                .body(())
                .unwrap();
            let selected = connection.claim_request(&request);
            let info = protocol_track_info(Track::HTTP2, selected, false).http2;
            assert_eq!(info.is_some(), matched);
            if let Some(report) = info {
                let json = serde_json::to_value(report).unwrap();
                assert_eq!(json["current_stream_id"], 7);
                assert_eq!(json["events"][0]["headers"][1]["value"], "https");
            }
        }
    }

    #[test]
    fn http2_retry_skips_rejected_streams_and_matches_duplicate_fields_in_order() {
        let capture = Http2Capture::default();
        let mut connection = ConnectionTrack::default();
        connection.set_http2_capture(capture.clone());
        let observe = |direction, id, block: &[u8]| {
            capture.push(Http2FrameEvent {
                elapsed_us: 0,
                direction,
                frame: Http2Frame::try_from((1, 5, id, block)).unwrap(),
            });
        };
        let request = Request::get("https://example.org/")
            .version(Version::HTTP_2)
            .header("x", "a")
            .header("y", "c")
            .header("x", "b")
            .body(())
            .unwrap();
        // All three requests have the same pseudo-fields. h2 answered the first
        // without dispatching it and the other two are both awaiting dispatch.
        let opening = |a, b| {
            let mut block = b"\x82\x84\x06\x05HTTPS\x01\x0bexample.org".to_vec();
            block.extend_from_slice(&[0, 1, b'x', 1, a, 0, 1, b'y', 1, b'c', 0, 1, b'x', 1, b]);
            block
        };
        observe(Http2FrameDirection::ClientToServer, 1, &opening(b'a', b'b'));
        observe(Http2FrameDirection::ServerToClient, 1, b"\x08\x03431");
        observe(Http2FrameDirection::ClientToServer, 3, &opening(b'b', b'a'));
        observe(Http2FrameDirection::ClientToServer, 5, &opening(b'a', b'b'));
        let selected = connection.claim_request(&request);
        let report = protocol_track_info(Track::HTTP2, selected, false)
            .http2
            .unwrap();
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["current_stream_id"], 5);
        assert_eq!(json["streams"].as_array().unwrap().len(), 1);
        assert_eq!(json["events"][0]["stream_id"], 5);
        assert_eq!(json["events"][0]["headers"][2]["value"], "HTTPS");
        assert_eq!(capture.claim_request_stream(|_| true), Some(3));
        assert_eq!(capture.claim_request_stream(|_| true), None);
    }

    #[test]
    fn http2_capture_serializes_compatible_frames_and_stream_timeline() {
        let capture = Http2Capture::default();
        let settings =
            Http2SettingsFrame::try_from((0, 0, &[0x00, 0x01, 0x00, 0x01, 0x00, 0x00][..]))
                .unwrap();
        capture.push(Http2FrameEvent {
            elapsed_us: 5,
            direction: Http2FrameDirection::ClientToServer,
            frame: Http2Frame::Settings(settings),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 10,
            direction: Http2FrameDirection::ClientToServer,
            frame: Http2Frame::Headers(Http2HeadersFrame {
                frame_type: Http2FrameType::Headers,
                stream_id: 3,
                length: 7,
                headers: vec![
                    Http2HeaderField {
                        name: b":method".as_slice().into(),
                        value: b"GET".as_slice().into(),
                    },
                    Http2HeaderField {
                        name: b":path".as_slice().into(),
                        value: b"/api/http2".as_slice().into(),
                    },
                    Http2HeaderField {
                        name: b"priority".as_slice().into(),
                        value: b"u=1".as_slice().into(),
                    },
                    Http2HeaderField {
                        name: b"priority".as_slice().into(),
                        value: b"i".as_slice().into(),
                    },
                ],
                flags: HeadersFlags::from(0x25),
                priority: Some(StreamDependency {
                    weight: 220,
                    depends_on: 0,
                    exclusive: 0,
                }),
                continuations: Vec::new(),
            }),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 20,
            direction: Http2FrameDirection::ClientToServer,
            frame: Http2Frame::WindowUpdate(
                WindowUpdateFrame::try_from((3, &[0x00, 0xbe, 0x00, 0x00][..])).unwrap(),
            ),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 25,
            direction: Http2FrameDirection::ClientToServer,
            frame: Http2Frame::PriorityUpdate(
                PriorityUpdateFrame::try_from((0, 0, &[0, 0, 0, 3, b'u', b'=', b'0'][..])).unwrap(),
            ),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 30,
            direction: Http2FrameDirection::ServerToClient,
            frame: Http2Frame::Data(DataFrame::try_from((0x01, 3, b"ok".as_slice())).unwrap()),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 40,
            direction: Http2FrameDirection::ServerToClient,
            frame: Http2Frame::RstStream(
                RstStreamFrame::try_from((0, 5, &[0, 0, 0, 8][..])).unwrap(),
            ),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 50,
            direction: Http2FrameDirection::ClientToServer,
            frame: Http2Frame::try_from((1, 4, 7, b"\x04\x06/later\x87\x82".as_slice())).unwrap(),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 55,
            direction: Http2FrameDirection::ClientToServer,
            frame: Http2Frame::Ping(PingFrame::try_from((0, 0, [0; 8].as_slice())).unwrap()),
        });
        capture.push(Http2FrameEvent {
            elapsed_us: 56,
            direction: Http2FrameDirection::ServerToClient,
            frame: Http2Frame::GoAway(
                GoAwayFrame::try_from((0, 0, [0, 0, 0, 7, 0, 0, 0, 0].as_slice())).unwrap(),
            ),
        });

        let info = Http2TrackInfo::new(
            super::Http2RequestCapture {
                capture: capture.clone(),
                stream_id: Some(7),
            },
            true,
        )
        .unwrap();
        capture.push(Http2FrameEvent {
            elapsed_us: 60,
            direction: Http2FrameDirection::ClientToServer,
            frame: Http2Frame::Data(DataFrame::try_from((0x01, 7, b"late".as_slice())).unwrap()),
        });

        let value = serde_json::to_value(info).unwrap();
        let stream = &value["streams"][0];
        let reset_stream = &value["streams"][1];

        assert_eq!(value["current_stream_id"], 7);
        assert_eq!(value["capture_truncated"], false);
        assert!(value.get("capture").is_none());
        assert_eq!(value["akamai_fingerprint"], "1:65536|00|0|m,p");
        assert_eq!(
            value["h2_text"],
            "SETTINGS:1=65536|HEADERS(stream):m,p|WINDOW_UPDATE(stream):12451840|PRIORITY_UPDATE(stream):u=0"
        );
        assert_eq!(value["h2_text_hash"], "04e7eb17eb6119f9a65c4cacb32f4dea");
        assert_eq!(value["sent_frames"].as_array().unwrap().len(), 6);
        assert_eq!(value["sent_frames"][2]["increment"], 12_451_840);
        assert_eq!(value["sent_frames"][5]["frame_type"], "Ping");
        assert_eq!(value["events"].as_array().unwrap().len(), 9);
        assert_eq!(value["events"][4]["direction"], "ServerToClient");
        assert_eq!(value["events"][5]["frame_type"], "RstStream");
        assert_eq!(value["events"][5]["error_code"]["name"], "Cancel");
        assert_eq!(stream["stream_id"], 3);
        assert_eq!(stream["method"], "GET");
        assert_eq!(stream["path"], "/api/http2");
        assert_eq!(stream["event_indices"], json!([1, 2, 3, 4]));
        assert_eq!(stream["client_wire_bytes"], 29);
        assert_eq!(stream["server_wire_bytes"], 11);
        assert_eq!(stream["client_ended"], true);
        assert_eq!(stream["server_ended"], true);
        assert_eq!(stream["priority"]["header"], "u=1, i");
        assert_eq!(
            stream["priority"]["legacy"],
            json!({"weight": 220, "depends_on": 0, "exclusive": 0})
        );
        assert_eq!(
            stream["priority"]["updates"],
            json!([{"elapsed_us": 25, "value": "u=0"}])
        );
        assert_eq!(reset_stream["stream_id"], 5);
        assert_eq!(reset_stream["event_indices"], json!([5]));
        assert_eq!(reset_stream["reset"], true);
        assert_eq!(reset_stream["client_ended"], true);
        assert_eq!(reset_stream["server_ended"], true);
        assert_eq!(value["streams"].as_array().unwrap().len(), 3);
        assert_eq!(value["streams"][2]["server_ended"], false);
        assert_eq!(value["events"][8]["frame_type"], "GoAway");

        let mut connection = ConnectionTrack::default();
        connection.set_http2_capture(capture);
        let request = Request::builder()
            .version(Version::HTTP_2)
            .uri("/later")
            .body(Body::empty())
            .unwrap();
        let connection = connection.claim_request(&request);
        let scoped = serde_json::to_value(TrackInfo::new(
            Track::HTTP2,
            "127.0.0.1:443".parse().unwrap(),
            request,
            connection,
        ))
        .unwrap();
        let scoped = &scoped["http2"];
        assert_eq!(scoped["current_stream_id"], 7);
        assert_eq!(scoped["akamai_fingerprint"], "1:65536|00|0|p,s,m");
        assert_eq!(scoped["h2_text"], "SETTINGS:1=65536|HEADERS(stream):p,s,m");
        assert_eq!(scoped["sent_frames"].as_array().unwrap().len(), 4);
        assert_eq!(scoped["events"].as_array().unwrap().len(), 5);
        assert_eq!(scoped["streams"].as_array().unwrap().len(), 1);
        assert_eq!(scoped["streams"][0]["stream_id"], 7);
        assert_eq!(scoped["streams"][0]["event_indices"], json!([1, 4]));
        assert_eq!(scoped["streams"][0]["client_wire_bytes"], 32);

        let mut parser = pingly::h2::FrameParser::default();
        let promise = [0, 0, 5, 5, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0x82];
        let continuation = [0, 0, 1, 9, 4, 0, 0, 0, 1, 0x84];
        assert!(parser.parse(&promise).unwrap().into_frame().is_none());
        let frame = parser.parse(&continuation).unwrap().into_frame().unwrap();
        assert_eq!(super::http2_frame_wire_bytes(&frame), 24);
    }

    #[test]
    fn track_only_includes_requested_protocol_analysis() {
        assert!(Track::All.includes_tls());
        assert!(Track::All.includes_http1());
        assert!(Track::All.includes_http2());
        assert!(Track::All.includes_http3());
        assert!(Track::Tls.includes_tls());
        assert!(Track::HTTP1.includes_http1());
        assert!(Track::HTTP2.includes_http2());
        assert!(Track::HTTP3.includes_http3());
        assert!(!Track::HTTP1.includes_tls());
        assert!(!Track::HTTP2.includes_tls());
        assert!(!Track::HTTP3.includes_tls());
        assert!(!Track::Tls.includes_http1());
        assert!(!Track::Tls.includes_http2());
        assert!(!Track::Tls.includes_http3());
    }
}
