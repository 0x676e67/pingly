//! H3 stream adapters that capture a bounded, bidirectional connection timeline.
//!
//! Request handlers reuse frames from the event log and retain fingerprint inputs separately
//! when the timeline is full.

mod bidi;

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, OnceLock,
    },
    task::{ready, Context, Poll},
    time::Instant,
};

use bytes::{Buf, Bytes};
use h3::quic::{
    BidiStream, Connection, ConnectionErrorIncoming, OpenStreams, RecvStream, SendStream,
    SendStreamUnframed, StreamErrorIncoming, StreamId, WriteBuf,
};
use pingly::h3::{
    Frame, FrameType, HeadersFrame, Http3FrameError, Http3ParseError, Http3Parser, OpaqueFrame,
    SettingsFrame, StreamTypeName,
};
use quinn_proto::{coding::Codec, VarInt};
use serde::{Serialize, Serializer};

use super::{HTTP3_DATA_PREVIEW_BYTES, MAX_REQUEST_STREAMS_PER_CONNECTION};

const HTTP3_CAPTURE_MAX_BYTES: usize = 1024 * 1024;
const HTTP3_CAPTURE_MAX_EVENTS: usize = 512;
const JSON_SAFE_INTEGER_MAX: u64 = (1 << 53) - 1;

/// Concurrent event storage shared by every stream on one QUIC connection.
pub(in crate::server) type Http3EventCapture = Arc<boxcar::Vec<Http3StreamEvent>>;

/// Direction of an HTTP/3 event relative to Pingly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(in crate::server) enum Http3EventDirection {
    /// An event observed from the client.
    ClientToServer,

    /// An event produced by Pingly.
    ServerToClient,
}

/// HTTP/3 stream role associated with a captured event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(in crate::server) enum Http3StreamKind {
    /// The critical unidirectional control stream.
    Control,

    /// A server push stream.
    Push,

    /// A QPACK encoder instruction stream.
    QpackEncoder,

    /// A QPACK decoder instruction stream.
    QpackDecoder,

    /// A WebTransport unidirectional stream.
    WebTransport,

    /// A client-initiated bidirectional request stream.
    Request,

    /// A reserved or unsupported unidirectional stream.
    Other,
}

/// Frame or QUIC stream-state transition retained in the connection timeline.
#[derive(Debug, Serialize)]
#[serde(tag = "event_type")]
pub(in crate::server) enum Http3EventData {
    /// A decoded HTTP/3 frame.
    Frame {
        /// Frame fields flattened beside the event metadata.
        #[serde(flatten)]
        frame: Frame,
    },

    /// The sender closed this direction cleanly with QUIC FIN.
    Finished,

    /// The sender abruptly terminated this direction.
    Reset {
        /// HTTP/3 application error code supplied to QUIC.
        #[serde(serialize_with = "serialize_quic_varint")]
        error_code: u64,
    },

    /// The receiver requested that its peer stop sending this direction.
    StopSending {
        /// HTTP/3 application error code supplied to QUIC.
        #[serde(serialize_with = "serialize_quic_varint")]
        error_code: u64,
    },
}

/// One timestamped HTTP/3 event observed on a decrypted QUIC stream.
#[derive(Debug, Serialize)]
pub(in crate::server) struct Http3StreamEvent {
    /// Microseconds elapsed since HTTP/3 inspection began.
    pub(in crate::server) elapsed_us: u64,

    /// Event direction relative to Pingly.
    pub(in crate::server) direction: Http3EventDirection,

    /// QUIC stream identifier scoped to this connection.
    #[serde(serialize_with = "serialize_quic_varint")]
    pub(in crate::server) stream_id: u64,

    /// HTTP/3 role of the QUIC stream.
    pub(in crate::server) stream_kind: Http3StreamKind,

    /// Decoded frame or stream-state transition.
    #[serde(flatten)]
    pub(in crate::server) event: Http3EventData,
}

impl Http3StreamEvent {
    fn belongs_to_request(&self, stream_id: u64) -> bool {
        match &self.event {
            Http3EventData::Frame {
                frame: Frame::PriorityUpdate(update),
            } => {
                update.frame_type == pingly::h3::FrameType::PriorityUpdateRequest
                    && update.prioritized_element_id == stream_id
            }
            _ => self.stream_kind != Http3StreamKind::Request || self.stream_id == stream_id,
        }
    }
}

/// Fingerprint inputs can outlive the connection's timeline budget.
enum CapturedEvent {
    Logged(usize),
    Unlogged(Http3EventData),
}

impl CapturedEvent {
    fn resolve<'a>(&'a self, events: &'a Http3EventCapture) -> Option<&'a Http3EventData> {
        match self {
            Self::Logged(index) => Some(&events.get(*index)?.event),
            Self::Unlogged(event) => Some(event),
        }
    }
}

/// Shared bounds for the connection timeline.
#[derive(Default)]
struct Http3CaptureBudget {
    /// Decrypted HTTP/3 bytes admitted to the timeline.
    bytes: AtomicUsize,

    /// Events admitted to the connection timeline.
    events: AtomicUsize,

    /// Set when a frame or connection limit first prevents further capture.
    truncated: AtomicBool,

    /// An opening or trailing field section can exceed the decoder limit before the log fills.
    headers_omitted: AtomicBool,
}

impl Http3CaptureBudget {
    fn accept_bytes(&self, requested: usize) -> usize {
        let accepted = if self.events.load(Ordering::Relaxed) < HTTP3_CAPTURE_MAX_EVENTS {
            reserve_bounded(&self.bytes, requested, HTTP3_CAPTURE_MAX_BYTES)
        } else {
            0
        };
        if accepted < requested {
            self.mark_truncated();
        }
        accepted
    }

    fn admit_event(&self) -> bool {
        if reserve_bounded(&self.events, 1, HTTP3_CAPTURE_MAX_EVENTS) == 1 {
            return true;
        }
        self.mark_truncated();
        false
    }

    fn mark_truncated(&self) {
        self.truncated.store(true, Ordering::Relaxed);
    }
}

/// Connection-level state shared by stream adapters and delayed response analysis.
struct Http3CaptureInner {
    /// Ordered events retained from all inspected streams.
    events: Http3EventCapture,

    /// Monotonic origin used for event timestamps.
    started_at: Instant,

    /// Shared resource limits for this connection.
    budget: Http3CaptureBudget,
}

/// Shared client SETTINGS captured from the HTTP/3 control stream.
#[derive(Clone)]
pub(in crate::server) struct SettingsCapture {
    /// One allocation containing the captured frame and its waiter.
    inner: Arc<SettingsCaptureInner>,
}

/// State shared by SETTINGS inspection and delayed response analysis.
struct SettingsCaptureInner {
    /// First client SETTINGS, even when the control stream arrives after the timeline fills.
    event: OnceLock<CapturedEvent>,

    /// Event storage that owns the indexed SETTINGS frame.
    events: Http3EventCapture,

    /// Wakes a request that arrived before the peer control stream.
    ready: tokio::sync::Notify,
}

impl SettingsCapture {
    /// Creates an empty capture shared by the connection and request handlers.
    fn new(events: Http3EventCapture) -> Self {
        Self {
            inner: Arc::new(SettingsCaptureInner {
                event: OnceLock::new(),
                events,
                ready: tokio::sync::Notify::new(),
            }),
        }
    }

    /// Returns the first client SETTINGS frame, if the control stream has supplied it.
    pub(in crate::server) fn get(&self) -> Option<&SettingsFrame> {
        match self.inner.event.get()?.resolve(&self.inner.events)? {
            Http3EventData::Frame {
                frame: Frame::Settings(frame),
            } => Some(frame),
            _ => None,
        }
    }

    /// Stores the first client SETTINGS and wakes pending request analysis.
    fn set(&self, event: CapturedEvent) {
        if self.inner.event.set(event).is_ok() {
            self.inner.ready.notify_waiters();
        }
    }

    /// Waits until the client SETTINGS frame has been captured.
    pub(super) async fn wait(&self) {
        loop {
            if self.get().is_some() {
                return;
            }

            let notified = self.inner.ready.notified();
            if self.get().is_some() {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Default)]
struct RequestHeaders {
    event: OnceLock<CapturedEvent>,
    /// A reset code, or None for an unread upload stopped by Quinn on drop.
    upload_end: OnceLock<Option<u64>>,
}

/// Shared first HEADERS frame captured from one request stream.
#[derive(Clone)]
pub(in crate::server) struct HeadersCapture {
    /// Stream whose events belong in a request-scoped analysis.
    pub(in crate::server) stream_id: u64,

    /// Opening request HEADERS and the outcome of an early rejection.
    inner: Arc<RequestHeaders>,

    /// Event storage that owns the indexed HEADERS frame.
    events: Http3EventCapture,
}

impl HeadersCapture {
    fn new(events: Http3EventCapture, stream_id: StreamId) -> Self {
        Self {
            stream_id: stream_id.into_inner(),
            inner: Arc::default(),
            events,
        }
    }

    /// Returns the opening request HEADERS frame, when available.
    pub(in crate::server) fn get(&self) -> Option<&HeadersFrame> {
        match self.inner.event.get()?.resolve(&self.events)? {
            Http3EventData::Frame {
                frame: Frame::Headers(frame),
            } => Some(frame),
            _ => None,
        }
    }

    fn set(&self, event: CapturedEvent) {
        let _ = self.inner.event.set(event);
    }
}

/// Active request captures indexed by QUIC stream ID.
type RequestCaptures = Arc<Mutex<HashMap<StreamId, HeadersCapture>>>;

/// Shared connection-level capture state used by inspected QUIC streams.
#[derive(Clone)]
pub(in crate::server) struct Http3Capture {
    /// Event log, monotonic clock, and connection-wide resource budget.
    inner: Arc<Http3CaptureInner>,

    /// First SETTINGS frame from the peer control stream.
    settings: SettingsCapture,

    /// Bounded active request-stream captures indexed by QUIC stream ID.
    requests: RequestCaptures,
}

/// Removes a capture if its request stream ends before response analysis takes ownership.
pub(in crate::server) struct RequestCaptureGuard {
    /// Request stream whose capture is owned by this guard.
    stream_id: StreamId,

    /// Shared capture table updated when the stream is dropped.
    requests: RequestCaptures,
}

impl Drop for RequestCaptureGuard {
    fn drop(&mut self) {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.stream_id);
    }
}

impl Http3Capture {
    /// Creates empty connection-level SETTINGS and request-stream captures.
    pub(in crate::server) fn new() -> Self {
        let events = Arc::new(boxcar::Vec::new());
        Self {
            inner: Arc::new(Http3CaptureInner {
                events: events.clone(),
                started_at: Instant::now(),
                budget: Http3CaptureBudget::default(),
            }),
            settings: SettingsCapture::new(events),
            requests: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns a handle to the connection's client SETTINGS capture.
    pub(in crate::server) fn settings(&self) -> SettingsCapture {
        self.settings.clone()
    }

    /// Returns the shared connection event log.
    pub(in crate::server) fn events(&self) -> Http3EventCapture {
        self.inner.events.clone()
    }

    /// Snapshots initialized event slots without copying their frame data.
    ///
    /// Concurrent `boxcar` writers can finish out of index order, so a count alone cannot map
    /// sparse storage indices to a dense JSON array reliably.
    pub(in crate::server) fn event_snapshot(&self, stream_id: Option<u64>) -> Box<[usize]> {
        self.inner
            .events
            .iter()
            .filter(|(_, event)| stream_id.is_none_or(|id| event.belongs_to_request(id)))
            .map(|(event_index, _)| event_index)
            .collect()
    }

    /// Keep inspecting until a frame or connection limit stops capture. FIN can be recorded
    /// after the byte limit, as long as there are event slots left.
    pub(in crate::server) fn is_active(&self) -> bool {
        !self.inner.budget.truncated.load(Ordering::Relaxed)
    }

    pub(in crate::server) fn is_truncated(&self) -> bool {
        !self.is_active() || self.inner.budget.headers_omitted.load(Ordering::Relaxed)
    }

    /// h3 writes a 431 before dropping the unread request. Record its stream-specific outcome.
    pub(super) fn record_header_rejection(
        &self,
        stream_id: StreamId,
        request: Option<HeadersCapture>,
        response: HeadersFrame,
    ) {
        if request.as_ref().and_then(HeadersCapture::get).is_none() {
            self.inner
                .budget
                .headers_omitted
                .store(true, Ordering::Relaxed);
        }
        self.record_server_frame(stream_id, Frame::Headers(response));
        // After the complete 431 write h3 drops both halves. Quinn finishes the send
        // half first, independently of a reset on the upload.
        self.record_state(
            Http3EventDirection::ServerToClient,
            stream_id,
            Http3StreamKind::Request,
            Http3EventData::Finished,
        );
        if let Some(end) = request
            .as_ref()
            .and_then(|request| request.inner.upload_end.get())
        {
            let (direction, event) = match *end {
                Some(error_code) => (
                    Http3EventDirection::ClientToServer,
                    Http3EventData::Reset { error_code },
                ),
                None => (
                    Http3EventDirection::ServerToClient,
                    Http3EventData::StopSending { error_code: 0 },
                ),
            };
            self.record_state(direction, stream_id, Http3StreamKind::Request, event);
        }
    }

    /// Records a response frame after its complete write to QUIC.
    pub(super) fn record_server_frame(&self, stream_id: StreamId, frame: Frame) {
        let payload_len = frame.payload_len();
        if self.accept_bytes(payload_len) != payload_len {
            return;
        }
        let _ = self.record_frame(
            Http3EventDirection::ServerToClient,
            stream_id,
            Http3StreamKind::Request,
            frame,
        );
    }

    /// Removes and returns the HEADERS capture for `stream_id`.
    pub(super) fn take_headers(&self, stream_id: StreamId) -> Option<HeadersCapture> {
        self.requests().remove(&stream_id)
    }

    pub(in crate::server) fn register_request(
        &self,
        stream_id: StreamId,
    ) -> Option<(HeadersCapture, RequestCaptureGuard)> {
        let mut requests = self.requests();
        if requests.len() >= MAX_REQUEST_STREAMS_PER_CONNECTION {
            return None;
        }

        let headers = HeadersCapture::new(self.events(), stream_id);
        requests.insert(stream_id, headers.clone());
        Some((
            headers,
            RequestCaptureGuard {
                stream_id,
                requests: self.requests.clone(),
            },
        ))
    }

    fn requests(&self) -> MutexGuard<'_, HashMap<StreamId, HeadersCapture>> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn accept_bytes(&self, requested: usize) -> usize {
        self.inner.budget.accept_bytes(requested)
    }

    fn record_frame(
        &self,
        direction: Http3EventDirection,
        stream_id: StreamId,
        stream_kind: Http3StreamKind,
        mut frame: Frame,
    ) -> CapturedEvent {
        if let Frame::Data(data) = &mut frame {
            data.truncate(HTTP3_DATA_PREVIEW_BYTES);
        }
        self.record(
            direction,
            stream_id,
            stream_kind,
            Http3EventData::Frame { frame },
        )
    }

    fn record_state(
        &self,
        direction: Http3EventDirection,
        stream_id: StreamId,
        stream_kind: Http3StreamKind,
        event: Http3EventData,
    ) {
        let _ = self.record(direction, stream_id, stream_kind, event);
    }

    fn record(
        &self,
        direction: Http3EventDirection,
        stream_id: StreamId,
        stream_kind: Http3StreamKind,
        event: Http3EventData,
    ) -> CapturedEvent {
        if !self.inner.budget.admit_event() {
            return CapturedEvent::Unlogged(event);
        }

        let elapsed_us = self
            .inner
            .started_at
            .elapsed()
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        CapturedEvent::Logged(self.inner.events.push(Http3StreamEvent {
            elapsed_us,
            direction,
            stream_id: stream_id.into_inner(),
            stream_kind,
            event,
        }))
    }
}

/// Event destination and immutable identity for one QUIC stream direction.
struct StreamRecorder {
    /// Connection capture that owns the event log.
    capture: Http3Capture,

    /// Direction represented by this recorder.
    direction: Http3EventDirection,

    /// QUIC stream identifier.
    stream_id: StreamId,

    /// HTTP/3 role of the stream.
    stream_kind: Http3StreamKind,

    /// Prevents duplicate FIN events when a future is polled again after completion.
    finished: bool,
}

impl StreamRecorder {
    fn new(
        capture: Http3Capture,
        direction: Http3EventDirection,
        stream_id: StreamId,
        stream_kind: Http3StreamKind,
    ) -> Self {
        Self {
            capture,
            direction,
            stream_id,
            stream_kind,
            finished: false,
        }
    }

    fn record_frame(&self, frame: Frame) -> CapturedEvent {
        self.capture
            .record_frame(self.direction, self.stream_id, self.stream_kind, frame)
    }

    fn record(&self, event: Http3EventData) {
        self.capture
            .record_state(self.direction, self.stream_id, self.stream_kind, event);
    }

    fn finish(&mut self) {
        if !self.finished {
            self.record(Http3EventData::Finished);
            self.finished = true;
        }
    }

    fn terminate(&mut self, direction: Http3EventDirection, event: Http3EventData) {
        if !self.finished {
            self.capture
                .record_state(direction, self.stream_id, self.stream_kind, event);
            self.finished = true;
        }
    }
}

/// Incremental HTTP/3 parser and destinations for fingerprint inputs.
struct ActiveCapture {
    /// Parser selected for a control or request stream.
    parser: Http3Parser,

    /// Reused output allocation for completed frames.
    frames: Vec<Frame>,

    /// First client SETTINGS destination for a control stream.
    settings: Option<SettingsCapture>,

    /// Opening client HEADERS destination for a request stream.
    headers: Option<HeadersCapture>,
}

impl ActiveCapture {
    fn needs_fingerprint(&self) -> bool {
        self.headers.is_some() || self.settings.is_some()
    }
}

/// Optional parser plus stream-state recorder for one QUIC direction.
pub(in crate::server) struct CaptureParser {
    /// Parser disabled after malformed, ignored, or over-limit input.
    active: Option<ActiveCapture>,

    /// Recorder retained after parsing stops so QUIC FIN remains visible.
    recorder: Option<StreamRecorder>,
}

impl CaptureParser {
    pub(in crate::server) fn control(
        capture: Http3Capture,
        direction: Http3EventDirection,
        stream_id: StreamId,
        settings: Option<SettingsCapture>,
    ) -> Self {
        Self {
            active: Some(ActiveCapture {
                parser: Http3Parser::unidirectional(),
                frames: Vec::new(),
                settings,
                headers: None,
            }),
            recorder: Some(StreamRecorder::new(
                capture,
                direction,
                stream_id,
                Http3StreamKind::Other,
            )),
        }
    }

    pub(in crate::server) fn request(
        capture: Http3Capture,
        stream_id: StreamId,
        headers: HeadersCapture,
    ) -> Self {
        Self {
            active: Some(ActiveCapture {
                parser: Http3Parser::request().with_data_preview_limit(HTTP3_DATA_PREVIEW_BYTES),
                frames: Vec::new(),
                settings: None,
                headers: Some(headers),
            }),
            recorder: Some(StreamRecorder::new(
                capture,
                Http3EventDirection::ClientToServer,
                stream_id,
                Http3StreamKind::Request,
            )),
        }
    }

    fn state_only(recorder: StreamRecorder) -> Self {
        Self {
            active: None,
            recorder: Some(recorder),
        }
    }

    fn disabled() -> Self {
        Self {
            active: None,
            recorder: None,
        }
    }

    pub(in crate::server) fn inspect(&mut self, bytes: &[u8]) {
        let (Some(active), Some(recorder)) = (&mut self.active, &mut self.recorder) else {
            return;
        };
        let admitted = if recorder.capture.is_active() {
            recorder.capture.accept_bytes(bytes.len())
        } else {
            0
        };
        let (logged, remaining) = bytes.split_at(admitted);
        let mut result = active.parser.push_into(logged, &mut active.frames);
        let logged_frames = active.frames.len();
        // The budget can end in the middle of the opening HEADERS or SETTINGS. Continue
        // the same bounded parser until that frame is available, without extending the log.
        if !remaining.is_empty() && active.needs_fingerprint() && result.is_ok() {
            result = active.parser.push_into(remaining, &mut active.frames);
        }
        if let Some(stream_type) = active.parser.stream_type() {
            recorder.stream_kind = match stream_type.name {
                StreamTypeName::Control => Http3StreamKind::Control,
                StreamTypeName::Push => Http3StreamKind::Push,
                StreamTypeName::QpackEncoder => Http3StreamKind::QpackEncoder,
                StreamTypeName::QpackDecoder => Http3StreamKind::QpackDecoder,
                StreamTypeName::WebTransport => Http3StreamKind::WebTransport,
                _ => Http3StreamKind::Other,
            };
        }
        for (index, frame) in active.frames.drain(..).enumerate() {
            let is_settings = matches!(frame, Frame::Settings(_));
            let is_headers = matches!(frame, Frame::Headers(_));
            let event = if index < logged_frames {
                recorder.record_frame(frame)
            } else {
                CapturedEvent::Unlogged(Http3EventData::Frame { frame })
            };
            if is_settings {
                if let Some(settings) = active.settings.take() {
                    settings.set(event);
                }
            } else if is_headers {
                if let Some(headers) = active.headers.take() {
                    headers.set(event);
                }
            }
        }

        if let Err(error) = result {
            let budget = &recorder.capture.inner.budget;
            match error {
                Http3ParseError::FrameTooLarge { .. } => budget.mark_truncated(),
                Http3ParseError::Frame(Http3FrameError::FieldSectionTooLarge) => {
                    budget.headers_omitted.store(true, Ordering::Relaxed);
                }
                _ => {}
            }
            tracing::debug!(
                ?error,
                direction = ?recorder.direction,
                stream_id = recorder.stream_id.into_inner(),
                "failed to inspect HTTP/3 stream"
            );
            self.active = None;
            return;
        }

        if active.parser.is_ignored()
            || (!active.needs_fingerprint() && !recorder.capture.is_active())
        {
            self.active = None;
        }
    }

    pub(in crate::server) fn finish(&mut self) {
        if let Some(active) = self.active.take() {
            if let Err(error) = active.parser.finish() {
                if let Some(recorder) = &self.recorder {
                    tracing::debug!(
                        ?error,
                        direction = ?recorder.direction,
                        stream_id = recorder.stream_id.into_inner(),
                        "captured HTTP/3 stream ended with incomplete framing"
                    );
                }
            }
        }
        if let Some(recorder) = &mut self.recorder {
            recorder.finish();
        }
    }

    fn terminate_with_direction(&mut self, direction: Http3EventDirection, event: Http3EventData) {
        if let Some(recorder) = &mut self.recorder {
            recorder.terminate(direction, event);
        }
    }
}

/// H3 QUIC connection wrapper that observes decrypted incoming stream bytes.
pub(super) struct InspectedConnection {
    /// h3-quinn handles control and other unidirectional streams.
    inner: h3_quinn::Connection,
    transport: quinn::Connection,
    incoming: bidi::Streams,
    opening: Option<bidi::Streams>,

    /// Shared destination for control and request stream captures.
    capture: Http3Capture,
}

impl InspectedConnection {
    /// Wraps a Quinn-backed H3 connection with shared capture state.
    pub(super) fn new(transport: quinn::Connection, capture: Http3Capture) -> Self {
        Self {
            inner: h3_quinn::Connection::new(transport.clone()),
            incoming: bidi::incoming(transport.clone()),
            opening: None,
            transport,
            capture,
        }
    }
}

impl<B> Connection<B> for InspectedConnection
where
    B: Buf,
{
    type RecvStream = InspectedRecvStream<h3_quinn::RecvStream>;
    type OpenStreams = Self;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        match Connection::<B>::poll_accept_recv(&mut self.inner, cx) {
            Poll::Ready(Ok(stream)) => {
                let stream_id = RecvStream::recv_id(&stream);
                Poll::Ready(Ok(InspectedRecvStream {
                    inner: stream,
                    read: ReadState::Idle,
                    capture: CaptureParser::control(
                        self.capture.clone(),
                        Http3EventDirection::ClientToServer,
                        stream_id,
                        Some(self.capture.settings()),
                    ),
                    _request_capture: None,
                }))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let (id, send, recv) = ready!(bidi::poll_streams(&mut self.incoming, cx))?;
        let request = self.capture.register_request(id);
        Poll::Ready(Ok(InspectedBidiStream::new(
            id,
            send,
            recv,
            &self.capture,
            request,
        )))
    }

    fn opener(&self) -> Self::OpenStreams {
        Self::new(self.transport.clone(), self.capture.clone())
    }
}

impl<B> OpenStreams<B> for InspectedConnection
where
    B: Buf,
{
    type BidiStream = InspectedBidiStream<B>;
    type SendStream = InspectedSendStream<h3_quinn::SendStream<B>>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let opening = self
            .opening
            .get_or_insert_with(|| bidi::opening(self.transport.clone()));
        let (id, send, recv) =
            ready!(bidi::poll_streams(opening, cx)).map_err(|connection_error| {
                StreamErrorIncoming::ConnectionErrorIncoming { connection_error }
            })?;
        Poll::Ready(Ok(InspectedBidiStream::new(
            id,
            send,
            recv,
            &self.capture,
            None,
        )))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        match OpenStreams::<B>::poll_open_send(&mut self.inner, cx) {
            Poll::Ready(Ok(stream)) => {
                let stream_id = SendStream::send_id(&stream);
                Poll::Ready(Ok(InspectedSendStream {
                    inner: stream,
                    capture: CaptureParser::control(
                        self.capture.clone(),
                        Http3EventDirection::ServerToClient,
                        stream_id,
                        None,
                    ),
                    pending: None,
                }))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        OpenStreams::<B>::close(&mut self.inner, code, reason);
    }
}

/// Both adapters queue writes in `send_data` and flush in `poll_ready` or `poll_finish`.
enum PendingWrite {
    Control(Box<[u8]>),
    Grease(OpaqueFrame),
}

/// Send half that observes control frames, response GREASE, and QUIC stream state.
pub(super) struct InspectedSendStream<S> {
    /// Underlying Quinn send stream.
    inner: S,

    /// Control-stream parser or request-stream state recorder.
    capture: CaptureParser,

    pending: Option<PendingWrite>,
}

impl<S> InspectedSendStream<S> {
    fn record_write(&mut self) {
        match self.pending.take() {
            Some(PendingWrite::Control(bytes)) => self.capture.inspect(&bytes),
            Some(PendingWrite::Grease(grease)) => {
                if let Some(recorder) = &self.capture.recorder {
                    recorder
                        .capture
                        .record_server_frame(recorder.stream_id, Frame::Opaque(grease));
                }
            }
            None => {}
        }
    }
}

impl<B, S: SendStream<B>> SendStream<B> for InspectedSendStream<S>
where
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        match SendStream::poll_ready(&mut self.inner, cx) {
            Poll::Ready(Ok(())) => {
                self.record_write();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.pending = None;
                record_send_termination(&mut self.capture, &error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        let data = data.into();
        let chunk = data.chunk();
        let pending = match &self.capture.recorder {
            Some(recorder) if chunk.len() != data.remaining() || !recorder.capture.is_active() => {
                None
            }
            Some(recorder) if recorder.stream_kind == Http3StreamKind::Request => {
                response_grease(chunk).map(PendingWrite::Grease)
            }
            // h3 encodes the stream type, SETTINGS and GOAWAY inline.
            Some(_) if self.capture.active.is_some() => Some(PendingWrite::Control(chunk.into())),
            _ => None,
        };
        SendStream::send_data(&mut self.inner, data)?;
        self.pending = pending;
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        match SendStream::poll_finish(&mut self.inner, cx) {
            Poll::Ready(Ok(())) => {
                self.record_write();
                self.capture.finish();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.pending = None;
                record_send_termination(&mut self.capture, &error);
                Poll::Ready(Err(error))
            }
            result => result,
        }
    }

    fn reset(&mut self, reset_code: u64) {
        self.pending = None;
        self.capture.terminate_with_direction(
            Http3EventDirection::ServerToClient,
            Http3EventData::Reset {
                error_code: reset_code,
            },
        );
        SendStream::reset(&mut self.inner, reset_code);
    }

    fn send_id(&self) -> StreamId {
        SendStream::send_id(&self.inner)
    }
}

impl<B, S: SendStreamUnframed<B>> SendStreamUnframed<B> for InspectedSendStream<S>
where
    B: Buf,
{
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        SendStreamUnframed::poll_send(&mut self.inner, cx, buffer)
    }
}

/// h3 encodes a complete GREASE frame inline in the first `WriteBuf` chunk. HEADERS and DATA
/// have separate payloads and are already recorded by `send_response`.
/// See [RFC 9114, Section 7.2.8](https://www.rfc-editor.org/rfc/rfc9114#section-7.2.8).
fn response_grease(mut chunk: &[u8]) -> Option<OpaqueFrame> {
    let type_id = VarInt::decode(&mut chunk).ok()?.into_inner();
    let frame_type = FrameType::from(type_id);
    if frame_type != FrameType::Grease {
        return None;
    }
    let length = VarInt::decode(&mut chunk).ok()?.into_inner();
    if length != chunk.len() as u64 {
        return None;
    }
    Some(OpaqueFrame {
        frame_type,
        type_id,
        length: chunk.len(),
        payload: chunk.into(),
    })
}

/// Bidirectional H3 stream that uses the same capture paths before and after splitting.
pub(super) struct InspectedBidiStream<B>
where
    B: Buf,
{
    send: InspectedSendStream<bidi::Response<B>>,
    recv: InspectedRecvStream<bidi::Upload>,
}

impl<B: Buf> InspectedBidiStream<B> {
    fn new(
        id: StreamId,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        capture: &Http3Capture,
        request: Option<(HeadersCapture, RequestCaptureGuard)>,
    ) -> Self {
        let (recv_capture, send_capture, headers, guard) = match request {
            Some((headers, guard)) => {
                let upload = headers.inner.clone();
                (
                    CaptureParser::request(capture.clone(), id, headers),
                    CaptureParser::state_only(StreamRecorder::new(
                        capture.clone(),
                        Http3EventDirection::ServerToClient,
                        id,
                        Http3StreamKind::Request,
                    )),
                    Some(upload),
                    Some(guard),
                )
            }
            None => (
                CaptureParser::disabled(),
                CaptureParser::disabled(),
                None,
                None,
            ),
        };
        Self {
            send: InspectedSendStream {
                inner: bidi::Response {
                    id,
                    stream: send,
                    writing: None,
                },
                capture: send_capture,
                pending: None,
            },
            recv: InspectedRecvStream {
                inner: bidi::Upload {
                    id,
                    stream: recv,
                    headers,
                },
                read: ReadState::Idle,
                capture: recv_capture,
                _request_capture: guard,
            },
        }
    }
}

impl<B> RecvStream for InspectedBidiStream<B>
where
    B: Buf,
{
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B> SendStream<B> for InspectedBidiStream<B>
where
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B> SendStreamUnframed<B> for InspectedBidiStream<B>
where
    B: Buf,
{
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buffer)
    }
}

impl<B> BidiStream<B> for InspectedBidiStream<B>
where
    B: Buf,
{
    type SendStream = InspectedSendStream<bidi::Response<B>>;
    type RecvStream = InspectedRecvStream<bidi::Upload>;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

/// Match h3-quinn's deferred stop while a read is pending.
enum ReadState {
    Idle,
    Pending,
    StopPending(u64),
}

/// Receive half that observes decrypted H3 bytes before forwarding them.
pub(super) struct InspectedRecvStream<S> {
    /// Underlying Quinn receive stream.
    inner: S,

    read: ReadState,

    /// Incremental parser assigned before the stream was split.
    capture: CaptureParser,

    /// Removes an unfinished request capture when this stream is dropped.
    _request_capture: Option<RequestCaptureGuard>,
}

impl<S> InspectedRecvStream<S> {
    fn record_stop(&mut self, error_code: u64) {
        self.capture.terminate_with_direction(
            Http3EventDirection::ServerToClient,
            Http3EventData::StopSending { error_code },
        );
    }
}

impl<S> Drop for InspectedRecvStream<S> {
    fn drop(&mut self) {
        if let ReadState::StopPending(_) = self.read {
            // Cancelling the pending read leaves the implicit stop to Quinn.
            self.record_stop(0);
        }
    }
}

impl<S: RecvStream<Buf = Bytes>> RecvStream for InspectedRecvStream<S> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let Poll::Ready(result) = self.inner.poll_data(cx) else {
            if matches!(self.read, ReadState::Idle) {
                self.read = ReadState::Pending;
            }
            return Poll::Pending;
        };

        if let ReadState::StopPending(code) = self.read {
            self.inner.stop_sending(code);
        }
        match &result {
            Ok(Some(bytes)) => self.capture.inspect(bytes),
            Ok(None) => self.capture.finish(),
            Err(StreamErrorIncoming::StreamTerminated { error_code }) => {
                self.capture.terminate_with_direction(
                    Http3EventDirection::ClientToServer,
                    Http3EventData::Reset {
                        error_code: *error_code,
                    },
                );
            }
            Err(_) => {}
        }
        if let ReadState::StopPending(code) = self.read {
            self.record_stop(code);
        }
        self.read = ReadState::Idle;
        Poll::Ready(result)
    }

    fn stop_sending(&mut self, error_code: u64) {
        match self.read {
            ReadState::Idle => {
                self.inner.stop_sending(error_code);
                self.record_stop(error_code);
            }
            _ => self.read = ReadState::StopPending(error_code),
        }
    }

    fn recv_id(&self) -> StreamId {
        RecvStream::recv_id(&self.inner)
    }
}

fn record_send_termination(capture: &mut CaptureParser, error: &StreamErrorIncoming) {
    if let StreamErrorIncoming::StreamTerminated { error_code } = error {
        capture.terminate_with_direction(
            Http3EventDirection::ClientToServer,
            Http3EventData::StopSending {
                error_code: *error_code,
            },
        );
    }
}

fn reserve_bounded(counter: &AtomicUsize, requested: usize, limit: usize) -> usize {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let accepted = requested.min(limit.saturating_sub(current));
        if accepted == 0 {
            return 0;
        }

        match counter.compare_exchange_weak(
            current,
            current + accepted,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return accepted,
            Err(observed) => current = observed,
        }
    }
}

pub(in crate::server) fn serialize_quic_varint<S>(
    value: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if *value <= JSON_SAFE_INTEGER_MAX {
        serializer.serialize_u64(*value)
    } else {
        serializer.collect_str(value)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use h3::quic::StreamId;
    use pingly::h3::Frame;

    use super::{
        response_grease, CaptureParser, Http3Capture, Http3EventData, Http3EventDirection,
        MAX_REQUEST_STREAMS_PER_CONNECTION,
    };

    #[test]
    fn response_grease_preserves_the_encoded_type_and_payload() {
        // 0x40 is the second reserved frame type, encoded as a two-byte varint.
        let wire = [0x40, 0x40, 0x03, 0x00, 0x01, 0xff];
        let frame = response_grease(&wire).unwrap();
        assert_eq!(frame.type_id, 0x40);
        assert_eq!(frame.payload.as_ref(), &wire[3..]);
        assert!(response_grease(&wire[..5]).is_none());
        assert!(response_grease(&[0x00, 0x00]).is_none());
    }

    #[test]
    fn stream_errors_preserve_quic_codes_in_json() {
        let safe = (1 << 53) - 1;
        let large = (1 << 53) + 1;
        for error_code in [safe, large, quinn::VarInt::MAX.into_inner()] {
            for event in [
                Http3EventData::Reset { error_code },
                Http3EventData::StopSending { error_code },
            ] {
                let value = serde_json::to_value(event).unwrap();
                if error_code == safe {
                    assert_eq!(value["error_code"], error_code);
                } else {
                    assert_eq!(value["error_code"], error_code.to_string());
                }
            }
        }
    }

    #[test]
    fn request_capture_slots_are_bounded_and_released() {
        let capture = Http3Capture::new();
        let mut guards = Vec::with_capacity(MAX_REQUEST_STREAMS_PER_CONNECTION);

        for index in 0..MAX_REQUEST_STREAMS_PER_CONNECTION {
            let stream_id = StreamId::try_from((index * 4) as u64).unwrap();
            let (_, guard) = capture.register_request(stream_id).unwrap();
            guards.push(guard);
        }

        let next = StreamId::try_from((MAX_REQUEST_STREAMS_PER_CONNECTION * 4) as u64).unwrap();
        assert!(capture.register_request(next).is_none());

        let first = StreamId::try_from(0).unwrap();
        let removed = capture.take_headers(first).unwrap();
        let (replacement, replacement_guard) = capture.register_request(next).unwrap();
        assert!(!Arc::ptr_eq(&removed.inner, &replacement.inner));

        drop(replacement_guard);
        drop(guards);
        assert!(capture.requests().is_empty());
    }

    #[tokio::test]
    async fn control_and_request_streams_share_one_bounded_timeline() {
        let capture = Http3Capture::new();
        let settings = capture.settings();
        let waiter = settings.clone();
        let task = tokio::spawn(async move { waiter.wait().await });

        let control_id = StreamId::try_from(2).unwrap();
        let mut control = CaptureParser::control(
            capture.clone(),
            Http3EventDirection::ClientToServer,
            control_id,
            Some(settings.clone()),
        );
        control.inspect(&[0x00, 0x04, 0x00]);
        control.finish();

        task.await.unwrap();
        assert!(settings.get().is_some());

        let request_id = StreamId::try_from(0).unwrap();
        let (headers, _guard) = capture.register_request(request_id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), request_id, headers.clone());
        let mut wire = vec![0x01, 0x03, 0x00, 0x00, 0xd1, 0x00, 0x40, 0x41];
        wire.extend_from_slice(&[0xaa; 65]);
        request.inspect(&wire);
        request.finish();

        assert!(headers.get().is_some());
        assert_eq!(capture.event_snapshot(None).len(), 5);
        assert!(matches!(
            &capture.events().get(3).unwrap().event,
            Http3EventData::Frame {
                frame: Frame::Data(frame)
            } if frame.length == 65 && frame.data.len() == 64 && frame.truncated
        ));
        assert!(
            capture.is_active(),
            "a DATA preview still counts the full frame"
        );
    }

    #[test]
    fn decoded_header_limit_is_reported_before_any_431_write() {
        let capture = Http3Capture::new();
        let id = StreamId::try_from(0).unwrap();
        let (headers, _guard) = capture.register_request(id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), id, headers.clone());
        request.inspect(&crate::server::tests::oversized_headers(26_000));
        assert!(headers.get().is_none());
        assert!(capture.is_truncated());
        assert!(capture.is_active());
    }

    #[test]
    fn oversized_decoded_trailers_mark_truncation_without_stopping_capture() {
        use quinn_proto::coding::Codec;

        let capture = Http3Capture::new();
        let id = StreamId::try_from(0).unwrap();
        let (headers, _guard) = capture.register_request(id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), id, headers.clone());
        request.inspect(&[1, 3, 0, 0, 0xd1]);

        // QPACK static index 29 (accept: */*) expands from one byte to 41 per field.
        let fields = 26_000;
        let mut trailers = vec![1];
        quinn::VarInt::try_from(fields + 2)
            .unwrap()
            .encode(&mut trailers);
        trailers.extend_from_slice(&[0, 0]);
        trailers.extend(std::iter::repeat_n(0xdd, fields));
        request.inspect(&trailers);
        assert!(headers.get().is_some());
        assert!(capture.is_truncated());
        assert!(capture.is_active());

        let next = StreamId::try_from(4).unwrap();
        let (headers, _guard) = capture.register_request(next).unwrap();
        CaptureParser::request(capture.clone(), next, headers).inspect(&[1, 3, 0, 0, 0xd1]);
        assert_eq!(capture.event_snapshot(Some(4)).len(), 1);
    }

    #[test]
    fn oversized_grease_marks_the_timeline_as_truncated() {
        let capture = Http3Capture::new();
        let id = StreamId::try_from(0).unwrap();
        let (headers, _guard) = capture.register_request(id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), id, headers.clone());
        request.inspect(&[1, 3, 0, 0, 0xd1]);
        // The parser sees a 1 MiB + 1 GREASE length before the byte budget is exhausted.
        request.inspect(&[0x21, 0x80, 0x10, 0, 1]);
        assert!(!capture.is_active());
        for _ in 0..64 {
            request.inspect(&[0; 16 * 1024]);
        }
        request.inspect(&[0, 0, 1, 0xaa]); // Last padding byte, then DATA.
        assert!(headers.get().is_some());
        request.finish();
        assert_eq!(capture.events().count(), 2);
    }

    #[test]
    fn response_capture_marks_only_omitted_frames_as_truncated() {
        let id = StreamId::try_from(0).unwrap();
        let grease = || Frame::Opaque(response_grease(&[0x21, 2, 1, 2]).unwrap());
        for remaining in [0, 1, 2] {
            let capture = Http3Capture::new();
            capture.accept_bytes(super::HTTP3_CAPTURE_MAX_BYTES - remaining);
            assert!(capture.is_active());
            capture.record_server_frame(id, grease());
            assert_eq!(capture.is_active(), remaining == 2);
            assert_eq!(capture.events().count(), usize::from(remaining == 2));
        }
    }

    #[test]
    fn the_last_event_slot_does_not_itself_mean_truncation() {
        let capture = Http3Capture::new();
        let id = StreamId::try_from(0).unwrap();
        let (headers, _guard) = capture.register_request(id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), id, headers);
        request.inspect(&[1, 3, 0, 0, 0xd1]);
        for _ in 1..super::HTTP3_CAPTURE_MAX_EVENTS {
            request.inspect(&[0, 0]);
        }
        assert!(capture.is_active());
        request.finish();
        assert!(!capture.is_active());
        assert_eq!(capture.events().count(), super::HTTP3_CAPTURE_MAX_EVENTS);
    }

    #[test]
    fn fingerprint_inputs_survive_timeline_limits() {
        for remaining in [0, 1, 4] {
            let capture = Http3Capture::new();
            capture.accept_bytes(super::HTTP3_CAPTURE_MAX_BYTES - remaining);
            let mut control = CaptureParser::control(
                capture.clone(),
                Http3EventDirection::ClientToServer,
                StreamId::try_from(2).unwrap(),
                Some(capture.settings()),
            );
            control.inspect(&[0, 4]);
            control.inspect(&[0]);
            assert!(capture.settings().get().is_some());

            let id = StreamId::try_from(0).unwrap();
            let (headers, _guard) = capture.register_request(id).unwrap();
            let mut request = CaptureParser::request(capture.clone(), id, headers.clone());
            request.inspect(&[1, 3]);
            request.inspect(&[0, 0, 0xd1, 0, 0]);
            assert!(headers.get().is_some());
            assert!(request.active.is_none());
            assert!(!capture.is_active());
            assert_eq!(capture.events().count(), usize::from(remaining >= 3));
        }
    }

    #[test]
    fn opening_headers_survive_the_last_event_slot_going_to_grease() {
        let capture = Http3Capture::new();
        let id = StreamId::try_from(0).unwrap();
        let (headers, _guard) = capture.register_request(id).unwrap();
        let mut request = CaptureParser::request(capture.clone(), id, headers.clone());
        for _ in 1..super::HTTP3_CAPTURE_MAX_EVENTS {
            request.inspect(&[0x21, 0]);
        }
        request.inspect(&[0x21, 0, 1, 3, 0, 0, 0xd1]);
        assert!(headers.get().is_some());
        let next = StreamId::try_from(4).unwrap();
        let (headers, _next_guard) = capture.register_request(next).unwrap();
        let mut request = CaptureParser::request(capture.clone(), next, headers.clone());
        request.inspect(&[1, 3, 0, 0, 0xd1]);
        assert!(headers.get().is_some());
        assert_eq!(capture.events().count(), super::HTTP3_CAPTURE_MAX_EVENTS);
    }
}
