//! Stream adapters that retain protocol bytes for delayed analysis.
//!
//! Each adapter forwards reads and writes unchanged. Capture work on the I/O path is limited to
//! bounded buffering and incremental framing.

use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    task::{self, Poll},
    time::Instant,
};

use bytes::{Buf, BytesMut};
use pin_project_lite::pin_project;
pub use pingly::tls::{ClientHello, ClientHelloBuffer};
use pingly::{
    h1::Http1HeadBuffer,
    h2::{frame, frame::Frame, HTTP2_CLIENT_PREFACE},
};
use serde::Serialize;
use tokio::io::{self, AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::server::TlsStream;

/// Shared storage for one raw HTTP/1 request head.
pub type Http1RequestCapture = Arc<OnceLock<Http1HeadBuffer>>;

/// Shared HTTP/2 events and the request streams waiting to be claimed by Hyper.
#[derive(Clone, Default)]
pub struct Http2Capture(Arc<Http2CaptureInner>);

#[derive(Default)]
struct Http2CaptureInner {
    /// Complete frames retained in observed order.
    events: boxcar::Vec<Http2FrameEvent>,

    /// Opening request HEADERS events not yet handed to Hyper.
    pending_requests: Mutex<PendingRequests>,

    /// First gap in each direction's timeline.
    client_gap: OnceLock<Http2CaptureGap>,
    server_gap: OnceLock<Http2CaptureGap>,
}

#[derive(Default)]
struct PendingRequests {
    last_stream_id: u32,
    openings: VecDeque<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Http2CaptureGap {
    ByteLimit,
    FrameLimit,
    HeaderLimit,
    ParseError,
}

#[derive(Serialize)]
pub(super) struct Http2CaptureStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<Http2CaptureGap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<Http2CaptureGap>,
}

// ===== impl Http2Capture =====

impl Http2Capture {
    fn record_gap(&self, direction: Http2FrameDirection, reason: Http2CaptureGap) {
        let gap = match direction {
            Http2FrameDirection::ClientToServer => &self.0.client_gap,
            Http2FrameDirection::ServerToClient => &self.0.server_gap,
        };
        let _ = gap.set(reason);
    }

    pub(super) fn status(&self) -> Option<Http2CaptureStatus> {
        let client = self.0.client_gap.get().copied();
        let server = self.0.server_gap.get().copied();
        (client.is_some() || server.is_some()).then_some(Http2CaptureStatus { client, server })
    }

    #[inline]
    pub(super) fn count(&self) -> usize {
        self.0.events.count()
    }

    #[inline]
    pub(super) fn get(&self, index: usize) -> Option<&Http2FrameEvent> {
        self.0.events.get(index)
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (usize, &Http2FrameEvent)> {
        self.0.events.iter()
    }

    pub(super) fn push(&self, event: Http2FrameEvent) {
        let event_index = self.0.events.push(event);
        let Some(event) = self.get(event_index) else {
            return;
        };
        match (event.direction, &event.frame) {
            (Http2FrameDirection::ClientToServer, Frame::Headers(headers)) => {
                let mut pending = self.pending_requests();
                // Only the first HEADERS can open a stream, even if trailers contain
                // pseudo-fields. https://www.rfc-editor.org/rfc/rfc9113#section-5.1.1
                if headers.stream_id.is_multiple_of(2)
                    || headers.stream_id <= pending.last_stream_id
                {
                    return;
                }
                pending.last_stream_id = headers.stream_id;
                // h2 rejects this at HEADERS, before dispatch. A length error on
                // subsequent DATA instead resets a request that is already queued.
                if headers.flags.contains(frame::HeadersFlagName::EndStream)
                    && headers
                        .header_value(b"content-length")
                        .is_some_and(|value| value.iter().any(|&digit| digit != b'0'))
                {
                    return;
                }
                if headers.header_value(b":method").is_some() {
                    pending.openings.push_back(event_index);
                }
            }
            // h2 may respond directly (431) or refuse a stream before dispatch.
            // Other resets can arrive while Hyper still has the request queued.
            (Http2FrameDirection::ServerToClient, Frame::Headers(headers)) => {
                self.discard_request(headers.stream_id);
            }
            (Http2FrameDirection::ServerToClient, Frame::RstStream(reset))
                if reset.error_code.name == frame::ErrorCodeName::RefusedStream =>
            {
                self.discard_request(reset.stream_id);
            }
            _ => {}
        }
    }

    fn discard_request(&self, stream_id: u32) {
        self.pending_requests().openings.retain(|&index| {
            self.get(index)
                .is_some_and(|event| event.frame.stream_id() != stream_id)
        });
    }

    /// Claims requests in dispatch order while the server's refusals are observable.
    pub(super) fn claim_request_stream(
        &self,
        predicate: impl Fn(&Http2FrameEvent) -> bool,
    ) -> Option<u32> {
        let mut pending = self.pending_requests();
        let matches = |&index: &usize| self.get(index).is_some_and(&predicate);
        let position = pending.openings.iter().position(matches)?;
        let index = pending.openings.remove(position)?;
        if self.0.server_gap.get().is_some() {
            // A missing REFUSED_STREAM can leave a rejected opening ahead of a retry.
            // Retire indistinguishable candidates together instead of shifting the error
            // onto the next request. A missing client opening can hide the retry itself.
            let remaining = pending.openings.len();
            pending.openings.retain(|index| !matches(index));
            if pending.openings.len() != remaining || self.0.client_gap.get().is_some() {
                return None;
            }
        }
        self.get(index).map(|event| event.frame.stream_id())
    }

    fn pending_requests(&self) -> MutexGuard<'_, PendingRequests> {
        self.0
            .pending_requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Direction of an HTTP/2 frame relative to Pingly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Http2FrameDirection {
    /// A frame sent by the client to Pingly.
    ClientToServer,

    /// A frame sent by Pingly to the client.
    ServerToClient,
}

/// One timestamped HTTP/2 frame observed on the decrypted connection.
#[derive(Debug, Serialize)]
pub struct Http2FrameEvent {
    /// Microseconds elapsed since HTTP/2 inspection began.
    pub elapsed_us: u64,

    /// Frame direction relative to Pingly.
    pub direction: Http2FrameDirection,

    /// Decoded frame fields and retained payload bytes.
    #[serde(flatten)]
    pub frame: Frame,
}

const HTTP2_CAPTURE_MAX_BYTES: usize = 1024 * 1024;
const HTTP2_CAPTURE_MAX_FRAMES: usize = 512;
const HTTP2_DATA_PREVIEW_BYTES: usize = 64;

#[derive(Default)]
struct Http2CaptureBudget {
    /// Number of bytes admitted to this direction's capture buffer.
    bytes: usize,

    /// Number of complete wire frames observed.
    frames: usize,

    /// Whether this direction no longer needs inspection.
    stopped: bool,
}

impl Http2CaptureBudget {
    #[inline]
    fn is_active(&self) -> bool {
        !self.stopped
    }

    fn accept_bytes(&mut self, requested: usize) -> usize {
        if self.stopped {
            return 0;
        }

        let accepted = requested.min(HTTP2_CAPTURE_MAX_BYTES.saturating_sub(self.bytes));
        self.bytes += accepted;
        accepted
    }

    #[inline]
    fn byte_limit_reached(&self) -> bool {
        self.bytes >= HTTP2_CAPTURE_MAX_BYTES
    }

    #[inline]
    fn stop(&mut self) {
        self.stopped = true;
    }
}

/// Incremental parser and resource budget for one HTTP/2 wire direction.
struct Http2WireCapture {
    /// Bytes waiting for a complete preface or frame.
    buffer: BytesMut,

    /// Stateful frame and HPACK decoder for this direction.
    parser: frame::FrameParser,

    /// One entry per peer SETTINGS, including those without HEADER_TABLE_SIZE.
    pending_table_sizes: VecDeque<Option<u32>>,

    /// Whether the expected client connection preface has been consumed.
    preface_complete: bool,

    /// Bounds retained bytes and parsing work for this direction.
    budget: Http2CaptureBudget,
}

impl Http2WireCapture {
    fn client() -> Self {
        Self::new(true)
    }

    fn server() -> Self {
        Self::new(false)
    }

    fn new(expects_preface: bool) -> Self {
        Self {
            buffer: BytesMut::new(),
            parser: frame::FrameParser::with_header_limit(HTTP2_CAPTURE_MAX_BYTES),
            pending_table_sizes: VecDeque::new(),
            preface_complete: !expects_preface,
            budget: Http2CaptureBudget::default(),
        }
    }

    fn inspect(
        &mut self,
        bytes: &[u8],
        direction: Http2FrameDirection,
        started_at: Instant,
        capture: &Http2Capture,
        peer: &mut Self,
    ) {
        if !self.budget.is_active() || bytes.is_empty() {
            return;
        }

        let admitted = self.budget.accept_bytes(bytes.len());
        self.buffer.extend_from_slice(&bytes[..admitted]);
        if !self.consume_preface() {
            capture.record_gap(direction, Http2CaptureGap::ParseError);
            self.stop();
            return;
        }

        while self.preface_complete && !self.buffer.is_empty() {
            if self.budget.frames == HTTP2_CAPTURE_MAX_FRAMES {
                capture.record_gap(direction, Http2CaptureGap::FrameLimit);
                self.stop();
                return;
            }
            let (consumed, frame) = match self.parser.parse(&self.buffer) {
                Ok(outcome) => (outcome.consumed(), outcome.into_frame()),
                Err(error) => {
                    tracing::debug!(?error, ?direction, "failed to parse captured HTTP/2 frame");
                    if matches!(error.source, frame::FrameError::HeaderLimitExceeded) {
                        capture.record_gap(direction, Http2CaptureGap::HeaderLimit);
                        self.stop();
                        return;
                    }
                    capture.record_gap(direction, Http2CaptureGap::ParseError);
                    (error.consumed, None)
                }
            };
            if consumed == 0 {
                break;
            }
            self.buffer.advance(consumed.min(self.buffer.len()));

            self.budget.frames += 1;
            if let Some(mut frame) = frame {
                if let Frame::Settings(settings) = &frame {
                    // The encoder's new limit takes effect on its ACK, before the next
                    // field block. https://www.rfc-editor.org/rfc/rfc9113#section-4.3.1
                    if settings.is_ack() {
                        if let Some(Some(size)) = self.pending_table_sizes.pop_front() {
                            self.parser.set_max_header_table_size(size);
                        }
                    } else if peer.budget.is_active() {
                        let size =
                            settings.settings.iter().rev().find_map(|setting| {
                                match setting.value() {
                                    (1, value) => Some(value),
                                    _ => None,
                                }
                            });
                        peer.pending_table_sizes.push_back(size);
                    }
                }
                if let Frame::Data(data) = &mut frame {
                    data.truncate(HTTP2_DATA_PREVIEW_BYTES);
                }
                let elapsed_us = started_at.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                capture.push(Http2FrameEvent {
                    elapsed_us,
                    direction,
                    frame,
                });
            }
        }

        // Reaching a limit exactly at a frame boundary does not lose an event.
        let incomplete = !self.buffer.is_empty() || self.parser.is_waiting_for_continuation();
        if self.budget.byte_limit_reached() && (admitted < bytes.len() || incomplete) {
            capture.record_gap(direction, Http2CaptureGap::ByteLimit);
            self.stop();
        } else if self.budget.frames == HTTP2_CAPTURE_MAX_FRAMES && incomplete {
            capture.record_gap(direction, Http2CaptureGap::FrameLimit);
            self.stop();
        }
    }

    fn consume_preface(&mut self) -> bool {
        if self.preface_complete {
            return true;
        }

        let prefix_len = self.buffer.len().min(HTTP2_CLIENT_PREFACE.len());
        if self.buffer[..prefix_len] != HTTP2_CLIENT_PREFACE[..prefix_len] {
            return false;
        }
        if prefix_len == HTTP2_CLIENT_PREFACE.len() {
            self.buffer.advance(HTTP2_CLIENT_PREFACE.len());
            self.preface_complete = true;
        }

        true
    }

    fn stop(&mut self) {
        self.budget.stop();
        self.buffer = BytesMut::new();
        self.pending_table_sizes.clear();
        self.parser.reset();
    }
}

/// HTTP stream selected after TLS ALPN negotiation.
///
/// Both variants implement [`AsyncRead`] and [`AsyncWrite`] by forwarding operations to their
/// wrapped TLS stream.
#[allow(clippy::large_enum_variant)]
pub enum Inspector<S> {
    /// HTTP/1 stream with request-head capture.
    Http1(Http1Inspector<S>),

    /// HTTP/2 stream with frame capture.
    Http2(Http2Inspector<S>),
}

impl<I> AsyncRead for Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Inspector::Http1(inspector) => Pin::new(inspector).poll_read(cx, buf),
            Inspector::Http2(inspector) => Pin::new(inspector).poll_read(cx, buf),
        }
    }
}

impl<I> AsyncWrite for Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Inspector::Http1(inspector) => Pin::new(inspector).poll_write(cx, buf),
            Inspector::Http2(inspector) => Pin::new(inspector).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Inspector::Http1(inspector) => Pin::new(inspector).poll_flush(cx),
            Inspector::Http2(inspector) => Pin::new(inspector).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Inspector::Http1(inspector) => Pin::new(inspector).poll_shutdown(cx),
            Inspector::Http2(inspector) => Pin::new(inspector).poll_shutdown(cx),
        }
    }
}

pin_project! {
    /// Stream wrapper that retains the first TLS ClientHello while forwarding all I/O.
    pub struct TlsInspector<I> {
        // Accepted TCP stream.
        #[pin]
        inner: I,

        // Bounded TLS-record capture removed after the handshake.
        client_hello: Option<ClientHelloBuffer>,
    }
}

impl<I> TlsInspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Wraps an accepted stream with ClientHello capture.
    pub fn new(inner: I) -> Self {
        Self {
            inner,
            client_hello: Some(ClientHelloBuffer::new()),
        }
    }

    /// Takes the buffered ClientHello capture.
    ///
    /// Later calls return `None`.
    #[inline]
    #[must_use]
    pub fn client_hello(&mut self) -> Option<ClientHelloBuffer> {
        self.client_hello.take()
    }
}

impl<I> AsyncRead for TlsInspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let len = buf.filled().len();
        let this = self.project();
        let poll = this.inner.poll_read(cx, buf);

        if let Some(client_hello) = this.client_hello {
            if !client_hello.is_complete() && !client_hello.is_invalid() && !client_hello.is_full()
            {
                client_hello.extend(&buf.filled()[len..]);
            }
        }

        poll
    }
}

impl<I> AsyncWrite for TlsInspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

pin_project! {
    /// A TLS stream wrapper that captures an HTTP/1 request head for delayed analysis.
    ///
    /// The read path only locates the empty line ending the field section. Field validation and
    /// owned model construction are deferred until the response is built. HTTP/1 message framing
    /// is defined by
    /// [RFC 9112, Section 2.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.1).
    pub struct Http1Inspector<I> {
        // TLS stream forwarded to Hyper.
        #[pin]
        inner: TlsStream<TlsInspector<I>>,

        // Request bytes retained until the head completes or reaches its limit.
        capture: Option<Http1HeadBuffer>,

        // Completed raw head shared with response analysis.
        request_capture: Http1RequestCapture,
    }
}

impl<I> Http1Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Wraps a TLS stream with bounded HTTP/1 request-head capture.
    #[inline]
    pub fn new(inner: TlsStream<TlsInspector<I>>) -> Self {
        Self {
            inner,
            capture: Some(Http1HeadBuffer::request()),
            request_capture: Arc::new(OnceLock::new()),
        }
    }

    /// Returns the raw HTTP/1 request head shared with delayed analysis.
    #[inline]
    pub fn request_capture(&self) -> Http1RequestCapture {
        self.request_capture.clone()
    }
}

impl<I> AsyncRead for Http1Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.project();
        let prev_len = buf.filled().len();
        let poll = this.inner.poll_read(cx, buf);

        let new_data = &buf.filled()[prev_len..];
        if !new_data.is_empty() {
            if let Some(capture) = this.capture.as_mut() {
                capture.extend(new_data);
            }

            let capture_ready = this
                .capture
                .as_ref()
                .is_some_and(|capture| capture.is_complete() || capture.is_full());
            if capture_ready {
                if let Some(capture) = this.capture.take() {
                    if this.request_capture.set(capture).is_err() {
                        tracing::debug!("HTTP/1 request head was already captured");
                    }
                }
            }
        }

        poll
    }
}

impl<I> AsyncWrite for Http1Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

pin_project! {
    /// TLS stream wrapper that captures a bounded, bidirectional HTTP/2 frame timeline.
    ///
    /// Client and server directions keep separate HPACK state. Reads and writes continue normally
    /// after either direction reaches its byte or frame limit.
    pub struct Http2Inspector<I> {
        // TLS stream forwarded to Hyper.
        #[pin]
        inner: TlsStream<TlsInspector<I>>,

        // Incremental parser for client-to-server frames.
        inbound: Http2WireCapture,

        // Incremental parser for server-to-client frames.
        outbound: Http2WireCapture,

        // Complete frame events shared with delayed response analysis.
        capture: Http2Capture,

        // Monotonic origin used for event timestamps in both directions.
        started_at: Instant,
    }
}

impl<I> Http2Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Wraps a TLS stream with bounded HTTP/2 frame capture.
    #[inline]
    pub fn new(inner: TlsStream<TlsInspector<I>>) -> Self {
        Self {
            inner,
            inbound: Http2WireCapture::client(),
            outbound: Http2WireCapture::server(),
            capture: Http2Capture::default(),
            started_at: Instant::now(),
        }
    }

    /// Returns shared storage for captured HTTP/2 frame events.
    #[inline]
    pub fn capture(&self) -> Http2Capture {
        self.capture.clone()
    }
}

impl<I> AsyncRead for Http2Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let len = buf.filled().len();
        let this = self.project();
        let poll = this.inner.poll_read(cx, buf);
        let new_data = &buf.filled()[len..];
        this.inbound.inspect(
            new_data,
            Http2FrameDirection::ClientToServer,
            *this.started_at,
            this.capture,
            this.outbound,
        );

        poll
    }
}

impl<I> AsyncWrite for Http2Inspector<I>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        match this.inner.poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                if let Some(written_bytes) = buf.get(..written) {
                    this.outbound.inspect(
                        written_bytes,
                        Http2FrameDirection::ServerToClient,
                        *this.started_at,
                        this.capture,
                        this.inbound,
                    );
                } else {
                    tracing::debug!(written, available = buf.len(), "invalid AsyncWrite result");
                }
                Poll::Ready(Ok(written))
            }
            poll => poll,
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use pingly::h2::{Frame, FrameParser, HTTP2_CLIENT_PREFACE};

    use super::{
        Http2Capture, Http2CaptureBudget, Http2CaptureGap, Http2FrameDirection::*,
        Http2WireCapture, HTTP2_CAPTURE_MAX_BYTES, HTTP2_CAPTURE_MAX_FRAMES,
    };

    #[test]
    fn http2_capture_is_incremental_bidirectional_and_bounded() {
        let mut budget = Http2CaptureBudget::default();

        assert_eq!(
            budget.accept_bytes(HTTP2_CAPTURE_MAX_BYTES - 1),
            HTTP2_CAPTURE_MAX_BYTES - 1
        );
        assert_eq!(budget.accept_bytes(usize::MAX), 1);
        assert!(budget.byte_limit_reached());
        assert_eq!(budget.accept_bytes(1), 0);

        let capture = Http2Capture::default();
        let started_at = Instant::now();
        let settings = [0, 0, 6, 0x04, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0];
        let mut client_bytes = HTTP2_CLIENT_PREFACE.to_vec();
        client_bytes.extend_from_slice(&settings);
        client_bytes.extend_from_slice(&[0, 0, 2, 0x01, 0x05, 0, 0, 0, 1, 0x82, 0x84]);

        let mut client = Http2WireCapture::client();
        let mut server = Http2WireCapture::server();
        for chunk in client_bytes.chunks(7) {
            client.inspect(chunk, ClientToServer, started_at, &capture, &mut server);
        }
        assert_eq!(capture.claim_request_stream(|_| true), Some(1));
        let headers = [
            0, 0, 0, 4, 1, 0, 0, 0, 0, 0, 0, 5, 0x01, 0x04, 0, 0, 0, 1, 0x3f, 0xe1, 0xff, 0x03,
            0x88,
        ];
        server.inspect(&headers, ServerToClient, started_at, &capture, &mut client);

        assert_eq!(capture.count(), 4);
        assert!(matches!(
            capture.get(0).map(|event| &event.frame),
            Some(Frame::Settings(_))
        ));
        assert_eq!(
            capture.get(3).map(|event| event.direction),
            Some(ServerToClient)
        );
        assert!(matches!(
            capture.get(3).map(|event| &event.frame),
            Some(Frame::Headers(_))
        ));
    }

    #[test]
    fn only_dispatchable_opening_headers_can_be_claimed_once() {
        let capture = Http2Capture::default();
        let observe = |direction, ty, flags, stream_id, payload: &[u8]| {
            capture.push(super::Http2FrameEvent {
                elapsed_us: 0,
                direction,
                frame: Frame::try_from((ty, flags, stream_id, payload)).unwrap(),
            });
        };
        // POST / with content-length: 1. Stream 1 ends in its opening HEADERS,
        // while stream 3 is already queued when the DATA length check fails.
        let post = b"\x83\x87\x84\x0f\x0d\x01\x31";
        observe(ClientToServer, 1, 5, 1, post);
        observe(ClientToServer, 1, 4, 3, post);
        observe(ClientToServer, 0, 1, 3, &[]);
        observe(ServerToClient, 3, 0, 3, &1u32.to_be_bytes());
        observe(ClientToServer, 1, 4, 5, post);
        observe(ServerToClient, 3, 0, 5, &7u32.to_be_bytes());
        observe(ClientToServer, 1, 4, 7, post);
        assert_eq!(capture.claim_request_stream(|_| true), Some(3));
        assert_eq!(capture.claim_request_stream(|_| true), Some(7));
        // Even malformed trailers with pseudo-fields must never open a second request.
        observe(ClientToServer, 1, 5, 7, b"\x82\x87\x84");
        observe(ClientToServer, 1, 5, 9, b"\x83\x87\x84\x0f\x0d\x02\x30\x30");
        assert_eq!(capture.claim_request_stream(|_| true), Some(9));
        assert_eq!(capture.claim_request_stream(|_| true), None);
        assert_eq!(capture.count(), 9);
    }

    #[test]
    fn gaps_in_both_directions_prevent_claiming_a_stale_opening() {
        let capture = Http2Capture::default();
        capture.record_gap(ServerToClient, Http2CaptureGap::ByteLimit);
        capture.push(super::Http2FrameEvent {
            elapsed_us: 0,
            direction: ClientToServer,
            frame: Frame::try_from((1, 5, 1, &[0x82, 0x87, 0x84][..])).unwrap(),
        });
        capture.record_gap(ClientToServer, Http2CaptureGap::FrameLimit);
        assert_eq!(capture.claim_request_stream(|_| true), None);
        assert_eq!(capture.count(), 1);
    }

    #[test]
    fn table_size_changes_wait_for_the_corresponding_settings_ack() {
        let capture = Http2Capture::default();
        let now = Instant::now();
        let mut client = Http2WireCapture::client();
        let mut server = Http2WireCapture::server();
        let mut input = HTTP2_CLIENT_PREFACE.to_vec();
        input.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        input.extend_from_slice(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        client.inspect(&input, ClientToServer, now, &capture, &mut server);

        // The first ACK covers empty SETTINGS. An HPACK size update to 16 is still valid.
        let ack = [0, 0, 0, 4, 1, 0, 0, 0, 0];
        let fields = [0, 0, 2, 1, 4, 0, 0, 0, 1, 0x30, 0x88];
        let response = [ack.as_slice(), &fields].concat();
        server.inspect(&response, ServerToClient, now, &capture, &mut client);
        assert!(capture.status().is_none());
        assert!(matches!(capture.get(3).unwrap().frame, Frame::Headers(_)));
        // The second ACK lowers the limit to zero before the following HEADERS.
        server.inspect(&response, ServerToClient, now, &capture, &mut client);
        assert_eq!(capture.count(), 5);
        assert_eq!(
            capture.status().unwrap().server,
            Some(Http2CaptureGap::ParseError)
        );
    }

    #[test]
    fn capture_reports_only_missing_data_and_keeps_the_peer_active() {
        let capture = Http2Capture::default();
        let now = Instant::now();
        let mut client = Http2WireCapture::client();
        let mut server = Http2WireCapture::server();
        let ping = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut input = HTTP2_CLIENT_PREFACE.to_vec();
        input.extend(ping.repeat(HTTP2_CAPTURE_MAX_FRAMES));
        client.inspect(&input, ClientToServer, now, &capture, &mut server);
        assert!(capture.status().is_none());
        client.inspect(&ping, ClientToServer, now, &capture, &mut server);
        assert_eq!(capture.count(), HTTP2_CAPTURE_MAX_FRAMES);
        let snapshot = capture.status().unwrap();
        assert_eq!(snapshot.client, Some(Http2CaptureGap::FrameLimit));

        server.inspect(&ping, ServerToClient, now, &capture, &mut client);
        assert_eq!(capture.count(), HTTP2_CAPTURE_MAX_FRAMES + 1);
        server.budget.bytes = HTTP2_CAPTURE_MAX_BYTES - 1;
        server.inspect(&ping, ServerToClient, now, &capture, &mut client);
        assert_eq!(snapshot.server, None);
        assert_eq!(
            capture.status().unwrap().server,
            Some(Http2CaptureGap::ByteLimit)
        );
    }

    #[test]
    fn decoded_header_limit_stops_only_that_direction() {
        let capture = Http2Capture::default();
        let mut client = Http2WireCapture::client();
        let mut server = Http2WireCapture::server();
        server.parser = FrameParser::with_header_limit(1);
        let fields = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
        server.inspect(
            &fields,
            ServerToClient,
            Instant::now(),
            &capture,
            &mut client,
        );
        assert_eq!(
            capture.status().unwrap().server,
            Some(Http2CaptureGap::HeaderLimit)
        );
        assert!(!server.budget.is_active());
        assert!(client.budget.is_active());
    }
}
