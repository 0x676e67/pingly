//! Incremental parsing for decrypted HTTP/3 message directions and unidirectional streams.

use bytes::{Buf, BytesMut};

use super::frame::{
    decode_field_section, parse_data, parse_headers, parse_priority_update, parse_settings, Frame,
    FrameType, HeaderField, Http3FrameError, OpaqueFrame, StreamType, StreamTypeName,
};
use crate::{quic::varint, tls::HexBytes};

const DEFAULT_BUFFER_CAPACITY: usize = 2048;
const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
const DEFAULT_MAX_FIELD_SECTION_SIZE: u64 = 1024 * 1024;

/// Errors returned while parsing one decrypted HTTP/3 stream.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Http3ParseError {
    /// A finite input ended inside a stream type, frame header, or payload.
    #[error("incomplete HTTP/3 stream input")]
    IncompleteInput {
        /// Bytes retained for a future parser call.
        buffered_bytes: usize,

        /// Whether a unidirectional stream type is still incomplete.
        waiting_for_stream_type: bool,
    },

    /// A declared frame length exceeds the parser's configured bound.
    #[error("HTTP/3 frame length {length} exceeds the configured limit {limit}")]
    FrameTooLarge {
        /// Declared frame payload length.
        length: u64,

        /// Maximum accepted frame payload length.
        limit: usize,
    },

    /// A frame length could not be represented by this platform.
    #[error("HTTP/3 frame length exceeds the platform limit")]
    LengthOverflow,

    /// The first control-stream frame was not SETTINGS.
    #[error("the HTTP/3 control stream must begin with SETTINGS")]
    ExpectedSettings,

    /// A control stream contained more than one SETTINGS frame.
    #[error("the HTTP/3 control stream contains a second SETTINGS frame")]
    DuplicateSettingsFrame,

    /// The first request or response frame was not HEADERS.
    #[error("an HTTP/3 message direction must begin with HEADERS")]
    ExpectedHeaders,

    /// A response has missing, invalid, or misplaced pseudo-header fields.
    #[error("invalid HTTP/3 response pseudo-headers")]
    InvalidResponsePseudoHeaders,

    /// A server-only unidirectional stream type was opened by the client.
    ///
    /// See [RFC 9114, Section 6.2.2](https://www.rfc-editor.org/rfc/rfc9114#section-6.2.2).
    #[error("HTTP/3 stream type {type_id} is not valid for a client-initiated stream")]
    UnexpectedStreamType {
        /// Numeric unidirectional stream type found on the wire.
        type_id: u64,
    },
    /// A known frame appeared on a stream where RFC 9114 forbids it.
    #[error("HTTP/3 frame type {type_id} is not valid on this stream")]
    UnexpectedFrame {
        /// Numeric frame type found on the wrong stream.
        type_id: u64,
    },

    /// A complete frame payload was malformed.
    #[error(transparent)]
    Frame(#[from] Http3FrameError),
}

/// An incremental HTTP/3 error together with frames completed before it.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct Http3PushError {
    /// Frames completed before malformed input stopped parsing.
    completed_frames: Vec<Frame>,

    /// Protocol error that stopped parsing.
    #[source]
    error: Http3ParseError,
}

impl Http3PushError {
    /// Returns frames completed before parsing stopped.
    pub fn completed_frames(&self) -> &[Frame] {
        &self.completed_frames
    }

    /// Returns the protocol error that stopped parsing.
    pub const fn error(&self) -> &Http3ParseError {
        &self.error
    }

    /// Consumes this error and returns its completed frames and protocol error.
    pub fn into_parts(self) -> (Vec<Frame>, Http3ParseError) {
        (self.completed_frames, self.error)
    }

    fn into_error(self) -> Http3ParseError {
        self.error
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    Request,

    Response { connect: bool },

    Unidirectional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageState {
    Initial,

    Body,

    NoContent,

    ResetContent,

    Tunnel,

    Trailers,
}

/// Incrementally parses frames from one decrypted HTTP/3 QUIC stream.
///
/// Use [`Self::request`] for the client direction of a request stream, [`Self::response`] or
/// [`Self::connect_response`] for its server direction, and
/// [`Self::unidirectional`] when the input begins with a unidirectional stream-type varint.
/// QPACK encoder and decoder streams are identified and ignored because they do not contain
/// HTTP/3 frames.
#[derive(Debug)]
pub struct Http3Parser {
    /// Bytes retained until a stream type or complete frame is available.
    buffer: BytesMut,

    /// Whether this parser handles a request, response, or unidirectional stream.
    kind: StreamKind,

    /// Decoded type of a unidirectional stream.
    stream_type: Option<StreamType>,

    /// Whether a non-control unidirectional stream has been identified.
    ignored: bool,

    /// Number of complete HTTP/3 frames consumed from this stream.
    frame_count: usize,

    /// Current HTTP message section on a request or response direction.
    message_state: MessageState,

    /// Maximum accepted frame payload size.
    max_frame_size: usize,

    /// Maximum decoded QPACK field-section size.
    max_field_section_size: u64,

    /// Maximum DATA bytes copied from each frame while preserving its original length.
    data_preview_limit: usize,
}

impl Http3Parser {
    /// Creates a parser for a client bidirectional request stream.
    pub fn request() -> Self {
        Self::request_with_capacity(DEFAULT_BUFFER_CAPACITY)
    }

    /// Creates a request-stream parser with the requested initial allocation.
    pub fn request_with_capacity(capacity: usize) -> Self {
        Self::request_with_capacity_and_limits(
            capacity,
            DEFAULT_MAX_FRAME_SIZE,
            DEFAULT_MAX_FIELD_SECTION_SIZE,
        )
    }

    /// Creates a request-stream parser with custom frame and field-section limits.
    pub fn request_with_limits(max_frame_size: usize, max_field_section_size: u64) -> Self {
        Self::request_with_capacity_and_limits(
            DEFAULT_BUFFER_CAPACITY.min(max_frame_size),
            max_frame_size,
            max_field_section_size,
        )
    }

    /// Creates a request-stream parser with explicit allocation and resource limits.
    pub fn request_with_capacity_and_limits(
        capacity: usize,
        max_frame_size: usize,
        max_field_section_size: u64,
    ) -> Self {
        Self::with_capacity_and_limits(
            StreamKind::Request,
            capacity,
            max_frame_size,
            max_field_section_size,
        )
    }

    /// Creates a response parser for methods other than CONNECT.
    /// Use [`Self::connect_response`] when a successful response opens a tunnel.
    pub fn response() -> Self {
        Self::response_with_capacity(DEFAULT_BUFFER_CAPACITY)
    }

    /// Parses a CONNECT response. After [any 2xx](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6),
    /// including 204, DATA carries tunnel bytes.
    /// See [RFC 9114, Section 4.4](https://www.rfc-editor.org/rfc/rfc9114#section-4.4).
    pub fn connect_response() -> Self {
        Self {
            kind: StreamKind::Response { connect: true },
            ..Self::response()
        }
    }

    /// Creates a response parser with the requested initial allocation.
    pub fn response_with_capacity(capacity: usize) -> Self {
        Self::response_with_capacity_and_limits(
            capacity,
            DEFAULT_MAX_FRAME_SIZE,
            DEFAULT_MAX_FIELD_SECTION_SIZE,
        )
    }

    /// Creates a response parser with custom frame and field-section limits.
    pub fn response_with_limits(max_frame_size: usize, max_field_section_size: u64) -> Self {
        Self::response_with_capacity_and_limits(
            DEFAULT_BUFFER_CAPACITY.min(max_frame_size),
            max_frame_size,
            max_field_section_size,
        )
    }

    /// Creates a response parser with explicit allocation and resource limits.
    pub fn response_with_capacity_and_limits(
        capacity: usize,
        max_frame_size: usize,
        max_field_section_size: u64,
    ) -> Self {
        Self::with_capacity_and_limits(
            StreamKind::Response { connect: false },
            capacity,
            max_frame_size,
            max_field_section_size,
        )
    }

    /// Creates a parser for a client-initiated unidirectional stream.
    pub fn unidirectional() -> Self {
        Self::unidirectional_with_capacity(DEFAULT_BUFFER_CAPACITY)
    }

    /// Creates a unidirectional-stream parser with the requested initial allocation.
    pub fn unidirectional_with_capacity(capacity: usize) -> Self {
        Self::unidirectional_with_capacity_and_limits(
            capacity,
            DEFAULT_MAX_FRAME_SIZE,
            DEFAULT_MAX_FIELD_SECTION_SIZE,
        )
    }

    /// Creates a unidirectional-stream parser with custom frame and field-section limits.
    pub fn unidirectional_with_limits(max_frame_size: usize, max_field_section_size: u64) -> Self {
        Self::unidirectional_with_capacity_and_limits(
            DEFAULT_BUFFER_CAPACITY.min(max_frame_size),
            max_frame_size,
            max_field_section_size,
        )
    }

    /// Creates a unidirectional-stream parser with explicit allocation and resource limits.
    pub fn unidirectional_with_capacity_and_limits(
        capacity: usize,
        max_frame_size: usize,
        max_field_section_size: u64,
    ) -> Self {
        Self::with_capacity_and_limits(
            StreamKind::Unidirectional,
            capacity,
            max_frame_size,
            max_field_section_size,
        )
    }

    fn with_capacity_and_limits(
        kind: StreamKind,
        capacity: usize,
        max_frame_size: usize,
        max_field_section_size: u64,
    ) -> Self {
        Self {
            buffer: BytesMut::with_capacity(capacity),
            kind,
            stream_type: None,
            ignored: false,
            frame_count: 0,
            message_state: MessageState::Initial,
            max_frame_size,
            max_field_section_size,
            data_preview_limit: usize::MAX,
        }
    }

    /// Limits retained DATA payloads while preserving each frame's original length.
    ///
    /// This is useful for bounded protocol capture. Other frame types and parser limits are
    /// unchanged.
    pub fn with_data_preview_limit(mut self, limit: usize) -> Self {
        self.data_preview_limit = limit;
        self
    }

    /// Returns the current allocation capacity.
    pub fn capacity(&self) -> usize {
        self.buffer.capacity()
    }

    /// Returns the configured maximum encoded frame payload size.
    pub const fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    /// Returns the configured maximum decoded QPACK field-section size.
    pub const fn max_field_section_size(&self) -> u64 {
        self.max_field_section_size
    }

    /// Appends a chunk and returns every frame completed by it.
    ///
    /// # Errors
    ///
    /// Returns [`Http3PushError`] when a complete stream type or frame violates HTTP/3 rules.
    /// Frames completed earlier in the same chunk remain available on the error.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Frame>, Http3PushError> {
        let mut frames = Vec::new();
        if let Err(error) = self.push_into(data, &mut frames) {
            return Err(Http3PushError {
                completed_frames: frames,
                error,
            });
        }
        Ok(frames)
    }

    /// Appends a chunk and writes completed frames into `output`.
    ///
    /// # Errors
    ///
    /// Returns an error when a stream type or frame is invalid, a frame exceeds the configured
    /// limit, or a decoded length cannot be represented safely.
    pub fn push_into(
        &mut self,
        data: &[u8],
        output: &mut Vec<Frame>,
    ) -> Result<usize, Http3ParseError> {
        let initial_len = output.len();
        if self.ignored {
            return Ok(0);
        }
        self.buffer.extend_from_slice(data);

        if self.kind == StreamKind::Unidirectional && self.stream_type.is_none() {
            let Some((type_id, consumed)) = varint::decode(&self.buffer) else {
                return Ok(0);
            };
            self.buffer.advance(consumed);
            let stream_type = StreamType::from(type_id);
            self.stream_type = Some(stream_type);
            if stream_type.name == StreamTypeName::Push {
                self.buffer.clear();
                return Err(Http3ParseError::UnexpectedStreamType { type_id });
            }
            self.ignored = stream_type.name != StreamTypeName::Control;
            if self.ignored {
                self.buffer.clear();
                return Ok(0);
            }
        }

        while let Some((type_id, type_len)) = varint::decode(&self.buffer) {
            let Some((length, length_len)) = varint::decode(&self.buffer[type_len..]) else {
                break;
            };
            if length > self.max_frame_size as u64 {
                self.buffer.clear();
                return Err(Http3ParseError::FrameTooLarge {
                    length,
                    limit: self.max_frame_size,
                });
            }
            let length = usize::try_from(length).map_err(|_| Http3ParseError::LengthOverflow)?;
            let header_len = type_len
                .checked_add(length_len)
                .ok_or(Http3ParseError::LengthOverflow)?;
            let frame_len = header_len
                .checked_add(length)
                .ok_or(Http3ParseError::LengthOverflow)?;
            let Some(payload) = self.buffer.get(header_len..frame_len) else {
                break;
            };

            let frame = match self.parse_frame(type_id, payload) {
                Ok(frame) => frame,
                Err(error) => {
                    self.buffer.advance(frame_len);
                    return Err(error);
                }
            };
            self.buffer.advance(frame_len);
            if let Frame::Headers(headers) = &frame {
                self.record_headers(&headers.headers)?;
            }
            self.frame_count = self.frame_count.saturating_add(1);
            output.push(frame);
        }

        Ok(output.len() - initial_len)
    }

    /// Returns the decoded unidirectional stream type, if available.
    pub const fn stream_type(&self) -> Option<StreamType> {
        self.stream_type
    }

    /// Returns whether this is a non-control unidirectional stream with no HTTP/3 frames.
    pub const fn is_ignored(&self) -> bool {
        self.ignored
    }

    /// Returns bytes retained for a future parser call.
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Returns whether no partial stream type, frame header, or payload remains.
    pub fn is_idle(&self) -> bool {
        if self.ignored {
            return true;
        }
        let stream_type_complete =
            self.kind != StreamKind::Unidirectional || self.stream_type.is_some();
        stream_type_complete && self.buffer.is_empty()
    }

    /// Verifies that finite input has a complete and valid stream prefix.
    ///
    /// # Errors
    ///
    /// Returns an error when input remains incomplete, a request lacks initial HEADERS, a response
    /// lacks final HEADERS, a control stream lacks SETTINGS, or the client opened a server-only
    /// stream.
    pub fn finish(&self) -> Result<(), Http3ParseError> {
        if !self.is_idle() {
            return Err(Http3ParseError::IncompleteInput {
                buffered_bytes: self.buffer.len(),
                waiting_for_stream_type: self.kind == StreamKind::Unidirectional
                    && self.stream_type.is_none(),
            });
        }

        if self.ignored {
            return Ok(());
        }

        match self.kind {
            StreamKind::Request | StreamKind::Response { .. }
                if self.message_state == MessageState::Initial =>
            {
                Err(Http3ParseError::ExpectedHeaders)
            }
            StreamKind::Unidirectional => match self.stream_type {
                Some(stream_type) if stream_type.name == StreamTypeName::Push => {
                    Err(Http3ParseError::UnexpectedStreamType {
                        type_id: stream_type.id,
                    })
                }
                Some(stream_type)
                    if stream_type.name == StreamTypeName::Control && self.frame_count == 0 =>
                {
                    Err(Http3ParseError::ExpectedSettings)
                }
                _ => Ok(()),
            },
            StreamKind::Request | StreamKind::Response { .. } => Ok(()),
        }
    }

    /// Drops buffered input and resets this parser for another stream of the same kind.
    pub fn clear(&mut self) {
        self.buffer.clear();
        self.stream_type = None;
        self.ignored = false;
        self.frame_count = 0;
        self.message_state = MessageState::Initial;
    }

    fn parse_frame(&self, type_id: u64, payload: &[u8]) -> Result<Frame, Http3ParseError> {
        let frame_type = FrameType::from(type_id);
        if frame_type.is_http2_reserved() {
            return Err(Http3ParseError::UnexpectedFrame { type_id });
        }

        match self.kind {
            StreamKind::Unidirectional => {
                if self.frame_count == 0 && frame_type != FrameType::Settings {
                    return Err(Http3ParseError::ExpectedSettings);
                }
                if frame_type == FrameType::Settings && self.frame_count > 0 {
                    return Err(Http3ParseError::DuplicateSettingsFrame);
                }
                // RFC 9114, Section 7.2 forbids DATA, HEADERS, and PUSH_PROMISE on a control
                // stream: <https://www.rfc-editor.org/rfc/rfc9114#section-7.2>
                if matches!(
                    frame_type,
                    FrameType::Data | FrameType::Headers | FrameType::PushPromise
                ) {
                    return Err(Http3ParseError::UnexpectedFrame { type_id });
                }
            }
            StreamKind::Request | StreamKind::Response { .. } => {
                // Connection-level frames are forbidden on request streams. PUSH_PROMISE is
                // allowed only in the server-to-client direction. ORIGIN and PRIORITY_UPDATE are
                // control-stream extensions:
                // <https://www.rfc-editor.org/rfc/rfc9114#section-7.2>
                // <https://www.rfc-editor.org/rfc/rfc9412#section-2>
                // <https://www.rfc-editor.org/rfc/rfc9218#section-7.2>
                if matches!(
                    frame_type,
                    FrameType::CancelPush
                        | FrameType::Settings
                        | FrameType::GoAway
                        | FrameType::Origin
                        | FrameType::MaxPushId
                        | FrameType::PriorityUpdateRequest
                        | FrameType::PriorityUpdatePush
                ) {
                    return Err(Http3ParseError::UnexpectedFrame { type_id });
                }
                if self.message_state == MessageState::Tunnel
                    && matches!(frame_type, FrameType::Headers | FrameType::PushPromise)
                {
                    return Err(Http3ParseError::UnexpectedFrame { type_id });
                }
                if frame_type == FrameType::PushPromise {
                    if self.kind == StreamKind::Request {
                        return Err(Http3ParseError::UnexpectedFrame { type_id });
                    }
                    // Keep the original payload after validating both parts of the promise.
                    // <https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5>
                    let (_, id_len) =
                        varint::decode(payload).ok_or(Http3FrameError::IncompletePushId)?;
                    decode_field_section(&payload[id_len..], self.max_field_section_size)?;
                }
                match (self.message_state, frame_type) {
                    (MessageState::Initial, FrameType::Data) => {
                        return Err(Http3ParseError::ExpectedHeaders);
                    }
                    (MessageState::NoContent | MessageState::ResetContent, FrameType::Data)
                        if payload.is_empty() => {}
                    (MessageState::ResetContent, FrameType::Data)
                    | (
                        MessageState::NoContent | MessageState::Trailers,
                        FrameType::Data | FrameType::Headers,
                    ) => {
                        return Err(Http3ParseError::UnexpectedFrame { type_id });
                    }
                    _ => {}
                }
            }
        }

        match frame_type {
            FrameType::Data => Ok(Frame::Data(parse_data(payload, self.data_preview_limit))),
            FrameType::Headers => parse_headers(payload, self.max_field_section_size)
                .map(Frame::Headers)
                .map_err(Into::into),
            FrameType::Settings => parse_settings(payload)
                .map(Frame::Settings)
                .map_err(Into::into),
            FrameType::PriorityUpdateRequest | FrameType::PriorityUpdatePush => {
                parse_priority_update(frame_type, payload)
                    .map(Frame::PriorityUpdate)
                    .map_err(Into::into)
            }
            _ => Ok(Frame::Opaque(OpaqueFrame {
                frame_type,
                type_id,
                length: payload.len(),
                payload: HexBytes::from(payload),
            })),
        }
    }

    fn record_headers(&mut self, headers: &[HeaderField]) -> Result<(), Http3ParseError> {
        let mut fields = headers.iter();
        let next = match (self.kind, self.message_state) {
            (StreamKind::Response { connect }, MessageState::Initial) => {
                let status = fields
                    .next()
                    .filter(|field| field.name.as_ref() == b":status")
                    .ok_or(Http3ParseError::InvalidResponsePseudoHeaders)?;
                // HTTP/3 has no protocol upgrade: <https://www.rfc-editor.org/rfc/rfc9114#section-4.5>
                match status.value.as_ref() {
                    b"101" => return Err(Http3ParseError::InvalidResponsePseudoHeaders),
                    [b'1', b'0'..=b'9', b'0'..=b'9'] => MessageState::Initial,
                    [b'2', b'0'..=b'9', b'0'..=b'9'] if connect => MessageState::Tunnel,
                    b"204" | b"304" => MessageState::NoContent,
                    b"205" => MessageState::ResetContent,
                    [b'2'..=b'5', b'0'..=b'9', b'0'..=b'9'] => MessageState::Body,
                    _ => return Err(Http3ParseError::InvalidResponsePseudoHeaders),
                }
            }
            (_, MessageState::Initial) => MessageState::Body,
            _ => MessageState::Trailers,
        };
        if matches!(self.kind, StreamKind::Response { .. })
            && fields.any(|field| field.name.starts_with(b":"))
        {
            return Err(Http3ParseError::InvalidResponsePseudoHeaders);
        }
        self.message_state = next;
        Ok(())
    }
}

impl Default for Http3Parser {
    fn default() -> Self {
        Self::request()
    }
}

/// Parses a complete decrypted HTTP/3 request stream.
///
/// The stream must contain its initial HEADERS frame as required by [RFC 9114, Section 4.1](https://www.rfc-editor.org/rfc/rfc9114#section-4.1).
///
/// # Errors
///
/// Returns an error when the stream is incomplete, violates frame ordering or placement rules,
/// exceeds default limits, or contains a malformed frame or QPACK field section.
pub fn parse_request_stream(data: &[u8]) -> Result<Vec<Frame>, Http3ParseError> {
    parse_complete(Http3Parser::request(), data)
}

/// Parses a complete decrypted HTTP/3 response to a request other than CONNECT.
/// Use [`parse_connect_response_stream`] for CONNECT requests.
///
/// Informational responses may precede one final response. Each response must begin with a
/// `:status` pseudo-header. Trailers cannot contain pseudo-headers.
/// [204](https://www.rfc-editor.org/rfc/rfc9110#section-15.3.5) and
/// [304](https://www.rfc-editor.org/rfc/rfc9110#section-15.4.5) allow neither content nor trailers.
/// [205](https://www.rfc-editor.org/rfc/rfc9110#section-15.3.6) forbids content but allows trailers.
/// PUSH_PROMISE retains its opaque payload after checking the push ID and QPACK field section.
/// See [RFC 9114, Section 4.3](https://www.rfc-editor.org/rfc/rfc9114#section-4.3).
///
/// # Errors
///
/// Returns an error when the stream is incomplete, violates frame ordering or placement rules,
/// exceeds default limits, or contains a malformed frame or QPACK field section.
pub fn parse_response_stream(data: &[u8]) -> Result<Vec<Frame>, Http3ParseError> {
    parse_complete(Http3Parser::response(), data)
}

/// Parses a complete CONNECT response, including tunnel DATA after a successful 2xx.
/// Other final statuses follow the usual [response rules](parse_response_stream).
///
/// # Errors
///
/// Returns a response parsing error for malformed input, including HEADERS or PUSH_PROMISE
/// after the tunnel opens.
pub fn parse_connect_response_stream(data: &[u8]) -> Result<Vec<Frame>, Http3ParseError> {
    parse_complete(Http3Parser::connect_response(), data)
}

/// Parses a complete client-initiated unidirectional stream, including its stream-type varint.
///
/// Control streams must start with SETTINGS, and the server-only Push stream type is rejected.
/// See [RFC 9114, Section 6.2](https://www.rfc-editor.org/rfc/rfc9114#section-6.2).
///
/// # Errors
///
/// Returns an error when the stream type or frame sequence is invalid, input is incomplete,
/// default limits are exceeded, or a frame payload is malformed.
pub fn parse_unidirectional_stream(data: &[u8]) -> Result<Vec<Frame>, Http3ParseError> {
    parse_complete(Http3Parser::unidirectional(), data)
}

fn parse_complete(mut parser: Http3Parser, data: &[u8]) -> Result<Vec<Frame>, Http3ParseError> {
    let frames = parser.push(data).map_err(Http3PushError::into_error)?;
    parser.finish()?;
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::{
        parse_connect_response_stream, parse_request_stream, parse_response_stream,
        parse_unidirectional_stream, Http3ParseError, Http3Parser,
    };
    use crate::{
        h3::{Frame, FrameType, Http3FrameError, SettingValue},
        quic::varint,
    };

    #[test]
    fn configured_constructors_apply_limits_before_input() {
        let mut frame_limited = Http3Parser::request_with_limits(2, 64);
        assert!(frame_limited.capacity() >= 2);
        assert_eq!(frame_limited.max_frame_size(), 2);
        assert_eq!(frame_limited.max_field_section_size(), 64);

        let error = frame_limited.push(&[0x01, 0x03]).unwrap_err();
        assert_eq!(
            error.error(),
            &Http3ParseError::FrameTooLarge {
                length: 3,
                limit: 2,
            }
        );

        let parser = Http3Parser::unidirectional_with_capacity_and_limits(4096, 32, 16);
        assert!(parser.capacity() >= 4096);
        assert_eq!(parser.max_frame_size(), 32);
        assert_eq!(parser.max_field_section_size(), 16);
    }

    #[test]
    fn configured_field_section_limit_reaches_qpack_decoder() {
        let headers = [0x01, 0x03, 0x00, 0x00, 0xd1];
        let mut parser = Http3Parser::request_with_limits(64, 1);

        let error = parser.push(&headers).unwrap_err();
        assert_eq!(
            error.error(),
            &Http3ParseError::Frame(Http3FrameError::FieldSectionTooLarge)
        );

        let mut parser = Http3Parser::request_with_limits(64, 64);
        assert!(matches!(
            parser.push(&headers).unwrap().as_slice(),
            [Frame::Headers(_)]
        ));
    }

    #[test]
    fn control_stream_settings_accept_arbitrary_chunks() {
        let mut input = vec![0x00, 0x04, 0x05, 0x01];
        input.extend_from_slice(&[0x80, 0x01, 0x00, 0x00]);
        let mut parser = Http3Parser::unidirectional();
        let mut frames = Vec::new();

        for chunk in input.chunks(2) {
            parser.push_into(chunk, &mut frames).unwrap();
        }

        parser.finish().unwrap();
        let Frame::Settings(frame) = &frames[0] else {
            panic!("expected SETTINGS");
        };
        assert_eq!(frame.settings[0].value, SettingValue::Number(65_536));
    }

    #[test]
    fn control_stream_accepts_empty_priority_updates_and_following_frames() {
        for (type_id, target) in [(0x0f_0700, 0), (0x0f_0701, 1)] {
            let mut input = vec![0x00, 0x04, 0x00];
            varint::encode(type_id, &mut input).unwrap();
            input.extend_from_slice(&[0x01, target, 0x21, 0x00]);

            let frames = parse_unidirectional_stream(&input).unwrap();
            let [Frame::Settings(_), Frame::PriorityUpdate(update), Frame::Opaque(next)] =
                frames.as_slice()
            else {
                panic!("expected SETTINGS, PRIORITY_UPDATE, and GREASE");
            };
            assert_eq!(update.frame_type, FrameType::from(type_id));
            assert_eq!(update.prioritized_element_id, u64::from(target));
            assert!(update.priority.is_empty());
            assert_eq!(next.frame_type, FrameType::Grease);

            let json = serde_json::to_value(&frames).unwrap();
            assert_eq!(serde_json::from_value::<Vec<Frame>>(json).unwrap(), frames);
        }
    }

    #[test]
    fn request_and_response_directions_decode_message_frames() {
        let mut block = BytesMut::from(&[0x00, 0x00, 0xd1, 0x51, 0x0a][..]);
        block.extend_from_slice(b"/api/http3");
        block.extend_from_slice(&[0x5f, 0x50, 0x0b]);
        block.extend_from_slice(b"pingly-test");

        let mut input = Vec::new();
        varint::encode(1, &mut input).unwrap();
        varint::encode(block.len() as u64, &mut input).unwrap();
        input.extend_from_slice(&block);

        let frames = parse_request_stream(&input).unwrap();
        let Frame::Headers(frame) = &frames[0] else {
            panic!("expected HEADERS");
        };

        assert_eq!(&*frame.headers[0].name, b":method");
        assert_eq!(&*frame.headers[1].name, b":path");
        assert_eq!(&*frame.headers[2].value, b"pingly-test");

        let mut informational_block = BytesMut::new();
        qpack::encode_stateless(
            &mut informational_block,
            [qpack::HeaderField::from((
                b":status".as_slice(),
                b"103".as_slice(),
            ))],
        )
        .unwrap();
        let mut response = Vec::new();
        varint::encode(1, &mut response).unwrap();
        varint::encode(informational_block.len() as u64, &mut response).unwrap();
        response.extend_from_slice(&informational_block);

        let mut response_block = BytesMut::new();
        qpack::encode_stateless(
            &mut response_block,
            [qpack::HeaderField::from((
                b":status".as_slice(),
                b"200".as_slice(),
            ))],
        )
        .unwrap();
        varint::encode(1, &mut response).unwrap();
        varint::encode(response_block.len() as u64, &mut response).unwrap();
        response.extend_from_slice(&response_block);
        response.extend_from_slice(&[0x00, 0x03, b'o', b'k', b'!']);

        let frames = parse_response_stream(&response).unwrap();
        assert!(matches!(
            &frames[0],
            Frame::Headers(frame) if frame.headers[0].value.as_ref() == b"103"
        ));
        assert!(matches!(
            &frames[1],
            Frame::Headers(frame) if frame.headers[0].value.as_ref() == b"200"
        ));
        assert!(matches!(
            &frames[2],
            Frame::Data(frame) if frame.data.as_bytes() == b"ok!"
        ));
    }

    #[test]
    fn response_requires_a_single_leading_status() {
        let missing = [0x01, 0x02, 0x00, 0x00];
        let early_hints = [0x01, 0x03, 0x00, 0x00, 0xd8];
        let duplicate = [0x01, 0x04, 0x00, 0x00, 0xd9, 0xd9];
        let misplaced = [0x01, 0x04, 0x00, 0x00, 0xc7, 0xd9];
        for response in [
            missing.as_slice(),
            &[&early_hints[..], &missing].concat(),
            &duplicate,
            &misplaced,
        ] {
            assert_eq!(
                parse_response_stream(response),
                Err(Http3ParseError::InvalidResponsePseudoHeaders)
            );
        }
        for status in [b"101", b"600", b"2xx"] {
            // Literal value with QPACK static name reference 25 (:status).
            let mut response = vec![0x01, 0x08, 0x00, 0x00, 0x5f, 0x0a, 0x03];
            response.extend_from_slice(status);
            assert_eq!(
                parse_response_stream(&response),
                Err(Http3ParseError::InvalidResponsePseudoHeaders)
            );
        }
    }

    #[test]
    fn connect_allows_tunnel_data_after_a_204_response() {
        let response = [1, 4, 0, 0, 0xff, 1, 0, 1, b'x'];
        assert_eq!(
            parse_response_stream(&response),
            Err(Http3ParseError::UnexpectedFrame { type_id: 0 })
        );
        let mut parser = Http3Parser::connect_response();
        let mut frames = parser.push(&response[..6]).unwrap();
        let data = parser.push(&response[6..]).unwrap();
        parser.finish().unwrap();
        assert!(matches!(&data[0], Frame::Data(frame) if frame.data.as_bytes() == b"x"));
        frames.extend(data);
        assert_eq!(parse_connect_response_stream(&response).unwrap(), frames);

        parser.clear();
        let early_hints = [1, 3, 0, 0, 0xd8];
        parser.push(&early_hints).unwrap();
        assert_eq!(parser.finish(), Err(Http3ParseError::ExpectedHeaders));
        assert_eq!(parser.push(&response).unwrap(), frames);
        parser.finish().unwrap();
    }

    #[test]
    fn connect_switches_to_a_tunnel_only_on_success() {
        let ok = [1, 3, 0, 0, 0xd9];
        let etag = [1, 7, 0, 0, 0x57, 3, b'"', b'a', b'"'];
        for frame in [&etag[..], &[5, 0]] {
            assert_eq!(
                parse_connect_response_stream(&[&ok[..], frame].concat()),
                Err(Http3ParseError::UnexpectedFrame {
                    type_id: frame[0].into()
                })
            );
        }
        let not_modified = [1, 3, 0, 0, 0xda];
        assert_eq!(
            parse_connect_response_stream(&[&not_modified[..], &[0, 1, b'x']].concat()),
            Err(Http3ParseError::UnexpectedFrame { type_id: 0 })
        );
        let not_found = [1, 3, 0, 0, 0xdb];
        assert!(parse_connect_response_stream(&[&not_found[..], &etag].concat()).is_ok());
    }

    #[test]
    fn responses_without_content_reject_body_bytes_and_trailers() {
        let not_modified = [1, 3, 0, 0, 0xda];
        let no_content = [1, 4, 0, 0, 0xff, 1];
        let data = [0, 1, b'x'];
        let etag = [1, 7, 0, 0, 0x57, 3, b'"', b'a', b'"'];
        for headers in [&not_modified[..], &no_content] {
            assert!(parse_response_stream(headers).is_ok());
            for frame in [&data[..], &etag] {
                let mut parser = Http3Parser::response();
                parser.push(headers).unwrap();
                assert_eq!(
                    parser.push(frame).unwrap_err().error(),
                    &Http3ParseError::UnexpectedFrame {
                        type_id: frame[0].into()
                    }
                );
            }
            // Neither an extension nor an empty DATA frame adds content.
            assert!(parse_response_stream(&[headers, &[0x21, 0, 0, 0]].concat()).is_ok());
        }
    }

    #[test]
    fn reset_content_rejects_content_but_allows_trailers_and_connect_tunnels() {
        // QPACK static name reference 25 (:status) with a literal value.
        let headers = [1, 8, 0, 0, 0x5f, 0x0a, 3, b'2', b'0', b'5'];
        let body = [&headers[..], &[0, 1, b'x']].concat();
        assert_eq!(
            parse_response_stream(&body),
            Err(Http3ParseError::UnexpectedFrame { type_id: 0 })
        );
        assert!(parse_connect_response_stream(&body).is_ok());

        let empty_data_and_trailers = [0, 0, 1, 7, 0, 0, 0x57, 3, b'"', b'a', b'"'];
        assert!(parse_response_stream(&[&headers[..], &empty_data_and_trailers].concat()).is_ok());
    }

    #[test]
    fn response_push_promise_requires_a_push_id_and_bounded_field_section() {
        let ok = [1, 3, 0, 0, 0xd9];
        for (payload, error) in [
            (&[][..], Http3FrameError::IncompletePushId),
            (&[0x40], Http3FrameError::IncompletePushId),
            (&[0], Http3FrameError::QpackDecompression),
            (&[0, 0], Http3FrameError::QpackDecompression),
            (&[0, 0, 0, 0xff], Http3FrameError::QpackDecompression),
        ] {
            let mut response = vec![5, payload.len() as u8];
            response.extend_from_slice(payload);
            response.extend_from_slice(&ok);
            assert_eq!(
                parse_response_stream(&response),
                Err(Http3ParseError::Frame(error))
            );
        }

        // Push ID 64 followed by a stateless GET request.
        let promise = [5, 10, 0x40, 0x40, 0, 0, 0xd1, 0xd7, 0x50, 1, b'a', 0xc1];
        let response = [&promise[..], &ok].concat();
        let frames = parse_response_stream(&response).unwrap();
        assert!(matches!(&frames[0], Frame::Opaque(frame)
            if frame.frame_type == FrameType::PushPromise && frame.payload.as_bytes() == &promise[2..]));
        let mut parser = Http3Parser::response_with_limits(64, 64);
        assert_eq!(
            parser.push(&promise).unwrap_err().error(),
            &Http3ParseError::Frame(Http3FrameError::FieldSectionTooLarge)
        );
    }

    #[test]
    fn response_trailers_forbid_pseudo_headers() {
        let ok = [0x01, 0x03, 0x00, 0x00, 0xd9];
        let data = [0x00, 0x01, b'x'];
        let method = [0x01, 0x03, 0x00, 0x00, 0xd1];
        let etag = [0x01, 0x07, 0x00, 0x00, 0x57, 0x03, b'"', b'a', b'"'];
        let error = Http3Parser::response()
            .push(&[ok, ok].concat())
            .unwrap_err();
        assert_eq!(error.completed_frames().len(), 1);
        assert_eq!(
            error.error(),
            &Http3ParseError::InvalidResponsePseudoHeaders
        );
        assert_eq!(
            parse_response_stream(&[&ok[..], &data, &method].concat()),
            Err(Http3ParseError::InvalidResponsePseudoHeaders)
        );
        assert!(parse_response_stream(&[&ok[..], &data, &etag].concat()).is_ok());
    }

    #[test]
    fn request_stream_allows_extension_frames_before_headers() {
        let input = [0x21, 0x00, 0x01, 0x03, 0x00, 0x00, 0xd1];

        let frames = parse_request_stream(&input).unwrap();

        assert!(matches!(
            &frames[0],
            Frame::Opaque(frame) if frame.type_id == 0x21 && frame.frame_type == FrameType::Grease
        ));
        assert!(matches!(&frames[1], Frame::Headers(_)));
    }

    #[test]
    fn registered_frames_obey_client_stream_locations() {
        let control_with_data = [0x00, 0x04, 0x00, 0x00, 0x00];
        assert_eq!(
            parse_unidirectional_stream(&control_with_data).unwrap_err(),
            Http3ParseError::UnexpectedFrame { type_id: 0 }
        );

        for type_id in [0x03, 0x04, 0x05, 0x07, 0x0c, 0x0d, 0x0f_0700, 0x0f_0701] {
            let mut input = Vec::new();
            varint::encode(type_id, &mut input).unwrap();
            input.push(0x00);
            assert_eq!(
                parse_request_stream(&input).unwrap_err(),
                Http3ParseError::UnexpectedFrame { type_id }
            );
        }
        for type_id in [0x02, 0x06, 0x08, 0x09] {
            let input = [type_id as u8, 0x00];
            assert_eq!(
                parse_request_stream(&input).unwrap_err(),
                Http3ParseError::UnexpectedFrame { type_id }
            );
        }

        let data_after_trailers = [
            0x01, 0x03, 0x00, 0x00, 0xd1, 0x01, 0x03, 0x00, 0x00, 0xd1, 0x00, 0x00,
        ];
        assert_eq!(
            parse_request_stream(&data_after_trailers).unwrap_err(),
            Http3ParseError::UnexpectedFrame { type_id: 0 }
        );
    }

    #[test]
    fn non_control_unidirectional_streams_are_identified_and_ignored() {
        let frames = parse_unidirectional_stream(&[0x02, 0xff, 0xff]).unwrap();
        assert!(frames.is_empty());
        let frames = parse_unidirectional_stream(&[0x04, 0xff, 0xff]).unwrap();
        assert!(frames.is_empty());

        let mut parser = Http3Parser::unidirectional();
        parser.push(&[0x02]).unwrap();
        assert!(parser.is_ignored());
        assert_eq!(parser.stream_type().unwrap().id, 2);
    }
    #[test]
    fn client_push_streams_are_rejected_explicitly() {
        assert_eq!(
            parse_unidirectional_stream(&[0x01, 0x00]).unwrap_err(),
            Http3ParseError::UnexpectedStreamType { type_id: 0x01 }
        );
    }

    #[test]
    fn complete_streams_require_their_mandatory_initial_frame() {
        assert_eq!(
            parse_request_stream(&[]).unwrap_err(),
            Http3ParseError::ExpectedHeaders
        );
        assert_eq!(
            parse_request_stream(&[0x21, 0x00]).unwrap_err(),
            Http3ParseError::ExpectedHeaders
        );
        assert_eq!(
            parse_unidirectional_stream(&[0x00]).unwrap_err(),
            Http3ParseError::ExpectedSettings
        );
    }

    #[test]
    fn stream_sequence_and_partial_input_are_rejected() {
        assert_eq!(
            parse_unidirectional_stream(&[0x00, 0x00, 0x00]).unwrap_err(),
            Http3ParseError::ExpectedSettings
        );
        assert!(matches!(
            parse_request_stream(&[0x01, 0x04, 0x00]),
            Err(Http3ParseError::IncompleteInput { .. })
        ));
    }
}
