//! HTTP/3 frame, setting, stream-type, and QPACK field models.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{quic::varint, tls::HexBytes};

/// A client-initiated HTTP/3 unidirectional stream type.
///
/// The stream type is the first QUIC varint on every unidirectional stream. See
/// [RFC 9114, Section 6.2](https://www.rfc-editor.org/rfc/rfc9114#section-6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StreamTypeRepr")]
pub struct StreamType {
    /// Numeric stream type observed on the wire.
    #[serde(with = "varint::serde")]
    pub id: u64,

    /// Registered, reserved, or unsupported meaning of the stream type.
    pub name: StreamTypeName,
}

registry_enum! {
    /// Semantic name of an HTTP/3 unidirectional stream type.
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub enum StreamTypeName: u64 {
        /// The HTTP/3 control stream (`0x00`).
        Control => 0x00,

        /// A server push stream (`0x01`).
        Push => 0x01,

        /// The QPACK encoder stream (`0x02`).
        QpackEncoder => 0x02,

        /// The QPACK decoder stream (`0x03`).
        QpackDecoder => 0x03,

        /// A WebTransport unidirectional stream (`0x54`).
        WebTransport => 0x54,
    }

    fallback(id) {
        /// An identifier reserved by HTTP/3's `31 * N + 33` registry pattern.
        ///
        /// See [RFC 9114, Section 11.2](https://www.rfc-editor.org/rfc/rfc9114#section-11.2).
        Grease,

        /// An unregistered or unsupported identifier.
        Other,
    } => if is_grease_id(id) {
        Self::Grease
    } else {
        Self::Other
    };
}

/// One HTTP/3 SETTINGS parameter in its original wire order.
///
/// Both the identifier and value are QUIC variable-length integers. See
/// [RFC 9114, Section 7.2.4](https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SettingRepr")]
pub struct Setting {
    /// Numeric SETTINGS identifier observed on the wire.
    #[serde(with = "varint::serde")]
    pub id: u64,

    /// Registered, reserved, or unsupported meaning of the identifier.
    pub name: SettingName,

    /// SETTINGS value using the canonical representation for its identifier.
    pub value: SettingValue,
}

/// A canonical HTTP/3 SETTINGS value.
///
/// SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_H3_DATAGRAM, and the draft
/// H3_DATAGRAM setting use Self::Bool. Every other setting uses Self::Number.
/// See [RFC 9220, Section 3](https://www.rfc-editor.org/rfc/rfc9220#section-3),
/// [RFC 9297, Section 2.1.1](https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1), and
/// [draft-ietf-masque-h3-datagram-08, Section 2.1.1](https://datatracker.ietf.org/doc/html/draft-ietf-masque-h3-datagram-08#section-2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SettingValue {
    /// A numeric QUIC variable-length integer value.
    Number(#[serde(with = "varint::serde")] u64),

    /// A setting whose wire value is exactly 0 or 1.
    Bool(bool),
}

registry_enum! {
    /// Semantic name of an HTTP/3 SETTINGS identifier.
    #[serde(rename_all = "PascalCase")]
    #[non_exhaustive]
    pub enum SettingName: u64 {
        /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`).
        QpackMaxTableCapacity => 0x01,

        /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`).
        MaxFieldSectionSize => 0x06,

        /// `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`).
        QpackBlockedStreams => 0x07,

        /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`).
        ///
        /// See [RFC 9220, Section 3](https://www.rfc-editor.org/rfc/rfc9220#section-3).
        EnableConnectProtocol => 0x08,

        /// `SETTINGS_H3_DATAGRAM` (`0x33`).
        ///
        /// See [RFC 9297, Section 2.1.1](https://www.rfc-editor.org/rfc/rfc9297#section-2.1.1).
        H3Datagram => 0x33,

        /// Draft `H3_DATAGRAM` (`0xffd277`) used before RFC 9297 assigned `0x33`.
        ///
        /// See [draft-ietf-masque-h3-datagram-08, Section 5.1](https://datatracker.ietf.org/doc/html/draft-ietf-masque-h3-datagram-08#section-5.1).
        H3DatagramDraft => 0xff_d277,

        /// Provisional `SETTINGS_ENABLE_METADATA` (`0x4d44`).
        ///
        /// See the [IANA HTTP/3 Settings registry](https://www.iana.org/assignments/http3-parameters/http3-parameters.xhtml#http3-parameters-2).
        EnableMetadata => 0x4d44,

        /// Early `SETTINGS_ENABLE_WEBTRANSPORT` (`0x2b603742`) from IETF drafts 00 through 06.
        ///
        /// See [draft-ietf-webtrans-http3-06](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-06).
        EnableWebTransportDraft => 0x2b60_3742,

        /// Draft `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` and `SETTINGS_WT_MAX_SESSIONS`.
        ///
        /// Drafts 04-05 used `0x2b603743`, draft 06 used `0x3c48d522`, drafts 07-12
        /// used `0xc671706a`, and drafts 13-14 used `0x14e9cd29`.
        /// See [draft-05](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-05#section-8.2),
        /// [draft-06](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-06#section-8.2),
        /// [draft-12](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-12#section-9.2), and
        /// [draft-14](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-14#section-9.2).
        WebTransportMaxSessionsDraft =>
            0x2b60_3743 | 0x3c48_d522 | 0xc671_706a | 0x14e9_cd29,

        /// Draft `SETTINGS_WT_ENABLED` used from draft 15 onward.
        ///
        /// See [draft-ietf-webtrans-http3-16, Section 9.2](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-16#section-9.2).
        WebTransportEnabledDraft => 0x2c7c_f000,

        /// Draft initial unidirectional WebTransport stream limit (`0x2b64`) used since draft 12.
        ///
        /// See [draft-ietf-webtrans-http3-16, Section 9.2](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-16#section-9.2).
        WebTransportInitialMaxStreamsUniDraft => 0x2b64,

        /// Draft initial bidirectional WebTransport stream limit (`0x2b65`) used since draft 12.
        ///
        /// See [draft-ietf-webtrans-http3-16, Section 9.2](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-16#section-9.2).
        WebTransportInitialMaxStreamsBidiDraft => 0x2b65,

        /// Draft initial WebTransport session data limit (`0x2b61`) used since draft 12.
        ///
        /// See [draft-ietf-webtrans-http3-16, Section 9.2](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-16#section-9.2).
        WebTransportInitialMaxDataDraft => 0x2b61,
    }

    fallback(id) {
        /// An identifier reserved by HTTP/3's `31 * N + 33` registry pattern.
        ///
        /// See [RFC 9114, Section 11.2](https://www.rfc-editor.org/rfc/rfc9114#section-11.2).
        Grease,

        /// An unregistered or unsupported identifier.
        Other,
    } => if is_grease_id(id) {
        Self::Grease
    } else {
        Self::Other
    };
}

/// A decoded HTTP field preserving its QPACK field-section position.
///
/// HTTP/3 uses the same field semantics as HTTP/2 while QPACK carries the wire representation.
/// See [RFC 9114, Section 4.2](https://www.rfc-editor.org/rfc/rfc9114#section-4.2).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderField {
    /// Decoded field-name bytes, including the leading `:` for pseudo-fields.
    #[serde(with = "header_bytes")]
    pub name: Box<[u8]>,

    /// Decoded field-value bytes.
    #[serde(with = "header_bytes")]
    pub value: Box<[u8]>,
}

/// A decoded HTTP/3 SETTINGS frame.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SettingsFrameRepr")]
pub struct SettingsFrame {
    /// Frame category, always [`FrameType::Settings`].
    pub frame_type: FrameType,

    /// Payload length excluding the two QUIC varints in the frame header.
    pub length: usize,

    /// Settings in their original wire order.
    pub settings: Vec<Setting>,
}

/// A decoded HTTP/3 HEADERS frame.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "HeadersFrameRepr")]
pub struct HeadersFrame {
    /// Frame category, always [`FrameType::Headers`].
    pub frame_type: FrameType,

    /// Encoded QPACK payload length.
    pub length: usize,

    /// Decoded fields in their original field-section order.
    pub headers: Vec<HeaderField>,
}

/// A decoded HTTP/3 DATA frame.
///
/// Capture code may shorten `data` while retaining the original payload length. DATA framing is
/// defined by [RFC 9114, Section 7.2.1](https://www.rfc-editor.org/rfc/rfc9114#section-7.2.1).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DataFrameRepr")]
pub struct DataFrame {
    /// Frame category, always [`FrameType::Data`].
    pub frame_type: FrameType,

    /// Original DATA payload length.
    pub length: usize,

    /// Captured body bytes, possibly shortened by [`Self::truncate`].
    pub data: HexBytes,

    /// Whether `data` contains only a prefix of the original payload.
    pub truncated: bool,
}

impl DataFrame {
    /// Retains at most `limit` body bytes while preserving the original payload length.
    pub fn truncate(&mut self, limit: usize) {
        if self.data.len() > limit {
            self.data = HexBytes::from(&self.data.as_bytes()[..limit]);
            self.truncated = true;
        }
    }
}

/// An HTTP/3 `PRIORITY_UPDATE` frame from the client control stream.
///
/// The request variant targets a QUIC request-stream ID, while the push variant targets a push
/// ID. See [RFC 9218, Section 7.2](https://www.rfc-editor.org/rfc/rfc9218#section-7.2).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PriorityUpdateFrameRepr")]
pub struct PriorityUpdateFrame {
    /// Request-stream or push-stream PRIORITY_UPDATE frame category.
    pub frame_type: FrameType,

    /// Payload length including the target's QUIC varint.
    pub length: usize,

    /// Request stream ID or push ID whose response priority changed.
    #[serde(with = "varint::serde")]
    pub prioritized_element_id: u64,

    /// Number of bytes used by the target's QUIC varint on the wire.
    pub prioritized_element_id_length: usize,

    /// Complete RFC 9218 Priority Field Value carried as ASCII text.
    /// An [empty dictionary](https://www.rfc-editor.org/rfc/rfc9651#section-4.2.2)
    /// resets all priority parameters to their defaults.
    pub priority: Box<str>,
}

/// A frame retained without type-specific payload decoding.
///
/// The semantic frame type is derived from the numeric identifier, so registered,
/// extension, GREASE, and genuinely unknown frames remain distinguishable.
/// Older captures of DATA and PRIORITY_UPDATE also round-trip in this form.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OpaqueFrameRepr")]
pub struct OpaqueFrame {
    /// Semantic frame category derived from Self::type_id.
    pub frame_type: FrameType,

    /// Numeric HTTP/3 frame type observed on the wire.
    #[serde(with = "varint::serde")]
    pub type_id: u64,

    /// Payload length excluding the frame type and length varints.
    pub length: usize,

    /// Payload retained as lowercase hexadecimal text.
    pub payload: HexBytes,
}

/// HTTP/3 frames represented by the analyzer.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum Frame {
    /// A DATA frame carrying request or response content.
    Data(DataFrame),

    /// A SETTINGS frame from the control stream.
    Settings(SettingsFrame),

    /// A QPACK-decoded HEADERS frame.
    Headers(HeadersFrame),

    /// A request-stream or push-stream priority update from the client control stream.
    PriorityUpdate(PriorityUpdateFrame),

    /// A frame retained with its semantic type, numeric identifier, and payload.
    Opaque(OpaqueFrame),
}

registry_enum! {
    /// Semantic HTTP/3 frame types represented by [`Frame`].
    ///
    /// Registered values follow the [IANA HTTP/3 Frame Types registry](https://www.iana.org/assignments/http3-parameters/http3-parameters.xhtml#http3-parameters-1).
    #[non_exhaustive]
    pub enum FrameType: u64 {
        /// DATA (`0x00`).
        Data => 0x00,

        /// HEADERS (`0x01`).
        Headers => 0x01,

        /// An HTTP/2 frame type reserved by HTTP/3 (`0x02`, `0x06`, `0x08`, or `0x09`).
        Http2Reserved => 0x02 | 0x06 | 0x08 | 0x09,

        /// CANCEL_PUSH (`0x03`).
        CancelPush => 0x03,

        /// SETTINGS (`0x04`).
        Settings => 0x04,

        /// PUSH_PROMISE (`0x05`).
        PushPromise => 0x05,

        /// GOAWAY (`0x07`).
        GoAway => 0x07,

        /// ORIGIN (`0x0c`).
        Origin => 0x0c,

        /// MAX_PUSH_ID (`0x0d`).
        MaxPushId => 0x0d,

        /// Request-stream PRIORITY_UPDATE (`0x0f0700`).
        PriorityUpdateRequest => 0x0f_0700,

        /// Push-stream PRIORITY_UPDATE (`0x0f0701`).
        PriorityUpdatePush => 0x0f_0701,
    }

    fallback(id) {
        /// An identifier reserved by HTTP/3's `31 * N + 33` registry pattern.
        ///
        /// See [RFC 9114, Section 11.2](https://www.rfc-editor.org/rfc/rfc9114#section-11.2).
        Grease,

        /// An unregistered or unsupported identifier.
        Other,
    } => if is_grease_id(id) {
        Self::Grease
    } else {
        Self::Other
    };
}

/// Protocol errors found in a complete HTTP/3 frame payload.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Http3FrameError {
    /// A SETTINGS payload ended between an identifier and value.
    #[error("incomplete HTTP/3 SETTINGS parameter")]
    IncompleteSetting,

    /// A SETTINGS identifier appeared more than once.
    #[error("duplicate HTTP/3 setting {id}")]
    DuplicateSetting {
        /// Repeated setting identifier.
        id: u64,
    },

    /// An HTTP/2-only identifier was sent in HTTP/3 SETTINGS.
    #[error("HTTP/2 setting identifier {id} is forbidden in HTTP/3")]
    ForbiddenSetting {
        /// Forbidden setting identifier.
        id: u64,
    },

    /// A Boolean SETTINGS value was not encoded as 0 or 1.
    #[error("HTTP/3 Boolean setting {id} has invalid value {value}")]
    InvalidBooleanSetting {
        /// Setting identifier whose value was invalid.
        id: u64,

        /// Numeric value observed on the wire.
        value: u64,
    },

    /// A PUSH_PROMISE payload did not begin with a complete QUIC varint.
    #[error("incomplete HTTP/3 PUSH_PROMISE push ID")]
    IncompletePushId,

    /// A decoded HEADERS or PUSH_PROMISE field section exceeded the configured limit.
    #[error("HTTP/3 field section exceeds the decoded size limit")]
    FieldSectionTooLarge,

    /// QPACK could not decode a HEADERS or PUSH_PROMISE field section.
    #[error("failed to decode the HTTP/3 QPACK field section")]
    QpackDecompression,

    /// A PRIORITY_UPDATE payload did not begin with a complete QUIC varint.
    #[error("incomplete HTTP/3 PRIORITY_UPDATE target identifier")]
    IncompletePriorityTarget,

    /// A request-stream PRIORITY_UPDATE referenced a non-request stream ID.
    #[error("HTTP/3 PRIORITY_UPDATE target {id} is not a client request stream")]
    InvalidPriorityTarget {
        /// Target identifier found in the frame payload.
        id: u64,
    },

    /// A PRIORITY_UPDATE value contained non-ASCII bytes.
    #[error("HTTP/3 PRIORITY_UPDATE value must be ASCII text")]
    InvalidPriorityValue,
}

/// Deserialization shape used to validate a saved unidirectional stream type.
#[derive(Deserialize)]
struct StreamTypeRepr {
    /// Saved numeric stream type.
    #[serde(with = "varint::serde")]
    id: u64,

    /// Saved semantic stream type name.
    name: StreamTypeName,
}

/// Deserialization shape used to validate a saved HTTP/3 setting.
#[derive(Deserialize)]
struct SettingRepr {
    /// Saved numeric setting identifier.
    #[serde(with = "varint::serde")]
    id: u64,

    /// Saved semantic setting name.
    name: SettingName,

    /// Saved canonical setting value.
    value: SettingValue,
}

/// Deserialization shape used to validate a saved SETTINGS frame.
#[derive(Deserialize)]
struct SettingsFrameRepr {
    /// Saved frame category.
    frame_type: FrameType,

    /// Saved encoded payload length.
    length: usize,

    /// Saved settings in wire order.
    settings: Vec<Setting>,
}

/// Deserialization shape used to validate a saved HEADERS frame.
#[derive(Deserialize)]
struct HeadersFrameRepr {
    /// Saved frame category.
    frame_type: FrameType,

    /// Saved encoded QPACK payload length.
    length: usize,

    /// Saved decoded fields in field-section order.
    headers: Vec<HeaderField>,
}

/// Deserialization shape used to validate a saved DATA frame.
#[derive(Deserialize)]
struct DataFrameRepr {
    /// Saved frame category.
    frame_type: FrameType,

    /// Saved original payload length.
    length: usize,

    /// Saved full payload or captured prefix.
    data: HexBytes,

    /// Saved truncation state.
    truncated: bool,
}

/// Deserialization shape used to validate a saved PRIORITY_UPDATE frame.
#[derive(Deserialize)]
struct PriorityUpdateFrameRepr {
    /// Saved frame category.
    frame_type: FrameType,

    /// Saved payload length.
    length: usize,

    /// Saved target stream or push identifier.
    #[serde(with = "varint::serde")]
    prioritized_element_id: u64,

    /// Saved target varint width.
    prioritized_element_id_length: usize,

    /// Saved Priority Field Value.
    priority: Box<str>,
}

/// Deserialization shape used to validate a saved opaque frame.
#[derive(Deserialize)]
struct OpaqueFrameRepr {
    /// Saved frame category.
    frame_type: FrameType,

    /// Saved numeric frame type.
    #[serde(with = "varint::serde")]
    type_id: u64,

    /// Saved payload length.
    length: usize,

    /// Saved opaque payload bytes.
    payload: HexBytes,
}

/// Deserialization shape used to select and validate a saved HTTP/3 frame.
#[derive(Deserialize)]
#[serde(untagged)]
enum FrameRepr {
    /// Saved DATA frame.
    Data(DataFrame),

    /// Saved SETTINGS frame.
    Settings(SettingsFrame),

    /// Saved HEADERS frame.
    Headers(HeadersFrame),

    /// Saved PRIORITY_UPDATE frame.
    PriorityUpdate(PriorityUpdateFrame),

    /// Saved frame with an opaque payload.
    Opaque(OpaqueFrame),
}

impl<'de> Deserialize<'de> for Frame {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match FrameRepr::deserialize(deserializer)? {
            FrameRepr::Data(frame) => Ok(Self::Data(frame)),
            FrameRepr::Settings(frame) => Ok(Self::Settings(frame)),
            FrameRepr::Headers(frame) => Ok(Self::Headers(frame)),
            FrameRepr::PriorityUpdate(frame) => Ok(Self::PriorityUpdate(frame)),
            FrameRepr::Opaque(frame) => Ok(Self::Opaque(frame)),
        }
    }
}

impl From<u64> for StreamType {
    fn from(id: u64) -> Self {
        Self::from_id(id)
    }
}

impl StreamType {
    /// Creates a stream type from its wire identifier.
    pub const fn from_id(id: u64) -> Self {
        Self {
            id,
            name: StreamTypeName::from_wire_id(id),
        }
    }

    /// Returns whether the identifier is reserved for extensibility testing.
    pub const fn is_grease(&self) -> bool {
        is_grease_id(self.id)
    }
}

impl TryFrom<StreamTypeRepr> for StreamType {
    type Error = &'static str;

    fn try_from(repr: StreamTypeRepr) -> Result<Self, Self::Error> {
        if repr.name != StreamTypeName::from(repr.id) {
            return Err("HTTP/3 stream type name does not match its identifier");
        }

        Ok(Self {
            id: repr.id,
            name: repr.name,
        })
    }
}

impl Setting {
    /// Validates a wire value and creates its canonical setting representation.
    ///
    /// # Errors
    ///
    /// Returns [`Http3FrameError::InvalidBooleanSetting`] when a boolean setting uses a value
    /// other than zero or one.
    pub fn try_from_wire(id: u64, value: u64) -> Result<Self, Http3FrameError> {
        let name = SettingName::from(id);
        if name.uses_boolean_value() && value > 1 {
            return Err(Http3FrameError::InvalidBooleanSetting { id, value });
        }

        Ok(Self {
            id,
            name,
            value: SettingValue::from_wire(name, value),
        })
    }

    /// Returns the original numeric value used by the HTTP/3 wire format.
    pub const fn wire_value(&self) -> u64 {
        self.value.wire_value()
    }

    /// Returns whether the identifier is an HTTP/3 GREASE setting.
    pub const fn is_grease(&self) -> bool {
        is_grease_id(self.id)
    }
}

impl TryFrom<SettingRepr> for Setting {
    type Error = &'static str;

    fn try_from(repr: SettingRepr) -> Result<Self, Self::Error> {
        if repr.name != SettingName::from(repr.id) {
            return Err("HTTP/3 setting name does not match its identifier");
        }
        if repr.name.uses_boolean_value() != matches!(repr.value, SettingValue::Bool(_)) {
            return Err("HTTP/3 setting value does not use its canonical JSON representation");
        }

        Ok(Self {
            id: repr.id,
            name: repr.name,
            value: repr.value,
        })
    }
}

impl SettingValue {
    const fn from_wire(name: SettingName, value: u64) -> Self {
        if name.uses_boolean_value() && value <= 1 {
            Self::Bool(value == 1)
        } else {
            Self::Number(value)
        }
    }

    /// Returns the numeric value used by the HTTP/3 wire format.
    pub const fn wire_value(self) -> u64 {
        match self {
            Self::Number(value) => value,
            Self::Bool(value) => value as u64,
        }
    }
}

impl SettingName {
    /// Returns whether this setting uses the RFC-defined Boolean value form.
    pub const fn uses_boolean_value(self) -> bool {
        matches!(
            self,
            Self::EnableConnectProtocol | Self::H3Datagram | Self::H3DatagramDraft
        )
    }
}

impl FrameType {
    /// Returns whether RFC 9114 reserves this HTTP/2 frame identifier.
    pub const fn is_http2_reserved(self) -> bool {
        matches!(self, Self::Http2Reserved)
    }
}

impl Frame {
    /// Returns the decoded frame category.
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Self::Data(_) => FrameType::Data,
            Self::Settings(_) => FrameType::Settings,
            Self::Headers(_) => FrameType::Headers,
            Self::PriorityUpdate(frame) => frame.frame_type,
            Self::Opaque(frame) => frame.frame_type,
        }
    }

    /// Returns the payload length excluding the frame type and length varints.
    pub const fn payload_len(&self) -> usize {
        match self {
            Self::Data(frame) => frame.length,
            Self::Settings(frame) => frame.length,
            Self::Headers(frame) => frame.length,
            Self::PriorityUpdate(frame) => frame.length,
            Self::Opaque(frame) => frame.length,
        }
    }
}

impl TryFrom<DataFrameRepr> for DataFrame {
    type Error = &'static str;

    fn try_from(repr: DataFrameRepr) -> Result<Self, Self::Error> {
        if repr.frame_type != FrameType::Data {
            return Err("HTTP/3 DATA frame_type must be Data");
        }
        if repr.data.len() > repr.length || repr.truncated != (repr.data.len() < repr.length) {
            return Err("HTTP/3 DATA bytes do not match their truncation metadata");
        }

        Ok(Self {
            frame_type: repr.frame_type,
            length: repr.length,
            data: repr.data,
            truncated: repr.truncated,
        })
    }
}

impl TryFrom<PriorityUpdateFrameRepr> for PriorityUpdateFrame {
    type Error = &'static str;

    fn try_from(repr: PriorityUpdateFrameRepr) -> Result<Self, Self::Error> {
        if !matches!(
            repr.frame_type,
            FrameType::PriorityUpdateRequest | FrameType::PriorityUpdatePush
        ) {
            return Err("HTTP/3 PRIORITY_UPDATE frame_type is invalid");
        }
        if repr.frame_type == FrameType::PriorityUpdateRequest
            && !is_request_stream_id(repr.prioritized_element_id)
        {
            return Err("HTTP/3 PRIORITY_UPDATE target is not a request stream");
        }
        if !repr.priority.is_ascii() {
            return Err("HTTP/3 PRIORITY_UPDATE value must be ASCII text");
        }
        if !varint_width_supports(
            repr.prioritized_element_id,
            repr.prioritized_element_id_length,
        ) {
            return Err("HTTP/3 PRIORITY_UPDATE target varint width is invalid");
        }
        if repr
            .prioritized_element_id_length
            .checked_add(repr.priority.len())
            != Some(repr.length)
        {
            return Err("HTTP/3 PRIORITY_UPDATE length does not match its value");
        }

        Ok(Self {
            frame_type: repr.frame_type,
            length: repr.length,
            prioritized_element_id: repr.prioritized_element_id,
            prioritized_element_id_length: repr.prioritized_element_id_length,
            priority: repr.priority,
        })
    }
}

impl TryFrom<SettingsFrameRepr> for SettingsFrame {
    type Error = &'static str;

    fn try_from(repr: SettingsFrameRepr) -> Result<Self, Self::Error> {
        if repr.frame_type != FrameType::Settings {
            return Err("HTTP/3 SETTINGS frame_type must be Settings");
        }
        validate_settings(&repr.settings).map_err(|_| "invalid HTTP/3 SETTINGS parameter list")?;

        Ok(Self {
            frame_type: repr.frame_type,
            length: repr.length,
            settings: repr.settings,
        })
    }
}

impl TryFrom<HeadersFrameRepr> for HeadersFrame {
    type Error = &'static str;

    fn try_from(repr: HeadersFrameRepr) -> Result<Self, Self::Error> {
        if repr.frame_type != FrameType::Headers {
            return Err("HTTP/3 HEADERS frame_type must be Headers");
        }

        Ok(Self {
            frame_type: repr.frame_type,
            length: repr.length,
            headers: repr.headers,
        })
    }
}

impl TryFrom<OpaqueFrameRepr> for OpaqueFrame {
    type Error = &'static str;

    fn try_from(repr: OpaqueFrameRepr) -> Result<Self, Self::Error> {
        let expected = FrameType::from(repr.type_id);
        if matches!(expected, FrameType::Headers | FrameType::Settings) {
            return Err("HTTP/3 HEADERS and SETTINGS cannot use OpaqueFrame");
        }
        if expected.is_http2_reserved() {
            return Err("an HTTP/2-reserved frame type is forbidden in HTTP/3");
        }
        if repr.frame_type != expected {
            return Err("opaque HTTP/3 frame_type does not match its identifier");
        }
        if repr.length != repr.payload.len() {
            return Err("opaque HTTP/3 frame length does not match its payload");
        }

        Ok(Self {
            frame_type: expected,
            type_id: repr.type_id,
            length: repr.length,
            payload: repr.payload,
        })
    }
}

pub(super) fn parse_settings(payload: &[u8]) -> Result<SettingsFrame, Http3FrameError> {
    let mut offset = 0usize;
    let mut settings = Vec::new();
    let mut setting_ids = HashSet::new();

    while offset < payload.len() {
        let (id, id_len) =
            varint::decode(&payload[offset..]).ok_or(Http3FrameError::IncompleteSetting)?;
        offset += id_len;
        let (value, value_len) =
            varint::decode(&payload[offset..]).ok_or(Http3FrameError::IncompleteSetting)?;
        offset += value_len;

        validate_setting_id(&mut setting_ids, id)?;
        settings.push(Setting::try_from_wire(id, value)?);
    }

    Ok(SettingsFrame {
        frame_type: FrameType::Settings,
        length: payload.len(),
        settings,
    })
}

pub(super) fn decode_field_section(
    mut encoded: &[u8],
    max_field_section_size: u64,
) -> Result<::qpack::Decoded, Http3FrameError> {
    ::qpack::decode_stateless(&mut encoded, max_field_section_size).map_err(|error| match error {
        ::qpack::DecoderError::HeaderTooLong(_) => Http3FrameError::FieldSectionTooLarge,
        _ => Http3FrameError::QpackDecompression,
    })
}

pub(super) fn parse_headers(
    payload: &[u8],
    max_field_section_size: u64,
) -> Result<HeadersFrame, Http3FrameError> {
    let decoded = decode_field_section(payload, max_field_section_size)?;
    let headers = decoded
        .fields
        .into_iter()
        .map(|field| {
            let (name, value) = field.into_inner();
            HeaderField {
                name: name.into_owned().into_boxed_slice(),
                value: value.into_owned().into_boxed_slice(),
            }
        })
        .collect();

    Ok(HeadersFrame {
        frame_type: FrameType::Headers,
        length: payload.len(),
        headers,
    })
}

pub(super) fn parse_data(payload: &[u8], preview_limit: usize) -> DataFrame {
    let preview_length = payload.len().min(preview_limit);
    DataFrame {
        frame_type: FrameType::Data,
        length: payload.len(),
        data: HexBytes::from(&payload[..preview_length]),
        truncated: preview_length < payload.len(),
    }
}

pub(super) fn parse_priority_update(
    frame_type: FrameType,
    payload: &[u8],
) -> Result<PriorityUpdateFrame, Http3FrameError> {
    let (prioritized_element_id, target_length) =
        varint::decode(payload).ok_or(Http3FrameError::IncompletePriorityTarget)?;
    if frame_type == FrameType::PriorityUpdateRequest
        && !is_request_stream_id(prioritized_element_id)
    {
        return Err(Http3FrameError::InvalidPriorityTarget {
            id: prioritized_element_id,
        });
    }

    let priority = payload
        .get(target_length..)
        .filter(|value| value.is_ascii())
        .ok_or(Http3FrameError::InvalidPriorityValue)?;
    let priority = std::str::from_utf8(priority)
        .map_err(|_| Http3FrameError::InvalidPriorityValue)?
        .into();

    Ok(PriorityUpdateFrame {
        frame_type,
        length: payload.len(),
        prioritized_element_id,
        prioritized_element_id_length: target_length,
        priority,
    })
}

fn validate_settings(settings: &[Setting]) -> Result<(), Http3FrameError> {
    let mut setting_ids = HashSet::with_capacity(settings.len());
    for setting in settings {
        validate_setting_id(&mut setting_ids, setting.id)?;
    }
    Ok(())
}

fn validate_setting_id(setting_ids: &mut HashSet<u64>, id: u64) -> Result<(), Http3FrameError> {
    if matches!(id, 0x02..=0x05) {
        return Err(Http3FrameError::ForbiddenSetting { id });
    }
    if !setting_ids.insert(id) {
        return Err(Http3FrameError::DuplicateSetting { id });
    }
    Ok(())
}

const fn is_grease_id(id: u64) -> bool {
    id >= 33 && (id - 33).is_multiple_of(31)
}

const fn is_request_stream_id(id: u64) -> bool {
    id & 0b11 == 0
}

const fn varint_width_supports(value: u64, width: usize) -> bool {
    match width {
        1 => value <= 63,
        2 => value <= 16_383,
        4 => value <= 1_073_741_823,
        8 => value < (1 << 62),
        _ => false,
    }
}

mod header_bytes {
    use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Text(Box<str>),
        Bytes { hex: Box<str> },
    }

    pub(super) fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match std::str::from_utf8(value) {
            Ok(value) => value.serialize(serializer),
            Err(_) => HexBytes {
                hex: hex::encode(value).into_boxed_str(),
            }
            .serialize(serializer),
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Box<[u8]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Repr::deserialize(deserializer)? {
            Repr::Text(value) => Ok(value.as_bytes().into()),
            Repr::Bytes { hex } => hex::decode(hex.as_ref())
                .map(Vec::into_boxed_slice)
                .map_err(de::Error::custom),
        }
    }

    #[derive(Serialize)]
    struct HexBytes {
        hex: Box<str>,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        parse_data, parse_priority_update, parse_settings, Frame, FrameType, HeaderField,
        Http3FrameError, OpaqueFrame, Setting, SettingValue, SettingsFrame, StreamType,
        StreamTypeName,
    };
    use crate::quic::varint;

    #[test]
    fn stream_types_cover_registered_grease_and_other_ids() {
        const CONTROL_STREAM: StreamType = StreamType::from_id(0x00);

        assert_eq!(CONTROL_STREAM.name, StreamTypeName::Control);
        let cases = [
            (0x00, StreamTypeName::Control),
            (0x01, StreamTypeName::Push),
            (0x02, StreamTypeName::QpackEncoder),
            (0x03, StreamTypeName::QpackDecoder),
            (0x54, StreamTypeName::WebTransport),
            (0x21, StreamTypeName::Grease),
            (0x05, StreamTypeName::Other),
        ];

        for (id, expected) in cases {
            assert_eq!(StreamTypeName::from(id), expected, "stream type {id:#x}");
        }
    }

    #[test]
    fn setting_names_cover_registered_and_draft_ids() {
        use super::SettingName;

        let cases = [
            (0x01, SettingName::QpackMaxTableCapacity),
            (0x06, SettingName::MaxFieldSectionSize),
            (0x07, SettingName::QpackBlockedStreams),
            (0x08, SettingName::EnableConnectProtocol),
            (0x33, SettingName::H3Datagram),
            (0xff_d277, SettingName::H3DatagramDraft),
            (0x4d44, SettingName::EnableMetadata),
            (0x2b60_3742, SettingName::EnableWebTransportDraft),
            (0x2b60_3743, SettingName::WebTransportMaxSessionsDraft),
            (0x3c48_d522, SettingName::WebTransportMaxSessionsDraft),
            (0xc671_706a, SettingName::WebTransportMaxSessionsDraft),
            (0x14e9_cd29, SettingName::WebTransportMaxSessionsDraft),
            (0x2c7c_f000, SettingName::WebTransportEnabledDraft),
            (0x2b64, SettingName::WebTransportInitialMaxStreamsUniDraft),
            (0x2b65, SettingName::WebTransportInitialMaxStreamsBidiDraft),
            (0x2b61, SettingName::WebTransportInitialMaxDataDraft),
        ];

        for (id, expected) in cases {
            assert_eq!(SettingName::from(id), expected, "setting {id:#x}");
        }
    }

    #[test]
    fn settings_preserve_unknown_and_grease_values() {
        let mut payload = Vec::new();
        for (id, value) in [(1, 65_536), (51, 1), (64, 123), (99, 456)] {
            varint::encode(id, &mut payload).unwrap();
            varint::encode(value, &mut payload).unwrap();
        }

        let frame = parse_settings(&payload).unwrap();
        assert_eq!(
            frame.settings[0],
            Setting::try_from_wire(1, 65_536).unwrap()
        );
        assert!(frame.settings[2].is_grease());
        assert!(!frame.settings[3].is_grease());
    }

    #[test]
    fn settings_reject_duplicates_and_http2_identifiers() {
        let mut duplicate = Vec::new();
        for value in [1, 2] {
            varint::encode(1, &mut duplicate).unwrap();
            varint::encode(value, &mut duplicate).unwrap();
        }
        assert_eq!(
            parse_settings(&duplicate).unwrap_err(),
            Http3FrameError::DuplicateSetting { id: 1 }
        );
        assert_eq!(
            parse_settings(&[0x02, 0x00]).unwrap_err(),
            Http3FrameError::ForbiddenSetting { id: 2 }
        );
    }

    #[test]
    fn settings_scale_to_many_unique_ids_and_reject_a_late_duplicate() {
        const SETTING_COUNT: u64 = 4_096;
        const FIRST_ID: u64 = 1 << 40;

        let mut payload = Vec::new();
        for index in 0..SETTING_COUNT {
            varint::encode(FIRST_ID + index * 31, &mut payload).unwrap();
            varint::encode(0, &mut payload).unwrap();
        }

        let frame = parse_settings(&payload).unwrap();
        assert_eq!(frame.settings.len(), SETTING_COUNT as usize);
        assert!(frame
            .settings
            .iter()
            .enumerate()
            .all(|(index, setting)| setting.id == FIRST_ID + index as u64 * 31));

        let mut duplicate_payload = payload;
        varint::encode(FIRST_ID, &mut duplicate_payload).unwrap();
        varint::encode(0, &mut duplicate_payload).unwrap();
        assert_eq!(
            parse_settings(&duplicate_payload).unwrap_err(),
            Http3FrameError::DuplicateSetting { id: FIRST_ID }
        );

        let mut duplicate_json = serde_json::to_value(frame).unwrap();
        let first_setting = duplicate_json["settings"][0].clone();
        duplicate_json["settings"]
            .as_array_mut()
            .unwrap()
            .push(first_setting);
        assert!(serde_json::from_value::<SettingsFrame>(duplicate_json).is_err());
    }

    #[test]
    fn stream_type_json_rejects_a_mismatched_name() {
        assert!(serde_json::from_value::<StreamType>(json!({
            "id": 0,
            "name": "QpackEncoder"
        }))
        .is_err());
    }
    #[test]
    fn boolean_settings_are_canonical_and_reject_invalid_wire_values() {
        let mut payload = Vec::new();
        for (id, value) in [(0x08, 0), (0x33, 1), (0xff_d277, 1), (0x01, 1)] {
            varint::encode(id, &mut payload).unwrap();
            varint::encode(value, &mut payload).unwrap();
        }

        let frame = parse_settings(&payload).unwrap();
        assert_eq!(frame.settings[0].value, SettingValue::Bool(false));
        assert_eq!(frame.settings[1].value, SettingValue::Bool(true));
        assert_eq!(frame.settings[2].value, SettingValue::Bool(true));
        assert_eq!(frame.settings[3].value, SettingValue::Number(1));
        assert_eq!(
            serde_json::to_value(&frame.settings[1]).unwrap()["value"],
            json!(true)
        );

        for id in [0x08, 0x33, 0xff_d277] {
            assert_eq!(
                Setting::try_from_wire(id, 2).unwrap_err(),
                Http3FrameError::InvalidBooleanSetting { id, value: 2 }
            );
            let mut invalid = Vec::new();
            varint::encode(id, &mut invalid).unwrap();
            varint::encode(2, &mut invalid).unwrap();
            assert_eq!(
                parse_settings(&invalid).unwrap_err(),
                Http3FrameError::InvalidBooleanSetting { id, value: 2 }
            );
        }
    }

    #[test]
    fn setting_json_rejects_noncanonical_value_types() {
        for value in [
            json!({"id": 0x08, "name": "EnableConnectProtocol", "value": 1}),
            json!({"id": 0x33, "name": "H3Datagram", "value": "1"}),
            json!({"id": 0xff_d277, "name": "H3DatagramDraft", "value": 0}),
            json!({"id": 0x01, "name": "QpackMaxTableCapacity", "value": true}),
        ] {
            assert!(serde_json::from_value::<Setting>(value).is_err());
        }
    }

    #[test]
    fn frame_types_cover_registered_reserved_grease_and_other_ids() {
        let cases = [
            (0x00, FrameType::Data),
            (0x01, FrameType::Headers),
            (0x02, FrameType::Http2Reserved),
            (0x03, FrameType::CancelPush),
            (0x04, FrameType::Settings),
            (0x05, FrameType::PushPromise),
            (0x06, FrameType::Http2Reserved),
            (0x07, FrameType::GoAway),
            (0x08, FrameType::Http2Reserved),
            (0x09, FrameType::Http2Reserved),
            (0x0c, FrameType::Origin),
            (0x0d, FrameType::MaxPushId),
            (0x0f_0700, FrameType::PriorityUpdateRequest),
            (0x0f_0701, FrameType::PriorityUpdatePush),
            (0x21, FrameType::Grease),
            (0x10, FrameType::Other),
        ];

        for (id, expected) in cases {
            assert_eq!(FrameType::from(id), expected, "frame {id:#x}");
        }
    }

    #[test]
    fn opaque_frame_json_validates_its_semantic_type() {
        let frame: OpaqueFrame = serde_json::from_value(json!({
            "frame_type": "Other",
            "type_id": 16,
            "length": 0,
            "payload": ""
        }))
        .unwrap();
        assert_eq!(frame.frame_type, FrameType::Other);

        assert!(serde_json::from_value::<OpaqueFrame>(json!({
            "frame_type": "Grease",
            "type_id": 0,
            "length": 0,
            "payload": ""
        }))
        .is_err());
        assert!(serde_json::from_value::<OpaqueFrame>(json!({
            "frame_type": "Http2Reserved",
            "type_id": 2,
            "length": 0,
            "payload": ""
        }))
        .is_err());
    }

    #[test]
    fn legacy_opaque_data_and_priority_updates_roundtrip() {
        for (frame_type, type_id, payload) in [
            ("Data", 0, ""),
            ("Data", 0, "aabb"),
            ("PriorityUpdateRequest", 0x0f_0700, "00753d31"),
            ("PriorityUpdatePush", 0x0f_0701, "0169"),
        ] {
            let mut saved = json!({
                "frame_type": frame_type,
                "type_id": type_id,
                "length": payload.len() / 2,
                "payload": payload,
            });
            let opaque: OpaqueFrame = serde_json::from_value(saved.clone()).unwrap();
            let frame: Frame = serde_json::from_value(saved.clone()).unwrap();
            assert_eq!(frame, Frame::Opaque(opaque));
            assert_eq!(serde_json::to_value(frame).unwrap(), saved);

            saved["length"] = json!(payload.len() / 2 + 1);
            assert!(serde_json::from_value::<Frame>(saved).is_err());
        }
    }

    #[test]
    fn data_preview_and_priority_update_preserve_wire_metadata() {
        let data = parse_data(&[0xaa; 80], 64);
        assert_eq!(data.length, 80);
        assert_eq!(data.data.len(), 64);
        assert!(data.truncated);
        let json = serde_json::to_value(&data).unwrap();
        assert_eq!(
            serde_json::from_value::<super::DataFrame>(json).unwrap(),
            data
        );

        let update =
            parse_priority_update(FrameType::PriorityUpdateRequest, b"\x00u=1, i").unwrap();
        assert_eq!(update.prioritized_element_id, 0);
        assert_eq!(update.prioritized_element_id_length, 1);
        assert_eq!(update.priority.as_ref(), "u=1, i");
        let json = serde_json::to_value(&update).unwrap();
        assert_eq!(
            serde_json::from_value::<super::PriorityUpdateFrame>(json).unwrap(),
            update
        );

        assert_eq!(
            parse_priority_update(FrameType::PriorityUpdateRequest, b"\x02u=1").unwrap_err(),
            Http3FrameError::InvalidPriorityTarget { id: 2 }
        );
        assert_eq!(
            parse_priority_update(FrameType::PriorityUpdateRequest, b"\x40").unwrap_err(),
            Http3FrameError::IncompletePriorityTarget
        );
        assert_eq!(
            parse_priority_update(FrameType::PriorityUpdateRequest, b"\x00\xc3\xa9").unwrap_err(),
            Http3FrameError::InvalidPriorityValue
        );
    }

    #[test]
    fn h3_wire_varints_roundtrip_as_lossless_json_strings() {
        const UNSAFE_INTEGER: u64 = 9_007_199_254_740_992;

        let stream_type = StreamType::from(UNSAFE_INTEGER);
        let stream_json = serde_json::to_value(stream_type).unwrap();
        assert_eq!(stream_json["id"], json!(UNSAFE_INTEGER.to_string()));
        assert_eq!(
            serde_json::from_value::<StreamType>(stream_json).unwrap(),
            stream_type
        );

        let setting = Setting::try_from_wire(UNSAFE_INTEGER, UNSAFE_INTEGER).unwrap();
        let setting_json = serde_json::to_value(&setting).unwrap();
        assert_eq!(setting_json["id"], json!(UNSAFE_INTEGER.to_string()));
        assert_eq!(setting_json["value"], json!(UNSAFE_INTEGER.to_string()));
        assert_eq!(
            serde_json::from_value::<Setting>(setting_json).unwrap(),
            setting
        );

        let opaque_json = json!({
            "frame_type": "Other",
            "type_id": UNSAFE_INTEGER.to_string(),
            "length": 0,
            "payload": ""
        });
        let opaque: OpaqueFrame = serde_json::from_value(opaque_json).unwrap();
        let serialized = serde_json::to_value(&opaque).unwrap();
        assert_eq!(serialized["type_id"], json!(UNSAFE_INTEGER.to_string()));
        assert_eq!(
            serde_json::from_value::<OpaqueFrame>(serialized).unwrap(),
            opaque
        );
    }

    #[test]
    fn header_bytes_roundtrip_without_utf8_loss() {
        let field = HeaderField {
            name: b"x-bytes".as_slice().into(),
            value: [0xff, 0x00].as_slice().into(),
        };
        let json = serde_json::to_value(&field).unwrap();
        let restored: HeaderField = serde_json::from_value(json.clone()).unwrap();

        assert_eq!(restored, field);
        assert_eq!(json, json!({"name": "x-bytes", "value": {"hex": "ff00"}}));
    }
}
