//! HTTP/3 analysis request bodies. Only h3 drives the QUIC receive stream.

use std::{cell::RefCell, future::Future};

use axum::http::{header, HeaderMap};
use bytes::Buf;
use h3::error::StreamError;
use quinn_proto::{coding::Codec, VarInt};

use super::{routes::MAX_REQUEST_BODY_SIZE, RequestStream};

pub(super) enum BodyError {
    Malformed,
    TooLarge,
    Read(StreamError),
}

// h3 0.0.9 returns None for an empty DATA frame as well as trailers and FIN.
// Each request task owns one stream. Count empty DATA from the first read,
// including read-ahead while resolving HEADERS, even if the event log fills.
// Remove this workaround when https://github.com/hyperium/h3/issues/372 is fixed.
tokio::task_local! {
    static FRAMING: RefCell<Framing>;
}

pub(super) async fn track_framing<T>(request: impl Future<Output = T>) -> T {
    FRAMING.scope(RefCell::default(), request).await
}

pub(super) fn observe(bytes: &[u8]) {
    let _ = FRAMING.try_with(|state| state.borrow_mut().observe(bytes));
}

#[derive(Default)]
struct Framing {
    // A frame header is two QUIC varints, each at most eight bytes.
    // https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    prefix: [u8; 16],
    buffered: usize,
    remaining: u64,
    headers: u8,
    empty_data: u64,
}

impl Framing {
    fn observe(&mut self, mut input: &[u8]) {
        // Leave all frames after the trailer section to h3's recv_trailers.
        while self.headers < 2 && !input.is_empty() {
            if self.remaining > 0 {
                let skip = self.remaining.min(input.len() as u64);
                input = &input[skip as usize..];
                self.remaining -= skip;
                continue;
            }
            let mut header = self.prefix[..self.buffered].chain(input);
            let (Ok(kind), Ok(length)) = (VarInt::decode(&mut header), VarInt::decode(&mut header))
            else {
                let end = self.buffered + input.len();
                self.prefix[self.buffered..end].copy_from_slice(input);
                self.buffered = end;
                return;
            };
            self.buffered = 0;
            input = header.into_inner().1;
            self.remaining = length.into_inner();
            match kind.into_inner() {
                0 if self.remaining == 0 => self.empty_data += 1,
                1 => self.headers += 1,
                _ => {}
            }
        }
    }

    fn take_empty_data(&mut self) -> bool {
        if self.empty_data == 0 {
            return false;
        }
        self.empty_data -= 1;
        true
    }
}

// RFC 9110 §8.6 permits repeated identical decimal lengths. Check all digits
// before treating a value too large for usize as over the server limit.
// https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6
fn content_length(headers: &HeaderMap) -> Result<Option<usize>, BodyError> {
    let mut length = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        let value = value.to_str().map_err(|_| BodyError::Malformed)?;
        if value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']) {
            return Err(BodyError::Malformed);
        }
        for part in value.split(',') {
            let digits = part.trim_matches([' ', '\t']);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BodyError::Malformed);
            }
            let digits = digits.trim_start_matches('0');
            if length
                .replace(digits)
                .is_some_and(|previous| previous != digits)
            {
                return Err(BodyError::Malformed);
            }
        }
    }
    let declared = match length {
        None => return Ok(None),
        Some("") => 0,
        Some(digits) => digits.parse().map_err(|_| BodyError::TooLarge)?,
    };
    if declared > MAX_REQUEST_BODY_SIZE {
        return Err(BodyError::TooLarge);
    }
    Ok(Some(declared))
}

pub(super) async fn read(stream: &mut RequestStream, headers: &HeaderMap) -> Result<(), BodyError> {
    let declared = content_length(headers)?;
    let mut received = 0;
    loop {
        let Some(data) = stream.recv_data().await.map_err(BodyError::Read)? else {
            if FRAMING.with(|state| state.borrow_mut().take_empty_data()) {
                continue;
            }
            stream.recv_trailers().await.map_err(BodyError::Read)?;
            break;
        };
        let size = data.remaining();
        if declared.is_some_and(|length| size > length - received) {
            return Err(BodyError::Malformed);
        }
        if size > MAX_REQUEST_BODY_SIZE - received {
            return Err(BodyError::TooLarge);
        }
        received += size;
    }

    if declared.is_some_and(|length| received != length) {
        return Err(BodyError::Malformed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::http::header::CONTENT_LENGTH;

    use super::{content_length, BodyError, Framing, HeaderMap, MAX_REQUEST_BODY_SIZE};

    #[test]
    fn only_empty_data_before_trailers_counts_across_every_split() {
        // Non-minimal varints are legal. Payloads and an extension contain bytes
        // that look like empty DATA, and the last empty DATA follows trailers.
        let wire = [
            1, 2, 0, 0, 0x40, 0x21, 2, 0, 0, 0, 2, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0,
        ];
        for split in 0..=wire.len() {
            let mut framing = Framing::default();
            framing.observe(&wire[..split]);
            for chunk in wire[split..].chunks(1) {
                framing.observe(chunk);
            }
            assert!(framing.take_empty_data(), "split {split}");
            assert!(framing.take_empty_data(), "split {split}");
            assert!(!framing.take_empty_data(), "split {split}");
        }
    }

    #[test]
    fn content_length_distinguishes_invalid_and_oversized_decimal_values() {
        let mut headers = HeaderMap::new();
        assert!(matches!(content_length(&headers), Ok(None)));
        for (value, expected) in [
            ("000", 0),
            ("01, \t1", 1),
            ("262144", MAX_REQUEST_BODY_SIZE),
        ] {
            headers.insert(CONTENT_LENGTH, value.parse().unwrap());
            assert!(matches!(content_length(&headers), Ok(Some(length)) if length == expected));
        }
        for value in [
            "",
            " 1",
            "1 ",
            "0,",
            ",1",
            "-1",
            "1.0",
            "18446744073709551616x",
        ] {
            headers.insert(CONTENT_LENGTH, value.parse().unwrap());
            assert!(
                matches!(content_length(&headers), Err(BodyError::Malformed)),
                "{value:?}"
            );
        }
        for value in ["262145", "18446744073709551616"] {
            headers.insert(CONTENT_LENGTH, value.parse().unwrap());
            assert!(matches!(content_length(&headers), Err(BodyError::TooLarge)));
        }
    }
}
