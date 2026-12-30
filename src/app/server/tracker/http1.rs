//! Match raw HTTP/1 heads to Hyper's in-order request dispatch.
//!
//! A single TLS read can span a head, a body and more requests. Leave validation
//! to Hyper and use its framing decision to locate the next head.
//! https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3

use std::sync::Mutex;

use pingly::h1::{HeadKind, Http1HeadBuffer, DEFAULT_HTTP1_HEAD_LIMIT};

#[derive(Default)]
pub(super) struct Http1Capture(Mutex<Pending>);

#[derive(Default)]
struct Pending {
    framing: Framing,
    // Read-ahead until dispatch, or a partial chunk-size or trailer line during upload.
    buffered: Vec<u8>,
}

enum Framing {
    Head(Http1HeadBuffer),
    Fixed(u64),
    ChunkSize,
    Chunk(u64),
    Trailers,
    Stopped,
}

// ===== impl Framing =====

impl Default for Framing {
    fn default() -> Self {
        Self::Head(Http1HeadBuffer::with_capacity(HeadKind::Request, 0))
    }
}

impl Framing {
    // Each non-final chunk includes a CRLF after its data.
    // https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1
    fn after_chunk_size(mut line: &[u8]) -> Option<Self> {
        // httparse counts leading zeros toward its 16-digit limit. Hyper limits
        // the numeric value, so retain just one digit for a zero-sized chunk.
        while matches!(line, [b'0', next, ..] if next.is_ascii_hexdigit()) {
            line = &line[1..];
        }
        let httparse::Status::Complete((_, size)) = httparse::parse_chunk_size(line).ok()? else {
            return None;
        };
        if size == 0 {
            Some(Self::Trailers)
        } else {
            size.checked_add(2).map(Self::Chunk)
        }
    }
}

// ===== impl Http1Capture =====

impl Http1Capture {
    pub(super) fn record(&self, bytes: &[u8]) {
        if let Ok(mut pending) = self.0.lock() {
            pending.record(bytes);
        }
    }

    /// Hyper supplies an exact size for fixed-length and empty HTTP/1 requests.
    /// Only chunked messages have an unknown size at dispatch.
    pub(super) fn claim(&self, body_length: Option<u64>) -> Option<Http1HeadBuffer> {
        let mut pending = self.0.lock().ok()?;
        let Framing::Head(head) = std::mem::replace(&mut pending.framing, Framing::Stopped) else {
            return None;
        };
        if !head.is_complete() {
            return None;
        }
        pending.framing = match body_length {
            Some(0) => Framing::default(),
            Some(length) => Framing::Fixed(length),
            None => Framing::ChunkSize,
        };
        let ahead = std::mem::take(&mut pending.buffered);
        pending.record(&ahead);
        Some(head)
    }
}

// ===== impl Pending =====

impl Pending {
    fn record(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match &mut self.framing {
                Framing::Head(head) => {
                    let consumed = head.extend(bytes);
                    if head.is_full() && !head.is_complete() {
                        self.stop();
                    } else {
                        self.buffer(&bytes[consumed..]);
                    }
                    return;
                }
                Framing::Fixed(remaining) | Framing::Chunk(remaining) => {
                    let skip = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(bytes.len());
                    bytes = &bytes[skip..];
                    *remaining -= skip as u64;
                    if *remaining == 0 {
                        self.framing = match self.framing {
                            Framing::Fixed(_) => Framing::default(),
                            _ => Framing::ChunkSize,
                        };
                    }
                }
                Framing::ChunkSize | Framing::Trailers => {
                    let Some(end) = bytes.iter().position(|&b| b == b'\n') else {
                        self.buffer(bytes);
                        return;
                    };
                    if !self.buffer(&bytes[..=end]) {
                        return;
                    }
                    bytes = &bytes[end + 1..];
                    if matches!(self.framing, Framing::ChunkSize) {
                        let Some(next) = Framing::after_chunk_size(&self.buffered) else {
                            self.stop();
                            return;
                        };
                        self.framing = next;
                    } else if self.buffered == b"\r\n" {
                        self.framing = Framing::default();
                    }
                    self.buffered.clear();
                }
                Framing::Stopped => return,
            }
        }
    }

    fn buffer(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > DEFAULT_HTTP1_HEAD_LIMIT - self.buffered.len() {
            self.stop();
            return false;
        }
        self.buffered.extend_from_slice(bytes);
        true
    }

    // Never guess where the next request starts after losing a framing boundary.
    fn stop(&mut self) {
        self.framing = Framing::Stopped;
        self.buffered.clear();
        tracing::debug!("HTTP/1 request capture lost framing");
    }
}

#[cfg(test)]
mod tests {
    use super::{Http1Capture, DEFAULT_HTTP1_HEAD_LIMIT};

    const NEXT: &[u8] = b"GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n";

    #[test]
    fn skip_body_across_read_and_dispatch_boundaries() {
        let fixed = b"POST / HTTP/1.1\r\nContent-Length: 8\r\n\r\n";
        let chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        for (head, length, body) in [
            (fixed.as_slice(), Some(8), b"AB\r\n\r\nCD".as_slice()),
            (
                chunked.as_slice(),
                None,
                b"8;ext=yes\r\nAB\r\n\r\nCD\r\n0\r\nEnd: yes\r\n\r\n",
            ),
            (chunked.as_slice(), None, b"0\r\n\r\n"),
            (
                chunked.as_slice(),
                None,
                b"00000000000000008;ext=yes\r\nAB\r\n\r\nCD\r\n00000000000000000\r\n\r\n",
            ),
        ] {
            let rest = [body, NEXT].concat();
            for split in 0..=rest.len() {
                let capture = Http1Capture::default();
                capture.record(&[head, &rest[..split]].concat());
                assert_eq!(capture.claim(length).unwrap().as_bytes(), head);
                for byte in rest[split..].chunks(1) {
                    capture.record(byte);
                }
                assert_eq!(
                    capture.claim(Some(0)).unwrap().as_bytes(),
                    NEXT,
                    "split {split}"
                );
            }
        }
    }

    #[test]
    fn lost_boundaries_never_reuse_or_guess_a_head() {
        let capture = Http1Capture::default();
        capture.record(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert!(capture.claim(None).is_some());
        capture.record(b"1;");
        capture.record(&vec![b'a'; DEFAULT_HTTP1_HEAD_LIMIT]);
        capture.record(b"\r\nx\r\n0\r\n\r\n");
        capture.record(NEXT);
        assert!(capture.claim(Some(0)).is_none());
    }
}
