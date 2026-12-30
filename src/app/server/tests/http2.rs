//! Exercise the inspector, h2 dispatch and request reports over the same TLS connection.

use std::collections::BTreeMap;

use axum::routing::post;
use httlib_hpack::Encoder;
use pingly::h2::{
    frame::{
        ErrorCodeName,
        ErrorCodeName::{ProtocolError, RefusedStream},
        HeadersFrame,
    },
    Frame, Http2Parser, HTTP2_CLIENT_PREFACE,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::client::TlsStream;

use super::{test_router, with_tls_server};

const SCOPED: &str = "/api/http2";
const HISTORY: &str = "/api/http2?connection=reuse";

struct Client {
    tls: TlsStream<TcpStream>,
    parser: Http2Parser,
}

async fn with_server(max_streams: u32, check: impl AsyncFnOnce(&mut Client)) {
    let router = test_router().route("/large", post(|| async { vec![0u8; 1024 * 1024] }));
    with_tls_server(b"h2", router, max_streams, async |mut tls| {
        // Allow the large response to finish without waiting for further WINDOW_UPDATEs.
        let mut preface = HTTP2_CLIENT_PREFACE.to_vec();
        preface.extend(frame(4, 0, 0, &[0, 4, 0, 64, 0, 0]));
        preface.extend(frame(8, 0, 0, &(4u32 << 20).to_be_bytes()));
        tls.write_all(&preface).await.unwrap();
        let mut client = Client {
            tls,
            parser: Http2Parser::without_preface(),
        };
        check(&mut client).await;
    })
    .await;
}

fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut wire = vec![len[1], len[2], len[3], kind, flags];
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn post_headers(path: &str, authority_field: &str) -> Vec<u8> {
    header_block(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", path),
        (authority_field, "localhost"),
        ("content-length", "1"),
    ])
}

fn header_block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut encoder = Encoder::default();
    let mut block = Vec::new();
    for (name, value) in fields {
        encoder
            .encode(
                (name.as_bytes().to_vec(), value.as_bytes().to_vec(), 0),
                &mut block,
            )
            .unwrap();
    }
    block
}

fn request(id: u32, headers: &[u8], body: &[u8]) -> Vec<u8> {
    [frame(1, 4, id, headers), frame(0, 1, id, body)].concat()
}

impl Client {
    async fn await_extended_connect(&mut self) {
        let mut buf = [0; 16384];
        loop {
            let n = self.tls.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "connection closed before server SETTINGS");
            for incoming in self.parser.push(&buf[..n]).unwrap() {
                if let Frame::Settings(settings) = incoming {
                    if !settings.is_ack() {
                        assert!(settings
                            .settings
                            .iter()
                            .any(|setting| setting.value() == (8, 1)));
                        self.tls.write_all(&frame(4, 1, 0, &[])).await.unwrap();
                        return;
                    }
                }
            }
        }
    }

    async fn response_headers(
        &mut self,
        id: u32,
        flags: u8,
        fields: &[(&str, &str)],
    ) -> HeadersFrame {
        self.tls
            .write_all(&frame(1, flags, id, &header_block(fields)))
            .await
            .unwrap();
        let mut buf = [0; 16384];
        loop {
            let n = self.tls.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "connection closed without a response");
            for frame in self.parser.push(&buf[..n]).unwrap() {
                match frame {
                    Frame::Headers(headers) if headers.stream_id == id => return headers,
                    Frame::RstStream(reset) if reset.stream_id == id => {
                        panic!("unexpected reset {reset:?}")
                    }
                    Frame::GoAway(reason) if reason.error_code.id != 0 => {
                        panic!("unexpected GOAWAY {reason:?}")
                    }
                    _ => {}
                }
            }
        }
    }

    async fn exchange(
        &mut self,
        wire: &[u8],
        responses: usize,
        mut expected_reset: Option<(u32, ErrorCodeName)>,
    ) -> BTreeMap<u32, Vec<u8>> {
        self.tls.write_all(wire).await.unwrap();
        self.tls.flush().await.unwrap();
        let mut bodies = BTreeMap::<u32, Vec<u8>>::new();
        let mut finished = 0;
        let mut buf = [0; 16384];
        while finished < responses || expected_reset.is_some() {
            let len = self.tls.read(&mut buf).await.unwrap();
            assert_ne!(len, 0, "connection closed before all responses arrived");
            for response in self.parser.push(&buf[..len]).unwrap() {
                match response {
                    Frame::Settings(settings) if !settings.is_ack() => {
                        self.tls.write_all(&frame(4, 1, 0, &[])).await.unwrap();
                    }
                    Frame::Headers(headers) => {
                        assert_eq!(headers.header_value(b":status"), Some(b"200".as_slice()));
                    }
                    Frame::Data(data) => {
                        bodies
                            .entry(data.stream_id)
                            .or_default()
                            .extend_from_slice(&data.data);
                        finished += usize::from(data.is_end_stream());
                    }
                    Frame::RstStream(reset) => {
                        assert_eq!(
                            expected_reset.take(),
                            Some((reset.stream_id, reset.error_code.name))
                        );
                    }
                    Frame::GoAway(reason) => panic!("unexpected GOAWAY {reason:?}"),
                    _ => {}
                }
            }
        }
        bodies
    }

    async fn exhaust_server_capture(&mut self) {
        let large = request(1, &post_headers("/large", ":authority"), b"A");
        assert_eq!(self.exchange(&large, 1, None).await[&1].len(), 1024 * 1024);
    }
}

async fn check_reset_after_headers(path: &str) {
    with_server(3, async |client| {
        let headers = post_headers(path, ":authority");
        // Stream 1 opens normally, then its empty DATA violates content-length. Send all three
        // requests in one TLS write so h2 can flush the reset before dispatching stream 1.
        let wire = [
            request(1, &headers, b""),
            request(3, &headers, b"B"),
            request(5, &headers, b"C"),
        ]
        .concat();
        let bodies = client.exchange(&wire, 2, Some((1, ProtocolError))).await;
        assert!(!bodies.contains_key(&1));
        for (id, byte) in [(3, b'B'), (5, b'C')] {
            let report: Value = serde_json::from_slice(&bodies[&id]).unwrap();
            let h2 = &report["http2"];
            assert_eq!(h2["current_stream_id"], id, "response on stream {id}");
            let data = h2["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| {
                    event["direction"] == "ClientToServer"
                        && event["frame_type"] == "Data"
                        && event["stream_id"] == id
                })
                .unwrap();
            assert_eq!(data["data"], json!([byte]));
            if path == SCOPED {
                assert_eq!(h2["streams"].as_array().unwrap().len(), 1);
            } else {
                assert_eq!(h2["streams"][0]["stream_id"], 1);
                assert_eq!(h2["streams"][0]["reset"], true);
            }
        }
    })
    .await;
}

#[tokio::test]
async fn reset_after_headers_preserves_scoped_requests() {
    check_reset_after_headers(SCOPED).await;
}

#[tokio::test]
async fn reset_after_headers_preserves_history_selection() {
    check_reset_after_headers(HISTORY).await;
}

#[tokio::test]
async fn retry_after_server_capture_limit_skips_rejected_headers() {
    with_server(3, async |client| {
        client.exhaust_server_capture().await;
        let headers = post_headers(HISTORY, ":authority");
        // END_STREAM on the opening HEADERS contradicts content-length before dispatch.
        assert!(client
            .exchange(&frame(1, 5, 3, &headers), 0, Some((3, ProtocolError)))
            .await
            .is_empty());
        let bodies = client.exchange(&request(5, &headers, b"B"), 1, None).await;
        let report: Value = serde_json::from_slice(&bodies[&5]).unwrap();
        assert_eq!(report["http2"]["capture"]["server"], "byte_limit");
        assert_eq!(report["http2"]["current_stream_id"], 5);
    })
    .await;
}

#[tokio::test]
async fn retry_after_captured_refusal_claims_the_new_stream() {
    check_refusal(false).await;
}

#[tokio::test]
async fn retry_after_uncaptured_refusal_does_not_claim_the_rejected_stream() {
    check_refusal(true).await;
}

async fn check_refusal(server_gap: bool) {
    with_server(1, async |client| {
        if server_gap {
            client.exhaust_server_capture().await;
        }
        let headers = post_headers(HISTORY, ":authority");
        // Keep stream 3 open so h2 refuses stream 5.
        let wire = [
            frame(1, 4, 3, &post_headers(SCOPED, ":authority")),
            frame(1, 4, 5, &headers),
        ]
        .concat();
        client.exchange(&wire, 0, Some((5, RefusedStream))).await;
        let bodies = client.exchange(&frame(0, 1, 3, b"B"), 1, None).await;
        let report: Value = serde_json::from_slice(&bodies[&3]).unwrap();
        assert_eq!(report["http2"]["current_stream_id"], 3);

        // Without the reset, only the first retry is ambiguous.
        let first = if server_gap { Value::Null } else { json!(7) };
        for (id, expected) in [(7, first), (9, json!(9))] {
            let bodies = client.exchange(&request(id, &headers, b"C"), 1, None).await;
            let report: Value = serde_json::from_slice(&bodies[&id]).unwrap();
            let h2 = &report["http2"];
            assert_eq!(h2["capture_truncated"], server_gap);
            if server_gap {
                assert_eq!(h2["capture"]["server"], "byte_limit");
            }
            assert_eq!(h2.get("current_stream_id"), Some(&expected));
        }
    })
    .await;
}

#[tokio::test]
async fn utf8_user_agent_survives_http2_analysis() {
    with_server(3, async |client| {
        let agent = "Sample/1.0 (café)";
        let headers = header_block(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", SCOPED),
            ("user-agent", agent),
        ]);
        let bodies = client.exchange(&frame(1, 5, 1, &headers), 1, None).await;
        let report: Value = serde_json::from_slice(&bodies[&1]).unwrap();
        assert_eq!(report["user_agent"], agent);
    })
    .await;
}

#[tokio::test]
async fn not_modified_has_no_zero_content_length() {
    with_server(3, async |client| {
        let headers = client
            .response_headers(
                1,
                5,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "localhost"),
                    (":path", "/"),
                    ("if-none-match", "*"),
                ],
            )
            .await;
        assert_eq!(headers.header_value(b":status"), Some(b"304".as_slice()));
        assert_eq!(headers.header_value(b"content-length"), None);
    })
    .await;
}

#[tokio::test]
async fn only_websocket_routes_accept_extended_connect() {
    with_server(3, async |client| {
        client.await_extended_connect().await;
        // A rejected CONNECT must not drain a reusable connection. The next
        // request opens a real WebSocket on a new stream of the same connection.
        for (id, path, status) in [(1, "/api/all", "405"), (3, "/api/websocket", "200")] {
            let headers = client
                .response_headers(
                    id,
                    4,
                    &[
                        (":method", "CONNECT"),
                        (":protocol", "websocket"),
                        (":scheme", "https"),
                        (":authority", "localhost"),
                        (":path", path),
                        ("sec-websocket-version", "13"),
                    ],
                )
                .await;
            assert_eq!(
                headers.header_value(b":status"),
                Some(status.as_bytes()),
                "{path}"
            );
            if status == "405" {
                let allow = std::str::from_utf8(headers.header_value(b"allow").unwrap()).unwrap();
                assert!(allow.contains("GET"));
                assert!(!allow.contains("CONNECT"));
                client.tls.write_all(&frame(0, 1, id, &[])).await.unwrap();
            }
        }
    })
    .await;
}

#[tokio::test]
async fn host_without_authority_matches_the_dispatched_uri() {
    with_server(3, async |client| {
        let wire = request(1, &post_headers(SCOPED, "host"), b"A");
        let bodies = client.exchange(&wire, 1, None).await;
        let report: Value = serde_json::from_slice(&bodies[&1]).unwrap();
        assert_eq!(report["http2"]["current_stream_id"], 1);
    })
    .await;
}

#[tokio::test]
async fn history_before_first_headers_keeps_the_capture_gap() {
    with_server(3, async |client| {
        // h2 ignores unassigned extension frames. The inspector still counts them.
        let mut wire = frame(0xfe, 0, 0, &[]).repeat(512);
        wire.extend(request(1, &post_headers(HISTORY, ":authority"), b"A"));
        let bodies = client.exchange(&wire, 1, None).await;
        let report: Value = serde_json::from_slice(&bodies[&1]).unwrap();
        let h2 = &report["http2"];
        assert_eq!(h2["capture_truncated"], true);
        assert_eq!(h2["capture"]["client"], "frame_limit");
        assert_eq!(h2.get("current_stream_id"), Some(&Value::Null));
        assert_eq!(h2["sent_frames"].as_array().unwrap().len(), 512);
        assert!(!h2["events"].as_array().unwrap().is_empty());
        for field in [
            "akamai_fingerprint",
            "akamai_fingerprint_hash",
            "h2_text",
            "h2_text_hash",
        ] {
            assert!(h2.get(field).is_none());
        }
    })
    .await;
}
