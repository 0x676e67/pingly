//! Exercise the inspector, h2 dispatch and request reports over the same TLS connection.

use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc, time::Duration};

use axum::routing::post;
use httlib_hpack::Encoder;
use pingly::h2::{
    frame::{
        ErrorCodeName,
        ErrorCodeName::{ProtocolError, RefusedStream},
    },
    Frame, Http2Parser, HTTP2_CLIENT_PREFACE,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    client::TlsStream,
    rustls::{crypto::aws_lc_rs, ClientConfig, RootCertStore},
    TlsConnector,
};

use super::{test_acceptor, test_router, Handle, HttpServer};
use crate::server::TrackAcceptor;

const SCOPED: &str = "/api/http2";
const HISTORY: &str = "/api/http2?connection=reuse";

struct Client {
    tls: TlsStream<TcpStream>,
    parser: Http2Parser,
}

async fn with_server(max_streams: u32, check: impl AsyncFnOnce(&mut Client)) {
    timeout(Duration::from_secs(15), async {
        let (acceptor, certificate) = test_acceptor();
        let router = test_router().route("/large", post(|| async { vec![0u8; 1024 * 1024] }));
        let mut server =
            HttpServer::bind_tcp((Ipv4Addr::LOCALHOST, 0).into(), router, 60, acceptor)
                .await
                .unwrap()
                .map_acceptor(TrackAcceptor::new);
        server
            .tcp_builder
            .http2()
            .max_concurrent_streams(max_streams);
        let address = server.tcp_listener.local_addr().unwrap();
        let handle = Handle::new();
        let task = tokio::spawn(server.serve(handle.clone()));

        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let mut config = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let socket = TcpStream::connect(address).await.unwrap();
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), socket)
            .await
            .unwrap();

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
        drop(client);
        handle.request_graceful_shutdown();
        task.await.unwrap().unwrap();
    })
    .await
    .expect("HTTP/2 loopback test timed out");
}

fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut wire = vec![len[1], len[2], len[3], kind, flags];
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn post_headers(path: &str, authority_field: &str) -> Vec<u8> {
    let mut encoder = Encoder::default();
    let mut block = Vec::new();
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "https"),
        (":path", path),
        (authority_field, "localhost"),
        ("content-length", "1"),
    ] {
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
