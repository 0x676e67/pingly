//! Raw QUIC requests exercise frame boundaries and delayed SETTINGS independently of h3's client.

use std::time::Duration;

use h3::error::Code;
use pingly::h3::{parse_response_stream, Frame};
use quinn::{Connection, RecvStream, SendStream};
use quinn_proto::coding::Codec;
use tokio::time::timeout;

use super::{assert_rejection, routes, test_acceptor, test_client_config, test_router, Handle};
use crate::server::quic;

async fn with_server(check: impl AsyncFnOnce(&Connection)) {
    timeout(
        routes::REQUEST_BODY_READ_TIMEOUT + Duration::from_secs(10),
        async {
            let bind = "127.0.0.1:0".parse().unwrap();
            let (acceptor, cert) = test_acceptor();
            let server = quic::bind(bind, acceptor.default_config(), 8, false).unwrap();
            let address = server.local_addr().unwrap();
            let handle = Handle::new();
            let task = tokio::spawn(quic::serve(server, test_router(), false, handle.clone()));
            let client = quinn::Endpoint::client(bind).unwrap();
            let peer = client
                .connect_with(test_client_config(cert), address, "localhost")
                .unwrap()
                .await
                .unwrap();
            check(&peer).await;
            peer.close(0x100u32.into(), b"test complete");
            handle.request_graceful_shutdown();
            task.await.unwrap().unwrap();
        },
    )
    .await
    .expect("HTTP/3 loopback timed out");
}

async fn settings(peer: &Connection) -> SendStream {
    let mut stream = peer.open_uni().await.unwrap();
    stream.write_all(&[0, 4, 0]).await.unwrap();
    stream
}

pub(super) fn headers(method: &str, path: &str, lengths: &[&str]) -> Vec<u8> {
    let fields = [
        (":method", method),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", path),
    ]
    .into_iter()
    .chain(lengths.iter().map(|&value| ("content-length", value)));
    let mut block = Vec::new();
    qpack::encode_stateless(&mut block, fields.map(qpack::HeaderField::from)).unwrap();
    let mut wire = vec![1];
    quinn::VarInt::try_from(block.len())
        .unwrap()
        .encode(&mut wire);
    wire.extend_from_slice(&block);
    wire
}

async fn request(peer: &Connection, head: &[u8], body: &[u8]) -> RecvStream {
    let (mut send, recv) = peer.open_bi().await.unwrap();
    send.write_all(head).await.unwrap();
    send.write_all(body).await.unwrap();
    send.finish().unwrap();
    recv
}

fn data_frame(size: usize) -> Vec<u8> {
    let mut wire = vec![0];
    quinn::VarInt::try_from(size).unwrap().encode(&mut wire);
    wire.resize(wire.len() + size, 0);
    wire
}

async fn report(mut recv: RecvStream) -> serde_json::Value {
    let wire = recv.read_to_end(1024 * 1024).await.unwrap();
    let frames = parse_response_stream(&wire).unwrap();
    let mut body = Vec::new();
    for frame in frames {
        if let Frame::Data(data) = frame {
            body.extend_from_slice(data.data.as_ref());
        }
    }
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn empty_data_does_not_end_the_upload() {
    with_server(async |peer| {
        let _control = settings(peer).await;
        let (mut upload, mut response) = peer.open_bi().await.unwrap();
        upload.write_all(&super::post_headers(2)).await.unwrap();
        upload.write_all(&[0, 0]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), response.read_chunk(1, true))
                .await
                .is_err()
        );
        // Another stream finishes while this one is still waiting for data.
        let other = request(peer, &super::post_headers(0), &[0, 0]).await;
        assert!(report(other).await["http3"]["h3_text"].is_string());

        // Consecutive empty frames, two payloads and an empty QPACK trailer section.
        upload
            .write_all(&[0, 0, 0, 1, b'A', 0, 0, 0, 1, b'B', 1, 2, 0, 0])
            .await
            .unwrap();
        upload.finish().unwrap();
        let analysis = report(response).await;
        let events = analysis["http3"]["events"].as_array().unwrap();
        let sizes: Vec<_> = events
            .iter()
            .filter(|event| event["frame_type"] == "Data")
            .map(|event| event["length"].as_u64().unwrap())
            .collect();
        assert_eq!(sizes, [0, 0, 1, 0, 1]);
        assert_eq!(analysis["http3"]["streams"][0]["client_ended"], true);
    })
    .await;
}

#[tokio::test]
async fn empty_data_after_trailers_is_a_frame_order_error() {
    with_server(async |peer| {
        let _control = settings(peer).await;
        let head = super::post_headers(0);
        let mut response = request(peer, &head, &[0, 0, 1, 2, 0, 0, 0, 0]).await;
        assert!(!matches!(response.read_chunk(1, true).await, Ok(Some(_))));
        let error = peer.closed().await;
        assert!(
            matches!(&error, quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code.into_inner() == Code::H3_FRAME_UNEXPECTED.value()),
            "{error:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn malformed_trailers_keep_the_http3_message_error() {
    with_server(async |peer| {
        let _control = settings(peer).await;
        // QPACK field section prefix, literal uppercase field name X and empty value.
        let trailers = [1, 5, 0, 0, 0x21, b'X', 0];
        let mut response = request(peer, &super::post_headers(0), &trailers).await;
        let first = response.read_chunk(1, true).await;
        assert!(
            matches!(first, Err(quinn::ReadError::Reset(code))
                if code.into_inner() == Code::H3_MESSAGE_ERROR.value()),
            "{first:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn malformed_lengths_reset_only_the_request_stream() {
    with_server(async |peer| {
        let _control = settings(peer).await;
        let invalid = [&["2"][..], &["0"], &["+1"], &["1", "2"], &["1, 2"]];
        for lengths in invalid {
            let head = headers("POST", "/api/http3", lengths);
            let mut recv = request(peer, &head, &[0, 1, b'x']).await;
            let first = recv.read_chunk(1, true).await;
            assert!(
                matches!(first, Err(quinn::ReadError::Reset(code))
                    if code.into_inner() == Code::H3_MESSAGE_ERROR.value()),
                "{lengths:?}: {first:?}"
            );
        }
        // A still-open upload that already exceeds its declared length must stop.
        let (mut send, mut recv) = peer.open_bi().await.unwrap();
        send.write_all(&super::post_headers(0)).await.unwrap();
        send.write_all(&[0, 0, 0, 1, b'x']).await.unwrap();
        let stopped = send.stopped().await.unwrap().unwrap();
        assert_eq!(stopped.into_inner(), Code::H3_MESSAGE_ERROR.value());
        assert!(matches!(recv.read_chunk(1, true).await,
            Err(quinn::ReadError::Reset(code)) if code.into_inner() == Code::H3_MESSAGE_ERROR.value()));

        let head = headers("POST", "/api/http3?connection=reuse", &["1", "1"]);
        let analysis = report(request(peer, &head, &[0, 1, b'x']).await).await;
        let events = analysis["http3"]["events"].as_array().unwrap();
        let resets = events.iter().filter(|event| {
            event["direction"] == "ServerToClient"
                && event["event_type"] == "Reset"
                && event["error_code"] == Code::H3_MESSAGE_ERROR.value()
        });
        assert_eq!(resets.count(), invalid.len() + 1);
    })
    .await;
}

#[tokio::test]
async fn enforce_body_limit_after_empty_data_and_capture_truncation() {
    with_server(async |peer| {
        let _control = settings(peer).await;
        // Exhaust the event log before the first payload-bearing frame.
        let mut body = vec![0; 2 * 600];
        body.extend(data_frame(routes::MAX_REQUEST_BODY_SIZE));
        let exact = super::post_headers(routes::MAX_REQUEST_BODY_SIZE);
        let analysis = report(request(peer, &exact, &body).await).await;
        assert_eq!(analysis["http3"]["capture_truncated"], true);

        body.extend_from_slice(&[0, 0, 0, 1, b'x']);
        let head = headers("POST", "/api/http3", &[]);
        let mut response = request(peer, &head, &body).await;
        let wire = response.read_to_end(4096).await.unwrap();
        assert_rejection(&wire, "413");
        assert!(parse_response_stream(&wire)
            .unwrap()
            .iter()
            .any(|frame| matches!(frame, Frame::Data(data) if data.length > 0)));
    })
    .await;
}

fn assert_head_error(wire: &[u8], status: &str) {
    assert_rejection(wire, status);
    assert!(!parse_response_stream(wire)
        .unwrap()
        .iter()
        .any(|frame| matches!(frame, Frame::Data(_))));
}

#[tokio::test]
async fn head_rejections_never_send_data() {
    with_server(async |peer| {
        let _control = settings(peer).await;
        for (length, status) in [(routes::MAX_REQUEST_BODY_SIZE + 1, "413"), (1, "408")] {
            let (mut send, mut response) = peer.open_bi().await.unwrap();
            send.write_all(&headers("HEAD", "/api/http3", &[&length.to_string()]))
                .await
                .unwrap();
            let wire = response.read_to_end(4096).await.unwrap();
            assert_head_error(&wire, status);
        }

        // Writing beyond the initial stream window ensures h3 has resolved
        // HEADERS and started reading the body before the upload is reset.
        let (mut send, mut response) = peer.open_bi().await.unwrap();
        let length = routes::MAX_REQUEST_BODY_SIZE;
        send.write_all(&headers("HEAD", "/api/http3", &[&length.to_string()]))
            .await
            .unwrap();
        send.write_all(&data_frame(length / 2)).await.unwrap();
        send.reset(0x10cu32.into()).unwrap();
        let wire = response.read_to_end(4096).await.unwrap();
        assert_head_error(&wire, "400");
    })
    .await;
}

#[tokio::test]
async fn missing_settings_omit_only_the_http3_section() {
    with_server(async |peer| {
        let head = headers("GET", "/api/all", &[]);
        let analysis = report(request(peer, &head, &[]).await).await;
        assert_eq!(analysis["http_version"], "HTTP/3.0");
        assert!(analysis.get("http3").is_none());
        let _control = settings(peer).await;
        let later = report(request(peer, &head, &[]).await).await;
        assert!(later["http3"]["h3_text"].is_string());
    })
    .await;
}

#[tokio::test]
async fn only_http3_reports_wait_for_settings() {
    with_server(async |peer| {
        let mut pending = Vec::new();
        for path in ["/api/all", "/api/http3", "/api/priority/navigation"] {
            pending.push(request(peer, &headers("GET", path, &[]), &[]).await);
        }
        timeout(Duration::from_secs(2), async {
            for path in ["/api/tls", "/api/http1", "/api/http2"] {
                let recv = request(peer, &headers("GET", path, &[]), &[]).await;
                assert_eq!(report(recv).await["http_version"], "HTTP/3.0");
            }
            let head = headers("POST", "/api/priority/navigation", &[]);
            let mut recv = request(peer, &head, &[]).await;
            assert_rejection(&recv.read_to_end(4096).await.unwrap(), "405");
        })
        .await
        .expect("unrelated response waited for SETTINGS");
        for recv in &mut pending {
            assert!(timeout(Duration::from_millis(50), recv.read_chunk(1, true))
                .await
                .is_err());
        }
        let _control = settings(peer).await;
        for recv in pending {
            assert!(report(recv).await["http3"]["h3_text"].is_string());
        }
    })
    .await;
}
