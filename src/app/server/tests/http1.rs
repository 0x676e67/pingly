//! Raw HTTP/1 requests over a persistent TLS connection.

use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::{test_router, with_tls_server};

async fn response(reader: &mut (impl AsyncBufRead + Unpin), status: u16) -> Vec<u8> {
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with(&format!("HTTP/1.1 {status} ")), "{line}");
    let mut length = None;
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    if status == 304 || status == 101 {
        assert_eq!(length, None);
        return Vec::new();
    }
    let mut body = vec![0; length.unwrap()];
    reader.read_exact(&mut body).await.unwrap();
    body
}

#[tokio::test]
async fn reused_requests_keep_their_own_ordered_fields() {
    with_tls_server(b"http/1.1", test_router(), 1, async |tls| {
        let mut client = BufReader::new(tls);
        for tag in ["first", "second"] {
            let request = format!(
                "GET /api/all HTTP/1.1\r\nHost: localhost\r\nX-Tag: {tag}\r\nuSer-Agent: {tag}\r\nx-TAG: last\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let report: Value = serde_json::from_slice(&response(&mut client, 200).await).unwrap();
            assert_eq!(report["user_agent"], tag);
            assert_eq!(report["http1"], json!([
                {"name":"Host","value":"localhost"},
                {"name":"X-Tag","value":tag},
                {"name":"uSer-Agent","value":tag},
                {"name":"x-TAG","value":"last"}
            ]));
        }
    }).await;
}

#[tokio::test]
async fn pipelined_requests_skip_fixed_and_chunked_bodies_and_trailers() {
    with_tls_server(b"http/1.1", test_router(), 1, async |tls| {
        let mut client = BufReader::new(tls);
        let wire = concat!(
            "POST /api/http1 HTTP/1.1\r\nHost: localhost\r\nX-Id: fixed\r\nContent-Length: 8\r\n\r\n",
            "AB\r\n\r\nCD",
            "POST /api/http1 HTTP/1.1\r\nHost: localhost\r\nX-Id: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            "00000000000000008;name=abc\r\nAB\r\n\r\nCD\r\n2\r\nxy\r\n0\r\nX-End: yes\r\n\r\n",
            "GET /api/http1 HTTP/1.1\r\nHost: localhost\r\nX-Id: final\r\n\r\n",
        );
        client.write_all(wire.as_bytes()).await.unwrap();
        for tag in ["fixed", "chunked", "final"] {
            let report: Value = serde_json::from_slice(&response(&mut client, 200).await).unwrap();
            assert_eq!(report["http1"][1], json!({"name":"X-Id","value":tag}));
        }
    }).await;
}

#[tokio::test]
async fn user_agent_summary_is_optional_and_field_bytes_are_preserved() {
    with_tls_server(b"http/1.1", test_router(), 1, async |tls| {
        let mut client = BufReader::new(tls);
        let utf8 = "Sample/1.0 (café)";
        let opaque = b"Sample/1.0 (\xff)";
        for (bytes, summary, field) in [
            (utf8.as_bytes(), json!(utf8), json!(utf8)),
            (
                opaque.as_slice(),
                Value::Null,
                json!({"hex":hex::encode(opaque)}),
            ),
        ] {
            let wire = [
                b"GET /api/http1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ".as_slice(),
                bytes,
                b"\r\n\r\n",
            ]
            .concat();
            client.write_all(&wire).await.unwrap();
            let report: Value = serde_json::from_slice(&response(&mut client, 200).await).unwrap();
            assert_eq!(report.get("user_agent"), Some(&summary));
            assert_eq!(report["http1"][1]["value"], field);
        }
    })
    .await;
}

#[tokio::test]
async fn revalidation_then_upgrade_reports_the_websocket_handshake() {
    with_tls_server(b"http/1.1", test_router(), 1, async |tls| {
        let mut client = BufReader::new(tls);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: *\r\n\r\n")
            .await
            .unwrap();
        response(&mut client, 304).await;
        let upgrade = concat!(
            "GET /api/websocket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n",
            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        client.write_all(upgrade.as_bytes()).await.unwrap();
        response(&mut client, 101).await;

        // The connected event is one unmasked server text frame.
        assert_eq!(client.read_u8().await.unwrap(), 0x81);
        let len = match client.read_u8().await.unwrap() {
            126 => usize::from(client.read_u16().await.unwrap()),
            len @ 0..=125 => usize::from(len),
            other => panic!("unexpected length byte {other}"),
        };
        let mut payload = vec![0; len];
        client.read_exact(&mut payload).await.unwrap();
        let event: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(event["type"], "connected");
        assert_eq!(
            event["headers"][1],
            json!({"name":"Upgrade","value":"websocket"})
        );
    })
    .await;
}
