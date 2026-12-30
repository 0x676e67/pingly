use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{test_router, with_tls_server};

#[tokio::test]
async fn pipelined_reports_keep_their_own_headers() {
    with_tls_server(b"http/1.1", test_router(), 1, async |mut tls| {
        // The fixed body looks like a header boundary. Hyper also accepts
        // chunk sizes with more than 16 digits when padded with zeroes.
        let requests = b"POST /api/http1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: first\r\n\
            Content-Length: 8\r\n\r\nAB\r\n\r\nCD\
            POST /api/http1 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: \xff\r\n\
            Transfer-Encoding: chunked\r\n\r\n00000000000000008;ext=yes\r\nAB\r\n\r\nCD\r\n\
            0\r\nX-End: yes\r\n\r\n\
            GET /api/http1 HTTP/1.1\r\nHost: localhost\r\nuSer-Agent: last\r\nConnection: close\r\n\r\n";
        tls.write_all(requests).await.unwrap();
        let mut replies = String::new();
        tls.read_to_string(&mut replies).await.unwrap();
        let reports: Vec<Value> = replies
            .split("HTTP/1.1 ")
            .skip(1)
            .map(|reply| {
                let (head, body) = reply.split_once("\r\n\r\n").unwrap();
                assert!(head.starts_with("200 "), "{head}");
                serde_json::from_str(body).unwrap()
            })
            .collect();
        assert_eq!(reports[0]["http1"][1]["value"], "first");
        assert_eq!(reports[1].get("user_agent"), Some(&Value::Null));
        assert_eq!(reports[1]["http1"][1]["value"], json!({"hex":"ff"}));
        assert_eq!(
            reports[2]["http1"][1],
            json!({"name":"uSer-Agent","value":"last"})
        );
    })
    .await;
}
