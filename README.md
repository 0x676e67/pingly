# pingly

[![CI](https://github.com/0x676e67/pingly/actions/workflows/ci.yml/badge.svg)](https://github.com/0x676e67/pingly/actions/workflows/ci.yml)
[![Crates.io License](https://img.shields.io/crates/l/pingly)](./LICENSE)
[![crates.io](https://img.shields.io/crates/v/pingly.svg?logo=rust)](https://crates.io/crates/pingly)

> 🚀 Help me work seamlessly with open source sharing by [sponsoring me on GitHub](https://github.com/0x676e67/0x676e67/blob/main/SPONSOR.md)

**Pingly** inspects TLS, HTTP, QUIC, and TCP traffic as a server or Rust library.

## Features

- JA3, JA4, Akamai HTTP/2, HTTP/3, and passive TCP fingerprints
- Ordered HTTP/1 fields, HTTP/2 frames, QPACK fields, and QUIC transport parameters
- Incremental parsers and Serde round trips for saved captures
- Linux packet capture with TCP and request latency analysis
- Browser-based protocol inspection
- Automatic ACME certificates with TLS-ALPN-01 or HTTP-01

## Manual

Building the Linux server with `--features server` requires Rust 1.100.1 or later for `sdjournal`.
The library with default features supports Rust 1.96.

```bash
$ pingly -h
TLS and HTTP/1/2/3 fingerprint analysis server

Usage: pingly
       pingly <COMMAND>

Commands:
  run      Run tracking server
  systemd  Manage the systemd service
  help     Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version

$ pingly systemd -h
Manage the systemd service

Usage: pingly systemd <COMMAND>

Commands:
  start    Install, enable, and start the systemd service
  restart  Update and restart the systemd service
  stop     Stop the systemd service
  logs     Show recent systemd logs and follow new entries
  status   Show the systemd service status
  help     Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## Analysis requests

The report endpoints accept HTTP methods other than CONNECT. Use `/api/websocket` for
WebSocket handshakes. A CONNECT request to a report endpoint returns 405 with an
`Allow` header. The navigation probe accepts GET and HEAD.

The `user_agent` summary is a string when the field contains valid UTF-8 and `null` when
the field is missing or contains other bytes. The protocol sections retain the original
field values. On a persistent HTTP/1 connection, `http1` contains the current request's
headers in their original order and casing. If the capture loses a message boundary,
Pingly omits `http1` for requests it cannot match.

## HTTP/2 stream reports

On HTTP/2, `/api/http2` and `/api/all` show connection-level frames and the current request
stream. Add `?connection=reuse` to include the captured connection history. The snapshot ends
before the server sends the report itself. A later request on the same connection can show that
response. `http2.current_stream_id` identifies the request that produced the report. If Pingly
cannot match its opening HEADERS, the history reports a null ID and a scoped response omits
`http2`. If capture stops before the first request HEADERS, the history keeps the available
events and the cause of truncation. It omits `akamai_fingerprint`, `akamai_fingerprint_hash`,
`h2_text` and `h2_text_hash` because the opening sequence is incomplete.

Each direction captures up to 512 wire frames, 1 MiB of input and 1 MiB of decoded fields
(name and value lengths plus 32 bytes per field). DATA previews retain up to 64 bytes per frame.
When events are missing, `http2.capture_truncated` is true and `http2.capture.client` or
`http2.capture.server` records the first cause (`frame_limit`, `byte_limit`, `header_limit` or
`parse_error`). Byte totals for that direction are lower bounds and stream endings may be missing.
Shortening a DATA preview alone does not truncate the timeline.

After a gap in server frames, Pingly may have missed a stream refusal. If several pending
requests have identical headers, or both directions have gaps, Pingly leaves the current
stream unidentified. You can still inspect the captured streams with `?connection=reuse`.

## HTTP/3 requests

On HTTP/3, the report endpoints limit request bodies to 256 KiB and allow 10 seconds
to read the body. Empty DATA frames do not end the upload. Oversized requests receive 413
and incomplete uploads that time out receive 408. HEAD responses omit the body, including
on errors. If `Content-Length` is invalid or disagrees with the DATA byte count, Pingly
resets that request stream with [`H3_MESSAGE_ERROR`](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2).

Only `/api/http3`, `/api/all` and the navigation probe wait for the client's SETTINGS
to compute the HTTP/3 fingerprint. If SETTINGS are still unavailable after five seconds,
the report omits the `http3` section.

## Browser probes

**Navigation** opens `/api/priority/navigation?connection=reuse` in a popup to capture
the priority of a document request. This GET endpoint returns the same report format
as `/api/all` with a `text/plain` content type so the page can read it in browsers
with a built-in JSON viewer. Fetch probes continue to use `/api/all` and `application/json`.

In the WebSocket debugger, choose a preferred HTTP version before connecting.
The browser makes the final choice. Check the connection status and opening headers
to see whether it used HTTP/1.1 Upgrade or HTTP/2 Extended CONNECT. If the versions
differ, the debugger shows both and keeps the connection open for messages.

## Compare two reports

Save two `/api/all` responses from the same test endpoint. For a connection timeline,
request `/api/all?connection=reuse`. Open `/#compare` in Pingly and choose a JSON file for
each side (up to 8 MiB each). When both sides are empty, you can drop two files together
to load Report A and Report B in order. Select **Try an example** to explore without files.

Select matching request streams when a report contains multiple requests or the capture
may be incomplete. **Swap reports** moves each report with its selected stream.

Compare highlights the first confirmed difference in negotiated TLS version, HTTP version,
initial client HTTP/2 SETTINGS, pseudo-header order, or selected request header names, in that
order. Older reports with only `http2.sent_frames` are supported. Missing sections stay
unavailable. Server SETTINGS provide context only.

Files are read in the browser. Compare keeps only the displayed protocol data and stream IDs
in memory. It never uploads the reports or adds them to the live JSON view or downloads.

## Deployment

The Alpine image is published to `ghcr.io/0x676e67/pingly`. Run it locally with:

```bash
docker run --rm --name pingly \
  -p 8181:8181 \
  -v pingly-state:/var/lib/pingly \
  ghcr.io/0x676e67/pingly:latest
```

For a public deployment, keep ACME data in a named volume and map port 443 for the default
TLS-ALPN-01 challenge:

```bash
docker run -d --name pingly --restart unless-stopped \
  -p 443:8181 \
  -v pingly-state:/var/lib/pingly \
  ghcr.io/0x676e67/pingly:latest run --bind 0.0.0.0:8181 \
  --acme-domain pingly.us.kg \
  --acme-email admin@gmail.com \
  --acme-production
```

For HTTP-01, also pass `-p 80:8080`, `--acme-challenge http-01`, and
`--acme-http-bind 0.0.0.0:8080`.

## Library

Add Pingly to your project:

```toml
[dependencies]
pingly = "0.2"
```

The parsers work with captured protocol bytes. For example, a TLS ClientHello can span several TLS
records:

```rust
use pingly::tls::ClientHello;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read("client-hello.bin")?;
    let hello = ClientHello::parse(&bytes)?;

    println!("JA3: {}", hello.ja3().hash);
    println!("JA4: {}", hello.ja4().fingerprint);
    Ok(())
}
```

HTTP/3 parsing expects decrypted QUIC stream bytes; the library does not decrypt UDP packets. See
the [examples](./examples) for incremental parsing, protocol fingerprints, and saved JSON.

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](./LICENSE)).

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the [Apache-2.0](./LICENSE) license, shall be licensed as above, without any additional terms or conditions.
