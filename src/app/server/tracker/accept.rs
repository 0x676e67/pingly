//! TLS acceptor that selects an HTTP inspector from the negotiated ALPN protocol.
//!
//! HTTP/2 over TLS uses the `h2` protocol identifier defined by
//! [RFC 9113, Section 3.2](https://www.rfc-editor.org/rfc/rfc9113#section-3.2).

use std::{io, sync::Arc, time::Instant};

use axum::http::{Request, Version};
use futures_util::future::BoxFuture;
use hyper::service::Service;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{
    http1::Http1Capture,
    info::ConnectionTrack,
    inspector::{Http1Inspector, Http2Inspector, Inspector, TlsInspector},
};
use crate::server::{
    accept::{Accept, AcceptOutcome},
    tls::rustls::RustlsAcceptor,
};

/// Adds TLS, HTTP/1, and HTTP/2 capture to accepted HTTPS connections.
#[derive(Clone)]
pub struct TrackAcceptor(RustlsAcceptor);

impl TrackAcceptor {
    /// Wraps the TLS acceptor used by the server.
    pub fn new(acceptor: RustlsAcceptor) -> Self {
        Self(acceptor)
    }
}

/// Adds request-scoped connection metadata before Hyper starts polling the response future.
#[derive(Clone)]
pub struct TrackService<S> {
    /// Per-connection router service.
    inner: S,

    /// Metadata shared by requests accepted on this connection.
    connection_track: ConnectionTrack,

    /// Read-ahead shared only while Hyper is serving HTTP/1 on this connection.
    http1: Option<Arc<Http1Capture>>,
}

impl<S, B> Service<Request<B>> for TrackService<S>
where
    B: hyper::body::Body,
    S: Service<Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    #[inline]
    fn call(&self, mut request: Request<B>) -> Self::Future {
        let mut track = self.connection_track.claim_request(&request);
        if let (Some(capture), Version::HTTP_10 | Version::HTTP_11) =
            (&self.http1, request.version())
        {
            if let Some(head) = capture.claim(request.body().size_hint().exact()) {
                track.set_http1_request_capture(head);
            }
        }
        request.extensions_mut().insert(track);
        self.inner.call(request)
    }
}

impl<I, S> Accept<I, S> for TrackAcceptor
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = Inspector<I>;
    type Service = TrackService<S>;
    type Future = BoxFuture<'static, io::Result<AcceptOutcome<Self::Stream, Self::Service>>>;

    #[inline]
    fn accept(&self, stream: I, service: S) -> Self::Future {
        let acceptor = self.0.clone();
        Box::pin(async move {
            let handshake_started = Instant::now();
            let (mut stream, service) =
                match acceptor.accept(TlsInspector::new(stream), service).await? {
                    AcceptOutcome::Serve { stream, service } => (stream, service),
                    AcceptOutcome::Handled => return Ok(AcceptOutcome::Handled),
                };
            let mut connect_track = ConnectionTrack::default();
            connect_track.set_tls_handshake_duration(handshake_started.elapsed());
            connect_track.set_client_hello(stream.get_mut().0.client_hello());
            connect_track.set_tls_version_negotiated(stream.get_ref().1.protocol_version());

            let (stream, http1) = match stream.get_ref().1.alpn_protocol() {
                Some(b"h2") => {
                    tracing::debug!("negotiated ALPN protocol: HTTP/2");
                    let inspector = Http2Inspector::new(stream);
                    connect_track.set_http2_capture(inspector.capture());
                    (Inspector::Http2(inspector), None)
                }
                _ => {
                    tracing::debug!("negotiated ALPN protocol: HTTP/1.1 or not set");
                    let capture = Arc::new(Http1Capture::default());
                    let inspector = Http1Inspector::new(stream, &capture);
                    (Inspector::Http1(inspector), Some(capture))
                }
            };

            Ok(AcceptOutcome::Serve {
                stream,
                service: TrackService {
                    inner: service,
                    connection_track: connect_track,
                    http1,
                },
            })
        })
    }
}
