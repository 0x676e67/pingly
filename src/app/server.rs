//! Axum routes served through coordinated HTTP/1, HTTP/2, and HTTP/3 listeners.
//!
//! Axum owns routing and middleware. Hyper serves TCP connections, while h3 and Quinn serve QUIC
//! connections. Pingora runtime scheduling is kept in [`runtime`].

mod accept;
mod certificate;
mod handle;
mod tls;
mod tracker;

pub(crate) mod routes;
pub(crate) mod runtime;

use std::{convert::Infallible, io, net::SocketAddr, time::Duration};

use axum::{body::Body, http::Request, response::Response, Router};
use hyper::service::Service;
use pingora_runtime::current_handle;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    task::JoinError,
};

use self::{
    accept::{Accept, DefaultAcceptor},
    tcp::ConnectInfoService,
};
pub(crate) use self::{
    handle::Handle,
    tls::{acme::AcmeRuntime, rustls::RustlsAcceptor},
    tracker::accept::TrackAcceptor,
};
use crate::Result;

const MAX_HEADER_LIST_SIZE: usize = 8 * 1024;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Coordinates the TCP HTTP/1 and HTTP/2 listener with an optional UDP HTTP/3 listener.
pub(crate) struct HttpServer<A = RustlsAcceptor> {
    /// TCP listener accepting HTTP/1 and HTTP/2 connections.
    tcp_listener: TcpListener,
    /// Application routes shared by every HTTP version.
    router: Router,
    /// Adapter responsible for plain TCP or TLS setup and request inspection.
    acceptor: A,
    /// Hyper connection settings shared by accepted TCP streams.
    tcp_builder: tcp::ConnectionBuilder,
    /// Whether one response should gracefully close its underlying connection.
    close_after_first_request: bool,
    /// Optional QUIC endpoint serving HTTP/3 on the matching port.
    quic_endpoint: Option<quinn::Endpoint>,
}

enum ListenerExit {
    /// The TCP accept loop ended.
    Tcp(std::result::Result<(), JoinError>),

    /// The QUIC accept loop ended.
    Quic(std::result::Result<Result<()>, JoinError>),
}

impl HttpServer<RustlsAcceptor> {
    /// Binds matching HTTPS and HTTP/3 listeners with one rustls configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the TCP or QUIC listener cannot bind or the QUIC TLS configuration is
    /// invalid.
    pub(crate) async fn new(
        bind: SocketAddr,
        keep_alive_timeout: u64,
        concurrent_limit: usize,
        acceptor: RustlsAcceptor,
        router: Router,
    ) -> Result<Self> {
        let rustls = acceptor.default_config();
        let mut server = Self::bind_tcp(bind, router, keep_alive_timeout, acceptor).await?;
        server.quic_endpoint = Some(quic::bind(
            server.tcp_listener.local_addr()?,
            rustls,
            concurrent_limit,
            server.close_after_first_request,
        )?);
        Ok(server)
    }

    /// Binds a plain HTTP/1 and HTTP/2 listener without TLS or HTTP/3.
    ///
    /// # Errors
    ///
    /// Returns an error when the TCP listener cannot bind.
    pub(crate) async fn new_plain(
        bind: SocketAddr,
        router: Router,
        keep_alive_timeout: u64,
    ) -> Result<HttpServer<DefaultAcceptor>> {
        HttpServer::bind_tcp(bind, router, keep_alive_timeout, DefaultAcceptor).await
    }
}

impl<A> HttpServer<A> {
    /// Binds the TCP listener and prepares shared Hyper connection settings.
    async fn bind_tcp(
        bind: SocketAddr,
        router: Router,
        keep_alive_timeout: u64,
        acceptor: A,
    ) -> Result<Self> {
        let (tcp_builder, close_after_first_request) = tcp::connection_builder(keep_alive_timeout);
        let tcp_listener = bind_tcp_listener(bind).await?;
        Ok(Self {
            tcp_listener,
            router,
            acceptor,
            tcp_builder,
            close_after_first_request,
            quic_endpoint: None,
        })
    }

    /// Replaces the connection acceptor while retaining listeners and protocol settings.
    pub(crate) fn map_acceptor<B>(self, map: impl FnOnce(A) -> B) -> HttpServer<B> {
        HttpServer {
            tcp_listener: self.tcp_listener,
            router: self.router,
            acceptor: map(self.acceptor),
            tcp_builder: self.tcp_builder,
            close_after_first_request: self.close_after_first_request,
            quic_endpoint: self.quic_endpoint,
        }
    }
}

async fn bind_tcp_listener(bind: SocketAddr) -> Result<TcpListener> {
    if bind.is_ipv4() {
        return Ok(TcpListener::bind(bind).await?);
    }

    bind_ipv6_tcp(bind).map_err(Into::into)
}

/// The IPv6 wildcard opts into IPv4-mapped connections; concrete addresses do not.
///
/// See [RFC 3493, Section 5.3](https://www.rfc-editor.org/rfc/rfc3493#section-5.3).
fn bind_ipv6_tcp(bind: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(!bind.ip().is_unspecified())?;
    socket.bind(&bind.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;

    let listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(listener)
}

impl<A> HttpServer<A>
where
    A: Accept<TcpStream, ConnectInfoService> + Clone + Send + Sync + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A::Service:
        Service<Request<Body>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    <A::Service as Service<Request<Body>>>::Future: Send + 'static,
    A::Future: Send,
{
    /// Serves configured listeners until graceful shutdown or a listener failure.
    ///
    /// # Errors
    ///
    /// Returns an error when a spawned listener task cannot be joined or the QUIC listener exits
    /// with a server error.
    pub(crate) async fn serve(self, handle: Handle) -> Result<()> {
        let Self {
            tcp_listener,
            router,
            acceptor,
            tcp_builder,
            close_after_first_request,
            quic_endpoint,
        } = self;

        let Some(quic_endpoint) = quic_endpoint else {
            tcp::serve(
                tcp_listener,
                router,
                acceptor,
                tcp_builder,
                close_after_first_request,
                handle,
            )
            .await;
            return Ok(());
        };

        let mut tcp_task = current_handle().spawn(tcp::serve(
            tcp_listener,
            router.clone(),
            acceptor,
            tcp_builder,
            close_after_first_request,
            handle.clone(),
        ));

        let mut quic_task = current_handle().spawn(quic::serve(
            quic_endpoint,
            router,
            close_after_first_request,
            handle.clone(),
        ));

        let first_exit = tokio::select! {
            result = &mut tcp_task => ListenerExit::Tcp(result),
            result = &mut quic_task => ListenerExit::Quic(result),
        };

        // A listener stopping unexpectedly must also stop its sibling. This avoids continuing to
        // advertise HTTP/3 after the UDP endpoint has failed and gives both protocols time to
        // drain.
        handle.request_graceful_shutdown();
        let (tcp_result, quic_result) = match first_exit {
            ListenerExit::Tcp(result) => (result, quic_task.await),
            ListenerExit::Quic(result) => (tcp_task.await, result),
        };

        tcp_result?;
        quic_result??;
        Ok(())
    }
}

mod tcp {
    //! HTTP/1 and HTTP/2 service over TCP.

    use std::{convert::Infallible, io, net::SocketAddr, time::Duration};

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{header, Method, Request, StatusCode, Version},
        middleware::AddExtension,
        response::Response,
        Router,
    };
    use hyper::{
        body::Incoming,
        ext::Protocol,
        service::{service_fn, Service},
    };
    use hyper_util::{
        rt::{TokioExecutor, TokioIo, TokioTimer},
        server::conn::auto::Builder,
        service::TowerToHyperService,
    };
    use pingora_runtime::current_handle;
    use tokio::{
        io::{AsyncRead, AsyncWrite},
        net::{TcpListener, TcpStream},
        sync::watch,
        task::{JoinError, JoinSet},
        time::timeout,
    };
    use tower::ServiceExt;

    use super::{
        accept::{Accept, AcceptOutcome},
        routes, Handle, ACCEPT_ERROR_BACKOFF, MAX_HEADER_LIST_SIZE,
    };

    const CONNECTION_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

    pub(super) type ConnectionBuilder = Builder<TokioExecutor>;
    pub(super) type ConnectInfoService =
        TowerToHyperService<AddExtension<Router, ConnectInfo<SocketAddr>>>;

    /// Builds the shared Hyper settings for HTTP/1 and HTTP/2 connections.
    pub(super) fn connection_builder(keep_alive_timeout: u64) -> (ConnectionBuilder, bool) {
        let mut builder = Builder::new(TokioExecutor::new());
        let keep_alive_interval = Duration::from_secs(keep_alive_timeout);
        let close_after_first_request = keep_alive_interval.is_zero();

        builder
            .http1()
            .timer(TokioTimer::new())
            // The connection policy closes ordinary requests. Hyper must keep protocol
            // switching enabled so WebSocket and other upgrades can take over the stream.
            .keep_alive(true)
            .max_buf_size(MAX_HEADER_LIST_SIZE);

        let mut http2 = builder.http2();
        http2
            .timer(TokioTimer::new())
            .auto_date_header(true)
            // RFC 8441, Section 3 uses SETTINGS_ENABLE_CONNECT_PROTOCOL to opt into
            // WebSocket extended CONNECT:
            // <https://www.rfc-editor.org/rfc/rfc8441#section-3>
            .enable_connect_protocol()
            .max_header_list_size(MAX_HEADER_LIST_SIZE as _);

        if close_after_first_request {
            http2.keep_alive_interval(None).max_concurrent_streams(1);
        } else {
            http2
                .keep_alive_interval(Some(keep_alive_interval))
                .keep_alive_timeout(keep_alive_interval);
        }

        (builder, close_after_first_request)
    }

    /// Waits for the next TCP connection.
    ///
    /// Transient listener errors are logged and retried after a short backoff, matching the
    /// approach used by axum-server. This keeps a temporary accept failure from stopping the
    /// whole server; shutdown is handled by the serve select loop that polls this future.
    async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
        loop {
            match listener.accept().await {
                Ok(stream) => return stream,
                Err(error) => {
                    // Retry transient accept errors after the same short backoff used by
                    // axum-server:
                    // <https://docs.rs/axum-server/0.8.0/src/axum_server/server.rs.html#370-376>
                    tracing::warn!(%error, "failed to accept TCP connection");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            }
        }
    }

    /// Runs the HTTP/1 and HTTP/2 accept loop until graceful shutdown starts.
    pub(super) async fn serve<A>(
        listener: TcpListener,
        router: Router,
        acceptor: A,
        builder: ConnectionBuilder,
        close_after_first_request: bool,
        handle: Handle,
    ) where
        A: Accept<TcpStream, ConnectInfoService> + Clone + Send + Sync + 'static,
        A::Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        A::Service: Service<Request<Body>, Response = Response, Error = Infallible>
            + Clone
            + Send
            + 'static,
        <A::Service as Service<Request<Body>>>::Future: Send + 'static,
        A::Future: Send,
    {
        let mut connections = JoinSet::new();

        loop {
            tokio::select! {
                _ = handle.wait_graceful_shutdown() => break,
                finished = connections.join_next(), if !connections.is_empty() => {
                    if let Some(result) = finished {
                        log_connection_task(result);
                    }
                }
                accepted = accept(&listener) => {
                    let (stream, remote_addr) = accepted;
                    if let Err(error) = stream.set_nodelay(true) {
                        tracing::warn!(%error, %remote_addr, "failed to enable TCP_NODELAY");
                    }

                    let acceptor = acceptor.clone();
                    let builder = builder.clone();
                    let router = router.clone();
                    let connection_handle = handle.clone();

                    // Inside a no-steal runtime, Pingora's `current_handle()` selects a worker
                    // from the runtime pool:
                    // <https://docs.rs/pingora-runtime/0.8.1/src/pingora_runtime/lib.rs.html#88-102>
                    connections.spawn_on(async move {
                        let service = router
                            .into_make_service_with_connect_info::<SocketAddr>()
                            .oneshot(remote_addr)
                            .await
                            .unwrap_or_else(|error| match error {});

                        match acceptor.accept(stream, TowerToHyperService::new(service)).await {
                            Ok(AcceptOutcome::Serve { stream, service }) => {
                                if let Err(error) = serve_connection(
                                    builder,
                                    stream,
                                    service,
                                    connection_handle,
                                    close_after_first_request,
                                )
                                .await
                                {
                                    tracing::debug!(%error, %remote_addr, "failed to serve connection stream");
                                }
                            }
                            Ok(AcceptOutcome::Handled) => {}
                            Err(error) => {
                                tracing::debug!(%error, %remote_addr, "failed to accept connection stream");
                            }
                        }
                    }, &current_handle());
                }
            }
        }

        if timeout(
            CONNECTION_DRAIN_TIMEOUT,
            drain_connection_tasks(&mut connections),
        )
        .await
        .is_err()
        {
            tracing::debug!("HTTP/1 and HTTP/2 connection drain timed out");
            connections.abort_all();
            drain_connection_tasks(&mut connections).await;
        }
    }

    async fn serve_connection<I, S>(
        builder: Builder<TokioExecutor>,
        stream: I,
        service: S,
        handle: Handle,
        close_after_first_request: bool,
    ) -> io::Result<()>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        S: Service<Request<Body>, Response = Response, Error = Infallible> + Clone + Send + 'static,
        S::Future: Send + 'static,
    {
        let (close_tx, mut close_rx) = watch::channel(false);
        let service = service_fn(move |request: Request<Incoming>| {
            // Claim identical HTTP/2 requests in Hyper's accept order, before the
            // executor can poll their response futures in a different order.
            let connection_directive = ConnectionDirective::from_request(&request);
            let response = service.call(request.map(Body::new));
            let close_tx = close_tx.clone();
            async move {
                let response = routes::finalize_response(response.await?);

                if connection_directive.should_close(&response, close_after_first_request) {
                    close_tx.send_replace(true);
                }

                Ok::<_, Infallible>(response)
            }
        });
        let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
        tokio::pin!(connection);
        let mut shutting_down = false;

        loop {
            tokio::select! {
                result = connection.as_mut() => {
                    return result.map_err(io::Error::other);
                }
                _ = handle.wait_graceful_shutdown(), if !shutting_down => {
                    shutting_down = true;
                    connection.as_mut().graceful_shutdown();
                }
                _ = wait_for_close_signal(&mut close_rx), if !shutting_down => {
                    shutting_down = true;
                    connection.as_mut().graceful_shutdown();
                }
            }
        }
    }

    async fn wait_for_close_signal(receiver: &mut watch::Receiver<bool>) {
        let close_requested = *receiver.borrow_and_update();
        if !close_requested {
            let _ = receiver.changed().await;
        }
    }

    #[derive(Clone, Copy)]
    pub(super) enum ConnectionDirective {
        Default,
        Close,
        PreserveIfSuccessful,
        ReuseAnalysisIfSuccessful,
        Http1Upgrade,
    }

    impl ConnectionDirective {
        pub(super) fn from_request<B>(request: &Request<B>) -> Self {
            let path = request.uri().path();
            let analysis = routes::is_analysis_path(path);
            let reuse_requested = analysis && routes::reuses_analysis_connection(request.uri());
            if matches!(request.version(), Version::HTTP_2 | Version::HTTP_3)
                && (path == routes::INDEX_PATH || reuse_requested)
            {
                // Multiplexed UI and explicit analysis sessions keep the connection available
                // for later streams. See RFC 9113, Section 5 and RFC 9114, Section 6.1:
                // <https://www.rfc-editor.org/rfc/rfc9113#section-5>
                // <https://www.rfc-editor.org/rfc/rfc9114#section-6.1>
                return Self::ReuseAnalysisIfSuccessful;
            }
            if path == routes::WEBSOCKET_HTTP1_PREPARE_PATH {
                return Self::Close;
            }
            if path == routes::WEBSOCKET_HTTP2_PREPARE_PATH {
                return if request.version() == Version::HTTP_2 {
                    Self::PreserveIfSuccessful
                } else {
                    Self::Close
                };
            }

            if request.method() == Method::CONNECT
                && !analysis
                && request.extensions().get::<Protocol>().is_some()
            {
                // An HTTP/2 WebSocket occupies one stream, so graceful shutdown can let that
                // stream finish while preventing later handshakes from reusing its capture.
                // See RFC 8441, Section 1:
                // <https://www.rfc-editor.org/rfc/rfc8441#section-1>
                return Self::Close;
            }

            let connection_upgrade = request
                .headers()
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));

            if connection_upgrade && request.headers().contains_key(header::UPGRADE) {
                Self::Http1Upgrade
            } else {
                Self::Default
            }
        }

        pub(super) fn should_close(self, response: &Response, close_by_default: bool) -> bool {
            match self {
                Self::Close => true,
                Self::PreserveIfSuccessful => !response.status().is_success(),
                Self::ReuseAnalysisIfSuccessful => {
                    close_by_default
                        && !response.status().is_success()
                        && response.status() != StatusCode::NOT_MODIFIED
                }
                Self::Http1Upgrade => {
                    close_by_default && response.status() != StatusCode::SWITCHING_PROTOCOLS
                }
                Self::Default => close_by_default,
            }
        }
    }

    async fn drain_connection_tasks(connections: &mut JoinSet<()>) {
        while let Some(result) = connections.join_next().await {
            log_connection_task(result);
        }
    }

    fn log_connection_task(result: std::result::Result<(), JoinError>) {
        if let Err(error) = result {
            if !error.is_cancelled() {
                tracing::debug!(%error, "HTTP/1 or HTTP/2 connection task failed");
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use axum::{
            body::Body,
            http::{header, Method, Request, StatusCode, Version},
            response::Response,
        };
        use hyper::ext::Protocol;

        use super::ConnectionDirective;

        const LATENCY_PATH: &str = "/api/latency";
        const WEBSOCKET_PROTOCOL: &str = "websocket";

        #[test]
        fn request_policy_limits_reuse_to_multiplexed_analysis_sessions() {
            let request = Request::get("/").body(()).unwrap();
            let response = Response::new(Body::empty());
            assert!(ConnectionDirective::from_request(&request).should_close(&response, true));

            let ui_request = Request::get("/").version(Version::HTTP_2).body(()).unwrap();
            let response = Response::new(Body::empty());
            assert!(!ConnectionDirective::from_request(&ui_request).should_close(&response, true));

            let not_modified = Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .body(Body::empty())
                .unwrap();
            assert!(
                !ConnectionDirective::from_request(&ui_request).should_close(&not_modified, true)
            );

            let ordinary_analysis = Request::get("/api/all")
                .version(Version::HTTP_2)
                .body(())
                .unwrap();
            let response = Response::new(Body::empty());
            assert!(
                ConnectionDirective::from_request(&ordinary_analysis).should_close(&response, true)
            );

            let analysis_request = Request::get("/api/all?connection=reuse")
                .version(Version::HTTP_2)
                .body(())
                .unwrap();
            let response = Response::new(Body::empty());
            assert!(
                !ConnectionDirective::from_request(&analysis_request).should_close(&response, true)
            );

            let rejected = Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Body::empty())
                .unwrap();
            assert!(
                ConnectionDirective::from_request(&analysis_request).should_close(&rejected, true)
            );

            let http3_analysis = Request::get("/api/all?connection=reuse")
                .version(Version::HTTP_3)
                .body(())
                .unwrap();
            let response = Response::new(Body::empty());
            assert!(
                !ConnectionDirective::from_request(&http3_analysis).should_close(&response, true)
            );
        }

        #[test]
        fn successful_protocol_upgrades_remain_open() {
            let request = Request::get(LATENCY_PATH)
                .header(header::CONNECTION, "keep-alive, Upgrade")
                .header(header::UPGRADE, WEBSOCKET_PROTOCOL)
                .body(())
                .unwrap();
            let response = Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .body(Body::empty())
                .unwrap();

            assert!(!ConnectionDirective::from_request(&request).should_close(&response, true));
        }

        #[test]
        fn rejected_protocol_upgrades_close() {
            let request = Request::get("/not-found")
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "nonsense")
                .body(())
                .unwrap();
            let response = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .unwrap();

            assert!(ConnectionDirective::from_request(&request).should_close(&response, true));
        }

        #[test]
        fn extended_connect_drains_the_connection_after_upgrade() {
            let mut request = Request::builder()
                .method(Method::CONNECT)
                .uri(LATENCY_PATH)
                .body(())
                .unwrap();
            request
                .extensions_mut()
                .insert(Protocol::from_static(WEBSOCKET_PROTOCOL));
            let response = Response::new(Body::empty());

            assert!(ConnectionDirective::from_request(&request).should_close(&response, true));
        }

        #[test]
        fn ordinary_connect_requests_still_close() {
            let request = Request::builder()
                .method(Method::CONNECT)
                .uri(LATENCY_PATH)
                .body(())
                .unwrap();
            let response = Response::new(Body::empty());

            assert!(ConnectionDirective::from_request(&request).should_close(&response, true));
        }
    }
}

mod quic {
    //! HTTP/3 service over Quinn with decrypted-stream fingerprint capture.

    pub mod crypto;
    pub mod inspect;

    use std::{
        convert::Infallible,
        error::Error as StdError,
        io,
        net::{SocketAddr, UdpSocket},
        sync::{Arc, OnceLock},
        time::Duration,
    };

    use axum::{
        body::Body,
        http::{HeaderMap, Request, Response, StatusCode},
        Router,
    };
    use bytes::{Buf, Bytes, BytesMut};
    use h3::error::{Code, StreamError};
    use http_body_util::BodyExt;
    use pingly::{
        h3::{
            DataFrame as Http3DataFrame, Frame as Http3Frame, FrameType as Http3FrameType,
            HeaderField as Http3HeaderField, HeadersFrame as Http3HeadersFrame,
        },
        tls::{ClientHelloHandshakeBuffer, HexBytes},
    };
    use pingora_runtime::current_handle;
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::{
        task::{JoinError, JoinSet},
        time::timeout,
    };
    use tokio_rustls::rustls::{ProtocolVersion, ServerConfig};
    use tower::{Service, ServiceExt};

    use self::{
        crypto::HandshakeData,
        inspect::{Http3Capture, InspectedBidiStream, InspectedConnection},
    };
    use super::{
        routes, tcp::ConnectionDirective, tracker::info::ConnectionTrack, Handle,
        MAX_HEADER_LIST_SIZE,
    };
    use crate::Result;

    type Http3Connection = h3::server::Connection<InspectedConnection, Bytes>;
    type RequestStream = h3::server::RequestStream<InspectedBidiStream<Bytes>, Bytes>;
    type RequestResolver = h3::server::RequestResolver<InspectedConnection, Bytes>;
    type BoxError = Box<dyn StdError + Send + Sync>;

    /// State shared by request streams that belong to one QUIC connection.
    struct ConnectionContext {
        transport: quinn::Connection,
        remote_addr: SocketAddr,
        capture: Http3Capture,
        client_hello: Option<Arc<OnceLock<ClientHelloHandshakeBuffer>>>,
        handle: Handle,
        close_by_default: bool,
    }

    const SETTINGS_CAPTURE_TIMEOUT: Duration = Duration::from_secs(5);
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
    const CONNECTION_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
    const CONNECTION_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
    const SERVER_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

    const MAX_REQUEST_STREAMS_PER_CONNECTION: usize = 128;
    const MAX_UNIDIRECTIONAL_STREAMS_PER_CONNECTION: u32 = 16;
    const STREAM_RECEIVE_WINDOW: u32 = 64 * 1024;
    const CONNECTION_RECEIVE_WINDOW: u32 = 1024 * 1024;
    const CONNECTION_SEND_WINDOW: u64 = 1024 * 1024;

    // HTTP/3 application error codes use QUIC variable-length integers. See RFC 9114,
    // Section 8.1:
    // <https://www.rfc-editor.org/rfc/rfc9114#section-8.1>
    const H3_NO_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0x100);

    /// Binds a QUIC endpoint with H3 ALPN and ClientHello capture.
    pub(super) fn bind(
        bind: SocketAddr,
        rustls: Arc<ServerConfig>,
        concurrent_limit: usize,
        close_after_first_request: bool,
    ) -> Result<quinn::Endpoint> {
        let mut config = crypto::server_config((*rustls).clone())?;
        config.transport_config(transport_config(
            concurrent_limit,
            close_after_first_request,
        ));

        if bind.is_ipv6() {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_only_v6(!bind.ip().is_unspecified())?;
            socket.bind(&bind.into())?;
            socket.set_nonblocking(true)?;

            let socket: UdpSocket = socket.into();
            return Ok(quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(config),
                socket,
                Arc::new(quinn::TokioRuntime),
            )?);
        }

        Ok(quinn::Endpoint::server(config, bind)?)
    }

    /// Builds QUIC flow-control and stream limits for incoming HTTP/3 connections.
    fn transport_config(
        concurrent_limit: usize,
        close_after_first_request: bool,
    ) -> Arc<quinn::TransportConfig> {
        let mut config = quinn::TransportConfig::default();

        // Each HTTP/3 request uses a client-initiated bidirectional stream. Capping these streams
        // also bounds request tasks retained by one connection. See RFC 9114, Section 6.1:
        // <https://www.rfc-editor.org/rfc/rfc9114#section-6.1>
        config.max_concurrent_bidi_streams(request_stream_limit(
            concurrent_limit,
            close_after_first_request,
        ));

        // HTTP/3 needs control and QPACK streams, with spare capacity for GREASE and extensions.
        // See RFC 9114, Section 6.2:
        // <https://www.rfc-editor.org/rfc/rfc9114#section-6.2>
        config.max_concurrent_uni_streams(quinn::VarInt::from_u32(
            MAX_UNIDIRECTIONAL_STREAMS_PER_CONNECTION,
        ));

        // QUIC flow-control windows bound buffered request data per stream and connection. See
        // RFC 9000, Section 4.1:
        // <https://www.rfc-editor.org/rfc/rfc9000#section-4.1>
        config
            .stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW))
            .receive_window(quinn::VarInt::from_u32(CONNECTION_RECEIVE_WINDOW))
            .send_window(CONNECTION_SEND_WINDOW);

        Arc::new(config)
    }

    fn request_stream_limit(
        concurrent_limit: usize,
        close_after_first_request: bool,
    ) -> quinn::VarInt {
        let per_connection_limit = if close_after_first_request {
            concurrent_limit.min(1)
        } else {
            concurrent_limit.min(MAX_REQUEST_STREAMS_PER_CONNECTION)
        };
        let per_connection_limit = u32::try_from(per_connection_limit).unwrap_or(u32::MAX);
        quinn::VarInt::from_u32(per_connection_limit)
    }

    /// Builds the HTTP/3 SETTINGS and request field-section policy.
    fn connection_builder() -> h3::server::Builder {
        let mut builder = h3::server::builder();

        // SETTINGS_MAX_FIELD_SECTION_SIZE advertises and enforces the decoded request header
        // bound. RFC 9114, Section 4.1.1.3 counts each field's name, value, and 32 bytes of
        // overhead:
        // <https://www.rfc-editor.org/rfc/rfc9114#section-4.1.1.3>
        builder.max_field_section_size(MAX_HEADER_LIST_SIZE as u64);
        builder
    }

    /// Accepts QUIC connections until graceful shutdown starts.
    pub(super) async fn serve(
        endpoint: quinn::Endpoint,
        router: Router,
        close_after_first_request: bool,
        handle: Handle,
    ) -> Result<()> {
        let mut connections = JoinSet::new();

        let endpoint_closed = loop {
            tokio::select! {
                _ = handle.wait_graceful_shutdown() => break false,
                finished = connections.join_next(), if !connections.is_empty() => {
                    if let Some(result) = finished {
                        log_connection_task(result);
                    }
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break true;
                    };
                    let remote_addr = incoming.remote_address();
                    let router = router.clone();
                    let connection_handle = handle.clone();

                    connections.spawn_on(async move {
                        let accepted = tokio::select! {
                            _ = connection_handle.wait_graceful_shutdown() => return,
                            accepted = incoming => accepted,
                        };

                        match accepted {
                            Ok(connection) => {
                                serve_connection(
                                    connection,
                                    remote_addr,
                                    router,
                                    connection_handle,
                                    close_after_first_request,
                                )
                                .await;
                            }
                            Err(error) => {
                                tracing::debug!(%error, %remote_addr, "failed to accept QUIC connection");
                            }
                        }
                    }, &current_handle());
                }
            }
        };

        if endpoint_closed {
            handle.request_graceful_shutdown();
        }

        endpoint.set_server_config(None);
        if timeout(
            SERVER_DRAIN_TIMEOUT,
            drain_connection_tasks(&mut connections),
        )
        .await
        .is_err()
        {
            tracing::debug!("HTTP/3 connection drain timed out");
            endpoint.close(H3_NO_ERROR, b"server shutdown timeout");
            connections.abort_all();
            drain_connection_tasks(&mut connections).await;
        } else {
            endpoint.close(H3_NO_ERROR, b"server shutdown");
        }
        endpoint.wait_idle().await;

        if endpoint_closed {
            return Err(io::Error::other("HTTP/3 endpoint closed unexpectedly").into());
        }
        Ok(())
    }

    async fn serve_connection(
        connection: quinn::Connection,
        remote_addr: SocketAddr,
        router: Router,
        handle: Handle,
        close_after_first_request: bool,
    ) {
        let transport = connection.clone();
        let client_hello = connection
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .map(|data| data.client_hello());

        let capture = Http3Capture::new();
        let inspected = InspectedConnection::new(connection, capture.clone());
        let connection = match connection_builder().build(inspected).await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::debug!(%error, %remote_addr, "failed to initialize HTTP/3 connection");
                return;
            }
        };
        let service = router
            .into_make_service_with_connect_info::<SocketAddr>()
            .oneshot(remote_addr)
            .await
            .unwrap_or_else(|error| match error {});

        let context = ConnectionContext {
            transport,
            remote_addr,
            capture,
            client_hello,
            handle,
            close_by_default: close_after_first_request,
        };

        serve_reusable_connection(connection, service, context).await;
    }

    async fn serve_reusable_connection<S>(
        mut connection: Http3Connection,
        service: S,
        context: ConnectionContext,
    ) where
        S: Service<Request<Body>, Response = Response<Body>, Error = Infallible>
            + Clone
            + Send
            + 'static,
        S::Future: Send + 'static,
    {
        let ConnectionContext {
            transport,
            remote_addr,
            capture,
            client_hello,
            handle,
            close_by_default,
        } = context;
        let mut requests = JoinSet::new();
        let graceful = loop {
            tokio::select! {
                _ = handle.wait_graceful_shutdown() => {
                    begin_connection_shutdown(&mut connection, remote_addr).await;
                    break true;
                }
                finished = requests.join_next(), if !requests.is_empty() => {
                    if let Some(result) = finished {
                        match result {
                            Ok(true) => {
                                begin_connection_shutdown(&mut connection, remote_addr).await;
                                break true;
                            }
                            Ok(false) => {}
                            Err(error) => log_request_task(Err(error), remote_addr),
                        }
                    }
                }
                accepted = connection.accept() => {
                    let resolver = match accepted {
                        Ok(Some(resolver)) => resolver,
                        Ok(None) => break false,
                        Err(error) => {
                            tracing::debug!(%error, %remote_addr, "failed to accept HTTP/3 request");
                            break false;
                        }
                    };

                    requests.spawn_on(
                        serve_request(
                            resolver,
                            remote_addr,
                            service.clone(),
                            capture.clone(),
                            client_hello.clone(),
                            close_by_default,
                        ),
                        &current_handle(),
                    );
                }
            }
        };

        if graceful {
            if timeout(
                CONNECTION_DRAIN_TIMEOUT,
                drain_requests_while_driving(&mut connection, &mut requests, remote_addr),
            )
            .await
            .is_err()
            {
                tracing::debug!(%remote_addr, "HTTP/3 request drain timed out");
                requests.abort_all();
                drain_request_tasks(&mut requests, remote_addr).await;
            }

            wait_for_peer_close(&mut connection, &transport, remote_addr).await;
        } else {
            if timeout(
                CONNECTION_DRAIN_TIMEOUT,
                drain_request_tasks(&mut requests, remote_addr),
            )
            .await
            .is_err()
            {
                requests.abort_all();
                drain_request_tasks(&mut requests, remote_addr).await;
            }
        }
    }

    async fn begin_connection_shutdown(connection: &mut Http3Connection, remote_addr: SocketAddr) {
        // h3 adds this request count to the last accepted stream ID. Advancing once identifies the
        // first request stream that was not accepted, so the current response remains valid. See
        // RFC 9114, Section 5.2:
        // <https://www.rfc-editor.org/rfc/rfc9114#section-5.2>
        if let Err(error) = connection.shutdown(1).await {
            tracing::debug!(%error, %remote_addr, "failed to send HTTP/3 GOAWAY");
        }
    }

    async fn drain_requests_while_driving(
        connection: &mut Http3Connection,
        requests: &mut JoinSet<bool>,
        remote_addr: SocketAddr,
    ) {
        while !requests.is_empty() {
            tokio::select! {
                finished = requests.join_next() => {
                    if let Some(result) = finished {
                        log_request_task(result, remote_addr);
                    }
                }
                accepted = connection.accept() => {
                    match accepted {
                        Ok(Some(_)) => {
                            tracing::trace!(%remote_addr, "discarded HTTP/3 request after GOAWAY");
                        }
                        Ok(None) => {
                            drain_request_tasks(requests, remote_addr).await;
                            return;
                        }
                        Err(error) => {
                            tracing::debug!(%error, %remote_addr, "HTTP/3 connection ended during drain");
                            drain_request_tasks(requests, remote_addr).await;
                            return;
                        }
                    }
                }
            }
        }
    }

    async fn wait_for_peer_close(
        connection: &mut Http3Connection,
        transport: &quinn::Connection,
        remote_addr: SocketAddr,
    ) {
        // Once accepted responses are complete, the endpoint can close with H3_NO_ERROR. The
        // timeout stops a peer from retaining the connection indefinitely after GOAWAY. See
        // RFC 9114, Section 5.2:
        // <https://www.rfc-editor.org/rfc/rfc9114#section-5.2>
        let closed = timeout(CONNECTION_CLOSE_TIMEOUT, async {
            loop {
                tokio::select! {
                    _ = transport.closed() => return,
                    accepted = connection.accept() => {
                        match accepted {
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => return,
                        }
                    }
                }
            }
        })
        .await;

        if closed.is_err() {
            tracing::trace!(%remote_addr, "HTTP/3 peer close timed out");
        }

        if transport.close_reason().is_none() {
            transport.close(H3_NO_ERROR, b"HTTP/3 graceful shutdown");
        }
    }

    async fn serve_request<S>(
        resolver: RequestResolver,
        remote_addr: SocketAddr,
        service: S,
        capture: Http3Capture,
        client_hello: Option<Arc<OnceLock<ClientHelloHandshakeBuffer>>>,
        close_by_default: bool,
    ) -> bool
    where
        S: Service<Request<Body>, Response = Response<Body>, Error = Infallible> + Send + 'static,
        S::Future: Send,
    {
        match timeout(
            REQUEST_TIMEOUT,
            serve_request_inner(
                resolver,
                remote_addr,
                service,
                capture,
                client_hello,
                close_by_default,
            ),
        )
        .await
        {
            Ok(close_after_response) => close_after_response,
            Err(_) => {
                tracing::debug!(%remote_addr, "HTTP/3 request timed out");
                close_by_default
            }
        }
    }

    async fn serve_request_inner<S>(
        resolver: RequestResolver,
        remote_addr: SocketAddr,
        service: S,
        capture: Http3Capture,
        client_hello: Option<Arc<OnceLock<ClientHelloHandshakeBuffer>>>,
        close_by_default: bool,
    ) -> bool
    where
        S: Service<Request<Body>, Response = Response<Body>, Error = Infallible> + Send + 'static,
        S::Future: Send,
    {
        let stream_id = resolver.frame_stream.id();
        // Keep the shared HEADERS slot even if h3 drops the stream while resolving it.
        let headers = capture.take_headers(stream_id);
        let (request, mut stream) = match resolver.resolve_request().await {
            Ok(request) => request,
            Err(error) => {
                // h3 returns the request limit after writing a 431. If even :status exceeds
                // the peer's limit, the same error carries that smaller limit instead.
                if matches!(
                    error,
                    StreamError::HeaderTooBig { max_size, .. } if max_size == MAX_HEADER_LIST_SIZE as u64
                ) && capture.is_active()
                {
                    if let Some(frame) = http3_headers_frame(
                        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        &HeaderMap::new(),
                    ) {
                        capture.record_header_rejection(stream_id, headers, frame);
                    }
                }
                tracing::debug!(%error, %remote_addr, "failed to resolve HTTP/3 request");
                // h3 also reports connection-level failures to the accept loop.
                return close_by_default;
            }
        };
        let connection_directive = ConnectionDirective::from_request(&request);
        let body_response = if routes::limits_request_body(&request) {
            if routes::request_body_length_exceeds(request.headers()) {
                Some(routes::request_body_too_large())
            } else {
                match timeout(
                    routes::REQUEST_BODY_READ_TIMEOUT,
                    h3_body_within_limit(&mut stream),
                )
                .await
                {
                    Ok(Ok(true)) => None,
                    Ok(Ok(false)) => Some(routes::request_body_too_large()),
                    Ok(Err(error)) => {
                        tracing::debug!(%error, %remote_addr, "failed to read HTTP/3 request body");
                        Some(routes::request_body_read_failed())
                    }
                    Err(_) => Some(routes::request_body_timed_out()),
                }
            }
        } else {
            None
        };
        if let Some(response) = body_response {
            let close_after_response =
                connection_directive.should_close(&response, close_by_default);
            if let Err(error) = send_response(stream, response, &capture).await {
                tracing::debug!(%error, %remote_addr, "failed to serve HTTP/3 response");
            }
            return close_after_response;
        }

        let mut track = ConnectionTrack::default();
        track.set_tls_version_negotiated(Some(ProtocolVersion::TLSv1_3));
        if let Some(client_hello) = client_hello {
            track.set_client_hello_handshake(client_hello);
        }

        if let Some(headers) = headers {
            let settings = capture.settings();

            // Control and request streams can arrive independently. Wait briefly for the mandatory
            // peer SETTINGS before response analysis. See RFC 9114, Section 7.2.4.2:
            // <https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2>
            if timeout(SETTINGS_CAPTURE_TIMEOUT, settings.wait())
                .await
                .is_ok()
            {
                track.set_http3_capture(capture.clone(), headers);
            } else {
                tracing::debug!(%remote_addr, "HTTP/3 SETTINGS capture timed out");
            }
        }

        let mut request = request.map(|_| Body::empty());
        request.extensions_mut().insert(track);
        let response = service
            .oneshot(request)
            .await
            .unwrap_or_else(|error| match error {});
        let response = routes::finalize_response(response);
        let close_after_response = connection_directive.should_close(&response, close_by_default);

        if let Err(error) = send_response(stream, response, &capture).await {
            tracing::debug!(%error, %remote_addr, "failed to serve HTTP/3 response");
        }

        close_after_response
    }

    async fn h3_body_within_limit(
        stream: &mut RequestStream,
    ) -> std::result::Result<bool, BoxError> {
        let mut received = 0usize;
        while let Some(data) = stream.recv_data().await? {
            let Some(total) = received.checked_add(data.remaining()) else {
                return Ok(false);
            };
            if total > routes::MAX_REQUEST_BODY_SIZE {
                return Ok(false);
            }
            received = total;
        }

        Ok(true)
    }

    async fn send_response(
        mut stream: RequestStream,
        response: Response<Body>,
        capture: &Http3Capture,
    ) -> std::result::Result<(), BoxError> {
        // No handler reads the request body after dispatch, so stop any unread request stream.
        stream.stop_sending(Code::H3_NO_ERROR);

        let stream_id = stream.id();
        let (parts, body) = response.into_parts();
        let headers_frame = capture
            .is_active()
            .then(|| http3_headers_frame(parts.status, &parts.headers))
            .flatten();
        stream
            .send_response(Response::from_parts(parts, ()))
            .await?;
        if let Some(frame) = headers_frame {
            capture.record_server_frame(stream_id, Http3Frame::Headers(frame));
        }

        let mut body = body;
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            match frame.into_data() {
                Ok(data) => {
                    let data_frame = capture.is_active().then(|| {
                        let preview_length = data.len().min(HTTP3_DATA_PREVIEW_BYTES);
                        Http3DataFrame {
                            frame_type: Http3FrameType::Data,
                            length: data.len(),
                            data: HexBytes::from(&data[..preview_length]),
                            truncated: preview_length < data.len(),
                        }
                    });
                    stream.send_data(data).await?;
                    if let Some(frame) = data_frame {
                        capture.record_server_frame(stream_id, Http3Frame::Data(frame));
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let trailers_frame = capture
                            .is_active()
                            .then(|| http3_trailers_frame(&trailers))
                            .flatten();
                        stream.send_trailers(trailers).await?;
                        if let Some(frame) = trailers_frame {
                            capture.record_server_frame(stream_id, Http3Frame::Headers(frame));
                        }
                        break;
                    }
                }
            }
        }
        stream.finish().await?;
        Ok(())
    }

    const HTTP3_DATA_PREVIEW_BYTES: usize = 64;

    fn http3_headers_frame(status: StatusCode, headers: &HeaderMap) -> Option<Http3HeadersFrame> {
        let fields = std::iter::once(qpack::HeaderField::from((
            b":status".as_slice(),
            status.as_str().as_bytes(),
        )))
        .chain(headers.iter().map(|(name, value)| {
            qpack::HeaderField::from((name.as_str().as_bytes(), value.as_bytes()))
        }))
        .collect();
        encode_http3_headers(fields)
    }

    fn http3_trailers_frame(headers: &HeaderMap) -> Option<Http3HeadersFrame> {
        let fields = headers
            .iter()
            .map(|(name, value)| {
                qpack::HeaderField::from((name.as_str().as_bytes(), value.as_bytes()))
            })
            .collect();
        encode_http3_headers(fields)
    }

    fn encode_http3_headers(fields: Vec<qpack::HeaderField>) -> Option<Http3HeadersFrame> {
        let mut encoded = BytesMut::new();
        if let Err(error) = qpack::encode_stateless(&mut encoded, &fields) {
            tracing::debug!(?error, "failed to encode captured HTTP/3 response headers");
            return None;
        }

        Some(Http3HeadersFrame {
            frame_type: Http3FrameType::Headers,
            length: encoded.len(),
            headers: fields
                .into_iter()
                .map(|field| {
                    let (name, value) = field.into_inner();
                    Http3HeaderField {
                        name: name.into_owned().into_boxed_slice(),
                        value: value.into_owned().into_boxed_slice(),
                    }
                })
                .collect(),
        })
    }

    async fn drain_connection_tasks(connections: &mut JoinSet<()>) {
        while let Some(result) = connections.join_next().await {
            log_connection_task(result);
        }
    }

    async fn drain_request_tasks(requests: &mut JoinSet<bool>, remote_addr: SocketAddr) {
        while let Some(result) = requests.join_next().await {
            log_request_task(result, remote_addr);
        }
    }

    fn log_connection_task(result: std::result::Result<(), JoinError>) {
        if let Err(error) = result {
            if !error.is_cancelled() {
                tracing::debug!(%error, "HTTP/3 connection task failed");
            }
        }
    }

    fn log_request_task(result: std::result::Result<bool, JoinError>, remote_addr: SocketAddr) {
        if let Err(error) = result {
            if !error.is_cancelled() {
                tracing::debug!(%error, %remote_addr, "HTTP/3 request task failed");
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{request_stream_limit, MAX_REQUEST_STREAMS_PER_CONNECTION};

        async fn flow_controlled_connection() -> (quinn::Connection, quinn::Connection) {
            use crate::server::tests::{test_acceptor, test_client_config};

            let bind = "127.0.0.1:0".parse().unwrap();
            let (acceptor, cert) = test_acceptor();
            let server = super::bind(bind, acceptor.default_config(), 2, false).unwrap();
            let client = quinn::Endpoint::client(bind).unwrap();
            let mut config = test_client_config(cert);
            // Keep the write pending until the client reads the next byte.
            let mut transport = quinn::TransportConfig::default();
            transport.stream_receive_window(1u32.into());
            config.transport_config(transport.into());
            let connect = client
                .connect_with(config, server.local_addr().unwrap(), "localhost")
                .unwrap();
            let (peer, conn) =
                tokio::join!(connect, async { server.accept().await.unwrap().await });
            (peer.unwrap(), conn.unwrap())
        }

        enum Cancellation {
            BufferedUpload,
            TimedOutUpload,
            OtherUpload,
            Response,
        }

        #[tokio::test]
        async fn automatic_431_finishes_only_after_a_complete_write() {
            for cancel in [Cancellation::Response, Cancellation::OtherUpload] {
                super::timeout(
                    super::Duration::from_secs(5),
                    cancel_during_rejection(cancel),
                )
                .await
                .unwrap();
            }
        }

        #[tokio::test]
        async fn reset_during_431_preserves_connection_flow_control() {
            super::timeout(
                super::Duration::from_secs(5),
                cancel_during_rejection(Cancellation::BufferedUpload),
            )
            .await
            .expect("expected MAX_DATA after dropping the reset upload");
        }

        #[tokio::test]
        async fn reset_during_408_does_not_imply_stop_sending() {
            super::timeout(
                super::routes::REQUEST_BODY_READ_TIMEOUT + super::Duration::from_secs(5),
                cancel_during_rejection(Cancellation::TimedOutUpload),
            )
            .await
            .unwrap();
        }

        async fn cancel_during_rejection(cancel: Cancellation) {
            use std::future::poll_fn;

            use super::{
                inspect::{Http3EventData, Http3EventDirection},
                Http3Capture, Http3Connection, InspectedConnection,
            };

            let (peer, conn) = flow_controlled_connection().await;
            let check_credit = matches!(cancel, Cancellation::BufferedUpload);
            if check_credit {
                // Prime Quinn's 128 KiB MAX_DATA threshold. With 24 KiB left unread below,
                // native stream drop crosses it, but consuming the reset first does not.
                const PRIME_BYTES: usize = 88 * 1024;
                let mut prime = peer.open_uni().await.unwrap();
                let send = async {
                    prime.write_all(&vec![0; PRIME_BYTES]).await.unwrap();
                    prime.finish().unwrap();
                };
                let drain = async {
                    conn.accept_uni()
                        .await
                        .unwrap()
                        .read_to_end(PRIME_BYTES)
                        .await
                        .unwrap()
                };
                let ((), bytes) = tokio::join!(send, drain);
                assert_eq!(bytes.len(), PRIME_BYTES);
            }
            // A discarded GREASE stream would contribute an unrelated STOP_SENDING.
            let (mut driver, _requests) = h3::client::builder()
                .send_grease(false)
                .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(peer.clone()))
                .await
                .unwrap();
            let driver = tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
            let capture = Http3Capture::new();
            let inspected = InspectedConnection::new(conn.clone(), capture.clone());
            let mut h3: Http3Connection =
                super::connection_builder().build(inspected).await.unwrap();

            let (mut upload, mut response) = peer.open_bi().await.unwrap();
            let id = u64::from(upload.id());
            let timed_out = matches!(cancel, Cancellation::TimedOutUpload);
            let request = if timed_out {
                crate::server::tests::post_headers(1)
            } else {
                crate::server::tests::oversized_headers(0)
            };
            upload.write_all(&request).await.unwrap();
            let resolver = h3.accept().await.unwrap().unwrap();
            let before = conn.stats();
            let serve = super::serve_request_inner(
                resolver,
                conn.remote_address(),
                axum::Router::new(),
                capture.clone(),
                None,
                false,
            );
            let reset_same_stream = check_credit || timed_out;
            let receive = async {
                // Cancel while the response is blocked by the one-byte receive window.
                let mut first = [0];
                response.read_exact(&mut first).await.unwrap();
                if matches!(cancel, Cancellation::Response) {
                    response.stop(0x10cu32.into()).unwrap();
                    return;
                }
                if check_credit {
                    // A 4 KiB send window forces at least 20 KiB to be ACKed before reset.
                    peer.set_send_window(4 * 1024);
                    upload.write_all(&vec![0; 24 * 1024]).await.unwrap();
                    assert_eq!(conn.stats().frame_tx.max_data, 0);
                }
                if reset_same_stream {
                    upload.reset(0x10cu32.into()).unwrap();
                } else {
                    let (mut other, _response) = peer.open_bi().await.unwrap();
                    other.reset(0x10cu32.into()).unwrap();
                }
                while conn.stats().frame_rx.reset_stream == before.frame_rx.reset_stream {
                    tokio::task::yield_now().await;
                }
                let mut wire = first.to_vec();
                wire.extend_from_slice(&response.read_to_end(512).await.unwrap());
                crate::server::tests::assert_rejection(
                    &wire,
                    if timed_out { "408" } else { "431" },
                );
                if !reset_same_stream {
                    assert_eq!(upload.stopped().await.unwrap(), Some(0u32.into()));
                }
            };
            let (close, ()) = tokio::join!(serve, receive);
            driver.abort();
            assert!(!close);
            if check_credit {
                while peer.stats().frame_rx.max_data == 0 {
                    tokio::task::yield_now().await;
                }
                assert!(conn.stats().frame_tx.max_data > 0);
            }
            assert!(!capture.is_truncated());
            let events = capture.events();
            if matches!(cancel, Cancellation::Response) {
                let mut response = events.iter().filter(|(_, event)| {
                    event.stream_id == id
                        && (event.direction == Http3EventDirection::ServerToClient
                            || matches!(event.event, Http3EventData::StopSending { .. }))
                });
                let (_, stop) = response.next().unwrap();
                assert_eq!(stop.direction, Http3EventDirection::ClientToServer);
                assert!(matches!(
                    stop.event,
                    Http3EventData::StopSending { error_code: 0x10c }
                ));
                assert!(response.next().is_none());
                return;
            }
            assert_eq!(
                conn.stats().frame_tx.stop_sending > before.frame_tx.stop_sending,
                !reset_same_stream
            );
            assert_eq!(peer.stats().frame_rx.stop_sending > 0, !reset_same_stream);
            let mut ends = events
                .iter()
                .filter(|(_, event)| {
                    event.stream_id == id && !matches!(event.event, Http3EventData::Frame { .. })
                })
                .map(|(_, event)| (event.direction, &event.event));
            assert!(matches!(
                ends.next(),
                Some((
                    Http3EventDirection::ServerToClient,
                    Http3EventData::Finished
                ))
            ));
            // Neither dropping an unread upload nor requesting a stop confirms its outcome.
            assert_eq!(ends.count(), 0, "unexpected upload termination");
        }

        #[tokio::test]
        async fn upload_reset_returned_by_poll_data_is_recorded() {
            use std::future::poll_fn;

            use h3::quic::{Connection, RecvStream, StreamErrorIncoming};

            use super::{
                inspect::{Http3EventData, Http3EventDirection},
                Http3Capture, InspectedConnection,
            };

            let (peer, conn) = flow_controlled_connection().await;
            let capture = Http3Capture::new();
            let mut inspected = InspectedConnection::new(conn, capture.clone());
            let (mut upload, _response) = peer.open_bi().await.unwrap();
            upload.reset(0x10cu32.into()).unwrap();
            let mut stream =
                poll_fn(|cx| Connection::<bytes::Bytes>::poll_accept_bidi(&mut inspected, cx))
                    .await
                    .unwrap();
            assert!(matches!(
                poll_fn(|cx| stream.poll_data(cx)).await,
                Err(StreamErrorIncoming::StreamTerminated { error_code: 0x10c })
            ));
            // A later stop must not create a second event for the same upload.
            stream.stop_sending(0);
            let events = capture.events();
            assert_eq!(events.count(), 1);
            let reset = events.get(0).unwrap();
            assert_eq!(reset.stream_id, u64::from(upload.id()));
            assert_eq!(reset.direction, Http3EventDirection::ClientToServer);
            assert!(matches!(
                reset.event,
                Http3EventData::Reset { error_code: 0x10c }
            ));
        }

        #[tokio::test]
        async fn goaway_is_recorded_only_after_the_control_write_completes() {
            for stop in [false, true] {
                super::timeout(super::Duration::from_secs(5), check_control_write(stop))
                    .await
                    .unwrap();
            }
        }

        async fn check_control_write(stop: bool) {
            use pingly::h3::FrameType;

            use super::{
                inspect::Http3EventData, Http3Capture, Http3Connection, InspectedConnection,
            };

            let (peer, conn) = flow_controlled_connection().await;
            let capture = Http3Capture::new();
            let inspected = InspectedConnection::new(conn, capture.clone());
            let mut builder = super::connection_builder();
            builder.send_grease(false);
            let (connection, mut control) = tokio::join!(builder.build(inspected), async {
                loop {
                    let mut stream = peer.accept_uni().await.unwrap();
                    let mut kind = [0];
                    stream.read_exact(&mut kind).await.unwrap();
                    if kind == [0] {
                        let mut header = [0; 2];
                        stream.read_exact(&mut header).await.unwrap();
                        assert_eq!(header[0], 4);
                        assert!(header[1] < 64);
                        stream
                            .read_exact(&mut vec![0; usize::from(header[1])])
                            .await
                            .unwrap();
                        break stream;
                    }
                }
            });
            let mut connection: Http3Connection = connection.unwrap();
            let events = capture.events();
            let goaways = || {
                events
                    .iter()
                    .filter(|(_, event)| {
                        matches!(&event.event, Http3EventData::Frame { frame }
                            if frame.frame_type() == FrameType::GoAway)
                    })
                    .count()
            };
            let mut shutdown = std::pin::pin!(connection.shutdown(1));
            assert!(futures_util::poll!(&mut shutdown).is_pending());
            assert_eq!(goaways(), 0);
            if stop {
                control.stop(0u32.into()).unwrap();
                assert!(shutdown.await.is_err());
                assert_eq!(goaways(), 0);
                return;
            }
            let mut wire = [0; 3];
            let (write, read) = tokio::join!(shutdown, control.read_exact(&mut wire));
            write.unwrap();
            read.unwrap();
            assert_eq!(wire, [7, 1, 0]);
            assert_eq!(goaways(), 1);
        }

        #[test]
        fn request_stream_limit_follows_connection_policy() {
            assert_eq!(
                request_stream_limit(usize::MAX, false),
                quinn::VarInt::from_u32(MAX_REQUEST_STREAMS_PER_CONNECTION as u32)
            );
            assert_eq!(request_stream_limit(32, false), quinn::VarInt::from_u32(32));
            assert_eq!(request_stream_limit(32, true), quinn::VarInt::from_u32(1));
        }
    }
}

#[cfg(test)]
mod tests {
    mod http1;
    mod http2;

    use std::{
        future::poll_fn,
        io,
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use axum::{
        body::Body,
        http::{header, Request, StatusCode},
    };
    use bytes::{Buf, Bytes};
    use quinn_proto::{coding::Codec, crypto::rustls::QuicClientConfig};
    use rcgen::{CertificateParams, KeyPair, SanType};
    use tokio::{net::TcpStream, time::timeout};
    use tokio_rustls::{
        client::TlsStream,
        rustls::{
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
            ClientConfig, RootCertStore, ServerConfig,
        },
        TlsConnector,
    };
    use tower::ServiceExt;

    use super::{
        routes,
        tls::rustls::{self, RustlsConfig},
        Handle, HttpServer, RustlsAcceptor,
    };
    use crate::error::Error;

    const TEST_SERVER_BIND_ATTEMPTS: usize = 8;

    #[tokio::test]
    async fn http3_server_serves_analysis_and_shuts_down_cleanly() {
        let deadline = routes::REQUEST_BODY_READ_TIMEOUT + Duration::from_secs(10);
        timeout(deadline, run_http3_server_test())
            .await
            .expect("HTTP/3 integration test timed out");
    }

    #[tokio::test]
    async fn navigation_probe_serves_the_report_as_plain_text_only_on_its_own_route() {
        use axum::extract::ConnectInfo;

        use super::tracker::info::ConnectionTrack;

        let router = test_router();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        for version in [axum::http::Version::HTTP_2, axum::http::Version::HTTP_3] {
            for (path, content_type) in [
                ("/api/priority/navigation", "text/plain; charset=utf-8"),
                ("/api/all", "application/json"),
            ] {
                let request =
                    Request::get(format!("{path}?connection=reuse&priority_probe=navigation"))
                        .version(version)
                        .extension(ConnectInfo(addr))
                        .extension(ConnectionTrack::default())
                        .body(Body::empty())
                        .unwrap();
                let directive = super::tcp::ConnectionDirective::from_request(&request);
                let response = router.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert!(!directive.should_close(&response, true));
                assert_eq!(response.headers()[header::CONTENT_TYPE], content_type);
                if path == "/api/priority/navigation" {
                    assert_eq!(
                        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
                        "nosniff"
                    );
                    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                }
                let bytes = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(report["http_version"], format!("{version:?}"));
                assert_eq!(report["method"], "GET");
            }
        }
    }

    #[tokio::test]
    async fn rejected_analysis_connect_respects_methods_and_keep_alive() {
        use axum::http::{Method, Version};
        use hyper::ext::Protocol;

        let router = test_router();
        for path in [
            "/api/all",
            "/api/tls",
            "/api/http1",
            "/api/http2",
            "/api/http3",
            "/api/priority/navigation",
        ] {
            let request = Request::builder()
                .method(Method::CONNECT)
                .uri(path)
                .version(Version::HTTP_2)
                .extension(Protocol::from_static("websocket"))
                .body(Body::empty())
                .unwrap();
            let directive = super::tcp::ConnectionDirective::from_request(&request);
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
            let allow = response.headers()[header::ALLOW].to_str().unwrap();
            assert!(allow.contains("GET") && !allow.contains("CONNECT"));
            if path == "/api/priority/navigation" {
                assert_eq!(allow, "GET, HEAD");
            } else {
                assert!(allow.contains("POST"), "{path}");
            }
            assert!(!directive.should_close(&response, false), "{path}");
            assert!(directive.should_close(&response, true), "{path}");
        }
    }

    #[tokio::test]
    async fn router_rejects_declared_and_streamed_oversized_bodies() {
        let requests = [
            (
                "declared length",
                Request::post("/api/all")
                    .header(header::CONTENT_LENGTH, routes::MAX_REQUEST_BODY_SIZE + 1)
                    .body(Body::empty())
                    .expect("request should build"),
            ),
            (
                "streamed body",
                Request::post("/api/all")
                    .body(Body::from(vec![0; routes::MAX_REQUEST_BODY_SIZE + 1]))
                    .expect("request should build"),
            ),
        ];

        for (case, request) in requests {
            let response = test_router()
                .oneshot(request)
                .await
                .expect("router should respond");
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{case}");
        }
    }

    async fn get_http3_analysis(
        send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        port: u16,
        path: &str,
    ) -> (serde_json::Value, usize) {
        let request = Request::get(format!("https://localhost:{port}{path}"))
            .header(header::USER_AGENT, "Sample/1.0 (café)".as_bytes())
            .body(())
            .expect("HTTP/3 request should build");
        let mut stream = send_request
            .send_request(request)
            .await
            .expect("HTTP/3 request should start");
        stream.finish().await.expect("HTTP/3 request should finish");

        let response = stream
            .recv_response()
            .await
            .expect("HTTP/3 response headers should arrive");
        assert_eq!(response.status(), StatusCode::OK);

        let mut body = Vec::new();
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .expect("HTTP/3 response body should be readable")
        {
            let remaining = chunk.remaining();
            body.extend_from_slice(&chunk.copy_to_bytes(remaining));
        }
        let analysis = serde_json::from_slice(&body).expect("analysis response should be JSON");
        (analysis, body.len())
    }

    pub(super) fn oversized_headers(extra_fields: usize) -> Vec<u8> {
        // The h3 client refuses to exceed the advertised field section limit.
        let mut block = Vec::new();
        let large = "a".repeat(super::MAX_HEADER_LIST_SIZE);
        let fields = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/"),
            ("x-large", large.as_str()),
        ];
        qpack::encode_stateless(&mut block, fields.into_iter().map(qpack::HeaderField::from))
            .unwrap();
        // QPACK static index 29 (accept: */*) costs one byte on the wire, 41 decoded.
        block.extend(std::iter::repeat_n(0xdd, extra_fields));
        let mut wire = vec![1];
        quinn::VarInt::try_from(block.len())
            .unwrap()
            .encode(&mut wire);
        wire.extend_from_slice(&block);
        wire
    }

    pub(super) fn post_headers(length: usize) -> Vec<u8> {
        let length = length.to_string();
        let fields = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/api/http3"),
            ("content-length", length.as_str()),
        ];
        let mut block = Vec::new();
        qpack::encode_stateless(&mut block, fields.into_iter().map(qpack::HeaderField::from))
            .unwrap();
        let mut request = vec![1];
        quinn::VarInt::try_from(block.len())
            .unwrap()
            .encode(&mut request);
        request.extend_from_slice(&block);
        request
    }

    pub(super) fn assert_rejection(response: &[u8], status: &str) -> usize {
        let frames = pingly::h3::parse_response_stream(response).unwrap();
        if status == "431" {
            assert_eq!(frames.len(), 1);
        }
        let pingly::h3::Frame::Headers(headers) = &frames[0] else {
            panic!("unexpected rejection: {frames:?}");
        };
        assert_eq!(&*headers.headers[0].name, b":status");
        assert_eq!(&*headers.headers[0].value, status.as_bytes());
        headers.length
    }

    async fn send_oversized_headers(
        transport: &quinn::Connection,
        extra_fields: usize,
        finish: bool,
    ) -> (u64, usize) {
        let (mut send, mut recv) = transport.open_bi().await.unwrap();
        send.write_all(&oversized_headers(extra_fields))
            .await
            .unwrap();
        if finish {
            send.finish().unwrap();
        } else {
            assert_eq!(send.stopped().await.unwrap(), Some(0u32.into()));
        }
        let response = recv.read_to_end(1024).await.unwrap();
        (send.id().into(), assert_rejection(&response, "431"))
    }

    async fn run_http3_server_test() {
        let (acceptor, certificate) = test_acceptor();
        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let mut attempts_remaining = TEST_SERVER_BIND_ATTEMPTS;

        // TCP and UDP use separate port spaces, so a TCP-selected ephemeral port can still be
        // unavailable when QUIC binds it.
        let server = loop {
            match HttpServer::new(bind, 1, 1, acceptor.clone(), test_router()).await {
                Ok(server) => break server,
                Err(Error::IO(error))
                    if attempts_remaining > 1
                        && matches!(
                            error.kind(),
                            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                        ) =>
                {
                    attempts_remaining -= 1;
                }
                Err(error) => panic!("HTTP server should bind: {error}"),
            }
        };
        let server_addr = server
            .tcp_listener
            .local_addr()
            .expect("bound server address should be available");
        let handle = Handle::new();
        let server_handle = handle.clone();
        let server_task = tokio::spawn(server.serve(server_handle));

        let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("QUIC client endpoint should bind");
        endpoint.set_default_client_config(test_client_config(certificate));
        let transport = endpoint
            .connect(server_addr, "localhost")
            .expect("QUIC connection should start")
            .await
            .expect("QUIC handshake should complete");
        let transport_handle = transport.clone();
        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(transport))
            .await
            .expect("HTTP/3 client should initialize");
        let driver_task = tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });

        let (analysis, body_len) =
            get_http3_analysis(&mut send_request, server_addr.port(), "/api/http3").await;
        assert_eq!(analysis["http_version"], "HTTP/3.0");
        assert_eq!(analysis["user_agent"], "Sample/1.0 (café)");
        assert!(analysis["http3"]["h3_text"].is_string());
        assert!(analysis["http3"]["events"]
            .as_array()
            .is_some_and(|events| !events.is_empty()));
        assert_eq!(analysis["http3"]["streams"][0]["path"], "/api/http3");

        let (rejected_id, rejected_length) =
            send_oversized_headers(&transport_handle, 0, true).await;
        // Both responses become visible in the next request's connection snapshot.
        let (history, _) = get_http3_analysis(
            &mut send_request,
            server_addr.port(),
            "/api/http3?connection=reuse",
        )
        .await;
        let events = history["http3"]["events"].as_array().unwrap();
        assert_eq!(history["http3"]["capture_truncated"], false);
        let rejection = events
            .iter()
            .find(|event| {
                event["stream_id"] == rejected_id
                    && event["direction"] == "ServerToClient"
                    && event["frame_type"] == "Headers"
            })
            .expect("h3's 431 response should be captured");
        assert_eq!(rejection["headers"][0]["name"], ":status");
        assert_eq!(rejection["headers"][0]["value"], "431");
        assert_eq!(rejection["length"], rejected_length);
        assert_eq!(history["http3"]["streams"][1]["client_ended"], false);
        assert_eq!(
            history["http3"]["streams"][1]["server_payload_bytes"],
            rejected_length
        );
        assert_eq!(history["http3"]["streams"][1]["server_ended"], true);

        let response = events
            .iter()
            .filter(|event| event["stream_id"] == 0 && event["direction"] == "ServerToClient")
            .collect::<Vec<_>>();
        let [headers, data, grease, fin] = response.as_slice() else {
            panic!("unexpected first response events: {response:?}");
        };
        assert_eq!(headers["frame_type"], "Headers");
        assert_eq!(data["frame_type"], "Data");
        assert_eq!(data["length"], body_len);
        assert_eq!(grease["frame_type"], "Grease");
        assert_eq!(grease["payload"], hex::encode(b"grease"));
        assert_eq!(grease["length"], 6);
        assert_eq!(fin["event_type"], "Finished");
        assert_eq!(
            history["http3"]["streams"][0]["server_payload_bytes"],
            headers["length"].as_u64().unwrap() + body_len as u64 + 6
        );

        let request = Request::post(format!(
            "https://localhost:{}/api/http3",
            server_addr.port()
        ))
        .body(())
        .expect("HTTP/3 request should build");

        // Ending a stream before HEADERS must not prevent the POST from using this connection.
        let (mut incomplete, mut response) = transport_handle.open_bi().await.unwrap();
        incomplete.finish().unwrap();
        assert!(matches!(
            response.read_chunk(1, true).await,
            Err(quinn::ReadError::Reset(code))
                if code.into_inner() == h3::error::Code::H3_REQUEST_INCOMPLETE.value()
        ));

        let mut stream = send_request
            .send_request(request)
            .await
            .expect("oversized HTTP/3 request should start");
        stream
            .send_data(Bytes::from(vec![0; routes::MAX_REQUEST_BODY_SIZE + 1]))
            .await
            .expect("oversized HTTP/3 request body should send");
        stream
            .finish()
            .await
            .expect("oversized HTTP/3 request should finish");

        let response = stream
            .recv_response()
            .await
            .expect("HTTP/3 rejection headers should arrive");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        while stream
            .recv_data()
            .await
            .expect("HTTP/3 rejection body should be readable")
            .is_some()
        {}

        drop(stream);

        // Keep the upload open. A declared oversize is rejected immediately, whereas a
        // missing body times out with a read still pending in h3-quinn.
        for (length, status, expected_code) in [
            (
                routes::MAX_REQUEST_BODY_SIZE + 1,
                "413",
                h3::error::Code::H3_NO_ERROR.value(),
            ),
            (1, "408", 0),
        ] {
            let (mut upload, mut response) = transport_handle.open_bi().await.unwrap();
            let stream_id = u64::from(upload.id());
            upload.write_all(&post_headers(length)).await.unwrap();
            let code = upload.stopped().await.unwrap().unwrap().into_inner();
            assert_eq!(code, expected_code, "HTTP {status}");
            let bytes = response.read_to_end(4096).await.unwrap();
            assert_rejection(&bytes, status);
            drop(upload);

            let (history, _) = get_http3_analysis(
                &mut send_request,
                server_addr.port(),
                "/api/http3?connection=reuse",
            )
            .await;
            let http3 = &history["http3"];
            assert_eq!(http3["capture_truncated"], false);
            let stream = http3["streams"]
                .as_array()
                .unwrap()
                .iter()
                .find(|stream| stream["stream_id"] == stream_id)
                .unwrap();
            assert_eq!(stream["client_ended"], false, "HTTP {status}");
            assert_eq!(stream["server_ended"], true, "HTTP {status}");
        }

        // An open upload can exceed the 1 MiB decoded limit well before the byte budget.
        let (id, _) = send_oversized_headers(&transport_handle, 26_000, false).await;
        let (history, _) = get_http3_analysis(
            &mut send_request,
            server_addr.port(),
            "/api/http3?connection=reuse",
        )
        .await;
        let http3 = &history["http3"];
        assert_eq!(http3["capture_truncated"], true);
        let events = http3["events"].as_array().unwrap();
        let mut rejected = events.iter().filter(|event| event["stream_id"] == id);
        assert_eq!(rejected.next().unwrap()["headers"][0]["value"], "431");
        let fin = rejected.next().unwrap();
        assert_eq!(fin["event_type"], "Finished");
        assert_eq!(fin["direction"], "ServerToClient");
        assert!(rejected.next().is_none());
        assert!(events
            .iter()
            .any(|event| event["stream_id"] == http3["current_stream_id"]
                && event["frame_type"] == "Headers"));

        let request = Request::get(format!("https://localhost:{}/", server_addr.port()))
            .header(header::IF_NONE_MATCH, "*")
            .body(())
            .unwrap();
        let mut conditional = send_request.send_request(request).await.unwrap();
        conditional.finish().await.unwrap();
        let response = conditional.recv_response().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
        assert!(conditional.recv_data().await.unwrap().is_none());

        drop(send_request);
        handle.request_graceful_shutdown();
        transport_handle.close(quinn::VarInt::from_u32(0x100), b"test complete");

        timeout(Duration::from_secs(5), driver_task)
            .await
            .expect("HTTP/3 client driver should stop")
            .expect("HTTP/3 client driver task should not panic");
        timeout(Duration::from_secs(5), server_task)
            .await
            .expect("HTTP server should stop")
            .expect("HTTP server task should not panic")
            .expect("HTTP server should shut down cleanly");

        endpoint.close(quinn::VarInt::from_u32(0x100), b"test complete");
        endpoint.wait_idle().await;
    }

    pub(super) fn test_acceptor() -> (RustlsAcceptor, CertificateDer<'static>) {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::DnsName(
            "localhost".try_into().expect("valid DNS name"),
        )];
        let key_pair = KeyPair::generate().expect("key generation should succeed");
        let certificate = params
            .self_signed(&key_pair)
            .expect("certificate generation should succeed");
        let certificate_der = certificate.der().clone();
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut config = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .expect("provider should support the default TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .expect("server certificate should be valid");
        rustls::set_http_alpn_protocols(&mut config);
        let config = RustlsConfig::from_config(Arc::new(config));

        (RustlsAcceptor::new(config), certificate_der)
    }

    async fn with_tls_server(
        alpn: &[u8],
        router: axum::Router,
        max_streams: u32,
        check: impl AsyncFnOnce(TlsStream<TcpStream>),
    ) {
        timeout(Duration::from_secs(15), async {
            let (acceptor, certificate) = test_acceptor();
            let mut server =
                HttpServer::bind_tcp((Ipv4Addr::LOCALHOST, 0).into(), router, 60, acceptor)
                    .await
                    .unwrap()
                    .map_acceptor(super::TrackAcceptor::new);
            server
                .tcp_builder
                .http2()
                .max_concurrent_streams(max_streams);
            let address = server.tcp_listener.local_addr().unwrap();
            let handle = Handle::new();
            let task = tokio::spawn(server.serve(handle.clone()));

            let config = tls_client_config(certificate, alpn);
            let socket = TcpStream::connect(address).await.unwrap();
            let tls = TlsConnector::from(Arc::new(config))
                .connect("localhost".try_into().unwrap(), socket)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
            check(tls).await;
            handle.request_graceful_shutdown();
            task.await.unwrap().unwrap();
        })
        .await
        .expect("TLS loopback test timed out");
    }

    fn tls_client_config(certificate: CertificateDer<'static>, alpn: &[u8]) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots
            .add(certificate)
            .expect("server certificate should be trusted");
        let mut config = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .expect("provider should support the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    pub(super) fn test_client_config(certificate: CertificateDer<'static>) -> quinn::ClientConfig {
        let config = QuicClientConfig::try_from(tls_client_config(certificate, b"h3"))
            .expect("rustls client configuration should support QUIC");

        quinn::ClientConfig::new(Arc::new(config))
    }

    fn test_router() -> axum::Router {
        #[cfg(target_os = "linux")]
        return routes::router(1, None);

        #[cfg(not(target_os = "linux"))]
        routes::router(1)
    }
}
