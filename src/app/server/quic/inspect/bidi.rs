//! Keep the request's Quinn receive half available for a nonblocking reset check.
//! h3-quinn 0.0.12 hides both halves of an accepted stream. Mirror its ordered reads,
//! buffered writes and error mapping for bidirectional streams only.

use std::{
    future::Future,
    pin::{pin, Pin},
    sync::Arc,
    task::{ready, Context, Poll},
};

use bytes::{Buf, Bytes};
use futures_util::{stream, FutureExt, Stream, StreamExt};
use h3::quic::{
    ConnectionErrorIncoming, RecvStream, SendStream, SendStreamUnframed, StreamErrorIncoming,
    StreamId, WriteBuf,
};
use quinn::{Connection, ConnectionError, ReadError, VarInt, WriteError};

use super::RequestHeaders;

type Bidi = (quinn::SendStream, quinn::RecvStream);
pub(super) type Streams = Pin<Box<dyn Stream<Item = Result<Bidi, ConnectionError>> + Send + Sync>>;

pub(super) fn incoming(conn: Connection) -> Streams {
    Box::pin(stream::unfold(conn, |conn| async move {
        Some((conn.accept_bi().await, conn))
    }))
}

pub(super) fn opening(conn: Connection) -> Streams {
    Box::pin(stream::unfold(conn, |conn| async move {
        Some((conn.open_bi().await, conn))
    }))
}

pub(super) fn poll_streams(
    streams: &mut Streams,
    cx: &mut Context<'_>,
) -> Poll<Result<(StreamId, quinn::SendStream, quinn::RecvStream), ConnectionErrorIncoming>> {
    let (send, recv) = ready!(streams.poll_next_unpin(cx))
        .ok_or_else(|| ConnectionErrorIncoming::InternalError("QUIC stream source ended".into()))?
        .map_err(connection_error)?;
    let id = StreamId::try_from(u64::from(recv.id()))
        .map_err(|error| ConnectionErrorIncoming::InternalError(error.to_string()))?;
    Poll::Ready(Ok((id, send, recv)))
}

fn connection_error(error: ConnectionError) -> ConnectionErrorIncoming {
    match error {
        ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
            error_code: close.error_code.into(),
        },
        ConnectionError::ConnectionClosed(close) => ConnectionErrorIncoming::ConnectionClosed {
            error_code: close.error_code.into(),
        },
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn write_error(error: WriteError) -> StreamErrorIncoming {
    match error {
        WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into(),
        },
        WriteError::ConnectionLost(error) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: connection_error(error),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

/// The HTTP/3 adapter must retain a partially written response across polls.
pub(in crate::server::quic) struct Response<B: Buf> {
    pub(super) id: StreamId,
    pub(super) stream: quinn::SendStream,
    pub(super) writing: Option<WriteBuf<B>>,
}

// ===== impl Response =====

impl<B: Buf> SendStream<B> for Response<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = &mut self.writing {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk()))
                    .map_err(write_error)?;
                data.advance(written);
            }
            self.writing = None;
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "previous HTTP/3 write still pending".into(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|error| StreamErrorIncoming::Unknown(Box::new(error))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

impl<B: Buf> SendStreamUnframed<B> for Response<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, buffer.chunk()))
            .map_err(write_error)?;
        buffer.advance(written);
        Poll::Ready(Ok(written))
    }
}

pub(in crate::server::quic) struct Upload {
    pub(super) id: StreamId,
    pub(super) stream: quinn::RecvStream,
    pub(super) headers: Option<Arc<RequestHeaders>>,
}

// ===== impl Upload =====

impl Drop for Upload {
    fn drop(&mut self) {
        if let Some(headers) = &self.headers {
            // h3 drops the unread upload before returning HeaderTooBig. Query just this
            // stream, without consuming a body chunk or waiting for the peer.
            let reset = match self.stream.received_reset().now_or_never() {
                Some(Ok(Some(code))) => Some(code.into_inner()),
                None => None,
                _ => return,
            };
            let _ = headers.upload_end.set(reset);
        }
    }
}

impl RecvStream for Upload {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        // Quinn's ordered read_chunk is cancel-safe and keeps the waker on the connection.
        let result = ready!(pin!(self.stream.read_chunk(usize::MAX, true)).poll(cx));
        if !matches!(result, Ok(Some(_))) {
            self.headers = None;
        }
        Poll::Ready(match result {
            Ok(chunk) => Ok(chunk.map(|chunk| chunk.bytes)),
            Err(ReadError::Reset(code)) => Err(StreamErrorIncoming::StreamTerminated {
                error_code: code.into(),
            }),
            Err(ReadError::ConnectionLost(error)) => {
                Err(StreamErrorIncoming::ConnectionErrorIncoming {
                    connection_error: connection_error(error),
                })
            }
            Err(error) => Err(StreamErrorIncoming::Unknown(Box::new(error))),
        })
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.headers = None;
        let _ = self
            .stream
            .stop(VarInt::from_u64(error_code).unwrap_or(VarInt::MAX));
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}
