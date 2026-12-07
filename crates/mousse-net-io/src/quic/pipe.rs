//! One bidirectional QUIC stream as a [`Pipe`](crate::pipe::Pipe).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use quinn::{Connection, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A quinn `(SendStream, RecvStream)` carrying the inner `mousse/1` TLS
/// session byte for byte. It keeps its connection open while it lives;
/// dropping it closes the connection.
#[derive(Debug)]
pub struct QuicPipe {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
}

impl QuicPipe {
    /// Wrap a stream of `conn`.
    pub fn new(conn: Connection, send: SendStream, recv: RecvStream) -> Self {
        Self { conn, send, recv }
    }

    /// Open the caller's stream 0 on `conn`.
    pub async fn open(conn: Connection) -> Result<Self, quinn::ConnectionError> {
        let (send, recv) = conn.open_bi().await?;
        Ok(Self::new(conn, send, recv))
    }

    /// Accept the caller's stream on `conn` (host side).
    pub async fn accept(conn: Connection) -> Result<Self, quinn::ConnectionError> {
        let (send, recv) = conn.accept_bi().await?;
        Ok(Self::new(conn, send, recv))
    }

    /// The QUIC connection under the pipe.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}

impl Drop for QuicPipe {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

impl AsyncRead for QuicPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}
