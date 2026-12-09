//! One bidirectional QUIC stream as a [`Pipe`](crate::pipe::Pipe).

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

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
    finished: bool,
}

/// How long a cleanly shut down pipe keeps its connection open so queued
/// bytes (the inner GOAWAY included) reach the peer.
pub const DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

impl QuicPipe {
    /// Wrap a stream of `conn`.
    pub fn new(conn: Connection, send: SendStream, recv: RecvStream) -> Self {
        Self {
            conn,
            send,
            recv,
            finished: false,
        }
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
        // After a clean shutdown the FIN and the bytes before it may still
        // be queued: keep the connection until the peer closes it, or
        // `DRAIN`. An abort (no shutdown) closes at once.
        if self.finished {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let conn = self.conn.clone();
                rt.spawn(async move {
                    let _ = tokio::time::timeout(DRAIN, conn.closed()).await;
                    conn.close(0u32.into(), b"");
                });
                return;
            }
        }
        self.conn.close(0u32.into(), b"");
    }
}

impl AsyncRead for QuicPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let r = ready!(Pin::new(&mut self.recv).poll_read(cx, buf));
        Poll::Ready(r.map_err(|e| {
            match e
                .get_ref()
                .and_then(|i| i.downcast_ref::<quinn::ReadError>())
            {
                Some(quinn::ReadError::ConnectionLost(lost)) => lost_error(e.kind(), lost),
                _ => e,
            }
        }))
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
            .map_err(|e| match e {
                quinn::WriteError::ConnectionLost(lost) => {
                    lost_error(io::ErrorKind::ConnectionReset, &lost)
                }
                e => io::Error::from(e),
            })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = ready!(Pin::new(&mut self.send).poll_shutdown(cx));
        if r.is_ok() {
            self.finished = true;
        }
        Poll::Ready(r)
    }
}

/// An I/O error for a lost QUIC connection that says why it was lost,
/// instead of quinn's bare "connection lost".
fn lost_error(kind: io::ErrorKind, lost: &quinn::ConnectionError) -> io::Error {
    io::Error::new(kind, describe_lost(lost))
}

/// Why a QUIC connection ended, in words for the log.
pub fn describe_lost(lost: &quinn::ConnectionError) -> String {
    use quinn::ConnectionError as E;
    match lost {
        E::ApplicationClosed(close) => {
            let reason = String::from_utf8_lossy(&close.reason);
            let reason: String = reason
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            if !reason.is_empty() {
                format!("the peer closed the QUIC connection ({reason})")
            } else if close.error_code == quinn::VarInt::from_u32(0) {
                "the peer closed the QUIC connection".into()
            } else {
                format!(
                    "the peer closed the QUIC connection (code {})",
                    close.error_code
                )
            }
        }
        E::ConnectionClosed(close) => {
            format!("the peer closed the QUIC connection ({})", close.error_code)
        }
        E::TimedOut => "QUIC idle timeout".into(),
        E::Reset => "the peer reset the QUIC connection".into(),
        E::LocallyClosed => "the QUIC connection was closed here".into(),
        E::VersionMismatch => "QUIC version mismatch".into(),
        E::TransportError(e) => format!("QUIC transport error: {e}"),
        E::CidsExhausted => "QUIC connection ids ran out".into(),
    }
}
