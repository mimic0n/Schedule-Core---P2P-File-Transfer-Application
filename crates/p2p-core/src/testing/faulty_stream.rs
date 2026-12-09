//! Deterministic fault-injection stream wrapper (`FaultyStream`) for testing
//! mid-transfer disconnects, truncation, and latency without relying on real network
//! toggles (SPEC §5, §14).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Fault injection parameters applied to reads and/or writes of a [`FaultyStream`].
#[derive(Debug, Clone, Default)]
pub struct FaultConfig {
    /// If `Some(n)`, fails writes with `ConnectionReset` once total written bytes reach `n`.
    pub fail_write_after_bytes: Option<u64>,
    /// If `Some(n)`, fails reads with `UnexpectedEof` (or `ConnectionReset`) once total read
    /// bytes reach `n`.
    pub fail_read_after_bytes: Option<u64>,
    /// If `true`, `fail_read_after_bytes` returns clean EOF (truncation) instead of `ConnectionReset`.
    pub truncate_on_read_limit: bool,
    /// Optional artificial delay injected before completing each write call.
    pub write_delay: Option<Duration>,
}

/// Wraps any `AsyncRead` / `AsyncWrite` stream to deterministically inject faults at
/// exact byte offsets.
pub struct FaultyStream<S> {
    inner: S,
    config: FaultConfig,
    bytes_read: u64,
    bytes_written: u64,
    pending_delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> FaultyStream<S> {
    /// Creates a new [`FaultyStream`] wrapping `inner` with `config`.
    #[must_use]
    pub fn new(inner: S, config: FaultConfig) -> Self {
        Self {
            inner,
            config,
            bytes_read: 0,
            bytes_written: 0,
            pending_delay: None,
        }
    }

    /// Returns total bytes read through this wrapper so far.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Returns total bytes written through this wrapper so far.
    #[must_use]
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Unwraps the inner stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FaultyStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(limit) = this.config.fail_read_after_bytes {
            if this.bytes_read >= limit {
                if this.config.truncate_on_read_limit {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "FaultyStream injected read disconnect",
                )));
            }
            let remaining = (limit - this.bytes_read) as usize;
            let capped = buf.remaining().min(remaining);
            let mut limited = ReadBuf::new(buf.initialize_unfilled_to(capped));
            match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = limited.filled().len();
                    buf.advance(n);
                    this.bytes_read = this.bytes_read.saturating_add(n as u64);
                    return Poll::Ready(Ok(()));
                }
            }
        }

        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len().saturating_sub(before);
                this.bytes_read = this.bytes_read.saturating_add(n as u64);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FaultyStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if let Some(limit) = this.config.fail_write_after_bytes
            && this.bytes_written >= limit
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "FaultyStream injected write disconnect",
            )));
        }

        if let Some(delay) = this.config.write_delay {
            let sleep = this
                .pending_delay
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(delay)));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.pending_delay = None;
        }

        let slice = if let Some(limit) = this.config.fail_write_after_bytes {
            let remaining = (limit - this.bytes_written) as usize;
            &buf[..buf.len().min(remaining)]
        } else {
            buf
        };

        match Pin::new(&mut this.inner).poll_write(cx, slice) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(n)) => {
                this.bytes_written = this.bytes_written.saturating_add(n as u64);
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn faulty_stream_cuts_write_at_exact_byte_offset() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut faulty = FaultyStream::new(
            client,
            FaultConfig {
                fail_write_after_bytes: Some(100),
                ..Default::default()
            },
        );

        let payload = vec![0xAB; 256];
        let err = faulty
            .write_all(&payload)
            .await
            .expect_err("must fail after 100 bytes");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(faulty.bytes_written(), 100);
        drop(faulty);

        let mut received = Vec::new();
        server.read_to_end(&mut received).await.expect("read");
        assert_eq!(received.len(), 100);
    }

    #[tokio::test]
    async fn faulty_stream_truncates_read_at_exact_offset() {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&[0x55; 200]).await.expect("write");
        drop(client);

        let mut faulty = FaultyStream::new(
            server,
            FaultConfig {
                fail_read_after_bytes: Some(64),
                truncate_on_read_limit: true,
                ..Default::default()
            },
        );
        let mut out = Vec::new();
        faulty.read_to_end(&mut out).await.expect("truncated eof");
        assert_eq!(out.len(), 64);
    }
}
