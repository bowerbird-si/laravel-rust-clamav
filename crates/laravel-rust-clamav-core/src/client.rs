//! Async `clamd` network client (`INSTREAM`, `PING`, `VERSION`).

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::time::{Instant, timeout, timeout_at};

use crate::protocol::{parse_ping_reply, parse_scan_reply, parse_version_reply};
use crate::{ClamAvError, ClientConfig, Endpoint, Framing, MAX_REPLY_BYTES, ScanResult};

/// Transport stream connected to `clamd`.
enum DaemonStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl AsyncRead for DaemonStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DaemonStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Async client for the ClamAV daemon (`clamd`) protocol.
///
/// Opens a fresh socket connection per command (`INSTREAM`, `PING`, or `VERSION`) with finite
/// connect, write, and read timeouts, matching PHP's `sunspikes/clamav-validator` behaviour.
#[derive(Debug, Clone)]
pub struct ClamdClient {
    config: ClientConfig,
}

impl ClamdClient {
    /// Creates a new `clamd` client after validating `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::InvalidConfig`] if `config` fails validation.
    pub fn new(config: ClientConfig) -> Result<Self, ClamAvError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns the client's configuration.
    #[must_use]
    pub const fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Sends `PING` to `clamd` and verifies it answers `PONG`.
    ///
    /// # Errors
    ///
    /// Returns an error if connecting fails, the operation times out, or the daemon does not
    /// answer `PONG`.
    pub async fn ping(&self) -> Result<(), ClamAvError> {
        let mut stream = self.connect().await?;
        let framing = self.config.framing;
        self.write_all(&mut stream, framing.ping_command()).await?;
        self.flush(&mut stream).await?;
        let reply = self.read_reply(&mut stream, framing).await?;
        parse_ping_reply(&reply, framing)
    }

    /// Queries `clamd` with `VERSION` and returns the daemon version banner.
    ///
    /// # Errors
    ///
    /// Returns an error if connecting fails, the operation times out, the command is disabled on
    /// the daemon, or the reply is malformed.
    pub async fn version(&self) -> Result<String, ClamAvError> {
        let mut stream = self.connect().await?;
        let framing = self.config.framing;
        self.write_all(&mut stream, framing.version_command()).await?;
        self.flush(&mut stream).await?;
        let reply = self.read_reply(&mut stream, framing).await?;
        parse_version_reply(&reply, framing)
    }

    /// Streams raw bytes from memory to `clamd` using `INSTREAM`.
    ///
    /// For files on disk, prefer [`scan_file`](Self::scan_file) or
    /// [`scan_reader`](Self::scan_reader) so large payloads are never buffered whole in memory.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::StreamLimitExceeded`] if `bytes.len()` exceeds
    /// [`ClientConfig::stream_max_length`], or a transport/timeout/protocol error.
    pub async fn scan_bytes(&self, bytes: &[u8]) -> Result<ScanResult, ClamAvError> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len > self.config.stream_max_length {
            return Err(ClamAvError::StreamLimitExceeded {
                limit: self.config.stream_max_length,
            });
        }
        self.scan_reader_inner(bytes, false).await
    }

    /// Streams a local file from disk to `clamd` using `INSTREAM` without loading the whole file
    /// into memory.
    ///
    /// File contents are never logged or included in errors.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::FileUnreadable`] if the file does not exist, is not a regular file,
    /// or cannot be read; [`ClamAvError::StreamLimitExceeded`] if it exceeds
    /// [`ClientConfig::stream_max_length`]; or a transport/timeout/protocol error.
    pub async fn scan_file(&self, path: impl AsRef<Path>) -> Result<ScanResult, ClamAvError> {
        let file = File::open(path.as_ref())
            .await
            .map_err(|source| ClamAvError::FileUnreadable { source })?;
        let metadata = file
            .metadata()
            .await
            .map_err(|source| ClamAvError::FileUnreadable { source })?;
        if !metadata.is_file() {
            return Err(ClamAvError::FileUnreadable {
                source: io::Error::new(io::ErrorKind::InvalidInput, "scan target is not a regular file"),
            });
        }
        if metadata.len() > self.config.stream_max_length {
            return Err(ClamAvError::StreamLimitExceeded {
                limit: self.config.stream_max_length,
            });
        }
        self.scan_reader_inner(file, true).await
    }

    /// Streams bytes from any [`AsyncRead`] source to `clamd` using `INSTREAM`.
    ///
    /// Allocates a single reusable buffer of [`ClientConfig::chunk_size`] bytes and stops
    /// immediately if the stream exceeds [`ClientConfig::stream_max_length`]. File contents are
    /// never logged.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::StreamLimitExceeded`] if the reader produces more than
    /// [`ClientConfig::stream_max_length`] bytes, or an I/O, timeout, or protocol error.
    pub async fn scan_reader<R: AsyncRead + Unpin>(&self, reader: R) -> Result<ScanResult, ClamAvError> {
        self.scan_reader_inner(reader, false).await
    }

    async fn scan_reader_inner<R: AsyncRead + Unpin>(
        &self,
        mut reader: R,
        source_is_file: bool,
    ) -> Result<ScanResult, ClamAvError> {
        let mut stream = self.connect().await?;
        let framing = self.config.framing;
        let max_len = self.config.stream_max_length;
        let mut buf = vec![0u8; self.config.chunk_size];
        let mut total_sent: u64 = 0;

        self.write_all(&mut stream, framing.instream_command()).await?;

        loop {
            let read_res = reader.read(&mut buf).await;
            let n = match read_res {
                Ok(n) => n,
                Err(source) if source_is_file => {
                    return Err(ClamAvError::FileUnreadable { source });
                }
                Err(source) => {
                    return Err(ClamAvError::Io {
                        operation: "source_read",
                        source,
                    });
                }
            };

            if n == 0 {
                break;
            }

            let next_total = total_sent.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if next_total > max_len {
                return Err(ClamAvError::StreamLimitExceeded { limit: max_len });
            }

            let chunk_len = u32::try_from(n).map_err(|_| ClamAvError::InvalidConfig {
                message: "chunk size exceeds u32::MAX".to_owned(),
            })?;

            if let Err(err) = self.write_chunk(&mut stream, chunk_len, &buf[..n]).await {
                if is_peer_closed(&err)
                    && let Ok(reply) = self.read_reply(&mut stream, framing).await
                    && let Ok(parsed) = parse_scan_reply(&reply, framing)
                {
                    tracing::debug!(
                        bytes_sent = total_sent,
                        is_error = parsed.is_error(),
                        "clamd closed stream early with reply"
                    );
                    return Ok(parsed);
                }
                return Err(err);
            }

            total_sent = next_total;
        }

        // Terminate INSTREAM with a zero-length 4-byte chunk.
        if let Err(err) = self.write_all(&mut stream, &0u32.to_be_bytes()).await {
            if is_peer_closed(&err)
                && let Ok(reply) = self.read_reply(&mut stream, framing).await
                && let Ok(parsed) = parse_scan_reply(&reply, framing)
            {
                return Ok(parsed);
            }
            return Err(err);
        }
        self.flush(&mut stream).await?;

        let reply = self.read_reply(&mut stream, framing).await?;
        let result = parse_scan_reply(&reply, framing)?;
        tracing::debug!(
            bytes_sent = total_sent,
            is_ok = result.is_ok(),
            is_found = result.is_found(),
            is_error = result.is_error(),
            "clamd INSTREAM completed"
        );
        Ok(result)
    }

    async fn connect(&self) -> Result<DaemonStream, ClamAvError> {
        let endpoint = self.config.resolve_endpoint()?;
        let endpoint_label = endpoint.to_string();
        let connect_timeout = self.config.connect_timeout;

        match endpoint {
            Endpoint::Tcp { host, port } => {
                let fut = TcpStream::connect((host.as_str(), port));
                let stream = timeout(connect_timeout, fut)
                    .await
                    .map_err(|_| ClamAvError::Timeout {
                        operation: "connect",
                        timeout: connect_timeout,
                    })?
                    .map_err(|source| ClamAvError::Connect {
                        endpoint: endpoint_label,
                        source,
                    })?;
                Ok(DaemonStream::Tcp(stream))
            }
            Endpoint::Unix(path) => {
                #[cfg(unix)]
                {
                    let fut = UnixStream::connect(&path);
                    let stream = timeout(connect_timeout, fut)
                        .await
                        .map_err(|_| ClamAvError::Timeout {
                            operation: "connect",
                            timeout: connect_timeout,
                        })?
                        .map_err(|source| ClamAvError::Connect {
                            endpoint: endpoint_label,
                            source,
                        })?;
                    Ok(DaemonStream::Unix(stream))
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, endpoint_label, connect_timeout);
                    Err(ClamAvError::InvalidConfig {
                        message: "Unix domain sockets are not supported on this platform".to_owned(),
                    })
                }
            }
        }
    }

    async fn write_chunk(
        &self,
        stream: &mut DaemonStream,
        chunk_len: u32,
        chunk: &[u8],
    ) -> Result<(), ClamAvError> {
        let deadline = Instant::now() + self.config.read_timeout;
        let len_bytes = chunk_len.to_be_bytes();
        timeout_at(deadline, stream.write_all(&len_bytes))
            .await
            .map_err(|_| ClamAvError::Timeout {
                operation: "write",
                timeout: self.config.read_timeout,
            })?
            .map_err(|source| ClamAvError::Io {
                operation: "write",
                source,
            })?;

        timeout_at(deadline, stream.write_all(chunk))
            .await
            .map_err(|_| ClamAvError::Timeout {
                operation: "write",
                timeout: self.config.read_timeout,
            })?
            .map_err(|source| ClamAvError::Io {
                operation: "write",
                source,
            })?;

        Ok(())
    }

    async fn write_all(&self, stream: &mut DaemonStream, data: &[u8]) -> Result<(), ClamAvError> {
        timeout(self.config.read_timeout, stream.write_all(data))
            .await
            .map_err(|_| ClamAvError::Timeout {
                operation: "write",
                timeout: self.config.read_timeout,
            })?
            .map_err(|source| ClamAvError::Io {
                operation: "write",
                source,
            })
    }

    async fn flush(&self, stream: &mut DaemonStream) -> Result<(), ClamAvError> {
        timeout(self.config.read_timeout, stream.flush())
            .await
            .map_err(|_| ClamAvError::Timeout {
                operation: "write",
                timeout: self.config.read_timeout,
            })?
            .map_err(|source| ClamAvError::Io {
                operation: "write",
                source,
            })
    }

    /// Reads one framed reply from `stream` up to [`MAX_REPLY_BYTES`] within a single deadline.
    async fn read_reply(&self, stream: &mut DaemonStream, framing: Framing) -> Result<Vec<u8>, ClamAvError> {
        let terminator = framing.terminator();
        let deadline = Instant::now() + self.config.read_timeout;
        let mut reply = Vec::with_capacity(64);
        let mut byte = [0u8; 1];

        loop {
            let n = timeout_at(deadline, stream.read(&mut byte))
                .await
                .map_err(|_| ClamAvError::Timeout {
                    operation: "read",
                    timeout: self.config.read_timeout,
                })?
                .map_err(|source| ClamAvError::Io {
                    operation: "read",
                    source,
                })?;

            if n == 0 {
                return Err(ClamAvError::Protocol {
                    message: "unexpected EOF before reply terminator".to_owned(),
                });
            }

            reply.push(byte[0]);
            if byte[0] == terminator {
                return Ok(reply);
            }

            if reply.len() >= MAX_REPLY_BYTES {
                return Err(ClamAvError::Protocol {
                    message: format!("daemon reply exceeded {MAX_REPLY_BYTES} bytes"),
                });
            }
        }
    }
}

fn is_peer_closed(err: &ClamAvError) -> bool {
    matches!(
        err,
        ClamAvError::Io { source, .. }
            if matches!(
                source.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
    )
}
