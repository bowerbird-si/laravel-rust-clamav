//! Async `clamd` network client (`INSTREAM`, `PING`, `VERSION`).

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::time::{Instant, timeout_at};

use crate::protocol::{parse_ping_reply, parse_scan_reply_stream, parse_version_reply};
use crate::{ClamAvError, ClientConfig, Endpoint, MAX_REPLY_BYTES, ScanResult};

/// Transport stream connected to `clamd`.
enum DaemonStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

trait InstreamTransport: AsyncRead + AsyncWrite + Unpin {
    /// Non-blocking check for whether the daemon has already sent bytes or closed the socket.
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize>;
}

impl InstreamTransport for DaemonStream {
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.try_read(buf),
            #[cfg(unix)]
            Self::Unix(stream) => stream.try_read(buf),
        }
    }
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
/// Opens a fresh socket connection per command (`INSTREAM`, `PING`, or `VERSION`) with a single
/// overall deadline covering connect, source reads, writes, flush, and reading the complete reply
/// through EOF.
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
        let overall = self.overall_deadline();
        let mut stream = self.connect(overall).await?;
        let framing = self.config.framing;
        let io_deadline = self.io_deadline(overall);
        self.write_all(&mut stream, framing.ping_command(), io_deadline)
            .await?;
        self.flush(&mut stream, io_deadline).await?;
        let (reply, peer_reset) = self.read_reply_until_eof(&mut stream, io_deadline).await?;
        if peer_reset {
            return Err(ClamAvError::Io {
                operation: "read",
                source: io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "connection reset while reading PING reply",
                ),
            });
        }
        parse_ping_reply(&reply, framing)
    }

    /// Queries `clamd` with `VERSION` and returns the daemon version banner.
    ///
    /// # Errors
    ///
    /// Returns an error if connecting fails, the operation times out, the command is disabled on
    /// the daemon, or the reply is malformed.
    pub async fn version(&self) -> Result<String, ClamAvError> {
        let overall = self.overall_deadline();
        let mut stream = self.connect(overall).await?;
        let framing = self.config.framing;
        let io_deadline = self.io_deadline(overall);
        self.write_all(&mut stream, framing.version_command(), io_deadline)
            .await?;
        self.flush(&mut stream, io_deadline).await?;
        let (reply, peer_reset) = self.read_reply_until_eof(&mut stream, io_deadline).await?;
        if peer_reset {
            return Err(ClamAvError::Io {
                operation: "read",
                source: io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "connection reset while reading VERSION reply",
                ),
            });
        }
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
    /// Follows symlinks to regular files; on Unix opens with `O_NONBLOCK` and validates descriptor
    /// metadata (`fstat`) so FIFOs, directories, sockets, and device nodes are rejected without
    /// blocking. File contents are never logged or included in errors.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::FileUnreadable`] if the file does not exist, is not a regular file,
    /// or cannot be read; [`ClamAvError::StreamLimitExceeded`] if it exceeds
    /// [`ClientConfig::stream_max_length`]; or a transport/timeout/protocol error.
    pub async fn scan_file(&self, path: impl AsRef<Path>) -> Result<ScanResult, ClamAvError> {
        self.scan_file_with_options(path.as_ref(), false).await
    }

    /// Streams a local file from disk to `clamd`, refusing to follow a symlink at the final path
    /// component (`O_NOFOLLOW` on Unix).
    ///
    /// Intended for framework-managed temporary upload paths where symlinks are unexpected.
    ///
    /// # Errors
    ///
    /// Fails as [`scan_file`](Self::scan_file) does, and also returns
    /// [`ClamAvError::FileUnreadable`] if `path` is a symlink.
    pub async fn scan_file_nofollow(&self, path: impl AsRef<Path>) -> Result<ScanResult, ClamAvError> {
        self.scan_file_with_options(path.as_ref(), true).await
    }

    async fn scan_file_with_options(&self, path: &Path, no_follow: bool) -> Result<ScanResult, ClamAvError> {
        let path_owned = path.to_path_buf();
        let max_len = self.config.stream_max_length;
        let std_file = tokio::task::spawn_blocking(move || {
            open_regular_file_nonblocking(&path_owned, no_follow, max_len)
        })
        .await
        .map_err(|_| ClamAvError::FileUnreadable {
            source: io::Error::other("file open task cancelled"),
        })??;

        let file = File::from_std(std_file);
        self.scan_reader_inner(file, true).await
    }

    /// Streams bytes from any [`AsyncRead`] source to `clamd` using `INSTREAM`.
    ///
    /// Allocates a single reusable buffer of [`ClientConfig::chunk_size`] bytes and stops
    /// immediately if the stream exceeds [`ClientConfig::stream_max_length`]. One overall deadline
    /// covers connect, source reads, chunk writes, flush, and reading the complete reply through
    /// EOF. File contents are never logged.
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
        reader: R,
        source_is_file: bool,
    ) -> Result<ScanResult, ClamAvError> {
        let overall = self.overall_deadline();
        let mut stream = self.connect(overall).await?;
        let io_deadline = self.io_deadline(overall);
        self.scan_instream(&mut stream, reader, source_is_file, io_deadline)
            .await
    }

    async fn scan_instream<R: AsyncRead + Unpin>(
        &self,
        stream: &mut impl InstreamTransport,
        mut reader: R,
        source_is_file: bool,
        io_deadline: Instant,
    ) -> Result<ScanResult, ClamAvError> {
        let framing = self.config.framing;
        let max_len = self.config.stream_max_length;
        let mut buf = vec![0u8; self.config.chunk_size];
        let mut total_sent: u64 = 0;

        self.write_all(stream, framing.instream_command(), io_deadline)
            .await?;

        loop {
            let read_res = timeout_at(io_deadline, reader.read(&mut buf))
                .await
                .map_err(|_| ClamAvError::Timeout {
                    operation: "source_read",
                    timeout: self.config.read_timeout,
                })?;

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

            let n_u64 = u64::try_from(n).map_err(|_| ClamAvError::StreamLimitExceeded { limit: max_len })?;
            let next_total = total_sent
                .checked_add(n_u64)
                .ok_or(ClamAvError::StreamLimitExceeded { limit: max_len })?;
            if next_total > max_len {
                return Err(ClamAvError::StreamLimitExceeded { limit: max_len });
            }

            let chunk_len = u32::try_from(n).map_err(|_| ClamAvError::InvalidConfig {
                message: "chunk size exceeds u32::MAX".to_owned(),
            })?;

            if let Some(early) = self
                .check_early_daemon_reply(stream, io_deadline, total_sent)
                .await
            {
                return early;
            }

            if let Err(err) = self.write_chunk(stream, chunk_len, &buf[..n], io_deadline).await {
                return self
                    .handle_early_write_failure(stream, io_deadline, err, total_sent)
                    .await;
            }

            total_sent = next_total;
        }

        // Before writing the zero-length terminator, check if the daemon already replied or closed
        // prematurely; a compliant daemon never sends `OK` before receiving the terminator.
        if let Some(early) = self
            .check_early_daemon_reply(stream, io_deadline, total_sent)
            .await
        {
            return early;
        }

        // Terminate INSTREAM with a zero-length 4-byte chunk.
        if let Err(err) = self.write_all(stream, &0u32.to_be_bytes(), io_deadline).await {
            return self
                .handle_early_write_failure(stream, io_deadline, err, total_sent)
                .await;
        }
        self.flush(stream, io_deadline).await?;

        let (reply, peer_reset) = match self.read_reply_until_eof_with_partial(stream, io_deadline).await {
            Ok(pair) => pair,
            Err((err, partial)) => {
                // If the daemon already delivered a complete `FOUND` record before timing out or
                // exceeding `MAX_REPLY_BYTES`, preserve that detection so fail-open policies cannot
                // turn an already-received virus detection into a pass.
                if let Ok(found @ ScanResult::Found { .. }) = parse_scan_reply_stream(&partial, framing) {
                    return Ok(found);
                }
                return Err(err);
            }
        };
        let result = parse_scan_reply_stream(&reply, framing)?;
        if peer_reset && result.is_ok() {
            return Err(ClamAvError::Protocol {
                message: "daemon reset connection after returning OK".to_owned(),
            });
        }
        tracing::debug!(
            bytes_sent = total_sent,
            is_ok = result.is_ok(),
            is_found = result.is_found(),
            is_error = result.is_error(),
            "clamd INSTREAM completed"
        );
        Ok(result)
    }

    /// Checks whether the daemon has already sent bytes or closed the connection before the
    /// client finished streaming. Preserves early `FOUND` / `ERROR` replies and rejects early `OK`.
    async fn check_early_daemon_reply(
        &self,
        stream: &mut impl InstreamTransport,
        deadline: Instant,
        bytes_sent: u64,
    ) -> Option<Result<ScanResult, ClamAvError>> {
        let mut first = [0u8; 256];
        match stream.try_read(&mut first) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => None,
            Ok(0) => Some(Err(ClamAvError::Protocol {
                message: "daemon closed connection before stream completed".to_owned(),
            })),
            Ok(n) => {
                let mut reply = first[..n].to_vec();
                if let Ok((rest, _)) = self.read_rest_until_eof(stream, deadline, reply.len()).await {
                    reply.extend_from_slice(&rest);
                }
                Some(self.classify_early_reply(&reply, bytes_sent, None))
            }
            Err(source) => Some(Err(ClamAvError::Io {
                operation: "read",
                source,
            })),
        }
    }

    /// Handles a peer-closed error while streaming payload chunks or the zero terminator.
    ///
    /// Preserves an early `FOUND` or daemon `ERROR` reply (such as `INSTREAM size limit exceeded`),
    /// but NEVER accepts `ScanResult::Ok` after an incomplete stream.
    async fn handle_early_write_failure(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        deadline: Instant,
        write_err: ClamAvError,
        bytes_sent: u64,
    ) -> Result<ScanResult, ClamAvError> {
        if !is_peer_closed(&write_err) {
            return Err(write_err);
        }
        if let Ok((reply, _)) = self.read_reply_until_eof(stream, deadline).await {
            return self.classify_early_reply(&reply, bytes_sent, Some(write_err));
        }
        Err(write_err)
    }

    fn classify_early_reply(
        &self,
        reply: &[u8],
        bytes_sent: u64,
        fallback_err: Option<ClamAvError>,
    ) -> Result<ScanResult, ClamAvError> {
        match parse_scan_reply_stream(reply, self.config.framing) {
            Ok(ScanResult::Ok { .. }) => Err(ClamAvError::Protocol {
                message: "daemon returned OK before stream completed".to_owned(),
            }),
            Ok(parsed @ (ScanResult::Found { .. } | ScanResult::Error { .. })) => {
                tracing::debug!(
                    bytes_sent,
                    is_found = parsed.is_found(),
                    is_error = parsed.is_error(),
                    "clamd closed stream early with non-clean reply"
                );
                Ok(parsed)
            }
            Err(proto_err) => Err(fallback_err.unwrap_or(proto_err)),
        }
    }

    fn overall_deadline(&self) -> Instant {
        let total = self
            .config
            .connect_timeout
            .saturating_add(self.config.read_timeout);
        Instant::now() + total
    }

    fn io_deadline(&self, overall: Instant) -> Instant {
        let read_bound = Instant::now() + self.config.read_timeout;
        overall.min(read_bound)
    }

    async fn connect(&self, overall: Instant) -> Result<DaemonStream, ClamAvError> {
        let endpoint = self.config.resolve_endpoint()?;
        let endpoint_label = endpoint.to_string();
        let connect_timeout = self.config.connect_timeout;
        let deadline = overall.min(Instant::now() + connect_timeout);

        match endpoint {
            Endpoint::Tcp { host, port } => {
                let fut = TcpStream::connect((host.as_str(), port));
                let stream = timeout_at(deadline, fut)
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
                    let stream = timeout_at(deadline, fut)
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
                    let _ = (path, endpoint_label, connect_timeout, deadline);
                    Err(ClamAvError::InvalidConfig {
                        message: "Unix domain sockets are not supported on this platform".to_owned(),
                    })
                }
            }
        }
    }

    async fn write_chunk(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        chunk_len: u32,
        chunk: &[u8],
        deadline: Instant,
    ) -> Result<(), ClamAvError> {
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

    async fn write_all(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
        deadline: Instant,
    ) -> Result<(), ClamAvError> {
        timeout_at(deadline, stream.write_all(data))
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

    async fn flush(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        deadline: Instant,
    ) -> Result<(), ClamAvError> {
        timeout_at(deadline, stream.flush())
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

    /// Reads the daemon's entire reply through EOF under `deadline` and [`MAX_REPLY_BYTES`].
    ///
    /// Returns `(bytes, peer_reset)`. If the peer sent TCP RST after delivering reply bytes (as
    /// `clamd` can when rejecting an oversized `INSTREAM`), `peer_reset` is `true` so callers can
    /// preserve `FOUND`/`ERROR` replies while refusing to treat a reset connection as `OK`.
    async fn read_reply_until_eof(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        deadline: Instant,
    ) -> Result<(Vec<u8>, bool), ClamAvError> {
        self.read_reply_until_eof_with_partial(stream, deadline)
            .await
            .map_err(|(err, _)| err)
    }

    async fn read_reply_until_eof_with_partial(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        deadline: Instant,
    ) -> Result<(Vec<u8>, bool), (ClamAvError, Vec<u8>)> {
        let (reply, peer_reset) = self.read_rest_until_eof_with_partial(stream, deadline, 0).await?;
        if reply.is_empty() {
            return Err((
                ClamAvError::Protocol {
                    message: "unexpected EOF before reply".to_owned(),
                },
                reply,
            ));
        }
        Ok((reply, peer_reset))
    }

    async fn read_rest_until_eof(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        deadline: Instant,
        already_read: usize,
    ) -> Result<(Vec<u8>, bool), ClamAvError> {
        self.read_rest_until_eof_with_partial(stream, deadline, already_read)
            .await
            .map_err(|(err, _)| err)
    }

    async fn read_rest_until_eof_with_partial(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        deadline: Instant,
        already_read: usize,
    ) -> Result<(Vec<u8>, bool), (ClamAvError, Vec<u8>)> {
        let mut reply = Vec::with_capacity(64);
        let mut chunk = [0u8; 256];
        let mut peer_reset = false;

        loop {
            let read_res = match timeout_at(deadline, stream.read(&mut chunk)).await {
                Ok(res) => res,
                Err(_) => {
                    return Err((
                        ClamAvError::Timeout {
                            operation: "read",
                            timeout: self.config.read_timeout,
                        },
                        reply,
                    ));
                }
            };

            let n = match read_res {
                Ok(n) => n,
                Err(source)
                    if source.kind() == io::ErrorKind::ConnectionReset
                        && already_read.saturating_add(reply.len()) > 0 =>
                {
                    peer_reset = true;
                    break;
                }
                Err(source) => {
                    return Err((
                        ClamAvError::Io {
                            operation: "read",
                            source,
                        },
                        reply,
                    ));
                }
            };

            if n == 0 {
                break;
            }

            if already_read.saturating_add(reply.len()).saturating_add(n) > MAX_REPLY_BYTES {
                return Err((
                    ClamAvError::Protocol {
                        message: format!("daemon reply exceeded {MAX_REPLY_BYTES} bytes"),
                    },
                    reply,
                ));
            }

            reply.extend_from_slice(&chunk[..n]);
        }

        Ok((reply, peer_reset))
    }
}

fn open_regular_file_nonblocking(
    path: &PathBuf,
    no_follow: bool,
    max_len: u64,
) -> Result<std::fs::File, ClamAvError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut flags = libc::O_NONBLOCK;
        if no_follow {
            flags |= libc::O_NOFOLLOW;
        }
        opts.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = no_follow;

    let file = opts
        .open(path)
        .map_err(|source| ClamAvError::FileUnreadable { source })?;
    let metadata = file
        .metadata()
        .map_err(|source| ClamAvError::FileUnreadable { source })?;
    if !metadata.is_file() {
        return Err(ClamAvError::FileUnreadable {
            source: io::Error::new(io::ErrorKind::InvalidInput, "scan target is not a regular file"),
        });
    }
    if metadata.len() > max_len {
        return Err(ClamAvError::StreamLimitExceeded { limit: max_len });
    }
    Ok(file)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Framing;

    struct EarlyOkTransport {
        fail_on: &'static [u8],
        written: Vec<u8>,
        reply: Option<&'static [u8]>,
    }

    impl InstreamTransport for EarlyOkTransport {
        fn try_read(&self, _buf: &mut [u8]) -> io::Result<usize> {
            // The reply becomes readable during the failing write, after the pre-write probe.
            assert!(self.reply.is_none());
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    impl AsyncWrite for EarlyOkTransport {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert!(self.reply.is_none());
            if data == self.fail_on {
                self.reply = Some(b"stream: OK\0");
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            self.written.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for EarlyOkTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(reply) = self.reply.as_mut() else {
                panic!("read before the injected write failure");
            };
            Pin::new(reply).poll_read(cx, buf)
        }
    }

    async fn assert_premature_ok_is_rejected(fail_on: &'static [u8], expected_written: &[u8]) {
        let config = ClientConfig::tcp("tcp://127.0.0.1:3310").framing(Framing::Null);
        let client = ClamdClient::new(config).unwrap_or_else(|error| panic!("test config: {error}"));
        let mut transport = EarlyOkTransport {
            fail_on,
            written: Vec::new(),
            reply: None,
        };

        let result = client
            .scan_instream(&mut transport, &b"data"[..], false, client.overall_deadline())
            .await;

        assert_eq!(transport.written, expected_written);
        assert_eq!(
            transport.reply,
            Some(&b""[..]),
            "the write-failure handler must read the reply"
        );
        assert!(
            matches!(&result, Err(ClamAvError::Protocol { message }) if message == "daemon returned OK before stream completed"),
            "premature OK must be rejected, got {result:?}"
        );
    }

    #[tokio::test]
    async fn premature_ok_during_chunk_write_failure_is_rejected() {
        assert_premature_ok_is_rejected(b"data", b"zINSTREAM\0\0\0\0\x04").await;
    }

    #[tokio::test]
    async fn premature_ok_during_terminator_write_failure_is_rejected() {
        assert_premature_ok_is_rejected(b"\0\0\0\0", b"zINSTREAM\0\0\0\0\x04data").await;
    }
}
