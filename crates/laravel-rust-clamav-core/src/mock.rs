//! In-process mock `clamd` server for tests.
//!
//! Speaks `z`-prefixed and `n`-prefixed `PING`, `VERSION`, and `INSTREAM` over loopback TCP or a
//! Unix domain socket. Detects only the standard EICAR test string (never real malware).

use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::oneshot;

/// Returns the 68-byte standard EICAR antivirus test string, assembled at runtime from two
/// separate slices so source files and test binaries do not carry a contiguous signature literal.
#[must_use]
pub fn eicar_test_string() -> Vec<u8> {
    let prefix = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    let suffix = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let mut out = Vec::with_capacity(prefix.len() + suffix.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix);
    out
}

/// Behaviour of the mock `clamd` server when handling `INSTREAM`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MockBehavior {
    /// Scan streamed bytes: reply `FOUND` if the payload contains the standard EICAR test string,
    /// `INSTREAM size limit exceeded. ERROR` if larger than `stream_max_length`, otherwise `OK`.
    Scan {
        /// Maximum stream length enforced by the mock daemon.
        stream_max_length: u64,
    },
    /// Always reply with `<target>: <message> ERROR` after draining the stream.
    Error(String),
    /// Sleep for the given duration before replying (for timeout tests).
    Delay(Duration),
    /// Send raw bytes verbatim as the reply (for malformed reply tests).
    RawReply(Vec<u8>),
    /// Send multiple raw chunks with a short pause between them before closing (for trailing
    /// record tests).
    SplitRawReply(Vec<Vec<u8>>),
    /// Reply immediately after reading the `INSTREAM` command header and close the socket without
    /// reading chunks (for early-close / incomplete-upload tests).
    EarlyReplyAndClose(Vec<u8>),
    /// Read `chunks_before_close` chunks, then send the given raw reply and close immediately
    /// before reading the zero terminator.
    EarlyReplyAfterChunks {
        /// Number of non-zero chunks to read before sending `reply` and closing.
        chunks_before_close: usize,
        /// Raw bytes to send before closing.
        reply: Vec<u8>,
    },
    /// Close the connection immediately after reading the command without sending a reply.
    DropConnection,
}

impl Default for MockBehavior {
    fn default() -> Self {
        Self::Scan {
            stream_max_length: 25 * 1024 * 1024,
        }
    }
}

/// Running handle to an in-process mock `clamd` server. Stops when dropped.
#[derive(Debug)]
pub struct MockClamd {
    addr: Option<SocketAddr>,
    connections: Arc<AtomicUsize>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl MockClamd {
    /// Starts a mock `clamd` listening on an ephemeral loopback TCP port (`127.0.0.1:0`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if binding the loopback TCP socket fails.
    pub async fn start_tcp(behavior: MockBehavior) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let (tx, mut rx) = oneshot::channel();
        let conns_clone = Arc::clone(&connections);
        let behavior = Arc::new(behavior);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        conns_clone.fetch_add(1, Ordering::SeqCst);
                        let behavior = Arc::clone(&behavior);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, &behavior).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr: Some(addr),
            connections,
            shutdown: Some(tx),
        })
    }

    /// Starts a mock `clamd` listening on a Unix domain socket at `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if binding the Unix socket fails.
    #[cfg(unix)]
    pub async fn start_unix(path: &Path, behavior: MockBehavior) -> io::Result<Self> {
        let listener = UnixListener::bind(path)?;
        let connections = Arc::new(AtomicUsize::new(0));
        let (tx, mut rx) = oneshot::channel();
        let conns_clone = Arc::clone(&connections);
        let behavior = Arc::new(behavior);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        conns_clone.fetch_add(1, Ordering::SeqCst);
                        let behavior = Arc::clone(&behavior);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, &behavior).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr: None,
            connections,
            shutdown: Some(tx),
        })
    }

    /// Returns the `tcp://127.0.0.1:<port>` address when started over TCP.
    #[must_use]
    pub fn tcp_uri(&self) -> Option<String> {
        self.addr.map(|addr| format!("tcp://{addr}"))
    }

    /// Returns the number of client connections accepted so far.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for MockClamd {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_connection<S>(mut stream: S, behavior: &MockBehavior) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut prefix = [0u8; 1];
    if stream.read_exact(&mut prefix).await.is_err() {
        return Ok(());
    }

    let terminator = match prefix[0] {
        b'z' => b'\0',
        b'n' => b'\n',
        _ => {
            stream.write_all(b"UNKNOWN COMMAND\n").await?;
            return Ok(());
        }
    };

    let mut cmd_bytes = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if stream.read_exact(&mut b).await.is_err() {
            return Ok(());
        }
        if b[0] == terminator {
            break;
        }
        if cmd_bytes.len() >= 128 {
            return Ok(());
        }
        cmd_bytes.push(b[0]);
    }

    let cmd = String::from_utf8_lossy(&cmd_bytes);
    match cmd.as_ref() {
        "PING" => {
            if let MockBehavior::Delay(d) = behavior {
                tokio::time::sleep(*d).await;
            }
            if let MockBehavior::DropConnection = behavior {
                return Ok(());
            }
            let mut reply = b"PONG".to_vec();
            reply.push(terminator);
            stream.write_all(&reply).await?;
        }
        "VERSION" => {
            if let MockBehavior::Delay(d) = behavior {
                tokio::time::sleep(*d).await;
            }
            if let MockBehavior::DropConnection = behavior {
                return Ok(());
            }
            let mut reply = b"ClamAV 1.4.0/27400/Mock".to_vec();
            reply.push(terminator);
            stream.write_all(&reply).await?;
        }
        "INSTREAM" => {
            handle_instream(&mut stream, terminator, behavior).await?;
        }
        _ => {
            let mut reply = b"UNKNOWN COMMAND".to_vec();
            reply.push(terminator);
            stream.write_all(&reply).await?;
        }
    }

    stream.flush().await
}

async fn handle_instream<S>(stream: &mut S, terminator: u8, behavior: &MockBehavior) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let MockBehavior::DropConnection = behavior {
        return Ok(());
    }

    if let MockBehavior::EarlyReplyAndClose(reply) = behavior {
        let _ = stream.write_all(reply).await;
        let _ = stream.flush().await;
        return Ok(());
    }

    let limit = match behavior {
        MockBehavior::Scan { stream_max_length } => *stream_max_length,
        _ => 25 * 1024 * 1024,
    };

    let eicar = eicar_test_string();
    let mut total: u64 = 0;
    let mut chunks_seen: usize = 0;
    let mut window = Vec::new();
    let mut found_eicar = false;

    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return Ok(());
        }
        let chunk_len = u32::from_be_bytes(len_buf);
        if chunk_len == 0 {
            break;
        }

        let next_total = total.saturating_add(u64::from(chunk_len));
        if next_total > limit {
            // Matches real `clamd` targetless quota error.
            let mut reply = b"INSTREAM size limit exceeded. ERROR".to_vec();
            reply.push(terminator);
            let _ = stream.write_all(&reply).await;
            let _ = stream.flush().await;
            return Ok(());
        }

        let mut remaining = usize::try_from(chunk_len).unwrap_or(0);
        let mut buf = [0u8; 4096];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            stream.read_exact(&mut buf[..to_read]).await?;
            remaining -= to_read;
            if !found_eicar {
                window.extend_from_slice(&buf[..to_read]);
                if window.windows(eicar.len()).any(|w| w == eicar.as_slice()) {
                    found_eicar = true;
                    window.clear();
                } else if window.len() > eicar.len() {
                    let keep = eicar.len() - 1;
                    let drain_len = window.len() - keep;
                    window.drain(..drain_len);
                }
            }
        }
        total = next_total;
        chunks_seen += 1;

        if let MockBehavior::EarlyReplyAfterChunks {
            chunks_before_close,
            reply,
        } = behavior
            && chunks_seen >= *chunks_before_close
        {
            let _ = stream.write_all(reply).await;
            let _ = stream.flush().await;
            return Ok(());
        }
    }

    match behavior {
        MockBehavior::Scan { .. } => {
            let mut reply = if found_eicar {
                b"stream: Eicar-Signature FOUND".to_vec()
            } else {
                b"stream: OK".to_vec()
            };
            reply.push(terminator);
            stream.write_all(&reply).await?;
        }
        MockBehavior::Error(message) => {
            let mut reply = format!("stream: {message} ERROR").into_bytes();
            reply.push(terminator);
            stream.write_all(&reply).await?;
        }
        MockBehavior::Delay(duration) => {
            tokio::time::sleep(*duration).await;
            let mut reply = b"stream: OK".to_vec();
            reply.push(terminator);
            let _ = stream.write_all(&reply).await;
        }
        MockBehavior::RawReply(bytes) => {
            stream.write_all(bytes).await?;
        }
        MockBehavior::SplitRawReply(parts) => {
            for (idx, part) in parts.iter().enumerate() {
                if idx > 0 {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                stream.write_all(part).await?;
                stream.flush().await?;
            }
        }
        MockBehavior::DropConnection
        | MockBehavior::EarlyReplyAndClose(_)
        | MockBehavior::EarlyReplyAfterChunks { .. } => {}
    }

    Ok(())
}
