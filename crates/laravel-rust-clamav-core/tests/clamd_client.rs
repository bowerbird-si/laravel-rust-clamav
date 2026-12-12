//! Integration tests for `laravel-rust-clamav-core` against the mock `clamd` server.

use std::io::Cursor;
use std::time::Duration;

use laravel_rust_clamav_core::mock::{MockBehavior, MockClamd, eicar_test_string};
use laravel_rust_clamav_core::{
    ClamAvError, ClamdClient, ClientConfig, Framing, PreferredSocket, ScanResult,
};
use tempfile::tempdir;

#[tokio::test]
async fn ping_and_version_work_over_tcp_with_both_framings() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    for framing in [Framing::Null, Framing::Newline] {
        let client = ClamdClient::new(ClientConfig::tcp(&uri).framing(framing)).unwrap();
        client.ping().await.unwrap();
        let version = client.version().await.unwrap();
        assert_eq!(version, "ClamAV 1.4.0/27400/Mock");
    }
    assert_eq!(mock.connection_count(), 4);
}

#[tokio::test]
async fn scan_clean_and_eicar_over_tcp_with_both_framings() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    for framing in [Framing::Null, Framing::Newline] {
        let client = ClamdClient::new(ClientConfig::tcp(&uri).framing(framing)).unwrap();

        let clean = client.scan_bytes(b"hello clean file").await.unwrap();
        assert_eq!(
            clean,
            ScanResult::Ok {
                target: "stream".to_owned()
            }
        );
        assert!(clean.is_ok());

        let empty = client.scan_bytes(b"").await.unwrap();
        assert!(empty.is_ok());

        let infected = client.scan_bytes(&eicar_test_string()).await.unwrap();
        assert!(infected.is_found());
        assert_eq!(infected.signature(), Some("Eicar-Signature"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn scan_clean_and_eicar_over_unix_socket() {
    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("clamd.ctl");
    let mock = MockClamd::start_unix(&sock_path, MockBehavior::default())
        .await
        .unwrap();

    let client = ClamdClient::new(ClientConfig::unix(&sock_path)).unwrap();
    client.ping().await.unwrap();

    let clean = client.scan_bytes(b"clean unix upload").await.unwrap();
    assert!(clean.is_ok());

    let infected = client.scan_bytes(&eicar_test_string()).await.unwrap();
    assert!(infected.is_found());
    assert_eq!(infected.signature(), Some("Eicar-Signature"));
    assert_eq!(mock.connection_count(), 3);
}

#[tokio::test]
async fn unix_socket_falls_back_to_tcp_when_socket_file_missing() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    let config = ClientConfig::default()
        .preferred_socket(PreferredSocket::UnixSocket)
        .unix_socket("/nonexistent/clamav/missing-clamd.ctl")
        .tcp_socket(Some(uri));
    let client = ClamdClient::new(config).unwrap();

    let res = client.scan_bytes(b"fallback payload").await.unwrap();
    assert!(res.is_ok());
    assert_eq!(mock.connection_count(), 1);
}

#[tokio::test]
async fn streams_multichunk_file_and_enforces_stream_max_length() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    // Stream 10 KiB in 1 KiB chunks with client limit 16 KiB -> passes.
    let client = ClamdClient::new(
        ClientConfig::tcp(&uri)
            .chunk_size(1024)
            .stream_max_length(16 * 1024),
    )
    .unwrap();
    let payload = vec![b'A'; 10 * 1024];
    let res = client.scan_reader(Cursor::new(payload)).await.unwrap();
    assert!(res.is_ok());

    // Stream 20 KiB with client limit 16 KiB -> rejected client-side before sending oversized chunk.
    let oversized = vec![b'B'; 20 * 1024];
    let err = client.scan_reader(Cursor::new(oversized)).await.unwrap_err();
    assert!(matches!(err, ClamAvError::StreamLimitExceeded { limit: 16_384 }));
}

#[tokio::test]
async fn handles_daemon_side_stream_max_length_error() {
    // Daemon enforces a smaller limit (2 KiB) than the client (1 MiB).
    let mock = MockClamd::start_tcp(MockBehavior::Scan {
        stream_max_length: 2048,
    })
    .await
    .unwrap();
    let uri = mock.tcp_uri().unwrap();

    let client = ClamdClient::new(
        ClientConfig::tcp(&uri)
            .chunk_size(1024)
            .stream_max_length(1024 * 1024),
    )
    .unwrap();
    let payload = vec![b'X'; 4096];
    let res = client.scan_reader(Cursor::new(payload)).await.unwrap();
    assert!(res.is_error());
    assert!(res.is_size_limit_exceeded());
}

#[tokio::test]
async fn detects_eicar_split_across_chunk_boundary() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    let client = ClamdClient::new(ClientConfig::tcp(&uri).chunk_size(1024)).unwrap();
    let mut payload = vec![b'P'; 1000];
    payload.extend_from_slice(&eicar_test_string());
    payload.extend_from_slice(b"trailing");

    let res = client.scan_reader(Cursor::new(payload)).await.unwrap();
    assert!(res.is_found());
    assert_eq!(res.signature(), Some("Eicar-Signature"));
}

#[tokio::test]
async fn fails_closed_on_timeout_malformed_dropped_and_unreachable() {
    // Timeout
    let slow_mock = MockClamd::start_tcp(MockBehavior::Delay(Duration::from_millis(500)))
        .await
        .unwrap();
    let slow_client = ClamdClient::new(
        ClientConfig::tcp(slow_mock.tcp_uri().unwrap()).read_timeout(Duration::from_millis(80)),
    )
    .unwrap();
    let timeout_err = slow_client.scan_bytes(b"hello").await.unwrap_err();
    assert!(timeout_err.is_timeout(), "expected timeout, got {timeout_err:?}");

    // Malformed reply
    let bad_mock = MockClamd::start_tcp(MockBehavior::RawReply(b"NOT_A_VALID_REPLY\0".to_vec()))
        .await
        .unwrap();
    let bad_client = ClamdClient::new(ClientConfig::tcp(bad_mock.tcp_uri().unwrap())).unwrap();
    let proto_err = bad_client.scan_bytes(b"hello").await.unwrap_err();
    assert!(matches!(proto_err, ClamAvError::Protocol { .. }));

    // Dropped connection (EOF before terminator)
    let drop_mock = MockClamd::start_tcp(MockBehavior::DropConnection).await.unwrap();
    let drop_client = ClamdClient::new(ClientConfig::tcp(drop_mock.tcp_uri().unwrap())).unwrap();
    let eof_err = drop_client.scan_bytes(b"hello").await.unwrap_err();
    assert!(matches!(
        eof_err,
        ClamAvError::Protocol { .. } | ClamAvError::Io { .. }
    ));

    // Unreachable port
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);
    let closed_client =
        ClamdClient::new(ClientConfig::tcp(format!("tcp://127.0.0.1:{closed_port}"))).unwrap();
    let conn_err = closed_client.scan_bytes(b"hello").await.unwrap_err();
    assert!(matches!(conn_err, ClamAvError::Connect { .. }));
}

#[tokio::test]
async fn scan_file_handles_regular_file_missing_file_and_directory() {
    let dir = tempdir().unwrap();
    let clean_path = dir.path().join("clean.txt");
    let eicar_path = dir.path().join("eicar.txt");
    let missing_path = dir.path().join("missing.txt");
    std::fs::write(&clean_path, b"clean file on disk").unwrap();
    std::fs::write(&eicar_path, eicar_test_string()).unwrap();

    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let client = ClamdClient::new(ClientConfig::tcp(mock.tcp_uri().unwrap())).unwrap();

    assert!(client.scan_file(&clean_path).await.unwrap().is_ok());
    assert!(client.scan_file(&eicar_path).await.unwrap().is_found());

    let missing_err = client.scan_file(&missing_path).await.unwrap_err();
    assert!(missing_err.is_file_unreadable());

    let dir_err = client.scan_file(dir.path()).await.unwrap_err();
    assert!(dir_err.is_file_unreadable());
}

#[tokio::test]
async fn early_ok_on_incomplete_stream_is_rejected_for_both_write_branches() {
    // 1. Mid-stream chunk write failure: server replies OK and closes immediately before reading
    // a multi-megabyte payload. Must NEVER return ScanResult::Ok.
    let early_ok_mock = MockClamd::start_tcp(MockBehavior::EarlyReplyAndClose(b"stream: OK\0".to_vec()))
        .await
        .unwrap();
    let client = ClamdClient::new(
        ClientConfig::tcp(early_ok_mock.tcp_uri().unwrap())
            .chunk_size(1024)
            .stream_max_length(8 * 1024 * 1024),
    )
    .unwrap();
    let large_payload = vec![b'Z'; 4 * 1024 * 1024];
    let err = client
        .scan_reader(Cursor::new(large_payload.clone()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClamAvError::Protocol { .. } | ClamAvError::Io { .. }),
        "early OK on incomplete upload must fail, got {err:?}"
    );

    // 2. Early FOUND on mid-stream close is preserved (not masked as generic I/O error).
    let early_found_mock = MockClamd::start_tcp(MockBehavior::EarlyReplyAndClose(
        b"stream: Eicar-Signature FOUND\0".to_vec(),
    ))
    .await
    .unwrap();
    let found_client = ClamdClient::new(
        ClientConfig::tcp(early_found_mock.tcp_uri().unwrap())
            .chunk_size(1024)
            .stream_max_length(8 * 1024 * 1024),
    )
    .unwrap();
    let res = found_client
        .scan_reader(Cursor::new(large_payload))
        .await
        .unwrap();
    assert!(res.is_found());
    assert_eq!(res.signature(), Some("Eicar-Signature"));

    // 3. Final zero-length chunk write failure: server reads 1 chunk, replies OK, and closes
    // before the client writes the zero-length terminator (and sleeps briefly between chunk and
    // zero write using a slow-eof reader so the FIN/RST arrives before the zero-chunk write).
    let after_one_chunk_mock = MockClamd::start_tcp(MockBehavior::EarlyReplyAfterChunks {
        chunks_before_close: 1,
        reply: b"stream: OK\0".to_vec(),
    })
    .await
    .unwrap();

    struct DelayedEofReader {
        sent: bool,
        delay: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    }
    impl tokio::io::AsyncRead for DelayedEofReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.sent {
                self.sent = true;
                buf.put_slice(&[b'A'; 1024]);
                self.delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(60))));
                return std::task::Poll::Ready(Ok(()));
            }
            if let Some(sleep) = self.delay.as_mut() {
                match sleep.as_mut().poll(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(()) => self.delay = None,
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    let z_client =
        ClamdClient::new(ClientConfig::tcp(after_one_chunk_mock.tcp_uri().unwrap()).chunk_size(1024))
            .unwrap();
    let z_res = z_client
        .scan_reader(DelayedEofReader {
            sent: false,
            delay: None,
        })
        .await;
    assert!(
        z_res.is_err(),
        "early OK before zero-length terminator must not pass, got {z_res:?}"
    );
}

#[tokio::test]
async fn trailing_records_preserve_found_and_reject_trailing_junk_for_both_framings() {
    for (framing, term) in [
        (Framing::Null, b"\0".as_slice()),
        (Framing::Newline, b"\n".as_slice()),
    ] {
        // Concatenated OK + FOUND delivered in one write.
        let combined = [
            b"stream: OK".as_slice(),
            term,
            b"stream: Eicar-Signature FOUND".as_slice(),
            term,
        ]
        .concat();
        let combined_mock = MockClamd::start_tcp(MockBehavior::RawReply(combined))
            .await
            .unwrap();
        let client =
            ClamdClient::new(ClientConfig::tcp(combined_mock.tcp_uri().unwrap()).framing(framing)).unwrap();
        let res = client.scan_bytes(b"payload").await.unwrap();
        assert!(res.is_found(), "framing {framing:?} expected Found, got {res:?}");
        assert_eq!(res.signature(), Some("Eicar-Signature"));

        // OK followed by FOUND delivered in separate TCP writes.
        let part1 = [b"stream: OK".as_slice(), term].concat();
        let part2 = [b"stream: Eicar-Signature FOUND".as_slice(), term].concat();
        let split_mock = MockClamd::start_tcp(MockBehavior::SplitRawReply(vec![part1, part2]))
            .await
            .unwrap();
        let split_client =
            ClamdClient::new(ClientConfig::tcp(split_mock.tcp_uri().unwrap()).framing(framing)).unwrap();
        let split_res = split_client.scan_bytes(b"payload").await.unwrap();
        assert!(
            split_res.is_found(),
            "framing {framing:?} split reply expected Found, got {split_res:?}"
        );

        // Trailing duplicate OK must fail as protocol error.
        let double_ok = [b"stream: OK".as_slice(), term, b"stream: OK".as_slice(), term].concat();
        let dup_mock = MockClamd::start_tcp(MockBehavior::RawReply(double_ok))
            .await
            .unwrap();
        let dup_client =
            ClamdClient::new(ClientConfig::tcp(dup_mock.tcp_uri().unwrap()).framing(framing)).unwrap();
        let dup_err = dup_client.scan_bytes(b"payload").await.unwrap_err();
        assert!(matches!(dup_err, ClamAvError::Protocol { .. }));

        // Complete FOUND followed by oversized trailing junk (> MAX_REPLY_BYTES) still returns FOUND.
        let mut overflow_after_found = [b"stream: Eicar-Signature FOUND".as_slice(), term].concat();
        overflow_after_found.extend(std::iter::repeat_n(b'X', 5000));
        let overflow_mock = MockClamd::start_tcp(MockBehavior::RawReply(overflow_after_found))
            .await
            .unwrap();
        let overflow_client =
            ClamdClient::new(ClientConfig::tcp(overflow_mock.tcp_uri().unwrap()).framing(framing)).unwrap();
        let overflow_res = overflow_client.scan_bytes(b"payload").await.unwrap();
        assert!(
            overflow_res.is_found(),
            "FOUND followed by overflow must still return Found, got {overflow_res:?}"
        );
    }
}

#[tokio::test]
async fn overall_scan_deadline_bounds_pending_source_reads_and_slow_streams() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    // 1. Reader that hangs forever must time out under read_timeout.
    struct PendingReader;
    impl tokio::io::AsyncRead for PendingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    let client = ClamdClient::new(
        ClientConfig::tcp(&uri)
            .connect_timeout(Duration::from_millis(500))
            .read_timeout(Duration::from_millis(100)),
    )
    .unwrap();
    let err = client.scan_reader(PendingReader).await.unwrap_err();
    assert!(
        matches!(
            err,
            ClamAvError::Timeout {
                operation: "source_read",
                ..
            }
        ),
        "expected source_read timeout, got {err:?}"
    );

    // 2. Slow reader emitting 1 KiB every 40ms across 5 chunks (200ms total) must hit the single
    // 120ms overall scan deadline rather than getting a fresh 120ms budget per chunk.
    struct TrickleReader {
        remaining: usize,
        sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    }
    impl tokio::io::AsyncRead for TrickleReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.remaining == 0 {
                return std::task::Poll::Ready(Ok(()));
            }
            if self.sleep.is_none() {
                self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(40))));
            }
            if let Some(sleep) = self.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(()) => self.sleep = None,
                }
            }
            self.remaining -= 1;
            buf.put_slice(&[b'T'; 1024]);
            std::task::Poll::Ready(Ok(()))
        }
    }

    let trickle_client = ClamdClient::new(
        ClientConfig::tcp(&uri)
            .chunk_size(1024)
            .read_timeout(Duration::from_millis(120)),
    )
    .unwrap();
    let trickle_err = trickle_client
        .scan_reader(TrickleReader {
            remaining: 5,
            sleep: None,
        })
        .await
        .unwrap_err();
    assert!(
        trickle_err.is_timeout(),
        "expected overall deadline timeout, got {trickle_err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_scan_file_rejects_fifo_and_respects_nofollow_without_blocking() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let dir = tempdir().unwrap();
    let fifo_path = dir.path().join("no_writer.fifo");
    let status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
    assert!(status.success(), "mkfifo failed");

    let fifo_link = dir.path().join("fifo_link");
    symlink(&fifo_path, &fifo_link).unwrap();

    let clean_file = dir.path().join("clean.txt");
    std::fs::write(&clean_file, b"clean symlink target").unwrap();
    let file_link = dir.path().join("clean_link.txt");
    symlink(&clean_file, &file_link).unwrap();

    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let client = ClamdClient::new(ClientConfig::tcp(mock.tcp_uri().unwrap())).unwrap();

    // Direct FIFO without writer must fail immediately (no blocking open).
    let fifo_res = tokio::time::timeout(Duration::from_millis(500), client.scan_file(&fifo_path))
        .await
        .expect("scan_file must not block on FIFO without writer");
    assert!(fifo_res.unwrap_err().is_file_unreadable());

    // Symlink to FIFO must also fail immediately without blocking.
    let link_fifo_res = tokio::time::timeout(Duration::from_millis(500), client.scan_file(&fifo_link))
        .await
        .expect("scan_file must not block on symlink to FIFO");
    assert!(link_fifo_res.unwrap_err().is_file_unreadable());

    // scan_file follows a symlink to a regular file; scan_file_nofollow rejects it.
    assert!(client.scan_file(&file_link).await.unwrap().is_ok());
    assert!(
        client
            .scan_file_nofollow(&file_link)
            .await
            .unwrap_err()
            .is_file_unreadable()
    );
}
