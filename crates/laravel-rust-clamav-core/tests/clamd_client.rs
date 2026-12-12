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
