//! End-to-end integration tests for `laravel-rust-clamav` (rule, provider, config, fake).

use std::path::PathBuf;
use std::time::Duration;

use laravel::Application;
use laravel::http::UploadedFile;
use laravel::http::client::Attachment;
use laravel::routing::Router;
use laravel::testing::MakesHttpRequests;
use laravel::validation::Valid;
use laravel_rust_clamav::testing::{self, FakeOutcome};
use laravel_rust_clamav::{ClamAv, ClamAvConfig, ClamAvServiceProvider, PreferredSocket};
use laravel_rust_clamav_core::mock::{MockBehavior, MockClamd, eicar_test_string};
use tempfile::tempdir;

#[laravel::input]
#[validate(anyone)]
struct SingleUpload {
    #[validate(required, ClamAv::new())]
    file: UploadedFile,
}

#[laravel::input]
#[validate(anyone)]
struct MultiUpload {
    #[validate(ClamAv::new())]
    files: Vec<UploadedFile>,
}

#[laravel::input]
#[validate(anyone)]
struct CustomMessageUpload {
    #[validate(required, ClamAv::new().with_message("The :attribute upload failed virus screening."))]
    document: UploadedFile,
}

#[laravel::input]
#[validate(anyone)]
struct StringFieldWithClamAv {
    #[validate(ClamAv::new())]
    file: String,
}

async fn upload_single(Valid(form): Valid<SingleUpload>) -> String {
    format!("ok:{}", form.file.client_name())
}

async fn upload_multi(Valid(form): Valid<MultiUpload>) -> String {
    format!("count:{}", form.files.len())
}

async fn upload_custom(Valid(form): Valid<CustomMessageUpload>) -> String {
    format!("ok:{}", form.document.client_name())
}

async fn upload_string(Valid(form): Valid<StringFieldWithClamAv>) -> String {
    form.file
}

fn build_app_with(configure: impl FnOnce(&mut ClamAvConfig) + Send + 'static) -> Application {
    build_app_with_env([("APP_ENV", "testing")], configure)
}

fn build_app_with_env<const N: usize>(
    env_pairs: [(&'static str, &'static str); N],
    configure: impl FnOnce(&mut ClamAvConfig) + Send + 'static,
) -> Application {
    let mut builder =
        Application::configure().with_env("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    for (k, v) in env_pairs {
        builder = builder.with_env(k, v);
    }
    builder
        .with_providers(|providers| {
            providers.add(ClamAvServiceProvider::new());
        })
        .with_config(move |config, _env| {
            configure(config.section_mut::<ClamAvConfig>());
        })
        .with_routing(|routing, _| {
            routing.web(|route: &mut Router| {
                route.post("/upload", upload_single);
                route.post("/upload-multi", upload_multi);
                route.post("/upload-custom", upload_custom);
                route.post("/upload-string", upload_string);
            });
        })
        .create()
}

#[tokio::test]
async fn multipart_single_and_multi_file_uploads_against_mock_clamd() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    let app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(uri);
    });

    // Clean single file passes.
    app.post("/upload")
        .header("accept", "application/json")
        .attach(
            "file",
            Attachment::from_data(b"hello world".to_vec(), "hello.txt"),
        )
        .await
        .assert_ok()
        .assert_see("ok:hello.txt");

    // Infected single file (EICAR) fails with 422 and default message.
    let res = app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(eicar_test_string(), "eicar.txt"))
        .await;
    res.assert_unprocessable();
    let body = res.text();
    assert!(
        body.contains("file contains virus."),
        "expected default message in body, got: {body}"
    );

    // Custom message override works.
    let custom_res = app
        .post("/upload-custom")
        .header("accept", "application/json")
        .attach(
            "document",
            Attachment::from_data(eicar_test_string(), "eicar.txt"),
        )
        .await;
    custom_res.assert_unprocessable();
    assert!(
        custom_res
            .text()
            .contains("The document upload failed virus screening.")
    );

    // Multi-file upload: all clean passes.
    app.post("/upload-multi")
        .header("accept", "application/json")
        .attach("files[]", Attachment::from_data(b"first".to_vec(), "a.txt"))
        .attach("files[]", Attachment::from_data(b"second".to_vec(), "b.txt"))
        .await
        .assert_ok()
        .assert_see("count:2");

    // Multi-file upload: one EICAR fails.
    app.post("/upload-multi")
        .header("accept", "application/json")
        .attach("files[]", Attachment::from_data(b"first".to_vec(), "a.txt"))
        .attach("files[]", Attachment::from_data(eicar_test_string(), "eicar.txt"))
        .attach("files[]", Attachment::from_data(b"third".to_vec(), "c.txt"))
        .await
        .assert_unprocessable();
}

#[tokio::test]
async fn rejects_string_paths_in_validation_rule_without_reading_disk() {
    let dir = tempdir().unwrap();
    let local_file = dir.path().join("secret.txt");
    std::fs::write(&local_file, b"local server file").unwrap();

    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    let app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(uri);
    });

    app.post("/upload-string")
        .header("accept", "application/json")
        .json(serde_json::json!({
            "file": local_file.to_string_lossy()
        }))
        .await
        .assert_unprocessable();

    assert_eq!(
        mock.connection_count(),
        0,
        "string form input must never open a local file or contact clamd"
    );
}

#[tokio::test]
async fn skip_validation_passes_without_connecting_to_clamd() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    let app = build_app_with_env(
        [("APP_ENV", "testing"), ("CLAMAV_SKIP_VALIDATION", "1")],
        move |cfg| {
            cfg.preferred_socket = PreferredSocket::TcpSocket;
            cfg.tcp_socket = Some(uri);
        },
    );

    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(eicar_test_string(), "eicar.txt"))
        .await
        .assert_ok();

    assert_eq!(mock.connection_count(), 0);
}

#[tokio::test]
async fn error_policies_fail_closed_client_exceptions_and_pass_on_error() {
    let error_mock = MockClamd::start_tcp(MockBehavior::Error("scanner overloaded".to_owned()))
        .await
        .unwrap();
    let error_uri = error_mock.tcp_uri().unwrap();

    // 1. Default: fail closed (422).
    let uri1 = error_uri.clone();
    let fail_closed_app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(uri1);
    });
    fail_closed_app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"clean".to_vec(), "a.txt"))
        .await
        .assert_unprocessable();

    // 2. client_exceptions = true: returns 500.
    let uri2 = error_uri.clone();
    let exc_app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(uri2);
        cfg.client_exceptions = true;
    });
    exc_app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"clean".to_vec(), "a.txt"))
        .await
        .assert_status(500);

    // 3. pass_on_error = true: daemon error passes, timeout passes, malformed passes...
    let uri3 = error_uri;
    let pass_app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(uri3);
        cfg.pass_on_error = true;
    });
    pass_app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"clean".to_vec(), "a.txt"))
        .await
        .assert_ok();

    // ...but FOUND still fails even when pass_on_error = true!
    let scan_mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let scan_uri = scan_mock.tcp_uri().unwrap();
    let pass_on_err_scan_app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(scan_uri);
        cfg.pass_on_error = true;
    });
    pass_on_err_scan_app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(eicar_test_string(), "eicar.txt"))
        .await
        .assert_unprocessable();
}

#[tokio::test]
async fn testing_fake_supports_all_modes_sequences_and_rejects_production() {
    let app = build_app_with(|cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some("tcp://127.0.0.1:1".to_owned());
        cfg.socket_read_timeout = Duration::from_secs(2).into();
    });
    app.boot().await.unwrap();

    let fake = app.scope(|| async { testing::fake().await }).await.unwrap();
    fake.assert_nothing_scanned();

    // Default clean fake passes without touching any socket.
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"data".to_vec(), "doc.pdf"))
        .await
        .assert_ok();
    fake.assert_scanned_times(1);
    assert_eq!(fake.scanned()[0].name.as_deref(), Some("doc.pdf"));
    assert_eq!(fake.scanned()[0].size, Some(4));

    // Infected fake fails with 422.
    fake.infected_eicar();
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"data".to_vec(), "doc.pdf"))
        .await
        .assert_unprocessable();

    // Timeout, unreachable, malformed, daemon_error all fail closed by default.
    fake.timeout();
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"data".to_vec(), "doc.pdf"))
        .await
        .assert_unprocessable();

    fake.unreachable();
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"data".to_vec(), "doc.pdf"))
        .await
        .assert_unprocessable();

    fake.malformed_reply();
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"data".to_vec(), "doc.pdf"))
        .await
        .assert_unprocessable();

    // FileUnreadable returns 500 (matching PHP's forNonReadableFile).
    fake.file_unreadable();
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"data".to_vec(), "doc.pdf"))
        .await
        .assert_status(500);

    // Sequence supports per-file responses in multi-file upload.
    fake.clean().sequence([
        FakeOutcome::Clean,
        FakeOutcome::Infected("Eicar-Signature".to_owned()),
    ]);
    app.post("/upload-multi")
        .header("accept", "application/json")
        .attach("files[]", Attachment::from_data(b"ok".to_vec(), "1.txt"))
        .attach("files[]", Attachment::from_data(b"bad".to_vec(), "2.txt"))
        .await
        .assert_unprocessable();

    // Production app refuses testing::fake().
    let prod_app = build_app_with_env([("APP_ENV", "production")], |_| {});
    prod_app.boot().await.unwrap();
    let err = prod_app.scope(|| async { testing::fake().await }).await;
    assert!(
        err.is_err(),
        "testing::fake() must refuse outside APP_ENV=testing"
    );
}

#[tokio::test]
async fn provider_boot_rejects_invalid_config() {
    let app = build_app_with(|cfg| {
        cfg.client_exceptions = true;
        cfg.pass_on_error = true;
    });
    assert!(app.boot().await.is_err());

    let bad_env_app = build_app_with_env(
        [("APP_ENV", "testing"), ("CLAMAV_PREFERRED_SOCKET", "udp")],
        |_| {},
    );
    assert!(bad_env_app.boot().await.is_err());

    let bad_unix_app = build_app_with(|cfg| {
        cfg.preferred_socket = PreferredSocket::UnixSocket;
        cfg.unix_socket = PathBuf::new();
    });
    assert!(bad_unix_app.boot().await.is_err());
}

#[tokio::test]
async fn production_errors_and_logs_exclude_scanner_markers_and_socket_paths() {
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};

    #[derive(Default)]
    struct CaptureSubscriber {
        events: Arc<Mutex<Vec<String>>>,
    }
    struct FieldRecorder(String);
    impl Visit for FieldRecorder {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.push_str(&format!(" {}={value}", field.name()));
        }
    }
    impl tracing::Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut rec = FieldRecorder(String::new());
            event.record(&mut rec);
            if let Ok(mut guard) = self.events.lock() {
                guard.push(rec.0);
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let events = Arc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureSubscriber {
        events: Arc::clone(&events),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    let marker = "SECRET_DAEMON_MARKER_9911";
    let error_mock = MockClamd::start_tcp(MockBehavior::Error(marker.to_owned()))
        .await
        .unwrap();
    let error_uri = error_mock.tcp_uri().unwrap();

    let prod_err_app = build_app_with_env([("APP_ENV", "production"), ("APP_DEBUG", "false")], move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(error_uri);
        cfg.client_exceptions = true;
    });

    let res = prod_err_app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"clean".to_vec(), "a.txt"))
        .await;
    res.assert_status(500);
    let body = res.text();
    assert!(
        !body.contains(marker),
        "HTTP 500 body leaked daemon reason: {body}"
    );
    assert!(
        !body.contains("127.0.0.1"),
        "HTTP 500 body leaked daemon address: {body}"
    );

    // Also test unreachable Unix socket with distinctive path marker.
    let dir = tempdir().unwrap();
    let secret_socket = dir.path().join("internal_clamd_secret_7733.ctl");
    let secret_socket_str = secret_socket.to_string_lossy().into_owned();
    let prod_conn_app = build_app_with_env([("APP_ENV", "production"), ("APP_DEBUG", "false")], move |cfg| {
        cfg.preferred_socket = PreferredSocket::UnixSocket;
        cfg.unix_socket = secret_socket;
        cfg.tcp_socket = None;
        cfg.client_exceptions = true;
    });
    let conn_res = prod_conn_app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"clean".to_vec(), "a.txt"))
        .await;
    conn_res.assert_status(500);
    let conn_body = conn_res.text();
    assert!(
        !conn_body.contains("internal_clamd_secret_7733"),
        "HTTP 500 body leaked socket path: {conn_body}"
    );

    // Also test FOUND log redaction (signature must not be logged raw).
    let scan_mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let scan_uri = scan_mock.tcp_uri().unwrap();
    let prod_found_app =
        build_app_with_env([("APP_ENV", "production"), ("APP_DEBUG", "false")], move |cfg| {
            cfg.preferred_socket = PreferredSocket::TcpSocket;
            cfg.tcp_socket = Some(scan_uri);
        });
    prod_found_app
        .post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(eicar_test_string(), "eicar.txt"))
        .await
        .assert_unprocessable();

    let logged = events.lock().unwrap().join("\n");
    assert!(
        !logged.contains(marker),
        "logs leaked raw daemon reason: {logged}"
    );
    assert!(
        !logged.contains(&secret_socket_str),
        "logs leaked socket path: {logged}"
    );
    assert!(
        !logged.contains("Eicar-Signature"),
        "logs leaked raw daemon signature: {logged}"
    );
}

#[tokio::test]
async fn trailing_found_cannot_pass_even_with_pass_on_error_enabled() {
    let split_mock = MockClamd::start_tcp(MockBehavior::SplitRawReply(vec![
        b"stream: OK\0".to_vec(),
        b"stream: Eicar-Signature FOUND\0".to_vec(),
    ]))
    .await
    .unwrap();
    let uri = split_mock.tcp_uri().unwrap();

    let app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(uri);
        cfg.pass_on_error = true;
    });

    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"payload".to_vec(), "a.txt"))
        .await
        .assert_unprocessable();
}

#[tokio::test]
async fn batch_scan_preserves_later_fatal_error_after_earlier_infection() {
    let app = build_app_with(|cfg| {
        cfg.client_exceptions = true;
    });
    app.boot().await.unwrap();

    let fake = app.scope(|| async { testing::fake().await }).await.unwrap();
    fake.sequence([
        FakeOutcome::Infected("Eicar-Signature".to_owned()),
        FakeOutcome::DaemonError("scanner failure".to_owned()),
    ]);

    app.post("/upload-multi")
        .header("accept", "application/json")
        .attach("files[]", Attachment::from_data(b"one".to_vec(), "1.txt"))
        .attach("files[]", Attachment::from_data(b"two".to_vec(), "2.txt"))
        .await
        .assert_status(500);
    fake.assert_scanned_times(2);
}

#[tokio::test]
async fn stale_fake_handle_cannot_resurrect_or_mutate_after_restore() {
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();

    let app = build_app_with(move |cfg| {
        cfg.preferred_socket = PreferredSocket::TcpSocket;
        cfg.tcp_socket = Some(uri);
    });
    app.boot().await.unwrap();

    let first_fake = app.scope(|| async { testing::fake().await }).await.unwrap();
    first_fake.infected_eicar();
    app.scope(|| async { testing::restore().await }).await.unwrap();

    // Mutating the stale handle must NOT re-install fake state.
    first_fake.infected_eicar();
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"clean".to_vec(), "a.txt"))
        .await
        .assert_ok();
    assert_eq!(mock.connection_count(), 1);

    // Installing a second fake and mutating the first handle must NOT alter the second fake.
    let second_fake = app.scope(|| async { testing::fake().await }).await.unwrap();
    second_fake.clean();
    first_fake.infected_eicar();
    app.post("/upload")
        .header("accept", "application/json")
        .attach("file", Attachment::from_data(b"clean".to_vec(), "b.txt"))
        .await
        .assert_ok();
    second_fake.assert_scanned_times(1);
}
