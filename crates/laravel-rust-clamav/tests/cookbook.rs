//! Compile- and run-checked examples backing `docs/cookbook.md` and `docs/home.toml`.

use std::path::Path;
use std::time::Duration;

use laravel::Application;
use laravel::http::UploadedFile;
use laravel::http::client::Attachment;
use laravel::routing::Router;
use laravel::testing::MakesHttpRequests;
use laravel::validation::Valid;
use laravel_rust_clamav::{
    ClamAv, ClamAvClient, ClamAvConfig, ClamAvError, ClamAvServiceProvider, PreferredSocket, ScanResult,
    testing,
};
use laravel_rust_clamav_core::mock::{MockBehavior, MockClamd, eicar_test_string};
use laravel_rust_clamav_core::{ClamdClient, ClientConfig};
use tempfile::tempdir;

#[laravel::input]
#[validate(anyone)]
struct UploadInvoice {
    #[validate(
        required,
        max_kilobytes(10_240),
        ClamAv::new().with_message("The :attribute file did not pass antivirus screening.")
    )]
    invoice: UploadedFile,
}

#[laravel::input]
#[validate(anyone)]
struct UploadAttachments {
    #[validate(required, ClamAv::new())]
    attachments: Vec<UploadedFile>,
}

#[laravel::input]
#[validate(anyone)]
struct UploadDebugLog {
    #[validate(required, ClamAv::new().pass_on_error(true))]
    log_file: UploadedFile,
}

async fn store_invoice(Valid(form): Valid<UploadInvoice>) -> String {
    format!("Queued clean invoice {}", form.invoice.client_name())
}

async fn store_attachments(Valid(form): Valid<UploadAttachments>) -> String {
    format!("Accepted {} clean files", form.attachments.len())
}

async fn store_debug_log(Valid(form): Valid<UploadDebugLog>) -> String {
    format!("Stored {}", form.log_file.client_name())
}

async fn health_check(client: &ClamAvClient) -> Result<String, ClamAvError> {
    client.ping().await?;
    client.version().await
}

async fn scan_staged_export(client: &ClamAvClient, path: &Path) -> Result<bool, ClamAvError> {
    match client.scan_file(path).await? {
        ScanResult::Ok { .. } => Ok(true),
        ScanResult::Found { .. } | ScanResult::Error { .. } => Ok(false),
        _ => Ok(false),
    }
}

#[tokio::test]
async fn cookbook_recipes_compile_and_behave_as_documented() {
    let app = Application::configure()
        .with_env("APP_ENV", "testing")
        .with_env("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .with_providers(|providers| {
            providers.add(ClamAvServiceProvider::new());
        })
        .with_config(|config, _env| {
            let clamav = config.section_mut::<ClamAvConfig>();
            clamav.preferred_socket = PreferredSocket::TcpSocket;
            clamav.tcp_socket = Some("tcp://127.0.0.1:3310".to_owned());
            clamav.socket_connect_timeout = Duration::from_secs(3).into();
            clamav.socket_read_timeout = Duration::from_secs(20).into();
            clamav.stream_max_length = 10 * 1024 * 1024;
        })
        .with_routing(|routing, _| {
            routing.web(|route: &mut Router| {
                route.post("/invoices", store_invoice);
                route.post("/attachments", store_attachments);
                route.post("/debug-logs", store_debug_log);
            });
        })
        .create();

    app.boot().await.unwrap();
    let fake = app.scope(|| async { testing::fake().await }).await.unwrap();

    // Recipe 1: clean + infected custom message
    app.post("/invoices")
        .attach("invoice", Attachment::from_data(b"pdf-bytes".to_vec(), "inv.pdf"))
        .await
        .assert_ok()
        .assert_see("Queued clean invoice inv.pdf");

    fake.infected_eicar();
    let rejected = app
        .post("/invoices")
        .header("accept", "application/json")
        .attach("invoice", Attachment::from_data(b"bad".to_vec(), "inv.pdf"))
        .await;
    rejected.assert_unprocessable();
    assert!(
        rejected
            .text()
            .contains("The invoice file did not pass antivirus screening.")
    );

    // Recipe 2: batch upload
    fake.clean();
    app.post("/attachments")
        .attach("attachments[]", Attachment::from_data(b"one".to_vec(), "1.txt"))
        .attach("attachments[]", Attachment::from_data(b"two".to_vec(), "2.txt"))
        .await
        .assert_ok()
        .assert_see("Accepted 2 clean files");

    // Recipe 4: pass_on_error passes unreachable, still fails FOUND
    fake.unreachable();
    app.post("/debug-logs")
        .attach("log_file", Attachment::from_data(b"log".to_vec(), "app.log"))
        .await
        .assert_ok()
        .assert_see("Stored app.log");

    fake.infected_eicar();
    app.post("/debug-logs")
        .header("accept", "application/json")
        .attach("log_file", Attachment::from_data(b"bad".to_vec(), "app.log"))
        .await
        .assert_unprocessable();

    // Recipe 3: health_check and scan_staged_export + core ClamdClient
    let mock = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let uri = mock.tcp_uri().unwrap();
    let dir = tempdir().unwrap();
    let clean = dir.path().join("export.csv");
    let eicar = dir.path().join("eicar.csv");
    std::fs::write(&clean, b"id,name\n1,Alice\n").unwrap();
    std::fs::write(&eicar, eicar_test_string()).unwrap();

    let mut cfg = ClamAvConfig::default();
    cfg.preferred_socket = PreferredSocket::TcpSocket;
    cfg.tcp_socket = Some(uri.clone());
    let client = ClamAvClient::new(cfg).unwrap();
    let version = health_check(&client).await.unwrap();
    assert!(version.starts_with("ClamAV"));
    assert!(scan_staged_export(&client, &clean).await.unwrap());
    assert!(!scan_staged_export(&client, &eicar).await.unwrap());

    let core_client = ClamdClient::new(ClientConfig::tcp(uri)).unwrap();
    core_client.ping().await.unwrap();
    assert!(matches!(
        core_client.scan_file(&clean).await.unwrap(),
        ScanResult::Ok { .. }
    ));
}
