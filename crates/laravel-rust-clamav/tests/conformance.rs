//! Conformance tests comparing `laravel-rust-clamav` against PHP-generated fixtures.

use std::future::IntoFuture;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::Application;
use laravel::http::UploadedFile;
use laravel::http::client::Attachment;
use laravel::routing::Router;
use laravel::testing::MakesHttpRequests;
use laravel::validation::Valid;
use laravel_rust_clamav::{
    ClamAv, ClamAvConfig, ClamAvServiceProvider, DEFAULT_VALIDATION_MESSAGE, Framing, PreferredSocket,
    parse_bool_flag,
};
use laravel_rust_clamav_core::mock::{MockBehavior, MockClamd, eicar_test_string};
use serde::Deserialize;
use tempfile::tempdir;
use tracing::field::{Field as TraceField, Visit};
use tracing::instrument::WithSubscriber;
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::{Layer, registry};

#[derive(Debug, Deserialize)]
struct ConfigDefaultsFixture {
    cases: Vec<ConfigCase>,
}

#[derive(Debug, Deserialize)]
struct ConfigCase {
    id: String,
    key: Option<String>,
    default: Option<serde_json::Value>,
    message: Option<String>,
    rules: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct ValidationRulesFixture {
    cases: Vec<RuleCase>,
}

#[derive(Debug, Deserialize)]
struct RuleCase {
    id: String,
    kind: String,
    preferred_socket: Option<String>,
    unix_target: Option<String>,
    tcp_target: Option<String>,
    client_exceptions: Option<bool>,
    skip_validation: Option<serde_json::Value>,
    input: Option<serde_json::Value>,
    outcome: Option<String>,
    errors: Option<Vec<String>>,
}

#[derive(Clone, Default)]
struct ScanDiagnostics(Arc<Mutex<Vec<String>>>);

impl<S: Subscriber> Layer<S> for ScanDiagnostics {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() == "laravel_rust_clamav::rule" {
            let mut diagnostics = self
                .0
                .lock()
                .unwrap_or_else(|error| panic!("scan diagnostics mutex poisoned: {error}"));
            event.record(&mut ScanDiagnosticFields(&mut diagnostics));
        }
    }
}

struct ScanDiagnosticFields<'a>(&'a mut Vec<String>);

impl Visit for ScanDiagnosticFields<'_> {
    fn record_debug(&mut self, _field: &TraceField, _value: &dyn std::fmt::Debug) {}

    fn record_str(&mut self, field: &TraceField, value: &str) {
        if matches!(field.name(), "category" | "verdict") {
            self.0.push(value.to_owned());
        }
    }
}

#[laravel::input]
#[validate(anyone)]
struct SingleFileForm {
    #[validate(ClamAv::new())]
    file: UploadedFile,
}

#[laravel::input]
#[validate(anyone)]
struct MultiFileForm {
    #[validate(ClamAv::new())]
    file: Vec<UploadedFile>,
}

async fn handle_single(Valid(_form): Valid<SingleFileForm>) -> &'static str {
    "ok"
}

async fn handle_multi(Valid(_form): Valid<MultiFileForm>) -> &'static str {
    "ok"
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance/fixtures")
}

fn payload_for(name: &str) -> Vec<u8> {
    match name {
        "clean" => b"Hello from ClamAV conformance test.\n".to_vec(),
        "empty" => Vec::new(),
        "multichunk" => "ABCD1234".repeat(512).into_bytes(),
        "eicar" => eicar_test_string(),
        other => panic!("unknown sample content {other}"),
    }
}

#[test]
fn adapter_config_defaults_and_messages_match_php_fixtures() {
    let raw = std::fs::read_to_string(fixtures_dir().join("config-defaults.json")).unwrap();
    let fixture: ConfigDefaultsFixture = serde_json::from_str(&raw).unwrap();
    let defaults = ClamAvConfig::default();

    for case in fixture.cases {
        if let Some(key) = case.key.as_deref() {
            let expected = case.default.unwrap_or(serde_json::Value::Null);
            match key {
                "preferred_socket" => {
                    assert_eq!(
                        defaults.preferred_socket.as_str(),
                        expected.as_str().unwrap(),
                        "case {}",
                        case.id
                    );
                }
                "unix_socket" => {
                    assert_eq!(
                        defaults.unix_socket.to_string_lossy(),
                        expected.as_str().unwrap(),
                        "case {}",
                        case.id
                    );
                }
                "tcp_socket" => {
                    assert_eq!(
                        defaults.tcp_socket.as_deref(),
                        expected.as_str(),
                        "case {}",
                        case.id
                    );
                }
                "socket_connect_timeout" => {
                    assert!(expected.is_null(), "case {}", case.id);
                    assert_eq!(
                        Duration::from(defaults.socket_connect_timeout),
                        Duration::from_secs(5),
                        "case {}",
                        case.id
                    );
                }
                "socket_read_timeout" => {
                    assert_eq!(
                        Duration::from(defaults.socket_read_timeout).as_secs(),
                        expected.as_u64().unwrap(),
                        "case {}",
                        case.id
                    );
                }
                "client_exceptions" => {
                    assert_eq!(
                        defaults.client_exceptions,
                        expected.as_bool().unwrap(),
                        "case {}",
                        case.id
                    );
                }
                "skip_validation" => {
                    assert_eq!(
                        defaults.skip_validation,
                        expected.as_bool().unwrap(),
                        "case {}",
                        case.id
                    );
                }
                other => panic!("unexpected config key {other} in case {}", case.id),
            }
        } else if let Some(msg) = case.message {
            assert_eq!(DEFAULT_VALIDATION_MESSAGE, msg, "case {}", case.id);
            assert_eq!(defaults.message, msg, "case {}", case.id);
        } else if let Some(rules) = case.rules {
            assert_eq!(rules, vec!["clamav".to_owned()], "case {}", case.id);
        }
    }
}

#[tokio::test]
async fn validation_rule_matches_php_fixtures() {
    let raw = std::fs::read_to_string(fixtures_dir().join("validation-rules.json")).unwrap();
    let fixture: ValidationRulesFixture = serde_json::from_str(&raw).unwrap();

    let dir = tempdir().unwrap();
    let unix_sock = dir.path().join("clamd.ctl");
    let tcp_scan = MockClamd::start_tcp(MockBehavior::default()).await.unwrap();
    let tcp_error = MockClamd::start_tcp(MockBehavior::Error("INSTREAM size limit exceeded.".to_owned()))
        .await
        .unwrap();
    let tcp_delay = MockClamd::start_tcp(MockBehavior::Delay(Duration::from_millis(400)))
        .await
        .unwrap();
    let tcp_malformed = MockClamd::start_tcp(MockBehavior::RawReply(b"GARBAGE\n".to_vec()))
        .await
        .unwrap();
    #[cfg(unix)]
    let _unix_scan = MockClamd::start_unix(&unix_sock, MockBehavior::default())
        .await
        .unwrap();

    let closed_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_uri = format!("tcp://{}", closed_listener.local_addr().unwrap());
    drop(closed_listener);

    for case in fixture.cases {
        if case.kind != "validate" {
            continue;
        }
        let input = case.input.as_ref().unwrap();
        let input_type = input["type"].as_str().unwrap();

        // `missing_path`, `php_files_array`, and batches containing `missing` filesystem paths
        // serve as migration evidence for `rule.input_sources` and are tested in
        // `validation_rule.rs` and `laravel-rust-clamav-core` conformance tests.
        if input_type == "missing_path"
            || input_type == "php_files_array"
            || (input_type == "files"
                && input["contents"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|v| v.as_str() == Some("missing"))))
        {
            continue;
        }

        let preferred: PreferredSocket = case.preferred_socket.as_deref().unwrap().parse().unwrap();
        let unix_path = match case.unix_target.as_deref().unwrap() {
            "scan" => unix_sock.clone(),
            "dev_null" => PathBuf::from("/dev/null"),
            _ => dir.path().join("nonexistent.ctl"),
        };
        let tcp_uri = match case.tcp_target.as_deref().unwrap() {
            "scan" => tcp_scan.tcp_uri().unwrap(),
            "error" => tcp_error.tcp_uri().unwrap(),
            "delay" => tcp_delay.tcp_uri().unwrap(),
            "malformed" => tcp_malformed.tcp_uri().unwrap(),
            _ => closed_uri.clone(),
        };
        let read_timeout = if case.tcp_target.as_deref() == Some("delay") {
            Duration::from_millis(80)
        } else {
            Duration::from_secs(5)
        };
        let client_exceptions = case.client_exceptions.unwrap_or(false);
        let skip_validation = match &case.skip_validation {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::String(s)) => parse_bool_flag(s).unwrap_or(false),
            _ => false,
        };

        let app = Application::configure()
            .with_env("APP_ENV", "testing")
            .with_env("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .with_providers(|providers| {
                providers.add(ClamAvServiceProvider::new());
            })
            .with_config(move |config, _env| {
                let cfg = config.section_mut::<ClamAvConfig>();
                cfg.preferred_socket = preferred;
                cfg.unix_socket = unix_path;
                cfg.tcp_socket = Some(tcp_uri);
                cfg.socket_read_timeout = read_timeout.into();
                cfg.client_exceptions = client_exceptions;
                cfg.skip_validation = skip_validation;
                cfg.framing = Framing::Newline;
                cfg.chunk_size = 1024;
            })
            .with_routing(|routing, _| {
                routing.web(|route: &mut Router| {
                    route.post("/single", handle_single);
                    route.post("/multi", handle_multi);
                });
            })
            .create();

        let diagnostics = ScanDiagnostics::default();
        let request = match input_type {
            "file" | "uploaded_file" => {
                let bytes = payload_for(input["content"].as_str().unwrap());
                app.post("/single")
                    .header("accept", "application/json")
                    .attach("file", Attachment::from_data(bytes, "upload.txt"))
            }
            "files" => {
                let contents = input["contents"].as_array().unwrap();
                if contents.is_empty() {
                    app.post("/multi")
                        .header("accept", "application/json")
                        .json(serde_json::json!({ "file": [] }))
                } else {
                    let mut req = app.post("/multi").header("accept", "application/json");
                    for (idx, item) in contents.iter().enumerate() {
                        let bytes = payload_for(item.as_str().unwrap());
                        req = req.attach(
                            "file[]",
                            Attachment::from_data(bytes, format!("upload_{idx}.txt")),
                        );
                    }
                    req
                }
            }
            other => panic!("unexpected input type {other} in case {}", case.id),
        };
        let response = request
            .into_future()
            .with_subscriber(registry().with(diagnostics.clone()))
            .await;

        let expected_diagnostics: &[&str] = match case.id.as_str() {
            "rule-infected-eicar-tcp"
            | "rule-infected-eicar-unix"
            | "rule-multi-file-one-infected"
            | "rule-skip-validation-string-0"
            | "rule-skip-validation-string-false"
            | "rule-uploaded-file-infected" => &["found"],
            "rule-daemon-error-fails-closed" | "rule-daemon-error-throws-exception" => &["daemon_error"],
            "rule-unreachable-tcp-fails-closed"
            | "rule-unreachable-tcp-throws-exception"
            | "rule-unix-non-socket-fails-closed" => &["connect"],
            "rule-read-timeout-fails-closed" | "rule-read-timeout-throws-exception" => &["timeout"],
            "rule-malformed-reply-fails-closed" => &["protocol"],
            _ => &[],
        };
        assert_eq!(
            diagnostics.0.lock().unwrap().as_slice(),
            expected_diagnostics,
            "case {} scan diagnostics",
            case.id
        );

        let expected = case.outcome.as_deref().unwrap();
        match expected {
            "pass" => {
                assert_eq!(
                    response.status(),
                    200,
                    "case {} expected pass (200), got {}: {}",
                    case.id,
                    response.status(),
                    response.text()
                );
            }
            "fail" => {
                assert_eq!(
                    response.status(),
                    422,
                    "case {} expected validation failure (422), got {}: {}",
                    case.id,
                    response.status(),
                    response.text()
                );
                if let Some(errors) = &case.errors {
                    let body = response.text();
                    for expected_msg in errors {
                        assert!(
                            body.contains(expected_msg),
                            "case {} expected error message {expected_msg:?} in {body}",
                            case.id
                        );
                    }
                }
            }
            "exception" => {
                assert_eq!(
                    response.status(),
                    500,
                    "case {} expected exception (500), got {}: {}",
                    case.id,
                    response.status(),
                    response.text()
                );
            }
            other => panic!("unexpected expected outcome {other} in case {}", case.id),
        }
    }
}
