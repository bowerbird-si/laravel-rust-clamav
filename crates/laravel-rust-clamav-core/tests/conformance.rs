//! Conformance tests comparing `laravel-rust-clamav-core` against PHP-generated fixtures.
use std::path::PathBuf;
use std::time::Duration;

use laravel_rust_clamav_core::mock::{MockBehavior, MockClamd, eicar_test_string};
use laravel_rust_clamav_core::{
    ClamAvError, ClamdClient, ClientConfig, DEFAULT_READ_TIMEOUT, DEFAULT_TCP_SOCKET, DEFAULT_UNIX_SOCKET,
    Framing, PreferredSocket,
};
use serde::Deserialize;
use tempfile::tempdir;

#[derive(Debug, Deserialize)]
struct ConfigDefaultsFixture {
    cases: Vec<ConfigCase>,
}

#[derive(Debug, Deserialize)]
struct ConfigCase {
    id: String,
    key: Option<String>,
    default: Option<serde_json::Value>,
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
    pong: Option<bool>,
    version: Option<String>,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance/fixtures")
}

#[test]
fn config_defaults_match_php_fixtures() {
    let raw = std::fs::read_to_string(fixtures_dir().join("config-defaults.json")).unwrap();
    let fixture: ConfigDefaultsFixture = serde_json::from_str(&raw).unwrap();
    let defaults = ClientConfig::default();

    for case in fixture.cases {
        let Some(key) = case.key.as_deref() else {
            continue;
        };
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
                assert_eq!(DEFAULT_UNIX_SOCKET, expected.as_str().unwrap());
            }
            "tcp_socket" => {
                assert_eq!(
                    defaults.tcp_socket.as_deref(),
                    expected.as_str(),
                    "case {}",
                    case.id
                );
                assert_eq!(DEFAULT_TCP_SOCKET, expected.as_str().unwrap());
            }
            "socket_read_timeout" => {
                assert_eq!(
                    defaults.read_timeout.as_secs(),
                    expected.as_u64().unwrap(),
                    "case {}",
                    case.id
                );
                assert_eq!(DEFAULT_READ_TIMEOUT.as_secs(), expected.as_u64().unwrap());
            }
            "socket_connect_timeout" => {
                // Deliberate security divergence: PHP defaults to null (unbounded); Rust defaults
                // to finite 5 seconds.
                assert!(expected.is_null(), "case {}", case.id);
                assert_eq!(defaults.connect_timeout, Duration::from_secs(5));
            }
            "client_exceptions" | "skip_validation" => {
                // Adapter-level config keys, verified in laravel-rust-clamav conformance tests.
            }
            other => panic!("unexpected config key {other} in case {}", case.id),
        }
    }
}

#[tokio::test]
async fn core_protocol_and_scan_behaviour_matches_php_fixtures() {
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

    let clean_file = dir.path().join("clean.txt");
    let empty_file = dir.path().join("empty.txt");
    let multichunk_file = dir.path().join("multichunk.bin");
    let eicar_file = dir.path().join("eicar.txt");
    let missing_file = dir.path().join("missing.txt");
    std::fs::write(&clean_file, b"Hello from ClamAV conformance test.\n").unwrap();
    std::fs::write(&empty_file, b"").unwrap();
    std::fs::write(&multichunk_file, "ABCD1234".repeat(512)).unwrap();
    std::fs::write(&eicar_file, eicar_test_string()).unwrap();

    let path_for = |name: &str| match name {
        "clean" => &clean_file,
        "empty" => &empty_file,
        "multichunk" => &multichunk_file,
        "eicar" => &eicar_file,
        other => panic!("unknown sample content {other}"),
    };

    for case in fixture.cases {
        match case.kind.as_str() {
            "ping" => {
                let client = ClamdClient::new(
                    ClientConfig::tcp(tcp_scan.tcp_uri().unwrap()).framing(Framing::Newline),
                )
                .unwrap();
                assert_eq!(case.pong, Some(true), "case {}", case.id);
                client
                    .ping()
                    .await
                    .unwrap_or_else(|e| panic!("case {} failed: {e}", case.id));
            }
            "version" => {
                let client = ClamdClient::new(
                    ClientConfig::tcp(tcp_scan.tcp_uri().unwrap()).framing(Framing::Newline),
                )
                .unwrap();
                let version = client
                    .version()
                    .await
                    .unwrap_or_else(|e| panic!("case {} failed: {e}", case.id));
                assert_eq!(Some(version), case.version, "case {}", case.id);
            }
            "validate" => {
                let skip = match &case.skip_validation {
                    Some(serde_json::Value::Bool(b)) => *b,
                    Some(serde_json::Value::String(s)) => {
                        matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
                    }
                    _ => false,
                };
                if skip {
                    assert_eq!(case.outcome.as_deref(), Some("pass"), "case {}", case.id);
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

                let client = ClamdClient::new(
                    ClientConfig::default()
                        .preferred_socket(preferred)
                        .unix_socket(unix_path)
                        .tcp_socket(Some(tcp_uri))
                        .read_timeout(read_timeout)
                        .framing(Framing::Newline),
                )
                .unwrap();

                let input = case.input.as_ref().unwrap();
                let input_type = input["type"].as_str().unwrap();
                let client_exceptions = case.client_exceptions.unwrap_or(false);

                let actual_outcome = match input_type {
                    "missing_path" => {
                        let err = client.scan_file(&missing_file).await.unwrap_err();
                        assert!(
                            matches!(err, ClamAvError::FileUnreadable { .. }),
                            "case {} expected FileUnreadable, got {err:?}",
                            case.id
                        );
                        "exception"
                    }
                    "files" => {
                        let contents = input["contents"].as_array().unwrap();
                        let mut all_ok = true;
                        let mut raised = false;
                        for item in contents {
                            let path = path_for(item.as_str().unwrap());
                            match client.scan_file(path).await {
                                Ok(res) if res.is_ok() => {}
                                Ok(res) if res.is_error() && client_exceptions => {
                                    raised = true;
                                    break;
                                }
                                Ok(_) => {
                                    all_ok = false;
                                }
                                Err(_) if client_exceptions => {
                                    raised = true;
                                    break;
                                }
                                Err(_) => {
                                    all_ok = false;
                                }
                            }
                        }
                        if raised {
                            "exception"
                        } else if all_ok {
                            "pass"
                        } else {
                            "fail"
                        }
                    }
                    "file" | "uploaded_file" | "php_files_array" => {
                        let path = path_for(input["content"].as_str().unwrap());
                        match client.scan_file(path).await {
                            Ok(res) if res.is_ok() => "pass",
                            Ok(res) if res.is_error() && client_exceptions => "exception",
                            Ok(_) => "fail",
                            Err(_) if client_exceptions => "exception",
                            Err(_) => "fail",
                        }
                    }
                    other => panic!("unknown input type {other} in case {}", case.id),
                };

                assert_eq!(
                    Some(actual_outcome),
                    case.outcome.as_deref(),
                    "mismatch for fixture case {}",
                    case.id
                );
            }
            other => panic!("unexpected fixture kind {other} in case {}", case.id),
        }
    }
}
