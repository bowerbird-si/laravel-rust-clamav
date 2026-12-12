# Configuration

Configure `laravel-rust-clamav` through `CLAMAV_*` environment variables or programmatically via `ClamAvConfig` during application startup.

## Environment variables

| Variable | Config field | Default | Meaning |
| --- | --- | --- | --- |
| `CLAMAV_PREFERRED_SOCKET` | `preferred_socket` | `unix_socket` | Preferred transport: `unix_socket` or `tcp_socket`. |
| `CLAMAV_UNIX_SOCKET` | `unix_socket` | `/var/run/clamav/clamd.ctl` | Path to the local `clamd` Unix domain socket. |
| `CLAMAV_TCP_SOCKET` | `tcp_socket` | `tcp://127.0.0.1:3310` | TCP endpoint (`tcp://host:port`, `host:port`, or `tcp://[::1]:3310`). Set to `""` (or `None` in Rust) to disable TCP fallback. |
| `CLAMAV_SOCKET_CONNECT_TIMEOUT` | `socket_connect_timeout` | `5` (seconds) | Maximum time to establish a connection to `clamd`. |
| `CLAMAV_SOCKET_READ_TIMEOUT` | `socket_read_timeout` | `30` (seconds) | Maximum time to write a chunk or read a complete daemon reply. |
| `CLAMAV_CLIENT_EXCEPTIONS` | `client_exceptions` | `false` | When `true`, connection, timeout, protocol, and daemon `ERROR` failures raise HTTP 500 (`RuleError::Failed`) instead of failing validation (HTTP 422). |
| `CLAMAV_PASS_ON_ERROR` | `pass_on_error` | `false` | When `true`, scan/transport/timeout/malformed errors allow the upload to pass validation. Detected viruses (`FOUND`) still fail validation. |
| `CLAMAV_SKIP_VALIDATION` | `skip_validation` | `false` | When truthy (`true`, `1`, `on`, `yes`), skips scanning and passes validation without connecting to `clamd`. |
| `CLAMAV_FRAMING` | `framing` | `z` (`Framing::Null`) | Command/reply framing: `z`/`null` (NUL-terminated, ClamAV default) or `n`/`newline` (newline-terminated). |
| `CLAMAV_CHUNK_SIZE` | `chunk_size` | `65536` (64 KiB) | Streaming chunk size in bytes (`1024..=1048576`). |
| `CLAMAV_STREAM_MAX_LENGTH` | `stream_max_length` | `26214400` (25 MiB) | Maximum upload size in bytes streamed to `clamd`. Adjust to match your `clamd.conf` `StreamMaxLength`. |
| `CLAMAV_VALIDATION_MESSAGE` | `message` | `:attribute contains virus.` | Default validation rejection message template. |

## Socket selection and Unix-to-TCP fallback

When `preferred_socket` is `PreferredSocket::UnixSocket`:

1. If `unix_socket` exists on disk, the client connects to the Unix domain socket.
2. If `unix_socket` does not exist on disk and `tcp_socket` is set, the client falls back to `tcp_socket`.
3. If `unix_socket` does not exist and `tcp_socket` is `None` (or `CLAMAV_TCP_SOCKET=""`), the connection fails with `ClamAvError::Connect`.

When `preferred_socket` is `PreferredSocket::TcpSocket`, the client connects directly to `tcp_socket` without checking `unix_socket`.

## Error handling policy

Three mutually clear modes control what happens when `clamd` cannot complete a scan (connection refused, timeout, malformed reply, or daemon `ERROR`):

1. **Fail closed (default):** `client_exceptions = false`, `pass_on_error = false`. The upload fails validation (HTTP 422) with the configured message.
2. **Raise application error:** `client_exceptions = true`, `pass_on_error = false`. The rule returns `RuleError::Failed` (HTTP 500) so your error handler logs and reports the outage.
3. **Explicit fail-open:** `client_exceptions = false`, `pass_on_error = true`. Operational errors allow the upload to pass while logging a warning. A `FOUND` detection still fails validation.

Setting both `client_exceptions = true` and `pass_on_error = true` is rejected at application boot with `ConfigError`.

## Programmatic configuration

Override any field in `Application::configure().with_config(...)`:

```rust
use std::time::Duration;

use laravel::Application;
use laravel_rust_clamav::{ClamAvConfig, ClamAvServiceProvider, PreferredSocket};

fn build_app() -> Application {
    Application::configure()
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
        .create()
}
```
