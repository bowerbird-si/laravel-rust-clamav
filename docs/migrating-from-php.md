# Migrating from PHP

Map `sunspikes/clamav-validator` v4.0.0 configuration, validation rules, exceptions, and translations to `laravel-rust-clamav`.

## Concept mapping

| PHP (`sunspikes/clamav-validator` v4.0.0) | Rust (`laravel-rust-clamav`) |
| --- | --- |
| `Sunspikes\ClamavValidator\ClamavValidatorServiceProvider` | `laravel_rust_clamav::ClamAvServiceProvider` |
| `'file' => 'clamav'` | `#[validate(ClamAv::new())]` on `UploadedFile` or `Vec<UploadedFile>` |
| `config('clamav.preferred_socket')` / `CLAMAV_PREFERRED_SOCKET` | `ClamAvConfig::preferred_socket` (`PreferredSocket::UnixSocket` / `TcpSocket`) |
| `config('clamav.unix_socket')` / `CLAMAV_UNIX_SOCKET` | `ClamAvConfig::unix_socket` |
| `config('clamav.tcp_socket')` / `CLAMAV_TCP_SOCKET` | `ClamAvConfig::tcp_socket` (`Option<String>`) |
| `config('clamav.socket_connect_timeout')` / `CLAMAV_SOCKET_CONNECT_TIMEOUT` | `ClamAvConfig::socket_connect_timeout` (defaults to 5s; see below) |
| `config('clamav.socket_read_timeout')` / `CLAMAV_SOCKET_READ_TIMEOUT` | `ClamAvConfig::socket_read_timeout` (defaults to 30s) |
| `config('clamav.client_exceptions')` / `CLAMAV_CLIENT_EXCEPTIONS` | `ClamAvConfig::client_exceptions` |
| `config('clamav.skip_validation')` / `CLAMAV_SKIP_VALIDATION` | `ClamAvConfig::skip_validation` (supports `"1"`, `"true"`, `"on"`, `"yes"`) |
| `clamav-validator::validation.clamav` (`:attribute contains virus.`) | `ClamAvConfig::message` / `ClamAv::with_message(...)` / `ClamAv::message(...)` |
| `ClamavValidatorException::forNonReadableFile` | `ClamAvError::FileUnreadable` (returns HTTP 500 `RuleError::Failed` in validation) |
| `ClamavValidatorException::forScanResult` | `ScanResult::Error` -> HTTP 500 when `client_exceptions = true` |
| `ClamavValidatorException::forClientException` | `ClamAvError::{Connect, Io, Timeout, Protocol, StreamLimitExceeded}` -> HTTP 500 when `client_exceptions = true` |
| `Xenolope\Quahog\Client` (`ping`, `version`, `scanResourceStream`) | `ClamdClient` / `ClamAvClient` (`ping`, `version`, `scan_reader`, `scan_file`, `scan_uploaded_file`) |

## Before and after

PHP:

```php
$validated = $request->validate([
    'file' => ['required', 'file', 'clamav'],
]);
```

Rust:

```rust
use laravel::http::UploadedFile;
use laravel::validation::Valid;
use laravel_rust_clamav::ClamAv;

#[laravel::input]
#[validate(anyone)]
struct UploadForm {
    #[validate(required, ClamAv::new())]
    file: UploadedFile,
}

async fn upload(Valid(form): Valid<UploadForm>) -> String {
    form.file.client_name().to_owned()
}
```

## Deliberate differences from PHP

### 1. Connect timeout default (`config.socket_connect_timeout`)

Defaults to a 5-second connect timeout; configurable via `CLAMAV_SOCKET_CONNECT_TIMEOUT`. Increase `CLAMAV_SOCKET_CONNECT_TIMEOUT` (up to 3600 seconds) if your daemon sits across a slower network link.

### 2. Uploaded files in validation (`rule.input_sources`)

The `ClamAv` rule accepts only `UploadedFile` values (or a list of them); to scan a file on disk, call `ClamAvClient::scan_file`.

### 3. Configuration and rule registration (`provider.publish_assets`, `provider.string_rule_registration`)

Configuration and validation messages come from `CLAMAV_*` environment variables and `ClamAvConfig` rather than published PHP config and language files. Attach `ClamAv::new()` directly to `#[validate(...)]` fields instead of registering a global string rule name.

## Migration traps

- **Wire framing default:** `laravel-rust-clamav` defaults to ClamAV's recommended `z` (NUL-terminated) framing, which every modern `clamd` supports. If an older proxy or custom stub expects `n` (newline-terminated) framing, set `CLAMAV_FRAMING=n`.
- **StreamMaxLength:** `CLAMAV_STREAM_MAX_LENGTH` defaults to 25 MiB. If your application accepts larger uploads and you raised `StreamMaxLength` in `clamd.conf`, raise `CLAMAV_STREAM_MAX_LENGTH` to match.
