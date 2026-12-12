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

### 1. Finite connect timeout (`config.socket_connect_timeout`)

- **PHP:** `socket_connect_timeout` defaults to `null` (no explicit connect limit).
- **Rust:** `socket_connect_timeout` defaults to **5 seconds** so an unreachable or firewalled daemon cannot hold request workers open indefinitely.
- **What to do instead:** Increase `CLAMAV_SOCKET_CONNECT_TIMEOUT` (up to 3600 seconds) if your daemon sits across a slower network link.

### 2. Only `UploadedFile` values in validation (`rule.input_sources`)

- **PHP:** `ClamAv::getFilePath()` accepts an `UploadedFile`, a `$_FILES`-style array with `tmp_name`, or a plain string filesystem path.
- **Rust:** The `ClamAv` validation rule accepts only `InputValue::File(UploadedFile)` or an array of `UploadedFile` values. Plain string fields fail validation without touching the filesystem.
- **What to do instead:** For HTTP uploads, declare the field as `UploadedFile` or `Vec<UploadedFile>`. To scan a trusted server-side file path in a job or command, call `ClamAvClient::scan_file(path)` directly.

## Migration traps

- **Wire framing default:** `laravel-rust-clamav` defaults to ClamAV's recommended `z` (NUL-terminated) framing, which every modern `clamd` supports. If an older proxy or custom stub expects `n` (newline-terminated) framing, set `CLAMAV_FRAMING=n`.
- **StreamMaxLength:** `CLAMAV_STREAM_MAX_LENGTH` defaults to 25 MiB. If your application accepts larger uploads and you raised `StreamMaxLength` in `clamd.conf`, raise `CLAMAV_STREAM_MAX_LENGTH` to match.
