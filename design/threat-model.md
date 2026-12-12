# Threat model

`laravel-rust-clamav` validates untrusted user file uploads by streaming them to a ClamAV daemon (`clamd`) over a Unix domain socket or TCP socket and interpreting the daemon's reply.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`ClamAvConfig`, socket endpoints, timeouts, `stream_max_length`, `pass_on_error`, `client_exceptions`, `skip_validation`) | Uploaded file bytes, file sizes, client filenames, and form fields submitted in HTTP requests |
| Local `clamd` process or daemon on an isolated private network | Bytes returned on the `clamd` socket (treated as untrusted protocol input by the parser so a misbehaving, truncated, or compromised peer cannot crash or exhaust memory) |

Adversaries:

- A remote uploader submitting malicious payloads (represented in tests only by the standard EICAR test string), oversized uploads, crafted filenames, or non-file form values (such as string paths) in place of an uploaded file.
- A stalled, unreachable, or misbehaving `clamd` socket sending oversized, truncated, non-UTF-8, or malformed replies, or never completing reads/writes.

## Assets

- Integrity of upload screening: an infected upload must never pass validation, and a failed/timed-out/malformed scan must not silently pass unless the operator explicitly opted into `pass_on_error`.
- Confidentiality of server files: untrusted HTTP fields must never cause the validator to open arbitrary local filesystem paths.
- Confidentiality of uploaded contents: file bytes must never be written to logs or error messages.
- Server memory and worker availability: scanning large uploads must stream in bounded chunks without buffering whole files, and socket operations must be bounded by finite timeouts.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Fail-open bypass when `clamd` is unreachable, crashes, times out, or sends garbage | Fail closed by default: connection failures, read/write timeouts, `ERROR` replies, and malformed/truncated replies fail validation (or return `RuleError::Failed` when `client_exceptions = true`). Passing on scan errors requires explicit `pass_on_error = true`, and a `FOUND` result always fails validation even when `pass_on_error = true`. | `crates/laravel-rust-clamav-core/src/protocol.rs`, `crates/laravel-rust-clamav/src/rule.rs` |
| Arbitrary local file read via string form fields | The `ClamAv` validation rule accepts only `InputValue::File(UploadedFile)` (or an `InputValue::Array` containing only `InputValue::File` items). String fields and other non-file values are rejected without opening any path. Direct filesystem scanning is available only via the explicit `ClamAvClient::scan_file` API. | `crates/laravel-rust-clamav/src/rule.rs` |
| Memory exhaustion from buffering large uploads | `ClamdClient::scan_reader` streams from disk using a single reusable chunk buffer (`chunk_size`, default 64 KiB, bounded to 1 KiB..=1 MiB) and enforces `stream_max_length` (default 25 MiB) both before opening the socket (for files) and incrementally while streaming. | `crates/laravel-rust-clamav-core/src/client.rs` |
| Memory exhaustion or parser crash from malformed daemon replies | Replies are read with a hard cap (`MAX_REPLY_BYTES = 4096`), validated for UTF-8 and expected terminator (`\0` or `\n`), checked against embedded NULs/newlines, and parsed strictly without `unwrap`/`expect` or `unsafe`. Fuzz targets exercise both reply parsing and endpoint parsing. | `crates/laravel-rust-clamav-core/src/protocol.rs`, `fuzz/` |
| Request worker exhaustion from hung daemon connections | Finite defaults for both `connect_timeout` (5 s) and `read_timeout` (30 s); every connect, command write, chunk write, and reply read runs inside a bounded deadline. | `crates/laravel-rust-clamav-core/src/config.rs`, `crates/laravel-rust-clamav-core/src/client.rs` |
| Sensitive upload data leaking into logs or error responses | File contents are never logged or included in errors. Validation rejection uses only the configured template (`:attribute contains virus.` by default) and never exposes daemon internals or file paths to end users. | `crates/laravel-rust-clamav-core/src/client.rs`, `crates/laravel-rust-clamav/src/rule.rs` |
| Conflicting error policy misconfiguration | `ClamAvConfig::validate` rejects enabling both `client_exceptions = true` and `pass_on_error = true` at application boot, and rejects zero timeouts, invalid endpoints, or out-of-range chunk/stream limits. | `crates/laravel-rust-clamav/src/config.rs`, `crates/laravel-rust-clamav-core/src/config.rs` |
| Unencrypted/unauthenticated TCP `clamd` exposure | `clamd` TCP sockets have no built-in TLS or authentication. Documentation instructs operators to prefer a local Unix socket or restrict TCP to loopback/private networks. | `docs/security.md` |

## Assumptions

- `clamd` itself is kept up to date with current virus definitions (`freshclam`) and configured with `StreamMaxLength` at least as large as `CLAMAV_STREAM_MAX_LENGTH`.
- Laravel for Rust's multipart body limits bound incoming upload sizes before temporary files are written to disk.
- Unix-to-TCP fallback (`preferred_socket = "unix_socket"` falling back to `tcp_socket` when the Unix socket file is absent) follows the upstream PHP package; operators who want to disable TCP fallback can set `tcp_socket` to `None` / empty.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and unit/integration tests, and the fuzz targets over their committed seed corpora.
