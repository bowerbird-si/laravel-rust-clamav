# Threat model

`laravel-rust-clamav` validates untrusted user file uploads by streaming them to a ClamAV daemon (`clamd`) over a Unix domain socket or TCP socket and interpreting the daemon's reply.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`ClamAvConfig`, socket endpoints, timeouts, `stream_max_length`, `pass_on_error`, `client_exceptions`, `skip_validation`) | Uploaded file bytes, file sizes, client filenames, and form fields submitted in HTTP requests |
| Local `clamd` process or daemon on an isolated private network | Bytes returned on the `clamd` socket (treated as untrusted protocol input by the parser so a misbehaving, truncated, or compromised peer cannot crash or exhaust memory) |

Adversaries:

- A remote uploader submitting malicious payloads (represented in tests only by the standard EICAR test string), oversized uploads, crafted filenames, or non-file form values in place of an uploaded file.
- A stalled, unreachable, or misbehaving `clamd` socket sending oversized, truncated, concatenated, non-UTF-8, or malformed replies, closing early with `OK`, or never completing reads/writes.

## Assets

- Integrity of upload screening: an infected upload must never pass validation, an incomplete upload must never pass as clean, and a failed/timed-out/malformed scan must not silently pass unless the operator explicitly opted into `pass_on_error`.
- Confidentiality of server files: HTTP validation accepts only framework `UploadedFile` values; direct file scanning validates opened descriptors without blocking on FIFOs.
- Confidentiality of uploaded contents and daemon internals: file bytes, socket paths, OS errors, and raw daemon text must never be written to logs or HTTP error responses.
- Server memory and worker availability: scanning large uploads must stream in bounded chunks without buffering whole files, and every scan must complete within a single overall deadline.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Fail-open bypass when `clamd` is unreachable, crashes, times out, closes early, or sends malformed/trailing records | Fail closed by default: connection failures, read/write/source-read timeouts, `ERROR` replies, and malformed/truncated replies fail validation (or return a generic HTTP 500 when `client_exceptions = true`). Early-close write recovery preserves `FOUND` or `ERROR` but rejects early `OK` as `ClamAvError::Protocol`. Reply reading continues through EOF under the deadline and byte cap, requiring exactly one valid clean record for `OK` and preserving any `FOUND` record even if preceded by `OK` so `pass_on_error` cannot turn a detection into a pass. | `crates/laravel-rust-clamav-core/src/protocol.rs`, `crates/laravel-rust-clamav-core/src/client.rs`, `crates/laravel-rust-clamav/src/rule.rs` |
| Non-file form values in HTTP validation | The `ClamAv` validation rule accepts only `InputValue::File(UploadedFile)` (or an `InputValue::Array` containing only `InputValue::File` items). Non-file values fail validation without opening any path on disk. Direct path scanning is exposed separately via `ClamAvClient::scan_file`. | `crates/laravel-rust-clamav/src/rule.rs` |
| Blocking worker threads on FIFOs or symlinks during file open | On Unix, `scan_file` opens paths with `O_NONBLOCK` and validates the opened descriptor (`fstat`) with `metadata.is_file()` before reading, rejecting FIFOs, directories, sockets, and device nodes without blocking. `scan_uploaded_file` additionally sets `O_NOFOLLOW` on framework-managed temporary upload paths. | `crates/laravel-rust-clamav-core/src/client.rs` |
| Memory exhaustion from buffering large uploads | `ClamdClient::scan_reader` streams from disk using a single reusable chunk buffer (`chunk_size`, default 64 KiB, bounded to 1 KiB..=1 MiB) and enforces `stream_max_length` (default 25 MiB) both before opening the socket (for files) and incrementally with checked addition while streaming. | `crates/laravel-rust-clamav-core/src/client.rs` |
| Memory exhaustion or parser crash from malformed daemon replies | Replies are read through EOF with a hard cap (`MAX_REPLY_BYTES = 4096`), validated for UTF-8 and expected terminator (`\0` or `\n`), checked against embedded delimiters and trailing records, and parsed strictly without `unwrap`/`expect` or `unsafe`. Fuzz targets exercise both reply parsing and endpoint parsing and assert clean-verdict invariants. | `crates/laravel-rust-clamav-core/src/protocol.rs`, `fuzz/` |
| Request worker exhaustion from hung daemon connections or slow source reads | Finite defaults for `connect_timeout` (5 s) and `read_timeout` (30 s); one absolute overall scan deadline covers connect, source reads, command write, all chunk writes, flush, and reading the complete reply through EOF. | `crates/laravel-rust-clamav-core/src/config.rs`, `crates/laravel-rust-clamav-core/src/client.rs` |
| Sensitive upload data or scanner internals leaking into logs or HTTP responses | File contents are never logged or included in errors. Validation rejection uses only the configured template (`:attribute contains virus.` by default). `client_exceptions = true` and `FileUnreadable` return fixed public HTTP 500 messages (`"ClamAV virus scan failed."`, `"Uploaded file could not be read for virus scanning."`). Logs record only field names and static error/verdict categories, never raw peer strings or filesystem/socket paths. | `crates/laravel-rust-clamav-core/src/error.rs`, `crates/laravel-rust-clamav/src/rule.rs` |
| Conflicting error policy or stale test fake handle | `ClamAvConfig::validate` rejects enabling both `client_exceptions = true` and `pass_on_error = true` at boot. `testing::fake()` refuses outside `APP_ENV=testing` and stamps each installation with a monotonic generation so stale handles cannot resurrect or mutate a restored/replaced fake. | `crates/laravel-rust-clamav/src/config.rs`, `crates/laravel-rust-clamav/src/testing.rs` |
| Unencrypted/unauthenticated TCP `clamd` exposure | `clamd` TCP sockets have no built-in TLS or authentication. Documentation instructs operators to prefer a local Unix socket or restrict TCP to loopback/private networks. | `docs/security.md` |

## Assumptions

- `clamd` itself is kept up to date with current virus definitions (`freshclam`) and configured with `StreamMaxLength` at least as large as `CLAMAV_STREAM_MAX_LENGTH`.
- Laravel for Rust's multipart body limits bound incoming upload sizes before temporary files are written to disk.
- Unix-to-TCP fallback (`preferred_socket = "unix_socket"` falling back to `tcp_socket` when the Unix socket file is absent) follows the upstream PHP package; operators who want to disable TCP fallback can set `tcp_socket` to `None` / empty.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and security tests, and the fuzz targets over their seed corpora.
