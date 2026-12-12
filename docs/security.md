# Security

Understand what `laravel-rust-clamav` guarantees, which trust boundaries it enforces, and what your application and `clamd` deployment must still protect.

## Trust boundaries

- **Untrusted:** uploaded file contents, file sizes, client filenames, HTTP request fields, and raw bytes received on the `clamd` socket.
- **Trusted:** `ClamAvConfig` values loaded from the server environment and a properly isolated `clamd` daemon.

See the full [threat model](../design/threat-model.md) for the threat table and mitigations.

## What this package enforces

- **Fail closed by default:** unreachable daemons, connect/write/read timeouts, daemon `ERROR` replies, truncated connections, and malformed replies reject the upload. Passing on operational errors requires explicitly setting `pass_on_error = true` (or `CLAMAV_PASS_ON_ERROR=true`), and a `FOUND` result always fails validation even when `pass_on_error` is enabled.
- **No string-path file reads during validation:** the `ClamAv` validation rule accepts only `UploadedFile` (or a list of `UploadedFile`) values from multipart uploads. String fields and other non-file values fail validation without opening any path on disk.
- **Bounded memory streaming:** uploads are streamed from disk via `INSTREAM` using one reusable chunk buffer (`chunk_size`, default 64 KiB, bounded to 1 KiB..=1 MiB) and enforced against `stream_max_length` (default 25 MiB) both before opening the socket and incrementally per chunk.
- **Bounded, strict reply parsing:** replies are capped at `MAX_REPLY_BYTES` (4096 bytes), checked for valid UTF-8 and the expected wire terminator (`\0` or `\n`), and parsed with `#![forbid(unsafe_code)]` and zero `unwrap`/`expect` in library crates. Fuzz targets exercise reply and endpoint parsing.
- **No file contents in logs or errors:** file bytes are never logged or returned in error messages. Validation failures return only the configured message template (`:attribute contains virus.` by default).
- **Testing fake isolation:** `testing::fake()` refuses to install outside `APP_ENV=testing` and is scoped to a single `Application` instance.

## What your application must still do

- **Keep `clamd` off untrusted networks:** the `clamd` TCP protocol has no built-in TLS or authentication. Prefer a local Unix domain socket with restrictive filesystem permissions, or bind TCP strictly to loopback or a private network segment.
- **Disable TCP fallback if unused:** if you rely exclusively on a local Unix socket, set `CLAMAV_TCP_SOCKET=""` (or `tcp_socket = None`) so a missing Unix socket fails closed instead of trying `127.0.0.1:3310`.
- **Keep virus definitions current:** run `freshclam` regularly and monitor `clamd` health with `client.ping().await` and `client.version().await`.
- **Combine with standard upload controls:** enforce `max_kilobytes`, `mimes`, random storage names, and non-executable storage disks alongside antivirus scanning.

## Reporting a vulnerability

Report security issues privately through GitHub's private vulnerability reporting as described in [SECURITY.md](../SECURITY.md).
