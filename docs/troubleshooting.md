# Troubleshooting

Diagnose and fix common failures when connecting `laravel-rust-clamav` to `clamd`, validating uploads, or running tests.

## Uploads fail validation with `:attribute contains virus.` on clean files

- **Symptom:** Clean uploads return HTTP 422 with `<field> contains virus.`.
- **Cause:** `laravel-rust-clamav` fails closed by default. If `clamd` is not running, the Unix socket path has wrong permissions, the upload exceeds `CLAMAV_STREAM_MAX_LENGTH`, or `clamd` returned an `ERROR`, validation rejects the upload.
- **Fix:** Check application logs for `clamav:` warnings, verify `clamd` responds to `client.ping().await`, or temporarily enable `CLAMAV_CLIENT_EXCEPTIONS=true` in a staging environment to surface the underlying `ClamAvError`.

## `ClamAvError::Connect` even though `clamd` is running

- **Symptom:** Connecting fails with `Connection refused` or `Permission denied`.
- **Cause:** When `CLAMAV_PREFERRED_SOCKET=unix_socket` (default), if `/var/run/clamav/clamd.ctl` exists on disk, the client connects to it directly and does **not** fall back to TCP on permission errors. If the file does not exist, it falls back to `CLAMAV_TCP_SOCKET` (`tcp://127.0.0.1:3310`).
- **Fix:** Ensure the application user can read/write the Unix socket (`LocalSocketGroup` / `LocalSocketMode` in `clamd.conf`), or set `CLAMAV_PREFERRED_SOCKET=tcp_socket` and `CLAMAV_TCP_SOCKET=tcp://<host>:3310`.

## `ClamAvError::StreamLimitExceeded` or `INSTREAM size limit exceeded.`

- **Symptom:** Large clean uploads fail with `upload exceeds ClamAV stream size limit` or daemon `ERROR: INSTREAM size limit exceeded.`.
- **Cause:** The upload is larger than `CLAMAV_STREAM_MAX_LENGTH` (default 25 MiB) or `StreamMaxLength` in `clamd.conf`.
- **Fix:** Raise both `StreamMaxLength` in `clamd.conf` and `CLAMAV_STREAM_MAX_LENGTH` to at least your form's `max_kilobytes` limit, and place `max_kilobytes(...)` ahead of `ClamAv::new()` in `#[validate(...)]`.

## `ClamAvError::Timeout`

- **Symptom:** Large or busy-period scans fail with `ClamAV operation timed out during connect|write|read`.
- **Cause:** `CLAMAV_SOCKET_CONNECT_TIMEOUT` (default 5s) or `CLAMAV_SOCKET_READ_TIMEOUT` (default 30s) elapsed before `clamd` completed the scan.
- **Fix:** Increase `CLAMAV_SOCKET_READ_TIMEOUT` for large files, check `clamd` worker capacity (`MaxThreads`, `MaxQueue`), and verify `clamd` is not blocked on signature reload.

## `ClamAvError::Protocol`

- **Symptom:** Scans fail with `malformed ClamAV daemon reply`.
- **Cause:** The peer closed the connection before sending a terminator, sent a reply longer than `MAX_REPLY_BYTES` (4096 bytes), used a mismatched framing terminator (`\n` vs `\0`), or another service is listening on the configured port.
- **Fix:** Confirm the endpoint is `clamd`, and verify `CLAMAV_FRAMING` matches any proxy between the app and `clamd`.

## Application fails to boot with `ConfigError`

- **Symptom:** Startup aborts with `invalid ClamAV configuration`.
- **Cause:** Both `CLAMAV_CLIENT_EXCEPTIONS=true` and `CLAMAV_PASS_ON_ERROR=true` were enabled together, a timeout was set to `0`, `CLAMAV_PREFERRED_SOCKET` or `CLAMAV_FRAMING` had an invalid value, or `CLAMAV_TCP_SOCKET` was malformed (for example using `http://` or port `0`).
- **Fix:** Choose at most one of `client_exceptions` or `pass_on_error`, use positive timeouts (1–3600s), and check the endpoint URI format (`tcp://host:port`).

## `testing::fake()` returns HTTP 500

- **Symptom:** Calling `testing::fake().await` fails with `the ClamAV fake can only be installed in the testing environment`.
- **Cause:** `APP_ENV` is not set to `testing`.
- **Fix:** Configure `.with_env("APP_ENV", "testing")` in your test application factory.
