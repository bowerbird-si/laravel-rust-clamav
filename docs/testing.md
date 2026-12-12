# Testing

Use `testing::fake()` to test upload validation and direct scans in `APP_ENV=testing` without running a ClamAV daemon.

## Installing the fake

Call `laravel_rust_clamav::testing::fake().await?` inside your test application's scope. A fresh fake answers every scan as clean (`stream: OK`) and records scan metadata (filename and byte size, never file contents).

```rust
use laravel::Application;
use laravel::http::client::Attachment;
use laravel::testing::MakesHttpRequests;
use laravel_rust_clamav::testing;

async fn test_upload_flow(app: Application) -> laravel::Result<()> {
    app.boot().await?;
    let fake = app.scope(|| async { testing::fake().await }).await?;

    // Clean scan (default)
    app.post("/documents")
        .attach("document", Attachment::from_data(b"report".to_vec(), "report.txt"))
        .await
        .assert_ok();
    fake.assert_scanned_times(1);

    // Infected scan
    fake.infected_eicar();
    app.post("/documents")
        .header("accept", "application/json")
        .attach("document", Attachment::from_data(b"payload".to_vec(), "sample.txt"))
        .await
        .assert_unprocessable();

    Ok(())
}
```

## Available fake modes

| Method | Simulated reply or error |
| --- | --- |
| `fake.clean()` | `ScanResult::Ok { target: "stream" }` |
| `fake.infected("Win.Test.Sig")` | `ScanResult::Found { target: "stream", signature: "Win.Test.Sig" }` |
| `fake.infected_eicar()` | `ScanResult::Found { target: "stream", signature: "Eicar-Signature" }` |
| `fake.daemon_error("INSTREAM size limit exceeded.")` | `ScanResult::Error { target: "stream", message }` |
| `fake.timeout()` | `Err(ClamAvError::Timeout { .. })` |
| `fake.unreachable()` | `Err(ClamAvError::Connect { .. })` |
| `fake.malformed_reply()` | `Err(ClamAvError::Protocol { .. })` |
| `fake.file_unreadable()` | `Err(ClamAvError::FileUnreadable { .. })` |
| `fake.sequence([FakeOutcome::Clean, FakeOutcome::Infected(...)])` | Returns queued outcomes in order, then falls back to the default mode |

## Assertions and cleanup

- `fake.scanned()` returns `Vec<ScannedFile>` with each scanned upload's client filename and byte size.
- `fake.assert_scanned_times(n)` panics if the count does not match.
- `fake.assert_nothing_scanned()` asserts zero scans (useful when testing `skip_validation = true`).
- `testing::restore().await?` removes the fake so the application client talks to `clamd` again.

## Testing environment guard

`testing::fake()` refuses to install unless `APP_ENV=testing`, returning an HTTP 500 error. Each `Application` owns its own `ClamAvClient` instance, so fakes never leak between parallel tests.

## Testing against the mock `clamd` server

If you want to exercise real TCP or Unix sockets, enable the `test-util` feature on `laravel-rust-clamav-core` in `[dev-dependencies]` and start `MockClamd::start_tcp` or `MockClamd::start_unix`. The mock server detects only the standard EICAR test string (`laravel_rust_clamav_core::mock::eicar_test_string()`). Never place real malware in tests.
