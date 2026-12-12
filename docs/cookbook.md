# Cookbook

Task-oriented recipes for common upload scanning patterns in Laravel for Rust applications and standalone Rust services.

## Recipe 1: Validate a single upload with a custom error message

**Goal:** Accept a single uploaded PDF up to 10 MiB, screen it with ClamAV, and return a domain-specific validation message when a signature matches or the scanner rejects it.

**Setup:** Register `ClamAvServiceProvider` on your `Application` and set `CLAMAV_STREAM_MAX_LENGTH=10485760` (10 MiB) to match your validation size limit.

```rust
use laravel::http::UploadedFile;
use laravel::validation::Valid;
use laravel_rust_clamav::ClamAv;

#[laravel::input]
#[validate(anyone)]
pub struct UploadInvoice {
    #[validate(
        required,
        max_kilobytes(10_240),
        ClamAv::new().with_message("The :attribute file did not pass antivirus screening.")
    )]
    pub invoice: UploadedFile,
}

pub async fn store_invoice(Valid(form): Valid<UploadInvoice>) -> String {
    format!("Queued clean invoice {}", form.invoice.client_name())
}
```

**How it works and pitfalls:** Put `max_kilobytes` before `ClamAv::new()` so oversized files fail immediately before opening a socket to `clamd`. Keep `CLAMAV_STREAM_MAX_LENGTH` and `clamd.conf`'s `StreamMaxLength` at least as large as `max_kilobytes`.

## Recipe 2: Validate a batch of uploaded files

**Goal:** Screen an array of uploaded attachments in one request so the request succeeds only if every file is clean.

**Setup:** Attach multiple files under `attachments[]` in a multipart form and apply `ClamAv::new()` to `Vec<UploadedFile>`.

```rust
use laravel::http::UploadedFile;
use laravel::validation::Valid;
use laravel_rust_clamav::ClamAv;

#[laravel::input]
#[validate(anyone)]
pub struct UploadAttachments {
    #[validate(required, ClamAv::new())]
    pub attachments: Vec<UploadedFile>,
}

pub async fn store_attachments(Valid(form): Valid<UploadAttachments>) -> String {
    format!("Accepted {} clean files", form.attachments.len())
}
```

**How it works and pitfalls:** The rule scans every `UploadedFile` in the array sequentially so a fatal error on a later file is not masked by an earlier rejection. An empty array passes `ClamAv` on its own, so combine it with `required` or `min_items(1)` if at least one file must be uploaded.

## Recipe 3: Scan files and check daemon health outside HTTP validation

**Goal:** Run a background scan on a trusted file path on disk or check `clamd` availability in a readiness probe using `ClamAvClient` (or the framework-free `ClamdClient`).

**Setup:** Resolve `ClamAvClient` from the container in a command, queue job, or health route, or construct `ClamdClient` directly with `ClientConfig`.

```rust
use std::path::Path;

use laravel_rust_clamav::{ClamAvClient, ClamAvError, ScanResult};

pub async fn health_check(client: &ClamAvClient) -> Result<String, ClamAvError> {
    client.ping().await?;
    client.version().await
}

pub async fn scan_staged_export(
    client: &ClamAvClient,
    path: &Path,
) -> Result<bool, ClamAvError> {
    match client.scan_file(path).await? {
        ScanResult::Ok { .. } => Ok(true),
        ScanResult::Found { .. } | ScanResult::Error { .. } => Ok(false),
        _ => Ok(false),
    }
}
```

**How it works and pitfalls:** `ClamAvClient::scan_file` streams the file in chunks without buffering it whole in memory and rejects directories and non-regular files with `ClamAvError::FileUnreadable`. Never pass untrusted user-supplied paths to `scan_file`.

## Recipe 4: Explicit fail-open policy for a non-critical upload

**Goal:** Allow a specific non-critical upload route to stay available if `clamd` is temporarily unreachable, while still rejecting confirmed detections (`FOUND`).

**Setup:** Leave `CLAMAV_PASS_ON_ERROR=false` globally so all other routes fail closed, and opt in per rule with `.pass_on_error(true)`.

```rust
use laravel::http::UploadedFile;
use laravel::validation::Valid;
use laravel_rust_clamav::ClamAv;

#[laravel::input]
#[validate(anyone)]
pub struct UploadDebugLog {
    #[validate(required, ClamAv::new().pass_on_error(true))]
    pub log_file: UploadedFile,
}

pub async fn store_debug_log(Valid(form): Valid<UploadDebugLog>) -> String {
    format!("Stored {}", form.log_file.client_name())
}
```

**How it works and pitfalls:** `pass_on_error(true)` only permits connection failures, timeouts, malformed replies, and daemon `ERROR` replies to pass (and logs a warning). A `FOUND` reply always fails validation. If `CLAMAV_CLIENT_EXCEPTIONS=true` is set globally, override `.client_exceptions(false)` alongside `.pass_on_error(true)`, because combining both returns an error.
