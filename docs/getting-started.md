# Getting started

Install `laravel-rust-clamav`, register `ClamAvServiceProvider`, and validate your first uploaded file against a running ClamAV daemon (`clamd`).

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- A Laravel for Rust 0.3 application
- A reachable `clamd` daemon listening on a Unix domain socket (default `/var/run/clamav/clamd.ctl`) or TCP socket (default `tcp://127.0.0.1:3310`)

## Install

Add the crate to your `Cargo.toml`:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-clamav laravel-rust-clamav
```

If you only need the framework-free `clamd` client without Laravel for Rust, add `laravel-rust-clamav-core` instead:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-clamav laravel-rust-clamav-core
```

## Register the service provider

Add `ClamAvServiceProvider` when configuring your `Application`. The provider loads the `CLAMAV_*` environment variables into `ClamAvConfig`, validates them at boot, and registers `ClamAvClient` as a singleton.

```rust
use std::process::ExitCode;

use laravel::http::UploadedFile;
use laravel::prelude::*;
use laravel::validation::Valid;
use laravel_rust_clamav::{ClamAv, ClamAvServiceProvider};

#[laravel::input]
#[validate(anyone)]
struct UploadDocument {
    #[validate(required, ClamAv::new())]
    document: UploadedFile,
}

async fn store(Valid(form): Valid<UploadDocument>) -> String {
    format!("Accepted clean upload: {}", form.document.client_name())
}

fn routes(route: &mut Router) {
    route.post("/documents", store);
}

fn main() -> ExitCode {
    Application::configure()
        .with_providers(|providers| {
            providers.add(ClamAvServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.web(routes);
        })
        .run()
}
```

When a client posts a multipart form with a `document` file:

- `clamd` returns `stream: OK` -> validation passes and `store` runs.
- `clamd` returns `stream: <signature> FOUND` -> validation fails with HTTP 422 and `document contains virus.`.
- `clamd` is unreachable, times out, returns `ERROR`, or sends a malformed reply -> validation fails closed with HTTP 422 by default.

## Next steps

- Configure sockets, timeouts, and error handling in [Configuration](configuration.md).
- Write tests without running `clamd` in [Testing](testing.md).
- See multi-file uploads and direct scanning in the [Cookbook](cookbook.md).
