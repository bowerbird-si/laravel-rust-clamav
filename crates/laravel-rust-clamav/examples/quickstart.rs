//! Quick start: validates an uploaded file with ClamAV in a Laravel for Rust route.
//!
//! Run with `cargo run --example quickstart` (compiles in CI).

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
