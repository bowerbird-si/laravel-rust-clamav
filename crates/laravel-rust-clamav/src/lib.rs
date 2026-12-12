//! Rust port of [`sunspikes/clamav-validator`](https://github.com/sunspikes/clamav-validator) for
//! [Laravel for Rust](https://github.com/laravel/rust-framework): ClamAV virus scan validation
//! for uploaded files, configuration, service provider, and a testing fake. Community package, not
//! affiliated with Laravel.
//!
//! # Quick start
//!
//! Register [`ClamAvServiceProvider`] on your application and apply [`ClamAv`] to any
//! [`laravel::http::UploadedFile`] (or `Vec<UploadedFile>`) field:
//!
//! ```
//! use laravel::Application;
//! use laravel::http::UploadedFile;
//! use laravel_rust_clamav::{ClamAv, ClamAvServiceProvider};
//!
//! #[laravel::input]
//! #[validate(anyone)]
//! struct UploadDocument {
//!     #[validate(required, ClamAv::new())]
//!     document: UploadedFile,
//! }
//!
//! let _builder = Application::configure().with_providers(|providers| {
//!     providers.add(ClamAvServiceProvider::new());
//! });
//! ```
//!
//! # Fail-closed defaults
//!
//! Unreachable daemons, timeouts, daemon `ERROR` replies, and malformed replies fail validation by
//! default. Set `CLAMAV_CLIENT_EXCEPTIONS=true` to propagate scan/client failures as application
//! errors (`500`), or explicitly set `CLAMAV_PASS_ON_ERROR=true` if your application must allow
//! uploads when the daemon is unavailable. Detected viruses (`FOUND`) always fail validation.
//!
//! # Testing
//!
//! Use [`testing::fake`] in tests (`APP_ENV=testing`) to simulate clean, infected, error, and
//! timeout replies without running a ClamAV daemon.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod testing;

mod client;
mod config;
mod provider;
mod rule;

pub use client::ClamAvClient;
pub use config::{ClamAvConfig, ConfigError, DEFAULT_VALIDATION_MESSAGE, parse_bool_flag};
pub use provider::ClamAvServiceProvider;
pub use rule::ClamAv;

pub use laravel_rust_clamav_core::{
    ClamAvError, ClamdClient, ClientConfig, DEFAULT_CHUNK_SIZE, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_READ_TIMEOUT, DEFAULT_STREAM_MAX_LENGTH, DEFAULT_TCP_SOCKET, DEFAULT_UNIX_SOCKET, Endpoint,
    Framing, MAX_CHUNK_SIZE, MAX_REPLY_BYTES, MAX_TIMEOUT, MIN_CHUNK_SIZE, PreferredSocket, ScanResult,
};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_clamav::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
