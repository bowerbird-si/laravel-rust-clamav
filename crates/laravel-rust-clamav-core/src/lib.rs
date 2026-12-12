//! Rust port of [`sunspikes/clamav-validator`](https://github.com/sunspikes/clamav-validator):
//! framework-free ClamAV (`clamd`) protocol client and scan result types. Community package, not
//! affiliated with Laravel.
//!
//! This crate speaks the ClamAV daemon (`clamd`) wire protocol directly over Unix domain sockets
//! and TCP sockets:
//!
//! - `INSTREAM` with 4-byte big-endian chunk lengths and a zero-length terminator, streaming from
//!   any [`tokio::io::AsyncRead`] or file path without buffering the whole payload in memory;
//! - `PING` (`PONG` liveness check);
//! - `VERSION` (daemon and signature database version string);
//! - both `z` (NUL-terminated, recommended by ClamAV) and `n` (newline-terminated) command
//!   framing.
//!
//! # Security defaults
//!
//! - Every network operation runs inside finite connect and read/write timeouts.
//! - Reply parsing reads at most [`MAX_REPLY_BYTES`] bytes and rejects truncated, oversized,
//!   non-UTF-8, or unrecognized replies as [`ClamAvError::Protocol`].
//! - File contents are never logged or included in error messages.
//! - Stream size is bounded by [`ClientConfig::stream_max_length`] (default 25 MiB, matching
//!   ClamAV's default `StreamMaxLength`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod client;
mod config;
mod error;
mod protocol;

#[cfg(any(test, feature = "test-util"))]
pub mod mock;

pub use client::ClamdClient;
pub use config::{
    ClientConfig, DEFAULT_CHUNK_SIZE, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT,
    DEFAULT_STREAM_MAX_LENGTH, DEFAULT_TCP_SOCKET, DEFAULT_UNIX_SOCKET, Endpoint, MAX_CHUNK_SIZE,
    MAX_TIMEOUT, MIN_CHUNK_SIZE, PreferredSocket, parse_tcp_endpoint,
};
pub use error::ClamAvError;
pub use protocol::{
    Framing, MAX_REPLY_BYTES, ScanResult, parse_ping_reply, parse_scan_reply, parse_scan_reply_stream,
    parse_version_reply,
};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_clamav_core::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
