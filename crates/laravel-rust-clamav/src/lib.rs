//! Rust port of sunspikes/clamav-validator: ClamAV virus scan validation for uploads.
//!
//! Upstream: <https://github.com/sunspikes/clamav-validator>
//!
//! ```
//! assert_eq!(laravel_rust_clamav::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_clamav::version().is_empty());
/// ```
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
