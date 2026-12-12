//! Error types for the `clamd` client and protocol parser.

use std::io;
use std::time::Duration;

use thiserror::Error;

/// Errors returned by [`ClamdClient`](crate::ClamdClient) and configuration/protocol helpers.
///
/// Mirrors the failure categories of PHP's `Sunspikes\ClamavValidator\ClamavValidatorException`
/// (`forNonReadableFile`, `forScanResult`, `forClientException`) as typed Rust variants.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClamAvError {
    /// The client configuration or endpoint address is invalid.
    #[error("invalid ClamAV configuration: {message}")]
    InvalidConfig {
        /// Human-readable description of the configuration problem.
        message: String,
    },

    /// Connecting to the `clamd` socket failed.
    #[error("failed to connect to ClamAV daemon at {endpoint}: {source}")]
    Connect {
        /// Display form of the target socket endpoint.
        endpoint: String,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },

    /// A socket I/O operation failed after connecting.
    #[error("ClamAV socket I/O failed during {operation}: {source}")]
    Io {
        /// The phase that failed (for example `"write"` or `"read"`).
        operation: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },

    /// A connect, write, or read operation exceeded its configured timeout.
    #[error("ClamAV operation timed out during {operation} after {timeout:?}")]
    Timeout {
        /// The phase that timed out (`"connect"`, `"write"`, or `"read"`).
        operation: &'static str,
        /// Configured timeout that was exceeded.
        timeout: Duration,
    },

    /// The streamed payload exceeded the configured `stream_max_length` limit.
    #[error("upload exceeds ClamAV stream size limit of {limit} bytes")]
    StreamLimitExceeded {
        /// Configured maximum stream length in bytes.
        limit: u64,
    },

    /// The daemon sent an empty, truncated, oversized, non-UTF-8, or unrecognized reply.
    #[error("malformed ClamAV daemon reply: {message}")]
    Protocol {
        /// Reason the reply could not be parsed.
        message: String,
    },

    /// The daemon returned an error status for a non-scan command (for example `COMMAND UNAVAILABLE`).
    #[error("ClamAV daemon returned error: {message}")]
    DaemonError {
        /// Error text reported by `clamd`.
        message: String,
    },

    /// The local file to be scanned could not be opened or read.
    ///
    /// PHP equivalent: `ClamavValidatorException::forNonReadableFile`.
    #[error("file is not readable: {source}")]
    FileUnreadable {
        /// Underlying filesystem I/O error.
        #[source]
        source: io::Error,
    },
}

impl ClamAvError {
    /// Returns `true` when this error represents a timeout.
    #[must_use]
    pub const fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout { .. })
    }

    /// Returns `true` when this error indicates the local file could not be read.
    #[must_use]
    pub const fn is_file_unreadable(&self) -> bool {
        matches!(self, Self::FileUnreadable { .. })
    }

    /// Returns a static, non-sensitive category identifier suitable for structured logging.
    #[must_use]
    pub const fn category(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "invalid_config",
            Self::Connect { .. } => "connect",
            Self::Io { .. } => "io",
            Self::Timeout { .. } => "timeout",
            Self::StreamLimitExceeded { .. } => "stream_limit_exceeded",
            Self::Protocol { .. } => "protocol",
            Self::DaemonError { .. } => "daemon_error",
            Self::FileUnreadable { .. } => "file_unreadable",
        }
    }
}
