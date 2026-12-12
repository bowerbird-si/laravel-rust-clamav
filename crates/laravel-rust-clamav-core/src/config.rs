//! Client configuration, socket selection, and endpoint parsing.

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use crate::{ClamAvError, Framing};

/// Default Unix socket path, matching PHP's `config('clamav.unix_socket')`.
pub const DEFAULT_UNIX_SOCKET: &str = "/var/run/clamav/clamd.ctl";

/// Default TCP socket URI, matching PHP's `config('clamav.tcp_socket')`.
pub const DEFAULT_TCP_SOCKET: &str = "tcp://127.0.0.1:3310";

/// Default connect timeout (5 seconds).
///
/// Unlike PHP's default `null` (no explicit connect timeout), this crate defaults to a finite
/// timeout so an unreachable daemon cannot stall request workers indefinitely.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default read/write timeout (30 seconds), matching PHP's `config('clamav.socket_read_timeout')`.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default `INSTREAM` chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Minimum permitted `INSTREAM` chunk size (1 KiB).
pub const MIN_CHUNK_SIZE: usize = 1024;

/// Maximum permitted `INSTREAM` chunk size (1 MiB).
pub const MAX_CHUNK_SIZE: usize = 1024 * 1024;

/// Default maximum stream length (25 MiB), matching ClamAV's default `StreamMaxLength`.
pub const DEFAULT_STREAM_MAX_LENGTH: u64 = 25 * 1024 * 1024;

/// Maximum permitted timeout duration (1 hour).
pub const MAX_TIMEOUT: Duration = Duration::from_secs(3600);

/// Which socket transport to prefer when connecting to `clamd`.
///
/// PHP equivalent: `config('clamav.preferred_socket')` (`unix_socket` or `tcp_socket`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PreferredSocket {
    /// Prefer the configured Unix domain socket, falling back to `tcp_socket` if the Unix socket
    /// file does not exist and a TCP socket is configured.
    #[default]
    UnixSocket,
    /// Connect directly to the configured TCP socket.
    TcpSocket,
}

impl PreferredSocket {
    /// Returns the configuration string name used by PHP (`"unix_socket"` or `"tcp_socket"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnixSocket => "unix_socket",
            Self::TcpSocket => "tcp_socket",
        }
    }
}

impl fmt::Display for PreferredSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PreferredSocket {
    type Err = ClamAvError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "unix_socket" | "unix" => Ok(Self::UnixSocket),
            "tcp_socket" | "tcp" => Ok(Self::TcpSocket),
            other => Err(ClamAvError::InvalidConfig {
                message: format!(
                    "unsupported preferred_socket '{other}': expected 'unix_socket' or 'tcp_socket'"
                ),
            }),
        }
    }
}

/// A resolved `clamd` socket endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Endpoint {
    /// A local Unix domain socket path.
    Unix(PathBuf),
    /// A TCP host and port.
    Tcp {
        /// Hostname or IP address (IPv6 without surrounding brackets).
        host: String,
        /// TCP port (non-zero).
        port: u16,
    },
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "unix://{}", path.display()),
            Self::Tcp { host, port } => {
                if host.contains(':') {
                    write!(f, "tcp://[{host}]:{port}")
                } else {
                    write!(f, "tcp://{host}:{port}")
                }
            }
        }
    }
}

/// Parses a `clamd` TCP endpoint such as `"tcp://127.0.0.1:3310"`, `"127.0.0.1:3310"`, or
/// `"tcp://[::1]:3310"`.
///
/// Rejects unsupported schemes, userinfo, paths, queries, fragments, control characters, empty
/// hosts, and port `0`.
///
/// # Errors
///
/// Returns [`ClamAvError::InvalidConfig`] when `raw` is not a valid TCP `host:port` specification.
pub fn parse_tcp_endpoint(raw: &str) -> Result<Endpoint, ClamAvError> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket must not contain control characters".to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket must not be empty".to_owned(),
        });
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket must not contain whitespace".to_owned(),
        });
    }

    let authority = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("tcp") {
            return Err(ClamAvError::InvalidConfig {
                message: format!("unsupported tcp_socket scheme '{scheme}': expected 'tcp://'"),
            });
        }
        rest
    } else {
        trimmed
    };

    if authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket must only specify host and port".to_owned(),
        });
    }

    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (ipv6, after_bracket) = rest.split_once(']').ok_or_else(|| ClamAvError::InvalidConfig {
            message: "unclosed '[' in IPv6 tcp_socket".to_owned(),
        })?;
        let port_str = after_bracket
            .strip_prefix(':')
            .ok_or_else(|| ClamAvError::InvalidConfig {
                message: "IPv6 tcp_socket must include ':port'".to_owned(),
            })?;
        if ipv6.parse::<IpAddr>().is_err() {
            return Err(ClamAvError::InvalidConfig {
                message: "invalid IPv6 literal in tcp_socket".to_owned(),
            });
        }
        (ipv6, port_str)
    } else {
        let (host, port_str) = authority
            .rsplit_once(':')
            .ok_or_else(|| ClamAvError::InvalidConfig {
                message: "tcp_socket must include ':port'".to_owned(),
            })?;
        if host.contains(':') {
            return Err(ClamAvError::InvalidConfig {
                message: "IPv6 address in tcp_socket must be enclosed in '[' and ']'".to_owned(),
            });
        }
        (host, port_str)
    };

    if host.is_empty() || host.len() > 253 {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket host is empty or too long".to_owned(),
        });
    }
    if host.parse::<IpAddr>().is_err() && !is_valid_hostname(host) {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket host is not a valid hostname or IP address".to_owned(),
        });
    }

    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket port must be a decimal integer".to_owned(),
        });
    }

    let port: u16 = port_str.parse().map_err(|_| ClamAvError::InvalidConfig {
        message: "tcp_socket port is out of range (1..=65535)".to_owned(),
    })?;
    if port == 0 {
        return Err(ClamAvError::InvalidConfig {
            message: "tcp_socket port must not be 0".to_owned(),
        });
    }

    Ok(Endpoint::Tcp {
        host: host.to_owned(),
        port,
    })
}

fn is_valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_unix_path(path: &Path) -> Result<(), ClamAvError> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(ClamAvError::InvalidConfig {
            message: "unix_socket path must not be empty".to_owned(),
        });
    }
    if raw.to_string_lossy().contains('\0') {
        return Err(ClamAvError::InvalidConfig {
            message: "unix_socket path must not contain NUL bytes".to_owned(),
        });
    }
    Ok(())
}

/// Configuration for [`ClamdClient`](crate::ClamdClient).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientConfig {
    /// Preferred socket transport (`unix_socket` or `tcp_socket`).
    pub preferred_socket: PreferredSocket,
    /// Path to the local `clamd` Unix domain socket.
    pub unix_socket: PathBuf,
    /// Optional TCP endpoint (`"tcp://host:port"` or `"host:port"`).
    ///
    /// Used directly when `preferred_socket` is [`PreferredSocket::TcpSocket`], or as fallback
    /// when `preferred_socket` is [`PreferredSocket::UnixSocket`] and `unix_socket` does not
    /// exist on disk. Set to `None` to disable TCP fallback.
    pub tcp_socket: Option<String>,
    /// Maximum time to wait when establishing a connection to `clamd`.
    pub connect_timeout: Duration,
    /// Maximum time to wait for a socket write or reply read from `clamd`.
    pub read_timeout: Duration,
    /// Command/reply wire framing (`Framing::Null` = `z`, `Framing::Newline` = `n`).
    pub framing: Framing,
    /// Chunk size in bytes for `INSTREAM` transfers (`1 KiB..=1 MiB`).
    pub chunk_size: usize,
    /// Maximum number of bytes allowed in a single `INSTREAM` transfer.
    ///
    /// Defaults to 25 MiB (`26_214_400` bytes), matching ClamAV's default `StreamMaxLength`.
    pub stream_max_length: u64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            preferred_socket: PreferredSocket::UnixSocket,
            unix_socket: PathBuf::from(DEFAULT_UNIX_SOCKET),
            tcp_socket: Some(DEFAULT_TCP_SOCKET.to_owned()),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            framing: Framing::Null,
            chunk_size: DEFAULT_CHUNK_SIZE,
            stream_max_length: DEFAULT_STREAM_MAX_LENGTH,
        }
    }
}

impl ClientConfig {
    /// Creates a new configuration with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a configuration targeting a TCP endpoint directly.
    #[must_use]
    pub fn tcp(address: impl Into<String>) -> Self {
        Self {
            preferred_socket: PreferredSocket::TcpSocket,
            tcp_socket: Some(address.into()),
            ..Self::default()
        }
    }

    /// Creates a configuration targeting a Unix domain socket with TCP fallback disabled.
    #[must_use]
    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self {
            preferred_socket: PreferredSocket::UnixSocket,
            unix_socket: path.into(),
            tcp_socket: None,
            ..Self::default()
        }
    }

    /// Sets the preferred socket transport.
    #[must_use]
    pub const fn preferred_socket(mut self, preferred: PreferredSocket) -> Self {
        self.preferred_socket = preferred;
        self
    }

    /// Sets the Unix domain socket path.
    #[must_use]
    pub fn unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.unix_socket = path.into();
        self
    }

    /// Sets or clears the TCP socket endpoint.
    #[must_use]
    pub fn tcp_socket(mut self, address: Option<impl Into<String>>) -> Self {
        self.tcp_socket = address.map(Into::into);
        self
    }

    /// Sets the connect timeout.
    #[must_use]
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the read/write timeout.
    #[must_use]
    pub const fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Sets the command framing (`z` NUL-terminated or `n` newline-terminated).
    #[must_use]
    pub const fn framing(mut self, framing: Framing) -> Self {
        self.framing = framing;
        self
    }

    /// Sets the `INSTREAM` chunk size in bytes.
    #[must_use]
    pub const fn chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size;
        self
    }

    /// Sets the maximum stream length in bytes (`StreamMaxLength`).
    #[must_use]
    pub const fn stream_max_length(mut self, max_bytes: u64) -> Self {
        self.stream_max_length = max_bytes;
        self
    }

    /// Validates all configuration values.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::InvalidConfig`] if any timeout, size limit, or endpoint is invalid.
    pub fn validate(&self) -> Result<(), ClamAvError> {
        if self.connect_timeout.is_zero() || self.connect_timeout > MAX_TIMEOUT {
            return Err(ClamAvError::InvalidConfig {
                message: format!("connect_timeout must be between 1ms and {MAX_TIMEOUT:?}"),
            });
        }
        if self.read_timeout.is_zero() || self.read_timeout > MAX_TIMEOUT {
            return Err(ClamAvError::InvalidConfig {
                message: format!("read_timeout must be between 1ms and {MAX_TIMEOUT:?}"),
            });
        }
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(ClamAvError::InvalidConfig {
                message: format!("chunk_size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE} bytes"),
            });
        }
        if self.stream_max_length == 0 {
            return Err(ClamAvError::InvalidConfig {
                message: "stream_max_length must be greater than 0".to_owned(),
            });
        }

        match self.preferred_socket {
            PreferredSocket::UnixSocket => {
                validate_unix_path(&self.unix_socket)?;
                if let Some(tcp) = &self.tcp_socket {
                    let _ = parse_tcp_endpoint(tcp)?;
                }
            }
            PreferredSocket::TcpSocket => {
                let tcp = self
                    .tcp_socket
                    .as_deref()
                    .ok_or_else(|| ClamAvError::InvalidConfig {
                        message: "tcp_socket must be set when preferred_socket is 'tcp_socket'".to_owned(),
                    })?;
                let _ = parse_tcp_endpoint(tcp)?;
            }
        }

        Ok(())
    }

    /// Resolves which endpoint to connect to right now, matching PHP's `ClamAv::getClamavSocket()`.
    ///
    /// When `preferred_socket` is [`PreferredSocket::UnixSocket`], selects `unix_socket` if the
    /// path exists on disk; otherwise falls back to `tcp_socket` when configured.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::InvalidConfig`] when no usable endpoint is configured or the TCP
    /// address cannot be parsed.
    pub fn resolve_endpoint(&self) -> Result<Endpoint, ClamAvError> {
        match self.preferred_socket {
            PreferredSocket::UnixSocket => {
                validate_unix_path(&self.unix_socket)?;
                if self.unix_socket.exists() {
                    return Ok(Endpoint::Unix(self.unix_socket.clone()));
                }
                match self.tcp_socket.as_deref() {
                    Some(tcp) => parse_tcp_endpoint(tcp),
                    None => Ok(Endpoint::Unix(self.unix_socket.clone())),
                }
            }
            PreferredSocket::TcpSocket => {
                let tcp = self
                    .tcp_socket
                    .as_deref()
                    .ok_or_else(|| ClamAvError::InvalidConfig {
                        message: "tcp_socket must be set when preferred_socket is 'tcp_socket'".to_owned(),
                    })?;
                parse_tcp_endpoint(tcp)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_tcp_endpoints() {
        assert_eq!(
            parse_tcp_endpoint("tcp://127.0.0.1:3310").unwrap(),
            Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 3310,
            }
        );
        assert_eq!(
            parse_tcp_endpoint("127.0.0.1:3310").unwrap(),
            Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 3310,
            }
        );
        assert_eq!(
            parse_tcp_endpoint("TCP://clamav.internal:3310").unwrap(),
            Endpoint::Tcp {
                host: "clamav.internal".to_owned(),
                port: 3310,
            }
        );
        assert_eq!(
            parse_tcp_endpoint("tcp://[::1]:3310").unwrap(),
            Endpoint::Tcp {
                host: "::1".to_owned(),
                port: 3310,
            }
        );
    }

    #[test]
    fn rejects_invalid_tcp_endpoints() {
        for bad in [
            "",
            "http://127.0.0.1:3310",
            "unix:///var/run/clamav/clamd.ctl",
            "tcp://127.0.0.1:0",
            "tcp://127.0.0.1:99999",
            "tcp://127.0.0.1",
            "tcp://127.0.0.1:3310/path",
            "tcp://user@127.0.0.1:3310",
            "tcp://::1:3310",
            "tcp://[not-ipv6]:3310",
            "tcp://bad host:3310",
            "tcp://127.0.0.1:3310\n",
        ] {
            assert!(parse_tcp_endpoint(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn resolves_unix_to_tcp_fallback_when_unix_socket_missing() {
        let config = ClientConfig::default()
            .unix_socket("/nonexistent/clamav/does-not-exist.ctl")
            .tcp_socket(Some("tcp://127.0.0.1:3310"));
        assert_eq!(
            config.resolve_endpoint().unwrap(),
            Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 3310,
            }
        );
    }

    #[test]
    fn resolves_unix_without_fallback_when_tcp_none() {
        let config = ClientConfig::unix("/nonexistent/clamav/does-not-exist.ctl");
        assert_eq!(
            config.resolve_endpoint().unwrap(),
            Endpoint::Unix(PathBuf::from("/nonexistent/clamav/does-not-exist.ctl"))
        );
    }
}
