//! The `clamav` configuration section. PHP: `config/clamav.php`.

use std::path::PathBuf;
use std::time::Duration;

use laravel::config::{Env, Section};
use laravel::time::ExactDuration;
use laravel_rust_clamav_core::{
    ClientConfig, DEFAULT_CHUNK_SIZE, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT,
    DEFAULT_STREAM_MAX_LENGTH, DEFAULT_TCP_SOCKET, DEFAULT_UNIX_SOCKET, Framing, PreferredSocket,
};

/// Default validation failure message, matching PHP's `src/lang/en/validation.php`.
pub const DEFAULT_VALIDATION_MESSAGE: &str = ":attribute contains virus.";

/// Parses a boolean flag using PHP `FILTER_VALIDATE_BOOLEAN` semantics.
///
/// Accepts `"1"`, `"true"`, `"on"`, `"yes"` (ASCII case-insensitive) as `Some(true)` and
/// `"0"`, `"false"`, `"off"`, `"no"`, `""` as `Some(false)`. Returns `None` for any other text.
#[must_use]
pub fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" | "" => Some(false),
        _ => None,
    }
}

fn read_bool_env(env: &Env, name: &str) -> Option<bool> {
    let raw: String = env.get(name)?;
    parse_bool_flag(&raw)
}

fn read_skip_validation(env: &Env) -> Option<bool> {
    read_bool_env(env, "CLAMAV_SKIP_VALIDATION")
}

fn read_client_exceptions(env: &Env) -> Option<bool> {
    read_bool_env(env, "CLAMAV_CLIENT_EXCEPTIONS")
}

fn read_pass_on_error(env: &Env) -> Option<bool> {
    read_bool_env(env, "CLAMAV_PASS_ON_ERROR")
}

fn read_preferred_socket(env: &Env) -> Option<PreferredSocket> {
    let raw: String = env.get("CLAMAV_PREFERRED_SOCKET")?;
    raw.parse().ok()
}

fn read_framing(env: &Env) -> Option<Framing> {
    let raw: String = env.get("CLAMAV_FRAMING")?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "z" | "null" | "nul" => Some(Framing::Null),
        "n" | "newline" | "lf" => Some(Framing::Newline),
        _ => None,
    }
}

/// Invalid `clamav` configuration setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Application settings for ClamAV scanning, read from `CLAMAV_*` environment variables.
///
/// Mirrors PHP's `config/clamav.php` (`preferred_socket`, `unix_socket`, `tcp_socket`,
/// `socket_connect_timeout`, `socket_read_timeout`, `client_exceptions`, `skip_validation`) and
/// adds explicit Rust settings for `pass_on_error`, wire `framing`, `chunk_size`,
/// `stream_max_length`, and the validation error `message`.
///
/// ```
/// use std::time::Duration;
/// use laravel::Application;
/// use laravel_rust_clamav::ClamAvConfig;
///
/// let _builder = Application::configure().with_config(|config, _env| {
///     config.section_mut::<ClamAvConfig>().socket_read_timeout = Duration::from_secs(15).into();
/// });
/// ```
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct ClamAvConfig {
    /// Preferred socket transport (`CLAMAV_PREFERRED_SOCKET`: `unix_socket` or `tcp_socket`).
    ///
    /// PHP equivalent: `config('clamav.preferred_socket')` (default `'unix_socket'`).
    #[env(with = read_preferred_socket, default = PreferredSocket::UnixSocket)]
    pub preferred_socket: PreferredSocket,

    /// Path to the local `clamd` Unix domain socket (`CLAMAV_UNIX_SOCKET`).
    ///
    /// PHP equivalent: `config('clamav.unix_socket')` (default `'/var/run/clamav/clamd.ctl'`).
    #[env("CLAMAV_UNIX_SOCKET", default = PathBuf::from(DEFAULT_UNIX_SOCKET))]
    pub unix_socket: PathBuf,

    /// TCP socket URI (`CLAMAV_TCP_SOCKET`, default `'tcp://127.0.0.1:3310'`).
    ///
    /// Used directly when `preferred_socket` is `tcp_socket`, or as fallback when
    /// `preferred_socket` is `unix_socket` and `unix_socket` does not exist on disk. Set to
    /// `None` (or `CLAMAV_TCP_SOCKET=""`) to disable TCP fallback.
    ///
    /// PHP equivalent: `config('clamav.tcp_socket')`.
    #[env("CLAMAV_TCP_SOCKET", default = DEFAULT_TCP_SOCKET.to_owned())]
    pub tcp_socket: Option<String>,

    /// Maximum time to wait when connecting to `clamd` (`CLAMAV_SOCKET_CONNECT_TIMEOUT`, seconds).
    ///
    /// Defaults to 5 seconds (diverges from PHP's unbounded `null` so unreachable daemons fail
    /// closed promptly).
    ///
    /// PHP equivalent: `config('clamav.socket_connect_timeout')`.
    #[env("CLAMAV_SOCKET_CONNECT_TIMEOUT", seconds, default = DEFAULT_CONNECT_TIMEOUT.as_secs())]
    pub socket_connect_timeout: ExactDuration,

    /// Maximum time to wait for a socket write or reply read (`CLAMAV_SOCKET_READ_TIMEOUT`,
    /// seconds, default 30).
    ///
    /// PHP equivalent: `config('clamav.socket_read_timeout')`.
    #[env("CLAMAV_SOCKET_READ_TIMEOUT", seconds, default = DEFAULT_READ_TIMEOUT.as_secs())]
    pub socket_read_timeout: ExactDuration,

    /// Propagate scanner/client failures as application errors (`500`) instead of validation
    /// failures (`CLAMAV_CLIENT_EXCEPTIONS`, default `false`).
    ///
    /// PHP equivalent: `config('clamav.client_exceptions')`.
    #[env(with = read_client_exceptions, default = false)]
    pub client_exceptions: bool,

    /// Explicitly allow uploads to pass validation when `clamd` is unreachable, times out, returns
    /// an `ERROR` reply, or sends a malformed reply (`CLAMAV_PASS_ON_ERROR`, default `false`).
    ///
    /// **Fail closed by default:** leave this `false` unless your application intentionally trades
    /// virus screening for upload availability during daemon outages. Detected viruses (`FOUND`)
    /// always fail validation regardless of this setting. Cannot be combined with
    /// `client_exceptions = true`.
    #[env(with = read_pass_on_error, default = false)]
    pub pass_on_error: bool,

    /// Skip ClamAV scanning altogether and pass validation without connecting
    /// (`CLAMAV_SKIP_VALIDATION`, default `false`).
    ///
    /// PHP equivalent: `config('clamav.skip_validation')`.
    #[env(with = read_skip_validation, default = false)]
    pub skip_validation: bool,

    /// Wire command framing (`CLAMAV_FRAMING`: `z`/`null` default, or `n`/`newline`).
    #[env(with = read_framing, default = Framing::Null)]
    pub framing: Framing,

    /// Chunk size in bytes for `INSTREAM` streaming (`CLAMAV_CHUNK_SIZE`, default 64 KiB).
    #[env("CLAMAV_CHUNK_SIZE", default = DEFAULT_CHUNK_SIZE)]
    pub chunk_size: usize,

    /// Maximum upload size in bytes allowed for `INSTREAM` (`CLAMAV_STREAM_MAX_LENGTH`, default
    /// 25 MiB matching ClamAV's default `StreamMaxLength`).
    #[env("CLAMAV_STREAM_MAX_LENGTH", default = DEFAULT_STREAM_MAX_LENGTH)]
    pub stream_max_length: u64,

    /// Validation error message template (`CLAMAV_VALIDATION_MESSAGE`, default
    /// `":attribute contains virus."`).
    ///
    /// PHP equivalent: `clamav-validator::validation.clamav`.
    #[env("CLAMAV_VALIDATION_MESSAGE", default = DEFAULT_VALIDATION_MESSAGE.to_owned())]
    pub message: String,

    /// Raw `CLAMAV_PREFERRED_SOCKET` env value when present, so invalid env text is rejected at
    /// boot instead of silently falling back to the default.
    #[env("CLAMAV_PREFERRED_SOCKET")]
    raw_preferred_socket: Option<String>,

    /// Raw `CLAMAV_FRAMING` env value when present.
    #[env("CLAMAV_FRAMING")]
    raw_framing: Option<String>,

    /// Raw `CLAMAV_SKIP_VALIDATION` env value when present.
    #[env("CLAMAV_SKIP_VALIDATION")]
    raw_skip_validation: Option<String>,

    /// Raw `CLAMAV_CLIENT_EXCEPTIONS` env value when present.
    #[env("CLAMAV_CLIENT_EXCEPTIONS")]
    raw_client_exceptions: Option<String>,

    /// Raw `CLAMAV_PASS_ON_ERROR` env value when present.
    #[env("CLAMAV_PASS_ON_ERROR")]
    raw_pass_on_error: Option<String>,
}

impl ClamAvConfig {
    /// Builds the core [`ClientConfig`] corresponding to these settings.
    #[must_use]
    pub fn to_client_config(&self) -> ClientConfig {
        let tcp_socket = self
            .tcp_socket
            .as_deref()
            .filter(|raw| !raw.trim().is_empty())
            .map(str::to_owned);
        ClientConfig::new()
            .preferred_socket(self.preferred_socket)
            .unix_socket(self.unix_socket.clone())
            .tcp_socket(tcp_socket)
            .connect_timeout(Duration::from(self.socket_connect_timeout))
            .read_timeout(Duration::from(self.socket_read_timeout))
            .framing(self.framing)
            .chunk_size(self.chunk_size)
            .stream_max_length(self.stream_max_length)
    }

    /// Validates all settings and rejects contradictory or malformed environment values.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] describing the first invalid setting.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(raw) = &self.raw_preferred_socket
            && raw.parse::<PreferredSocket>().is_err()
        {
            return Err(ConfigError::new(format!(
                "invalid CLAMAV_PREFERRED_SOCKET value '{raw}': expected 'unix_socket' or 'tcp_socket'"
            )));
        }
        if let Some(raw) = &self.raw_framing
            && !matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "z" | "null" | "nul" | "n" | "newline" | "lf"
            )
        {
            return Err(ConfigError::new(format!(
                "invalid CLAMAV_FRAMING value '{raw}': expected 'z', 'null', 'n', or 'newline'"
            )));
        }
        for (name, raw) in [
            ("CLAMAV_SKIP_VALIDATION", &self.raw_skip_validation),
            ("CLAMAV_CLIENT_EXCEPTIONS", &self.raw_client_exceptions),
            ("CLAMAV_PASS_ON_ERROR", &self.raw_pass_on_error),
        ] {
            if let Some(value) = raw
                && parse_bool_flag(value).is_none()
            {
                return Err(ConfigError::new(format!(
                    "invalid {name} value '{value}': expected a boolean ('true'/'false'/'1'/'0')"
                )));
            }
        }
        if self.client_exceptions && self.pass_on_error {
            return Err(ConfigError::new(
                "`clamav.client_exceptions` and `clamav.pass_on_error` cannot both be true",
            ));
        }
        if self.message.trim().is_empty() {
            return Err(ConfigError::new("`clamav.message` must not be empty"));
        }

        self.to_client_config()
            .validate()
            .map_err(|err| ConfigError::new(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_matches_php_defaults_except_finite_connect_timeout() {
        let cfg = ClamAvConfig::default();
        assert_eq!(cfg.preferred_socket, PreferredSocket::UnixSocket);
        assert_eq!(cfg.unix_socket, PathBuf::from("/var/run/clamav/clamd.ctl"));
        assert_eq!(cfg.tcp_socket.as_deref(), Some("tcp://127.0.0.1:3310"));
        assert_eq!(Duration::from(cfg.socket_connect_timeout), Duration::from_secs(5));
        assert_eq!(Duration::from(cfg.socket_read_timeout), Duration::from_secs(30));
        assert!(!cfg.client_exceptions);
        assert!(!cfg.pass_on_error);
        assert!(!cfg.skip_validation);
        assert_eq!(cfg.message, ":attribute contains virus.");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_contradictory_client_exceptions_and_pass_on_error() {
        let cfg = ClamAvConfig {
            client_exceptions: true,
            pass_on_error: true,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn parses_php_bool_flags() {
        for truthy in ["1", "true", "TRUE", "on", "yes", " 1 "] {
            assert_eq!(parse_bool_flag(truthy), Some(true), "{truthy:?}");
        }
        for falsy in ["0", "false", "FALSE", "off", "no", ""] {
            assert_eq!(parse_bool_flag(falsy), Some(false), "{falsy:?}");
        }
        assert_eq!(parse_bool_flag("maybe"), None);
    }
}
