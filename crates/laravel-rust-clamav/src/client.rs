//! Application ClamAV client singleton with per-application test fake support.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use laravel::http::UploadedFile;
use laravel_rust_clamav_core::{ClamAvError, ClamdClient, ScanResult};
use tokio::io::AsyncRead;

use crate::testing::{FakeState, ScannedFile};
use crate::{ClamAvConfig, ConfigError};

/// Scans files and streams for a Laravel for Rust application.
///
/// Registered as a singleton by [`ClamAvServiceProvider`](crate::ClamAvServiceProvider) and
/// resolved automatically by the [`ClamAv`](crate::ClamAv) validation rule. Can also be used
/// directly from controllers, commands, or queue jobs.
#[derive(Clone)]
pub struct ClamAvClient {
    inner: Arc<Inner>,
}

struct Inner {
    config: ClamAvConfig,
    core: ClamdClient,
    fake: Mutex<Option<FakeState>>,
    next_fake_generation: AtomicU64,
}

impl std::fmt::Debug for ClamAvClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClamAvClient")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl ClamAvClient {
    /// Creates a new client after validating `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when `config` fails validation.
    pub fn new(config: ClamAvConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let core =
            ClamdClient::new(config.to_client_config()).map_err(|err| ConfigError::new(err.to_string()))?;
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                core,
                fake: Mutex::new(None),
                next_fake_generation: AtomicU64::new(1),
            }),
        })
    }

    /// Returns the client's configuration.
    #[must_use]
    pub fn config(&self) -> &ClamAvConfig {
        &self.inner.config
    }

    /// Sends `PING` to `clamd` and verifies it answers `PONG`.
    ///
    /// # Errors
    ///
    /// Returns a [`ClamAvError`] if connecting fails, times out, or the daemon reply is invalid.
    pub async fn ping(&self) -> Result<(), ClamAvError> {
        if let Some(outcome) = self.fake_ping() {
            return outcome;
        }
        self.inner.core.ping().await
    }

    /// Queries `clamd` with `VERSION` and returns the daemon version banner.
    ///
    /// # Errors
    ///
    /// Returns a [`ClamAvError`] if connecting fails, times out, or the daemon reply is invalid.
    pub async fn version(&self) -> Result<String, ClamAvError> {
        if let Some(outcome) = self.fake_version() {
            return outcome;
        }
        self.inner.core.version().await
    }

    /// Streams an [`UploadedFile`] from its temporary path to `clamd` without buffering the whole
    /// file in memory, refusing to follow symlinks at the temporary path.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::FileUnreadable`] if the temporary file cannot be read,
    /// [`ClamAvError::StreamLimitExceeded`] if it exceeds `stream_max_length`, or a transport,
    /// timeout, or protocol error.
    pub async fn scan_uploaded_file(&self, file: &UploadedFile) -> Result<ScanResult, ClamAvError> {
        let record = ScannedFile::new(Some(file.client_name().to_owned()), Some(file.size()));
        if let Some(outcome) = self.fake_scan(record) {
            return outcome;
        }
        self.inner.core.scan_file_nofollow(file.path()).await
    }

    /// Streams a local file at `path` to `clamd`.
    ///
    /// Follows symlinks to regular files and rejects directories, FIFOs, sockets, and device nodes
    /// without blocking. Use this method to scan files on disk outside HTTP validation.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::FileUnreadable`] if `path` cannot be opened or read,
    /// [`ClamAvError::StreamLimitExceeded`] if it exceeds `stream_max_length`, or a transport,
    /// timeout, or protocol error.
    pub async fn scan_file(&self, path: impl AsRef<Path>) -> Result<ScanResult, ClamAvError> {
        let name = path
            .as_ref()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let record = ScannedFile::new(name, None);
        if let Some(outcome) = self.fake_scan(record) {
            return outcome;
        }
        self.inner.core.scan_file(path).await
    }

    /// Streams raw bytes from memory to `clamd`.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::StreamLimitExceeded`] if `bytes` exceeds `stream_max_length`, or a
    /// transport, timeout, or protocol error.
    pub async fn scan_bytes(&self, bytes: &[u8]) -> Result<ScanResult, ClamAvError> {
        let size = u64::try_from(bytes.len()).ok();
        let record = ScannedFile::new(None, size);
        if let Some(outcome) = self.fake_scan(record) {
            return outcome;
        }
        self.inner.core.scan_bytes(bytes).await
    }

    /// Streams bytes from any [`AsyncRead`] source to `clamd`.
    ///
    /// # Errors
    ///
    /// Returns [`ClamAvError::StreamLimitExceeded`] if the stream exceeds `stream_max_length`, or
    /// an I/O, timeout, or protocol error.
    pub async fn scan_reader<R: AsyncRead + Unpin>(&self, reader: R) -> Result<ScanResult, ClamAvError> {
        let record = ScannedFile::new(None, None);
        if let Some(outcome) = self.fake_scan(record) {
            return outcome;
        }
        self.inner.core.scan_reader(reader).await
    }

    pub(crate) fn install_fake(&self) -> u64 {
        let generation = self.inner.next_fake_generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.inner.fake.lock() {
            *guard = Some(FakeState::with_generation(generation));
        }
        generation
    }

    pub(crate) fn clear_fake(&self) {
        if let Ok(mut guard) = self.inner.fake.lock() {
            *guard = None;
        }
    }

    pub(crate) fn retarget_fake(&self, generation: u64, f: impl FnOnce(&mut FakeState)) {
        if let Ok(mut guard) = self.inner.fake.lock()
            && let Some(state) = guard.as_mut()
            && state.generation == generation
        {
            f(state);
        }
    }

    pub(crate) fn scanned(&self, generation: u64) -> Vec<ScannedFile> {
        self.inner
            .fake
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .filter(|state| state.generation == generation)
                    .map(|state| state.scanned.clone())
            })
            .unwrap_or_default()
    }

    fn fake_scan(&self, record: ScannedFile) -> Option<Result<ScanResult, ClamAvError>> {
        self.inner.fake.lock().ok().and_then(|mut guard| {
            guard.as_mut().map(|state| {
                state.scanned.push(record);
                state.next_scan_outcome(self.inner.config.socket_read_timeout.into())
            })
        })
    }

    fn fake_ping(&self) -> Option<Result<(), ClamAvError>> {
        self.inner.fake.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .map(|state| state.ping_outcome(self.inner.config.socket_read_timeout.into()))
        })
    }

    fn fake_version(&self) -> Option<Result<String, ClamAvError>> {
        self.inner.fake.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .map(|state| state.version_outcome(self.inner.config.socket_read_timeout.into()))
        })
    }
}
