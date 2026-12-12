//! Testing fake for applications that validate uploads with [`ClamAv`](crate::ClamAv).
//!
//! Each test's [`Application`](laravel::Application) has its own [`ClamAvClient`], so a fake is
//! isolated to that test. A fake can only be installed when `APP_ENV=testing`.
//!
//! ```
//! use laravel_rust_clamav::testing;
//!
//! # async fn example() -> laravel::Result<()> {
//! let fake = testing::fake().await?;
//! fake.infected_eicar();
//! # Ok(())
//! # }
//! ```

use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use laravel_rust_clamav_core::{ClamAvError, ScanResult};

use crate::ClamAvClient;

/// Metadata about a scan recorded by [`ClamAvFake`]. Never retains file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScannedFile {
    /// Client-supplied filename or basename when available.
    pub name: Option<String>,
    /// File size in bytes when available.
    pub size: Option<u64>,
}

impl ScannedFile {
    pub(crate) const fn new(name: Option<String>, size: Option<u64>) -> Self {
        Self { name, size }
    }
}

/// Canned outcome returned by [`ClamAvFake`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FakeOutcome {
    /// Clean reply (`stream: OK`).
    Clean,
    /// Infected reply (`stream: <signature> FOUND`).
    Infected(String),
    /// Daemon scan error reply (`stream: <message> ERROR`).
    DaemonError(String),
    /// Simulated read timeout (`ClamAvError::Timeout`).
    Timeout,
    /// Simulated connection failure (`ClamAvError::Connect`).
    Unreachable,
    /// Simulated malformed daemon reply (`ClamAvError::Protocol`).
    MalformedReply,
    /// Simulated unreadable file (`ClamAvError::FileUnreadable`).
    FileUnreadable,
}

impl FakeOutcome {
    fn to_scan_result(&self, read_timeout: Duration) -> Result<ScanResult, ClamAvError> {
        match self {
            Self::Clean => Ok(ScanResult::Ok {
                target: "stream".to_owned(),
            }),
            Self::Infected(signature) => Ok(ScanResult::Found {
                target: "stream".to_owned(),
                signature: signature.clone(),
            }),
            Self::DaemonError(message) => Ok(ScanResult::Error {
                target: "stream".to_owned(),
                message: message.clone(),
            }),
            Self::Timeout => Err(ClamAvError::Timeout {
                operation: "read",
                timeout: read_timeout,
            }),
            Self::Unreachable => Err(ClamAvError::Connect {
                endpoint: "fake://clamd".to_owned(),
                source: io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused"),
            }),
            Self::MalformedReply => Err(ClamAvError::Protocol {
                message: "unrecognized scan status in daemon reply".to_owned(),
            }),
            Self::FileUnreadable => Err(ClamAvError::FileUnreadable {
                source: io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct FakeState {
    pub(crate) generation: u64,
    default_outcome: FakeOutcome,
    sequence: VecDeque<FakeOutcome>,
    pub(crate) scanned: Vec<ScannedFile>,
}

impl FakeState {
    pub(crate) fn with_generation(generation: u64) -> Self {
        Self {
            generation,
            default_outcome: FakeOutcome::Clean,
            sequence: VecDeque::new(),
            scanned: Vec::new(),
        }
    }

    pub(crate) fn next_scan_outcome(&mut self, read_timeout: Duration) -> Result<ScanResult, ClamAvError> {
        let outcome = self
            .sequence
            .pop_front()
            .unwrap_or_else(|| self.default_outcome.clone());
        outcome.to_scan_result(read_timeout)
    }

    pub(crate) fn ping_outcome(&self, read_timeout: Duration) -> Result<(), ClamAvError> {
        match &self.default_outcome {
            FakeOutcome::Timeout => Err(ClamAvError::Timeout {
                operation: "read",
                timeout: read_timeout,
            }),
            FakeOutcome::Unreachable => Err(ClamAvError::Connect {
                endpoint: "fake://clamd".to_owned(),
                source: io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused"),
            }),
            FakeOutcome::MalformedReply => Err(ClamAvError::Protocol {
                message: "expected PONG reply from daemon".to_owned(),
            }),
            _ => Ok(()),
        }
    }

    pub(crate) fn version_outcome(&self, read_timeout: Duration) -> Result<String, ClamAvError> {
        self.ping_outcome(read_timeout)?;
        Ok("ClamAV 1.4.0/27400/Fake".to_owned())
    }
}

/// Handle to the ClamAV fake installed on an application's [`ClamAvClient`].
///
/// Bound to the specific fake installation that created it: calling [`restore`] or installing a
/// newer fake invalidates older handles so they cannot re-enable or mutate an unrelated fake.
#[derive(Debug, Clone)]
pub struct ClamAvFake {
    client: ClamAvClient,
    generation: u64,
}

impl ClamAvFake {
    /// Every scan passes as clean (`stream: OK`). This is the default for a fresh fake.
    pub fn clean(&self) -> &Self {
        self.set_default(FakeOutcome::Clean)
    }

    /// Every scan reports the given virus signature (`FOUND`).
    pub fn infected(&self, signature: impl Into<String>) -> &Self {
        self.set_default(FakeOutcome::Infected(signature.into()))
    }

    /// Every scan reports the standard EICAR test signature (`Eicar-Signature`).
    pub fn infected_eicar(&self) -> &Self {
        self.infected("Eicar-Signature")
    }

    /// Every scan receives a daemon `ERROR` reply (for example `"INSTREAM size limit exceeded."`).
    pub fn daemon_error(&self, message: impl Into<String>) -> &Self {
        self.set_default(FakeOutcome::DaemonError(message.into()))
    }

    /// Every scan times out.
    pub fn timeout(&self) -> &Self {
        self.set_default(FakeOutcome::Timeout)
    }

    /// Every scan fails to connect to `clamd`.
    pub fn unreachable(&self) -> &Self {
        self.set_default(FakeOutcome::Unreachable)
    }

    /// Every scan receives a malformed daemon reply.
    pub fn malformed_reply(&self) -> &Self {
        self.set_default(FakeOutcome::MalformedReply)
    }

    /// Every scan fails with [`ClamAvError::FileUnreadable`].
    pub fn file_unreadable(&self) -> &Self {
        self.set_default(FakeOutcome::FileUnreadable)
    }

    /// Queues a sequence of per-scan outcomes; subsequent scans fall back to the default outcome.
    pub fn sequence(&self, outcomes: impl IntoIterator<Item = FakeOutcome>) -> &Self {
        let queue: VecDeque<FakeOutcome> = outcomes.into_iter().collect();
        self.client.retarget_fake(self.generation, |state| {
            state.sequence = queue;
        });
        self
    }

    /// Returns metadata for all scans handled by this fake, in order.
    #[must_use]
    pub fn scanned(&self) -> Vec<ScannedFile> {
        self.client.scanned(self.generation)
    }

    /// Panics unless the fake handled exactly `count` scans.
    #[track_caller]
    pub fn assert_scanned_times(&self, count: usize) -> &Self {
        let scanned = self.scanned();
        assert_eq!(
            scanned.len(),
            count,
            "expected ClamAV fake to scan {count} file(s), got {}: {scanned:?}",
            scanned.len()
        );
        self
    }

    /// Panics unless the fake did not scan any files.
    #[track_caller]
    pub fn assert_nothing_scanned(&self) -> &Self {
        self.assert_scanned_times(0)
    }

    fn set_default(&self, outcome: FakeOutcome) -> &Self {
        self.client.retarget_fake(self.generation, |state| {
            state.default_outcome = outcome;
            state.sequence.clear();
        });
        self
    }
}

/// Installs a clean fake on this application's [`ClamAvClient`].
///
/// Refuses outside the testing environment (`APP_ENV=testing`) so a fake cannot accidentally
/// bypass virus scanning in production.
///
/// # Errors
///
/// Returns an error if the client is not registered or `APP_ENV` is not `testing`.
pub async fn fake() -> laravel::Result<ClamAvFake> {
    let client = (*laravel::resolve::<ClamAvClient>().await?).clone();
    if !matches!(
        laravel::config().app.env,
        laravel::config::app::Environment::Testing
    ) {
        return Err(laravel::abort_with(
            500,
            "the ClamAV fake can only be installed in the testing environment (APP_ENV=testing)",
        ));
    }
    let generation = client.install_fake();
    Ok(ClamAvFake { client, generation })
}

/// Removes any installed fake so scans connect to `clamd` again.
///
/// # Errors
///
/// Returns an error if [`ClamAvClient`] is not registered.
pub async fn restore() -> laravel::Result<()> {
    let client = (*laravel::resolve::<ClamAvClient>().await?).clone();
    client.clear_fake();
    Ok(())
}
