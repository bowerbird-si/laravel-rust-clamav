//! The `clamav` validation rule. PHP: `Sunspikes\ClamavValidator\Rules\ClamAv`.

use laravel::http::UploadedFile;
use laravel::validation::{Field, InputValue, Rule, RuleError, ValidationRule};
use laravel_rust_clamav_core::{ClamAvError, ScanResult};

use crate::ClamAvClient;

/// Fixed public HTTP 500 message returned when `client_exceptions = true` triggers on a scan error.
const PUBLIC_SCAN_ERROR_MESSAGE: &str = "ClamAV virus scan failed.";
/// Fixed public HTTP 500 message returned when an uploaded temporary file cannot be read.
const PUBLIC_UNREADABLE_FILE_MESSAGE: &str = "Uploaded file could not be read for virus scanning.";
/// Fixed public HTTP 500 message returned when rule options contradict each other.
const PUBLIC_MISCONFIGURED_MESSAGE: &str = "ClamAV validation is misconfigured.";

/// Validation rule that scans uploaded files with ClamAV (`clamd`).
///
/// PHP equivalent: the `clamav` rule (`Sunspikes\ClamavValidator\Rules\ClamAv`).
///
/// Accepts a single [`UploadedFile`] or an array of [`UploadedFile`] values (`Vec<UploadedFile>`).
/// Non-file values fail validation without opening any path on disk.
///
/// ```
/// use laravel::http::UploadedFile;
/// use laravel_rust_clamav::ClamAv;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// struct UploadAttachment {
///     #[validate(required, ClamAv::new())]
///     attachment: UploadedFile,
/// }
/// ```
#[derive(Debug, Clone, Default)]
pub struct ClamAv {
    message: Option<String>,
    pass_on_error: Option<bool>,
    client_exceptions: Option<bool>,
    skip_validation: Option<bool>,
}

impl ClamAv {
    /// Creates a `clamav` validation rule using the application's [`ClamAvConfig`](crate::ClamAvConfig).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the validation error message template for this rule while keeping the [`ClamAv`]
    /// type for further chaining.
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// Overrides the validation error message and converts this rule into a [`Rule`].
    #[must_use]
    pub fn message(self, message: impl Into<String>) -> Rule {
        Rule::custom(self).message(message)
    }

    /// Overrides `clamav.pass_on_error` for this rule.
    ///
    /// When `true`, unreachable daemons, timeouts, daemon `ERROR` replies, and malformed replies
    /// pass validation instead of failing. Detected viruses (`FOUND`) always fail validation.
    #[must_use]
    pub const fn pass_on_error(mut self, pass: bool) -> Self {
        self.pass_on_error = Some(pass);
        self
    }

    /// Overrides `clamav.client_exceptions` for this rule.
    ///
    /// When `true`, scanner/client errors return [`RuleError::Failed`] (HTTP 500) instead of a
    /// validation failure.
    #[must_use]
    pub const fn client_exceptions(mut self, enabled: bool) -> Self {
        self.client_exceptions = Some(enabled);
        self
    }

    /// Overrides `clamav.skip_validation` for this rule.
    #[must_use]
    pub const fn skip_validation(mut self, skip: bool) -> Self {
        self.skip_validation = Some(skip);
        self
    }

    async fn validate_file(
        &self,
        client: &ClamAvClient,
        file: &UploadedFile,
        field: &Field<'_>,
        message: &str,
        client_exceptions: bool,
        pass_on_error: bool,
    ) -> Result<(), RuleError> {
        match client.scan_uploaded_file(file).await {
            Ok(ScanResult::Ok { .. }) => Ok(()),
            Ok(ScanResult::Found { .. }) => {
                // Log only static categories and field name; never reflect raw daemon text or
                // upload bytes into logs or HTTP responses.
                tracing::warn!(
                    field = field.name,
                    verdict = "found",
                    "clamav: upload rejected because a signature matched"
                );
                Err(field.reject(message))
            }
            Ok(ScanResult::Error { .. }) => {
                if client_exceptions {
                    tracing::error!(
                        field = field.name,
                        category = "daemon_error",
                        "clamav: daemon scan error raised application error"
                    );
                    return Err(RuleError::from(laravel::abort_with(
                        500,
                        PUBLIC_SCAN_ERROR_MESSAGE,
                    )));
                }
                if pass_on_error {
                    tracing::warn!(
                        field = field.name,
                        category = "daemon_error",
                        "clamav: daemon scan error ignored because pass_on_error is enabled"
                    );
                    return Ok(());
                }
                tracing::warn!(
                    field = field.name,
                    category = "daemon_error",
                    "clamav: upload rejected after daemon scan error"
                );
                Err(field.reject(message))
            }
            Err(error @ ClamAvError::FileUnreadable { .. }) => {
                // PHP's ClamAv::validateFileWithClamAv always throws forNonReadableFile even when
                // client_exceptions is false.
                tracing::error!(
                    field = field.name,
                    category = error.category(),
                    "clamav: uploaded temporary file is not readable"
                );
                Err(RuleError::from(laravel::abort_with(
                    500,
                    PUBLIC_UNREADABLE_FILE_MESSAGE,
                )))
            }
            Err(error) => {
                let category = error.category();
                if client_exceptions {
                    tracing::error!(
                        field = field.name,
                        category,
                        "clamav: client error raised application error"
                    );
                    return Err(RuleError::from(laravel::abort_with(
                        500,
                        PUBLIC_SCAN_ERROR_MESSAGE,
                    )));
                }
                if pass_on_error {
                    tracing::warn!(
                        field = field.name,
                        category,
                        "clamav: client error ignored because pass_on_error is enabled"
                    );
                    return Ok(());
                }
                tracing::warn!(
                    field = field.name,
                    category,
                    "clamav: upload rejected after client error"
                );
                Err(field.reject(message))
            }
            Ok(_) => {
                tracing::warn!(
                    field = field.name,
                    category = "unknown_result",
                    "clamav: upload rejected after unrecognized scan result"
                );
                Err(field.reject(message))
            }
        }
    }
}

impl From<ClamAv> for Rule {
    fn from(rule: ClamAv) -> Self {
        Self::custom(rule)
    }
}

impl ValidationRule for ClamAv {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let client = (*laravel::resolve::<ClamAvClient>().await?).clone();
        let cfg = client.config();

        let skip_validation = self.skip_validation.unwrap_or(cfg.skip_validation);
        if skip_validation {
            return Ok(());
        }

        let client_exceptions = self.client_exceptions.unwrap_or(cfg.client_exceptions);
        let pass_on_error = self.pass_on_error.unwrap_or(cfg.pass_on_error);
        if client_exceptions && pass_on_error {
            tracing::error!(
                field = field.name,
                category = "invalid_config",
                "clamav: contradictory client_exceptions and pass_on_error settings"
            );
            return Err(RuleError::from(laravel::abort_with(
                500,
                PUBLIC_MISCONFIGURED_MESSAGE,
            )));
        }

        let message = self.message.as_deref().unwrap_or(cfg.message.as_str());

        let Some(value) = field.value else {
            return Ok(());
        };

        match value {
            InputValue::File(file) => {
                self.validate_file(&client, file, field, message, client_exceptions, pass_on_error)
                    .await
            }
            InputValue::Array(items) => {
                // Scan every item in the batch (matching PHP's non-short-circuiting loop) so a
                // fatal error on a later file is never masked by an earlier rejection.
                let mut rejection: Option<RuleError> = None;
                for item in items {
                    let Some(file) = item.as_file() else {
                        if rejection.is_none() {
                            rejection = Some(field.reject(message));
                        }
                        continue;
                    };
                    match self
                        .validate_file(&client, file, field, message, client_exceptions, pass_on_error)
                        .await
                    {
                        Ok(()) => {}
                        Err(err @ RuleError::Failed(_)) => return Err(err),
                        Err(err @ RuleError::Invalid(_)) => {
                            if rejection.is_none() {
                                rejection = Some(err);
                            }
                        }
                    }
                }
                if let Some(err) = rejection {
                    return Err(err);
                }
                Ok(())
            }
            _ => Err(field.reject(message)),
        }
    }
}
