//! The `clamav` validation rule. PHP: `Sunspikes\ClamavValidator\Rules\ClamAv`.

use laravel::http::UploadedFile;
use laravel::validation::{Field, InputValue, Rule, RuleError, ValidationRule};
use laravel_rust_clamav_core::{ClamAvError, ScanResult};

use crate::ClamAvClient;

/// Validation rule that scans uploaded files with ClamAV (`clamd`).
///
/// PHP equivalent: the `clamav` rule (`Sunspikes\ClamavValidator\Rules\ClamAv`).
///
/// Accepts a single [`UploadedFile`] or an array of [`UploadedFile`] values (`Vec<UploadedFile>`).
/// Non-file values (including string paths) fail validation without opening any path on disk.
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
            Ok(ScanResult::Found { signature, .. }) => {
                tracing::warn!(
                    field = field.name,
                    signature = %signature,
                    "clamav: upload rejected because a signature matched"
                );
                Err(field.reject(message))
            }
            Ok(ScanResult::Error {
                target,
                message: reason,
            }) => {
                if client_exceptions {
                    return Err(RuleError::from(laravel::abort_with(
                        500,
                        format!("ClamAV scanner failed to scan file \"{target}\" with error \"{reason}\""),
                    )));
                }
                if pass_on_error {
                    tracing::warn!(
                        field = field.name,
                        reason = %reason,
                        "clamav: daemon scan error ignored because pass_on_error is enabled"
                    );
                    return Ok(());
                }
                tracing::warn!(
                    field = field.name,
                    reason = %reason,
                    "clamav: upload rejected after daemon scan error"
                );
                Err(field.reject(message))
            }
            Err(ClamAvError::FileUnreadable { source }) => {
                // PHP's ClamAv::validateFileWithClamAv always throws forNonReadableFile even when
                // client_exceptions is false.
                tracing::error!(
                    field = field.name,
                    error = %source,
                    "clamav: uploaded temporary file is not readable"
                );
                Err(RuleError::from(laravel::abort_with(
                    500,
                    format!("The uploaded file is not readable: {source}"),
                )))
            }
            Err(error) => {
                if client_exceptions {
                    return Err(RuleError::from(laravel::abort_with(
                        500,
                        format!("ClamAV scanner client failed with error \"{error}\""),
                    )));
                }
                if pass_on_error {
                    tracing::warn!(
                        field = field.name,
                        error = %error,
                        "clamav: client error ignored because pass_on_error is enabled"
                    );
                    return Ok(());
                }
                tracing::warn!(
                    field = field.name,
                    error = %error,
                    "clamav: upload rejected after client error"
                );
                Err(field.reject(message))
            }
            Ok(_) => {
                // Handle any future non-exhaustive ScanResult variants fail-closed.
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
            return Err(RuleError::from(laravel::abort_with(
                500,
                "`clamav.client_exceptions` and `clamav.pass_on_error` cannot both be true",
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
                for item in items {
                    let Some(file) = item.as_file() else {
                        return Err(field.reject(message));
                    };
                    self.validate_file(&client, file, field, message, client_exceptions, pass_on_error)
                        .await?;
                }
                Ok(())
            }
            _ => Err(field.reject(message)),
        }
    }
}
