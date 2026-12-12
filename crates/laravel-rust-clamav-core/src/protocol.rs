//! ClamAV (`clamd`) wire protocol framing, commands, and strict reply parsing.

use crate::ClamAvError;

/// Maximum number of bytes accepted for a `clamd` reply stream.
///
/// Real `clamd` replies for `INSTREAM`, `PING`, and `VERSION` are short single-line records
/// (typically under 256 bytes). Capping reads at 4 KiB prevents a misbehaving peer from
/// exhausting memory.
pub const MAX_REPLY_BYTES: usize = 4096;

/// Wire framing mode for `clamd` commands and replies.
///
/// ClamAV recommends `z`-prefixed NUL-terminated commands (`Framing::Null`). `n`-prefixed
/// newline-terminated commands (`Framing::Newline`) are also supported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Framing {
    /// `zCOMMAND\0` with NUL-terminated replies (ClamAV recommended default).
    #[default]
    Null,
    /// `nCOMMAND\n` with newline-terminated replies.
    Newline,
}

impl Framing {
    /// Returns the wire terminator byte expected at the end of a reply.
    #[must_use]
    pub const fn terminator(self) -> u8 {
        match self {
            Self::Null => b'\0',
            Self::Newline => b'\n',
        }
    }

    /// Returns the framed `INSTREAM` command header bytes.
    #[must_use]
    pub const fn instream_command(self) -> &'static [u8] {
        match self {
            Self::Null => b"zINSTREAM\0",
            Self::Newline => b"nINSTREAM\n",
        }
    }

    /// Returns the framed `PING` command bytes.
    #[must_use]
    pub const fn ping_command(self) -> &'static [u8] {
        match self {
            Self::Null => b"zPING\0",
            Self::Newline => b"nPING\n",
        }
    }

    /// Returns the framed `VERSION` command bytes.
    #[must_use]
    pub const fn version_command(self) -> &'static [u8] {
        match self {
            Self::Null => b"zVERSION\0",
            Self::Newline => b"nVERSION\n",
        }
    }
}

/// Outcome of a `clamd` `INSTREAM` scan.
///
/// Mirrors PHP's `Xenolope\Quahog\Result` (`isOk`, `isFound`, `isError`, `hasFailed`,
/// `getFilename`, `getReason`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanResult {
    /// The daemon scanned the stream and found no malware (`<target>: OK`).
    Ok {
        /// Target label returned by `clamd` (usually `"stream"`).
        target: String,
    },
    /// The daemon detected a matching signature (`<target>: <signature> FOUND`).
    Found {
        /// Target label returned by `clamd` (usually `"stream"`).
        target: String,
        /// Signature name reported by `clamd` (for example `"Eicar-Signature"`).
        signature: String,
    },
    /// The daemon could not complete the scan (`<target>: <message> ERROR` or targetless
    /// `INSTREAM size limit exceeded. ERROR`).
    Error {
        /// Target label returned by `clamd` (usually `"stream"`).
        target: String,
        /// Error detail reported by `clamd` (for example `"INSTREAM size limit exceeded."`).
        message: String,
    },
}

impl ScanResult {
    /// Returns `true` if the scan succeeded with no malware detected.
    ///
    /// PHP equivalent: `Xenolope\Quahog\Result::isOk()`.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }

    /// Returns `true` if a virus or signature was found.
    ///
    /// PHP equivalent: `Xenolope\Quahog\Result::isFound()`.
    #[must_use]
    pub const fn is_found(&self) -> bool {
        matches!(self, Self::Found { .. })
    }

    /// Returns `true` if `clamd` reported a scan error.
    ///
    /// PHP equivalent: `Xenolope\Quahog\Result::isError()`.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self, Self::Error { .. })
    }

    /// Returns `true` if the scan did not succeed cleanly (either `Found` or `Error`).
    ///
    /// PHP equivalent: `Xenolope\Quahog\Result::hasFailed()`.
    #[must_use]
    pub const fn has_failed(&self) -> bool {
        !self.is_ok()
    }

    /// Returns the target label reported by `clamd` (typically `"stream"`).
    ///
    /// PHP equivalent: `Xenolope\Quahog\Result::getFilename()`.
    #[must_use]
    pub fn target(&self) -> &str {
        match self {
            Self::Ok { target } | Self::Found { target, .. } | Self::Error { target, .. } => target,
        }
    }

    /// Returns the detected signature name when [`is_found`](Self::is_found) is `true`.
    #[must_use]
    pub fn signature(&self) -> Option<&str> {
        match self {
            Self::Found { signature, .. } => Some(signature),
            Self::Ok { .. } | Self::Error { .. } => None,
        }
    }

    /// Returns the signature or error detail, matching PHP's `Xenolope\Quahog\Result::getReason()`.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Ok { .. } => None,
            Self::Found { signature, .. } => Some(signature),
            Self::Error { message, .. } => Some(message),
        }
    }

    /// Returns `true` if `clamd` reported an `INSTREAM` size limit exceeded error.
    #[must_use]
    pub fn is_size_limit_exceeded(&self) -> bool {
        match self {
            Self::Error { message, .. } => message.to_ascii_lowercase().contains("size limit exceeded"),
            Self::Ok { .. } | Self::Found { .. } => false,
        }
    }
}

/// Validates and strips the single expected wire terminator from a raw reply buffer.
fn strip_reply_frame(raw: &[u8], framing: Framing) -> Result<&str, ClamAvError> {
    if raw.is_empty() {
        return Err(ClamAvError::Protocol {
            message: "empty reply from daemon".to_owned(),
        });
    }
    if raw.len() > MAX_REPLY_BYTES {
        return Err(ClamAvError::Protocol {
            message: format!("daemon reply exceeded {MAX_REPLY_BYTES} bytes"),
        });
    }

    let payload = match framing {
        Framing::Null => raw.strip_suffix(b"\0").ok_or_else(|| ClamAvError::Protocol {
            message: "reply missing NUL terminator".to_owned(),
        })?,
        Framing::Newline => {
            let without_lf = raw.strip_suffix(b"\n").ok_or_else(|| ClamAvError::Protocol {
                message: "reply missing newline terminator".to_owned(),
            })?;
            without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
        }
    };

    if payload.iter().any(|&b| b == b'\0' || b == b'\n' || b == b'\r') {
        return Err(ClamAvError::Protocol {
            message: "reply contains embedded record delimiter".to_owned(),
        });
    }

    let text = std::str::from_utf8(payload).map_err(|_| ClamAvError::Protocol {
        message: "reply is not valid UTF-8".to_owned(),
    })?;

    if text.is_empty() {
        return Err(ClamAvError::Protocol {
            message: "empty reply body from daemon".to_owned(),
        });
    }

    Ok(text)
}

/// Parses a single framed `INSTREAM` scan reply according to `framing`.
///
/// Accepts:
/// - `<target>: OK`
/// - `<target>: <signature> FOUND`
/// - `<target>: <message> ERROR`
/// - `INSTREAM size limit exceeded. ERROR` (targetless quota error emitted by `clamd`)
///
/// Any other format, missing terminator, embedded delimiter, or non-UTF-8 bytes returns
/// [`ClamAvError::Protocol`].
///
/// # Errors
///
/// Returns [`ClamAvError::Protocol`] if `raw` is not a valid framed `clamd` scan reply.
pub fn parse_scan_reply(raw: &[u8], framing: Framing) -> Result<ScanResult, ClamAvError> {
    let text = strip_reply_frame(raw, framing)?;
    parse_scan_record_text(text)
}

fn parse_scan_record_text(text: &str) -> Result<ScanResult, ClamAvError> {
    if let Some((target, status_body)) = text.split_once(": ") {
        if target.is_empty() {
            return Err(ClamAvError::Protocol {
                message: "scan reply has empty target".to_owned(),
            });
        }

        if status_body == "OK" {
            return Ok(ScanResult::Ok {
                target: target.to_owned(),
            });
        }

        if let Some(signature) = status_body.strip_suffix(" FOUND") {
            let signature = signature.trim();
            if signature.is_empty() {
                return Err(ClamAvError::Protocol {
                    message: "FOUND reply has empty signature".to_owned(),
                });
            }
            return Ok(ScanResult::Found {
                target: target.to_owned(),
                signature: signature.to_owned(),
            });
        }

        if let Some(error_message) = status_body.strip_suffix(" ERROR") {
            let error_message = error_message.trim();
            if error_message.is_empty() {
                return Err(ClamAvError::Protocol {
                    message: "ERROR reply has empty reason".to_owned(),
                });
            }
            return Ok(ScanResult::Error {
                target: target.to_owned(),
                message: error_message.to_owned(),
            });
        }

        return Err(ClamAvError::Protocol {
            message: "unrecognized scan status in daemon reply".to_owned(),
        });
    }

    // Real `clamd` emits `INSTREAM size limit exceeded. ERROR` without a `stream: ` prefix.
    if let Some(error_message) = text.strip_suffix(" ERROR") {
        let error_message = error_message.trim();
        if error_message
            .to_ascii_lowercase()
            .starts_with("instream size limit exceeded")
        {
            return Ok(ScanResult::Error {
                target: "stream".to_owned(),
                message: error_message.to_owned(),
            });
        }
    }

    Err(ClamAvError::Protocol {
        message: "scan reply missing ': ' separator".to_owned(),
    })
}

/// Parses the complete byte stream read through EOF for an `INSTREAM` command.
///
/// Requires exactly one valid framed record for a clean verdict (`ScanResult::Ok`). If multiple
/// records arrive on the same connection:
/// - if any record parses as `ScanResult::Found`, returns that `Found` verdict so `pass_on_error`
///   cannot turn a hidden detection into a pass;
/// - otherwise returns [`ClamAvError::Protocol`] so trailing records or unframed bytes never
///   silently pass as clean.
///
/// # Errors
///
/// Returns [`ClamAvError::Protocol`] if the stream is empty, exceeds [`MAX_REPLY_BYTES`], lacks a
/// terminator, or contains unexpected trailing records without a `FOUND` detection.
pub fn parse_scan_reply_stream(raw: &[u8], framing: Framing) -> Result<ScanResult, ClamAvError> {
    if raw.is_empty() {
        return Err(ClamAvError::Protocol {
            message: "empty reply from daemon".to_owned(),
        });
    }
    if raw.len() > MAX_REPLY_BYTES {
        return Err(ClamAvError::Protocol {
            message: format!("daemon reply exceeded {MAX_REPLY_BYTES} bytes"),
        });
    }

    let term = framing.terminator();
    let mut records = Vec::new();
    let mut start = 0usize;
    let mut has_unterminated_tail = false;

    for (idx, &byte) in raw.iter().enumerate() {
        if byte == term {
            records.push(&raw[start..=idx]);
            start = idx + 1;
        }
    }
    if start < raw.len() {
        has_unterminated_tail = true;
    }

    if records.len() == 1 && !has_unterminated_tail {
        return parse_scan_reply(records[0], framing);
    }

    // Multiple records or trailing bytes: preserve any `FOUND` detection before reporting a
    // protocol error so fail-open policies can never mask a virus detection.
    for record in &records {
        if let Ok(found @ ScanResult::Found { .. }) = parse_scan_reply(record, framing) {
            return Ok(found);
        }
    }

    Err(ClamAvError::Protocol {
        message: if has_unterminated_tail {
            "reply missing terminator or contains trailing unterminated bytes".to_owned()
        } else {
            "unexpected multiple reply records from daemon".to_owned()
        },
    })
}

/// Parses a raw `PING` reply according to `framing`.
///
/// # Errors
///
/// Returns [`ClamAvError::Protocol`] if the reply is not exactly `PONG` with the expected
/// terminator.
pub fn parse_ping_reply(raw: &[u8], framing: Framing) -> Result<(), ClamAvError> {
    let text = strip_reply_frame(raw, framing)?;
    if text == "PONG" {
        Ok(())
    } else {
        Err(ClamAvError::Protocol {
            message: "expected PONG reply from daemon".to_owned(),
        })
    }
}

/// Parses a raw `VERSION` reply according to `framing`.
///
/// # Errors
///
/// Returns [`ClamAvError::DaemonError`] when `clamd` reports `COMMAND UNAVAILABLE`, or
/// [`ClamAvError::Protocol`] for malformed replies or `UNKNOWN COMMAND`.
pub fn parse_version_reply(raw: &[u8], framing: Framing) -> Result<String, ClamAvError> {
    let text = strip_reply_frame(raw, framing)?;
    if text == "COMMAND UNAVAILABLE" {
        return Err(ClamAvError::DaemonError {
            message: text.to_owned(),
        });
    }
    if text == "UNKNOWN COMMAND" {
        return Err(ClamAvError::Protocol {
            message: "daemon reported UNKNOWN COMMAND".to_owned(),
        });
    }
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clean_found_and_error_with_null_and_newline_framing() {
        for (framing, term) in [
            (Framing::Null, b"\0".as_slice()),
            (Framing::Newline, b"\n".as_slice()),
        ] {
            let ok = [b"stream: OK".as_slice(), term].concat();
            let parsed_ok = parse_scan_reply(&ok, framing).unwrap();
            assert_eq!(
                parsed_ok,
                ScanResult::Ok {
                    target: "stream".to_owned()
                }
            );
            assert!(parsed_ok.is_ok());
            assert!(!parsed_ok.has_failed());
            assert_eq!(parsed_ok.reason(), None);

            let found = [b"stream: Eicar-Signature FOUND".as_slice(), term].concat();
            let parsed_found = parse_scan_reply(&found, framing).unwrap();
            assert_eq!(
                parsed_found,
                ScanResult::Found {
                    target: "stream".to_owned(),
                    signature: "Eicar-Signature".to_owned(),
                }
            );
            assert!(parsed_found.is_found());
            assert!(parsed_found.has_failed());
            assert_eq!(parsed_found.signature(), Some("Eicar-Signature"));

            let err = [b"stream: INSTREAM size limit exceeded. ERROR".as_slice(), term].concat();
            let parsed_err = parse_scan_reply(&err, framing).unwrap();
            assert!(parsed_err.is_error());
            assert!(parsed_err.is_size_limit_exceeded());
            assert_eq!(parsed_err.reason(), Some("INSTREAM size limit exceeded."));

            // Real clamd targetless INSTREAM quota error.
            let targetless = [b"INSTREAM size limit exceeded. ERROR".as_slice(), term].concat();
            let parsed_targetless = parse_scan_reply(&targetless, framing).unwrap();
            assert!(parsed_targetless.is_error());
            assert!(parsed_targetless.is_size_limit_exceeded());
            assert_eq!(parsed_targetless.target(), "stream");
        }
    }

    #[test]
    fn stream_parser_preserves_trailing_found_and_rejects_trailing_junk() {
        for (framing, term) in [
            (Framing::Null, b"\0".as_slice()),
            (Framing::Newline, b"\n".as_slice()),
        ] {
            let ok_then_found = [
                b"stream: OK".as_slice(),
                term,
                b"stream: Eicar-Signature FOUND".as_slice(),
                term,
            ]
            .concat();
            let res = parse_scan_reply_stream(&ok_then_found, framing).unwrap();
            assert!(res.is_found());
            assert_eq!(res.signature(), Some("Eicar-Signature"));

            let double_ok = [b"stream: OK".as_slice(), term, b"stream: OK".as_slice(), term].concat();
            assert!(parse_scan_reply_stream(&double_ok, framing).is_err());

            let trailing_unterminated = [b"stream: OK".as_slice(), term, b"extra".as_slice()].concat();
            assert!(parse_scan_reply_stream(&trailing_unterminated, framing).is_err());
        }
    }

    #[test]
    fn rejects_malformed_truncated_and_oversized_replies() {
        assert!(parse_scan_reply(b"", Framing::Null).is_err());
        assert!(parse_scan_reply(b"stream: OK", Framing::Null).is_err());
        assert!(parse_scan_reply(b"stream: OK\n", Framing::Null).is_err());
        assert!(parse_scan_reply(b"stream: OK\0", Framing::Newline).is_err());
        assert!(parse_scan_reply(b"UNKNOWN COMMAND\0", Framing::Null).is_err());
        assert!(parse_scan_reply(b"stream:  FOUND\0", Framing::Null).is_err());
        assert!(parse_scan_reply(b"stream:  ERROR\0", Framing::Null).is_err());
        assert!(parse_scan_reply(b": OK\0", Framing::Null).is_err());
        assert!(parse_scan_reply(b"stream: OK\0extra\0", Framing::Null).is_err());
        assert!(parse_scan_reply(b"stream: OK\nstream: OK\n", Framing::Newline).is_err());
        assert!(parse_scan_reply(b"\xff\xfe: OK\0", Framing::Null).is_err());

        let mut oversized = vec![b'a'; MAX_REPLY_BYTES];
        oversized.push(b'\0');
        assert!(parse_scan_reply(&oversized, Framing::Null).is_err());
    }

    #[test]
    fn parses_ping_and_version_replies() {
        assert!(parse_ping_reply(b"PONG\0", Framing::Null).is_ok());
        assert!(parse_ping_reply(b"PONG\n", Framing::Newline).is_ok());
        assert!(parse_ping_reply(b"PONG\r\n", Framing::Newline).is_ok());
        assert!(parse_ping_reply(b"PING\0", Framing::Null).is_err());
        assert!(parse_ping_reply(b"PONG", Framing::Null).is_err());

        assert_eq!(
            parse_version_reply(b"ClamAV 1.4.0/27400/Mock\0", Framing::Null).unwrap(),
            "ClamAV 1.4.0/27400/Mock"
        );
        assert!(matches!(
            parse_version_reply(b"COMMAND UNAVAILABLE\0", Framing::Null),
            Err(ClamAvError::DaemonError { .. })
        ));
        assert!(matches!(
            parse_version_reply(b"UNKNOWN COMMAND\0", Framing::Null),
            Err(ClamAvError::Protocol { .. })
        ));
    }
}
