//! Map errors to CLI exit codes (architecture §5).

use std::fmt;
use std::process::ExitCode;

use anyhow::Error;
use pqk_format::FormatError;

/// Marker retained in the anyhow chain so `main` can map to process exit codes.
#[derive(Debug)]
pub struct ExitCodeMarker(pub u8);

impl fmt::Display for ExitCodeMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pqk_exit={}", self.0)
    }
}

impl std::error::Error for ExitCodeMarker {}

pub fn usage(err: Error) -> Error {
    err.context(ExitCodeMarker(1))
}

pub fn crypto(err: Error) -> Error {
    err.context(ExitCodeMarker(2))
}

pub fn io(err: Error) -> Error {
    err.context(ExitCodeMarker(3))
}

pub fn unsupported(err: Error) -> Error {
    err.context(ExitCodeMarker(4))
}

pub fn from_format(err: FormatError) -> Error {
    match &err {
        FormatError::BadMagic
        | FormatError::UnsupportedVersion(_)
        | FormatError::UnsupportedObjectType(_)
        | FormatError::UnknownFlags(_)
        | FormatError::UnsupportedAlgorithm
        | FormatError::MultiRecipient => unsupported(err.into()),
        FormatError::Io(_) => io(err.into()),
        FormatError::Crypto(_)
        | FormatError::FingerprintMismatch
        | FormatError::LengthMismatch
        | FormatError::InvalidHeader(_)
        | FormatError::InvalidChunk(_)
        | FormatError::BadPath(_)
        | FormatError::Manifest(_) => crypto(err.into()),
    }
}

pub fn extract_exit_code(err: &Error) -> ExitCode {
    for cause in err.chain() {
        if let Some(m) = cause.downcast_ref::<ExitCodeMarker>() {
            return ExitCode::from(m.0);
        }
    }
    ExitCode::from(1)
}
