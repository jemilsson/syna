use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error, Serialize)]
#[serde(tag = "code", content = "message")]
pub enum Error {
    #[error("parse error: {0}")]
    Parse(String),
    #[error("chain build failure: {0}")]
    ChainBuild(String),
    #[error("signature verification failed: {0}")]
    Signature(String),
    #[error("not chained to a trusted root")]
    RootNotTrusted,
    #[error("certificate expired or not yet valid: {which}")]
    ExpiredCert { which: String },
    #[error("policy violation: {reason}")]
    PolicyViolation { reason: String },
    #[error("AAGUID mismatch: expected {expected}, got {got}")]
    Aaguid { expected: String, got: String },
    #[error("TPM2 binding mismatch (Name(user_key) != attested.name)")]
    TpmBindingMismatch,
    #[error("TPM2 ActivateCredential replay failed: {0}")]
    TpmActivateCredential(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("not yet implemented: {0}")]
    Unimplemented(&'static str),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Parse(_) => 2,
            Error::PolicyViolation { .. } | Error::Aaguid { .. } => 3,
            Error::Unimplemented(_) => 64,
            _ => 1,
        }
    }
}
