use crate::{AttestationReport, Error, VerifierConfig};

pub mod activate;
pub mod attest;
pub mod ek;
pub mod public;
pub mod ssh_tpm;

pub fn verify(_input: &[u8], _cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    Err(Error::Unimplemented("tpm2::verify"))
}
