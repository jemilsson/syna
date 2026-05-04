use crate::{AttestationReport, Error, VerifierConfig};

pub fn verify(_input: &[u8], _cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    Err(Error::Unimplemented("yubikey_piv::verify"))
}
