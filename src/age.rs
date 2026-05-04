use crate::{AttestationReport, Error, VerifierConfig};

pub fn verify(
    _recipient: &str,
    _attestation: &[u8],
    _cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    Err(Error::Unimplemented("age::verify"))
}
