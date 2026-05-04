use crate::Error;

pub struct TpmtPublic {
    pub raw: Vec<u8>,
}

pub fn parse_tpm2b_public(_bytes: &[u8]) -> Result<TpmtPublic, Error> {
    Err(Error::Unimplemented("tpm2::public::parse_tpm2b_public"))
}

/// Compute Name = nameAlg(UINT16) || H_nameAlg(TPMT_PUBLIC marshalled).
pub fn name(_p: &TpmtPublic) -> Result<Vec<u8>, Error> {
    Err(Error::Unimplemented("tpm2::public::name"))
}
