use crate::Error;

pub struct TpmsAttest {
    pub raw: Vec<u8>,
    pub attested_name: Vec<u8>,
}

pub fn parse(_bytes: &[u8]) -> Result<TpmsAttest, Error> {
    Err(Error::Unimplemented("tpm2::attest::parse"))
}
