use crate::Error;

pub struct Tss2PrivateKey {
    pub parent_handle: u32,
    pub public_area: Vec<u8>,
    pub private_area: Vec<u8>,
}

pub fn parse_pem(_bytes: &[u8]) -> Result<Tss2PrivateKey, Error> {
    Err(Error::Unimplemented("tpm2::ssh_tpm::parse_pem"))
}
