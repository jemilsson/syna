use crate::Error;

pub struct SkAttestationV01 {
    pub attestation_cert_der: Vec<u8>,
    pub enrollment_sig: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub challenge: Vec<u8>,
}

pub fn parse_sk_attestation(_bytes: &[u8]) -> Result<SkAttestationV01, Error> {
    Err(Error::Unimplemented("ssh::parse_sk_attestation"))
}
