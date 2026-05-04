use crate::Error;

/// Replay TPM2 MakeCredential / ActivateCredential to prove the AK lives in the same TPM as the EK.
pub fn replay(
    _ek_spki: &spki::SubjectPublicKeyInfoOwned,
    _ak_name: &[u8],
    _make_credential_blob: &[u8],
    _recovered_secret: &[u8],
) -> Result<(), Error> {
    Err(Error::Unimplemented("tpm2::activate::replay"))
}
