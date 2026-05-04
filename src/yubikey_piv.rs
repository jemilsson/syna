use crate::{AttestationReport, Error, VerifierConfig};
use x509_cert::Certificate;

pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_extras(input, &[], cfg)
}

/// Stage B helper: caller may supply additional intermediates (e.g. user-provided
/// `--intermediate FILE` plus AIA-fetched certs).
pub fn verify_with_extras(
    input: &[u8],
    extras: &[Certificate],
    _cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    use der::Decode;
    let _leaf = if std::str::from_utf8(input)
        .map(|s| s.contains("-----BEGIN CERTIFICATE-----"))
        .unwrap_or(false)
    {
        use der::DecodePem;
        Certificate::from_pem(input).map_err(|e| Error::Parse(format!("PIV leaf PEM: {e}")))?
    } else {
        Certificate::from_der(input).map_err(|e| Error::Parse(format!("PIV leaf DER: {e}")))?
    };
    let _ = extras;
    Err(Error::Unimplemented(
        "yubikey_piv::verify body (Stage C family agent)",
    ))
}
