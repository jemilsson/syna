//! Thin shim over `fido::verify` that pins the trust anchor to the
//! SoloKeys/Nitrokey FIDO root family.
//!
//! Nitrokey 3 firmware is Trussed/Solo-derived; its FIDO attestation chains to
//! the SoloKeys attestation root (plus optional Nitrokey batch CAs). AAGUIDs
//! vary across hardware revisions, so we never hardcode one — the caller may
//! pass `--expect-aaguid` or rely on `cfg.extra_aaguids_allowed`.

use crate::{fido, AttestationReport, Error, Family, VerifierConfig};

pub fn verify(
    input: &[u8],
    cfg: &VerifierConfig,
    challenge: Option<&[u8]>,
    expect_aaguid_hex: Option<&str>,
) -> Result<AttestationReport, Error> {
    let opts = fido::FidoOptions {
        challenge: challenge.map(|c| c.to_vec()),
        force_root: Some(fido::AttestationRoot::SoloKeysNitrokey),
        expect_aaguid_hex: expect_aaguid_hex.map(|s| s.to_string()),
    };
    let mut r = fido::verify(input, cfg, &opts)?;
    r.family = Family::NitrokeyFido;
    Ok(r)
}
