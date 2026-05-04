//! Thin shim over `fido::verify_with_family` that pins both the trust anchor
//! to the SoloKeys/Nitrokey FIDO root family AND the bundle family to
//! `nitrokey_fido` (so the interpreter dispatches against
//! `REQ_NITROKEY_FIDO_STRONG`, not the broader fido_sk vendor allowlist).
//!
//! Slice 6 of the op-recipe v2 migration. Same v2 path as `fido::verify`,
//! routed through `Payload::NitrokeyFido` instead of `Payload::FidoSk`.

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
    fido::verify_with_family(input, cfg, &opts, Family::NitrokeyFido)
}
