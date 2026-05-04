//! Bundled Yubico FIDO trust anchors.
//!
//! * `yubico-fido-u2f-ca-1.pem` — Yubico Device Attestation CA bundle (5 certs)
//!   downloaded from <https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt>.
//!   Anchors all U2F-era and current FIDO2 SK keys we have visibility into.
//!
//! TODO(stage-b): the dedicated Yubico FIDO2 attestation root used by
//! YubiKey 5.7+ / FIPS firmware (separate from the U2F bundle) is not yet
//! located. If discovered, embed as `yubico-fido2-ca-1.pem` and add to
//! `roots()` below. Until then, 5.7+ keys whose chain anchors there will fail
//! to verify; the caller can supply the cert via `--roots-dir`.

use x509_cert::Certificate;

const YUBICO_FIDO_U2F_BUNDLE: &[u8] = include_bytes!("../../roots/yubico-fido-u2f-ca-1.pem");

pub fn roots() -> Vec<Certificate> {
    super::parse_pem_bundle(YUBICO_FIDO_U2F_BUNDLE)
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn yubico_fido_u2f_bundle_parses() {
        let certs = super::roots();
        assert!(!certs.is_empty(), "expected at least one Yubico FIDO root");
    }
}
