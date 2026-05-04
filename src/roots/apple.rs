//! Apple attestation roots.
//!
//! Bundled:
//! - "Apple App Attestation Root CA" (P-384, valid 2020-03-18 .. 2045-03-15)
//!   Source: <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>
//!   This anchors App Attest (DeviceCheck) attestations and, per Apple's
//!   "Validating apps that connect to your server" documentation, the chains
//!   produced by `SecKeyCreateAttestation` with
//!   `kSecKeyAttestationKeyTypeSecureEnclave` against an SE-resident key on
//!   modern macOS / iOS targets.
//!
//! NOT bundled (intermediate):
//! - "Apple App Attestation CA 1" — Apple ships this as the second cert inside
//!   the attestation bundle itself (the leaf chain typically contains
//!   leaf -> AppAttestCA1 -> AppAttestRoot). We rely on it being supplied
//!   inside the user's attestation blob and validated against the bundled
//!   root via `chain::build_and_verify`. There is no canonical published
//!   `.cer` URL for this intermediate — Apple publishes the root only.
//!
//! Older Secretive (< 3.0) used the legacy "Apple Application Integration"
//! roots distributed at <https://www.apple.com/certificateauthority/>; current
//! upstream (Secretive >= 3.0, macOS 14+) uses SEP/App-Attest format which
//! anchors at the App Attestation root. If a user's bundle chains to a
//! different Apple root, they can supply it via `--roots-dir`.

use x509_cert::Certificate;

const APPLE_APP_ATTESTATION_ROOT_PEM: &[u8] =
    include_bytes!("../../roots/apple-app-attestation-root.pem");

pub fn roots() -> Vec<Certificate> {
    super::parse_pem_bundle(APPLE_APP_ATTESTATION_ROOT_PEM)
}

pub fn intermediates() -> Vec<Certificate> {
    // Apple App Attestation CA 1 is delivered inside attestation bundles.
    Vec::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn root_parses() {
        let r = super::roots();
        assert_eq!(r.len(), 1, "expected exactly one bundled Apple root");
    }
}
