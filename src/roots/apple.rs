//! Apple attestation roots.
//!
//! Bundled: "Apple App Attestation Root CA" (P-384, valid 2020-03-18 ..
//! 2045-03-15). Sourced via `SYNA_TRUST_ROOTS_DIR` from
//! <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>.
//!
//! "Apple App Attestation CA 1" (intermediate) is delivered inside the
//! attestation bundle itself; we rely on it being supplied at verify time.

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::parse_pem_bundle(super::generated::APPLE_APP_ATTESTATION_ROOT_PEM)
}

pub fn intermediates() -> Vec<Certificate> {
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
