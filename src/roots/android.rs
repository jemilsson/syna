//! Google Android Hardware Attestation roots.
//!
//! Sourced from <https://developer.android.com/privacy-and-security/security-key-attestation>.
//! The published page lists multiple historical RSA roots (rotated since
//! 2016, all sharing serialNumber `f92009e853b6b045`) plus newer EC roots
//! (`CN=Key Attestation CA1`, Google LLC). Bundling every published root
//! supports all currently-active devices, including older builds whose
//! attestation chain still anchors at a deprecated-but-not-revoked RSA
//! root.

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::parse_pem_bundle(super::generated::ANDROID_KEY_ATTESTATION_ROOTS_PEM)
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn roots_parse() {
        let r = super::roots();
        assert!(
            r.len() >= 2,
            "expected multiple bundled Google attestation roots, got {}",
            r.len()
        );
    }
}
