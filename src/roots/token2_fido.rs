//! Token2 FIDO2 trust anchors. Sourced from FIDO MDS3 (vendor slug `token2`).

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::fido_roots_for_vendor(&["token2"])
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
