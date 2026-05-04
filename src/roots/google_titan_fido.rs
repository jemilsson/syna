//! Google Titan FIDO trust anchors. Sourced from FIDO MDS3 (vendor slug
//! `google-titan`).

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::fido_roots_for_vendor(&["google-titan"])
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
