//! Feitian FIDO trust anchors. Sourced from FIDO MDS3 (vendor slug
//! `feitian`).

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::fido_roots_for_vendor(&["feitian"])
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
