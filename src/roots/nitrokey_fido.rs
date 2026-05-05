//! SoloKeys / Nitrokey FIDO trust anchors.
//!
//! Sourced from the FIDO MDS3 metadata blob (vendor slug `nitrokey` or
//! `solokeys`). Built via `build.rs` from `SYNA_TRUST_ROOTS_DIR`.

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::fido_roots_for_vendor(&["nitrokey", "solokeys"])
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
