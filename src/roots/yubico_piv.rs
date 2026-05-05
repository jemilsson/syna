//! Yubico PIV trust anchors. Source: build.rs / SYNA_TRUST_ROOTS_DIR.

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::parse_pem_bundle(super::generated::YUBICO_PIV_ROOT_PEM)
}

pub fn intermediates() -> Vec<Certificate> {
    // Yubico does not publish a static PIV/OpenPGP attestation intermediate
    // at a predictable URL; the per-device intermediate (slot f9) must be
    // supplied via `--intermediate` or `--intermediates-dir`.
    Vec::new()
}
