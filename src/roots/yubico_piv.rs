//! Yubico PIV trust anchors. Source: build.rs / SYNA_TRUST_ROOTS_DIR.

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    super::parse_pem_bundle(super::generated::YUBICO_PIV_ROOT_PEM)
}

pub fn intermediates() -> Vec<Certificate> {
    // YubiKey 5.7+ PIV chains through Yubico Attestation Intermediate A/B 1
    // (bundled from MDS3) under Yubico Attestation Root 1. Per-device slot f9
    // attestation intermediates must still be supplied via `--intermediate` or
    // `--intermediates-dir`.
    super::yubico_fido::unified_attestation_intermediates()
}
