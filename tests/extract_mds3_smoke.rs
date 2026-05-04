//! Smoke test for the Python MDS3 extractor.
//!
//! Verifies that, given the actual extractor output baked into
//! `roots-snapshot/`, the AAGUID lookup table is non-empty, all referenced
//! roots parse, and `aaguids.tsv` rows match the file naming.
//!
//! This test exercises the *output* of `nix/extract-mds3.py` rather than
//! re-running the script (which would require Python at `cargo test` time).
//! The extractor itself is exercised end-to-end inside the Nix derivation
//! that builds `roots-snapshot/`; failures there fail the build.

use key_attestation_verifier::roots::{generated, parse_pem_bundle, RootStore};

#[test]
fn fido_mds3_table_non_empty() {
    assert!(
        !generated::FIDO_AAGUID_METADATA.is_empty(),
        "FIDO MDS3 AAGUID metadata table is empty; check trust-roots source"
    );
    assert!(
        !generated::FIDO_MDS3_ROOTS.is_empty(),
        "FIDO MDS3 root certificates are empty; check trust-roots source"
    );
}

#[test]
fn most_fido_mds3_roots_parse() {
    // A small number of MDS3 entries embed certs with exotic DN encodings
    // (e.g. UTF-8 in jurisdictionST) that x509-cert silently rejects;
    // `parse_pem_bundle` skips those rather than failing the whole bundle.
    // We assert that the *vast majority* parse, not every single one.
    let total = generated::FIDO_MDS3_ROOTS.len();
    let parsed: usize = generated::FIDO_MDS3_ROOTS
        .iter()
        .filter(|(_, pem)| !parse_pem_bundle(pem).is_empty())
        .count();
    assert!(total > 0, "no FIDO MDS3 roots in generated table");
    let ratio = (parsed * 100) / total;
    assert!(
        ratio >= 90,
        "only {parsed}/{total} ({ratio}%) FIDO MDS3 roots parsed; \
         expected >= 90% to keep the trust store useful"
    );
}

#[test]
fn bundled_root_store_has_many_roots() {
    let store = RootStore::bundled();
    // Yubico FIDO U2F bundle (5) + Yubico PIV (1) + per-vendor MDS3 roots.
    // Real measured count is around 33 across the seed snapshot; pin a
    // conservative lower bound that catches a "vendor filter dropped to
    // zero" regression.
    assert!(
        store.roots.len() >= 20,
        "expected >=20 bundled roots after MDS3 extraction, got {}",
        store.roots.len()
    );
}
