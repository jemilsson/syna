//! YubiHSM 2 attestation verifier.
//!
//! YubiHSM 2 produces per-key attestation certificates via
//! `yubihsm-shell`'s `sign-attestation-certificate` command. The leaf
//! cert chains to one of Yubico's unified attestation roots ("Yubico
//! Attestation Root 1") through a per-device intermediate ("Yubico
//! Attestation Intermediate A 1" / "B 1"). The same hierarchy also
//! anchors YubiKey 5.7+ PIV / FIDO2 / OpenPGP attestation, so the
//! `yubico-attestation` named root set scope is broader than just HSM.
//!
//! This is a `HardwareBoundStructural` verdict in v1: chain to bundled
//! Yubico root + signature linkage. A future `Strong` variant could layer
//! YubiHSM-specific OID checks (object capabilities, domain bits) once
//! they're documented in syna; today the structural binding is what's
//! provable.
//!
//! Cross-family note: a YubiKey FIDO/PIV leaf that also chains to
//! Attestation Root 1 will pass *this* verifier. That is intentional:
//! the verdict says "Yubico-attested hardware", not "this device is a
//! YubiHSM 2". Distinguishing devices requires family-specific predicates
//! that haven't landed yet.

use crate::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
use crate::chain_helpers::{build_x509_chain_recipe, decode_cert_to_der};
use crate::recipe::ops::Op;
use crate::recipe::registry::ProofKind;
use crate::{AttestationReport, Error, Family, VerifierConfig};

/// Build the canonical YubiHSM 2 op recipe. Single source of truth shared
/// by `verify` and the `bundle pack yubihsm` CLI handler.
pub fn synthesize_recipe(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    build_x509_chain_recipe(leaf_der, intermediates_der, "yubico-attestation", "yubihsm")
}

/// Verify a YubiHSM 2 attestation. Accepts a PEM-or-DER leaf cert as
/// `input` plus zero-or-more intermediates already separated as DER.
pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_intermediates(input, &[], cfg)
}

pub fn verify_with_intermediates(
    leaf_input: &[u8],
    intermediates_der: &[Vec<u8>],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let leaf_der = decode_cert_to_der(leaf_input, "yubihsm leaf")?;
    let (objects, ops) = synthesize_recipe(&leaf_der, intermediates_der)?;

    let bundle = AttestationBundle::new(Payload::YubiHsm {
        leaf: leaf_der,
        intermediates: intermediates_der.to_vec(),
    })
    .with_recipe(
        ProofKind::HardwareBoundStructural,
        RECIPE_VERSION_CURRENT,
        objects,
        ops,
    );
    let mut report = crate::recipe::interp::execute_bundle(&bundle, cfg)?;
    report.family = Family::YubiHsm;
    Ok(report)
}

