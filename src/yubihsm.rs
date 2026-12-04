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

use crate::chain;
use crate::chain_helpers::{build_x509_chain_recipe, decode_cert_to_der};
use crate::recipe::ops::Op;
use crate::roots::RootPool;
use crate::{AttestationReport, Error, Family, VerifierConfig};
use der::{Decode, Encode};
use x509_cert::Certificate;

/// Build the canonical YubiHSM 2 op recipe. Single source of truth shared
/// by the `bundle pack yubihsm` CLI handler.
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
    let leaf = Certificate::from_der(&leaf_der)
        .map_err(|e| Error::Parse(format!("yubihsm leaf DER: {e}")))?;
    let mut intermediates = Vec::with_capacity(intermediates_der.len());
    for (i, d) in intermediates_der.iter().enumerate() {
        let c = Certificate::from_der(d)
            .map_err(|e| Error::Parse(format!("yubihsm intermediate[{i}] DER: {e}")))?;
        intermediates.push(c);
    }

    let scoped = cfg.roots.scoped(RootPool::YubicoAttestation);
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let chain_len = chain::build_and_verify(&leaf, &intermediates, &scoped, now)?.len();

    let leaf_spki_der = leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| Error::Parse(format!("yubihsm leaf SPKI DER: {e}")))?;

    let mut report = AttestationReport::new(Family::YubiHsm);
    report.trusted = true;
    report.policy_ok = true;
    report.details = serde_json::json!({
        "subject": leaf.tbs_certificate.subject.to_string(),
        "issuer": leaf.tbs_certificate.issuer.to_string(),
        "chain_len": chain_len,
        "proof_kind": "hardware_bound_structural",
    });
    report.finalize_with_policy(cfg, Some(&leaf_spki_der), None, None)?;
    Ok(report)
}
