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
use crate::recipe::ops::{ObjectRef, Op};
use crate::recipe::registry::ProofKind;
use crate::{AttestationReport, Error, Family, VerifierConfig};
use der::{Decode, DecodePem, Encode};
use x509_cert::Certificate;

/// Build the canonical YubiHSM 2 op recipe. Single source of truth shared
/// by `verify` and the `bundle pack yubihsm` CLI handler.
pub fn synthesize_recipe(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    // Validate leaf parses early so the recipe doesn't carry junk.
    let _ = Certificate::from_der(leaf_der)
        .map_err(|e| Error::Parse(format!("yubihsm leaf DER: {e}")))?;
    for (i, der) in intermediates_der.iter().enumerate() {
        let _ = Certificate::from_der(der)
            .map_err(|e| Error::Parse(format!("yubihsm intermediates[{i}] DER: {e}")))?;
    }

    // Object table: 0 = leaf, 1..N = intermediates.
    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(1 + intermediates_der.len());
    objects.push(leaf_der.to_vec());
    let mut intermediate_refs = Vec::with_capacity(intermediates_der.len());
    for (i, der) in intermediates_der.iter().enumerate() {
        let idx: u32 = (1 + i)
            .try_into()
            .expect("intermediate index fits u32");
        intermediate_refs.push(ObjectRef(idx));
        objects.push(der.clone());
    }
    let ops = vec![Op::X509Chain {
        leaf: ObjectRef(0),
        intermediates: intermediate_refs,
        to_root_set: "yubico-attestation".into(),
    }];
    Ok((objects, ops))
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
    let leaf_der = decode_cert_to_der(leaf_input, "leaf")?;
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

/// Accept either PEM or raw DER input; return DER bytes.
fn decode_cert_to_der(bytes: &[u8], label: &str) -> Result<Vec<u8>, Error> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if s.contains("BEGIN CERTIFICATE") {
            let cert = Certificate::from_pem(bytes)
                .map_err(|e| Error::Parse(format!("yubihsm {label} PEM: {e}")))?;
            return cert
                .to_der()
                .map_err(|e| Error::Parse(format!("yubihsm {label} re-encode DER: {e}")));
        }
    }
    // Validate it parses as DER.
    let _ = Certificate::from_der(bytes)
        .map_err(|e| Error::Parse(format!("yubihsm {label} DER: {e}")))?;
    Ok(bytes.to_vec())
}
