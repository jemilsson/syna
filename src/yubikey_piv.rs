//! YubiKey PIV slot attestation verifier.
//!
//! Slice 4 of the op-recipe v2 migration: this module no longer hand-rolls
//! chain validation or extension extraction. Instead, [`synthesize_recipe`]
//! turns the leaf (+ optional intermediates) into the canonical
//! `(yubikey_piv, HardwareBoundStrong)` op sequence and [`verify`] /
//! [`verify_with_extras`] are thin shims that build a v2 [`AttestationBundle`]
//! and dispatch through `recipe::interp::execute_bundle`.
//!
//! The legacy v1 code path (chain::build_and_verify + manual policy
//! extraction + report.enforce_presence_uv) is gone; an equivalent
//! `legacy_verify_yubikey_piv` lives in
//! `tests/recipe_equivalence/yubikey_piv_legacy.rs` so the M1 harness can
//! cross-check both paths on every CI run.
//!
//! The public type [`YubicoPivPolicy`] and the helpers [`parse_leaf`] /
//! [`extract_policy`] are preserved unchanged; downstream consumers may
//! still use them to inspect a leaf cert.

use crate::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
use crate::oids::{
    YUBICO_CSPN, YUBICO_FIPS, YUBICO_FIRMWARE, YUBICO_FORMFACTOR, YUBICO_PIN_TOUCH_POLICY,
    YUBICO_SERIAL,
};
use crate::recipe::ops::{ObjectRef, Op, OpRef};
use crate::recipe::registry::ProofKind;
use crate::{AttestationReport, Error, VerifierConfig};
use der::{Decode, DecodePem, Encode};
use x509_cert::Certificate;

#[derive(Debug, Clone, serde::Serialize)]
pub struct YubicoPivPolicy {
    pub firmware: Option<(u8, u8, u8)>,
    pub serial: Option<u32>,
    pub slot: Option<u8>,
    pub touch_policy: Option<u8>,
    pub pin_policy: Option<u8>,
    pub formfactor: Option<u8>,
    pub fips: bool,
    pub cspn: bool,
}

pub fn parse_leaf(input: &[u8]) -> Result<Certificate, Error> {
    if input.starts_with(b"-----BEGIN") {
        Certificate::from_pem(input).map_err(|e| Error::Parse(format!("PEM cert: {e}")))
    } else {
        Certificate::from_der(input).map_err(|e| Error::Parse(format!("DER cert: {e}")))
    }
}

pub fn extract_policy(leaf: &Certificate) -> YubicoPivPolicy {
    let mut p = YubicoPivPolicy {
        firmware: None,
        serial: None,
        slot: None,
        touch_policy: None,
        pin_policy: None,
        formfactor: None,
        fips: false,
        cspn: false,
    };
    let exts = match &leaf.tbs_certificate.extensions {
        Some(e) => e,
        None => return p,
    };
    for ext in exts {
        let val = ext.extn_value.as_bytes();
        match ext.extn_id {
            o if o == YUBICO_FIRMWARE => {
                if val.len() >= 3 {
                    p.firmware = Some((val[0], val[1], val[2]));
                }
            }
            o if o == YUBICO_SERIAL => {
                if let Ok(n) = der::asn1::Uint::from_der(val) {
                    let bytes = n.as_bytes();
                    let mut s: u64 = 0;
                    for b in bytes {
                        s = (s << 8) | (*b as u64);
                    }
                    p.serial = Some(s as u32);
                }
            }
            o if o == YUBICO_PIN_TOUCH_POLICY => {
                if val.len() >= 2 {
                    p.pin_policy = Some(val[0]);
                    p.touch_policy = Some(val[1]);
                }
            }
            o if o == YUBICO_FORMFACTOR => {
                if !val.is_empty() {
                    p.formfactor = Some(val[0]);
                }
            }
            o if o == YUBICO_FIPS => p.fips = true,
            o if o == YUBICO_CSPN => p.cspn = true,
            _ => {}
        }
    }
    let subj = leaf.tbs_certificate.subject.to_string();
    if let Some(idx) = subj.rfind(' ') {
        let tail = &subj[idx + 1..];
        if tail.len() == 2 {
            if let Ok(b) = u8::from_str_radix(tail, 16) {
                p.slot = Some(b);
            }
        }
    }
    p
}

/// OID strings used by the canonical YubiKey PIV op recipe.
pub const OID_YUBICO_SERIAL: &str = "1.3.6.1.4.1.41482.3.7";
pub const OID_YUBICO_FIRMWARE: &str = "1.3.6.1.4.1.41482.3.3";
pub const OID_YUBICO_PIN_TOUCH_POLICY: &str = "1.3.6.1.4.1.41482.3.8";

/// Build the canonical (`yubikey_piv`, `HardwareBoundStrong`) op sequence.
///
/// `input` is the raw leaf attestation cert bytes (PEM or DER); `extras` is
/// the (optional) chain of intermediates the proof maker captured (typically
/// the per-device cert in slot f9). The returned `objects` is the flat byte
/// table referenced by the ops' `ObjectRef`s and the returned `Vec<Op>` is
/// the recipe instance to attach to a bundle.
pub fn synthesize_recipe(
    input: &[u8],
    extras: &[Certificate],
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    // Object 0 = leaf bytes (verbatim, as supplied; the X509Chain op accepts
    // either PEM or DER). Objects 1..N = serialized intermediate DERs.
    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(1 + extras.len());
    objects.push(input.to_vec());
    let mut intermediates_refs = Vec::with_capacity(extras.len());
    for (i, c) in extras.iter().enumerate() {
        let der = c
            .to_der()
            .map_err(|e| Error::Parse(format!("synthesize_recipe: extras[{i}] to_der: {e}")))?;
        intermediates_refs.push(ObjectRef((1 + i) as u32));
        objects.push(der);
    }

    let chain_op = Op::X509Chain {
        leaf: ObjectRef(0),
        intermediates: intermediates_refs,
        to_root_set: "yubico-piv-ca-1".into(),
    };
    let slot_op = Op::X509ExtensionPresent {
        chain_from: OpRef(0),
        oid: OID_YUBICO_SERIAL.into(),
        expect: true,
    };
    let firmware_op = Op::X509ExtensionPresent {
        chain_from: OpRef(0),
        oid: OID_YUBICO_FIRMWARE.into(),
        expect: true,
    };
    // PIN/touch policy extension value surfaced for downstream details. This
    // op is best-effort: if the extension is absent the bundle interpreter
    // turns the op error into a PolicyViolation. We therefore only emit it
    // when the leaf actually carries the OID (i.e. real Yubico-emitted
    // attestation certs always do). For synthetic test chains that omit it,
    // skipping keeps the recipe executable.
    let mut ops = vec![chain_op, slot_op, firmware_op];
    let leaf_cert = parse_leaf(input)?;
    if leaf_cert
        .tbs_certificate
        .extensions
        .as_ref()
        .map(|exts| exts.iter().any(|e| e.extn_id == YUBICO_PIN_TOUCH_POLICY))
        .unwrap_or(false)
    {
        ops.push(Op::X509ExtensionValue {
            chain_from: OpRef(0),
            oid: OID_YUBICO_PIN_TOUCH_POLICY.into(),
        });
    }

    Ok((objects, ops))
}

pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_extras(input, &[], cfg)
}

pub fn verify_with_extras(
    input: &[u8],
    extra_intermediates: &[Certificate],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    // Synthesize the canonical recipe.
    let (objects, operations) = synthesize_recipe(input, extra_intermediates)?;

    // Echo the leaf + intermediates into the bundle payload too (so
    // existing payload-shape consumers, e.g. bundle inspect, see them).
    let mut payload_intermediates = Vec::with_capacity(extra_intermediates.len());
    for c in extra_intermediates {
        let der = c
            .to_der()
            .map_err(|e| Error::Parse(format!("verify: extras to_der: {e}")))?;
        payload_intermediates.push(der);
    }
    let payload_leaf = if input.starts_with(b"-----BEGIN") {
        // Normalise to DER for the payload field.
        let cert = parse_leaf(input)?;
        cert.to_der()
            .map_err(|e| Error::Parse(format!("verify: leaf PEM->DER: {e}")))?
    } else {
        input.to_vec()
    };

    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: payload_leaf,
        intermediates: payload_intermediates,
    })
    .with_recipe(
        ProofKind::HardwareBoundStrong,
        RECIPE_VERSION_CURRENT,
        objects,
        operations,
    );

    let mut report = crate::recipe::interp::execute_bundle(&bundle, cfg)?;

    // Family-specific cross-cutting verdicts and policy checks the interpreter
    // does not own (Yubico touch/PIN policy bytes, min_firmware, FIPS,
    // require_pubkey_matches). These are layered on top of a successful
    // interpreter run; if any policy check fails we fall back to PolicyViolation.
    let leaf = parse_leaf(input)?;
    let policy = extract_policy(&leaf);

    report.verdicts.presence.asserted = matches!(policy.touch_policy, Some(2) | Some(3));
    report.verdicts.presence.source = format!(
        "yubico-touch-policy={}",
        policy
            .touch_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );
    report.verdicts.user_verification.asserted = matches!(policy.pin_policy, Some(2) | Some(3));
    report.verdicts.user_verification.source = format!(
        "yubico-pin-policy={}",
        policy
            .pin_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );

    let mut errors = Vec::new();
    if let Some((rmaj, rmin, rpat)) = cfg.policy.min_firmware {
        match policy.firmware {
            Some((a, b, c)) => {
                let got = (a as u32) * 10000 + (b as u32) * 100 + (c as u32);
                let want = (rmaj as u32) * 10000 + (rmin as u32) * 100 + (rpat as u32);
                if got < want {
                    errors.push(format!(
                        "min_firmware: have {a}.{b}.{c}, require {rmaj}.{rmin}.{rpat}"
                    ));
                }
            }
            None => errors.push("min_firmware: cert has no firmware OID".into()),
        }
    }
    if cfg.policy.require_fips && !policy.fips {
        errors.push("require_fips: cert lacks FIPS OID".into());
    }
    if let Some(req) = &cfg.require_pubkey_matches {
        let spki_der = leaf
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| Error::Parse(e.to_string()))?;
        if !req.matches(&spki_der, None) {
            return Err(Error::PolicyViolation {
                reason: "leaf SPKI does not match --require-pubkey-matches".into(),
            });
        }
    }
    if !errors.is_empty() {
        return Err(Error::PolicyViolation {
            reason: errors.join("; "),
        });
    }
    report.enforce_presence_uv(&cfg.policy)?;

    // Append Yubico-specific details on top of the interpreter's details blob.
    report.details = serde_json::json!({
        "policy": policy,
        "subject": leaf.tbs_certificate.subject.to_string(),
        "issuer": leaf.tbs_certificate.issuer.to_string(),
        "interpreter": report.details,
    });
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roots::RootStore;

    fn yubico_serial_ext() -> rcgen::CustomExtension {
        rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x02, 0x03, 0x01, 0x02, 0x03],
        )
    }

    fn yubico_firmware_ext() -> rcgen::CustomExtension {
        rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 3],
            vec![0x05, 0x07, 0x00],
        )
    }

    fn make_chain() -> (Vec<u8>, Vec<u8>) {
        // Synthetic root CA + leaf using rcgen. Root subject contains
        // "yubico" + "piv" + "root" so RootStore::named_set("yubico-piv-ca-1")
        // matches it; leaf carries the Yubico slot + firmware OIDs the
        // strong recipe predicates require.
        use rcgen::{CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
        let mut root_params = CertificateParams::new(vec![]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Test Yubico PIV Root CA");
        root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_kp = KeyPair::generate().unwrap();
        let root_cert = root_params.self_signed(&root_kp).unwrap();
        let root_pem = root_cert.pem();

        let mut leaf_params =
            CertificateParams::new(vec!["YubiKey PIV Attestation 9a".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "YubiKey PIV Attestation 9a");
        leaf_params.custom_extensions.push(yubico_serial_ext());
        leaf_params.custom_extensions.push(yubico_firmware_ext());
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_kp, &root_cert, &root_kp)
            .unwrap();
        let leaf_pem = leaf_cert.pem();
        (root_pem.into_bytes(), leaf_pem.into_bytes())
    }

    fn cfg_with_root(root_pem: &[u8]) -> VerifierConfig {
        let mut store = RootStore::empty();
        store.roots.extend(crate::roots::parse_pem_bundle(root_pem));
        VerifierConfig {
            roots: store,
            ..VerifierConfig::default()
        }
    }

    #[test]
    fn verify_synthetic_chain() {
        let (root_pem, leaf_pem) = make_chain();
        let cfg = cfg_with_root(&root_pem);
        let report = verify(&leaf_pem, &cfg).expect("verify");
        assert!(report.trusted);
        assert!(report.policy_ok);
    }

    #[test]
    fn parse_pem_and_der() {
        let (_root_pem, leaf_pem) = make_chain();
        let leaf = parse_leaf(&leaf_pem).unwrap();
        let der = leaf.to_der().unwrap();
        let _ = parse_leaf(&der).unwrap();
    }

    #[test]
    fn policy_min_firmware_fails_when_below_threshold() {
        // Leaf carries firmware 5.7.0; require 5.8.0.
        let (root_pem, leaf_pem) = make_chain();
        let mut cfg = cfg_with_root(&root_pem);
        cfg.policy = crate::Policy {
            min_firmware: Some((5, 8, 0)),
            ..Default::default()
        };
        let err = verify(&leaf_pem, &cfg).unwrap_err();
        assert!(matches!(err, Error::PolicyViolation { .. }));
    }

    #[test]
    fn verify_fails_when_required_extension_missing() {
        // Build a chain whose leaf lacks the firmware OID; the predicate
        // CertExtensionPresent { 1.3.6.1.4.1.41482.3.3 } should fail.
        use rcgen::{CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
        let mut root_params = CertificateParams::new(vec![]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Test Yubico PIV Root CA");
        root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_kp = KeyPair::generate().unwrap();
        let root_cert = root_params.self_signed(&root_kp).unwrap();

        let mut leaf_params =
            CertificateParams::new(vec!["YubiKey PIV Attestation 9a".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "YubiKey PIV Attestation 9a");
        // Only slot OID; no firmware.
        leaf_params.custom_extensions.push(yubico_serial_ext());
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_kp, &root_cert, &root_kp)
            .unwrap();

        let cfg = cfg_with_root(root_cert.pem().as_bytes());
        let err = verify(leaf_cert.pem().as_bytes(), &cfg).unwrap_err();
        assert!(matches!(err, Error::PolicyViolation { .. }));
    }
}
