//! YubiKey PIV slot attestation verifier.
//!
//! Performs direct typed X.509 chain verification against the scoped
//! [`crate::roots::RootPool::YubicoPiv`] trust store, enforces required
//! Yubico PIV attestation extensions (`YUBICO_SERIAL`, `YUBICO_FIRMWARE`),
//! extracts [`YubicoPivPolicy`], and runs the unified post-verification
//! policy gate (`AttestationReport::finalize_with_policy`).

use crate::chain;
use crate::oids::{
    YUBICO_CSPN, YUBICO_FIPS, YUBICO_FIRMWARE, YUBICO_FORMFACTOR, YUBICO_PIN_TOUCH_POLICY,
    YUBICO_SERIAL,
};
use crate::recipe::ops::{ObjectRef, Op, OpRef};
use crate::roots::RootPool;
use crate::{AttestationReport, Error, Family, VerifierConfig};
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
    let leaf = parse_leaf(input)?;
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let scoped = cfg.roots.scoped(RootPool::YubicoPiv);

    let chain_len = match chain::build_and_verify_allowing_legacy_device_intermediate(
        &leaf,
        extra_intermediates,
        &scoped,
        now,
    ) {
        Ok(c) => c.len(),
        Err(first_err) => {
            #[cfg(feature = "aia")]
            if cfg.fetch_intermediates && !cfg.no_online {
                if let Ok(fetched) = crate::aia::fetch_chain(&leaf, cfg.no_online) {
                    let mut combined = extra_intermediates.to_vec();
                    combined.extend(fetched);
                    chain::build_and_verify_allowing_legacy_device_intermediate(
                        &leaf, &combined, &scoped, now,
                    )?
                    .len()
                } else {
                    return Err(first_err);
                }
            } else {
                return Err(first_err);
            }
            #[cfg(not(feature = "aia"))]
            {
                return Err(first_err);
            }
        }
    };

    let exts = leaf.tbs_certificate.extensions.as_deref().unwrap_or(&[]);
    if !exts.iter().any(|e| e.extn_id == YUBICO_SERIAL) {
        return Err(Error::PolicyViolation {
            reason: format!(
                "YubiKey PIV leaf missing required serial extension ({OID_YUBICO_SERIAL})"
            ),
        });
    }
    if !exts.iter().any(|e| e.extn_id == YUBICO_FIRMWARE) {
        return Err(Error::PolicyViolation {
            reason: format!(
                "YubiKey PIV leaf missing required firmware extension ({OID_YUBICO_FIRMWARE})"
            ),
        });
    }

    let policy = extract_policy(&leaf);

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
    if !errors.is_empty() {
        return Err(Error::PolicyViolation {
            reason: errors.join("; "),
        });
    }

    let capabilities: Vec<&str> = match policy.slot {
        Some(0x9a) => vec!["sign", "auth"],
        Some(0x9c) => vec!["sign"],
        Some(0x9d) => vec!["decrypt"],
        Some(0x9e) => vec!["auth"],
        _ => vec![],
    };

    let mut report = AttestationReport::new(Family::YubikeyPiv);
    report.trusted = true;
    report.policy_ok = true;
    report.fips_attested = policy.fips;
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
    report.details = serde_json::json!({
        "policy": policy,
        "subject": leaf.tbs_certificate.subject.to_string(),
        "issuer": leaf.tbs_certificate.issuer.to_string(),
        "capabilities": capabilities,
        "chain_len": chain_len,
        "proof_kind": "hardware_bound_strong",
    });

    let spki_der = leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| Error::Parse(format!("leaf SPKI DER: {e}")))?;
    report.finalize_with_policy(cfg, Some(&spki_der), None, None)?;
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
        let mut cfg = VerifierConfig {
            roots: store,
            ..VerifierConfig::default()
        };
        cfg.policy.key_policy = crate::key_policy::KeyPolicy::permissive();
        cfg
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

    #[test]
    fn require_fips_rejects_non_fips_and_accepts_fips_oid() {
        use rcgen::{CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};

        // 1. Non-FIPS chain fails when require_fips = true.
        let (root_pem, leaf_pem) = make_chain();
        let mut cfg = cfg_with_root(&root_pem);
        cfg.policy.require_fips = true;
        let err = verify(&leaf_pem, &cfg).unwrap_err();
        assert!(matches!(err, Error::PolicyViolation { .. }));

        // Non-FIPS chain succeeds when require_fips = false, with fips_attested = false.
        cfg.policy.require_fips = false;
        let report_non_fips = verify(&leaf_pem, &cfg).unwrap();
        assert!(!report_non_fips.fips_attested);

        // 2. Chain with Yubico FIPS OID (1.3.6.1.4.1.41482.3.10) succeeds with require_fips = true.
        let mut root_params = CertificateParams::new(vec![]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Test Yubico PIV FIPS Root CA");
        root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_kp = KeyPair::generate().unwrap();
        let root_cert = root_params.self_signed(&root_kp).unwrap();

        let mut leaf_params =
            CertificateParams::new(vec!["YubiKey PIV Attestation 9a".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "YubiKey PIV Attestation 9a");
        leaf_params.custom_extensions.push(yubico_serial_ext());
        leaf_params.custom_extensions.push(yubico_firmware_ext());
        leaf_params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 41482, 3, 10],
                vec![0x05, 0x00],
            ));
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_kp, &root_cert, &root_kp)
            .unwrap();

        let mut fips_cfg = cfg_with_root(root_cert.pem().as_bytes());
        fips_cfg.policy.require_fips = true;
        let report_fips = verify(leaf_cert.pem().as_bytes(), &fips_cfg).expect("FIPS leaf passes");
        assert!(report_fips.trusted);
        assert!(report_fips.policy_ok);
        assert!(report_fips.fips_attested);
    }
}
