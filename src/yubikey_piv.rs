//! YubiKey PIV slot attestation verifier.
//!
//! Input: leaf attestation cert (PEM or DER) emitted by `ykman piv keys attest <slot>`.
//! Optional intermediate (typically the per-device cert in slot f9) is supplied via
//! `extra_intermediates`; without it, chain build will fail unless the user installs the
//! intermediate via `--intermediates-dir`.

use crate::oids::{
    YUBICO_CSPN, YUBICO_FIPS, YUBICO_FIRMWARE, YUBICO_FORMFACTOR, YUBICO_PIN_TOUCH_POLICY,
    YUBICO_SERIAL,
};
use crate::{chain, AttestationReport, Error, Family, VerifierConfig};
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
                // 3 raw bytes major.minor.patch (per Yubico PIV attestation spec).
                if val.len() >= 3 {
                    p.firmware = Some((val[0], val[1], val[2]));
                }
            }
            o if o == YUBICO_SERIAL => {
                // ASN.1 INTEGER.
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
                // OCTET STRING of two bytes: pin_policy, touch_policy.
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
    // Slot is encoded in the subject CN as "YubiKey PIV Attestation 9a" etc.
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

pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_extras(input, &[], cfg)
}

pub fn verify_with_extras(
    input: &[u8],
    extra_intermediates: &[Certificate],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let leaf = parse_leaf(input)?;
    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let mut report = AttestationReport::new(Family::YubikeyPiv);

    let chain_certs = chain::build_and_verify(&leaf, extra_intermediates, &cfg.roots, at)?;
    report.trusted = true;

    let policy = extract_policy(&leaf);

    // Populate cross-cutting verdicts from the Yubico OID bytes.
    // Touch policy values: 1 = never, 2 = always, 3 = cached.
    // PIN policy values:   1 = never, 2 = once, 3 = always.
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

    // Policy enforcement (non-presence/UV).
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
    report.policy_ok = true;

    report.details = serde_json::json!({
        "policy": policy,
        "chain_len": chain_certs.len(),
        "subject": leaf.tbs_certificate.subject.to_string(),
        "issuer": leaf.tbs_certificate.issuer.to_string(),
    });
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roots::RootStore;

    fn make_chain() -> (Vec<u8>, Vec<u8>) {
        // Synthetic root CA + leaf using rcgen.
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
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_kp, &root_cert, &root_kp)
            .unwrap();
        let leaf_pem = leaf_cert.pem();
        (root_pem.into_bytes(), leaf_pem.into_bytes())
    }

    #[test]
    fn verify_synthetic_chain() {
        let (root_pem, leaf_pem) = make_chain();
        let mut store = RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(&root_pem));
        let cfg = VerifierConfig {
            roots: store,
            ..VerifierConfig::default()
        };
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
    fn policy_min_firmware_fails_without_oid() {
        let (root_pem, leaf_pem) = make_chain();
        let mut store = RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(&root_pem));
        let cfg = VerifierConfig {
            roots: store,
            policy: crate::Policy {
                min_firmware: Some((5, 7, 0)),
                ..Default::default()
            },
            ..VerifierConfig::default()
        };
        let err = verify(&leaf_pem, &cfg).unwrap_err();
        assert!(matches!(err, Error::PolicyViolation { .. }));
    }
}
