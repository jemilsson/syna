//! age / age-plugin recipient handling.
//!
//! Supported bech32 HRPs:
//! - `age1yubikey1...` (`age-plugin-yubikey`, P-256)
//! - `age1tpm1...` (`age-plugin-tpm`, P-256)
//! - `age1pq1...` (`age` 1.3 hybrid ML-KEM-768 + X25519)
//! - `age1tagpq1...` (`age-plugin-tag` hybrid ML-KEM-768 + P-256)
//! - `age1tag1...` (`age-plugin-tag` P-256)
//! - `age1...` (native age X25519)
//!
//! Recipients carry only the public key; hardware attestation must be supplied
//! separately (as a `.syna` CBOR bundle or raw cert). `verify(recipient,
//! attestation, cfg)` binds the recipient pubkey to the attested hardware key,
//! verifies the attestation, and evaluates `cfg.policy.key_policy` on the age
//! recipient.

use crate::bundle::{AttestationBundle, Payload};
use crate::key_policy::{classify_age_recipient, Bech32Unlimited, KeyPolicy};
use crate::{AttestationReport, Error, Family, VerifierConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeRecipientKind {
    YubiKey,
    Tpm,
    Pq,
    TagPq,
    Tag,
    Native,
}

#[derive(Debug, Clone)]
pub struct ParsedAgeRecipient {
    pub kind: AgeRecipientKind,
    /// Raw decoded payload (HRP-stripped, debech32'd, no checksum).
    /// For age-plugin-yubikey this is a tag (4 bytes) + compressed P-256 point (33 bytes).
    /// For age-plugin-tpm this ends with the 33-byte compressed P-256 point.
    pub payload: Vec<u8>,
}

pub fn sniff(input: &str) -> Option<AgeRecipientKind> {
    let s = input.trim();
    if s.starts_with("age1yubikey1") {
        Some(AgeRecipientKind::YubiKey)
    } else if s.starts_with("age1tpm1") {
        Some(AgeRecipientKind::Tpm)
    } else if s.starts_with("age1tagpq1") {
        Some(AgeRecipientKind::TagPq)
    } else if s.starts_with("age1pq1") {
        Some(AgeRecipientKind::Pq)
    } else if s.starts_with("age1tag1") {
        Some(AgeRecipientKind::Tag)
    } else if s.starts_with("age1") {
        Some(AgeRecipientKind::Native)
    } else {
        None
    }
}

pub fn parse_recipient(input: &str) -> Result<ParsedAgeRecipient, Error> {
    use bech32::primitives::decode::CheckedHrpstring;
    let s = input.trim();
    let parsed = CheckedHrpstring::new::<Bech32Unlimited>(s)
        .map_err(|e| Error::Parse(format!("age recipient bech32: {e}")))?;
    let hrp = parsed.hrp();
    let kind = match hrp.as_str() {
        "age1yubikey" => AgeRecipientKind::YubiKey,
        "age1tpm" => AgeRecipientKind::Tpm,
        "age1pq" => AgeRecipientKind::Pq,
        "age1tagpq" => AgeRecipientKind::TagPq,
        "age1tag" => AgeRecipientKind::Tag,
        "age" => AgeRecipientKind::Native,
        other => {
            return Err(Error::Parse(format!(
                "unrecognized age recipient HRP: {other}"
            )))
        }
    };
    let payload: Vec<u8> = parsed.byte_iter().collect();
    Ok(ParsedAgeRecipient { kind, payload })
}

/// Bare-recipient guidance error. Use when the user passes an `age1*` string
/// without a paired attestation file.
pub fn bare_recipient_error(kind: AgeRecipientKind) -> Error {
    let cmd = match kind {
        AgeRecipientKind::YubiKey => {
            "ykman piv keys attest <slot> attest.pem (then re-run with --attestation attest.pem)"
        }
        AgeRecipientKind::Tpm => {
            "syna export fafnir / tpm2_certify ... (supply a .syna bundle via --attestation)"
        }
        AgeRecipientKind::Pq | AgeRecipientKind::TagPq | AgeRecipientKind::Tag | AgeRecipientKind::Native => {
            "supply a paired .syna attestation bundle via --attestation, or use `syna check-key` for key-policy checks"
        }
    };
    Error::PolicyViolation {
        reason: format!(
            "age recipient does not embed an attestation; supply one separately: {cmd}"
        ),
    }
}

fn inner_cfg_for_age(cfg: &VerifierConfig) -> VerifierConfig {
    let mut inner_policy = cfg.policy.clone();
    inner_policy.key_policy = KeyPolicy::permissive();
    VerifierConfig {
        roots: cfg.roots.clone(),
        at: cfg.at,
        require_pubkey_matches: None,
        fido_mds: cfg.fido_mds.clone(),
        fetch_intermediates: cfg.fetch_intermediates,
        no_online: cfg.no_online,
        policy: inner_policy,
        extra_aaguids_allowed: cfg.extra_aaguids_allowed.clone(),
        allow_unknown_recipe: cfg.allow_unknown_recipe,
    }
}

/// Bundle composition mode: confirms the recipient pubkey matches the
/// attested hardware key, verifies the attestation (`.syna` bundle or raw
/// cert), and enforces `cfg.policy.key_policy` against the age recipient.
pub fn verify(
    recipient: &str,
    attestation: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let recipient_key_info = classify_age_recipient(recipient)?;
    let parsed = parse_recipient(recipient)?;
    let inner_cfg = inner_cfg_for_age(cfg);

    match parsed.kind {
        AgeRecipientKind::YubiKey => {
            if crate::bundle::looks_like_bundle(attestation) {
                let bundle = AttestationBundle::from_cbor(attestation)?;
                let leaf_bytes = match &bundle.payload {
                    Payload::YubikeyPiv { leaf, .. } => leaf.as_slice(),
                    _ => {
                        return Err(Error::PolicyViolation {
                            reason: format!(
                                "age1yubikey1 recipient requires a yubikey_piv attestation bundle, got `{}`",
                                bundle.family
                            ),
                        });
                    }
                };
                let leaf = parse_leaf(leaf_bytes)?;
                let cert_spki = der::Encode::to_der(&leaf.tbs_certificate.subject_public_key_info)
                    .map_err(|e| Error::Parse(e.to_string()))?;
                check_p256_compressed_binding(&parsed.payload, &cert_spki)?;
                let mut report = crate::bundle::verify_bundle(&bundle, &inner_cfg)?;
                report.finalize_with_policy(
                    cfg,
                    Some(&cert_spki),
                    None,
                    Some(recipient_key_info),
                )?;
                return Ok(report);
            }

            let leaf = parse_leaf(attestation)?;
            let cert_spki = der::Encode::to_der(&leaf.tbs_certificate.subject_public_key_info)
                .map_err(|e| Error::Parse(e.to_string()))?;
            check_p256_compressed_binding(&parsed.payload, &cert_spki)?;
            #[cfg(feature = "yubikey")]
            {
                let mut report = crate::yubikey_piv::verify(attestation, &inner_cfg)?;
                report.finalize_with_policy(
                    cfg,
                    Some(&cert_spki),
                    None,
                    Some(recipient_key_info),
                )?;
                Ok(report)
            }
            #[cfg(not(feature = "yubikey"))]
            {
                let _ = (cfg, inner_cfg, recipient_key_info);
                Err(Error::Unimplemented("yubikey feature disabled"))
            }
        }
        AgeRecipientKind::Tpm => {
            if crate::bundle::looks_like_bundle(attestation) {
                let bundle = AttestationBundle::from_cbor(attestation)?;
                let tpm_payload = match &bundle.payload {
                    Payload::Tpm2(t) | Payload::Fafnir(t) => t,
                    _ => {
                        return Err(Error::PolicyViolation {
                            reason: format!(
                                "age1tpm1 recipient requires a tpm2/fafnir attestation bundle, got `{}`",
                                bundle.family
                            ),
                        });
                    }
                };
                #[cfg(feature = "tpm2")]
                {
                    let user_key = crate::tpm2::public::parse_tpm2b_public(&tpm_payload.user_key)?;
                    let user_spki = crate::tpm2::build_spki_from_user_key(&user_key)?;
                    check_p256_compressed_binding(&parsed.payload, &user_spki)?;
                    let mut report = crate::bundle::verify_bundle(&bundle, &inner_cfg)?;
                    report.finalize_with_policy(
                        cfg,
                        Some(&user_spki),
                        None,
                        Some(recipient_key_info),
                    )?;
                    return Ok(report);
                }
                #[cfg(not(feature = "tpm2"))]
                {
                    let _ = (tpm_payload, inner_cfg, recipient_key_info);
                    return Err(Error::Unimplemented("tpm2 feature disabled"));
                }
            }
            #[cfg(feature = "tpm2")]
            {
                crate::tpm2::verify(attestation, cfg)
            }
            #[cfg(not(feature = "tpm2"))]
            {
                let _ = (cfg, attestation, inner_cfg, recipient_key_info);
                Err(Error::Unimplemented("tpm2 feature disabled"))
            }
        }
        AgeRecipientKind::Pq
        | AgeRecipientKind::TagPq
        | AgeRecipientKind::Tag
        | AgeRecipientKind::Native => {
            if !crate::bundle::looks_like_bundle(attestation) {
                return Err(Error::PolicyViolation {
                    reason: "age recipient verification requires a .syna attestation bundle".into(),
                });
            }
            let bundle = AttestationBundle::from_cbor(attestation)?;
            let spki = extract_bundle_subject_spki(&bundle)?;
            let is_hybrid = match parsed.kind {
                AgeRecipientKind::Tag => {
                    if parsed.payload.len() != 33 {
                        return Err(Error::Parse(format!(
                            "age1tag1 recipient payload must be 33 bytes, got {}",
                            parsed.payload.len()
                        )));
                    }
                    check_p256_compressed_binding(&parsed.payload, &spki)?;
                    false
                }
                AgeRecipientKind::TagPq => {
                    if parsed.payload.len() != 1249 {
                        return Err(Error::Parse(format!(
                            "age1tagpq1 recipient payload must be 1249 bytes (1184 + 65), got {}",
                            parsed.payload.len()
                        )));
                    }
                    check_p256_uncompressed_binding(&parsed.payload[1184..1249], &spki)?;
                    true
                }
                AgeRecipientKind::Pq => {
                    if parsed.payload.len() != 1216 {
                        return Err(Error::Parse(format!(
                            "age1pq1 recipient payload must be 1216 bytes (1184 + 32), got {}",
                            parsed.payload.len()
                        )));
                    }
                    check_x25519_binding(&parsed.payload[1184..1216], &spki)?;
                    true
                }
                AgeRecipientKind::Native => {
                    if parsed.payload.len() != 32 {
                        return Err(Error::Parse(format!(
                            "age1 recipient payload must be 32 bytes, got {}",
                            parsed.payload.len()
                        )));
                    }
                    check_x25519_binding(&parsed.payload, &spki)?;
                    false
                }
                _ => unreachable!(),
            };
            let mut report = crate::bundle::verify_bundle(&bundle, &inner_cfg)?;
            report.finalize_with_policy(cfg, Some(&spki), None, Some(recipient_key_info))?;
            if is_hybrid {
                if report.details.is_null() {
                    report.details = serde_json::json!({});
                }
                if let Some(obj) = report.details.as_object_mut() {
                    obj.insert(
                        "attestation_scope".into(),
                        serde_json::json!("classical_component_of_hybrid"),
                    );
                }
            }
            Ok(report)
        }
    }
}

/// Extract the attested subject public key (DER `SubjectPublicKeyInfo`) from a
/// `.syna` [`AttestationBundle`].
pub fn extract_bundle_subject_spki(bundle: &AttestationBundle) -> Result<Vec<u8>, Error> {
    match &bundle.payload {
        Payload::YubikeyPiv { leaf, .. }
        | Payload::OpenPgp { leaf, .. }
        | Payload::YubiHsm { leaf, .. }
        | Payload::AndroidKey { leaf, .. } => {
            let cert = parse_leaf(leaf)?;
            der::Encode::to_der(&cert.tbs_certificate.subject_public_key_info)
                .map_err(|e| Error::Parse(e.to_string()))
        }
        Payload::AppleSe { chain } => {
            let first = chain
                .first()
                .ok_or_else(|| Error::Parse("Apple SE bundle chain is empty".into()))?;
            let cert = parse_leaf(first)?;
            der::Encode::to_der(&cert.tbs_certificate.subject_public_key_info)
                .map_err(|e| Error::Parse(e.to_string()))
        }
        Payload::Tpm2(t) | Payload::Fafnir(t) => {
            #[cfg(feature = "tpm2")]
            {
                let uk = crate::tpm2::public::parse_tpm2b_public(&t.user_key)?;
                crate::tpm2::build_spki_from_user_key(&uk)
            }
            #[cfg(not(feature = "tpm2"))]
            {
                let _ = t;
                Err(Error::Unimplemented("tpm2 feature disabled"))
            }
        }
        Payload::U2f {
            register_response, ..
        } => {
            #[cfg(feature = "fido")]
            {
                use p256::pkcs8::EncodePublicKey;
                let parsed = crate::u2f::parse_register_response(register_response)?;
                let pk = p256::PublicKey::from_sec1_bytes(&parsed.public_key)
                    .map_err(|e| Error::Parse(format!("u2f user P-256 pubkey: {e}")))?;
                let spki = pk
                    .to_public_key_der()
                    .map_err(|e| Error::Parse(format!("u2f user P-256 SPKI: {e}")))?;
                Ok(spki.as_bytes().to_vec())
            }
            #[cfg(not(feature = "fido"))]
            {
                let _ = register_response;
                Err(Error::Unimplemented("fido feature disabled"))
            }
        }
        _ => Err(Error::PolicyViolation {
            reason: format!(
                "bundle family `{}` cannot bind to an age recipient SPKI",
                bundle.family
            ),
        }),
    }
}

fn parse_leaf(bytes: &[u8]) -> Result<x509_cert::Certificate, Error> {
    use der::Decode;
    if let Ok(c) = x509_cert::Certificate::from_der(bytes) {
        return Ok(c);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            use der::DecodePem;
            return x509_cert::Certificate::from_pem(bytes)
                .map_err(|e| Error::Parse(format!("attestation leaf PEM: {e}")));
        }
    }
    Err(Error::Parse(
        "attestation file is neither DER nor PEM certificate".into(),
    ))
}

fn check_p256_compressed_binding(payload: &[u8], spki_der: &[u8]) -> Result<(), Error> {
    if payload.len() < 33 {
        return Err(Error::Parse(format!(
            "age recipient payload too short for compressed P-256 point: {} bytes",
            payload.len()
        )));
    }
    let pt = &payload[payload.len() - 33..];
    if pt[0] != 0x02 && pt[0] != 0x03 {
        return Err(Error::Parse(
            "age recipient payload does not end with a compressed P-256 point".into(),
        ));
    }
    use der::Decode;
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| Error::Parse(format!("attested SPKI DER: {e}")))?;
    let pk = crate::key_policy::p256_public_key_from_spki(&spki).map_err(|e| {
        Error::PolicyViolation {
            reason: format!("attested key is not P-256 for age recipient binding: {e}"),
        }
    })?;
    let compressed = pk.to_encoded_point(true);
    if compressed.as_bytes() != pt {
        return Err(Error::PolicyViolation {
            reason: "age recipient compressed P-256 pubkey does not match attested key SPKI".into(),
        });
    }
    Ok(())
}

fn check_p256_uncompressed_binding(point65: &[u8], spki_der: &[u8]) -> Result<(), Error> {
    if point65.len() != 65 || point65[0] != 0x04 {
        return Err(Error::Parse(
            "age1tagpq1 classical component is not a 65-byte uncompressed P-256 point".into(),
        ));
    }
    use der::Decode;
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| Error::Parse(format!("attested SPKI DER: {e}")))?;
    let pk = crate::key_policy::p256_public_key_from_spki(&spki).map_err(|e| {
        Error::PolicyViolation {
            reason: format!("attested key is not P-256 for age1tagpq1 binding: {e}"),
        }
    })?;
    let uncompressed = pk.to_encoded_point(false);
    if uncompressed.as_bytes() != point65 {
        return Err(Error::PolicyViolation {
            reason: "age1tagpq1 P-256 pubkey does not match attested key SPKI".into(),
        });
    }
    Ok(())
}

fn check_x25519_binding(pk32: &[u8], spki_der: &[u8]) -> Result<(), Error> {
    use der::Decode;
    if pk32.len() != 32 {
        return Err(Error::Parse(format!(
            "X25519 age recipient component must be 32 bytes, got {}",
            pk32.len()
        )));
    }
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| Error::Parse(format!("attested SPKI DER: {e}")))?;
    const OID_X25519: const_oid::ObjectIdentifier =
        const_oid::ObjectIdentifier::new_unwrap("1.3.101.110");
    if spki.algorithm.oid != OID_X25519 {
        return Err(Error::PolicyViolation {
            reason: format!(
                "attested key algorithm OID {} is not X25519 (1.3.101.110) for age recipient binding",
                spki.algorithm.oid
            ),
        });
    }
    if spki.subject_public_key.as_bytes() != Some(pk32) {
        return Err(Error::PolicyViolation {
            reason: "age X25519 pubkey does not match attested key SPKI".into(),
        });
    }
    Ok(())
}

pub fn family_for(kind: AgeRecipientKind) -> Family {
    match kind {
        AgeRecipientKind::YubiKey => Family::YubikeyPiv,
        AgeRecipientKind::Tpm => Family::Tpm2,
        AgeRecipientKind::Pq
        | AgeRecipientKind::TagPq
        | AgeRecipientKind::Tag
        | AgeRecipientKind::Native => Family::YubikeyPiv,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_recognizes_prefixes() {
        assert_eq!(sniff("age1yubikey1qabc"), Some(AgeRecipientKind::YubiKey));
        assert_eq!(sniff("age1tpm1qxyz"), Some(AgeRecipientKind::Tpm));
        assert_eq!(sniff("age1pq1qxyz"), Some(AgeRecipientKind::Pq));
        assert_eq!(sniff("age1tagpq1qxyz"), Some(AgeRecipientKind::TagPq));
        assert_eq!(sniff("age1tag1qxyz"), Some(AgeRecipientKind::Tag));
        assert_eq!(sniff("age1qfoo"), Some(AgeRecipientKind::Native));
        assert_eq!(sniff("not-age"), None);
    }

    #[test]
    fn bare_recipient_error_mentions_attestation() {
        let e = bare_recipient_error(AgeRecipientKind::YubiKey);
        let msg = format!("{e}");
        assert!(msg.contains("attestation"));
    }
}
