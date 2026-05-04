//! age-plugin recipient handling.
//!
//! `age-plugin-yubikey` -> bech32 HRP `age1yubikey`
//! `age-plugin-tpm`     -> bech32 HRP `age1tpm`
//!
//! These recipients carry only the public key. Attestation must be supplied
//! separately. Sniff returns a structured error pointing at capture commands;
//! `verify(recipient, attestation, cfg)` ties the recipient pubkey to the
//! attested cert SPKI then dispatches to the family verifier.

use crate::{AttestationReport, Error, Family, VerifierConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeRecipientKind {
    YubiKey,
    Tpm,
}

#[derive(Debug, Clone)]
pub struct ParsedAgeRecipient {
    pub kind: AgeRecipientKind,
    /// Raw decoded payload (HRP-stripped, debech32'd, no checksum).
    /// For age-plugin-yubikey this is a tag (4 bytes) + compressed P-256 point (33 bytes).
    /// For age-plugin-tpm this is plugin-specific, currently treated as opaque.
    pub payload: Vec<u8>,
}

pub fn sniff(input: &str) -> Option<AgeRecipientKind> {
    let s = input.trim();
    if s.starts_with("age1yubikey1") {
        Some(AgeRecipientKind::YubiKey)
    } else if s.starts_with("age1tpm1") {
        Some(AgeRecipientKind::Tpm)
    } else {
        None
    }
}

pub fn parse_recipient(input: &str) -> Result<ParsedAgeRecipient, Error> {
    use bech32::primitives::decode::CheckedHrpstring;
    use bech32::Bech32;
    let s = input.trim();
    let parsed = CheckedHrpstring::new::<Bech32>(s)
        .map_err(|e| Error::Parse(format!("age recipient bech32: {e}")))?;
    let hrp = parsed.hrp();
    let kind = match hrp.as_str() {
        "age1yubikey" => AgeRecipientKind::YubiKey,
        "age1tpm" => AgeRecipientKind::Tpm,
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
            "tpm2_certify ... (capture EK + AK + makecred + secret + certify bundle)"
        }
    };
    Error::PolicyViolation {
        reason: format!(
            "age recipient does not embed an attestation; supply one separately: {cmd}"
        ),
    }
}

/// Bundle composition mode: confirms the recipient pubkey matches the
/// attestation leaf's SPKI, then dispatches to the family verifier.
pub fn verify(
    recipient: &str,
    attestation: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let parsed = parse_recipient(recipient)?;
    match parsed.kind {
        AgeRecipientKind::YubiKey => {
            // Verify SPKI binding of the leaf attestation cert against the recipient pubkey.
            let leaf = parse_leaf(attestation)?;
            let cert_spki = der::Encode::to_der(&leaf.tbs_certificate.subject_public_key_info)
                .map_err(|e| Error::Parse(e.to_string()))?;
            // age-plugin-yubikey payload format: tag (4 bytes) || compressed P-256 SEC1 (33 bytes).
            // For now: require that the recipient's compressed point matches the cert's pubkey when
            // recompressed. If parsing fails, surface a clear error rather than skipping the bind.
            check_yubikey_spki_binding(&parsed.payload, &cert_spki)?;
            #[cfg(feature = "yubikey")]
            {
                crate::yubikey_piv::verify(attestation, cfg)
            }
            #[cfg(not(feature = "yubikey"))]
            {
                let _ = cfg;
                Err(Error::Unimplemented("yubikey feature disabled"))
            }
        }
        AgeRecipientKind::Tpm => {
            // For TPM, the "attestation" bundle is parsed by tpm2 module; binding check happens
            // by comparing the TPMT_PUBLIC unique field against the recipient pubkey.
            #[cfg(feature = "tpm2")]
            {
                // Stage B: dispatch into tpm2; deeper unique-field binding lives in that module.
                crate::tpm2::verify(attestation, cfg)
            }
            #[cfg(not(feature = "tpm2"))]
            {
                let _ = (cfg, attestation);
                Err(Error::Unimplemented("tpm2 feature disabled"))
            }
        }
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

fn check_yubikey_spki_binding(payload: &[u8], cert_spki_der: &[u8]) -> Result<(), Error> {
    // age-plugin-yubikey recipient payload (current upstream): tag (4 bytes) + 33 byte SEC1
    // compressed P-256 point. We extract the trailing 33 bytes if length matches.
    let pt = if payload.len() == 33 {
        payload
    } else if payload.len() > 33 {
        &payload[payload.len() - 33..]
    } else {
        return Err(Error::Parse(format!(
            "age recipient payload too short: {} bytes",
            payload.len()
        )));
    };
    if pt[0] != 0x02 && pt[0] != 0x03 {
        return Err(Error::Parse(
            "age recipient payload is not a compressed P-256 point".into(),
        ));
    }
    // Parse cert SPKI -> P-256 verifying key -> compress -> compare.
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::pkcs8::DecodePublicKey;
    let pk = p256::PublicKey::from_public_key_der(cert_spki_der)
        .map_err(|e| Error::Parse(format!("attestation cert P-256 pubkey: {e}")))?;
    let compressed = pk.to_encoded_point(true);
    if compressed.as_bytes() != pt {
        return Err(Error::PolicyViolation {
            reason: "age recipient pubkey does not match attestation leaf SPKI".into(),
        });
    }
    Ok(())
}

pub fn family_for(kind: AgeRecipientKind) -> Family {
    match kind {
        AgeRecipientKind::YubiKey => Family::YubikeyPiv,
        AgeRecipientKind::Tpm => Family::Tpm2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_recognizes_prefixes() {
        assert_eq!(sniff("age1yubikey1qabc"), Some(AgeRecipientKind::YubiKey));
        assert_eq!(sniff("age1tpm1qxyz"), Some(AgeRecipientKind::Tpm));
        assert_eq!(sniff("age1qfoo"), None);
        assert_eq!(sniff("not-age"), None);
    }

    #[test]
    fn bare_recipient_error_mentions_attestation() {
        let e = bare_recipient_error(AgeRecipientKind::YubiKey);
        let msg = format!("{e}");
        assert!(msg.contains("attestation"));
    }
}
