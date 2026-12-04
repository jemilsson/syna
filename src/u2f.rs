//! FIDO U2F (CTAP1) register-response attestation verifier.
//!
//! Background: U2F devices (YubiKey 4-series, security keys without FIDO2
//! firmware) produce a per-device attestation at registration time. The
//! response binds a freshly generated P-256 keypair to a vendor-signed
//! attestation cert that chains to a known root (e.g. Yubico U2F Root CA,
//! already bundled in syna).
//!
//! Wire format (FIDO U2F Raw Message Spec, U2F_REGISTER response):
//! ```text
//! 0x05                       reserved
//! publicKey (65)             SEC1 uncompressed P-256: 0x04 || X || Y
//! keyHandleLength (1)        L
//! keyHandle (L)              opaque, device-specific
//! attestationCert (DER)      X.509, length walked via outer SEQUENCE
//! signature (ECDSA-DER)      remainder of the buffer
//! ```
//!
//! The attestation signature is computed by the device over:
//! ```text
//! 0x00 || application_param (32) || challenge_param (32) || keyHandle || publicKey
//! ```
//! where `application_param = SHA-256(appId)` and `challenge_param =
//! SHA-256(clientData)` are what the host sent in the U2F register request.
//! The verifier needs both in the bundle to reconstruct the signed input.
//!
//! Verdict: `HardwareBoundStructural`. The signature + chain prove the
//! device generated the keypair, but there's no liveness round-trip like
//! TPM2 ActivateCredential, so this is structural, not strong.

use crate::chain;
use crate::recipe::ops::{ObjectRef, Op, OpRef};
use crate::roots::RootPool;
use crate::{AttestationReport, Error, Family, VerifierConfig};
use const_oid::ObjectIdentifier;
use der::{Decode, Encode, Reader, SliceReader, Tag};
use sha2::Digest;
use x509_cert::Certificate;

/// `ecdsa-with-SHA256` OID -- the only signature alg U2F devices use.
const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

/// Parsed view of a raw U2F register response.
#[derive(Debug, Clone)]
pub struct U2fRegisterResponse {
    pub public_key: [u8; 65],
    pub key_handle: Vec<u8>,
    pub attestation_cert_der: Vec<u8>,
    pub signature_der: Vec<u8>,
}

pub fn parse_register_response(bytes: &[u8]) -> Result<U2fRegisterResponse, Error> {
    if bytes.len() < 1 + 65 + 1 {
        return Err(Error::Parse("u2f register response too short".into()));
    }
    if bytes[0] != 0x05 {
        return Err(Error::Parse(format!(
            "u2f register response reserved byte: expected 0x05, got 0x{:02x}",
            bytes[0]
        )));
    }
    let mut public_key = [0u8; 65];
    public_key.copy_from_slice(&bytes[1..66]);
    if public_key[0] != 0x04 {
        return Err(Error::Parse(
            "u2f public key not SEC1 uncompressed (0x04 prefix)".into(),
        ));
    }
    let kh_len = bytes[66] as usize;
    let kh_start = 67usize;
    let kh_end = kh_start + kh_len;
    if kh_end > bytes.len() {
        return Err(Error::Parse(format!(
            "u2f keyHandle length {kh_len} exceeds buffer ({} bytes left)",
            bytes.len() - kh_start
        )));
    }
    let key_handle = bytes[kh_start..kh_end].to_vec();

    // Walk the X.509 SEQUENCE TLV to find attestation cert length.
    let cert_len = peek_der_sequence_len(&bytes[kh_end..])?;
    let cert_start = kh_end;
    let cert_end = cert_start + cert_len;
    if cert_end > bytes.len() {
        return Err(Error::Parse(format!(
            "u2f attestation cert length {cert_len} exceeds buffer"
        )));
    }
    let attestation_cert_der = bytes[cert_start..cert_end].to_vec();

    // Signature is the remainder.
    let signature_der = bytes[cert_end..].to_vec();
    if signature_der.is_empty() {
        return Err(Error::Parse("u2f signature missing".into()));
    }
    // Sanity-check: signature should also parse as a DER SEQUENCE.
    let sig_len = peek_der_sequence_len(&signature_der)?;
    if sig_len != signature_der.len() {
        return Err(Error::Parse(format!(
            "u2f signature DER length mismatch: outer {sig_len}, buffer {}",
            signature_der.len()
        )));
    }
    Ok(U2fRegisterResponse {
        public_key,
        key_handle,
        attestation_cert_der,
        signature_der,
    })
}

/// Read the total length (header + body) of a top-level DER `SEQUENCE`.
fn peek_der_sequence_len(buf: &[u8]) -> Result<usize, Error> {
    let r = SliceReader::new(buf).map_err(|e| Error::Parse(format!("der reader: {e}")))?;
    let header = r
        .peek_header()
        .map_err(|e| Error::Parse(format!("der peek header: {e}")))?;
    if header.tag != Tag::Sequence {
        return Err(Error::Parse(format!(
            "expected DER SEQUENCE, got tag {:?}",
            header.tag
        )));
    }
    let header_len: u32 = header
        .encoded_len()
        .map_err(|e| Error::Parse(format!("der header len: {e}")))?
        .into();
    let body_len: u32 = header.length.into();
    Ok(header_len as usize + body_len as usize)
}

/// Construct the U2F register signing input that the device signed:
/// `0x00 || application_param || challenge_param || keyHandle || publicKey`.
pub fn signed_message(
    application_param: &[u8],
    challenge_param: &[u8],
    key_handle: &[u8],
    public_key: &[u8; 65],
) -> Result<Vec<u8>, Error> {
    if application_param.len() != 32 {
        return Err(Error::Parse(format!(
            "application_param must be 32 bytes (got {})",
            application_param.len()
        )));
    }
    if challenge_param.len() != 32 {
        return Err(Error::Parse(format!(
            "challenge_param must be 32 bytes (got {})",
            challenge_param.len()
        )));
    }
    let mut out = Vec::with_capacity(1 + 32 + 32 + key_handle.len() + 65);
    out.push(0x00);
    out.extend_from_slice(application_param);
    out.extend_from_slice(challenge_param);
    out.extend_from_slice(key_handle);
    out.extend_from_slice(public_key);
    Ok(out)
}

/// Convenience: hash a string `appId` (or any byte slice) into the
/// 32-byte `application_param` the device signed.
pub fn hash_param(input: &[u8]) -> [u8; 32] {
    let d = sha2::Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Build the canonical U2F op recipe for a parsed register response and
/// the 32-byte application_param / challenge_param the device signed over.
/// Single source of truth shared by `verify` and the `bundle pack u2f`
/// CLI handler -- duplicating the recipe construction would create a
/// silent divergence between pack and verify on any future change.
pub fn synthesize_recipe(
    parsed: &U2fRegisterResponse,
    application_param: &[u8; 32],
    challenge_param: &[u8; 32],
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    let leaf = Certificate::from_der(&parsed.attestation_cert_der)
        .map_err(|e| Error::Parse(format!("u2f leaf DER: {e}")))?;
    let spki_der = leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| Error::Parse(format!("u2f spki DER: {e}")))?;
    let signed = signed_message(
        application_param,
        challenge_param,
        &parsed.key_handle,
        &parsed.public_key,
    )?;

    // Object table:
    //   0: leaf cert DER
    //   1: signed message bytes
    //   2: signature DER
    //   3: leaf SPKI DER
    let objects: Vec<Vec<u8>> = vec![
        parsed.attestation_cert_der.clone(),
        signed,
        parsed.signature_der.clone(),
        spki_der,
    ];
    let ops = vec![
        Op::X509Chain {
            leaf: ObjectRef(0),
            intermediates: vec![],
            to_root_set: "yubico-fido-u2f".into(),
        },
        Op::LoadSpki {
            bytes: ObjectRef(3),
        },
        Op::SignatureVerify {
            data: ObjectRef(1),
            sig: ObjectRef(2),
            spki_from: OpRef(1),
            alg_oid: ECDSA_WITH_SHA256.into(),
        },
    ];
    Ok((objects, ops))
}

fn coerce_param32(label: &str, b: &[u8]) -> Result<[u8; 32], Error> {
    if b.len() != 32 {
        return Err(Error::Parse(format!(
            "u2f {label} must be 32 bytes (got {})",
            b.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}

/// Verify a U2F register response directly against the scoped Yubico U2F root pool.
pub fn verify(
    register_response: &[u8],
    application_param: &[u8],
    challenge_param: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let parsed = parse_register_response(register_response)?;
    let app_param = coerce_param32("application_param", application_param)?;
    let chal_param = coerce_param32("challenge_param", challenge_param)?;
    let leaf = Certificate::from_der(&parsed.attestation_cert_der)
        .map_err(|e| Error::Parse(format!("u2f leaf DER: {e}")))?;

    let scoped = cfg.roots.scoped(RootPool::YubicoFidoU2f);
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let chain_len = chain::build_and_verify_allowing_pinned_leaf(&leaf, &[], &scoped, now)?.len();

    let signed = signed_message(
        &app_param,
        &chal_param,
        &parsed.key_handle,
        &parsed.public_key,
    )?;
    let sig_oid = ObjectIdentifier::new_unwrap(ECDSA_WITH_SHA256);
    chain::verify_signature(
        &signed,
        &parsed.signature_der,
        &leaf.tbs_certificate.subject_public_key_info,
        sig_oid,
        None,
    )?;

    use p256::pkcs8::EncodePublicKey;
    let user_pk = p256::PublicKey::from_sec1_bytes(&parsed.public_key)
        .map_err(|e| Error::Parse(format!("u2f user P-256 pubkey: {e}")))?;
    let user_spki_der = user_pk
        .to_public_key_der()
        .map_err(|e| Error::Parse(format!("u2f user P-256 SPKI: {e}")))?;

    let mut report = AttestationReport::new(Family::U2f);
    report.trusted = true;
    report.policy_ok = true;
    report.details = serde_json::json!({
        "key_handle_hex": hex::encode(&parsed.key_handle),
        "chain_len": chain_len,
        "proof_kind": "hardware_bound_structural",
    });
    report.finalize_with_policy(cfg, Some(user_spki_der.as_bytes()), None, None)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reject responses missing the leading 0x05 reserved byte.
    #[test]
    fn parse_rejects_bad_reserved() {
        let bad = vec![0x06; 200];
        assert!(parse_register_response(&bad).is_err());
    }

    /// Reject responses with a short keyHandle that would underrun.
    #[test]
    fn parse_rejects_short() {
        let mut buf = vec![0x05];
        buf.extend_from_slice(&[0x04u8; 65]);
        buf.push(200); // claim 200-byte keyHandle in a tiny buffer
        assert!(parse_register_response(&buf).is_err());
    }

    /// signed_message rejects wrong-length params.
    #[test]
    fn signed_message_param_length() {
        let pk = [0u8; 65];
        assert!(signed_message(&[0u8; 31], &[0u8; 32], b"kh", &pk).is_err());
        assert!(signed_message(&[0u8; 32], &[0u8; 33], b"kh", &pk).is_err());
        assert!(signed_message(&[0u8; 32], &[0u8; 32], b"kh", &pk).is_ok());
    }
}
