//! Android Keystore (StrongBox / TEE-backed) attestation verifier.
//!
//! Android Key Attestation produces an X.509 leaf cert whose chain anchors at
//! one of Google's published "Hardware Attestation Root" certificates. The
//! leaf carries a custom extension at OID `1.3.6.1.4.1.11129.2.1.17`
//! (KeyDescription) encoding:
//!
//! ```asn1
//! KeyDescription ::= SEQUENCE {
//!   attestationVersion         INTEGER,
//!   attestationSecurityLevel   ENUMERATED { Software(0), TrustedEnvironment(1), StrongBox(2) },
//!   keymasterVersion           INTEGER,
//!   keymasterSecurityLevel     ENUMERATED,
//!   attestationChallenge       OCTET STRING,
//!   uniqueId                   OCTET STRING,
//!   softwareEnforced           AuthorizationList,
//!   hardwareEnforced           AuthorizationList,
//! }
//! ```
//!
//! See <https://source.android.com/docs/security/features/keystore/attestation>.
//!
//! This verifier surfaces:
//!   * `attestation_version`
//!   * `attestation_security_level`
//!   * `keymaster_version` / `keymaster_security_level`
//!   * `challenge`
//!   * `key_origin` (decoded from `hardwareEnforced.origin`, tag `[702]`)
//!
//! Verdict policy:
//!   * `attestationSecurityLevel >= TrustedEnvironment` => `HardwareBoundStrong`
//!   * Software-only => `HardwareBoundStructural`
//!
//! Trust roots are the snapshot at `trust-anchors/android-key/` (refreshed
//! from <https://developer.android.com/privacy-and-security/security-key-attestation>).

use crate::chain;
use crate::chain_helpers::{build_x509_chain_recipe, decode_cert_to_der};
use crate::recipe::ops::{Op, OpRef};
use crate::roots::RootPool;
use crate::{AttestationReport, Error, Family, VerifierConfig};
use const_oid::ObjectIdentifier;
use der::{Decode, Encode, Reader, SliceReader, Tag};
use serde_json::json;
use x509_cert::Certificate;

pub const ANDROID_KEY_DESCRIPTION_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct KeyDescription {
    pub attestation_version: i64,
    pub attestation_security_level: i64,
    pub keymaster_version: i64,
    pub keymaster_security_level: i64,
    pub challenge_hex: String,
    /// Origin tag from hardwareEnforced AuthorizationList (KM_TAG_ORIGIN = 702).
    /// 0 = GENERATED, 1 = DERIVED, 2 = IMPORTED, 3 = UNKNOWN, 4 = SECURELY_IMPORTED.
    pub key_origin: Option<i64>,
    /// `rootOfTrust.deviceLocked` from hardwareEnforced AuthorizationList (tag 704).
    pub device_locked: Option<bool>,
    /// `rootOfTrust.verifiedBootState` from hardwareEnforced AuthorizationList (tag 704).
    /// 0 = Verified, 1 = SelfSigned, 2 = Unverified, 3 = Failed.
    pub verified_boot_state: Option<i64>,
}

fn security_level_str(v: i64) -> &'static str {
    match v {
        0 => "software",
        1 => "trusted_environment",
        2 => "strongbox",
        _ => "unknown",
    }
}

/// Build the canonical recipe (object table + ops). Single source of truth
/// shared by `verify` and the `bundle pack android-key` CLI handler.
pub fn synthesize_recipe(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    let (objects, mut ops) = build_x509_chain_recipe(
        leaf_der,
        intermediates_der,
        "google-android-attestation-root",
        "android-key",
    )?;
    ops.push(Op::X509ExtensionPresent {
        chain_from: OpRef(0),
        oid: ANDROID_KEY_DESCRIPTION_OID.to_string(),
        expect: true,
    });
    Ok((objects, ops))
}

/// Verify a single PEM-or-DER leaf with no separate intermediates.
pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_intermediates(input, &[], cfg)
}

pub fn verify_with_intermediates(
    leaf_input: &[u8],
    intermediates_der: &[Vec<u8>],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let leaf_der = decode_cert_to_der(leaf_input, "android-key leaf")?;
    let leaf_cert = Certificate::from_der(&leaf_der)
        .map_err(|e| Error::Parse(format!("android-key leaf parse: {e}")))?;
    let mut intermediates = Vec::with_capacity(intermediates_der.len());
    for (i, d) in intermediates_der.iter().enumerate() {
        let c = Certificate::from_der(d)
            .map_err(|e| Error::Parse(format!("android-key intermediate[{i}] parse: {e}")))?;
        intermediates.push(c);
    }

    let scoped = cfg.roots.scoped(RootPool::AndroidKey);
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let chain_len = chain::build_and_verify(&leaf_cert, &intermediates, &scoped, now)?.len();

    let key_desc = decode_key_description(&leaf_cert)?;

    if !cfg.policy.allow_imported && key_desc.key_origin == Some(2) {
        return Err(Error::PolicyViolation {
            reason: "Android key origin is IMPORTED; pass --allow-imported to allow".into(),
        });
    }
    if cfg.policy.require_generated_on_card
        && key_desc.key_origin.is_some()
        && key_desc.key_origin != Some(0)
    {
        return Err(Error::PolicyViolation {
            reason: format!(
                "Android key origin is {:?}, require GENERATED (0)",
                key_desc.key_origin
            ),
        });
    }

    let strong = key_desc.attestation_security_level >= 1
        && key_desc.keymaster_security_level >= 1
        && key_desc.key_origin == Some(0)
        && key_desc.device_locked == Some(true)
        && key_desc.verified_boot_state == Some(0);

    let proof_kind_str = if strong {
        "hardware_bound_strong"
    } else {
        "hardware_bound_structural"
    };

    let mut report = AttestationReport::new(Family::AndroidKey);
    report.trusted = true;
    report.policy_ok = true;
    report.details = json!({
        "attestation_version": key_desc.attestation_version,
        "attestation_security_level": key_desc.attestation_security_level,
        "attestation_security_level_name": security_level_str(key_desc.attestation_security_level),
        "keymaster_version": key_desc.keymaster_version,
        "keymaster_security_level": key_desc.keymaster_security_level,
        "keymaster_security_level_name": security_level_str(key_desc.keymaster_security_level),
        "challenge_hex": key_desc.challenge_hex,
        "key_origin": key_desc.key_origin,
        "device_locked": key_desc.device_locked,
        "verified_boot_state": key_desc.verified_boot_state,
        "chain_len": chain_len,
        "proof_kind": proof_kind_str,
    });

    let leaf_spki_der = leaf_cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| Error::Parse(format!("android-key leaf SPKI DER: {e}")))?;
    report.finalize_with_policy(cfg, Some(&leaf_spki_der), None, None)?;
    Ok(report)
}

/// Decode the KeyDescription extension from a leaf certificate.
///
/// The decoder is intentionally permissive: it walks the SEQUENCE field by
/// field with a `der::SliceReader`, decoding only the prefix it understands.
/// Future-extensions / unknown trailing fields are tolerated.
pub fn decode_key_description(cert: &Certificate) -> Result<KeyDescription, Error> {
    let exts = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .ok_or_else(|| Error::Parse("android-key: no extensions on leaf".into()))?;
    let ext = exts
        .iter()
        .find(|e| e.extn_id == ANDROID_KEY_DESCRIPTION_OID)
        .ok_or_else(|| {
            Error::Parse(format!(
                "android-key: leaf missing KeyDescription extension {ANDROID_KEY_DESCRIPTION_OID}"
            ))
        })?;
    let body = ext.extn_value.as_bytes();
    parse_key_description_bytes(body)
}

/// Parse a KeyDescription SEQUENCE. Tolerates trailing/unknown fields.
pub(crate) fn parse_key_description_bytes(body: &[u8]) -> Result<KeyDescription, Error> {
    let mut reader = SliceReader::new(body)
        .map_err(|e| Error::Parse(format!("android-key KD: outer reader: {e}")))?;
    let seq_body = decode_seq_body(&mut reader)?;
    let mut r = SliceReader::new(&seq_body)
        .map_err(|e| Error::Parse(format!("android-key KD: inner reader: {e}")))?;

    let mut kd = KeyDescription {
        attestation_version: read_int(&mut r, "attestationVersion")?,
        attestation_security_level: read_enum_or_int(&mut r, "attestationSecurityLevel")?,
        keymaster_version: read_int(&mut r, "keymasterVersion")?,
        keymaster_security_level: read_enum_or_int(&mut r, "keymasterSecurityLevel")?,
        challenge_hex: hex::encode(read_octet_string(&mut r, "attestationChallenge")?),
        key_origin: None,
        device_locked: None,
        verified_boot_state: None,
    };
    let _unique_id = read_octet_string(&mut r, "uniqueId").unwrap_or_default();

    // softwareEnforced / hardwareEnforced -- extract `origin` (tag 702) and
    // `rootOfTrust` (tag 704: deviceLocked, verifiedBootState).
    let _sw = consume_seq(&mut r, "softwareEnforced").unwrap_or_default();
    if let Ok(hw_body) = consume_seq(&mut r, "hardwareEnforced") {
        let (origin, device_locked, verified_boot_state) = parse_hw_enforced_tags(&hw_body);
        kd.key_origin = origin;
        kd.device_locked = device_locked;
        kd.verified_boot_state = verified_boot_state;
    }
    Ok(kd)
}

fn decode_seq_body(reader: &mut SliceReader) -> Result<Vec<u8>, Error> {
    use der::Header;
    let h: Header =
        Header::decode(reader).map_err(|e| Error::Parse(format!("android-key: header: {e}")))?;
    if h.tag != Tag::Sequence {
        return Err(Error::Parse(format!(
            "android-key: expected SEQUENCE got {:?}",
            h.tag
        )));
    }
    let bytes = reader
        .read_slice(h.length)
        .map_err(|e| Error::Parse(format!("android-key: seq body: {e}")))?;
    Ok(bytes.to_vec())
}

fn read_int(r: &mut SliceReader, who: &str) -> Result<i64, Error> {
    use der::Header;
    let h = Header::decode(r).map_err(|e| Error::Parse(format!("{who}: header: {e}")))?;
    if h.tag != Tag::Integer {
        return Err(Error::Parse(format!(
            "{who}: expected INTEGER got {:?}",
            h.tag
        )));
    }
    let bytes = r
        .read_slice(h.length)
        .map_err(|e| Error::Parse(format!("{who}: body: {e}")))?;
    decode_int_bytes(bytes, who)
}

fn read_enum_or_int(r: &mut SliceReader, who: &str) -> Result<i64, Error> {
    use der::Header;
    let h = Header::decode(r).map_err(|e| Error::Parse(format!("{who}: header: {e}")))?;
    if h.tag != Tag::Integer && h.tag != Tag::Enumerated {
        return Err(Error::Parse(format!(
            "{who}: expected INTEGER/ENUMERATED got {:?}",
            h.tag
        )));
    }
    let bytes = r
        .read_slice(h.length)
        .map_err(|e| Error::Parse(format!("{who}: body: {e}")))?;
    decode_int_bytes(bytes, who)
}

fn decode_int_bytes(bytes: &[u8], who: &str) -> Result<i64, Error> {
    if bytes.is_empty() {
        return Err(Error::Parse(format!("{who}: empty INTEGER")));
    }
    if bytes.len() > 8 {
        return Err(Error::Parse(format!("{who}: INTEGER >8 bytes")));
    }
    // Sign-extend.
    let neg = (bytes[0] & 0x80) != 0;
    let mut v: i64 = if neg { -1 } else { 0 };
    for b in bytes {
        v = (v << 8) | (*b as i64 & 0xff);
    }
    Ok(v)
}

fn read_octet_string(r: &mut SliceReader, who: &str) -> Result<Vec<u8>, Error> {
    use der::Header;
    let h = Header::decode(r).map_err(|e| Error::Parse(format!("{who}: header: {e}")))?;
    if h.tag != Tag::OctetString {
        return Err(Error::Parse(format!(
            "{who}: expected OCTET STRING got {:?}",
            h.tag
        )));
    }
    let bytes = r
        .read_slice(h.length)
        .map_err(|e| Error::Parse(format!("{who}: body: {e}")))?;
    Ok(bytes.to_vec())
}

/// Consume a SEQUENCE TLV and return its body bytes. Used to skip past
/// AuthorizationList SEQUENCEs while keeping their contents available.
fn consume_seq(r: &mut SliceReader, who: &str) -> Result<Vec<u8>, Error> {
    use der::Header;
    let h = Header::decode(r).map_err(|e| Error::Parse(format!("{who}: header: {e}")))?;
    if h.tag != Tag::Sequence {
        return Err(Error::Parse(format!(
            "{who}: expected SEQUENCE got {:?}",
            h.tag
        )));
    }
    let bytes = r
        .read_slice(h.length)
        .map_err(|e| Error::Parse(format!("{who}: body: {e}")))?;
    Ok(bytes.to_vec())
}

/// Parse `RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN, verifiedBootState ENUMERATED, ... }`.
fn parse_root_of_trust(content: &[u8]) -> Option<(bool, i64)> {
    let mut outer = SliceReader::new(content).ok()?;
    let seq_body = decode_seq_body(&mut outer).ok()?;
    let mut r = SliceReader::new(&seq_body).ok()?;
    let _vbk = read_octet_string(&mut r, "verifiedBootKey").ok()?;
    let device_locked = bool::decode(&mut r).ok()?;
    let verified_boot_state = read_enum_or_int(&mut r, "verifiedBootState").ok()?;
    Some((device_locked, verified_boot_state))
}

/// Find KM_TAG_ORIGIN (= 702) and KM_TAG_ROOT_OF_TRUST (= 704) inside an
/// AuthorizationList body. Each member is `[tag] EXPLICIT ...` with a
/// context-specific class. The der crate caps `TagNumber` at 30, so we walk
/// raw bytes to handle long-form context tags (`1F` + base-128 multi-byte).
fn parse_hw_enforced_tags(body: &[u8]) -> (Option<i64>, Option<bool>, Option<i64>) {
    let mut origin = None;
    let mut device_locked = None;
    let mut verified_boot_state = None;
    let mut i = 0;
    while i < body.len() {
        let first = body[i];
        i += 1;
        // Decode tag number.
        let class = first & 0xC0;
        let mut tag_num: u32 = (first & 0x1F) as u32;
        if tag_num == 0x1F {
            tag_num = 0;
            loop {
                if i >= body.len() {
                    return (origin, device_locked, verified_boot_state);
                }
                let b = body[i];
                i += 1;
                if tag_num > (u32::MAX >> 7) {
                    return (origin, device_locked, verified_boot_state);
                }
                tag_num = (tag_num << 7) | (b & 0x7F) as u32;
                if b & 0x80 == 0 {
                    break;
                }
            }
        }
        // Decode length.
        if i >= body.len() {
            return (origin, device_locked, verified_boot_state);
        }
        let l0 = body[i];
        i += 1;
        let content_len: usize = if l0 & 0x80 == 0 {
            l0 as usize
        } else {
            let n = (l0 & 0x7F) as usize;
            if n == 0 || n > 4 || i + n > body.len() {
                return (origin, device_locked, verified_boot_state);
            }
            let mut v: usize = 0;
            for _ in 0..n {
                v = (v << 8) | body[i] as usize;
                i += 1;
            }
            v
        };
        if i + content_len > body.len() {
            return (origin, device_locked, verified_boot_state);
        }
        let content = &body[i..i + content_len];
        i += content_len;
        // Context-specific class is 0x80.
        if class == 0x80 && tag_num == 702 {
            // Inner = INTEGER (EXPLICIT wrapping). Parse INTEGER TLV.
            if content.len() >= 2 && content[0] == 0x02 {
                let int_len = content[1] as usize;
                if 2 + int_len <= content.len() {
                    if let Ok(v) = decode_int_bytes(&content[2..2 + int_len], "origin") {
                        origin = Some(v);
                    }
                }
            }
        } else if class == 0x80 && tag_num == 704 {
            if let Some((locked, boot_state)) = parse_root_of_trust(content) {
                device_locked = Some(locked);
                verified_boot_state = Some(boot_state);
            }
        }
    }
    (origin, device_locked, verified_boot_state)
}

/// Cheap autodetect sniff: look for the KeyDescription OID arc in the bytes.
pub fn looks_like_android_attestation(input: &[u8]) -> bool {
    // Encoded OID 1.3.6.1.4.1.11129.2.1.17 has the byte sequence
    // 06 09 2B 06 01 04 01 D6 79 02 01 11 (DER OID with length 9).
    const NEEDLE: &[u8] = &[
        0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11,
    ];
    input.windows(NEEDLE.len()).any(|w| w == NEEDLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_x509_input() {
        let cfg = VerifierConfig::default();
        let err = verify(b"this is not a certificate", &cfg).unwrap_err();
        match err {
            Error::Parse(_) => {}
            other => panic!("expected Parse error, got {other:?}"),
        }
    }

    #[test]
    fn synthesize_recipe_validates_inputs() {
        let bad = b"not a cert".to_vec();
        let r = synthesize_recipe(&bad, &[]);
        assert!(r.is_err());
    }

    #[test]
    fn looks_like_android_attestation_oid_needle() {
        assert!(!looks_like_android_attestation(b"hello"));
        // Construct a buffer containing the KeyDescription OID encoded form.
        let needle: [u8; 12] = [
            0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11,
        ];
        let mut buf = vec![0u8; 32];
        buf.extend_from_slice(&needle);
        assert!(looks_like_android_attestation(&buf));
    }

    #[test]
    fn parse_key_description_minimal() {
        // Hand-build a KeyDescription SEQUENCE with the required prefix.
        // SEQUENCE {
        //   INTEGER 200, ENUMERATED 2 (StrongBox), INTEGER 100, ENUMERATED 2,
        //   OCTET STRING "abcd", OCTET STRING "",
        //   SEQUENCE {} (softwareEnforced),
        //   SEQUENCE { [702] EXPLICIT INTEGER 0 } (hardwareEnforced w/ origin=0)
        // }
        // We assemble manually using der::Encode-equivalent byte literals.
        // INTEGER 200 = 02 02 00 C8
        // ENUMERATED 2 = 0A 01 02
        // INTEGER 100 = 02 01 64
        // OCTET STRING "abcd" = 04 04 61 62 63 64
        // OCTET STRING "" = 04 00
        // SEQUENCE empty = 30 00
        // [702] EXPLICIT INTEGER 0:
        //   tag number 702 = 0x2BE: in long-form context tag bytes:
        //   class=context(0x80)|constructed(0x20)|0x1F => 0xBF, then base-128: 0x85 0x3E
        //   inner: 02 01 00, length=3
        //   total: BF 85 3E 03 02 01 00
        // hardwareEnforced SEQUENCE wrapping origin: 30 07 BF 85 3E 03 02 01 00
        let inner: Vec<u8> = vec![
            0x02, 0x02, 0x00, 0xC8, // INTEGER 200
            0x0A, 0x01, 0x02, // ENUMERATED 2
            0x02, 0x01, 0x64, // INTEGER 100
            0x0A, 0x01, 0x02, // ENUMERATED 2
            0x04, 0x04, b'a', b'b', b'c', b'd', // OCTET STRING
            0x04, 0x00, // OCTET STRING empty (uniqueId)
            0x30, 0x00, // softwareEnforced SEQUENCE {}
            0x30, 0x07, 0xBF, 0x85, 0x3E, 0x03, 0x02, 0x01, 0x00, // hardwareEnforced
        ];
        // Wrap as outer SEQUENCE.
        let mut outer = vec![0x30, inner.len() as u8];
        outer.extend_from_slice(&inner);

        let kd = parse_key_description_bytes(&outer).expect("parse");
        assert_eq!(kd.attestation_version, 200);
        assert_eq!(kd.attestation_security_level, 2);
        assert_eq!(kd.keymaster_version, 100);
        assert_eq!(kd.keymaster_security_level, 2);
        assert_eq!(kd.challenge_hex, "61626364");
        assert_eq!(kd.key_origin, Some(0));
    }
}
