//! YubiKey / Nitrokey OpenPGP card per-key attestation verifier.

use crate::oids::{YUBICO_FIRMWARE, YUBICO_FORMFACTOR, YUBICO_PIN_TOUCH_POLICY, YUBICO_SERIAL};
use crate::{chain, AttestationReport, Error, Family, RequiredPubkey, VerifierConfig};
use const_oid::ObjectIdentifier;
use der::{Decode, DecodePem, Encode};
use x509_cert::Certificate;

pub const OPENPGP_KEY_REFERENCE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.3.7");
pub const OPENPGP_KEY_ORIGIN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.3.8");

#[derive(Debug, Clone, Copy, serde::Serialize, PartialEq, Eq)]
pub enum KeyReference {
    Sig,
    Dec,
    Aut,
    Att,
    Other(u8),
}
impl KeyReference {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Sig,
            2 => Self::Dec,
            3 => Self::Aut,
            4 => Self::Att,
            x => Self::Other(x),
        }
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize, PartialEq, Eq)]
pub enum KeyOrigin {
    Generated,
    Imported,
    Other(u8),
}
impl KeyOrigin {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Generated,
            2 => Self::Imported,
            x => Self::Other(x),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct OpenPgpPolicy {
    pub firmware: Option<(u8, u8, u8)>,
    pub serial: Option<u32>,
    pub key_reference: Option<KeyReference>,
    pub key_origin: Option<KeyOrigin>,
    pub touch_policy: Option<u8>,
    pub pin_policy: Option<u8>,
    pub formfactor: Option<u8>,
}

fn parse_leaf(input: &[u8]) -> Result<Certificate, Error> {
    if input.starts_with(b"-----BEGIN") {
        Certificate::from_pem(input).map_err(|e| Error::Parse(format!("PEM cert: {e}")))
    } else {
        Certificate::from_der(input).map_err(|e| Error::Parse(format!("DER cert: {e}")))
    }
}

fn read_octet_u8(val: &[u8]) -> Option<u8> {
    if val.is_empty() {
        None
    } else if val[0] == 0x04 && val.len() >= 3 {
        // OCTET STRING wrap
        Some(val[2])
    } else {
        Some(val[0])
    }
}

pub fn extract_policy(leaf: &Certificate) -> OpenPgpPolicy {
    let mut p = OpenPgpPolicy {
        firmware: None,
        serial: None,
        key_reference: None,
        key_origin: None,
        touch_policy: None,
        pin_policy: None,
        formfactor: None,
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
            o if o == OPENPGP_KEY_REFERENCE => {
                if let Some(b) = read_octet_u8(val) {
                    p.key_reference = Some(KeyReference::from_u8(b));
                }
            }
            o if o == OPENPGP_KEY_ORIGIN => {
                if let Some(b) = read_octet_u8(val) {
                    p.key_origin = Some(KeyOrigin::from_u8(b));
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
            _ => {}
        }
    }
    p
}

pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_intermediate(input, &[], cfg)
}

pub fn verify_with_intermediate(
    input: &[u8],
    extra_intermediates: &[Certificate],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let leaf = parse_leaf(input)?;
    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let mut report = AttestationReport::new(Family::OpenPgp);

    let chain_certs = chain::build_and_verify(&leaf, extra_intermediates, &cfg.roots, at)?;
    report.trusted = true;

    let policy = extract_policy(&leaf);

    let mut errors = Vec::new();

    // Default-reject Imported.
    if !cfg.policy.allow_imported {
        if let Some(KeyOrigin::Imported) = policy.key_origin {
            return Err(Error::PolicyViolation {
                reason: "OpenPGP key origin = Imported; pass --allow-imported to bypass".into(),
            });
        }
    }
    if cfg.policy.require_generated_on_card
        && !matches!(policy.key_origin, Some(KeyOrigin::Generated))
    {
        errors.push("require_generated_on_card: key origin not Generated".into());
    }
    // Cross-cutting verdicts. OpenPGP touch values: 0=Off, 1=On, 2=Fixed.
    // PIN is required when verify_for_signing/decryption modes != never.
    report.verdicts.presence.asserted = matches!(policy.touch_policy, Some(1) | Some(2));
    report.verdicts.presence.source = format!(
        "openpgp-touch-policy={}",
        policy
            .touch_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );
    // OpenPGP cards always require a PIN for sensitive ops by default; PW1 is set
    // unless the user explicitly disabled verification. Treat PIN policy byte
    // matching enforce/cached as UV asserted.
    report.verdicts.user_verification.asserted = matches!(policy.pin_policy, Some(1) | Some(2));
    report.verdicts.user_verification.source = format!(
        "openpgp-pin-policy={}",
        policy
            .pin_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );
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

    // SSH binding.
    if let Some(req) = &cfg.require_pubkey_matches {
        let spki = &leaf.tbs_certificate.subject_public_key_info;
        let spki_der = spki.to_der().map_err(|e| Error::Parse(e.to_string()))?;
        let ok = match req {
            RequiredPubkey::Spki(_) => req.matches(&spki_der, None),
            RequiredPubkey::SshFingerprintSha256(_) | RequiredPubkey::SshLine(_) => {
                let line = match req {
                    RequiredPubkey::SshLine(l) => Some(l.as_str()),
                    _ => None,
                };
                if let Some(l) = line {
                    ssh_pubkey_matches_spki(l, spki)?
                } else {
                    false
                }
            }
        };
        if !ok {
            return Err(Error::PolicyViolation {
                reason: "SSH pubkey does not bind to attested cert SPKI".into(),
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
    });
    Ok(report)
}

/// Compare an OpenSSH public key line to the cert SPKI for OpenPGP AUT binding.
///
/// Supports RSA (n,e), ECDSA NIST P-256/P-384 (curve OID + SEC1 uncompressed point),
/// and Ed25519 (32-byte raw key). X25519 keys are explicitly rejected because they are
/// invalid for SSH authentication.
fn ssh_pubkey_matches_spki(
    line: &str,
    spki: &spki::SubjectPublicKeyInfoOwned,
) -> Result<bool, Error> {
    use base64::Engine;
    let mut parts = line.split_whitespace();
    let kind = parts.next().unwrap_or("");
    let b64 = parts
        .next()
        .ok_or_else(|| Error::Parse("SSH pubkey line missing base64 blob".into()))?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| Error::Parse(format!("ssh pubkey base64: {e}")))?;

    // Reject X25519 AUT explicitly (the cert SPKI alg OID 1.3.101.110 is X25519).
    const X25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
    if spki.algorithm.oid == X25519_OID {
        return Err(Error::PolicyViolation {
            reason: "X25519 keys are not valid for SSH authentication".into(),
        });
    }

    let fields = parse_ssh_blob(&blob)?;
    match kind {
        "ssh-ed25519" => {
            // fields: "ssh-ed25519", key (32 bytes)
            if fields.len() != 2 || fields[1].len() != 32 {
                return Ok(false);
            }
            let cert_key = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| Error::Parse("ed25519 SPKI bits".into()))?;
            Ok(cert_key == fields[1].as_slice())
        }
        "ssh-rsa" => {
            // fields: "ssh-rsa", e (mpint), n (mpint)
            if fields.len() != 3 {
                return Ok(false);
            }
            use rsa::pkcs8::DecodePublicKey;
            use rsa::traits::PublicKeyParts;
            let der_bytes = spki.to_der().map_err(|e| Error::Parse(e.to_string()))?;
            let pk = rsa::RsaPublicKey::from_public_key_der(&der_bytes)
                .map_err(|e| Error::Parse(format!("RSA: {e}")))?;
            let cert_n = pk.n().to_bytes_be();
            let cert_e = pk.e().to_bytes_be();
            let ssh_e = strip_leading_zero(&fields[1]);
            let ssh_n = strip_leading_zero(&fields[2]);
            Ok(cert_n.as_slice() == ssh_n && cert_e.as_slice() == ssh_e)
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => {
            // fields: kind, curve_name, point (SEC1 uncompressed)
            if fields.len() != 3 {
                return Ok(false);
            }
            let cert_point = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| Error::Parse("ECDSA SPKI bits".into()))?;
            Ok(cert_point == fields[2].as_slice())
        }
        other => Err(Error::PolicyViolation {
            reason: format!("unsupported SSH key type for OpenPGP binding: {other}"),
        }),
    }
}

fn parse_ssh_blob(blob: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= blob.len() {
        let len = u32::from_be_bytes([blob[i], blob[i + 1], blob[i + 2], blob[i + 3]]) as usize;
        i += 4;
        if i + len > blob.len() {
            return Err(Error::Parse("SSH wire field length overflow".into()));
        }
        out.push(blob[i..i + len].to_vec());
        i += len;
    }
    Ok(out)
}

fn strip_leading_zero(v: &[u8]) -> &[u8] {
    if v.first() == Some(&0) {
        &v[1..]
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roots::RootStore;
    use rcgen::{CertificateParams, DnType, IsCa, KeyPair};

    fn make_chain() -> (Vec<u8>, Vec<u8>) {
        let mut root_params = CertificateParams::new(vec![]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Test Yubico PIV Root CA");
        root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root_kp = KeyPair::generate().unwrap();
        let root_cert = root_params.self_signed(&root_kp).unwrap();
        let mut leaf_params = CertificateParams::new(vec![]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "OpenPGP attestation");
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_kp, &root_cert, &root_kp)
            .unwrap();
        (root_pem_bytes(&root_cert), leaf_pem_bytes(&leaf_cert))
    }
    fn root_pem_bytes(c: &rcgen::Certificate) -> Vec<u8> {
        c.pem().into_bytes()
    }
    fn leaf_pem_bytes(c: &rcgen::Certificate) -> Vec<u8> {
        c.pem().into_bytes()
    }

    #[test]
    fn verify_chain_basic() {
        let (root_pem, leaf_pem) = make_chain();
        let mut store = RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(&root_pem));
        let cfg = VerifierConfig {
            roots: store,
            ..VerifierConfig::default()
        };
        let r = verify(&leaf_pem, &cfg).unwrap();
        assert!(r.trusted && r.policy_ok);
    }

    #[test]
    fn ssh_blob_parser() {
        // ssh-ed25519 blob: 4-byte len "ssh-ed25519", 4-byte len 32-byte key
        let mut blob = Vec::new();
        blob.extend_from_slice(&(11u32).to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&(32u32).to_be_bytes());
        blob.extend_from_slice(&[0u8; 32]);
        let parts = parse_ssh_blob(&blob).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], b"ssh-ed25519");
        assert_eq!(parts[1].len(), 32);
    }
}
