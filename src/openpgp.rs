//! YubiKey / Nitrokey OpenPGP card per-key attestation verifier.
//!
//! Slice 5 of the op-recipe v2 migration: this module no longer hand-rolls
//! chain validation or extension extraction. Instead, [`synthesize_recipe`]
//! turns the leaf (+ optional intermediates) into the canonical
//! `(openpgp, HardwareBoundStrong)` op sequence and [`verify`] /
//! [`verify_with_intermediate`] are thin shims that build a v2
//! [`AttestationBundle`] and dispatch through `recipe::interp::execute_bundle`.
//!
//! The legacy v1 code path (chain::build_and_verify + manual policy
//! extraction + report.enforce_presence_uv) is gone; an equivalent
//! `legacy_verify_openpgp` lives in
//! `tests/recipe_equivalence/openpgp_legacy.rs` so the M1 harness can
//! cross-check both paths on every CI run.
//!
//! The public types [`KeyReference`], [`KeyOrigin`], [`OpenPgpPolicy`] and
//! the helpers [`extract_policy`] / [`parse_leaf`] are preserved unchanged;
//! downstream consumers may still use them to inspect a leaf cert. The
//! OpenPGP-specific `require_generated_on_card` / `allow_imported`
//! semantics live in [`verify_with_intermediate`] as a thin shim on top of
//! the interpreter result.

use crate::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
use crate::oids::{YUBICO_FIRMWARE, YUBICO_FORMFACTOR, YUBICO_PIN_TOUCH_POLICY, YUBICO_SERIAL};
use crate::recipe::ops::{ObjectRef, Op, OpRef};
use crate::recipe::registry::ProofKind;
use crate::{AttestationReport, Error, RequiredPubkey, VerifierConfig};
use const_oid::ObjectIdentifier;
use der::{Decode, DecodePem, Encode};
use x509_cert::Certificate;

pub const OPENPGP_KEY_REFERENCE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.3.7");
pub const OPENPGP_KEY_ORIGIN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.3.8");

/// Stable string OIDs used by the canonical OpenPGP op recipe.
pub const OID_OPENPGP_KEY_REFERENCE: &str = "1.3.6.1.4.1.41482.3.7";
pub const OID_OPENPGP_KEY_ORIGIN: &str = "1.3.6.1.4.1.41482.3.8";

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

pub fn parse_leaf(input: &[u8]) -> Result<Certificate, Error> {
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

/// Build the canonical (`openpgp`, `HardwareBoundStrong`) op sequence.
///
/// `input` is the raw leaf attestation cert bytes (PEM or DER); `extras` is
/// the (optional) chain of intermediates the proof maker captured. The
/// returned `objects` is the flat byte table referenced by the ops'
/// `ObjectRef`s and the returned `Vec<Op>` is the recipe instance to attach
/// to a bundle.
pub fn synthesize_recipe(
    input: &[u8],
    extras: &[Certificate],
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    // Object 0 = leaf bytes (verbatim, as supplied). Objects 1..N = serialized
    // intermediate DERs.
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
    let key_ref_op = Op::X509ExtensionPresent {
        chain_from: OpRef(0),
        oid: OID_OPENPGP_KEY_REFERENCE.into(),
        expect: true,
    };
    let key_origin_op = Op::X509ExtensionPresent {
        chain_from: OpRef(0),
        oid: OID_OPENPGP_KEY_ORIGIN.into(),
        expect: true,
    };
    let mut ops = vec![chain_op, key_ref_op, key_origin_op];

    // Best-effort: surface the key-origin extension value for downstream
    // policy inspection. Only emit when the leaf actually carries the OID,
    // because X509ExtensionValue raises an op error if the extension is
    // absent (and the bundle interpreter would then turn that into a
    // PolicyViolation, which is not what we want for synthetic test chains).
    let leaf_cert = parse_leaf(input)?;
    if leaf_cert
        .tbs_certificate
        .extensions
        .as_ref()
        .map(|exts| exts.iter().any(|e| e.extn_id == OPENPGP_KEY_ORIGIN))
        .unwrap_or(false)
    {
        ops.push(Op::X509ExtensionValue {
            chain_from: OpRef(0),
            oid: OID_OPENPGP_KEY_ORIGIN.into(),
        });
    }

    Ok((objects, ops))
}

pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_intermediate(input, &[], cfg)
}

pub fn verify_with_intermediate(
    input: &[u8],
    extra_intermediates: &[Certificate],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    // Synthesize the canonical recipe.
    let (objects, operations) = synthesize_recipe(input, extra_intermediates)?;

    // Echo the leaf + intermediates into the bundle payload too.
    let mut payload_intermediates = Vec::with_capacity(extra_intermediates.len());
    for c in extra_intermediates {
        let der = c
            .to_der()
            .map_err(|e| Error::Parse(format!("verify: extras to_der: {e}")))?;
        payload_intermediates.push(der);
    }
    let payload_leaf = if input.starts_with(b"-----BEGIN") {
        let cert = parse_leaf(input)?;
        cert.to_der()
            .map_err(|e| Error::Parse(format!("verify: leaf PEM->DER: {e}")))?
    } else {
        input.to_vec()
    };

    let bundle = AttestationBundle::new(Payload::OpenPgp {
        leaf: payload_leaf,
        intermediates: payload_intermediates,
        ssh_pubkey: None,
    })
    .with_recipe(
        ProofKind::HardwareBoundStrong,
        RECIPE_VERSION_CURRENT,
        objects,
        operations,
    );

    let mut report = crate::recipe::interp::execute_bundle(&bundle, cfg)?;

    // Family-specific cross-cutting verdicts and policy checks the interpreter
    // does not own.
    let leaf = parse_leaf(input)?;
    let policy = extract_policy(&leaf);

    // Default-reject Imported (unless --allow-imported).
    if !cfg.policy.allow_imported {
        if let Some(KeyOrigin::Imported) = policy.key_origin {
            return Err(Error::PolicyViolation {
                reason: "OpenPGP key origin = Imported; pass --allow-imported to bypass".into(),
            });
        }
    }
    let mut errors = Vec::new();
    if cfg.policy.require_generated_on_card
        && !matches!(policy.key_origin, Some(KeyOrigin::Generated))
    {
        errors.push("require_generated_on_card: key origin not Generated".into());
    }

    // Cross-cutting verdicts. OpenPGP touch values: 0=Off, 1=On, 2=Fixed.
    report.verdicts.presence.asserted = matches!(policy.touch_policy, Some(1) | Some(2));
    report.verdicts.presence.source = format!(
        "openpgp-touch-policy={}",
        policy
            .touch_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );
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

    // Append OpenPGP-specific details on top of the interpreter's details blob.
    report.details = serde_json::json!({
        "policy": policy,
        "subject": leaf.tbs_certificate.subject.to_string(),
        "interpreter": report.details,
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

    fn openpgp_key_ref_ext() -> rcgen::CustomExtension {
        // OpenPGP key-reference extension (1.3.6.1.4.1.41482.3.7) carrying
        // the AUT byte (0x03). On YubiKey OpenPGP this same OID identifies
        // which slot the key is bound to (Sig=1, Dec=2, Aut=3, Att=4).
        rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 41482, 3, 7], vec![0x03])
    }

    fn openpgp_key_origin_ext() -> rcgen::CustomExtension {
        // OpenPGP key-origin extension (1.3.6.1.4.1.41482.3.8) carrying the
        // Generated byte (0x01). The same OID is reused for PIN/touch policy
        // on YubiKey PIV (where it's a 2-byte payload); the openpgp predicate
        // only checks presence and the family-specific extract_policy decodes
        // it as a single origin byte via read_octet_u8.
        rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 41482, 3, 8], vec![0x01])
    }

    fn make_chain() -> (Vec<u8>, Vec<u8>) {
        // Synthetic root CA + leaf using rcgen. Root subject contains
        // "yubico" + "piv" + "root" so RootStore::named_set("yubico-piv-ca-1")
        // matches it; leaf carries the OpenPGP key-reference + key-origin
        // OIDs the strong recipe predicates require.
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
        leaf_params.custom_extensions.push(openpgp_key_ref_ext());
        leaf_params.custom_extensions.push(openpgp_key_origin_ext());
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_kp, &root_cert, &root_kp)
            .unwrap();
        (root_cert.pem().into_bytes(), leaf_cert.pem().into_bytes())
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
