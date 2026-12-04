//! FIDO2 / WebAuthn packed attestation verifier shared by YubiKey SK and Nitrokey 3.
//!
//! Performs direct typed WebAuthn/FIDO verification:
//! 1. Parses `ssh-sk-attest-v01` or CBOR `attestationObject` and `authData`.
//! 2. Enforces the runtime FIDO AAGUID denylist (`trust-anchors/fido/denylist.tsv`)
//!    and hardware-only `keyProtection` metadata.
//! 3. Checks `rpIdHash == SHA256("ssh:")` and requires the enrollment challenge.
//! 4. Verifies the attestation certificate chain against the scoped FIDO root
//!    pool (allowing pinned batch leaf certs), verifies the enrollment signature
//!    over `authData || SHA256(challenge)`, enforces UP flag, and cross-checks
//!    the AAGUID extension.
//! 5. Extracts the COSE credential public key and runs `finalize_with_policy`.
//!
//! # ClientDataHash derivation (CRITICAL)
//!
//! For OpenSSH SK enrollment `cdh = SHA256(raw_challenge_bytes)`. The verifier
//! expects the caller to supply the original challenge bytes via
//! `FidoOptions::challenge`.
//!
//! # Inputs accepted
//!
//! 1. The OpenSSH `ssh-sk-attest-v01` envelope (`ssh::parse_sk_attestation`).
//! 2. A raw WebAuthn `attestationObject` (CBOR map with `fmt`, `authData`,
//!    `attStmt`).

use crate::chain;
use crate::recipe::ops::{ObjectRef, Op, OpRef};
use crate::roots::{RootPool, RootStore};
use crate::{oids, ssh, AttestationReport, Error, Family, VerifierConfig};
use ciborium::value::Value as CborValue;
use der::{Decode, Encode};
use sha2::Digest;
use x509_cert::Certificate;

/// FIDO AAGUID extension OID, exposed for the canonical recipe.
pub const FIDO_AAGUID_OID_STR: &str = "1.3.6.1.4.1.45724.1.1.4";

/// Which bundled root family chained successfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationRoot {
    YubicoFidoU2f,
    YubicoFido2,
    SoloKeysNitrokey,
    Token2,
    GoogleTitan,
    Feitian,
    Unknown,
}

impl AttestationRoot {
    fn as_str(self) -> &'static str {
        match self {
            AttestationRoot::YubicoFidoU2f => "yubico-fido-u2f",
            AttestationRoot::YubicoFido2 => "yubico-fido2",
            AttestationRoot::SoloKeysNitrokey => "solokeys-nitrokey",
            AttestationRoot::Token2 => "token2-fido2",
            AttestationRoot::GoogleTitan => "google-titan-fido",
            AttestationRoot::Feitian => "feitian-fido",
            AttestationRoot::Unknown => "unknown",
        }
    }

    /// Named-set string used by `RootStore::named_set` and `to_root_set` in
    /// `Op::X509Chain`. `None` for `Unknown`.
    fn root_set_name(self) -> Option<&'static str> {
        match self {
            AttestationRoot::Unknown => None,
            other => Some(other.as_str()),
        }
    }
}

/// Optional knobs callers pass alongside `VerifierConfig`.
#[derive(Default, Clone)]
pub struct FidoOptions {
    /// Original challenge bytes used at enrollment time. Required to recompute
    /// the clientdata hash. Without this, signature verification cannot proceed.
    pub challenge: Option<Vec<u8>>,
    /// If `Some`, the recipe is pinned to this single named root set
    /// (e.g. nitrokey-shim → `SoloKeysNitrokey` → `"solokeys-nitrokey"`),
    /// and the root-classification step is skipped.
    pub force_root: Option<AttestationRoot>,
    /// Hex-encoded AAGUID the caller insists on (16 bytes / 32 hex chars,
    /// dashes ignored). Enforced post-interpretation.
    pub expect_aaguid_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub cose_pubkey_cbor: Vec<u8>,
}

pub const AT_FLAG: u8 = 0x40;

pub fn parse_auth_data(buf: &[u8]) -> Result<AuthData, Error> {
    if buf.len() < 37 {
        return Err(Error::Parse(format!(
            "authData too short: {} < 37",
            buf.len()
        )));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&buf[..32]);
    let flags = buf[32];
    let sign_count = u32::from_be_bytes([buf[33], buf[34], buf[35], buf[36]]);
    if flags & AT_FLAG == 0 {
        return Err(Error::Parse(
            "authData AT flag (0x40) not set; attestedCredentialData missing".into(),
        ));
    }
    if buf.len() < 37 + 18 {
        return Err(Error::Parse(
            "authData too short for attestedCredentialData header".into(),
        ));
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&buf[37..53]);
    let cred_id_len = u16::from_be_bytes([buf[53], buf[54]]) as usize;
    let cred_end = 55 + cred_id_len;
    if buf.len() < cred_end {
        return Err(Error::Parse(format!(
            "authData truncated: credId len {cred_id_len} exceeds buffer"
        )));
    }
    let credential_id = buf[55..cred_end].to_vec();
    let rest = &buf[cred_end..];
    let mut cur = std::io::Cursor::new(rest);
    let _val: CborValue = ciborium::de::from_reader(&mut cur)
        .map_err(|e| Error::Parse(format!("COSE pubkey CBOR: {e}")))?;
    let consumed = cur.position() as usize;
    let cose_pubkey_cbor = rest[..consumed].to_vec();

    Ok(AuthData {
        rp_id_hash,
        flags,
        sign_count,
        aaguid,
        credential_id,
        cose_pubkey_cbor,
    })
}

/// COSE algorithm identifiers (RFC 9053).
const COSE_ALG_ES256: i64 = -7;
const COSE_ALG_EDDSA: i64 = -8;
const COSE_ALG_RS256: i64 = -257;

#[derive(Debug, Clone)]
struct CosePubkey {
    alg: i64,
    /// SubjectPublicKeyInfo DER suitable for chain.rs::verify_signature.
    spki_der: Vec<u8>,
    /// Raw form for ssh-pubkey comparisons.
    raw: Vec<u8>,
}

fn cose_to_pubkey(cbor: &[u8]) -> Result<CosePubkey, Error> {
    let val: CborValue = ciborium::de::from_reader(cbor)
        .map_err(|e| Error::Parse(format!("COSE_Key decode: {e}")))?;
    let map = val
        .as_map()
        .ok_or_else(|| Error::Parse("COSE_Key not a map".into()))?;

    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut crv: Option<i64> = None;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;
    let mut n: Option<Vec<u8>> = None;
    let mut e: Option<Vec<u8>> = None;
    for (k, v) in map {
        let ki = k.as_integer().and_then(|i| i64::try_from(i).ok());
        match ki {
            Some(1) => kty = v.as_integer().and_then(|i| i64::try_from(i).ok()),
            Some(3) => alg = v.as_integer().and_then(|i| i64::try_from(i).ok()),
            Some(-1) => {
                if let Some(i) = v.as_integer().and_then(|i| i64::try_from(i).ok()) {
                    crv = Some(i);
                } else if let Some(b) = v.as_bytes() {
                    n = Some(b.clone());
                }
            }
            Some(-2) => {
                if let Some(b) = v.as_bytes() {
                    x = Some(b.clone());
                } else if let Some(i) = v.as_integer().and_then(|i| i64::try_from(i).ok()) {
                    crv = Some(i);
                }
            }
            Some(-3) => {
                if let Some(b) = v.as_bytes() {
                    y = Some(b.clone());
                }
            }
            _ => {}
        }
    }
    if kty == Some(3) {
        let (mut nn, mut ee) = (None, None);
        if let Some(map) = val.as_map() {
            for (k, v) in map {
                let ki = k.as_integer().and_then(|i| i64::try_from(i).ok());
                if ki == Some(-1) {
                    nn = v.as_bytes().cloned();
                } else if ki == Some(-2) {
                    ee = v.as_bytes().cloned();
                }
            }
        }
        n = nn;
        e = ee;
    }
    let alg = alg.ok_or_else(|| Error::Parse("COSE_Key missing alg".into()))?;

    match (kty, alg) {
        (Some(2), COSE_ALG_ES256) => {
            if crv != Some(1) {
                return Err(Error::Parse(format!(
                    "COSE EC2 crv={crv:?}, want 1 (P-256)"
                )));
            }
            let x = x.ok_or_else(|| Error::Parse("COSE EC2 missing x".into()))?;
            let y = y.ok_or_else(|| Error::Parse("COSE EC2 missing y".into()))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(Error::Parse(format!(
                    "COSE EC2 P-256 coord len: x={}, y={}",
                    x.len(),
                    y.len()
                )));
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let spki_der = build_p256_spki(&sec1)?;
            Ok(CosePubkey {
                alg,
                spki_der,
                raw: sec1,
            })
        }
        (Some(1), COSE_ALG_EDDSA) => {
            let x = x.ok_or_else(|| Error::Parse("COSE OKP missing x".into()))?;
            if x.len() != 32 {
                return Err(Error::Parse(format!(
                    "COSE Ed25519 x len = {}, want 32",
                    x.len()
                )));
            }
            let spki_der = build_ed25519_spki(&x)?;
            Ok(CosePubkey {
                alg,
                spki_der,
                raw: x,
            })
        }
        (Some(3), COSE_ALG_RS256) => {
            let n = n.ok_or_else(|| Error::Parse("COSE RSA missing n".into()))?;
            let e = e.ok_or_else(|| Error::Parse("COSE RSA missing e".into()))?;
            let spki_der = build_rsa_spki(&n, &e)?;
            Ok(CosePubkey {
                alg,
                spki_der,
                raw: Vec::new(),
            })
        }
        other => Err(Error::Parse(format!(
            "unsupported COSE_Key (kty,alg) = {other:?}"
        ))),
    }
}

fn build_p256_spki(sec1_uncompressed: &[u8]) -> Result<Vec<u8>, Error> {
    use p256::pkcs8::EncodePublicKey;
    let pk = p256::PublicKey::from_sec1_bytes(sec1_uncompressed)
        .map_err(|e| Error::Parse(format!("P-256 sec1: {e}")))?;
    let doc = pk
        .to_public_key_der()
        .map_err(|e| Error::Parse(format!("P-256 SPKI: {e}")))?;
    Ok(doc.as_bytes().to_vec())
}

fn build_ed25519_spki(raw32: &[u8]) -> Result<Vec<u8>, Error> {
    use der::asn1::BitString;
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    let alg = AlgorithmIdentifierOwned {
        oid: const_oid::ObjectIdentifier::new_unwrap("1.3.101.112"),
        parameters: None,
    };
    let bit =
        BitString::from_bytes(raw32).map_err(|e| Error::Parse(format!("ed25519 bits: {e}")))?;
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: alg,
        subject_public_key: bit,
    };
    spki.to_der()
        .map_err(|e| Error::Parse(format!("ed25519 SPKI DER: {e}")))
}

fn build_rsa_spki(n_be: &[u8], e_be: &[u8]) -> Result<Vec<u8>, Error> {
    use rsa::pkcs8::EncodePublicKey;
    use rsa::{BigUint, RsaPublicKey};
    let n = BigUint::from_bytes_be(n_be);
    let e = BigUint::from_bytes_be(e_be);
    let pk = RsaPublicKey::new(n, e).map_err(|e| Error::Parse(format!("RSA pubkey: {e}")))?;
    let doc = pk
        .to_public_key_der()
        .map_err(|e| Error::Parse(format!("RSA SPKI: {e}")))?;
    Ok(doc.as_bytes().to_vec())
}

fn cose_alg_to_x509_oid(alg: i64) -> Result<const_oid::ObjectIdentifier, Error> {
    Ok(match alg {
        COSE_ALG_ES256 => const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        COSE_ALG_EDDSA => const_oid::ObjectIdentifier::new_unwrap("1.3.101.112"),
        COSE_ALG_RS256 => const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        other => return Err(Error::Parse(format!("no X.509 OID for COSE alg {other}"))),
    })
}

/// Detect FIDO input flavor.
fn looks_like_attestation_object(bytes: &[u8]) -> bool {
    !bytes.is_empty() && (0xa0..=0xbf).contains(&bytes[0])
}

#[derive(Debug, Clone)]
struct ParsedAttestation {
    leaf_cert_der: Vec<u8>,
    enrollment_sig: Vec<u8>,
    authenticator_data: Vec<u8>,
    /// Algorithm identifier from packed attStmt. None means "use leaf cert SPKI alg".
    sig_alg: Option<i64>,
    source: &'static str,
}

fn parse_attestation_object(bytes: &[u8]) -> Result<ParsedAttestation, Error> {
    let val: CborValue = ciborium::de::from_reader(bytes)
        .map_err(|e| Error::Parse(format!("attestationObject CBOR: {e}")))?;
    let map = val
        .as_map()
        .ok_or_else(|| Error::Parse("attestationObject not a map".into()))?;
    let mut fmt: Option<String> = None;
    let mut auth_data: Option<Vec<u8>> = None;
    let mut att_stmt: Option<&CborValue> = None;
    for (k, v) in map {
        let ks = k.as_text();
        match ks {
            Some("fmt") => fmt = v.as_text().map(|s| s.to_string()),
            Some("authData") => auth_data = v.as_bytes().cloned(),
            Some("attStmt") => att_stmt = Some(v),
            _ => {}
        }
    }
    let fmt = fmt.ok_or_else(|| Error::Parse("attestationObject missing fmt".into()))?;
    if fmt != "packed" {
        return Err(Error::Parse(format!(
            "attestation fmt = `{fmt}`, only `packed` supported"
        )));
    }
    let auth_data =
        auth_data.ok_or_else(|| Error::Parse("attestationObject missing authData".into()))?;
    let att_stmt =
        att_stmt.ok_or_else(|| Error::Parse("attestationObject missing attStmt".into()))?;
    let stmt_map = att_stmt
        .as_map()
        .ok_or_else(|| Error::Parse("attStmt not a map".into()))?;
    let mut sig: Option<Vec<u8>> = None;
    let mut alg: Option<i64> = None;
    let mut x5c: Option<Vec<Vec<u8>>> = None;
    for (k, v) in stmt_map {
        match k.as_text() {
            Some("alg") => alg = v.as_integer().and_then(|i| i64::try_from(i).ok()),
            Some("sig") => sig = v.as_bytes().cloned(),
            Some("x5c") => {
                if let Some(arr) = v.as_array() {
                    let mut certs = Vec::new();
                    for c in arr {
                        if let Some(b) = c.as_bytes() {
                            certs.push(b.clone());
                        }
                    }
                    x5c = Some(certs);
                }
            }
            _ => {}
        }
    }
    let sig = sig.ok_or_else(|| Error::Parse("packed attStmt missing sig".into()))?;
    let x5c = x5c.ok_or_else(|| Error::Parse("packed attStmt missing x5c".into()))?;
    let leaf_cert_der = x5c
        .into_iter()
        .next()
        .ok_or_else(|| Error::Parse("x5c empty".into()))?;

    Ok(ParsedAttestation {
        leaf_cert_der,
        enrollment_sig: sig,
        authenticator_data: auth_data,
        sig_alg: alg,
        source: "attestationObject",
    })
}

fn parse_sk_envelope(bytes: &[u8]) -> Result<ParsedAttestation, Error> {
    let env = ssh::parse_sk_attestation(bytes)?;
    Ok(ParsedAttestation {
        leaf_cert_der: env.attestation_cert_der,
        enrollment_sig: env.enrollment_sig,
        authenticator_data: env.authenticator_data,
        sig_alg: None,
        source: "ssh-sk-attest-v01",
    })
}

fn parse_input(bytes: &[u8]) -> Result<ParsedAttestation, Error> {
    if ssh::looks_like_sk_attest(bytes) {
        parse_sk_envelope(bytes)
    } else if looks_like_attestation_object(bytes) {
        parse_attestation_object(bytes)
    } else {
        Err(Error::Parse(
            "input is neither ssh-sk-attest-v01 envelope nor a CBOR attestationObject".into(),
        ))
    }
}

fn cert_extension(
    cert: &Certificate,
    oid: const_oid::ObjectIdentifier,
) -> Option<&x509_cert::ext::Extension> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id == oid)
}

fn cert_aaguid(cert: &Certificate) -> Result<Option<[u8; 16]>, Error> {
    let ext = match cert_extension(cert, oids::FIDO_AAGUID) {
        Some(e) => e,
        None => return Ok(None),
    };
    let raw = ext.extn_value.as_bytes();
    let inner = der::asn1::OctetString::from_der(raw)
        .map_err(|e| Error::Parse(format!("AAGUID ext OCTET STRING: {e}")))?;
    let bytes = inner.as_bytes();
    if bytes.len() != 16 {
        return Err(Error::Parse(format!(
            "AAGUID ext inner length = {}, want 16",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    Ok(Some(out))
}

/// Defense-in-depth: reject any leaf whose AAGUID matches an MDS3 entry
/// that advertises only software keyProtection.
///
/// The build-time extractor (`scripts/extract-mds3.py`) already drops
/// software-only AAGUIDs from the bundled trust set, but this verify-time
/// check guards against (a) a future regression where the filter is
/// forgotten, or (b) a third party supplying an unfiltered MDS3 blob.
///
/// `table` is `(aaguid, description, vendor, keyprotection_csv)`. The
/// `keyprotection_csv` field is a comma-joined, alphabetically-sorted
/// list of normalized lowercase tokens. Empty csv (e.g. for U2F entries
/// without an AAGUID, or pre-filter MDS3 entries) preserves the previous
/// behavior of "no extra rejection".
fn check_aaguid_keyprotection(
    table: &[(&[u8; 16], &str, &str, &str)],
    aaguid: &[u8; 16],
) -> Result<(), Error> {
    const HW_TOKENS: &[&str] = &["hardware", "secure_element", "tee"];
    for (a, desc, _vendor, kp) in table {
        if **a != *aaguid {
            continue;
        }
        if kp.is_empty() {
            return Ok(());
        }
        let any_hw = kp
            .split(',')
            .map(|t| t.trim())
            .any(|t| HW_TOKENS.contains(&t));
        if any_hw {
            return Ok(());
        }
        return Err(Error::PolicyViolation {
            reason: format!(
                "FIDO authenticator {} ({}) declares software-only \
                 keyProtection in MDS3; rejected per syna's hardware-attestation policy",
                hex::encode(aaguid),
                desc
            ),
        });
    }
    Ok(())
}

pub fn parse_aaguid_hex(s: &str) -> Result<[u8; 16], Error> {
    let cleaned: String = s
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .collect();
    let bytes = hex::decode(&cleaned).map_err(|e| Error::Parse(format!("aaguid hex: {e}")))?;
    if bytes.len() != 16 {
        return Err(Error::Parse(format!(
            "aaguid byte len = {}, want 16",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Mirror of the v1 `classify_root` heuristic, applied to the LEAF cert's
/// issuer DN (rather than a positional root index). Returns the named root
/// set the chain should be pinned to. Same substring rules as
/// `RootStore::named_set` so the predicate `ChainTerminatesIn` always agrees
/// with what the synthesized op picks.
pub fn classify_issuer_dn(issuer: &str) -> AttestationRoot {
    let s = issuer.to_ascii_lowercase();
    if s.contains("yubico") && s.contains("u2f") {
        AttestationRoot::YubicoFidoU2f
    } else if s.contains("yubico") && (s.contains("fido2") || s.contains("attestation")) {
        AttestationRoot::YubicoFido2
    } else if s.contains("solo") || s.contains("nitrokey") {
        AttestationRoot::SoloKeysNitrokey
    } else if s.contains("token2") {
        AttestationRoot::Token2
    } else if s.contains("titan") {
        AttestationRoot::GoogleTitan
    } else if s.contains("feitian") {
        AttestationRoot::Feitian
    } else {
        AttestationRoot::Unknown
    }
}

/// Build the canonical FIDO op recipe.
///
/// Object layout:
///   * 0 = leaf cert DER
///   * 1 = authData
///   * 2 = signed bytes (`authData || SHA256(challenge)`)
///   * 3 = enrollment signature
///
/// Op layout:
///   * op 0: `X509Chain` to the chosen named root set
///   * op 1: `WebauthnParseAuthData`
///   * op 2: `SignatureVerify` (data=2, sig=3, spki_from=op 0, alg_oid=...)
///   * op 3: `X509ExtensionValue` (chain_from=op 0, oid=AAGUID)
///   * op 4: `AaguidMatchesCertExt` (authdata_op=op 1, ext_op=op 3)
///   * op 5: `WebauthnFlagBit` (authdata_op=op 1, bit=0, expect=true) — UP
pub fn synthesize_recipe(
    input: &[u8],
    opts: &FidoOptions,
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    let parsed = parse_input(input)?;
    let leaf = Certificate::from_der(&parsed.leaf_cert_der)
        .map_err(|e| Error::Parse(format!("leaf cert DER: {e}")))?;

    let challenge = opts.challenge.as_ref().ok_or_else(|| Error::PolicyViolation {
        reason: "FIDO challenge not supplied; pass --challenge=<file> matching the bytes given to `ssh-keygen -O challenge=...` at enrollment time".into(),
    })?;
    let cdh = sha2::Sha256::digest(challenge);
    let mut signed = Vec::with_capacity(parsed.authenticator_data.len() + 32);
    signed.extend_from_slice(&parsed.authenticator_data);
    signed.extend_from_slice(&cdh);

    let sig_oid = if let Some(alg) = parsed.sig_alg {
        cose_alg_to_x509_oid(alg)?
    } else {
        leaf.signature_algorithm.oid
    };

    // Pick the named root set. Forced (nitrokey shim) wins; otherwise classify
    // from the leaf's issuer DN. Fail fast on unknown vendor so the
    // interpreter doesn't surface a cryptic ChainBuild error later.
    let root = match opts.force_root {
        Some(r) => r,
        None => classify_issuer_dn(&leaf.tbs_certificate.issuer.to_string()),
    };
    let root_set = root.root_set_name().ok_or_else(|| Error::PolicyViolation {
        reason: format!(
            "FIDO leaf issuer DN does not match any known vendor root substring: `{}`",
            leaf.tbs_certificate.issuer
        ),
    })?;

    let objects = vec![
        parsed.leaf_cert_der.clone(),
        parsed.authenticator_data.clone(),
        signed,
        parsed.enrollment_sig.clone(),
    ];

    let ops = vec![
        Op::X509Chain {
            leaf: ObjectRef(0),
            intermediates: vec![],
            to_root_set: root_set.into(),
        },
        Op::WebauthnParseAuthData {
            bytes: ObjectRef(1),
        },
        Op::SignatureVerify {
            data: ObjectRef(2),
            sig: ObjectRef(3),
            spki_from: OpRef(0),
            alg_oid: sig_oid.to_string(),
        },
        Op::X509ExtensionValue {
            chain_from: OpRef(0),
            oid: FIDO_AAGUID_OID_STR.into(),
        },
        Op::AaguidMatchesCertExt {
            authdata_op: OpRef(1),
            ext_op: OpRef(3),
        },
        Op::WebauthnFlagBit {
            authdata_op: OpRef(1),
            bit: 0,
            expect: true,
        },
    ];

    let _ = parsed.source; // currently unused; preserved for future telemetry
    Ok((objects, ops))
}

/// Verify a FIDO attestation directly using typed Rust verification.
///
/// Public entry point for both `fido_sk` and (via the nitrokey shim) the
/// `nitrokey_fido` family.
pub fn verify(
    input: &[u8],
    cfg: &VerifierConfig,
    opts: &FidoOptions,
) -> Result<AttestationReport, Error> {
    verify_with_family(input, cfg, opts, Family::FidoSk)
}

/// Internal verifier shared with the nitrokey shim.
pub fn verify_with_family(
    input: &[u8],
    cfg: &VerifierConfig,
    opts: &FidoOptions,
    family: Family,
) -> Result<AttestationReport, Error> {
    let parsed = parse_input(input)?;
    let ad = parse_auth_data(&parsed.authenticator_data)?;
    let leaf = Certificate::from_der(&parsed.leaf_cert_der)
        .map_err(|e| Error::Parse(format!("leaf cert DER: {e}")))?;

    // Runtime AAGUID denylist check (trust-anchors/fido/denylist.tsv).
    if let Some(reason) = crate::roots::is_fido_aaguid_denied(&ad.aaguid) {
        return Err(Error::PolicyViolation {
            reason: format!(
                "FIDO authenticator {} is denylisted: {reason}",
                hex::encode(ad.aaguid)
            ),
        });
    }

    // rpIdHash must be SHA256("ssh:").
    let expected_rp_hash = sha2::Sha256::digest(b"ssh:");
    if ad.rp_id_hash[..] != expected_rp_hash[..] {
        return Err(Error::PolicyViolation {
            reason: format!(
                "rpIdHash mismatch: got {}, want SHA256(\"ssh:\") = {}",
                hex::encode(ad.rp_id_hash),
                hex::encode(expected_rp_hash)
            ),
        });
    }

    // Require enrollment challenge and reconstruct signed payload.
    let challenge = opts.challenge.as_ref().ok_or_else(|| Error::PolicyViolation {
        reason: "FIDO challenge not supplied; pass --challenge=<file> matching the bytes given to `ssh-keygen -O challenge=...` at enrollment time".into(),
    })?;
    let cdh = sha2::Sha256::digest(challenge);
    let mut signed = Vec::with_capacity(parsed.authenticator_data.len() + 32);
    signed.extend_from_slice(&parsed.authenticator_data);
    signed.extend_from_slice(&cdh);

    // Select scoped FIDO root pool.
    let issuer_classified = classify_issuer_dn(&leaf.tbs_certificate.issuer.to_string());
    if let Some(forced) = opts.force_root {
        if issuer_classified != AttestationRoot::Unknown && issuer_classified != forced {
            return Err(Error::PolicyViolation {
                reason: format!(
                    "FIDO leaf issuer classified as {}, but required {}",
                    issuer_classified.as_str(),
                    forced.as_str()
                ),
            });
        }
    }
    let pool = match opts.force_root {
        Some(AttestationRoot::YubicoFidoU2f) => RootPool::YubicoFidoU2f,
        Some(AttestationRoot::YubicoFido2) => RootPool::YubicoFido2,
        Some(AttestationRoot::SoloKeysNitrokey) => RootPool::NitrokeyFido,
        Some(AttestationRoot::Token2) => RootPool::Token2Fido,
        Some(AttestationRoot::GoogleTitan) => RootPool::GoogleTitanFido,
        Some(AttestationRoot::Feitian) => RootPool::FeitianFido,
        Some(AttestationRoot::Unknown) | None => RootPool::FidoMds3All,
    };
    let scoped_store = cfg.roots.scoped(pool);
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);

    let chain_len =
        chain::build_and_verify_allowing_pinned_leaf(&leaf, &[], &scoped_store, now)?.len();

    // Verify enrollment signature over authData || SHA256(challenge).
    let sig_oid = if let Some(alg) = parsed.sig_alg {
        cose_alg_to_x509_oid(alg)?
    } else {
        leaf.signature_algorithm.oid
    };
    chain::verify_signature(
        &signed,
        &parsed.enrollment_sig,
        &leaf.tbs_certificate.subject_public_key_info,
        sig_oid,
        None,
    )?;

    // Enforce UP (User Present) flag at enrollment and record UP/UV verdicts.
    let up = ad.flags & 0x01 != 0;
    let uv = ad.flags & 0x04 != 0;
    if !up {
        return Err(Error::PolicyViolation {
            reason: format!(
                "FIDO authData UP (User Present) flag not set at enrollment (flags=0x{:02x})",
                ad.flags
            ),
        });
    }

    // AAGUID extension cross-check when present on the leaf cert.
    if let Some(cag) = cert_aaguid(&leaf)? {
        if cag != ad.aaguid {
            return Err(Error::Aaguid {
                expected: hex::encode(ad.aaguid),
                got: hex::encode(cag),
            });
        }
    }

    // Defense-in-depth: reject software-only keyProtection in MDS3 metadata.
    check_aaguid_keyprotection(crate::roots::generated::FIDO_AAGUID_METADATA, &ad.aaguid)?;

    // --expect-aaguid / --allowed-aaguid pinning.
    if let Some(hexstr) = &opts.expect_aaguid_hex {
        let want = parse_aaguid_hex(hexstr)?;
        if ad.aaguid != want && !cfg.extra_aaguids_allowed.contains(&ad.aaguid) {
            return Err(Error::Aaguid {
                expected: hex::encode(want),
                got: hex::encode(ad.aaguid),
            });
        }
    } else if !cfg.extra_aaguids_allowed.is_empty()
        && !cfg.extra_aaguids_allowed.contains(&ad.aaguid)
    {
        return Err(Error::Aaguid {
            expected: cfg
                .extra_aaguids_allowed
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .join(","),
            got: hex::encode(ad.aaguid),
        });
    }

    // Extract COSE credential public key.
    let cose = cose_to_pubkey(&ad.cose_pubkey_cbor)?;
    let candidate_ssh_line = derive_ssh_line(&cose);

    let root_used = match opts.force_root {
        Some(r) => r,
        None => issuer_classified,
    };

    let mut report = AttestationReport::new(family);
    report.trusted = true;
    report.policy_ok = true;
    report.verdicts.presence.asserted = up;
    report.verdicts.presence.source = format!("fido-authdata-up flags=0x{:02x}", ad.flags);
    report.verdicts.user_verification.asserted = uv;
    report.verdicts.user_verification.source = format!("fido-authdata-uv flags=0x{:02x}", ad.flags);
    report.details = serde_json::json!({
        "source": parsed.source,
        "root_used": root_used.as_str(),
        "aaguid": hex::encode(ad.aaguid),
        "credential_id_hex": hex::encode(&ad.credential_id),
        "sign_count": ad.sign_count,
        "flags": ad.flags,
        "rp_id_hash_ok": true,
        "chain_len": chain_len,
        "proof_kind": "hardware_bound_strong",
    });

    report.finalize_with_policy(
        cfg,
        Some(&cose.spki_der),
        candidate_ssh_line.as_deref(),
        None,
    )?;
    Ok(report)
}

fn derive_ssh_line(c: &CosePubkey) -> Option<String> {
    use base64::Engine;
    use ssh_encoding::Encode;
    match c.alg {
        COSE_ALG_EDDSA => {
            let mut blob = Vec::new();
            "ssh-ed25519".encode(&mut blob).ok()?;
            c.raw.as_slice().encode(&mut blob).ok()?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
            Some(format!("ssh-ed25519 {b64}"))
        }
        COSE_ALG_ES256 => {
            let mut blob = Vec::new();
            "ecdsa-sha2-nistp256".encode(&mut blob).ok()?;
            "nistp256".encode(&mut blob).ok()?;
            c.raw.as_slice().encode(&mut blob).ok()?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
            Some(format!("ecdsa-sha2-nistp256 {b64}"))
        }
        _ => None,
    }
}

/// Suppress unused-import warnings on `RootStore` in builds that don't read it
/// directly (it's reached transitively via `cfg.roots`).
#[allow(dead_code)]
fn _force_use_root_store(_r: &RootStore) {}

/// Publicly-known FIDO2 authenticator AAGUIDs sourced at build time.
pub mod aaguids {
    pub fn known_aaguids() -> Vec<(&'static str, [u8; 16])> {
        crate::roots::generated::FIDO_AAGUID_METADATA
            .iter()
            .map(|(aag, desc, _vendor, _kp)| (*desc, **aag))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aaguid_table_well_formed() {
        use std::collections::HashSet;
        let table = aaguids::known_aaguids();
        assert!(
            !table.is_empty(),
            "FIDO MDS3 AAGUID table is empty; check SYNA_TRUST_ROOTS_DIR / trust-anchors"
        );
        let mut seen: HashSet<[u8; 16]> = HashSet::new();
        for (name, aag) in &table {
            assert!(
                seen.insert(*aag),
                "duplicate AAGUID {} for {name}",
                hex::encode(aag)
            );
        }
    }

    #[test]
    fn vendor_root_loading() {
        let store = crate::roots::RootStore::bundled();
        assert!(
            store.roots.len() >= 5,
            "bundled() returned {} roots, expected >= 5",
            store.roots.len()
        );
    }

    #[test]
    fn rejects_missing_at_flag() {
        let mut authdata = vec![0u8; 37];
        let err = parse_auth_data(&authdata).unwrap_err();
        assert!(matches!(err, Error::Parse(_)));
        authdata[32] = 0x40;
        let err2 = parse_auth_data(&authdata).unwrap_err();
        assert!(matches!(err2, Error::Parse(_)));
    }

    #[test]
    fn aaguid_hex_parser() {
        let a = parse_aaguid_hex("00000000-0000-0000-0000-000000000000").unwrap();
        assert_eq!(a, [0u8; 16]);
        let b = parse_aaguid_hex("aabbccdd-eeff-0011-2233-445566778899").unwrap();
        assert_eq!(
            b,
            [
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                0x88, 0x99
            ]
        );
    }

    #[test]
    fn keyprotection_check_accepts_hardware_class() {
        let aag = [0x11u8; 16];
        let table: &[(&[u8; 16], &str, &str, &str)] = &[(&aag, "HW key", "vendor", "hardware")];
        assert!(check_aaguid_keyprotection(table, &aag).is_ok());

        let table_se: &[(&[u8; 16], &str, &str, &str)] =
            &[(&aag, "SE key", "vendor", "secure_element")];
        assert!(check_aaguid_keyprotection(table_se, &aag).is_ok());

        let table_tee: &[(&[u8; 16], &str, &str, &str)] = &[(&aag, "TEE key", "vendor", "tee")];
        assert!(check_aaguid_keyprotection(table_tee, &aag).is_ok());

        // Mixed: as long as at least one hardware-class token is present,
        // accept (matches the extractor's filter rule).
        let table_mixed: &[(&[u8; 16], &str, &str, &str)] =
            &[(&aag, "Mixed", "vendor", "hardware,software")];
        assert!(check_aaguid_keyprotection(table_mixed, &aag).is_ok());
    }

    #[test]
    fn keyprotection_check_rejects_software_only() {
        let aag = [0x22u8; 16];
        let table: &[(&[u8; 16], &str, &str, &str)] =
            &[(&aag, "Software Passkey", "softvendor", "software")];
        let err = check_aaguid_keyprotection(table, &aag).unwrap_err();
        match err {
            Error::PolicyViolation { reason } => {
                assert!(
                    reason.contains("software-only keyProtection"),
                    "unexpected reason: {reason}"
                );
                assert!(reason.contains(&hex::encode(aag)));
                assert!(reason.contains("Software Passkey"));
            }
            other => panic!("expected PolicyViolation, got {other:?}"),
        }

        // remote_handle alone (without any hardware token) is also software-class.
        let table_rh: &[(&[u8; 16], &str, &str, &str)] =
            &[(&aag, "Remote", "softvendor", "remote_handle,software")];
        assert!(matches!(
            check_aaguid_keyprotection(table_rh, &aag),
            Err(Error::PolicyViolation { .. })
        ));
    }

    #[test]
    fn keyprotection_check_passes_when_unknown_or_empty() {
        let aag = [0x33u8; 16];
        let other = [0x44u8; 16];
        // Empty csv: e.g. pre-filter MDS3 entry with no keyProtection metadata.
        let table_empty: &[(&[u8; 16], &str, &str, &str)] = &[(&aag, "Unknown", "vendor", "")];
        assert!(check_aaguid_keyprotection(table_empty, &aag).is_ok());

        // AAGUID not in table: no extra rejection (cross-cutting policies
        // such as --expect-aaguid handle pinning separately).
        let table: &[(&[u8; 16], &str, &str, &str)] = &[(&aag, "Other", "vendor", "software")];
        assert!(check_aaguid_keyprotection(table, &other).is_ok());
    }

    #[test]
    fn detects_attestation_object() {
        assert!(looks_like_attestation_object(&[0xa3, 0x00]));
        assert!(!looks_like_attestation_object(&[0x00, 0x00]));
        assert!(!looks_like_attestation_object(&[]));
    }

    #[test]
    fn classify_issuer_dn_known_vendors() {
        assert_eq!(
            classify_issuer_dn("CN=Yubico U2F Root"),
            AttestationRoot::YubicoFidoU2f
        );
        assert_eq!(
            classify_issuer_dn("CN=Yubico FIDO2 Attestation"),
            AttestationRoot::YubicoFido2
        );
        assert_eq!(
            classify_issuer_dn("CN=SoloKeys Root"),
            AttestationRoot::SoloKeysNitrokey
        );
        assert_eq!(
            classify_issuer_dn("CN=Nitrokey 3"),
            AttestationRoot::SoloKeysNitrokey
        );
        assert_eq!(
            classify_issuer_dn("CN=Token2 T2F2"),
            AttestationRoot::Token2
        );
        assert_eq!(
            classify_issuer_dn("CN=Google Titan"),
            AttestationRoot::GoogleTitan
        );
        assert_eq!(
            classify_issuer_dn("CN=Feitian ePass"),
            AttestationRoot::Feitian
        );
        assert_eq!(
            classify_issuer_dn("CN=Random Other"),
            AttestationRoot::Unknown
        );
    }
}
