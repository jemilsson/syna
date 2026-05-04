//! FIDO2 / WebAuthn packed attestation verifier shared by YubiKey SK and Nitrokey 3.
//!
//! # ClientDataHash derivation (CRITICAL)
//!
//! The plan that bootstrapped this module suggested constructing a synthetic
//! `CollectedClientData` JSON of the form
//! `{"type":"webauthn.create","challenge":"<b64url>","origin":"ssh:","crossOrigin":false}`
//! and hashing that. **This is incorrect** for the OpenSSH SK enrollment flow.
//!
//! Verified against current upstream:
//!
//! * `openssh-portable/ssh-sk.c` — `sshsk_enroll()` accepts a caller-supplied
//!   challenge buffer (or 32 random bytes from `arc4random_buf`) and forwards
//!   the raw bytes to the SK middleware.
//!   <https://github.com/openssh/openssh-portable/blob/master/ssh-sk.c>
//! * `openssh-portable/sk-usbhid.c` — `sk_enroll()` calls
//!   `fido_cred_set_clientdata(cred, challenge, challenge_len)`.
//!   <https://github.com/openssh/openssh-portable/blob/master/sk-usbhid.c>
//! * `Yubico/libfido2/src/cred.c` — `fido_cred_set_clientdata()` runs
//!   `fido_sha256(&cred->cdh, data, data_len)`. The clientdata hash is therefore
//!   `SHA256(raw_challenge_bytes)` with no JSON wrapping.
//!   <https://github.com/Yubico/libfido2/blob/main/src/cred.c>
//!
//! Consequently this verifier expects the caller to provide the original
//! challenge bytes (whatever `ssh-keygen -O challenge=<file>` saw at enrollment
//! time). The `ssh-sk-attest-v01` envelope itself does NOT carry the challenge.
//!
//! # Authenticator data
//!
//! For `fmt == "packed"` the `authenticatorData` MUST set the `AT` flag (0x40)
//! and embed `attestedCredentialData = AAGUID(16) || credIdLen(2) || credId ||
//! COSE pubkey`. We parse and enforce both invariants.
//!
//! # Inputs accepted
//!
//! 1. The OpenSSH `ssh-sk-attest-v01` envelope (`ssh::parse_sk_attestation`).
//! 2. A raw WebAuthn `attestationObject` (CBOR map with `fmt`, `authData`,
//!    `attStmt`). Autodetected on the leading byte (`0xa3` — CBOR map with
//!    three entries — or any CBOR map start in `0xa1..=0xbf`).

use crate::roots::RootStore;
use crate::{oids, ssh, AttestationReport, Error, Family, VerifierConfig};
use ciborium::value::Value as CborValue;
use der::{Decode, Encode};
use sha2::Digest;
use x509_cert::Certificate;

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
}

/// Optional knobs callers pass alongside `VerifierConfig`.
#[derive(Default, Clone)]
pub struct FidoOptions {
    /// Original challenge bytes used at enrollment time. Required to recompute
    /// the clientdata hash. Without this, signature verification cannot proceed.
    pub challenge: Option<Vec<u8>>,
    /// If `Some`, the verifier will refuse any chain whose terminating root is
    /// not in this allowlist. Used by `nitrokey::verify` to pin to SoloKeys.
    pub force_root: Option<AttestationRoot>,
    /// Hex-encoded AAGUID the caller insists on (16 bytes / 32 hex chars,
    /// dashes ignored).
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
    // The remainder is a CBOR-encoded COSE_Key; ciborium will tell us how many
    // bytes it consumed via from_reader's position, but the simpler approach is
    // to attempt decode and re-encode to learn the canonical length. We just
    // decode once to validate it parses, then keep the raw tail.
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
    /// Raw form for ssh-pubkey comparisons. For ECDSA P-256 this is the
    /// uncompressed SEC1 point (0x04 || x || y). For Ed25519 it's the 32-byte
    /// public key.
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
                    // For OKP/EC2 with key material in -2/-3; for RSA -1 = n.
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
    // RSA uses different label semantics: kty=3 (RSA), -1 = n (modulus), -2 = e.
    if kty == Some(3) {
        // re-extract correctly for RSA.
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
            // EC2, P-256 — kty=2, crv=1.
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
            // OKP, Ed25519 — kty=1, crv=6, -2 = x (32 bytes).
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
    // SPKI(Ed25519) = SEQUENCE { AlgorithmIdentifier(1.3.101.112), BIT STRING(raw32) }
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
    // CBOR major type 5 (map) with small length: first byte in 0xa0..=0xbf.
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

/// Parse, dispatching on the leading byte heuristic.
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

/// Look up an extension in a parsed certificate.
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

/// Extract AAGUID from cert ext 1.3.6.1.4.1.45724.1.1.4.
/// Per FIDO Authenticator Cert spec the value is an OCTET STRING of OCTET STRING(16).
fn cert_aaguid(cert: &Certificate) -> Result<Option<[u8; 16]>, Error> {
    let ext = match cert_extension(cert, oids::FIDO_AAGUID) {
        Some(e) => e,
        None => return Ok(None),
    };
    let raw = ext.extn_value.as_bytes();
    // The extension value is an OCTET STRING wrapping the 16-byte AAGUID.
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

fn parse_aaguid_hex(s: &str) -> Result<[u8; 16], Error> {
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

fn classify_root(roots: &RootStore, idx: usize) -> AttestationRoot {
    // We tag bundled roots by their position; see fido_root_classifier().
    // But simpler: re-classify by matching subject DN substrings of known roots.
    let cert = &roots.roots[idx];
    let subj = cert
        .tbs_certificate
        .subject
        .to_string()
        .to_ascii_lowercase();
    if subj.contains("yubico u2f") || subj.contains("yubico fido u2f") {
        AttestationRoot::YubicoFidoU2f
    } else if subj.contains("yubico fido2") || subj.contains("yubico attestation") {
        AttestationRoot::YubicoFido2
    } else if subj.contains("solo") || subj.contains("nitrokey") {
        AttestationRoot::SoloKeysNitrokey
    } else if subj.contains("token2") {
        AttestationRoot::Token2
    } else if subj.contains("titan") {
        AttestationRoot::GoogleTitan
    } else if subj.contains("feitian") {
        AttestationRoot::Feitian
    } else {
        AttestationRoot::Unknown
    }
}

/// Verify a FIDO attestation. Public entry point used by `nitrokey::verify` too.
pub fn verify(
    input: &[u8],
    cfg: &VerifierConfig,
    opts: &FidoOptions,
) -> Result<AttestationReport, Error> {
    verify_inner(input, cfg, opts).or_else(|e| {
        let mut r = AttestationReport::new(Family::FidoSk);
        r.errors.push(e.to_string());
        Err(e).map(|()| r)
    })
}

fn verify_inner(
    input: &[u8],
    cfg: &VerifierConfig,
    opts: &FidoOptions,
) -> Result<AttestationReport, Error> {
    let parsed = parse_input(input)?;
    let leaf = Certificate::from_der(&parsed.leaf_cert_der)
        .map_err(|e| Error::Parse(format!("leaf cert DER: {e}")))?;

    // Reconstruct clientdata hash from the caller-supplied challenge.
    let challenge = opts.challenge.as_ref().ok_or_else(|| {
        Error::PolicyViolation {
            reason: "FIDO challenge not supplied; pass --challenge=<file> matching the bytes given to `ssh-keygen -O challenge=...` at enrollment time".into(),
        }
    })?;
    let cdh = sha2::Sha256::digest(challenge);

    // Verify enrollment_sig over authData || cdh against leaf cert SPKI.
    let mut signed = Vec::with_capacity(parsed.authenticator_data.len() + 32);
    signed.extend_from_slice(&parsed.authenticator_data);
    signed.extend_from_slice(&cdh);

    let sig_oid = if let Some(alg) = parsed.sig_alg {
        cose_alg_to_x509_oid(alg)?
    } else {
        // Use signature algorithm from the leaf cert itself; FIDO packed
        // attestation requires the sig to use the same algorithm as the cert.
        leaf.signature_algorithm.oid
    };
    crate::chain::verify_signature(
        &signed,
        &parsed.enrollment_sig,
        &leaf.tbs_certificate.subject_public_key_info,
        sig_oid,
        leaf.signature_algorithm.parameters.as_ref(),
    )?;

    // Parse authData and cross-check rpIdHash, AAGUID.
    let ad = parse_auth_data(&parsed.authenticator_data)?;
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

    // AAGUID extension cross-check.
    let cert_aag = cert_aaguid(&leaf)?;
    if let Some(cag) = cert_aag {
        if cag != ad.aaguid {
            return Err(Error::Aaguid {
                expected: hex::encode(ad.aaguid),
                got: hex::encode(cag),
            });
        }
    }

    // --expect-aaguid honoring.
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

    // Build chain to a bundled root. Try each root family.
    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    if cfg.roots.roots.is_empty() {
        return Err(Error::ChainBuild(
            "no FIDO attestation roots bundled (yubico-fido / solokeys-nitrokey TODO)".into(),
        ));
    }
    // build_and_verify walks the whole RootStore in one pass and returns the
    // chain ending at whichever bundled root matched.
    let chain = crate::chain::build_and_verify(&leaf, &[], &cfg.roots, at)?;
    let chain_len = chain.len();
    let last = chain.last().unwrap();
    let last_idx = cfg
        .roots
        .roots
        .iter()
        .position(|r| std::ptr::eq(r as *const _, *last as *const _))
        .unwrap_or(0);
    let root_used = classify_root(&cfg.roots, last_idx);

    if let Some(forced) = opts.force_root {
        if root_used != forced {
            return Err(Error::PolicyViolation {
                reason: format!("chained to {root_used:?} but caller required {forced:?}"),
            });
        }
    }

    // Pubkey-matches policy.
    if let Some(want) = &cfg.require_pubkey_matches {
        let cose = cose_to_pubkey(&ad.cose_pubkey_cbor)?;
        let candidate_ssh_line = derive_ssh_line(&cose);
        if !want.matches(&cose.spki_der, candidate_ssh_line.as_deref()) {
            return Err(Error::PolicyViolation {
                reason: "credential public key in authData does not match --require-pubkey-matches"
                    .into(),
            });
        }
    }

    let mut report = AttestationReport::new(Family::FidoSk);
    report.trusted = true;
    // WebAuthn authData flags: bit 0 (0x01) = UP (User Presence), bit 2 (0x04) = UV.
    let up = ad.flags & 0x01 != 0;
    let uv = ad.flags & 0x04 != 0;
    report.verdicts.presence.asserted = up;
    report.verdicts.presence.source = format!("fido-authdata-up flags=0x{:02x}", ad.flags);
    report.verdicts.user_verification.asserted = uv;
    report.verdicts.user_verification.source = format!("fido-authdata-uv flags=0x{:02x}", ad.flags);
    report.enforce_presence_uv(&cfg.policy)?;
    report.policy_ok = true;
    report.details = serde_json::json!({
        "source": parsed.source,
        "root_used": root_used.as_str(),
        "chain_len": chain_len,
        "aaguid": hex::encode(ad.aaguid),
        "credential_id_hex": hex::encode(&ad.credential_id),
        "sign_count": ad.sign_count,
        "flags": ad.flags,
        "rp_id_hash_ok": true,
    });
    Ok(report)
}

fn derive_ssh_line(c: &CosePubkey) -> Option<String> {
    use base64::Engine;
    use ssh_encoding::Encode;
    match c.alg {
        COSE_ALG_EDDSA => {
            // ssh-ed25519 wire: string "ssh-ed25519" + string(32 raw)
            let mut blob = Vec::new();
            "ssh-ed25519".encode(&mut blob).ok()?;
            c.raw.as_slice().encode(&mut blob).ok()?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
            Some(format!("ssh-ed25519 {b64}"))
        }
        COSE_ALG_ES256 => {
            // ecdsa-sha2-nistp256 wire: string("ecdsa-sha2-nistp256") + string("nistp256") + string(point)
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

/// Publicly-known FIDO2 authenticator AAGUIDs, indexed by human-friendly
/// device name. Sourced from vendor documentation and the FIDO Metadata
/// Service (MDS3). The verifier does not enforce on this list (the cert
/// extension OID drives chain-trust), but exposing it lets `--json` output
/// map AAGUID -> device name for ops audit.
///
/// This is a starter set — extend as new vendor models are released.
pub mod aaguids {
    /// `(device_name, aaguid_bytes)` pairs.
    pub const KNOWN_AAGUIDS: &[(&str, [u8; 16])] = &[
        // Yubico — published at https://support.yubico.com/hc/en-us/articles/360016648959
        (
            "YubiKey 5 Series (USB-A, no NFC)",
            hex16("cb69481e8ff7403993ec0a2729a154a8"),
        ),
        ("YubiKey 5 NFC", hex16("fa2b99dc9e3942578f924a30d23c4118")),
        ("YubiKey 5Ci", hex16("c5ef55ffad9a4b9fb580adebafe026d0")),
        // SoloKeys / Nitrokey 3 — published in solokeys/solo and Nitrokey docs.
        (
            "SoloKey Somu / Solo 1",
            hex16("8876631bd4a0427f5773446839a193f1"),
        ),
        ("Nitrokey 3", hex16("2cd2f727f6ca441b8094271ddaeb2bc8")),
        // Token2 T2F2 — from FIDO MDS3.
        (
            "Token2 T2F2 / PIN+ FIDO2",
            hex16("ab32f0c6219240289b6cb2ae4cf3a248"),
        ),
        // Google Titan v2 — from FIDO MDS3.
        (
            "Google Titan Security Key v2",
            hex16("42b4fb4a2866439ca1018d9709332e0c"),
        ),
        // Feitian — from FIDO MDS3.
        (
            "Feitian ePass FIDO2 NFC",
            hex16("833b721aff5f4d00bb2ebdda3ec01e29"),
        ),
        (
            "Feitian BioPass FIDO2",
            hex16("77010bd7212a4fc9b236d2ca5e9d4084"),
        ),
    ];

    /// Compile-time hex -> [u8; 16] for the AAGUID table above. Accepts a
    /// 32-char ASCII hex string with no separators. Panics at const-eval time
    /// on malformed input, which surfaces as a build error.
    const fn hex16(s: &str) -> [u8; 16] {
        let bytes = s.as_bytes();
        assert!(bytes.len() == 32, "AAGUID hex must be 32 chars");
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            out[i] = (hex_nibble(bytes[2 * i]) << 4) | hex_nibble(bytes[2 * i + 1]);
            i += 1;
        }
        out
    }

    const fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("non-hex char in AAGUID literal"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aaguid_table_well_formed() {
        use std::collections::HashSet;
        // The 16-byte length is enforced statically by the [u8; 16] type.
        // The runtime invariant we still need to check is uniqueness, since
        // a typo'd duplicate would silently shadow a vendor entry.
        let mut seen: HashSet<[u8; 16]> = HashSet::new();
        for (name, aag) in aaguids::KNOWN_AAGUIDS {
            assert!(
                seen.insert(*aag),
                "duplicate AAGUID {} for {name}",
                hex::encode(aag)
            );
        }
        // AAGUID table is a const, so emptiness is a compile-time property.
        // Use a const assertion so a future edit that empties the table
        // fails the build, not the test.
        const _NON_EMPTY: () = assert!(
            !aaguids::KNOWN_AAGUIDS.is_empty(),
            "KNOWN_AAGUIDS must not be empty"
        );
    }

    #[test]
    fn vendor_root_loading() {
        // RootStore::bundled() should at minimum include Yubico FIDO U2F roots
        // (5 certs as of bundle date). New vendors (Token2 / Titan / Feitian)
        // currently land 0 certs because their PEMs are MISSING; this test
        // pins the lower bound so a future PEM-fetch slice can update the
        // count and confirm it strictly increased.
        let store = crate::roots::RootStore::bundled();
        assert!(
            store.roots.len() >= 5,
            "bundled() returned {} roots, expected >= 5 (yubico-fido-u2f bundle)",
            store.roots.len()
        );
    }

    #[test]
    fn rejects_missing_at_flag() {
        let mut authdata = vec![0u8; 37];
        // flags = 0
        let err = parse_auth_data(&authdata).unwrap_err();
        assert!(matches!(err, Error::Parse(_)));
        authdata[32] = 0x40;
        // still too short for cred data header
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
    fn detects_attestation_object() {
        assert!(looks_like_attestation_object(&[0xa3, 0x00]));
        assert!(!looks_like_attestation_object(&[0x00, 0x00]));
        assert!(!looks_like_attestation_object(&[]));
    }
}
