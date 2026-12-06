//! X.509 path building and signature verification.
//!
//! Public API:
//! - `build_and_verify(leaf, intermediates, roots, at) -> chain leaf->root` (full validity + sig check on every link).
//! - `verify_signature(signed_bytes, signature, spki, alg_oid, params) -> ()` for non-cert signatures
//!   (FIDO sig over authData||clientDataHash, TPM AK sig over TPMS_ATTEST).

use crate::roots::RootStore;
use crate::Error;
use const_oid::ObjectIdentifier;
use der::Encode;
use spki::SubjectPublicKeyInfoOwned;
use std::collections::HashSet;
use time::OffsetDateTime;
use x509_cert::Certificate;

// Algorithm OIDs.
const RSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const RSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

// X.509 extension OIDs for CA constraint verification (RFC 5280 §4.2.1.3 & §4.2.1.9).
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// Parse X.509 `BasicConstraints` (`2.5.29.19`):
/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }`.
fn parse_basic_constraints(raw: &[u8]) -> Result<(bool, Option<usize>), Error> {
    use der::{Decode, Reader, SliceReader, Tag};
    let mut outer =
        SliceReader::new(raw).map_err(|e| Error::Parse(format!("BasicConstraints reader: {e}")))?;
    let mut is_ca = false;
    let mut path_len: Option<usize> = None;
    let mut path_len_err: Option<Error> = None;
    outer
        .sequence(|r| {
            if !r.is_finished() && r.peek_tag()? == Tag::Boolean {
                is_ca = bool::decode(r)?;
            }
            if !r.is_finished() && r.peek_tag()? == Tag::Integer {
                let n = der::asn1::Uint::decode(r)?;
                let bytes = n.as_bytes();
                if bytes.len() > 4 {
                    path_len_err = Some(Error::Parse(
                        "BasicConstraints pathLenConstraint exceeds u32 range".into(),
                    ));
                } else {
                    let mut v: u32 = 0;
                    for &b in bytes {
                        v = (v << 8) | (b as u32);
                    }
                    path_len = Some(v as usize);
                }
            }
            if !r.is_finished() {
                return Err(der::Error::new(
                    der::ErrorKind::TrailingData {
                        decoded: r.position(),
                        remaining: r.remaining_len(),
                    },
                    r.position(),
                ));
            }
            Ok(())
        })
        .map_err(|e| Error::Parse(format!("BasicConstraints: {e}")))?;
    if !outer.is_finished() {
        return Err(Error::Parse("BasicConstraints: trailing data".into()));
    }
    if let Some(err) = path_len_err {
        return Err(err);
    }
    Ok((is_ca, path_len))
}

/// Parse X.509 `KeyUsage` (`2.5.29.15`) and return true iff `keyCertSign` (bit 5,
/// MSB-first `0x04` in byte 0) is set.
fn parse_key_usage_has_cert_sign(raw: &[u8]) -> Result<bool, Error> {
    use der::Decode;
    let bs = der::asn1::BitStringRef::from_der(raw)
        .map_err(|e| Error::Parse(format!("KeyUsage: {e}")))?;
    Ok(bs.bit_len() > 5 && (bs.raw_bytes()[0] & 0x04) != 0)
}

/// Enforce RFC 5280 CA constraints (`BasicConstraints` + `KeyUsage`) on `issuer`.
///
/// `intermediates_below` is the number of intermediate CA certificates strictly
/// between the end-entity leaf and `issuer` (0 when `issuer` signs the leaf
/// directly; 1 when `issuer` signs an intermediate CA that signs the leaf).
pub fn verify_ca_constraints(
    issuer: &Certificate,
    intermediates_below: usize,
    is_pinned_root: bool,
) -> Result<(), Error> {
    verify_ca_constraints_inner(issuer, intermediates_below, is_pinned_root, false).map(|_| ())
}

/// Returns `Ok(true)` if the issuer was accepted solely via the legacy
/// missing-`BasicConstraints` device-intermediate exception (so the caller
/// must enforce that its immediate issuer is a pinned trust root).
fn verify_ca_constraints_inner(
    issuer: &Certificate,
    intermediates_below: usize,
    is_pinned_root: bool,
    allow_legacy_missing_bc: bool,
) -> Result<bool, Error> {
    let mut basic_constraints: Option<(bool, Option<usize>)> = None;
    let mut key_cert_sign: Option<bool> = None;

    if let Some(exts) = issuer.tbs_certificate.extensions.as_ref() {
        for ext in exts {
            if ext.extn_id == OID_BASIC_CONSTRAINTS {
                if basic_constraints.is_some() {
                    return Err(Error::ChainBuild(
                        "duplicate BasicConstraints extension on issuer".into(),
                    ));
                }
                basic_constraints = Some(parse_basic_constraints(ext.extn_value.as_bytes())?);
            } else if ext.extn_id == OID_KEY_USAGE {
                if key_cert_sign.is_some() {
                    return Err(Error::ChainBuild(
                        "duplicate KeyUsage extension on issuer".into(),
                    ));
                }
                key_cert_sign = Some(parse_key_usage_has_cert_sign(ext.extn_value.as_bytes())?);
            }
        }
    }

    let mut used_legacy_missing_bc = false;
    if !is_pinned_root {
        match basic_constraints {
            Some((true, path_len)) => {
                if let Some(max_len) = path_len {
                    if intermediates_below > max_len {
                        return Err(Error::ChainBuild(format!(
                            "intermediate CA pathLenConstraint violated ({intermediates_below} > {max_len})"
                        )));
                    }
                }
            }
            Some((false, _)) => {
                return Err(Error::ChainBuild(
                    "intermediate issuer has BasicConstraints cA=FALSE".into(),
                ));
            }
            None if allow_legacy_missing_bc && intermediates_below == 0 => {
                used_legacy_missing_bc = true;
            }
            None => {
                return Err(Error::ChainBuild(
                    "intermediate issuer missing BasicConstraints extension".into(),
                ));
            }
        }
        if key_cert_sign == Some(false) {
            return Err(Error::ChainBuild(
                "intermediate issuer KeyUsage lacks keyCertSign".into(),
            ));
        }
    } else {
        if let Some((is_ca, path_len)) = basic_constraints {
            if !is_ca {
                return Err(Error::ChainBuild(
                    "root issuer has BasicConstraints cA=FALSE".into(),
                ));
            }
            if let Some(max_len) = path_len {
                if intermediates_below > max_len {
                    return Err(Error::ChainBuild(format!(
                        "root CA pathLenConstraint violated ({intermediates_below} > {max_len})"
                    )));
                }
            }
        }
        if key_cert_sign == Some(false) {
            return Err(Error::ChainBuild(
                "root issuer KeyUsage lacks keyCertSign".into(),
            ));
        }
    }

    Ok(used_legacy_missing_bc)
}

/// Build a chain leaf -> ... -> root using bundled+supplied intermediates and the trust store,
/// then verify every signature, CA constraint, and validity window.
///
/// Rejects root-as-leaf presentations; callers that legitimately accept a
/// pinned attestation certificate directly as the leaf (e.g. FIDO/U2F MDS3
/// batch certs) should call [`build_and_verify_allowing_pinned_leaf`].
///
/// Returns the chain in order [leaf, ..., root]. The final element is from `roots.roots`.
pub fn build_and_verify<'a>(
    leaf: &'a Certificate,
    extra_intermediates: &'a [Certificate],
    store: &'a RootStore,
    at: OffsetDateTime,
) -> Result<Vec<&'a Certificate>, Error> {
    build_and_verify_inner(leaf, extra_intermediates, store, at, false, false)
}

/// Like [`build_and_verify`], but allows a certificate that is byte-identical
/// to a trust anchor in `store.roots` to be presented directly as the leaf
/// (used for FIDO/U2F batch attestation certificates pinned in MDS3).
pub fn build_and_verify_allowing_pinned_leaf<'a>(
    leaf: &'a Certificate,
    extra_intermediates: &'a [Certificate],
    store: &'a RootStore,
    at: OffsetDateTime,
) -> Result<Vec<&'a Certificate>, Error> {
    build_and_verify_inner(leaf, extra_intermediates, store, at, true, false)
}

/// Like [`build_and_verify`], but accommodates legacy factory-issued device
/// attestation intermediates (notably YubiKey 4/5 slot `f9` PIV and OpenPGP
/// attestation certificates) that omit the `BasicConstraints` extension.
///
/// Strictly bounded to prevent leaf-as-CA forgery:
/// - Explicit `BasicConstraints cA=FALSE` is still unconditionally rejected.
/// - `KeyUsage`, if present, must still include `keyCertSign`.
/// - Only applies at `intermediates_below == 0` (cannot sign sub-CAs) and
///   only when the legacy intermediate's immediate issuer is a pinned trust
///   root (`chain.len() == 3`: `[leaf, device_intermediate, pinned_root]`).
pub fn build_and_verify_allowing_legacy_device_intermediate<'a>(
    leaf: &'a Certificate,
    extra_intermediates: &'a [Certificate],
    store: &'a RootStore,
    at: OffsetDateTime,
) -> Result<Vec<&'a Certificate>, Error> {
    build_and_verify_inner(leaf, extra_intermediates, store, at, false, true)
}

fn build_and_verify_inner<'a>(
    leaf: &'a Certificate,
    extra_intermediates: &'a [Certificate],
    store: &'a RootStore,
    at: OffsetDateTime,
    allow_pinned_leaf: bool,
    allow_legacy_device_intermediate: bool,
) -> Result<Vec<&'a Certificate>, Error> {
    let mut chain: Vec<&Certificate> = vec![leaf];
    let mut seen_ders: HashSet<Vec<u8>> = HashSet::new();
    if let Ok(leaf_der) = leaf.to_der() {
        seen_ders.insert(leaf_der);
    }
    let mut current = leaf;
    let mut depth = 0usize;
    let mut used_legacy_no_bc_intermediate = false;

    loop {
        depth += 1;
        if depth > 8 {
            return Err(Error::ChainBuild("max depth exceeded".into()));
        }

        check_validity(current, at, "chain link")?;

        if is_self_issued(current) {
            // Top of chain: must be byte-identical to a trusted root (not just a
            // self-signed cert with a matching subject DN).
            if !is_trusted_root(current, store) {
                return Err(Error::RootNotTrusted);
            }
            if depth == 1 && !allow_pinned_leaf {
                return Err(Error::ChainBuild(
                    "root certificate cannot be used as leaf".into(),
                ));
            }
            verify_cert_signature(current, current)?;
            return Ok(chain);
        }

        if depth == 1 && allow_pinned_leaf && is_trusted_root(current, store) {
            return Ok(chain);
        }

        let candidates = find_issuer_candidates(current, store, extra_intermediates);
        if candidates.is_empty() {
            return Err(Error::ChainBuild("no issuer found".into()));
        }

        let intermediates_below = chain.len() - 1;
        let mut chosen: Option<(&'a Certificate, bool, Vec<u8>, bool)> = None;
        let mut last_err: Option<Error> = None;

        for (cand, is_root) in candidates {
            if used_legacy_no_bc_intermediate && !is_root {
                last_err = Some(Error::ChainBuild(
                    "legacy intermediate without BasicConstraints must be directly issued by a pinned root"
                        .into(),
                ));
                continue;
            }
            let Ok(cand_der) = cand.to_der() else {
                continue;
            };
            if seen_ders.contains(&cand_der) {
                last_err = Some(Error::ChainBuild("certificate chain cycle detected".into()));
                continue;
            }
            if let Err(e) = verify_cert_signature(current, cand) {
                last_err = Some(e);
                continue;
            }
            let legacy_no_bc = match verify_ca_constraints_inner(
                cand,
                intermediates_below,
                is_root,
                allow_legacy_device_intermediate,
            ) {
                Ok(used) => used,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let which = if is_root { "root" } else { "chain link" };
            if let Err(e) = check_validity(cand, at, which) {
                last_err = Some(e);
                continue;
            }
            chosen = Some((cand, is_root, cand_der, legacy_no_bc));
            break;
        }

        let (issuer_cert, is_root, issuer_der, legacy_no_bc) = match chosen {
            Some(hit) => hit,
            None => {
                return Err(
                    last_err.unwrap_or_else(|| Error::ChainBuild("no valid issuer found".into()))
                );
            }
        };

        if legacy_no_bc {
            used_legacy_no_bc_intermediate = true;
        }
        seen_ders.insert(issuer_der);
        chain.push(issuer_cert);
        current = issuer_cert;

        if is_root {
            return Ok(chain);
        }
    }
}

fn find_issuer_candidates<'a>(
    cert: &Certificate,
    store: &'a RootStore,
    extras: &'a [Certificate],
) -> Vec<(&'a Certificate, bool)> {
    let Ok(issuer_dn) = cert.tbs_certificate.issuer.to_der() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let sources = store
        .roots
        .iter()
        .map(|c| (c, true))
        .chain(store.intermediates.iter().map(|c| (c, false)))
        .chain(extras.iter().map(|c| (c, false)));
    for (c, is_root) in sources {
        if let Ok(subj) = c.tbs_certificate.subject.to_der() {
            if subj == issuer_dn {
                out.push((c, is_root));
            }
        }
    }
    out
}

fn is_self_issued(c: &Certificate) -> bool {
    let s = c.tbs_certificate.subject.to_der();
    let i = c.tbs_certificate.issuer.to_der();
    matches!((s, i), (Ok(a), Ok(b)) if a == b)
}

/// True iff `cert` is byte-for-byte identical to one of the trusted roots in
/// `store`. Trust anchoring MUST bind to the specific trusted certificate (its
/// exact bytes, hence its public key), NOT merely a matching subject DN: a
/// forged self-signed cert that copies a real root's (public) subject DN would
/// otherwise be accepted as that root (trust-anchor confusion / substitution).
pub fn is_trusted_root(cert: &Certificate, store: &RootStore) -> bool {
    let Ok(cert_der) = cert.to_der() else {
        return false;
    };
    store
        .roots
        .iter()
        .any(|r| r.to_der().map(|d| d == cert_der).unwrap_or(false))
}

fn check_validity(c: &Certificate, at: OffsetDateTime, which: &str) -> Result<(), Error> {
    let nb = c
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs() as i64;
    let na = c
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs() as i64;
    let now = at.unix_timestamp();
    if now < nb || now > na {
        return Err(Error::ExpiredCert {
            which: which.into(),
        });
    }
    Ok(())
}

/// Public wrapper exposing per-link signature verification for callers that build chains
/// using a non-default strategy (e.g. AKI-based EK chains).
pub fn verify_signature_for_cert(cert: &Certificate, issuer: &Certificate) -> Result<(), Error> {
    verify_cert_signature(cert, issuer)
}

fn verify_cert_signature(cert: &Certificate, issuer: &Certificate) -> Result<(), Error> {
    let tbs = cert
        .tbs_certificate
        .to_der()
        .map_err(|e| Error::Parse(e.to_string()))?;
    let sig_alg = &cert.signature_algorithm;
    let sig = cert
        .signature
        .as_bytes()
        .ok_or_else(|| Error::Signature("non-byte-aligned signature".into()))?;
    verify_signature(
        &tbs,
        sig,
        &issuer.tbs_certificate.subject_public_key_info,
        sig_alg.oid,
        sig_alg.parameters.as_ref(),
    )
}

/// Verify a signature over `signed` using the public key in `spki`, dispatching on `alg_oid`.
/// `params` carries algorithm parameters (RSA-PSS RSASSA-PSS-params, ECDSA usually NULL).
pub fn verify_signature(
    signed: &[u8],
    sig: &[u8],
    spki: &SubjectPublicKeyInfoOwned,
    alg_oid: ObjectIdentifier,
    _params: Option<&der::Any>,
) -> Result<(), Error> {
    match alg_oid {
        oid if oid == RSA_SHA256 => verify_rsa_pkcs1_sha256(spki, signed, sig),
        oid if oid == RSA_SHA384 => verify_rsa_pkcs1_sha384(spki, signed, sig),
        oid if oid == RSA_SHA512 => verify_rsa_pkcs1_sha512(spki, signed, sig),
        oid if oid == RSA_SHA1 => Err(Error::Signature("RSA-SHA1 deferred to Stage B".into())),
        oid if oid == RSA_PSS => verify_rsa_pss(spki, signed, sig, _params),
        oid if oid == ECDSA_SHA256 || oid == ECDSA_SHA384 || oid == ECDSA_SHA512 => {
            verify_ecdsa(spki, signed, sig, alg_oid)
        }
        oid if oid == ED25519 => verify_ed25519(spki, signed, sig),
        other => Err(Error::Signature(format!(
            "unsupported algorithm OID: {other}"
        ))),
    }
}

fn rsa_pubkey(spki: &SubjectPublicKeyInfoOwned) -> Result<rsa::RsaPublicKey, Error> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::PublicKeyParts;
    let der_bytes = spki.to_der().map_err(|e| Error::Parse(e.to_string()))?;
    let pk = rsa::RsaPublicKey::from_public_key_der(&der_bytes)
        .map_err(|e| Error::Parse(format!("RSA public key: {e}")))?;
    if pk.size() * 8 < 2048 {
        return Err(Error::Signature(format!(
            "RSA key too small: {} bits (minimum 2048)",
            pk.size() * 8
        )));
    }
    Ok(pk)
}

fn verify_rsa_pkcs1_sha256(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    use sha2::Digest;
    let pk = rsa_pubkey(spki)?;
    let digest = sha2::Sha256::digest(signed);
    let scheme = rsa::pkcs1v15::Pkcs1v15Sign::new::<sha2::Sha256>();
    pk.verify(scheme, &digest, sig)
        .map_err(|e| Error::Signature(format!("RSA-SHA256: {e}")))
}

fn verify_rsa_pkcs1_sha384(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    use sha2::Digest;
    let pk = rsa_pubkey(spki)?;
    let digest = sha2::Sha384::digest(signed);
    let scheme = rsa::pkcs1v15::Pkcs1v15Sign::new::<sha2::Sha384>();
    pk.verify(scheme, &digest, sig)
        .map_err(|e| Error::Signature(format!("RSA-SHA384: {e}")))
}

fn verify_rsa_pkcs1_sha512(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    use sha2::Digest;
    let pk = rsa_pubkey(spki)?;
    let digest = sha2::Sha512::digest(signed);
    let scheme = rsa::pkcs1v15::Pkcs1v15Sign::new::<sha2::Sha512>();
    pk.verify(scheme, &digest, sig)
        .map_err(|e| Error::Signature(format!("RSA-SHA512: {e}")))
}

/// Strip a single ASN.1 EXPLICIT tag header, returning the inner TLV bytes.
fn strip_explicit_tag(tlv: &[u8]) -> &[u8] {
    if tlv.is_empty() {
        return tlv;
    }
    let mut i = 1usize;
    if i >= tlv.len() {
        return tlv;
    }
    let first_len_byte = tlv[i];
    i += 1;
    let body_start = if first_len_byte & 0x80 == 0 {
        i
    } else {
        let n = (first_len_byte & 0x7f) as usize;
        i + n
    };
    if body_start <= tlv.len() {
        &tlv[body_start..]
    } else {
        tlv
    }
}

/// Parse `RSASSA-PSS-params` (RFC 4055 §3.1) and verify a PSS signature.
///
/// Defaults per RFC 4055: hash=SHA-1, MGF=mgf1-SHA-1, saltLen=20, trailerField=1.
/// In practice YubiKey 5.7+ PIV uses SHA-256/MGF1-SHA-256/saltLen=32.
fn verify_rsa_pss(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
    params: Option<&der::Any>,
) -> Result<(), Error> {
    use der::asn1::ObjectIdentifier as Oid;
    use der::{Decode, Reader, SliceReader, Tag, TagNumber};

    const ID_SHA1: Oid = Oid::new_unwrap("1.3.14.3.2.26");
    const ID_SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
    const ID_SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
    const ID_SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");
    const ID_MGF1: Oid = Oid::new_unwrap("1.2.840.113549.1.1.8");

    fn alg_oid(any_bytes: &[u8]) -> Result<Oid, Error> {
        // AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
        let mut r = SliceReader::new(any_bytes).map_err(|e| Error::Parse(e.to_string()))?;
        let inner = r
            .sequence(Oid::decode)
            .map_err(|e| Error::Parse(format!("AlgId: {e}")))?;
        Ok(inner)
    }

    let (hash_oid, mgf_hash_oid, salt_len) = if let Some(any) = params {
        // Parse RSASSA-PSS-params manually to avoid derive complexity.
        let mut hash_oid = ID_SHA1;
        let mut mgf_oid = ID_MGF1;
        let mut mgf_inner_oid = ID_SHA1;
        let mut salt_len: u32 = 20;
        let mut salt_len_too_large = false;
        let der_bytes = any.to_der().map_err(|e| Error::Parse(e.to_string()))?;
        let mut r = SliceReader::new(&der_bytes).map_err(|e| Error::Parse(e.to_string()))?;
        r.sequence(|r| {
            while !r.is_finished() {
                let tag = r.peek_tag()?;
                match tag {
                    Tag::ContextSpecific {
                        number: TagNumber::N0,
                        constructed: true,
                    } => {
                        let body = r.tlv_bytes()?;
                        // skip outer [0] header: find inner SEQUENCE
                        let inner = strip_explicit_tag(body);
                        if let Ok(o) = alg_oid(inner) {
                            hash_oid = o;
                        }
                    }
                    Tag::ContextSpecific {
                        number: TagNumber::N1,
                        constructed: true,
                    } => {
                        let body = r.tlv_bytes()?;
                        let inner = strip_explicit_tag(body);
                        // inner is AlgorithmIdentifier { mgf1, AlgorithmIdentifier(hash) }
                        let mut rr = SliceReader::new(inner)?;
                        let _ = rr.sequence(|rr| {
                            mgf_oid = Oid::decode(rr)?;
                            // parameters: AlgorithmIdentifier
                            let inner_alg_bytes = rr.tlv_bytes()?;
                            if let Ok(o) = alg_oid(inner_alg_bytes) {
                                mgf_inner_oid = o;
                            }
                            Ok::<(), der::Error>(())
                        });
                    }
                    Tag::ContextSpecific {
                        number: TagNumber::N2,
                        constructed: true,
                    } => {
                        let body = r.tlv_bytes()?;
                        let inner = strip_explicit_tag(body);
                        // INTEGER (non-negative, fits in u32)
                        let n = der::asn1::Uint::from_der(inner)?;
                        let bytes = n.as_bytes();
                        if bytes.len() > 4 {
                            salt_len_too_large = true;
                        } else {
                            let mut s: u32 = 0;
                            for &b in bytes {
                                s = (s << 8) | (b as u32);
                            }
                            salt_len = s;
                        }
                    }
                    Tag::ContextSpecific {
                        number: TagNumber::N3,
                        constructed: true,
                    } => {
                        let _ = r.tlv_bytes()?; // trailerField, ignored
                    }
                    _ => {
                        let _ = r.tlv_bytes()?;
                    }
                }
            }
            Ok::<(), der::Error>(())
        })
        .map_err(|e| Error::Parse(format!("RSASSA-PSS-params: {e}")))?;

        if salt_len_too_large {
            return Err(Error::Parse(
                "RSASSA-PSS saltLength exceeds 4-byte unsigned integer limit".into(),
            ));
        }

        if mgf_oid != ID_MGF1 {
            return Err(Error::Signature(format!("PSS MGF != mgf1: {mgf_oid}")));
        }
        (hash_oid, mgf_inner_oid, salt_len as usize)
    } else {
        (ID_SHA1, ID_SHA1, 20)
    };

    if hash_oid != mgf_hash_oid {
        return Err(Error::Signature(format!(
            "PSS hash {hash_oid} != MGF1 hash {mgf_hash_oid}; mismatched hashes unsupported"
        )));
    }

    if hash_oid == ID_SHA1 {
        return Err(Error::Signature("RSA-PSS with SHA-1 is rejected".into()));
    }

    use sha2::Digest as _;
    let pk = rsa_pubkey(spki)?;
    let res = match hash_oid {
        h if h == ID_SHA256 => {
            let d = sha2::Sha256::digest(signed);
            pk.verify(
                rsa::pss::Pss::new_with_salt::<sha2::Sha256>(salt_len),
                &d,
                sig,
            )
        }
        h if h == ID_SHA384 => {
            let d = sha2::Sha384::digest(signed);
            pk.verify(
                rsa::pss::Pss::new_with_salt::<sha2::Sha384>(salt_len),
                &d,
                sig,
            )
        }
        h if h == ID_SHA512 => {
            let d = sha2::Sha512::digest(signed);
            pk.verify(
                rsa::pss::Pss::new_with_salt::<sha2::Sha512>(salt_len),
                &d,
                sig,
            )
        }
        other => return Err(Error::Signature(format!("PSS hash unsupported: {other}"))),
    };
    res.map_err(|e| Error::Signature(format!("RSA-PSS: {e}")))
}

fn verify_ecdsa(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
    alg_oid: ObjectIdentifier,
) -> Result<(), Error> {
    use crate::key_policy::{
        ec_curve_oid_from_spki, p256_public_key_from_spki, p384_public_key_from_spki,
        p521_public_key_from_spki, OID_P256, OID_P384, OID_P521,
    };
    use sha2::Digest as _;

    let digest: Vec<u8> = match alg_oid {
        o if o == ECDSA_SHA256 => sha2::Sha256::digest(signed).to_vec(),
        o if o == ECDSA_SHA384 => sha2::Sha384::digest(signed).to_vec(),
        o if o == ECDSA_SHA512 => sha2::Sha512::digest(signed).to_vec(),
        other => {
            return Err(Error::Signature(format!(
                "unsupported ECDSA hash OID: {other}"
            )))
        }
    };

    let curve_oid = ec_curve_oid_from_spki(spki)?.ok_or_else(|| {
        Error::Parse(format!(
            "ECDSA key: unsupported algorithm OID: {}",
            spki.algorithm.oid
        ))
    })?;

    match curve_oid {
        o if o == OID_P256 => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::{DerSignature, VerifyingKey};
            let pk = p256_public_key_from_spki(spki)?;
            let vk = VerifyingKey::from(&pk);
            let s = DerSignature::from_bytes(sig)
                .map_err(|e| Error::Parse(format!("ECDSA sig: {e}")))?;
            vk.verify_prehash(&digest, &s)
                .map_err(|e| Error::Signature(format!("ECDSA-P256: {e}")))
        }
        o if o == OID_P384 => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            use p384::ecdsa::{DerSignature, VerifyingKey};
            let pk = p384_public_key_from_spki(spki)?;
            let vk = VerifyingKey::from(&pk);
            let s = DerSignature::from_bytes(sig)
                .map_err(|e| Error::Parse(format!("ECDSA sig: {e}")))?;
            vk.verify_prehash(&digest, &s)
                .map_err(|e| Error::Signature(format!("ECDSA-P384: {e}")))
        }
        o if o == OID_P521 => {
            use p521::ecdsa::signature::hazmat::PrehashVerifier;
            use p521::ecdsa::{Signature, VerifyingKey};
            use p521::elliptic_curve::sec1::ToEncodedPoint as _;
            let pk = p521_public_key_from_spki(spki)?;
            let vk = VerifyingKey::from_sec1_bytes(pk.to_encoded_point(false).as_bytes())
                .map_err(|e| Error::Parse(format!("P-521 key: {e}")))?;
            let s =
                Signature::from_der(sig).map_err(|e| Error::Parse(format!("ECDSA sig: {e}")))?;
            // `ecdsa::hazmat::bits2field` rejects prehashes shorter than
            // `FieldBytesSize / 2` (33 bytes for P-521), which excludes 32-byte
            // SHA-256 digests. Left-padding with leading zero bytes preserves
            // the exact big-endian integer value per FIPS 186-4 / SEC 1 §4.1.4.
            let prehash: Vec<u8> = if digest.len() < 33 {
                let mut padded = vec![0u8; 33 - digest.len()];
                padded.extend_from_slice(&digest);
                padded
            } else {
                digest
            };
            vk.verify_prehash(&prehash, &s)
                .map_err(|e| Error::Signature(format!("ECDSA-P521: {e}")))
        }
        other => Err(Error::Parse(format!(
            "ECDSA key: unsupported curve OID: {other}"
        ))),
    }
}

fn verify_ed25519(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| Error::Parse("ed25519 SPKI not byte-aligned".into()))?;
    if key_bytes.len() != 32 {
        return Err(Error::Parse(format!(
            "ed25519 key must be 32 bytes, got {}",
            key_bytes.len()
        )));
    }
    let arr: [u8; 32] = key_bytes.try_into().unwrap();
    let vk =
        VerifyingKey::from_bytes(&arr).map_err(|e| Error::Parse(format!("Ed25519 key: {e}")))?;
    if sig.len() != 64 {
        return Err(Error::Signature(format!(
            "ed25519 sig must be 64 bytes, got {}",
            sig.len()
        )));
    }
    let arr: [u8; 64] = sig.try_into().unwrap();
    let s = Signature::from_bytes(&arr);
    vk.verify(signed, &s)
        .map_err(|e| Error::Signature(format!("Ed25519: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roots::RootStore;
    use der::Decode;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};

    fn fixed_at() -> time::OffsetDateTime {
        // 2023-11-14 — a fixed point well within the test certs' 2020-2030 window.
        time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }

    // Build params with a real SUBJECT DN (CN=...), NOT a SubjectAltName.
    // Chain building keys on the subject/issuer DN; an empty subject DN would
    // make every cert look self-issued (subject == issuer).
    fn params_with_cn(cn: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        params
    }

    fn make_root(cn: &str) -> (rcgen::Certificate, KeyPair, Certificate) {
        let kp = KeyPair::generate().unwrap();
        let mut params = params_with_cn(cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let rcgen_cert = params.self_signed(&kp).unwrap();
        let parsed = Certificate::from_der(rcgen_cert.der().as_ref()).unwrap();
        (rcgen_cert, kp, parsed)
    }

    fn make_leaf_signed_by(
        cn: &str,
        issuer_cert: &rcgen::Certificate,
        issuer_kp: &KeyPair,
    ) -> Certificate {
        let leaf_kp = KeyPair::generate().unwrap();
        let params = params_with_cn(cn);
        let rcgen_leaf = params.signed_by(&leaf_kp, issuer_cert, issuer_kp).unwrap();
        Certificate::from_der(rcgen_leaf.der().as_ref()).unwrap()
    }

    /// THE BUG: a forged self-signed cert that copies a real root's subject DN
    /// must be rejected, not accepted, even though `is_self_issued` returns true.
    #[test]
    fn forged_self_signed_root_with_colliding_dn_is_rejected() {
        let (_rcgen_real, _real_kp, real_root) = make_root("Syna Test Root");

        // Forged: different keypair, same subject CN.
        let forged_kp = KeyPair::generate().unwrap();
        let mut forged_params = params_with_cn("Syna Test Root");
        forged_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let rcgen_forged = forged_params.self_signed(&forged_kp).unwrap();
        let forged = Certificate::from_der(rcgen_forged.der().as_ref()).unwrap();

        let mut store = RootStore::empty();
        store.roots.push(real_root);

        let result = build_and_verify(&forged, &[], &store, fixed_at());
        assert!(
            matches!(result, Err(Error::RootNotTrusted)),
            "expected RootNotTrusted, got {result:?}"
        );
    }

    /// A genuine leaf signed by a real root in the trust store must verify OK.
    #[test]
    fn legit_leaf_chains_to_root() {
        let (rcgen_root, root_kp, real_root) = make_root("Syna Test Root");
        let leaf = make_leaf_signed_by("leaf", &rcgen_root, &root_kp);

        let mut store = RootStore::empty();
        store.roots.push(real_root.clone());

        let chain =
            build_and_verify(&leaf, &[], &store, fixed_at()).expect("legit chain must verify");
        assert_eq!(chain.len(), 2, "chain must be [leaf, root]");
        assert_eq!(
            chain[1].tbs_certificate.subject.to_der().unwrap(),
            real_root.tbs_certificate.subject.to_der().unwrap(),
            "last chain element must be the trusted root"
        );
    }

    /// The real root presented directly as the leaf is rejected by
    /// `build_and_verify` and accepted by `build_and_verify_allowing_pinned_leaf`.
    #[test]
    fn real_root_as_leaf_rejected_unless_pinned_allowed() {
        let (_rcgen_root, _root_kp, real_root) = make_root("Syna Test Root");

        let mut store = RootStore::empty();
        store.roots.push(real_root.clone());

        let rejected = build_and_verify(&real_root, &[], &store, fixed_at());
        assert!(
            matches!(rejected, Err(Error::ChainBuild(_))),
            "build_and_verify must reject root-as-leaf, got {rejected:?}"
        );

        let accepted = build_and_verify_allowing_pinned_leaf(&real_root, &[], &store, fixed_at());
        assert!(
            accepted.is_ok(),
            "build_and_verify_allowing_pinned_leaf must accept pinned root: {accepted:?}"
        );
    }

    #[test]
    fn non_ca_leaf_cannot_act_as_intermediate() {
        let (rcgen_root, root_kp, real_root) = make_root("Syna Test Root");

        // End-entity cert (not a CA) signed by root.
        let ee_kp = KeyPair::generate().unwrap();
        let mut ee_params = params_with_cn("End-Entity Acting As CA");
        ee_params.is_ca = IsCa::NoCa;
        let rcgen_ee = ee_params.signed_by(&ee_kp, &rcgen_root, &root_kp).unwrap();
        let ee_cert = Certificate::from_der(rcgen_ee.der().as_ref()).unwrap();

        // Leaf signed by the end-entity cert.
        let leaf = make_leaf_signed_by("Forged Leaf", &rcgen_ee, &ee_kp);

        let mut store = RootStore::empty();
        store.roots.push(real_root);

        let extras = [ee_cert];
        let res = build_and_verify(&leaf, &extras, &store, fixed_at());
        assert!(
            matches!(res, Err(Error::ChainBuild(_))),
            "non-CA intermediate must fail, got {res:?}"
        );
    }

    #[test]
    fn intermediate_path_len_zero_cannot_sign_another_intermediate() {
        let (rcgen_root, root_kp, real_root) = make_root("Syna Test Root");

        let int1_kp = KeyPair::generate().unwrap();
        let mut int1_params = params_with_cn("Intermediate PathLen 0");
        int1_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        int1_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let rcgen_int1 = int1_params
            .signed_by(&int1_kp, &rcgen_root, &root_kp)
            .unwrap();
        let int1_cert = Certificate::from_der(rcgen_int1.der().as_ref()).unwrap();

        // Direct leaf under pathLen=0 intermediate succeeds.
        let direct_leaf = make_leaf_signed_by("Direct Leaf", &rcgen_int1, &int1_kp);
        let mut store = RootStore::empty();
        store.roots.push(real_root);
        let ok = build_and_verify(
            &direct_leaf,
            std::slice::from_ref(&int1_cert),
            &store,
            fixed_at(),
        );
        assert!(
            ok.is_ok(),
            "direct leaf under pathLen=0 must succeed: {ok:?}"
        );

        // Second intermediate under pathLen=0 intermediate must fail.
        let int2_kp = KeyPair::generate().unwrap();
        let mut int2_params = params_with_cn("Sub-Intermediate");
        int2_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        int2_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let rcgen_int2 = int2_params
            .signed_by(&int2_kp, &rcgen_int1, &int1_kp)
            .unwrap();
        let int2_cert = Certificate::from_der(rcgen_int2.der().as_ref()).unwrap();

        let sub_leaf = make_leaf_signed_by("Sub Leaf", &rcgen_int2, &int2_kp);
        let extras = [int2_cert, int1_cert];
        let res = build_and_verify(&sub_leaf, &extras, &store, fixed_at());
        assert!(
            matches!(res, Err(Error::ChainBuild(_))),
            "pathLenConstraint=0 violated by sub-intermediate must fail, got {res:?}"
        );
    }

    #[test]
    fn intermediate_without_key_cert_sign_fails() {
        let (rcgen_root, root_kp, real_root) = make_root("Syna Test Root");

        let int_kp = KeyPair::generate().unwrap();
        let mut int_params = params_with_cn("Intermediate No KeyCertSign");
        int_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        int_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let rcgen_int = int_params
            .signed_by(&int_kp, &rcgen_root, &root_kp)
            .unwrap();
        let int_cert = Certificate::from_der(rcgen_int.der().as_ref()).unwrap();

        let leaf = make_leaf_signed_by("Leaf", &rcgen_int, &int_kp);

        let mut store = RootStore::empty();
        store.roots.push(real_root);

        let extras = [int_cert];
        let res = build_and_verify(&leaf, &extras, &store, fixed_at());
        assert!(
            matches!(res, Err(Error::ChainBuild(_))),
            "intermediate lacking keyCertSign must fail, got {res:?}"
        );
    }

    #[test]
    fn intermediate_with_ca_true_and_key_cert_sign_succeeds() {
        let (rcgen_root, root_kp, real_root) = make_root("Syna Test Root");

        let int_kp = KeyPair::generate().unwrap();
        let mut int_params = params_with_cn("Valid Intermediate CA");
        int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        int_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let rcgen_int = int_params
            .signed_by(&int_kp, &rcgen_root, &root_kp)
            .unwrap();
        let int_cert = Certificate::from_der(rcgen_int.der().as_ref()).unwrap();

        let leaf = make_leaf_signed_by("Valid Leaf", &rcgen_int, &int_kp);

        let mut store = RootStore::empty();
        store.roots.push(real_root);

        let extras = [int_cert];
        let chain = build_and_verify(&leaf, &extras, &store, fixed_at())
            .expect("valid 3-cert chain must succeed");
        assert_eq!(chain.len(), 3);
    }

    #[test]
    fn legacy_device_intermediate_without_basic_constraints_is_bounded() {
        let (rcgen_root, root_kp, real_root) = make_root("Yubico PIV Root CA Test");
        let mut store = RootStore::empty();
        store.roots.push(real_root);

        // 1. Legacy factory device intermediate (e.g. YubiKey 4 slot f9):
        // omits BasicConstraints entirely (`IsCa::NoCa`), issued directly by pinned root.
        let f9_kp = KeyPair::generate().unwrap();
        let mut f9_params = params_with_cn("Yubico PIV Attestation");
        f9_params.is_ca = IsCa::NoCa;
        let rcgen_f9 = f9_params.signed_by(&f9_kp, &rcgen_root, &root_kp).unwrap();
        let f9_cert = Certificate::from_der(rcgen_f9.der().as_ref()).unwrap();

        let leaf_kp = KeyPair::generate().unwrap();
        let mut leaf_params = params_with_cn("YubiKey PIV Attestation 82");
        leaf_params.is_ca = IsCa::NoCa;
        let rcgen_leaf = leaf_params.signed_by(&leaf_kp, &rcgen_f9, &f9_kp).unwrap();
        let leaf_cert = Certificate::from_der(rcgen_leaf.der().as_ref()).unwrap();

        // Strict build_and_verify still rejects missing BasicConstraints.
        assert!(matches!(
            build_and_verify(
                &leaf_cert,
                std::slice::from_ref(&f9_cert),
                &store,
                fixed_at()
            ),
            Err(Error::ChainBuild(_))
        ));

        // Legacy helper accepts depth-3 [leaf, f9, pinned_root].
        let chain = build_and_verify_allowing_legacy_device_intermediate(
            &leaf_cert,
            std::slice::from_ref(&f9_cert),
            &store,
            fixed_at(),
        )
        .expect("legacy depth-1 device intermediate under pinned root must succeed");
        assert_eq!(chain.len(), 3);

        // 2. Leaf-as-CA forgery ([forged_leaf, leaf_cert, f9_cert, root]) MUST still fail,
        // even when f9 itself has valid CA:TRUE!
        let forged_leaf = make_leaf_signed_by("Forged Sub Leaf", &rcgen_leaf, &leaf_kp);
        let forgery_extras = [leaf_cert.clone(), f9_cert.clone()];
        let forgery_res = build_and_verify_allowing_legacy_device_intermediate(
            &forged_leaf,
            &forgery_extras,
            &store,
            fixed_at(),
        );
        assert!(
            matches!(forgery_res, Err(Error::ChainBuild(_))),
            "multi-hop forgery via missing-BC leaf must fail, got {forgery_res:?}"
        );

        let ca_f9_kp = KeyPair::generate().unwrap();
        let mut ca_f9_params = params_with_cn("Yubico PIV Attestation Modern");
        ca_f9_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_f9_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let rcgen_ca_f9 = ca_f9_params
            .signed_by(&ca_f9_kp, &rcgen_root, &root_kp)
            .unwrap();
        let ca_f9_cert = Certificate::from_der(rcgen_ca_f9.der().as_ref()).unwrap();
        let leaf2_kp = KeyPair::generate().unwrap();
        let mut leaf2_params = params_with_cn("YubiKey Leaf Under Modern CA");
        leaf2_params.is_ca = IsCa::NoCa;
        let rcgen_leaf2 = leaf2_params
            .signed_by(&leaf2_kp, &rcgen_ca_f9, &ca_f9_kp)
            .unwrap();
        let leaf2_cert = Certificate::from_der(rcgen_leaf2.der().as_ref()).unwrap();
        let forged2 = make_leaf_signed_by("Forged Under Leaf2", &rcgen_leaf2, &leaf2_kp);
        let forgery2_extras = [leaf2_cert, ca_f9_cert];
        let forgery2_res = build_and_verify_allowing_legacy_device_intermediate(
            &forged2,
            &forgery2_extras,
            &store,
            fixed_at(),
        );
        assert!(
            matches!(forgery2_res, Err(Error::ChainBuild(_))),
            "missing-BC leaf under CA:TRUE intermediate must still fail, got {forgery2_res:?}"
        );

        // 3. Explicit BasicConstraints cA=FALSE MUST still fail.
        let expl_kp = KeyPair::generate().unwrap();
        let mut expl_params = params_with_cn("Explicit Non-CA");
        expl_params.is_ca = IsCa::ExplicitNoCa;
        let rcgen_expl = expl_params
            .signed_by(&expl_kp, &rcgen_root, &root_kp)
            .unwrap();
        let expl_cert = Certificate::from_der(rcgen_expl.der().as_ref()).unwrap();
        let under_expl = make_leaf_signed_by("Leaf Under ExplicitNoCa", &rcgen_expl, &expl_kp);
        let expl_extras = [expl_cert];
        let expl_res = build_and_verify_allowing_legacy_device_intermediate(
            &under_expl,
            &expl_extras,
            &store,
            fixed_at(),
        );
        assert!(
            matches!(expl_res, Err(Error::ChainBuild(_))),
            "explicit cA=FALSE must still fail, got {expl_res:?}"
        );

        // 4. Missing BasicConstraints with KeyUsage excluding keyCertSign MUST still fail.
        // Note: rcgen 0.13 omits `key_usages` when `is_ca = IsCa::NoCa`, so encode
        // OID 2.5.29.15 (KeyUsage = digitalSignature, bit 0) explicitly as DER BIT STRING.
        let ku_kp = KeyPair::generate().unwrap();
        let mut ku_params = params_with_cn("NoBC DigitalSignature Only");
        ku_params.is_ca = IsCa::NoCa;
        ku_params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 15],
                vec![0x03, 0x02, 0x07, 0x80],
            ));
        let rcgen_ku = ku_params.signed_by(&ku_kp, &rcgen_root, &root_kp).unwrap();
        let ku_cert = Certificate::from_der(rcgen_ku.der().as_ref()).unwrap();
        let under_ku = make_leaf_signed_by("Leaf Under DigSig Only", &rcgen_ku, &ku_kp);
        let ku_extras = [ku_cert];
        let ku_res = build_and_verify_allowing_legacy_device_intermediate(
            &under_ku,
            &ku_extras,
            &store,
            fixed_at(),
        );
        assert!(
            matches!(ku_res, Err(Error::ChainBuild(_))),
            "missing-BC cert with DigitalSignature-only KeyUsage must fail, got {ku_res:?}"
        );
    }

    #[test]
    fn rsa_pss_sha1_is_rejected() {
        let (_rcgen_root, _root_kp, root) = make_root("Dummy");
        let spki = &root.tbs_certificate.subject_public_key_info;
        // Absent params default to SHA-1 / MGF1-SHA-1 per RFC 4055.
        let err = verify_signature(b"msg", &[0u8; 256], spki, RSA_PSS, None).unwrap_err();
        match err {
            Error::Signature(msg) => assert!(
                msg.contains("SHA-1"),
                "expected SHA-1 rejection message, got: {msg}"
            ),
            other => panic!("expected Error::Signature, got {other:?}"),
        }
    }

    #[test]
    fn rsa_pss_oversized_salt_len_returns_parse_error_without_panic() {
        let (_rcgen_root, _root_kp, root) = make_root("Dummy");
        let spki = &root.tbs_certificate.subject_public_key_info;
        // RSASSA-PSS-params ::= SEQUENCE { [2] EXPLICIT INTEGER (9-byte value) }
        let der = [
            0x30, 0x0d, 0xa2, 0x0b, 0x02, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01,
        ];
        let any = der::Any::from_der(&der).unwrap();
        let err = verify_signature(b"msg", &[0u8; 256], spki, RSA_PSS, Some(&any)).unwrap_err();
        assert!(
            matches!(err, Error::Parse(_)),
            "expected Error::Parse for oversized saltLen, got {err:?}"
        );
    }

    #[test]
    fn ecdsa_p384_direct_curve_oid_spki_verifies_cert_and_chain() {
        let p384_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut root_params = params_with_cn("Direct OID P-384 Root");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let rcgen_root = root_params.self_signed(&p384_kp).unwrap();
        let mut root_cert = Certificate::from_der(rcgen_root.der().as_ref()).unwrap();

        let leaf_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf_params = params_with_cn("Leaf Under Direct OID P-384");
        let rcgen_leaf = leaf_params
            .signed_by(&leaf_kp, &rcgen_root, &p384_kp)
            .unwrap();
        let leaf_cert = Certificate::from_der(rcgen_leaf.der().as_ref()).unwrap();

        // Simulate a vendor/TPM CA certificate whose SPKI puts secp384r1 (1.3.132.0.34)
        // directly in `algorithm.oid` with `parameters = None` instead of `id-ecPublicKey`.
        root_cert.tbs_certificate.subject_public_key_info.algorithm =
            spki::AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.3.132.0.34"),
                parameters: None,
            };

        verify_signature_for_cert(&leaf_cert, &root_cert)
            .expect("P-384 cert sig must verify when issuer SPKI uses direct 1.3.132.0.34 OID");

        let mut store = RootStore::empty();
        store.roots.push(root_cert);
        let chain = build_and_verify(&leaf_cert, &[], &store, fixed_at())
            .expect("X.509 chain with direct 1.3.132.0.34 root SPKI must verify");
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn ecdsa_p256_direct_curve_oid_spki_verifies_and_rejects_mismatch() {
        use p256::ecdsa::signature::Signer;
        let p256_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let p256_vk = p256_sk.verifying_key();
        let q = p256_vk.to_encoded_point(false);

        let direct_p256_spki = SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
                parameters: Some(der::Any::null()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(q.as_bytes()).unwrap(),
        };
        let msg = b"direct-oid-p256-msg";
        let sig: p256::ecdsa::DerSignature = p256_sk.sign(msg);
        verify_signature(
            msg,
            sig.to_bytes().as_ref(),
            &direct_p256_spki,
            ECDSA_SHA256,
            None,
        )
        .expect("P-256 signature must verify with direct 1.2.840.10045.3.1.7 SPKI");

        // Mismatched curve parameter (P-256 algorithm OID + P-384 parameter OID) must fail.
        let p384_oid = ObjectIdentifier::new_unwrap("1.3.132.0.34");
        let bad_spki = SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
                parameters: Some(der::Any::from_der(&p384_oid.to_der().unwrap()).unwrap()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(q.as_bytes()).unwrap(),
        };
        let err = verify_signature(msg, sig.to_bytes().as_ref(), &bad_spki, ECDSA_SHA256, None)
            .unwrap_err();
        assert!(
            matches!(err, Error::Parse(_)),
            "expected Error::Parse, got {err:?}"
        );
    }

    fn ec_spki(curve_oid: ObjectIdentifier, sec1_bytes: &[u8]) -> SubjectPublicKeyInfoOwned {
        SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
                parameters: Some(der::Any::from_der(&curve_oid.to_der().unwrap()).unwrap()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(sec1_bytes).unwrap(),
        }
    }

    fn hash_for_ecdsa_oid(alg_oid: ObjectIdentifier, msg: &[u8]) -> Vec<u8> {
        use sha2::Digest as _;
        if alg_oid == ECDSA_SHA256 {
            sha2::Sha256::digest(msg).to_vec()
        } else if alg_oid == ECDSA_SHA384 {
            sha2::Sha384::digest(msg).to_vec()
        } else if alg_oid == ECDSA_SHA512 {
            sha2::Sha512::digest(msg).to_vec()
        } else {
            panic!("unexpected ECDSA alg OID: {alg_oid}");
        }
    }

    #[test]
    fn ecdsa_all_nine_curve_and_hash_combinations_verify_and_reject_tampering() {
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;

        let p256_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let p256_spki = ec_spki(
            crate::key_policy::OID_P256,
            p256_sk.verifying_key().to_encoded_point(false).as_bytes(),
        );

        let p384_sk = p384::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let p384_spki = ec_spki(
            crate::key_policy::OID_P384,
            p384_sk.verifying_key().to_encoded_point(false).as_bytes(),
        );

        let p521_sk = p521::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let p521_vk = p521::ecdsa::VerifyingKey::from(&p521_sk);
        let p521_spki = ec_spki(
            crate::key_policy::OID_P521,
            p521_vk.to_encoded_point(false).as_bytes(),
        );

        let msg = b"syna-cross-curve-hash-ecdsa-message";
        let tampered = b"syna-cross-curve-hash-ecdsa-tampered";
        let algs = [ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512];

        for (idx, &alg_oid) in algs.iter().enumerate() {
            let digest = hash_for_ecdsa_oid(alg_oid, msg);
            let wrong_alg = algs[(idx + 1) % algs.len()];

            let sig256: p256::ecdsa::DerSignature = p256_sk.sign_prehash(&digest).unwrap();
            verify_signature(msg, sig256.as_bytes(), &p256_spki, alg_oid, None)
                .expect("P-256 signature must verify");
            assert!(matches!(
                verify_signature(tampered, sig256.as_bytes(), &p256_spki, alg_oid, None),
                Err(Error::Signature(_))
            ));
            assert!(matches!(
                verify_signature(msg, sig256.as_bytes(), &p256_spki, wrong_alg, None),
                Err(Error::Signature(_))
            ));

            let sig384: p384::ecdsa::DerSignature = p384_sk.sign_prehash(&digest).unwrap();
            verify_signature(msg, sig384.as_bytes(), &p384_spki, alg_oid, None)
                .expect("P-384 signature must verify");
            assert!(matches!(
                verify_signature(tampered, sig384.as_bytes(), &p384_spki, alg_oid, None),
                Err(Error::Signature(_))
            ));
            assert!(matches!(
                verify_signature(msg, sig384.as_bytes(), &p384_spki, wrong_alg, None),
                Err(Error::Signature(_))
            ));

            let p521_digest: Vec<u8> = if digest.len() < 33 {
                let mut padded = vec![0u8; 33 - digest.len()];
                padded.extend_from_slice(&digest);
                padded
            } else {
                digest.clone()
            };
            let sig521: p521::ecdsa::DerSignature =
                p521_sk.sign_prehash(&p521_digest).unwrap().into();
            verify_signature(msg, sig521.as_bytes(), &p521_spki, alg_oid, None)
                .expect("P-521 signature must verify");
            assert!(matches!(
                verify_signature(tampered, sig521.as_bytes(), &p521_spki, alg_oid, None),
                Err(Error::Signature(_))
            ));
            assert!(matches!(
                verify_signature(msg, sig521.as_bytes(), &p521_spki, wrong_alg, None),
                Err(Error::Signature(_))
            ));
        }
    }

    #[test]
    fn ecdsa_p521_root_cross_hash_sha384_leafca_chain_verifies() {
        use p521::ecdsa::signature::hazmat::PrehashSigner as _;

        // Build template certs with valid DNs, validity windows, BasicConstraints, and KeyUsage,
        // then replace SPKIs and re-sign to mirror Nuvoton's exact ECC521 RootCA -> ECC384 LeafCA
        // (ecdsa-with-SHA384) -> Leaf (ecdsa-with-SHA384) hierarchy.
        let dummy_root_kp = KeyPair::generate().unwrap();
        let mut root_params = params_with_cn("Synthetic ECC521 RootCA");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(2));
        root_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let rcgen_root = root_params.self_signed(&dummy_root_kp).unwrap();
        let mut root_cert = Certificate::from_der(rcgen_root.der().as_ref()).unwrap();

        let dummy_int_kp = KeyPair::generate().unwrap();
        let mut int_params = params_with_cn("Synthetic ECC384 LeafCA");
        int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        int_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let rcgen_int = int_params
            .signed_by(&dummy_int_kp, &rcgen_root, &dummy_root_kp)
            .unwrap();
        let mut int_cert = Certificate::from_der(rcgen_int.der().as_ref()).unwrap();

        let dummy_leaf_kp = KeyPair::generate().unwrap();
        let leaf_params = params_with_cn("Synthetic TPM EK Leaf");
        let rcgen_leaf = leaf_params
            .signed_by(&dummy_leaf_kp, &rcgen_int, &dummy_int_kp)
            .unwrap();
        let mut leaf_cert = Certificate::from_der(rcgen_leaf.der().as_ref()).unwrap();

        let root_sk = p521::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let int_sk = p384::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let leaf_sk = p384::ecdsa::SigningKey::random(&mut rand::thread_rng());

        // Self-sign P-521 root with ecdsa-with-SHA512.
        let sha512_alg = spki::AlgorithmIdentifierOwned {
            oid: ECDSA_SHA512,
            parameters: None,
        };
        let root_vk = p521::ecdsa::VerifyingKey::from(&root_sk);
        root_cert.tbs_certificate.subject_public_key_info = ec_spki(
            crate::key_policy::OID_P521,
            root_vk.to_encoded_point(false).as_bytes(),
        );
        root_cert.tbs_certificate.signature = sha512_alg.clone();
        root_cert.signature_algorithm = sha512_alg;
        let root_tbs = root_cert.tbs_certificate.to_der().unwrap();
        let root_sig: p521::ecdsa::DerSignature = root_sk
            .sign_prehash(&hash_for_ecdsa_oid(ECDSA_SHA512, &root_tbs))
            .unwrap()
            .into();
        root_cert.signature = der::asn1::BitString::from_bytes(root_sig.as_bytes()).unwrap();
        let root_cert = Certificate::from_der(&root_cert.to_der().unwrap()).unwrap();

        // Sign P-384 intermediate CA with P-521 root using ecdsa-with-SHA384 (cross-hash!).
        let sha384_alg = spki::AlgorithmIdentifierOwned {
            oid: ECDSA_SHA384,
            parameters: None,
        };
        int_cert.tbs_certificate.subject_public_key_info = ec_spki(
            crate::key_policy::OID_P384,
            int_sk.verifying_key().to_encoded_point(false).as_bytes(),
        );
        int_cert.tbs_certificate.signature = sha384_alg.clone();
        int_cert.signature_algorithm = sha384_alg.clone();
        let int_tbs = int_cert.tbs_certificate.to_der().unwrap();
        let int_sig: p521::ecdsa::DerSignature = root_sk
            .sign_prehash(&hash_for_ecdsa_oid(ECDSA_SHA384, &int_tbs))
            .unwrap()
            .into();
        int_cert.signature = der::asn1::BitString::from_bytes(int_sig.as_bytes()).unwrap();
        let int_cert = Certificate::from_der(&int_cert.to_der().unwrap()).unwrap();

        // Sign P-384 leaf with P-384 intermediate CA using ecdsa-with-SHA384.
        leaf_cert.tbs_certificate.subject_public_key_info = ec_spki(
            crate::key_policy::OID_P384,
            leaf_sk.verifying_key().to_encoded_point(false).as_bytes(),
        );
        leaf_cert.tbs_certificate.signature = sha384_alg.clone();
        leaf_cert.signature_algorithm = sha384_alg;
        let leaf_tbs = leaf_cert.tbs_certificate.to_der().unwrap();
        let leaf_sig: p384::ecdsa::DerSignature = int_sk
            .sign_prehash(&hash_for_ecdsa_oid(ECDSA_SHA384, &leaf_tbs))
            .unwrap();
        leaf_cert.signature = der::asn1::BitString::from_bytes(leaf_sig.as_bytes()).unwrap();
        let leaf_cert = Certificate::from_der(&leaf_cert.to_der().unwrap()).unwrap();

        verify_signature_for_cert(&root_cert, &root_cert)
            .expect("P-521 self-signed root with SHA-512 must verify");
        verify_signature_for_cert(&int_cert, &root_cert)
            .expect("P-384 LeafCA signed by P-521 root with SHA-384 must verify");

        let mut store = RootStore::empty();
        store.roots.push(root_cert);

        let chain = build_and_verify(
            &leaf_cert,
            std::slice::from_ref(&int_cert),
            &store,
            fixed_at(),
        )
        .expect("P-384 leaf -> P-384 LeafCA (SHA-384 by P-521) -> P-521 RootCA must verify");
        assert_eq!(chain.len(), 3);

        // Negative: flipping a signature byte on the intermediate must reject the chain.
        let mut bad_int = int_cert;
        let mut sig_bytes = bad_int.signature.as_bytes().unwrap().to_vec();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0x01;
        bad_int.signature = der::asn1::BitString::from_bytes(&sig_bytes).unwrap();
        let err = build_and_verify(&leaf_cert, &[bad_int], &store, fixed_at()).unwrap_err();
        assert!(
            matches!(err, Error::Signature(_)),
            "expected Error::Signature for tampered intermediate, got {err:?}"
        );
    }

    #[test]
    fn bundled_nuvoton_ecc521_rootca_self_signature_verifies() {
        use der::DecodePem;

        let pem = include_bytes!("../trust-anchors/tpm-ek/certs/nuvoton-npctxxx-ecc521-rootca.pem");
        let root = Certificate::from_pem(pem).expect("bundled Nuvoton ECC521 RootCA must parse");
        verify_signature_for_cert(&root, &root)
            .expect("bundled Nuvoton ECC521 RootCA self-signature (P-521 + SHA-512) must verify");

        let spki_der = root
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        let info = crate::key_policy::classify_spki(&spki_der).unwrap();
        assert_eq!(
            info.class,
            crate::key_policy::KeyClass::Classical(crate::key_policy::ClassicalAlg::Ecc {
                bits: 521,
                curve: "P-521".into(),
            })
        );
    }

    #[test]
    fn ecdsa_p521_standard_and_direct_curve_oid_spki_verifies_and_rejects_mismatch() {
        use p521::ecdsa::signature::hazmat::PrehashSigner as _;

        let p521_sk = p521::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let p521_vk = p521::ecdsa::VerifyingKey::from(&p521_sk);
        let q = p521_vk.to_encoded_point(false);
        let msg = b"direct-oid-p521-msg";
        let sig: p521::ecdsa::DerSignature = p521_sk
            .sign_prehash(&hash_for_ecdsa_oid(ECDSA_SHA384, msg))
            .unwrap()
            .into();

        let p521_oid = crate::key_policy::OID_P521;
        let standard_spki = ec_spki(p521_oid, q.as_bytes());
        let direct_none = SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: p521_oid,
                parameters: None,
            },
            subject_public_key: der::asn1::BitString::from_bytes(q.as_bytes()).unwrap(),
        };
        let direct_null = SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: p521_oid,
                parameters: Some(der::Any::null()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(q.as_bytes()).unwrap(),
        };
        let direct_matching = SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: p521_oid,
                parameters: Some(der::Any::from_der(&p521_oid.to_der().unwrap()).unwrap()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(q.as_bytes()).unwrap(),
        };

        for spki in [&standard_spki, &direct_none, &direct_null, &direct_matching] {
            crate::key_policy::p521_public_key_from_spki(spki)
                .expect("p521_public_key_from_spki must accept valid standard/direct SPKI");
            verify_signature(msg, sig.as_bytes(), spki, ECDSA_SHA384, None)
                .expect("P-521 + SHA-384 signature must verify");
        }

        // Mismatched curve parameter (P-521 algorithm OID + P-384 parameter OID) must fail.
        let bad_spki = SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: p521_oid,
                parameters: Some(
                    der::Any::from_der(&crate::key_policy::OID_P384.to_der().unwrap()).unwrap(),
                ),
            },
            subject_public_key: der::asn1::BitString::from_bytes(q.as_bytes()).unwrap(),
        };
        assert!(matches!(
            crate::key_policy::p521_public_key_from_spki(&bad_spki),
            Err(Error::Parse(_))
        ));
        assert!(matches!(
            verify_signature(msg, sig.as_bytes(), &bad_spki, ECDSA_SHA384, None),
            Err(Error::Parse(_))
        ));
    }

    #[test]
    fn ecdsa_p521_openssl_cross_hash_vectors_verify() {
        // Real OpenSSL-generated secp521r1 key + SHA-256 / SHA-384 / SHA-512 signatures
        // over b"openssl-p521-cross-hash-vector", verifying FIPS 186-4 interop (including
        // 32-byte SHA-256 left-padding into P-521's 66-byte field).
        let spki_der = hex::decode(
            "30819b301006072a8648ce3d020106052b81040023038186000401d662d5b8da413c40caeb932185b0dc\
             77f6fb61604104a1e9527417bef7ab208ec2b02311e75b0fc850d02ef36375bdb6dbc58a68b45dce297d\
             9495d8b7ba58045400b3fb36c6fb0b9f7cbe0ada650c0c99c1666393f9ef65c37973e862fd627ac7e061\
             78afba38ca2f6867f47aae0ce394903bcedd2a372862d3b0d08061a951ed3659",
        )
        .unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_der(&spki_der).unwrap();
        let msg = b"openssl-p521-cross-hash-vector";

        let vectors = [
            (
                ECDSA_SHA256,
                "308187024168de5f7a67ccf0af5ad1b5920bbfcc3b53e494d886c7f2bf24a1f631620f00875827f93b92\
                 dfb099732e063664f1540739de430efd3af3388649cc93baaffa51540242009e382ba78e92933ee05ae1\
                 98e583650f18033e36e1d2578c7ced7e53c6c39d18a2182460e509ee0edb9f0871d395141f3d6ad7eb93\
                 e87978e7348933e4c30ce935",
            ),
            (
                ECDSA_SHA384,
                "308187024201d13c4bd9b50a940414f055f2ff923ece4ded9069f4f1d98e71210781e7409fcc8f9a03a6\
                 ef066f62d4a39a85eb1af22b49963a2caa1d56d17c93093896725b622102415f680c012353089c71e2fc\
                 193b79c5bb99679dcc9cea4ee48cc5cb0041b1564d9458a7a26d4f24c0983a418735f4a6b6af8ab7a159\
                 e6bf6e8b37d3ca92ef02df15",
            ),
            (
                ECDSA_SHA512,
                "308188024201e223d04648bcd481c8057ca7d652d1c3ee42b836bb6d5a6ec06aae55fa8c77ec43b14ef6\
                 c0e2349d7f4371127b48df9917fbb116e270c6b3b7fbf9252ef2dbe0c602420181c56f8f421ff55d2b7a\
                 16e030e23d6e95e81545df5140681eed636567e2001b443c65a7397ed0fabf087c030eef3901e59dec0f\
                 f9df450daf26ce970d48414496",
            ),
        ];

        for (alg_oid, sig_hex) in vectors {
            let sig = hex::decode(sig_hex).unwrap();
            verify_signature(msg, &sig, &spki, alg_oid, None)
                .unwrap_or_else(|e| panic!("OpenSSL P-521 vector ({alg_oid}) failed: {e}"));
            assert!(matches!(
                verify_signature(b"wrong", &sig, &spki, alg_oid, None),
                Err(Error::Signature(_))
            ));
        }
    }
}
