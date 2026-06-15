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

/// Build a chain leaf -> ... -> root using bundled+supplied intermediates and the trust store,
/// then verify every signature and validity window.
///
/// Returns the chain in order [leaf, ..., root]. The final element is from `roots.roots`.
pub fn build_and_verify<'a>(
    leaf: &'a Certificate,
    extra_intermediates: &'a [Certificate],
    store: &'a RootStore,
    at: OffsetDateTime,
) -> Result<Vec<&'a Certificate>, Error> {
    let mut chain: Vec<&Certificate> = vec![leaf];
    let mut current = leaf;
    let mut depth = 0usize;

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
            verify_cert_signature(current, current)?;
            return Ok(chain);
        }

        let issuer_cert = find_issuer(current, store, extra_intermediates)
            .ok_or(Error::ChainBuild("no issuer found".into()))?;
        verify_cert_signature(current, issuer_cert)?;
        chain.push(issuer_cert);
        current = issuer_cert;

        if store
            .roots
            .iter()
            .any(|r| std::ptr::eq(r as *const _, current as *const _))
        {
            check_validity(current, at, "root")?;
            return Ok(chain);
        }
    }
}

fn find_issuer<'a>(
    cert: &Certificate,
    store: &'a RootStore,
    extras: &'a [Certificate],
) -> Option<&'a Certificate> {
    let issuer_dn = cert.tbs_certificate.issuer.to_der().ok()?;
    let candidates = store
        .roots
        .iter()
        .chain(store.intermediates.iter())
        .chain(extras.iter());
    for c in candidates {
        if let Ok(subj) = c.tbs_certificate.subject.to_der() {
            if subj == issuer_dn {
                return Some(c);
            }
        }
    }
    None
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
        oid if oid == ECDSA_SHA256 => verify_ecdsa_p256(spki, signed, sig),
        oid if oid == ECDSA_SHA384 => verify_ecdsa_p384(spki, signed, sig),
        oid if oid == ECDSA_SHA512 => {
            Err(Error::Signature("ECDSA P-521/SHA512 not supported".into()))
        }
        oid if oid == ED25519 => verify_ed25519(spki, signed, sig),
        other => Err(Error::Signature(format!(
            "unsupported algorithm OID: {other}"
        ))),
    }
}

fn rsa_pubkey(spki: &SubjectPublicKeyInfoOwned) -> Result<rsa::RsaPublicKey, Error> {
    use rsa::pkcs8::DecodePublicKey;
    let der_bytes = spki.to_der().map_err(|e| Error::Parse(e.to_string()))?;
    rsa::RsaPublicKey::from_public_key_der(&der_bytes)
        .map_err(|e| Error::Parse(format!("RSA public key: {e}")))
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
                        // INTEGER
                        if let Ok(n) = der::asn1::Uint::from_der(inner) {
                            let mut s: u64 = 0;
                            for b in n.as_bytes() {
                                s = (s << 8) | (*b as u64);
                            }
                            salt_len = s as u32;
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
        h if h == ID_SHA1 => {
            use sha1::Digest as _;
            let d = sha1::Sha1::digest(signed);
            pk.verify(
                rsa::pss::Pss::new_with_salt::<sha1::Sha1>(salt_len),
                &d,
                sig,
            )
        }
        other => return Err(Error::Signature(format!("PSS hash unsupported: {other}"))),
    };
    res.map_err(|e| Error::Signature(format!("RSA-PSS: {e}")))
}

fn verify_ecdsa_p256(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{DerSignature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let der_bytes = spki.to_der().map_err(|e| Error::Parse(e.to_string()))?;
    let vk = VerifyingKey::from_public_key_der(&der_bytes)
        .map_err(|e| Error::Parse(format!("P-256 key: {e}")))?;
    let s = DerSignature::from_bytes(sig).map_err(|e| Error::Parse(format!("ECDSA sig: {e}")))?;
    vk.verify(signed, &s)
        .map_err(|e| Error::Signature(format!("ECDSA-P256: {e}")))
}

fn verify_ecdsa_p384(
    spki: &SubjectPublicKeyInfoOwned,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    use p384::ecdsa::signature::Verifier;
    use p384::ecdsa::{DerSignature, VerifyingKey};
    use p384::pkcs8::DecodePublicKey;
    let der_bytes = spki.to_der().map_err(|e| Error::Parse(e.to_string()))?;
    let vk = VerifyingKey::from_public_key_der(&der_bytes)
        .map_err(|e| Error::Parse(format!("P-384 key: {e}")))?;
    let s = DerSignature::from_bytes(sig).map_err(|e| Error::Parse(format!("ECDSA sig: {e}")))?;
    vk.verify(signed, &s)
        .map_err(|e| Error::Signature(format!("ECDSA-P384: {e}")))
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

    /// The real root presented directly as the leaf is still accepted (byte-identical match).
    #[test]
    fn real_root_as_leaf_is_accepted() {
        let (_rcgen_root, _root_kp, real_root) = make_root("Syna Test Root");

        let mut store = RootStore::empty();
        store.roots.push(real_root.clone());

        let result = build_and_verify(&real_root, &[], &store, fixed_at());
        assert!(
            result.is_ok(),
            "real root supplied directly must be anchored: {result:?}"
        );
    }
}
