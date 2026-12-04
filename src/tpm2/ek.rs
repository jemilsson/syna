//! TPM EK certificate validation.
//!
//! Per TCG EK Credential Profile:
//! - EKU `2.23.133.8.1` (tcg-kp-EKCertificate) MUST be present.
//! - Subject DN is often empty; TPM identification (manufacturer, model, version) is in the
//!   subjectAltName as a directoryName containing TCG attribute OIDs `2.23.133.2.{1,2,3}`.
//! - Chain validation must support DN-empty leaves: match the issuer via Authority Key
//!   Identifier (AKI) -> Subject Key Identifier (SKI) when issuer DN is empty or non-unique.

use crate::oids::{
    TCG_AT_TPM_MANUFACTURER, TCG_AT_TPM_MODEL, TCG_AT_TPM_VERSION, TCG_KP_EK_CERTIFICATE,
};
use crate::{chain, roots::RootStore, Error};
use const_oid::ObjectIdentifier;
use der::{Decode, Encode};
use time::OffsetDateTime;
use x509_cert::Certificate;

const OID_EXT_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_EXT_SAN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_EXT_AKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const OID_EXT_SKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

#[derive(Debug, Default, Clone)]
pub struct EkInfo {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub version: Option<String>,
}

/// Verify a leaf EK cert chains to a bundled vendor root, taking AKI/SKI matching into account
/// when subject DN is empty. Also enforces EKU = tcg-kp-EKCertificate.
pub fn verify_chain(
    ek: &Certificate,
    extras: &[Certificate],
    store: &RootStore,
    at: OffsetDateTime,
) -> Result<Vec<Certificate>, Error> {
    enforce_eku(ek)?;
    // Try the standard DN-based path first.
    if let Ok(chain_refs) = chain::build_and_verify(ek, extras, store, at) {
        return Ok(chain_refs.into_iter().cloned().collect());
    }
    // Fallback: walk via AKI/SKI when DN matching fails (DN-empty EK leaves).
    aki_walk(ek, extras, store, at)
}

fn enforce_eku(c: &Certificate) -> Result<(), Error> {
    let exts = c
        .tbs_certificate
        .extensions
        .as_ref()
        .ok_or_else(|| Error::Parse("EK cert missing extensions".into()))?;
    let eku_ext = exts
        .iter()
        .find(|e| e.extn_id == OID_EXT_EKU)
        .ok_or_else(|| Error::Parse("EK cert missing ExtendedKeyUsage".into()))?;
    let eku_bytes = eku_ext.extn_value.as_bytes();
    // Decode SEQUENCE OF OBJECT IDENTIFIER
    let oids: Vec<ObjectIdentifier> = der::SliceReader::new(eku_bytes)
        .map_err(|e| Error::Parse(format!("EKU outer: {e}")))
        .and_then(|mut r| {
            use der::Reader;
            let mut out = Vec::new();
            let header = der::Header::decode(&mut r).map_err(|e| Error::Parse(e.to_string()))?;
            let _ = header; // SEQUENCE header consumed; we read OIDs until end
            while !r.is_finished() {
                let oid =
                    ObjectIdentifier::decode(&mut r).map_err(|e| Error::Parse(e.to_string()))?;
                out.push(oid);
            }
            Ok(out)
        })?;
    if !oids.contains(&TCG_KP_EK_CERTIFICATE) {
        return Err(Error::PolicyViolation {
            reason: "EK cert missing tcg-kp-EKCertificate EKU".into(),
        });
    }
    Ok(())
}

/// Extract TCG manufacturer/model/version from the SAN directoryName when present.
/// Best-effort string extraction; returns None for unparseable entries.
pub fn parse_ek_info(c: &Certificate) -> EkInfo {
    let mut info = EkInfo::default();
    let Some(exts) = c.tbs_certificate.extensions.as_ref() else {
        return info;
    };
    let Some(san_ext) = exts.iter().find(|e| e.extn_id == OID_EXT_SAN) else {
        return info;
    };
    // Walk the SAN bytes looking for the TCG OIDs; pull a string-ish value following each.
    let bytes = san_ext.extn_value.as_bytes();
    for (oid, slot) in [
        (TCG_AT_TPM_MANUFACTURER, &mut info.manufacturer),
        (TCG_AT_TPM_MODEL, &mut info.model),
        (TCG_AT_TPM_VERSION, &mut info.version),
    ] {
        if let Some(s) = find_oid_string(bytes, &oid) {
            *slot = Some(s);
        }
    }
    info
}

fn find_oid_string(haystack: &[u8], oid: &ObjectIdentifier) -> Option<String> {
    let needle = oid.as_bytes();
    let mut i = 0;
    while i + needle.len() + 2 <= haystack.len() {
        // OID tag is 0x06; check tag + length + body.
        if haystack[i] == 0x06
            && (haystack[i + 1] as usize) == needle.len()
            && &haystack[i + 2..i + 2 + needle.len()] == needle
        {
            let after = i + 2 + needle.len();
            // The value is wrapped in SET/SEQUENCE; find the next printable string tag.
            for j in after..haystack.len().saturating_sub(2) {
                let tag = haystack[j];
                // UTF8String 0x0C, PrintableString 0x13, IA5String 0x16, BMPString 0x1E, TeletexString 0x14
                if matches!(tag, 0x0C | 0x13 | 0x16 | 0x14 | 0x1E) {
                    let l = haystack[j + 1] as usize;
                    if j + 2 + l <= haystack.len() {
                        let s = String::from_utf8_lossy(&haystack[j + 2..j + 2 + l]).to_string();
                        return Some(s);
                    }
                }
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Walk leaf -> ... -> root by AKI/SKI when DN matching is insufficient.
fn aki_walk(
    leaf: &Certificate,
    extras: &[Certificate],
    store: &RootStore,
    at: OffsetDateTime,
) -> Result<Vec<Certificate>, Error> {
    use std::collections::HashSet;

    let mut chain_out: Vec<Certificate> = vec![leaf.clone()];
    let mut seen_ders: HashSet<Vec<u8>> = HashSet::new();
    if let Ok(leaf_der) = leaf.to_der() {
        seen_ders.insert(leaf_der);
    }
    // Mirror the primary path: the leaf's own validity window must hold.
    check_validity(leaf, at)?;
    let mut depth = 0usize;
    loop {
        depth += 1;
        if depth > 8 {
            return Err(Error::ChainBuild("EK chain max depth exceeded".into()));
        }
        let current = chain_out.last().unwrap().clone();
        if is_self_issued(&current) {
            // top of chain — must be byte-identical to a trusted root (not just a
            // self-signed cert with a matching subject DN).
            if !crate::chain::is_trusted_root(&current, store) {
                return Err(Error::RootNotTrusted);
            }
            if chain_out.len() == 1 {
                return Err(Error::ChainBuild(
                    "root certificate cannot be used as leaf".into(),
                ));
            }
            return Ok(chain_out);
        }
        let aki = match aki_keyid(&current) {
            Some(b) => b,
            None => {
                return Err(Error::ChainBuild(
                    "EK chain: no AKI on non-self-issued cert".into(),
                ))
            }
        };
        let candidates = store
            .roots
            .iter()
            .map(|c| (c, true))
            .chain(store.intermediates.iter().map(|c| (c, false)))
            .chain(extras.iter().map(|c| (c, false)));

        let intermediates_below = chain_out.len() - 1;
        let mut chosen: Option<(Certificate, Vec<u8>, bool)> = None;
        let mut last_err: Option<Error> = None;

        for (cand, is_root) in candidates {
            if ski_keyid(cand).as_deref() != Some(aki.as_slice()) {
                continue;
            }
            let Ok(cand_der) = cand.to_der() else {
                continue;
            };
            if seen_ders.contains(&cand_der) {
                last_err = Some(Error::ChainBuild("EK chain: cycle detected".into()));
                continue;
            }
            if let Err(e) = chain::verify_signature_for_cert(&current, cand) {
                last_err = Some(e);
                continue;
            }
            if let Err(e) = chain::verify_ca_constraints(cand, intermediates_below, is_root) {
                last_err = Some(e);
                continue;
            }
            if let Err(e) = check_validity(cand, at) {
                last_err = Some(e);
                continue;
            }
            chosen = Some((cand.clone(), cand_der, is_root));
            break;
        }

        let (issuer, issuer_der, is_root) = match chosen {
            Some(hit) => hit,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    Error::ChainBuild("EK chain: AKI has no matching SKI".into())
                }));
            }
        };
        seen_ders.insert(issuer_der);
        chain_out.push(issuer);
        // stop if last is a trust-store root
        let last = chain_out.last().unwrap();
        if is_root || crate::chain::is_trusted_root(last, store) {
            return Ok(chain_out);
        }
    }
}

fn check_validity(c: &Certificate, at: OffsetDateTime) -> Result<(), Error> {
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
            which: "EK chain link".into(),
        });
    }
    Ok(())
}

fn is_self_issued(c: &Certificate) -> bool {
    let s = c.tbs_certificate.subject.to_der();
    let i = c.tbs_certificate.issuer.to_der();
    matches!((s, i), (Ok(a), Ok(b)) if a == b)
}

fn ski_keyid(c: &Certificate) -> Option<Vec<u8>> {
    let exts = c.tbs_certificate.extensions.as_ref()?;
    let e = exts.iter().find(|e| e.extn_id == OID_EXT_SKI)?;
    // SubjectKeyIdentifier ::= OCTET STRING (the extension value is itself an OCTET STRING
    // wrapping the keyid)
    let raw = e.extn_value.as_bytes();
    if raw.len() < 2 || raw[0] != 0x04 {
        return None;
    }
    let l = raw[1] as usize;
    if 2 + l > raw.len() {
        return None;
    }
    Some(raw[2..2 + l].to_vec())
}

fn aki_keyid(c: &Certificate) -> Option<Vec<u8>> {
    let exts = c.tbs_certificate.extensions.as_ref()?;
    let e = exts.iter().find(|e| e.extn_id == OID_EXT_AKI)?;
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... }
    let raw = e.extn_value.as_bytes();
    if raw.len() < 4 || raw[0] != 0x30 {
        return None;
    }
    // SEQUENCE; find [0] IMPLICIT (tag 0x80)
    let seq_len = raw[1] as usize;
    let body = &raw[2..2 + seq_len.min(raw.len().saturating_sub(2))];
    let mut i = 0;
    while i + 2 <= body.len() {
        let tag = body[i];
        let l = body[i + 1] as usize;
        if i + 2 + l > body.len() {
            return None;
        }
        if tag == 0x80 {
            return Some(body[i + 2..i + 2 + l].to_vec());
        }
        i += 2 + l;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};

    fn make_ek_chain() -> (Certificate, Certificate) {
        // Synthetic root + EK leaf with EKU = tcg-kp-EKCertificate.
        let root_kp = KeyPair::generate().unwrap();
        let mut root_params = CertificateParams::new(vec!["Synthetic EK Root".into()]).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_cert = root_params.self_signed(&root_kp).unwrap();
        let root_der = root_cert.der();
        let root = Certificate::from_der(root_der.as_ref()).unwrap();

        let ek_kp = KeyPair::generate().unwrap();
        let mut ek_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ek_params.extended_key_usages =
            vec![ExtendedKeyUsagePurpose::Other(vec![2, 23, 133, 8, 1])];
        let ek_cert = ek_params.signed_by(&ek_kp, &root_cert, &root_kp).unwrap();
        let ek = Certificate::from_der(ek_cert.der().as_ref()).unwrap();
        (ek, root)
    }

    #[test]
    fn enforces_eku() {
        let (ek, _root) = make_ek_chain();
        enforce_eku(&ek).expect("EKU present");
    }

    #[test]
    fn parses_ek_info_returns_default_when_absent() {
        let (ek, _root) = make_ek_chain();
        let info = parse_ek_info(&ek);
        // rcgen does not synthesize TCG SAN attributes; expect Nones.
        assert!(info.manufacturer.is_none());
        assert!(info.model.is_none());
        assert!(info.version.is_none());
    }

    fn ext_ski(id: &[u8]) -> rcgen::CustomExtension {
        let mut der = Vec::with_capacity(2 + id.len());
        der.push(0x04); // OCTET STRING
        der.push(id.len() as u8);
        der.extend_from_slice(id);
        rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 14], der)
    }

    fn ext_aki(id: &[u8]) -> rcgen::CustomExtension {
        let mut der = Vec::with_capacity(4 + id.len());
        der.push(0x30); // SEQUENCE
        der.push((2 + id.len()) as u8);
        der.push(0x80); // [0] IMPLICIT OCTET STRING
        der.push(id.len() as u8);
        der.extend_from_slice(id);
        rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 35], der)
    }

    #[test]
    fn non_ca_cert_with_matching_ski_cannot_act_as_ek_intermediate() {
        use rcgen::{DistinguishedName, DnType};

        let at = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();

        let root_kp = KeyPair::generate().unwrap();
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut root_dn = DistinguishedName::new();
        root_dn.push(DnType::CommonName, "Synthetic TPM EK Root");
        root_params.distinguished_name = root_dn;
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        root_params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        root_params.use_authority_key_identifier_extension = false;
        root_params.key_identifier_method = rcgen::KeyIdMethod::Sha256;
        let root_cert = root_params.self_signed(&root_kp).unwrap();
        let root = Certificate::from_der(root_cert.der().as_ref()).unwrap();
        let root_ski = ski_keyid(&root).expect("root must have SKI");

        // Non-CA cert with explicit SKI and AKI pointing to root.
        let fake_ski = [0xde, 0xad, 0xbe, 0xef];
        let fake_kp = KeyPair::generate().unwrap();
        let mut fake_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut fake_dn = DistinguishedName::new();
        fake_dn.push(
            DnType::CommonName,
            "Non-CA Leaf Pretending To Be Intermediate",
        );
        fake_params.distinguished_name = fake_dn;
        fake_params.is_ca = IsCa::NoCa;
        fake_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        fake_params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        fake_params.use_authority_key_identifier_extension = false;
        fake_params.custom_extensions.push(ext_ski(&fake_ski));
        fake_params.custom_extensions.push(ext_aki(&root_ski));
        let fake_cert = fake_params
            .signed_by(&fake_kp, &root_cert, &root_kp)
            .unwrap();
        let fake_int = Certificate::from_der(fake_cert.der().as_ref()).unwrap();

        // EK leaf signed by fake_int, with AKI pointing to fake_ski.
        let ek_kp = KeyPair::generate().unwrap();
        let mut ek_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut ek_dn = DistinguishedName::new();
        ek_dn.push(DnType::CommonName, "Forged EK Leaf");
        ek_params.distinguished_name = ek_dn;
        ek_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        ek_params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        ek_params.use_authority_key_identifier_extension = false;
        ek_params.extended_key_usages =
            vec![ExtendedKeyUsagePurpose::Other(vec![2, 23, 133, 8, 1])];
        ek_params.custom_extensions.push(ext_aki(&fake_ski));
        let ek_cert = ek_params.signed_by(&ek_kp, &fake_cert, &fake_kp).unwrap();
        let ek = Certificate::from_der(ek_cert.der().as_ref()).unwrap();

        let mut store = RootStore::empty();
        store.roots.push(root);

        let err = aki_walk(&ek, std::slice::from_ref(&fake_int), &store, at).unwrap_err();
        assert!(
            matches!(err, Error::ChainBuild(_)),
            "aki_walk must reject non-CA intermediate, got {err:?}"
        );

        let err2 = verify_chain(&ek, &[fake_int], &store, at).unwrap_err();
        assert!(
            matches!(err2, Error::ChainBuild(_)),
            "verify_chain must reject non-CA intermediate, got {err2:?}"
        );
    }

    #[test]
    fn aki_walk_rejects_root_as_leaf() {
        let (_ek, root) = make_ek_chain();
        let mut store = RootStore::empty();
        store.roots.push(root.clone());
        let now = OffsetDateTime::now_utc();
        let err = aki_walk(&root, &[], &store, now).unwrap_err();
        assert!(
            matches!(err, Error::ChainBuild(_)),
            "aki_walk must reject root-as-leaf, got {err:?}"
        );
    }
}
