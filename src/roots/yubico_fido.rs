//! Yubico FIDO and unified attestation trust anchors.
//!
//! Separates the multi-CA bundle `trust-anchors/fido/yubico-fido-u2f-ca-1.pem`
//! (which actually contains five distinct Yubico CAs: Attestation Root 1, FIDO
//! Root CA, OpenPGP Attestation CA, PIV Root CA, and U2F Root CA) and the
//! FIDO MDS3 `yubico` entries into family-scoped root sets and non-self-issued
//! intermediates.

use der::Encode;
use std::collections::HashSet;
use x509_cert::Certificate;

fn is_self_issued(c: &Certificate) -> bool {
    matches!(
        (
            c.tbs_certificate.subject.to_der(),
            c.tbs_certificate.issuer.to_der()
        ),
        (Ok(s), Ok(i)) if s == i
    )
}

fn subject_lower(c: &Certificate) -> String {
    c.tbs_certificate.subject.to_string().to_ascii_lowercase()
}

fn dedup_certs(certs: Vec<Certificate>) -> Vec<Certificate> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out = Vec::with_capacity(certs.len());
    for c in certs {
        if let Ok(der) = c.to_der() {
            if seen.insert(der) {
                out.push(c);
            }
        }
    }
    out
}

fn bundle_certs() -> Vec<Certificate> {
    super::parse_pem_bundle(super::generated::YUBICO_FIDO_U2F_BUNDLE_PEM)
}

/// Legacy Yubico U2F root (`Yubico U2F Root CA Serial 457200631`).
pub fn u2f_roots() -> Vec<Certificate> {
    let certs = bundle_certs()
        .into_iter()
        .filter(|c| is_self_issued(c) && subject_lower(c).contains("yubico u2f root ca"))
        .collect();
    dedup_certs(certs)
}

/// Yubico unified attestation root (`Yubico Attestation Root 1`).
pub fn unified_attestation_roots() -> Vec<Certificate> {
    let mut certs: Vec<Certificate> = bundle_certs()
        .into_iter()
        .chain(super::fido_roots_for_vendor(&["yubico"]))
        .filter(|c| is_self_issued(c) && subject_lower(c).contains("yubico attestation root"))
        .collect();
    certs = dedup_certs(certs);
    certs
}

/// Non-self-issued Yubico attestation intermediates (`Yubico Attestation
/// Intermediate A/B 1`, `Yubico FIDO Attestation A/B 1`, and any other
/// non-self-issued Yubico MDS3 intermediates).
pub fn unified_attestation_intermediates() -> Vec<Certificate> {
    let certs: Vec<Certificate> = bundle_certs()
        .into_iter()
        .chain(super::fido_roots_for_vendor(&["yubico"]))
        .filter(|c| !is_self_issued(c))
        .collect();
    dedup_certs(certs)
}

/// Yubico OpenPGP attestation roots (`Yubico OpenPGP Attestation CA` +
/// `Yubico Attestation Root 1`).
pub fn openpgp_roots() -> Vec<Certificate> {
    let mut certs: Vec<Certificate> = bundle_certs()
        .into_iter()
        .filter(|c| is_self_issued(c) && subject_lower(c).contains("yubico openpgp"))
        .collect();
    certs.extend(unified_attestation_roots());
    dedup_certs(certs)
}

/// Yubico FIDO2 roots: `Yubico FIDO Root CA Serial 450203556`,
/// `Yubico U2F Root CA Serial 457200631`, `Yubico Attestation Root 1`, and
/// self-issued MDS3 `yubico` roots (excluding OpenPGP/PIV and excluding
/// non-self-issued intermediates).
pub fn fido2_roots() -> Vec<Certificate> {
    let mut certs: Vec<Certificate> = bundle_certs()
        .into_iter()
        .filter(|c| {
            if !is_self_issued(c) {
                return false;
            }
            let s = subject_lower(c);
            !s.contains("openpgp") && !s.contains("piv")
        })
        .collect();
    certs.extend(
        super::fido_roots_for_vendor(&["yubico"])
            .into_iter()
            .filter(|c| {
                if !is_self_issued(c) {
                    return false;
                }
                let s = subject_lower(c);
                !s.contains("openpgp") && !s.contains("piv")
            }),
    );
    dedup_certs(certs)
}

pub fn roots() -> Vec<Certificate> {
    fido2_roots()
}

pub fn intermediates() -> Vec<Certificate> {
    unified_attestation_intermediates()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yubico_fido_bundle_parses() {
        let certs = roots();
        assert!(!certs.is_empty(), "expected at least one Yubico FIDO root");
        assert!(
            certs.iter().all(is_self_issued),
            "all returned roots must be self-issued"
        );
    }

    #[test]
    fn yubico_sub_pools_are_separated() {
        let u2f = u2f_roots();
        assert_eq!(u2f.len(), 1);
        assert!(subject_lower(&u2f[0]).contains("457200631"));

        let unified = unified_attestation_roots();
        assert_eq!(unified.len(), 1);
        assert!(subject_lower(&unified[0]).contains("yubico attestation root 1"));

        let openpgp = openpgp_roots();
        assert!(openpgp
            .iter()
            .any(|c| subject_lower(c).contains("yubico openpgp attestation ca")));
        assert!(openpgp
            .iter()
            .any(|c| subject_lower(c).contains("yubico attestation root 1")));

        let fido2 = fido2_roots();
        assert!(fido2
            .iter()
            .any(|c| subject_lower(c).contains("yubico fido root ca serial 450203556")));
        assert!(!fido2.iter().any(|c| subject_lower(c).contains("openpgp")));
        assert!(!fido2.iter().any(|c| subject_lower(c).contains("piv")));

        let inters = intermediates();
        assert!(
            !inters.is_empty(),
            "expected Yubico attestation intermediates from MDS3"
        );
        assert!(
            inters.iter().all(|c| !is_self_issued(c)),
            "intermediates must not be self-issued"
        );
    }
}
