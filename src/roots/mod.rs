use crate::Error;
use der::Encode;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use x509_cert::Certificate;

pub mod feitian_fido;
pub mod google_titan_fido;
pub mod nitrokey_fido;
pub mod token2_fido;
pub mod tpm_ek;
pub mod yubico_fido;
pub mod yubico_piv;

#[cfg(feature = "apple_se")]
pub mod apple;

#[cfg(feature = "android_key")]
pub mod android;

/// Build-script-generated trust-root data. Sourced from
/// `SYNA_TRUST_ROOTS_DIR` (Nix-built) or `trust-anchors/` (cargo fallback);
/// see `build.rs` and `docs/trust-roots.md`.
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/trust_roots_generated.rs"));
}

/// Family-scoped trust-anchor pools. Each pool is populated explicitly from
/// its corresponding module in `RootStore::bundled()` to guarantee zero
/// cross-family root contamination (e.g., Google Titan FIDO roots can never
/// anchor an Android Key Attestation chain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootPool {
    YubicoPiv,
    YubicoOpenPgp,
    YubicoAttestation,
    YubicoFidoU2f,
    YubicoFido2,
    NitrokeyFido,
    Token2Fido,
    GoogleTitanFido,
    FeitianFido,
    FidoMds3All,
    TpmEk,
    AppleSe,
    AndroidKey,
}

/// Check whether a FIDO AAGUID is listed in `trust-anchors/fido/denylist.tsv`.
/// Returns `Some(reason)` if denied, `None` otherwise.
pub fn is_fido_aaguid_denied(aaguid: &[u8; 16]) -> Option<&'static str> {
    generated::FIDO_DENYLIST
        .iter()
        .find(|(denied, _)| *denied == aaguid)
        .map(|(_, reason)| *reason)
}

/// Look up FIDO MDS3 attestation roots whose vendor slug (from
/// `aaguids.tsv`) matches one of the supplied prefixes. Returns parsed
/// certificates deduplicated by AAGUID + index ordering.
pub(crate) fn fido_roots_for_vendor(vendor_prefixes: &[&str]) -> Vec<Certificate> {
    let mut wanted: HashSet<[u8; 16]> = HashSet::new();
    for (aag, _desc, vendor, _kp) in generated::FIDO_AAGUID_METADATA {
        if vendor_prefixes.iter().any(|p| vendor.starts_with(p)) {
            wanted.insert(**aag);
        }
    }
    let mut out = Vec::new();
    for (aag, pem) in generated::FIDO_MDS3_ROOTS {
        if wanted.contains(*aag) {
            out.extend(parse_pem_bundle(pem));
        }
    }
    out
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

fn all_fido_mds3_roots() -> Vec<Certificate> {
    let excluded_intermediates: HashSet<Vec<u8>> = yubico_fido::unified_attestation_intermediates()
        .into_iter()
        .filter_map(|c| c.to_der().ok())
        .collect();
    let mut out = Vec::new();
    for (_aag, pem) in generated::FIDO_MDS3_ROOTS {
        for c in parse_pem_bundle(pem) {
            let subj = c.tbs_certificate.subject.to_string().to_ascii_lowercase();
            if subj.contains("openpgp") || subj.contains("yubico piv") {
                continue;
            }
            if let Ok(der) = c.to_der() {
                if excluded_intermediates.contains(&der) {
                    continue;
                }
            }
            out.push(c);
        }
    }
    out.extend(yubico_fido::u2f_roots());
    out.extend(yubico_fido::fido2_roots());
    dedup_certs(out)
}

#[derive(Default, Clone)]
pub struct RootStore {
    pub roots: Vec<Certificate>,
    pub intermediates: Vec<Certificate>,
    pools: HashMap<RootPool, Vec<Certificate>>,
    custom_roots: Vec<Certificate>,
    bundled_root_count: usize,
}

impl RootStore {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn bundled() -> Self {
        let mut s = Self::default();

        let yubico_piv_pool = {
            let mut v = yubico_piv::roots();
            v.extend(yubico_fido::unified_attestation_roots());
            dedup_certs(v)
        };
        let yubico_openpgp_pool = dedup_certs(yubico_fido::openpgp_roots());
        let yubico_attestation_pool = dedup_certs(yubico_fido::unified_attestation_roots());
        let yubico_fido_u2f_pool = dedup_certs(yubico_fido::u2f_roots());
        let yubico_fido2_pool = dedup_certs(yubico_fido::fido2_roots());
        let nitrokey_pool = dedup_certs(nitrokey_fido::roots());
        let token2_pool = dedup_certs(token2_fido::roots());
        let google_titan_pool = dedup_certs(google_titan_fido::roots());
        let feitian_pool = dedup_certs(feitian_fido::roots());
        let fido_mds3_all_pool = all_fido_mds3_roots();
        let tpm_ek_pool = dedup_certs(tpm_ek::roots());

        #[cfg(feature = "apple_se")]
        let apple_se_pool = dedup_certs(apple::roots());
        #[cfg(not(feature = "apple_se"))]
        let apple_se_pool: Vec<Certificate> = Vec::new();

        #[cfg(feature = "android_key")]
        let android_key_pool = dedup_certs(android::roots());
        #[cfg(not(feature = "android_key"))]
        let android_key_pool: Vec<Certificate> = Vec::new();

        s.pools.insert(RootPool::YubicoPiv, yubico_piv_pool);
        s.pools.insert(RootPool::YubicoOpenPgp, yubico_openpgp_pool);
        s.pools
            .insert(RootPool::YubicoAttestation, yubico_attestation_pool);
        s.pools
            .insert(RootPool::YubicoFidoU2f, yubico_fido_u2f_pool);
        s.pools.insert(RootPool::YubicoFido2, yubico_fido2_pool);
        s.pools.insert(RootPool::NitrokeyFido, nitrokey_pool);
        s.pools.insert(RootPool::Token2Fido, token2_pool);
        s.pools.insert(RootPool::GoogleTitanFido, google_titan_pool);
        s.pools.insert(RootPool::FeitianFido, feitian_pool);
        s.pools.insert(RootPool::FidoMds3All, fido_mds3_all_pool);
        s.pools.insert(RootPool::TpmEk, tpm_ek_pool);
        s.pools.insert(RootPool::AppleSe, apple_se_pool);
        s.pools.insert(RootPool::AndroidKey, android_key_pool);

        let mut all_roots = Vec::new();
        all_roots.extend(yubico_piv::roots());
        all_roots.extend(yubico_fido::openpgp_roots());
        all_roots.extend(yubico_fido::roots());
        all_roots.extend(nitrokey_fido::roots());
        all_roots.extend(token2_fido::roots());
        all_roots.extend(google_titan_fido::roots());
        all_roots.extend(feitian_fido::roots());
        all_roots.extend(tpm_ek::roots());
        #[cfg(feature = "apple_se")]
        {
            all_roots.extend(apple::roots());
        }
        #[cfg(feature = "android_key")]
        {
            all_roots.extend(android::roots());
        }
        s.roots = dedup_certs(all_roots);
        s.bundled_root_count = s.roots.len();

        let mut all_inters = Vec::new();
        all_inters.extend(yubico_piv::intermediates());
        all_inters.extend(yubico_fido::intermediates());
        all_inters.extend(nitrokey_fido::intermediates());
        all_inters.extend(token2_fido::intermediates());
        all_inters.extend(google_titan_fido::intermediates());
        all_inters.extend(feitian_fido::intermediates());
        all_inters.extend(tpm_ek::intermediates());
        #[cfg(feature = "apple_se")]
        {
            all_inters.extend(apple::intermediates());
        }
        #[cfg(feature = "android_key")]
        {
            all_inters.extend(android::intermediates());
        }
        s.intermediates = dedup_certs(all_inters);
        s
    }

    /// Return a `RootStore` restricted to `pool` plus any operator-supplied
    /// custom roots (via `add_dir` or direct pushes onto `self.roots` after
    /// construction), carrying all bundled/added intermediates.
    pub fn scoped(&self, pool: RootPool) -> RootStore {
        let mut combined = Vec::new();
        if let Some(pool_roots) = self.pools.get(&pool) {
            combined.extend(pool_roots.iter().cloned());
        }
        combined.extend(self.custom_roots.iter().cloned());
        if let Some(extra) = self.roots.get(self.bundled_root_count..) {
            combined.extend(extra.iter().cloned());
        }
        let roots = dedup_certs(combined);
        let mut pools = HashMap::new();
        pools.insert(pool, roots.clone());
        let bundled_root_count = roots.len();
        RootStore {
            roots,
            intermediates: self.intermediates.clone(),
            pools,
            custom_roots: self.custom_roots.clone(),
            bundled_root_count,
        }
    }

    fn pool_for_name(name: &str) -> Option<RootPool> {
        match name {
            "yubico-piv-ca-1" => Some(RootPool::YubicoPiv),
            "yubico-openpgp" => Some(RootPool::YubicoOpenPgp),
            "yubico-fido-u2f" => Some(RootPool::YubicoFidoU2f),
            "yubico-fido2" => Some(RootPool::YubicoFido2),
            "yubico-attestation" => Some(RootPool::YubicoAttestation),
            "solokeys-nitrokey" | "solokeys-fido" => Some(RootPool::NitrokeyFido),
            "token2-fido2" => Some(RootPool::Token2Fido),
            "google-titan-fido" => Some(RootPool::GoogleTitanFido),
            "feitian-fido" => Some(RootPool::FeitianFido),
            "fido-mds3-all" => Some(RootPool::FidoMds3All),
            "tpm-ek" => Some(RootPool::TpmEk),
            "apple-app-attest" | "apple-app-attestation-root" => Some(RootPool::AppleSe),
            "google-android-attestation-root" => Some(RootPool::AndroidKey),
            _ => None,
        }
    }

    /// Look up a named subset of trusted root certificates. Uses explicit
    /// per-family pools (no DN-substring heuristics) plus operator-supplied
    /// custom roots and any synthetic roots pushed directly onto `self.roots`.
    pub fn named_set(&self, name: &str) -> Vec<&Certificate> {
        if name == "all" {
            return self.roots.iter().collect();
        }
        let Some(pool) = Self::pool_for_name(name) else {
            return Vec::new();
        };

        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut out: Vec<&Certificate> = Vec::new();

        if let Some(pool_roots) = self.pools.get(&pool) {
            for c in pool_roots {
                if let Ok(der) = c.to_der() {
                    if seen.insert(der) {
                        out.push(c);
                    }
                }
            }
        }
        for c in &self.custom_roots {
            if let Ok(der) = c.to_der() {
                if seen.insert(der) {
                    out.push(c);
                }
            }
        }
        if let Some(extra) = self.roots.get(self.bundled_root_count..) {
            for c in extra {
                if let Ok(der) = c.to_der() {
                    if seen.insert(der) {
                        out.push(c);
                    }
                }
            }
        }
        out
    }

    pub fn add_dir(&mut self, dir: &Path) -> Result<(), Error> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("pem") {
                let bytes = std::fs::read(&path)?;
                let parsed = parse_pem_bundle(&bytes);
                self.custom_roots.extend(parsed.iter().cloned());
                self.roots.extend(parsed);
            }
        }
        Ok(())
    }

    pub fn add_intermediate_dir(&mut self, dir: &Path) -> Result<(), Error> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("pem") {
                let bytes = std::fs::read(&path)?;
                self.intermediates.extend(parse_pem_bundle(&bytes));
            }
        }
        Ok(())
    }
}

pub fn parse_pem_bundle(bytes: &[u8]) -> Vec<Certificate> {
    use der::DecodePem;
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut in_block = false;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            in_block = true;
            buf.clear();
            buf.push_str(line);
            buf.push('\n');
        } else if line.starts_with("-----END CERTIFICATE-----") {
            buf.push_str(line);
            buf.push('\n');
            if let Ok(c) = Certificate::from_pem(buf.as_bytes()) {
                out.push(c);
            }
            in_block = false;
            buf.clear();
        } else if in_block {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject_lower(c: &Certificate) -> String {
        c.tbs_certificate.subject.to_string().to_ascii_lowercase()
    }

    #[cfg(feature = "android_key")]
    #[test]
    fn android_key_pool_has_zero_google_titan_fido_certs() {
        let store = RootStore::bundled();
        let scoped = store.scoped(RootPool::AndroidKey);
        assert!(
            !scoped.roots.is_empty(),
            "AndroidKey pool must contain Android attestation roots"
        );
        for c in &scoped.roots {
            let s = subject_lower(c);
            assert!(
                !s.contains("titan"),
                "AndroidKey pool must not contain Google Titan FIDO cert: {s}"
            );
        }
        let named = store.named_set("google-android-attestation-root");
        assert_eq!(named.len(), scoped.roots.len());
        for c in named {
            let s = subject_lower(c);
            assert!(
                !s.contains("titan"),
                "google-android-attestation-root named_set must not contain Titan cert: {s}"
            );
        }
    }

    #[test]
    fn yubico_fido2_pool_excludes_openpgp_and_piv() {
        let store = RootStore::bundled();
        let scoped = store.scoped(RootPool::YubicoFido2);
        assert!(
            scoped
                .roots
                .iter()
                .any(|c| subject_lower(c).contains("yubico fido root ca serial 450203556")),
            "YubicoFido2 pool must contain Yubico FIDO Root CA Serial 450203556"
        );
        assert!(
            !scoped
                .roots
                .iter()
                .any(|c| subject_lower(c).contains("openpgp")),
            "YubicoFido2 pool must exclude Yubico OpenPGP Attestation CA"
        );
        assert!(
            !scoped
                .roots
                .iter()
                .any(|c| subject_lower(c).contains("piv")),
            "YubicoFido2 pool must exclude Yubico PIV Root CA"
        );
    }

    #[test]
    fn tpm_ek_pool_includes_all_tpm_ek_roots() {
        let store = RootStore::bundled();
        let scoped = store.scoped(RootPool::TpmEk);
        let expected = dedup_certs(tpm_ek::roots());
        assert_eq!(
            scoped.roots.len(),
            expected.len(),
            "TpmEk pool must include every bundled TPM EK root"
        );
        let subjects: Vec<String> = scoped.roots.iter().map(subject_lower).collect();
        for needle in ["microsoft pluton", "globalsign", "verisign", "qualcomm"] {
            assert!(
                subjects.iter().any(|s| s.contains(needle)),
                "TpmEk pool missing expected vendor root matching `{needle}`"
            );
        }
    }

    #[test]
    fn fido_denylist_matches_real_entry() {
        // ToothPic Passkey Provider from trust-anchors/fido/denylist.tsv:
        // cc45f64e52a2451b831a4edd8022a202
        let toothpic: [u8; 16] = [
            0xcc, 0x45, 0xf6, 0x4e, 0x52, 0xa2, 0x45, 0x1b, 0x83, 0x1a, 0x4e, 0xdd, 0x80, 0x22,
            0xa2, 0x02,
        ];
        let reason = is_fido_aaguid_denied(&toothpic)
            .expect("ToothPic AAGUID from denylist.tsv must be denied");
        assert!(
            reason.to_ascii_lowercase().contains("toothpic"),
            "unexpected denylist reason: {reason}"
        );

        let clean = [0x00u8; 16];
        assert!(is_fido_aaguid_denied(&clean).is_none());
    }
}
