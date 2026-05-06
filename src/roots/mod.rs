use crate::Error;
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

/// Look up FIDO MDS3 attestation roots whose vendor slug (from
/// `aaguids.tsv`) matches one of the supplied prefixes. Returns parsed
/// certificates deduplicated by AAGUID + index ordering.
pub(crate) fn fido_roots_for_vendor(vendor_prefixes: &[&str]) -> Vec<Certificate> {
    use std::collections::HashSet;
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

#[derive(Default)]
pub struct RootStore {
    pub roots: Vec<Certificate>,
    pub intermediates: Vec<Certificate>,
}

impl RootStore {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn bundled() -> Self {
        let mut s = Self::default();
        s.roots.extend(yubico_piv::roots());
        s.roots.extend(yubico_fido::roots());
        s.roots.extend(nitrokey_fido::roots());
        s.roots.extend(token2_fido::roots());
        s.roots.extend(google_titan_fido::roots());
        s.roots.extend(feitian_fido::roots());
        s.roots.extend(tpm_ek::roots());
        s.intermediates.extend(yubico_piv::intermediates());
        s.intermediates.extend(yubico_fido::intermediates());
        s.intermediates.extend(nitrokey_fido::intermediates());
        s.intermediates.extend(token2_fido::intermediates());
        s.intermediates.extend(google_titan_fido::intermediates());
        s.intermediates.extend(feitian_fido::intermediates());
        s.intermediates.extend(tpm_ek::intermediates());
        #[cfg(feature = "apple_se")]
        {
            s.roots.extend(apple::roots());
            s.intermediates.extend(apple::intermediates());
        }
        #[cfg(feature = "android_key")]
        {
            s.roots.extend(android::roots());
            s.intermediates.extend(android::intermediates());
        }
        s
    }

    /// Look up a named subset of trusted root certificates. Used by recipe ops
    /// that need to constrain a chain to e.g. only Yubico PIV roots, not the
    /// whole bundled trust store.
    pub fn named_set(&self, name: &str) -> Vec<&Certificate> {
        if name == "all" {
            return self.roots.iter().collect();
        }
        self.roots
            .iter()
            .filter(|c| {
                let subj = c.tbs_certificate.subject.to_string().to_ascii_lowercase();
                match name {
                    "yubico-piv-ca-1" => {
                        subj.contains("yubico") && subj.contains("piv") && subj.contains("root")
                    }
                    "yubico-fido-u2f" => subj.contains("yubico") && subj.contains("u2f"),
                    "yubico-fido2" => {
                        subj.contains("yubico")
                            && (subj.contains("fido2") || subj.contains("attestation"))
                            && !subj.contains("u2f")
                            && !subj.contains("piv")
                    }
                    "solokeys-nitrokey" | "solokeys-fido" => {
                        subj.contains("solo") || subj.contains("nitrokey")
                    }
                    "token2-fido2" => subj.contains("token2"),
                    "google-titan-fido" => subj.contains("titan"),
                    "feitian-fido" => subj.contains("feitian"),
                    "tpm-ek" => {
                        subj.contains("tpm")
                            || subj.contains("infineon")
                            || subj.contains("nuvoton")
                            || subj.contains("stm")
                            || subj.contains("amd")
                            || subj.contains("intel")
                    }
                    "apple-app-attest" | "apple-app-attestation-root" => subj.contains("apple"),
                    // Google Android Hardware Attestation roots: historical
                    // RSA roots all share `serialNumber=f92009e853b6b045`
                    // (encoded with the OID 2.5.4.5 in the DN); newer EC
                    // roots use `CN=Key Attestation CA1, O=Google LLC`.
                    "google-android-attestation-root" => {
                        subj.contains("f92009e853b6b045")
                            || (subj.contains("google") && subj.contains("attestation"))
                    }
                    // Yubico's unified attestation hierarchy ("Yubico
                    // Attestation Root 1" + Intermediates A/B). Covers
                    // YubiHSM 2 attestation as well as YubiKey 5.7+
                    // PIV/FIDO2/OpenPGP. The verdict scope is "chain to a
                    // Yubico attestation root"; family-specific Strong
                    // policies layer additional binding on top.
                    "yubico-attestation" => {
                        subj.contains("yubico") && subj.contains("attestation")
                    }
                    _ => false,
                }
            })
            .collect()
    }

    pub fn add_dir(&mut self, dir: &Path) -> Result<(), Error> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("pem") {
                let bytes = std::fs::read(&path)?;
                self.roots.extend(parse_pem_bundle(&bytes));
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
