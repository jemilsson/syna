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
        s
    }

    /// Look up a named subset of trusted root certificates. Used by recipe ops
    /// that need to constrain a chain to e.g. only Yubico PIV roots, not the
    /// whole bundled trust store.
    ///
    /// Names are stable identifiers matched against root subject DN substrings:
    /// - "yubico-piv-ca-1"     -> Yubico PIV Root CA
    /// - "yubico-fido-u2f"     -> Yubico FIDO U2F Root
    /// - "yubico-fido2"        -> Yubico FIDO2 Attestation Root
    /// - "solokeys-nitrokey"   -> SoloKeys / Nitrokey FIDO Root
    /// - "solokeys-fido"       -> alias for SoloKeys / Nitrokey FIDO Root
    /// - "token2-fido2"        -> Token2 T2F2 attestation root
    /// - "google-titan-fido"   -> Google Titan FIDO attestation root
    /// - "feitian-fido"        -> Feitian ePass FIDO attestation root
    /// - "tpm-ek"              -> any TPM EK vendor root
    /// - "apple-app-attest"    -> Apple App Attestation Root
    /// - "all"                 -> every bundled root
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
                    // Use "titan" as the discriminator: the bare substring "google"
                    // would dangerously match unrelated Google roots (Cloud HSM,
                    // GTS, etc.) if they ever land in the trust store.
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
                    "apple-app-attest" => subj.contains("apple"),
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
