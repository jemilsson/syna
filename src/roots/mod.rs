use crate::Error;
use std::path::Path;
use x509_cert::Certificate;

pub mod nitrokey_fido;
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
        s.roots.extend(tpm_ek::roots());
        s.intermediates.extend(yubico_piv::intermediates());
        s.intermediates.extend(yubico_fido::intermediates());
        s.intermediates.extend(nitrokey_fido::intermediates());
        s.intermediates.extend(tpm_ek::intermediates());
        #[cfg(feature = "apple_se")]
        {
            s.roots.extend(apple::roots());
            s.intermediates.extend(apple::intermediates());
        }
        s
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

pub(crate) fn parse_pem_bundle(bytes: &[u8]) -> Vec<Certificate> {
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
