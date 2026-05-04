#![allow(dead_code)]

pub mod age;
pub mod autodetect;
pub mod chain;
pub mod error;
pub mod json;
pub mod oids;
pub mod roots;
pub mod ssh;

#[cfg(feature = "aia")]
pub mod aia;
#[cfg(feature = "fido")]
pub mod fido;
#[cfg(feature = "fido")]
pub mod nitrokey;
#[cfg(feature = "openpgp")]
pub mod openpgp;
#[cfg(feature = "tpm2")]
pub mod tpm2;
#[cfg(feature = "yubikey")]
pub mod yubikey_piv;

#[cfg(feature = "apple_se")]
pub mod apple_se;

pub use error::Error;

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    YubikeyPiv,
    OpenPgp,
    FidoSk,
    NitrokeyFido,
    Tpm2,
    #[cfg(feature = "apple_se")]
    AppleSecureEnclave,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Policy {
    pub require_touch: bool,
    pub min_firmware: Option<(u8, u8, u8)>,
    pub require_fips: bool,
    pub require_generated_on_card: bool,
    pub allow_imported: bool,
}

#[derive(Debug, Clone)]
pub enum RequiredPubkey {
    SshLine(String),
    SshFingerprintSha256(String),
    Spki(Vec<u8>),
}

impl RequiredPubkey {
    pub fn matches(&self, candidate_spki: &[u8], candidate_ssh_line: Option<&str>) -> bool {
        match self {
            RequiredPubkey::Spki(s) => s.as_slice() == candidate_spki,
            RequiredPubkey::SshLine(l) => candidate_ssh_line == Some(l.as_str()),
            RequiredPubkey::SshFingerprintSha256(fp) => {
                use sha2::Digest;
                if let Some(line) = candidate_ssh_line {
                    if let Some(b64) = line.split_whitespace().nth(1) {
                        use base64::Engine;
                        if let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(b64) {
                            let mut h = sha2::Sha256::new();
                            h.update(&blob);
                            let computed = base64::engine::general_purpose::STANDARD_NO_PAD
                                .encode(h.finalize());
                            return &computed == fp || format!("SHA256:{computed}") == *fp;
                        }
                    }
                }
                false
            }
        }
    }
}

pub struct VerifierConfig {
    pub roots: roots::RootStore,
    pub at: Option<time::OffsetDateTime>,
    pub require_pubkey_matches: Option<RequiredPubkey>,
    pub fido_mds: Option<std::path::PathBuf>,
    pub fetch_intermediates: bool,
    pub no_online: bool,
    pub policy: Policy,
    pub extra_aaguids_allowed: Vec<[u8; 16]>,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            roots: roots::RootStore::bundled(),
            at: None,
            require_pubkey_matches: None,
            fido_mds: None,
            fetch_intermediates: false,
            no_online: false,
            policy: Policy::default(),
            extra_aaguids_allowed: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AttestationReport {
    pub family: Family,
    pub trusted: bool,
    pub policy_ok: bool,
    pub details: serde_json::Value,
    pub errors: Vec<String>,
}

impl AttestationReport {
    pub fn new(family: Family) -> Self {
        Self {
            family,
            trusted: false,
            policy_ok: false,
            details: serde_json::Value::Null,
            errors: Vec::new(),
        }
    }
}
