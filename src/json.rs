//! Stable JSON envelope for `--json`.

use crate::AttestationReport;
use serde::Serialize;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize)]
pub struct JsonReport<'a> {
    pub schema_version: u32,
    pub family: &'a str,
    pub trusted: bool,
    pub policy_ok: bool,
    pub details: &'a serde_json::Value,
    pub errors: &'a [String],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub key_policy_warnings: &'a [String],
}

impl<'a> JsonReport<'a> {
    pub fn from_report(r: &'a AttestationReport) -> Self {
        let family = match r.family {
            crate::Family::YubikeyPiv => "yubikey_piv",
            crate::Family::OpenPgp => "open_pgp",
            crate::Family::FidoSk => "fido_sk",
            crate::Family::NitrokeyFido => "nitrokey_fido",
            crate::Family::Tpm2 => "tpm2",
            crate::Family::U2f => "u2f",
            crate::Family::YubiHsm => "yubihsm",
            crate::Family::SmartCardHsm => "smartcard_hsm",
            #[cfg(feature = "apple_se")]
            crate::Family::AppleSecureEnclave => "apple_secure_enclave",
            #[cfg(feature = "android_key")]
            crate::Family::AndroidKey => "android_key",
        };
        Self {
            schema_version: SCHEMA_VERSION,
            family,
            trusted: r.trusted,
            policy_ok: r.policy_ok,
            details: &r.details,
            errors: &r.errors,
            key_policy_warnings: &r.key_policy_warnings,
        }
    }
}

pub fn print_report(r: &AttestationReport) -> std::io::Result<()> {
    let env = JsonReport::from_report(r);
    serde_json::to_writer(std::io::stdout(), &env).map_err(std::io::Error::other)?;
    println!();
    Ok(())
}
