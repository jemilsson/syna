pub mod age;
pub mod autodetect;
pub mod bundle;
pub mod chain;
pub mod chain_helpers;
pub mod diagram;
pub mod enforce;
pub mod error;
pub mod github;
pub mod json;
pub mod key_policy;
pub mod oids;
pub mod recipe;
pub mod roots;
pub mod ssh;

pub mod export;

#[cfg(feature = "aia")]
pub mod aia;
#[cfg(feature = "fido")]
pub mod fido;
#[cfg(feature = "fido")]
pub mod nitrokey;
#[cfg(feature = "openpgp")]
pub mod openpgp;
pub mod smartcard_hsm;
#[cfg(feature = "tpm2")]
pub mod tpm2;
#[cfg(feature = "fido")]
pub mod u2f;
#[cfg(feature = "yubikey")]
pub mod yubihsm;
#[cfg(feature = "yubikey")]
pub mod yubikey_piv;

#[cfg(feature = "apple_se")]
pub mod apple_se;

#[cfg(feature = "android_key")]
pub mod android_key;

pub use error::Error;
pub use key_policy::spki_to_ssh_wire_blobs;

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    YubikeyPiv,
    OpenPgp,
    FidoSk,
    NitrokeyFido,
    Tpm2,
    U2f,
    YubiHsm,
    SmartCardHsm,
    #[cfg(feature = "apple_se")]
    AppleSecureEnclave,
    #[cfg(feature = "android_key")]
    AndroidKey,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Policy {
    pub require_touch: bool,
    /// Cross-cutting User Verification gate. Maps to:
    /// FIDO authData UV bit, YubiKey PIN policy, OpenPGP PIN-required,
    /// TPM2 userWithAuth/authPolicy, Apple SE biometry/passcode ACL.
    pub require_user_verification: bool,
    pub min_firmware: Option<(u8, u8, u8)>,
    pub require_fips: bool,
    pub require_generated_on_card: bool,
    pub allow_imported: bool,
    /// Substring-match requirements against `report.details.capabilities[]`.
    /// Each entry must be a substring of at least one capability string the
    /// family verifier surfaces. Missing/non-array `capabilities` is treated
    /// as an empty list (so any non-empty requirement fails).
    pub require_capabilities: Vec<String>,
    /// Algorithm-strength and post-quantum transition policy.
    pub key_policy: key_policy::KeyPolicy,
}

/// Normalized presence (touch/UP) and user-verification (PIN/biometric) verdicts.
/// Every family populates these so cross-cutting policy enforcement is uniform.
#[derive(Debug, Clone, Serialize)]
pub struct PresenceVerdict {
    pub required: bool,
    pub asserted: bool,
    /// Free-form provenance: e.g. "fido-authdata-up", "yubico-touch-policy=2",
    /// "tpm-no-presence-sensor", "apple-acl-structural".
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttestationVerdicts {
    pub presence: PresenceVerdict,
    pub user_verification: PresenceVerdict,
}

impl AttestationVerdicts {
    pub fn unknown() -> Self {
        Self {
            presence: PresenceVerdict {
                required: false,
                asserted: false,
                source: "unknown".into(),
            },
            user_verification: PresenceVerdict {
                required: false,
                asserted: false,
                source: "unknown".into(),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub enum RequiredPubkey {
    SshLine(String),
    SshFingerprintSha256(String),
    Spki(Vec<u8>),
}

fn sha256_b64_nopad(blob: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(blob);
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
}

impl RequiredPubkey {
    pub fn matches(&self, candidate_spki: &[u8], candidate_ssh_line: Option<&str>) -> bool {
        match self {
            RequiredPubkey::Spki(s) => s.as_slice() == candidate_spki,
            RequiredPubkey::SshLine(l) => {
                if candidate_ssh_line == Some(l.as_str()) {
                    return true;
                }
                let Some(req_blob) = key_policy::extract_ssh_pubkey_blob(l) else {
                    return false;
                };
                if candidate_ssh_line
                    .and_then(key_policy::extract_ssh_pubkey_blob)
                    .as_ref()
                    == Some(&req_blob)
                {
                    return true;
                }
                if !candidate_spki.is_empty()
                    && key_policy::spki_to_ssh_wire_blobs(candidate_spki)
                        .iter()
                        .any(|b| b == &req_blob)
                {
                    return true;
                }
                !candidate_spki.is_empty()
                    && key_policy::hybrid_ssh_classical_matches_spki(l, candidate_spki)
                        .unwrap_or(false)
            }
            RequiredPubkey::SshFingerprintSha256(fp) => {
                let expected = fp.strip_prefix("SHA256:").unwrap_or(fp.as_str());
                if let Some(line) = candidate_ssh_line {
                    if let Some(blob) = key_policy::extract_ssh_pubkey_blob(line) {
                        if sha256_b64_nopad(&blob) == expected {
                            return true;
                        }
                    }
                }
                if !candidate_spki.is_empty() {
                    return key_policy::spki_to_ssh_wire_blobs(candidate_spki)
                        .iter()
                        .any(|blob| sha256_b64_nopad(blob) == expected);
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
    /// Lenient mode: when true, a v2 bundle whose (family, proof_kind) has
    /// no entry in the verdict requirements registry is downgraded to an
    /// `Unproven` verdict instead of being rejected. Defaults to `false`
    /// (strict mode).
    pub allow_unknown_recipe: bool,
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
            allow_unknown_recipe: false,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AttestationReport {
    pub family: Family,
    pub trusted: bool,
    pub policy_ok: bool,
    /// True only when the verified attestation cryptographically proved FIPS
    /// 140 certification (e.g. Yubico PIV FIPS OID `1.3.6.1.4.1.41482.3.10`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fips_attested: bool,
    /// Cross-cutting normalized presence/UV verdicts. First-class so consumers
    /// (NixOS module, CLI scripts) get a stable schema regardless of family.
    pub verdicts: AttestationVerdicts,
    pub details: serde_json::Value,
    pub errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_policy_warnings: Vec<String>,
}

impl AttestationReport {
    pub fn new(family: Family) -> Self {
        Self {
            family,
            trusted: false,
            policy_ok: false,
            fips_attested: false,
            verdicts: AttestationVerdicts::unknown(),
            details: serde_json::Value::Null,
            errors: Vec::new(),
            key_policy_warnings: Vec::new(),
        }
    }

    /// Cross-cutting policy enforcement against the verdicts.
    /// Call this after every family verifier populates `verdicts`.
    pub fn enforce_presence_uv(&mut self, policy: &Policy) -> Result<(), Error> {
        self.verdicts.presence.required = policy.require_touch;
        self.verdicts.user_verification.required = policy.require_user_verification;
        if policy.require_touch && !self.verdicts.presence.asserted {
            return Err(Error::PolicyViolation {
                reason: format!(
                    "presence not asserted (source: {})",
                    self.verdicts.presence.source
                ),
            });
        }
        if policy.require_user_verification && !self.verdicts.user_verification.asserted {
            return Err(Error::PolicyViolation {
                reason: format!(
                    "user verification not asserted (source: {})",
                    self.verdicts.user_verification.source
                ),
            });
        }
        Ok(())
    }

    /// Cross-cutting capability gate. Each entry in `policy.require_capabilities`
    /// must be a substring of at least one string in the JSON array at
    /// `details.capabilities`. If the field is absent or not an array of
    /// strings it is treated as an empty list. Returns `PolicyViolation`
    /// listing the missing requirements.
    pub fn enforce_capabilities(&self, policy: &Policy) -> Result<(), Error> {
        if policy.require_capabilities.is_empty() {
            return Ok(());
        }
        let caps: Vec<&str> = self
            .details
            .get("capabilities")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let missing: Vec<String> = policy
            .require_capabilities
            .iter()
            .filter(|req| !caps.iter().any(|c| c.contains(req.as_str())))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(Error::PolicyViolation {
                reason: format!(
                    "missing capabilities: [{}] (have: [{}])",
                    missing.join(", "),
                    caps.join(", ")
                ),
            });
        }
        Ok(())
    }

    /// Unified post-verification gate enforcing pubkey binding, algorithm/key
    /// strength policy, presence/UV verdicts, and capability requirements.
    pub fn finalize_with_policy(
        &mut self,
        cfg: &VerifierConfig,
        subject_spki_der: Option<&[u8]>,
        subject_ssh_line: Option<&str>,
        key_info_override: Option<key_policy::KeyInfo>,
    ) -> Result<(), Error> {
        if let Some(req) = &cfg.require_pubkey_matches {
            let has_candidate = subject_spki_der.is_some() || subject_ssh_line.is_some();
            if !has_candidate || !req.matches(subject_spki_der.unwrap_or(&[]), subject_ssh_line) {
                return Err(Error::PolicyViolation {
                    reason: "attested key does not match --require-pubkey-matches".into(),
                });
            }
        }

        let mut attested_classical_of_hybrid = false;
        let key_info = if let Some(info) = key_info_override {
            Some(info)
        } else if let (Some(RequiredPubkey::SshLine(l)), Some(spki)) =
            (&cfg.require_pubkey_matches, subject_spki_der)
        {
            if key_policy::hybrid_ssh_classical_matches_spki(l, spki).unwrap_or(false) {
                attested_classical_of_hybrid = true;
                Some(key_policy::classify_ssh_pubkey(l)?)
            } else {
                Some(key_policy::classify_spki(spki)?)
            }
        } else if let Some(spki) = subject_spki_der {
            Some(key_policy::classify_spki(spki)?)
        } else if let Some(line) = subject_ssh_line {
            Some(key_policy::classify_ssh_pubkey(line)?)
        } else {
            None
        };

        if attested_classical_of_hybrid {
            if self.details.is_null() {
                self.details = serde_json::json!({});
            }
            if let Some(obj) = self.details.as_object_mut() {
                obj.insert(
                    "attestation_scope".into(),
                    serde_json::json!("classical_component_of_hybrid"),
                );
            }
        }

        if let Some(info) = key_info {
            let today = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc).date();
            match cfg.policy.key_policy.evaluate(info, today) {
                key_policy::KeyPolicyOutcome::Ok(info) => {
                    if let Some(obj) = self.details.as_object_mut() {
                        obj.insert(
                            "key_info".into(),
                            serde_json::to_value(&info).unwrap_or(serde_json::Value::Null),
                        );
                    }
                }
                key_policy::KeyPolicyOutcome::Warn {
                    info,
                    reason,
                    enforce_after,
                } => {
                    if let Some(obj) = self.details.as_object_mut() {
                        obj.insert(
                            "key_info".into(),
                            serde_json::to_value(&info).unwrap_or(serde_json::Value::Null),
                        );
                    }
                    self.key_policy_warnings.push(format!(
                        "key_policy_violation: {reason} (enforce_after={enforce_after})"
                    ));
                }
                key_policy::KeyPolicyOutcome::Fail { reason, .. } => {
                    return Err(Error::PolicyViolation {
                        reason: format!("key policy: {reason}"),
                    });
                }
            }
        }

        if cfg.policy.require_fips && !self.fips_attested {
            return Err(Error::PolicyViolation {
                reason: format!(
                    "require_fips: {:?} attestation did not cryptographically prove FIPS 140 certification",
                    self.family
                ),
            });
        }

        self.enforce_presence_uv(&cfg.policy)?;
        self.enforce_capabilities(&cfg.policy)?;
        Ok(())
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    fn report_with_caps(caps: serde_json::Value) -> AttestationReport {
        let mut r = AttestationReport::new(Family::YubikeyPiv);
        r.details = serde_json::json!({ "capabilities": caps });
        r
    }

    #[test]
    fn enforce_capabilities_empty_requirement_is_noop() {
        let r = AttestationReport::new(Family::YubikeyPiv);
        let p = Policy::default();
        r.enforce_capabilities(&p).unwrap();
    }

    #[test]
    fn enforce_capabilities_substring_match_succeeds() {
        let r = report_with_caps(serde_json::json!(["sign", "auth"]));
        let p = Policy {
            require_capabilities: vec!["sig".into()],
            ..Policy::default()
        };
        r.enforce_capabilities(&p).unwrap();
    }

    #[test]
    fn enforce_capabilities_missing_fails() {
        let r = report_with_caps(serde_json::json!(["auth"]));
        let p = Policy {
            require_capabilities: vec!["sign".into(), "decrypt".into()],
            ..Policy::default()
        };
        let err = r.enforce_capabilities(&p).unwrap_err();
        match err {
            Error::PolicyViolation { reason } => {
                assert!(reason.contains("sign"));
                assert!(reason.contains("decrypt"));
            }
            other => panic!("expected PolicyViolation, got {other:?}"),
        }
    }

    #[test]
    fn enforce_capabilities_absent_field_fails_when_required() {
        let r = AttestationReport::new(Family::YubikeyPiv);
        let p = Policy {
            require_capabilities: vec!["sign".into()],
            ..Policy::default()
        };
        assert!(r.enforce_capabilities(&p).is_err());
    }

    #[test]
    fn require_fips_fails_closed_across_non_fips_families() {
        let mut cfg = VerifierConfig::default();
        cfg.policy.require_fips = true;
        cfg.policy.key_policy = key_policy::KeyPolicy::permissive();

        let families = [
            Family::YubikeyPiv,
            Family::OpenPgp,
            Family::FidoSk,
            Family::NitrokeyFido,
            Family::Tpm2,
            Family::U2f,
            Family::YubiHsm,
            Family::SmartCardHsm,
            #[cfg(feature = "apple_se")]
            Family::AppleSecureEnclave,
            #[cfg(feature = "android_key")]
            Family::AndroidKey,
        ];

        for fam in families {
            let mut report = AttestationReport::new(fam);
            report.trusted = true;
            report.policy_ok = true;
            let err = report
                .finalize_with_policy(&cfg, None, None, None)
                .unwrap_err();
            match err {
                Error::PolicyViolation { reason } => {
                    assert!(
                        reason.contains("require_fips")
                            && reason.contains("did not cryptographically prove FIPS 140"),
                        "unexpected reason for {fam:?}: {reason}"
                    );
                }
                other => panic!("expected PolicyViolation for {fam:?}, got {other:?}"),
            }
        }

        // Only when fips_attested is explicitly true does require_fips succeed.
        let mut fips_report = AttestationReport::new(Family::YubikeyPiv);
        fips_report.trusted = true;
        fips_report.policy_ok = true;
        fips_report.fips_attested = true;
        fips_report
            .finalize_with_policy(&cfg, None, None, None)
            .expect("fips_attested=true should satisfy require_fips");
    }
}
