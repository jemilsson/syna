//! Declarative policy enforcement engine for non-NixOS hosts and CI.
//!
//! Reads a JSON policy configuration (`syna enforce --config <policy.json>`)
//! mirroring the NixOS `services.syna.ssh` and `services.syna.agenix` modules:
//! - Verifies SSH user keys (attestations and expiring waivers + `key_policy`),
//!   atomically writing per-user `authorized_keys.d/<user>` files in
//!   `filter-keys` mode or failing the run in `fail-unit` mode.
//! - Verifies SSH host keys (`check_key_policy`, `require_attestation`, and
//!   bound host-key attestations/waivers) using an independent host-key policy
//!   that does not inherit interactive touch/UV requirements.
//! - Verifies age/SSH secret recipients, optionally cross-checking bidirectional
//!   coverage against `.sops.yaml` and/or plain `recipients.txt` files.

use crate::bundle::AttestationBundle;
use crate::key_policy::{classify_key_str, KeyPolicy, KeyPolicyOutcome, PolicyProfile};
use crate::{autodetect, AttestationReport, Error, Family, RequiredPubkey, VerifierConfig};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use time::format_description::FormatItem;
use time::macros::format_description;
use time::{Date, OffsetDateTime};

const DATE_FMT: &[FormatItem<'_>] = format_description!("[year]-[month]-[day]");

/// Enforcement severity level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    Off,
    Warn,
    #[default]
    Fail,
}

/// SSH user-key enforcement mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementMode {
    #[default]
    FilterKeys,
    FailUnit,
}

/// Optional per-field overrides for [`crate::key_policy::ClassicalPolicy`] in declarative configs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct ClassicalPolicyOverride {
    pub allow: Option<bool>,
    #[serde(alias = "minRsaBits")]
    pub min_rsa_bits: Option<u32>,
    #[serde(alias = "minEccBits")]
    pub min_ecc_bits: Option<u32>,
}

/// Optional per-field overrides for [`crate::key_policy::HybridPolicy`] in declarative configs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct HybridPolicyOverride {
    pub allow: Option<bool>,
    #[serde(alias = "minRsaBits")]
    pub min_rsa_bits: Option<u32>,
    #[serde(alias = "minEccBits")]
    pub min_ecc_bits: Option<u32>,
}

/// Optional per-field overrides for [`crate::key_policy::PurePqcPolicy`] in declarative configs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct PurePqcPolicyOverride {
    pub allow: Option<bool>,
}

/// Optional per-field overrides for [`KeyPolicy`] merged onto the selected [`PolicyProfile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct KeyPolicyOverride {
    pub classical: Option<ClassicalPolicyOverride>,
    pub hybrid: Option<HybridPolicyOverride>,
    #[serde(alias = "purePqc")]
    pub pure_pqc: Option<PurePqcPolicyOverride>,
    #[serde(alias = "minPqcCategory")]
    pub min_pqc_category: Option<u8>,
    #[serde(alias = "curveAllowlist")]
    pub curve_allowlist: Option<Vec<String>>,
    #[serde(
        default,
        alias = "enforceAfter",
        with = "crate::key_policy::serde_opt_date"
    )]
    pub enforce_after: Option<Date>,
}

impl KeyPolicyOverride {
    /// Overlay any explicitly-set fields onto `kp`, preserving profile defaults
    /// for omitted fields.
    pub fn apply_to(&self, kp: &mut KeyPolicy) {
        if let Some(c) = &self.classical {
            if let Some(v) = c.allow {
                kp.classical.allow = v;
            }
            if let Some(v) = c.min_rsa_bits {
                kp.classical.min_rsa_bits = v;
            }
            if let Some(v) = c.min_ecc_bits {
                kp.classical.min_ecc_bits = v;
            }
        }
        if let Some(h) = &self.hybrid {
            if let Some(v) = h.allow {
                kp.hybrid.allow = v;
            }
            if let Some(v) = h.min_rsa_bits {
                kp.hybrid.min_rsa_bits = v;
            }
            if let Some(v) = h.min_ecc_bits {
                kp.hybrid.min_ecc_bits = v;
            }
        }
        if let Some(p) = &self.pure_pqc {
            if let Some(v) = p.allow {
                kp.pure_pqc.allow = v;
            }
        }
        if let Some(cat) = self.min_pqc_category {
            kp.min_pqc_category = Some(cat);
        }
        if let Some(curves) = &self.curve_allowlist {
            kp.curve_allowlist = Some(curves.clone());
        }
        if let Some(date) = self.enforce_after {
            kp.enforce_after = Some(date);
        }
    }
}

/// Verifier policy configuration mirroring NixOS `policyType`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct PolicyConfig {
    /// Optional compliance profile preset (`default`, `pq-hybrid-only`,
    /// `cnsa-2.0`, `fips-140-3`, `bsi-tr-02102`). Explicit fields below
    /// override individual values from the preset.
    pub profile: Option<PolicyProfile>,
    #[serde(
        alias = "require_user_presence",
        alias = "requireTouch",
        alias = "requireUserPresence"
    )]
    pub require_touch: bool,
    #[serde(alias = "requireUserVerification")]
    pub require_user_verification: Option<bool>,
    #[serde(alias = "minFirmware")]
    pub min_firmware: Option<String>,
    #[serde(alias = "requireFips")]
    pub require_fips: Option<bool>,
    #[serde(alias = "requireGeneratedOnCard")]
    pub require_generated_on_card: Option<bool>,
    #[serde(alias = "allowImported")]
    pub allow_imported: Option<bool>,
    #[serde(alias = "allowedAaguids")]
    pub allowed_aaguids: Vec<String>,
    #[serde(alias = "trustedRootsDir")]
    pub trusted_roots_dir: Option<PathBuf>,
    #[serde(alias = "fetchIntermediates")]
    pub fetch_intermediates: bool,
    #[serde(alias = "keyPolicy")]
    pub key_policy: Option<KeyPolicyOverride>,
}

impl PolicyConfig {
    /// Resolve the effective [`crate::Policy`] by starting from `self.profile`
    /// (defaulting to [`PolicyProfile::Default`]) and applying any explicit overrides.
    pub fn resolved_policy(&self) -> Result<crate::Policy, Error> {
        self.resolved_policy_with_default_uv(false)
    }

    /// Resolve the effective [`crate::Policy`], using `default_uv` when
    /// `self.require_user_verification` is `None`.
    pub fn resolved_policy_with_default_uv(
        &self,
        default_uv: bool,
    ) -> Result<crate::Policy, Error> {
        let mut policy = self.profile.unwrap_or_default().into_policy();
        policy.require_touch = self.require_touch;
        policy.require_user_verification = self.require_user_verification.unwrap_or(default_uv);
        if let Some(fw) = &self.min_firmware {
            policy.min_firmware = Some(parse_firmware_version(fw)?);
        }
        if let Some(v) = self.require_fips {
            policy.require_fips = v;
        }
        if let Some(v) = self.require_generated_on_card {
            policy.require_generated_on_card = v;
        }
        if let Some(v) = self.allow_imported {
            policy.allow_imported = v;
        }
        if let Some(kp) = &self.key_policy {
            kp.apply_to(&mut policy.key_policy);
        }
        Ok(policy)
    }

    /// Resolve the effective [`KeyPolicy`] after merging `self.key_policy` onto `self.profile`.
    pub fn resolved_key_policy(&self) -> KeyPolicy {
        let mut kp = self.profile.unwrap_or_default().key_policy();
        if let Some(overrides) = &self.key_policy {
            overrides.apply_to(&mut kp);
        }
        kp
    }

    /// Convert this declarative policy into a [`VerifierConfig`].
    pub fn to_verifier_config(
        &self,
        base_dir: &Path,
        at_override: Option<OffsetDateTime>,
        no_online: bool,
    ) -> Result<VerifierConfig, Error> {
        self.to_verifier_config_with_default_uv(base_dir, at_override, no_online, false)
    }

    /// Convert this declarative policy into a [`VerifierConfig`], using
    /// `default_uv` when `self.require_user_verification` is `None`.
    pub fn to_verifier_config_with_default_uv(
        &self,
        base_dir: &Path,
        at_override: Option<OffsetDateTime>,
        no_online: bool,
        default_uv: bool,
    ) -> Result<VerifierConfig, Error> {
        let mut cfg = VerifierConfig::default();
        if let Some(dir) = &self.trusted_roots_dir {
            let resolved = resolve_path(base_dir, dir);
            cfg.roots.add_dir(&resolved)?;
        }
        cfg.at = at_override;
        cfg.no_online = no_online;
        cfg.fetch_intermediates = self.fetch_intermediates && !no_online;
        cfg.policy = self.resolved_policy_with_default_uv(default_uv)?;
        for aaguid in &self.allowed_aaguids {
            cfg.extra_aaguids_allowed.push(parse_aaguid_hex(aaguid)?);
        }
        Ok(cfg)
    }
}

/// Expiring exemption for an unattestable key or recipient.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WaiverConfig {
    pub justification: String,
    pub expires: String,
}

impl WaiverConfig {
    pub fn parse_expires(&self) -> Result<Date, Error> {
        Date::parse(self.expires.trim(), DATE_FMT).map_err(|e| {
            Error::Parse(format!(
                "waiver.expires: expected YYYY-MM-DD, got `{}` ({e})",
                self.expires
            ))
        })
    }
}

/// Declarative SSH user-key entry. Must declare exactly one of `attestation` or `waiver`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UserKeyEntry {
    pub key: String,
    #[serde(default)]
    pub attestation: Option<PathBuf>,
    #[serde(default)]
    pub waiver: Option<WaiverConfig>,
    #[serde(default, alias = "requireUserVerification")]
    pub require_user_verification: Option<bool>,
    #[serde(
        default,
        alias = "requireTouch",
        alias = "require_user_presence",
        alias = "requireUserPresence"
    )]
    pub require_touch: Option<bool>,
    #[serde(default)]
    pub comment: Option<String>,
}

/// Declarative SSH host-key entry. Must declare exactly one of `attestation` or `waiver`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HostKeyEntry {
    pub path: PathBuf,
    #[serde(default)]
    pub attestation: Option<PathBuf>,
    #[serde(default)]
    pub waiver: Option<WaiverConfig>,
}

/// SSH host-key enforcement configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HostKeysConfig {
    pub enable: bool,
    pub level: Option<Level>,
    #[serde(alias = "checkKeyPolicy")]
    pub check_key_policy: bool,
    #[serde(alias = "requireAttestation")]
    pub require_attestation: bool,
    pub policy: Option<PolicyConfig>,
    #[serde(alias = "configuredPaths")]
    pub configured_paths: Vec<PathBuf>,
    pub entries: Vec<HostKeyEntry>,
}

impl Default for HostKeysConfig {
    fn default() -> Self {
        Self {
            enable: false,
            level: None,
            check_key_policy: true,
            require_attestation: false,
            policy: None,
            configured_paths: Vec::new(),
            entries: Vec::new(),
        }
    }
}

/// SSH enforcement section.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SshEnforceConfig {
    pub enable: bool,
    pub level: Level,
    #[serde(alias = "perUserLevel")]
    pub per_user_level: BTreeMap<String, Level>,
    #[serde(alias = "enforcementMode")]
    pub enforcement_mode: EnforcementMode,
    #[serde(alias = "outputDir")]
    pub output_dir: PathBuf,
    #[serde(alias = "warningsFile")]
    pub warnings_file: PathBuf,
    pub policy: PolicyConfig,
    #[serde(alias = "userKeys")]
    pub user_keys: BTreeMap<String, Vec<UserKeyEntry>>,
    #[serde(alias = "hostKeys")]
    pub host_keys: HostKeysConfig,
    /// Per-user GitHub login mapping for `syna check-github`. Empty by
    /// default; `enforce` ignores it and stays offline.
    #[serde(default, alias = "githubUsers")]
    pub github_users: BTreeMap<String, String>,
}

impl Default for SshEnforceConfig {
    fn default() -> Self {
        Self {
            enable: false,
            level: Level::Fail,
            per_user_level: BTreeMap::new(),
            enforcement_mode: EnforcementMode::FilterKeys,
            output_dir: PathBuf::from("/run/syna/authorized_keys.d"),
            warnings_file: PathBuf::from("/run/syna/ssh.warnings"),
            policy: PolicyConfig::default(),
            user_keys: BTreeMap::new(),
            host_keys: HostKeysConfig::default(),
            github_users: BTreeMap::new(),
        }
    }
}

/// Declarative secret recipient entry. Must declare exactly one of `attestation` or `waiver`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RecipientEntry {
    #[serde(default)]
    pub name: Option<String>,
    pub recipient: String,
    #[serde(default)]
    pub attestation: Option<PathBuf>,
    #[serde(default)]
    pub waiver: Option<WaiverConfig>,
}

/// Recipients (age / sops / SSH) enforcement section.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RecipientsEnforceConfig {
    pub enable: bool,
    pub level: Level,
    #[serde(alias = "warningsFile")]
    pub warnings_file: PathBuf,
    pub policy: PolicyConfig,
    #[serde(alias = "sopsFile")]
    pub sops_file: Option<PathBuf>,
    #[serde(alias = "ageRecipientsFile")]
    pub age_recipients_file: Option<PathBuf>,
    #[serde(alias = "userRecipients")]
    pub user_recipients: Vec<RecipientEntry>,
    #[serde(alias = "hostRecipients")]
    pub host_recipients: Vec<RecipientEntry>,
}

impl Default for RecipientsEnforceConfig {
    fn default() -> Self {
        Self {
            enable: false,
            level: Level::Fail,
            warnings_file: PathBuf::from("/run/syna/recipients.warnings"),
            policy: PolicyConfig::default(),
            sops_file: None,
            age_recipients_file: None,
            user_recipients: Vec::new(),
            host_recipients: Vec::new(),
        }
    }
}

/// Top-level `syna enforce` JSON configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct EnforceConfig {
    pub ssh: Option<SshEnforceConfig>,
    pub recipients: Option<RecipientsEnforceConfig>,
}

/// Runtime options passed to [`run_enforce`].
#[derive(Debug, Clone, Default)]
pub struct EnforceOptions {
    pub dry_run: bool,
    pub at: Option<OffsetDateTime>,
    pub no_online: bool,
    pub test_mode: bool,
}

/// Per-item evaluation record emitted in [`EnforceReport::items`].
#[derive(Debug, Clone, Serialize)]
pub struct EnforceItemReport {
    /// Evaluation scope: `"ssh_user"`, `"ssh_host"`, or `"recipient"`.
    pub scope: String,
    /// Principal or target identifier (username, host key path, or recipient name/entry).
    pub owner: String,
    /// Concise human-readable descriptor for the key or recipient.
    pub label: String,
    /// Evidence source: `"attested"`, `"waiver"`, `"key_policy_only"`, or `"coverage"`.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<Family>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fips_attested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uv_asserted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touch_asserted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_info: Option<crate::key_policy::KeyInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiver_expires: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_override_comment: Option<String>,
    /// Outcome status: `"allowed"`, `"warn"`, `"revoked"`, or `"failed"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Structured outcome of [`run_enforce`].
#[derive(Debug, Clone, Serialize)]
pub struct EnforceReport {
    pub ok: bool,
    pub dry_run: bool,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub revoked_keys: Vec<String>,
    pub users_written: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<EnforceItemReport>,
}

/// Parse a plain age/SSH recipients file (e.g. `recipients.txt`).
///
/// Returns every trimmed non-empty, non-`#` line. For `age1*` lines, strips
/// any inline `#` comment and trailing whitespace; SSH public key lines are
/// preserved intact.
pub fn parse_age_recipients_file(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let entry = if is_age_recipient(trimmed) {
            trimmed.split('#').next().unwrap_or(trimmed).trim()
        } else {
            trimmed
        };
        if !entry.is_empty() {
            out.push(entry.to_string());
        }
    }
    out
}

/// Extract `age1*` recipients from a `.sops.yaml` document.
///
/// Handles inline `age: age1...`, comma-separated `age: age1...,age1...`,
/// YAML multiline folded/literal blocks (`age: >-`, `age: |`), YAML sequences
/// (`- age1...`), flow sequences (`[age1..., age1...]`), and YAML anchors/aliases
/// (`&alice age1...` / `*alice`) without duplicating. Comments (`# ...`) are
/// ignored. Deduplicates while preserving first-seen order.
pub fn parse_sops_yaml_recipients(text: &str) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for raw_line in text.lines() {
        let uncommented = strip_yaml_comment(raw_line);
        for tok in uncommented.split(|c: char| {
            c.is_ascii_whitespace() || matches!(c, ',' | '[' | ']' | '{' | '}' | '"' | '\'' | ':')
        }) {
            if tok.len() >= 10
                && is_age_recipient(tok)
                && tok.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                let owned = tok.to_string();
                if seen.insert(owned.clone()) {
                    out.push(owned);
                }
            }
        }
    }

    out
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, ch) in line.char_indices() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else {
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                '#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return &line[..i];
                }
                _ => {}
            }
        }
    }
    line
}

fn is_age_recipient(s: &str) -> bool {
    s.len() >= 4 && s[..4].eq_ignore_ascii_case("age1")
}

fn resolve_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() || base_dir.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

fn pub_path_for(private_key_path: &Path) -> PathBuf {
    let mut s: OsString = private_key_path.as_os_str().to_os_string();
    s.push(".pub");
    PathBuf::from(s)
}

fn parse_firmware_version(s: &str) -> Result<(u8, u8, u8), Error> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Parse(format!(
            "min_firmware expects X.Y.Z, got `{s}`"
        )));
    }
    let a = parts[0]
        .parse()
        .map_err(|e| Error::Parse(format!("min_firmware `{s}`: {e}")))?;
    let b = parts[1]
        .parse()
        .map_err(|e| Error::Parse(format!("min_firmware `{s}`: {e}")))?;
    let c = parts[2]
        .parse()
        .map_err(|e| Error::Parse(format!("min_firmware `{s}`: {e}")))?;
    Ok((a, b, c))
}

fn parse_aaguid_hex(s: &str) -> Result<[u8; 16], Error> {
    let cleaned: String = s
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .collect();
    let bytes = hex::decode(&cleaned)
        .map_err(|e| Error::Parse(format!("allowed_aaguids hex `{s}`: {e}")))?;
    if bytes.len() != 16 {
        return Err(Error::Parse(format!(
            "allowed_aaguids `{s}`: expected 16 bytes (32 hex chars), got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn validate_exactly_one(has_att: bool, has_waiver: bool, context: &str) -> Result<(), Error> {
    if has_att == has_waiver {
        return Err(Error::Parse(format!(
            "{context}: must declare exactly one of `attestation` or `waiver` (got attestation={}, waiver={})",
            if has_att { "set" } else { "null" },
            if has_waiver { "set" } else { "null" },
        )));
    }
    Ok(())
}

fn validate_username(user: &str) -> Result<(), Error> {
    if user.is_empty()
        || user == "."
        || user == ".."
        || user.contains('/')
        || user.contains('\\')
        || user.contains('\0')
    {
        return Err(Error::Parse(format!(
            "ssh.user_keys: invalid username `{user}`"
        )));
    }
    Ok(())
}

fn read_first_key_line(path: &Path) -> Result<String, Error> {
    let contents = std::fs::read_to_string(path)?;
    contents
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .ok_or_else(|| Error::Parse(format!("no non-empty key line found in {}", path.display())))
}

fn ensure_dir_0755(dir: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

pub(crate) fn atomic_write_0644(path: &Path, content: &str) -> Result<(), Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir_0755(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(content.as_bytes())?;
    tmp.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o644))?;
    }
    tmp.persist(path)
        .map_err(|e| Error::Io(format!("persist {}: {}", path.display(), e.error)))?;
    Ok(())
}

fn format_lines(lines: &[String]) -> String {
    if lines.is_empty() {
        String::new()
    } else {
        let mut s = lines.join("\n");
        s.push('\n');
        s
    }
}

fn dispatch_raw_family(
    family: Family,
    bytes: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    match family {
        Family::YubikeyPiv => {
            #[cfg(feature = "yubikey")]
            return crate::yubikey_piv::verify(bytes, cfg);
            #[cfg(not(feature = "yubikey"))]
            return Err(Error::Unimplemented("yubikey feature disabled"));
        }
        Family::OpenPgp => {
            #[cfg(feature = "openpgp")]
            return crate::openpgp::verify(bytes, cfg);
            #[cfg(not(feature = "openpgp"))]
            return Err(Error::Unimplemented("openpgp feature disabled"));
        }
        Family::FidoSk => {
            #[cfg(feature = "fido")]
            return crate::fido::verify(bytes, cfg, &crate::fido::FidoOptions::default());
            #[cfg(not(feature = "fido"))]
            return Err(Error::Unimplemented("fido feature disabled"));
        }
        Family::NitrokeyFido => {
            #[cfg(feature = "fido")]
            return crate::nitrokey::verify(bytes, cfg, None, None);
            #[cfg(not(feature = "fido"))]
            return Err(Error::Unimplemented("fido feature disabled"));
        }
        Family::Tpm2 => {
            #[cfg(feature = "tpm2")]
            return crate::tpm2::verify(bytes, cfg);
            #[cfg(not(feature = "tpm2"))]
            return Err(Error::Unimplemented("tpm2 feature disabled"));
        }
        #[cfg(feature = "apple_se")]
        Family::AppleSecureEnclave => crate::apple_se::verify(bytes, cfg),
        Family::U2f => {
            let _ = (bytes, cfg);
            Err(Error::Unimplemented(
                "u2f: use a .syna bundle (`syna bundle pack u2f ...`)",
            ))
        }
        Family::YubiHsm => {
            #[cfg(feature = "yubikey")]
            return crate::yubihsm::verify(bytes, cfg);
            #[cfg(not(feature = "yubikey"))]
            return Err(Error::Unimplemented("yubikey feature disabled"));
        }
        Family::SmartCardHsm => {
            let _ = (bytes, cfg);
            Err(Error::Unimplemented(
                "smartcard-hsm: use a .syna bundle (`syna bundle pack smartcard-hsm ...`)",
            ))
        }
        #[cfg(feature = "android_key")]
        Family::AndroidKey => crate::android_key::verify(bytes, cfg),
    }
}

fn check_report_verdict(report: AttestationReport) -> Result<AttestationReport, Error> {
    if !report.trusted {
        return Err(Error::RootNotTrusted);
    }
    if !report.policy_ok {
        return Err(Error::PolicyViolation {
            reason: if report.errors.is_empty() {
                "policy checks failed".into()
            } else {
                report.errors.join("; ")
            },
        });
    }
    Ok(report)
}

fn verify_ssh_attestation(
    att_path: &Path,
    ssh_line: &str,
    base_cfg: &VerifierConfig,
    opts: &EnforceOptions,
) -> Result<AttestationReport, Error> {
    #[cfg(feature = "test-stubs")]
    if opts.test_mode {
        if std::env::var("SYNA_TEST_FORCE_FAIL").ok().as_deref() == Some("1") {
            return Err(Error::PolicyViolation {
                reason: "test-stubs: SYNA_TEST_FORCE_FAIL=1".into(),
            });
        }
        if std::env::var("SYNA_TEST_FORCE_OK").ok().as_deref() == Some("1") {
            let mut r = AttestationReport::new(Family::YubikeyPiv);
            r.trusted = true;
            r.policy_ok = true;
            return Ok(r);
        }
    }
    #[cfg(not(feature = "test-stubs"))]
    let _ = opts.test_mode;

    let bytes = std::fs::read(att_path)
        .map_err(|e| Error::Io(format!("read attestation {}: {e}", att_path.display())))?;
    let mut cfg = clone_verifier_config(base_cfg);
    cfg.require_pubkey_matches = Some(RequiredPubkey::SshLine(ssh_line.to_string()));
    let report = if crate::bundle::looks_like_bundle(&bytes) {
        let bundle = AttestationBundle::from_cbor(&bytes)?;
        crate::bundle::verify_bundle(&bundle, &cfg)?
    } else {
        let family = autodetect::detect(&bytes)?;
        dispatch_raw_family(family, &bytes, &cfg)?
    };
    check_report_verdict(report)
}

fn verify_age_attestation(
    att_path: &Path,
    recipient: &str,
    base_cfg: &VerifierConfig,
    opts: &EnforceOptions,
) -> Result<AttestationReport, Error> {
    #[cfg(feature = "test-stubs")]
    if opts.test_mode {
        if std::env::var("SYNA_TEST_FORCE_FAIL").ok().as_deref() == Some("1") {
            return Err(Error::PolicyViolation {
                reason: "test-stubs: SYNA_TEST_FORCE_FAIL=1".into(),
            });
        }
        if std::env::var("SYNA_TEST_FORCE_OK").ok().as_deref() == Some("1") {
            let mut r = AttestationReport::new(Family::YubikeyPiv);
            r.trusted = true;
            r.policy_ok = true;
            return Ok(r);
        }
    }
    #[cfg(not(feature = "test-stubs"))]
    let _ = opts.test_mode;

    let bytes = std::fs::read(att_path)
        .map_err(|e| Error::Io(format!("read attestation {}: {e}", att_path.display())))?;
    let report = crate::age::verify(recipient, &bytes, base_cfg)?;
    check_report_verdict(report)
}

fn clone_verifier_config(cfg: &VerifierConfig) -> VerifierConfig {
    VerifierConfig {
        roots: cfg.roots.clone(),
        at: cfg.at,
        require_pubkey_matches: cfg.require_pubkey_matches.clone(),
        fido_mds: cfg.fido_mds.clone(),
        fetch_intermediates: cfg.fetch_intermediates,
        no_online: cfg.no_online,
        policy: cfg.policy.clone(),
        extra_aaguids_allowed: cfg.extra_aaguids_allowed.clone(),
        allow_unknown_recipe: cfg.allow_unknown_recipe,
    }
}

fn concise_key_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_age_recipient(trimmed) {
        if trimmed.len() > 26 {
            return format!(
                "{}...{}",
                &trimmed[..14],
                &trimmed[trimmed.len().saturating_sub(6)..]
            );
        }
        return trimmed.to_string();
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    // Skip any leading authorized_keys options until key type token
    let key_idx = parts.iter().position(|t| {
        t.starts_with("ssh-")
            || t.starts_with("ecdsa-")
            || t.starts_with("sk-")
            || t.starts_with("rsa-sha2-")
    });
    if let Some(i) = key_idx {
        let key_type = parts[i];
        if parts.len() > i + 2 {
            let comment = parts[i + 2..].join(" ");
            return format!("{comment} ({key_type})");
        }
        if let Some(b64) = parts.get(i + 1) {
            let short = if b64.len() > 14 {
                format!("{}...{}", &b64[..8], &b64[b64.len() - 4..])
            } else {
                (*b64).to_string()
            };
            return format!("{key_type} {short}");
        }
        return key_type.to_string();
    }
    if trimmed.len() > 36 {
        format!("{}...", &trimmed[..33])
    } else {
        trimmed.to_string()
    }
}

fn extract_report_key_info(report: &AttestationReport) -> Option<crate::key_policy::KeyInfo> {
    report
        .details
        .get("key_info")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

fn extract_report_attestation_scope(report: &AttestationReport) -> Option<String> {
    report
        .details
        .get("attestation_scope")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn make_item_from_attestation(
    scope: &str,
    owner: String,
    label: String,
    att_report: &AttestationReport,
    fallback_key_info: Option<crate::key_policy::KeyInfo>,
    policy_override_comment: Option<String>,
) -> EnforceItemReport {
    let key_info = extract_report_key_info(att_report).or(fallback_key_info);
    let attestation_scope = extract_report_attestation_scope(att_report);
    let (status, detail) = if att_report.key_policy_warnings.is_empty() {
        ("allowed".to_string(), None)
    } else {
        (
            "warn".to_string(),
            Some(att_report.key_policy_warnings.join("; ")),
        )
    };
    EnforceItemReport {
        scope: scope.to_string(),
        owner,
        label,
        source: "attested".to_string(),
        family: Some(att_report.family),
        fips_attested: att_report.fips_attested,
        uv_asserted: Some(att_report.verdicts.user_verification.asserted),
        touch_asserted: Some(att_report.verdicts.presence.asserted),
        attestation_scope,
        key_info,
        waiver_expires: None,
        policy_override_comment,
        status,
        detail,
    }
}

/// Run declarative enforcement for SSH user keys, SSH host keys, and secret recipients.
pub fn run_enforce(
    config: &EnforceConfig,
    base_dir: &Path,
    opts: &EnforceOptions,
) -> Result<EnforceReport, Error> {
    let today = opts.at.unwrap_or_else(OffsetDateTime::now_utc).date();
    let mut report = EnforceReport {
        ok: true,
        dry_run: opts.dry_run,
        warnings: Vec::new(),
        errors: Vec::new(),
        revoked_keys: Vec::new(),
        users_written: 0,
        notes: Vec::new(),
        items: Vec::new(),
    };
    let mut overall_fail = false;

    if let Some(ssh) = &config.ssh {
        if ssh.enable {
            enforce_ssh(ssh, base_dir, opts, today, &mut report, &mut overall_fail)?;
        }
    }

    if let Some(recipients) = &config.recipients {
        if recipients.enable {
            enforce_recipients(
                recipients,
                base_dir,
                opts,
                today,
                &mut report,
                &mut overall_fail,
            )?;
        }
    }

    report.ok = if opts.dry_run {
        !overall_fail && report.errors.is_empty() && report.revoked_keys.is_empty()
    } else {
        !overall_fail
    };

    Ok(report)
}

fn enforce_ssh(
    ssh: &SshEnforceConfig,
    base_dir: &Path,
    opts: &EnforceOptions,
    today: Date,
    report: &mut EnforceReport,
    overall_fail: &mut bool,
) -> Result<(), Error> {
    let ssh_vcfg =
        ssh.policy
            .to_verifier_config_with_default_uv(base_dir, opts.at, opts.no_online, true)?;
    let mut ssh_warnings: Vec<String> = Vec::new();
    let mut user_allowed_keys: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (user, entries) in &ssh.user_keys {
        validate_username(user)?;
        let level = ssh.per_user_level.get(user).copied().unwrap_or(ssh.level);
        let mut allowed = Vec::new();

        for (idx, entry) in entries.iter().enumerate() {
            validate_exactly_one(
                entry.attestation.is_some(),
                entry.waiver.is_some(),
                &format!("ssh.user_keys.{user}[{idx}]"),
            )?;

            let relaxes_uv = ssh_vcfg.policy.require_user_verification
                && entry.require_user_verification == Some(false);
            let relaxes_touch = ssh_vcfg.policy.require_touch && entry.require_touch == Some(false);
            if relaxes_uv || relaxes_touch {
                let has_comment = entry
                    .comment
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some();
                if !has_comment {
                    let mut fields = Vec::new();
                    if relaxes_uv {
                        fields.push("require_user_verification");
                    }
                    if relaxes_touch {
                        fields.push("require_touch");
                    }
                    return Err(Error::Parse(format!(
                        "ssh.user_keys.{user}[{idx}]: relaxing {} below ssh.policy requires a non-empty `comment` (e.g. \"user verification is done through fafnir, but cannot be attested\")",
                        fields.join(" and ")
                    )));
                }
            }

            let key_label = concise_key_label(&entry.key);

            if let Some(waiver) = &entry.waiver {
                let expires = waiver.parse_expires()?;
                if level == Level::Off {
                    allowed.push(entry.key.clone());
                    report.items.push(EnforceItemReport {
                        scope: "ssh_user".into(),
                        owner: user.clone(),
                        label: key_label,
                        source: "waiver".into(),
                        family: None,
                        fips_attested: false,
                        uv_asserted: None,
                        touch_asserted: None,
                        attestation_scope: None,
                        key_info: classify_key_str(&entry.key).ok(),
                        waiver_expires: Some(waiver.expires.clone()),
                        policy_override_comment: None,
                        status: "allowed".into(),
                        detail: Some("enforcement level=off".into()),
                    });
                    continue;
                }

                let waiver_detail = if today > expires {
                    let msg = format!(
                        "user={user} waiver expired (expires={}; reason={})",
                        waiver.expires, waiver.justification
                    );
                    match level {
                        Level::Fail => {
                            let status = if ssh.enforcement_mode == EnforcementMode::FilterKeys {
                                report.revoked_keys.push(msg.clone());
                                ssh_warnings.push(format!("WARN: revoked_expired_waiver {msg}"));
                                "revoked"
                            } else {
                                report.errors.push(msg.clone());
                                *overall_fail = true;
                                "failed"
                            };
                            report.items.push(EnforceItemReport {
                                scope: "ssh_user".into(),
                                owner: user.clone(),
                                label: key_label,
                                source: "waiver".into(),
                                family: None,
                                fips_attested: false,
                                uv_asserted: None,
                                touch_asserted: None,
                                attestation_scope: None,
                                key_info: classify_key_str(&entry.key).ok(),
                                waiver_expires: Some(waiver.expires.clone()),
                                policy_override_comment: None,
                                status: status.into(),
                                detail: Some(format!(
                                    "waiver expired ({}; {})",
                                    waiver.expires, waiver.justification
                                )),
                            });
                            continue;
                        }
                        Level::Warn => {
                            let w = format!("WARN: {msg}");
                            ssh_warnings.push(w.clone());
                            report.warnings.push(w);
                            Some(format!(
                                "waiver expired ({}; {})",
                                waiver.expires, waiver.justification
                            ))
                        }
                        Level::Off => unreachable!(),
                    }
                } else {
                    let w = format!(
                        "WARN: unattestable_user_key_exempt user={user} reason={} expires={}",
                        waiver.justification, waiver.expires
                    );
                    ssh_warnings.push(w.clone());
                    report.warnings.push(w);
                    Some(waiver.justification.clone())
                };

                let (item_key_info, item_status, item_detail) = match classify_key_str(&entry.key) {
                    Ok(info) => match ssh_vcfg.policy.key_policy.evaluate(info, today) {
                        KeyPolicyOutcome::Ok(info) => {
                            allowed.push(entry.key.clone());
                            (Some(info), "warn".to_string(), waiver_detail)
                        }
                        KeyPolicyOutcome::Warn {
                            info,
                            reason,
                            enforce_after,
                        } => {
                            let w = format!(
                                "WARN: user={user} key_policy_violation: {reason} (enforce_after={enforce_after})"
                            );
                            ssh_warnings.push(w.clone());
                            report.warnings.push(w);
                            allowed.push(entry.key.clone());
                            (
                                Some(info),
                                "warn".to_string(),
                                Some(format!(
                                    "key_policy_violation: {reason} (enforce_after={enforce_after})"
                                )),
                            )
                        }
                        KeyPolicyOutcome::Fail { info, reason } => {
                            let msg = format!("user={user} key_policy_violation: {reason}");
                            let status = match level {
                                Level::Fail => {
                                    if ssh.enforcement_mode == EnforcementMode::FilterKeys {
                                        report.revoked_keys.push(msg.clone());
                                        ssh_warnings
                                            .push(format!("WARN: revoked_key_policy {msg}"));
                                        "revoked"
                                    } else {
                                        report.errors.push(msg);
                                        *overall_fail = true;
                                        "failed"
                                    }
                                }
                                Level::Warn => {
                                    let w = format!("WARN: {msg}");
                                    ssh_warnings.push(w.clone());
                                    report.warnings.push(w);
                                    allowed.push(entry.key.clone());
                                    "warn"
                                }
                                Level::Off => unreachable!(),
                            };
                            (
                                Some(info),
                                status.to_string(),
                                Some(format!("key_policy_violation: {reason}")),
                            )
                        }
                    },
                    Err(e) => {
                        let msg = format!("user={user} key_policy error: {e}");
                        let status = match level {
                            Level::Fail => {
                                if ssh.enforcement_mode == EnforcementMode::FilterKeys {
                                    report.revoked_keys.push(msg.clone());
                                    ssh_warnings.push(format!("WARN: revoked_key_policy {msg}"));
                                    "revoked"
                                } else {
                                    report.errors.push(msg);
                                    *overall_fail = true;
                                    "failed"
                                }
                            }
                            Level::Warn => {
                                let w = format!("WARN: {msg}");
                                ssh_warnings.push(w.clone());
                                report.warnings.push(w);
                                allowed.push(entry.key.clone());
                                "warn"
                            }
                            Level::Off => unreachable!(),
                        };
                        (
                            None,
                            status.to_string(),
                            Some(format!("key_policy error: {e}")),
                        )
                    }
                };
                report.items.push(EnforceItemReport {
                    scope: "ssh_user".into(),
                    owner: user.clone(),
                    label: key_label,
                    source: "waiver".into(),
                    family: None,
                    fips_attested: false,
                    uv_asserted: None,
                    touch_asserted: None,
                    attestation_scope: None,
                    key_info: item_key_info,
                    waiver_expires: Some(waiver.expires.clone()),
                    policy_override_comment: None,
                    status: item_status,
                    detail: item_detail,
                });
            } else if let Some(att_rel) = &entry.attestation {
                if level == Level::Off {
                    allowed.push(entry.key.clone());
                    report.items.push(EnforceItemReport {
                        scope: "ssh_user".into(),
                        owner: user.clone(),
                        label: key_label,
                        source: "attested".into(),
                        family: None,
                        fips_attested: false,
                        uv_asserted: None,
                        touch_asserted: None,
                        attestation_scope: None,
                        key_info: classify_key_str(&entry.key).ok(),
                        waiver_expires: None,
                        policy_override_comment: None,
                        status: "allowed".into(),
                        detail: Some("enforcement level=off".into()),
                    });
                    continue;
                }
                let mut entry_vcfg = clone_verifier_config(&ssh_vcfg);
                if let Some(uv) = entry.require_user_verification {
                    entry_vcfg.policy.require_user_verification = uv;
                }
                if let Some(t) = entry.require_touch {
                    entry_vcfg.policy.require_touch = t;
                }
                let policy_override_comment = if entry_vcfg.policy.require_user_verification
                    != ssh_vcfg.policy.require_user_verification
                    || entry_vcfg.policy.require_touch != ssh_vcfg.policy.require_touch
                {
                    let clean_comment = entry
                        .comment
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|c| c.replace(['\t', '\n', '\r'], " "));
                    let clean_comment_suffix = clean_comment
                        .as_deref()
                        .map(|single| format!(" comment={single}"))
                        .unwrap_or_default();
                    report.notes.push(format!(
                        "policy_override user={user} entry={idx} require_user_verification={} require_touch={}{}",
                        entry_vcfg.policy.require_user_verification,
                        entry_vcfg.policy.require_touch,
                        clean_comment_suffix
                    ));
                    clean_comment.or_else(|| {
                        Some(format!(
                            "require_user_verification={} require_touch={}",
                            entry_vcfg.policy.require_user_verification,
                            entry_vcfg.policy.require_touch
                        ))
                    })
                } else {
                    None
                };
                let att_path = resolve_path(base_dir, att_rel);
                match verify_ssh_attestation(&att_path, &entry.key, &entry_vcfg, opts) {
                    Ok(att_report) => {
                        for w in &att_report.key_policy_warnings {
                            let line = format!("WARN: user={user} {w}");
                            ssh_warnings.push(line.clone());
                            report.warnings.push(line);
                        }
                        allowed.push(entry.key.clone());
                        report.items.push(make_item_from_attestation(
                            "ssh_user",
                            user.clone(),
                            key_label,
                            &att_report,
                            classify_key_str(&entry.key).ok(),
                            policy_override_comment,
                        ));
                    }
                    Err(e) => {
                        let msg = format!(
                            "user={user} attestation failed ({}): {e}",
                            att_path.display()
                        );
                        let status = match level {
                            Level::Fail => {
                                if ssh.enforcement_mode == EnforcementMode::FilterKeys {
                                    report.revoked_keys.push(msg.clone());
                                    ssh_warnings.push(format!("WARN: revoked_ssh_key {msg}"));
                                    "revoked"
                                } else {
                                    report.errors.push(msg);
                                    *overall_fail = true;
                                    "failed"
                                }
                            }
                            Level::Warn => {
                                let w = format!("WARN: {msg}");
                                ssh_warnings.push(w.clone());
                                report.warnings.push(w);
                                allowed.push(entry.key.clone());
                                "warn"
                            }
                            Level::Off => unreachable!(),
                        };
                        report.items.push(EnforceItemReport {
                            scope: "ssh_user".into(),
                            owner: user.clone(),
                            label: key_label,
                            source: "attested".into(),
                            family: None,
                            fips_attested: false,
                            uv_asserted: None,
                            touch_asserted: None,
                            attestation_scope: None,
                            key_info: classify_key_str(&entry.key).ok(),
                            waiver_expires: None,
                            policy_override_comment,
                            status: status.into(),
                            detail: Some(e.to_string()),
                        });
                    }
                }
            }
        }

        user_allowed_keys.insert(user.clone(), allowed);
    }

    // Host keys verification.
    if ssh.host_keys.enable {
        enforce_host_keys(
            ssh,
            base_dir,
            opts,
            today,
            &mut ssh_warnings,
            report,
            overall_fail,
        )?;
    }

    if !opts.dry_run {
        if ssh.enforcement_mode == EnforcementMode::FilterKeys {
            let out_dir = resolve_path(base_dir, &ssh.output_dir);
            ensure_dir_0755(&out_dir)?;
            for (user, keys) in &user_allowed_keys {
                let target = out_dir.join(user);
                atomic_write_0644(&target, &format_lines(keys))?;
                report.users_written += 1;
            }
        }
        let warn_path = resolve_path(base_dir, &ssh.warnings_file);
        atomic_write_0644(&warn_path, &format_lines(&ssh_warnings))?;
    }

    Ok(())
}

fn enforce_host_keys(
    ssh: &SshEnforceConfig,
    base_dir: &Path,
    opts: &EnforceOptions,
    today: Date,
    ssh_warnings: &mut Vec<String>,
    report: &mut EnforceReport,
    overall_fail: &mut bool,
) -> Result<(), Error> {
    let hk = &ssh.host_keys;
    let hk_level = hk.level.unwrap_or(ssh.level);

    // Always validate structural config invariants (even if Level::Off).
    for (idx, entry) in hk.entries.iter().enumerate() {
        validate_exactly_one(
            entry.attestation.is_some(),
            entry.waiver.is_some(),
            &format!("ssh.host_keys.entries[{idx}]"),
        )?;
        if let Some(w) = &entry.waiver {
            w.parse_expires()?;
        }
    }

    if hk_level == Level::Off {
        return Ok(());
    }

    let hk_policy = match &hk.policy {
        Some(p) => p.clone(),
        None => {
            let mut p = ssh.policy.clone();
            p.require_touch = false;
            p.require_user_verification = Some(false);
            p
        }
    };
    let hk_vcfg = hk_policy.to_verifier_config(base_dir, opts.at, opts.no_online)?;

    // Check duplicate entry paths.
    let mut entry_paths: HashSet<PathBuf> = HashSet::new();
    for entry in &hk.entries {
        let resolved = resolve_path(base_dir, &entry.path);
        if !entry_paths.insert(resolved.clone()) {
            let msg = format!("host_keys: duplicate entry for path {}", resolved.display());
            record_host_key_issue(hk_level, msg, ssh_warnings, report, overall_fail);
        }
    }

    // Check require_attestation coverage against configured_paths.
    let resolved_configured: Vec<PathBuf> = hk
        .configured_paths
        .iter()
        .map(|p| resolve_path(base_dir, p))
        .collect();
    let configured_set: HashSet<PathBuf> = resolved_configured.iter().cloned().collect();

    if hk.require_attestation {
        for cfg_path in &resolved_configured {
            if !entry_paths.contains(cfg_path) {
                let msg = format!(
                    "host_key={} missing attestation or waiver entry (require_attestation=true)",
                    cfg_path.display()
                );
                record_host_key_issue(hk_level, msg, ssh_warnings, report, overall_fail);
                let owner = cfg_path.display().to_string();
                let label = cfg_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| owner.clone());
                report.items.push(EnforceItemReport {
                    scope: "ssh_host".into(),
                    owner,
                    label,
                    source: "coverage".into(),
                    family: None,
                    fips_attested: false,
                    uv_asserted: None,
                    touch_asserted: None,
                    attestation_scope: None,
                    key_info: None,
                    waiver_expires: None,
                    policy_override_comment: None,
                    status: if hk_level == Level::Fail {
                        "failed".into()
                    } else {
                        "warn".into()
                    },
                    detail: Some(
                        "missing attestation or waiver entry (require_attestation=true)".into(),
                    ),
                });
            }
        }
    }

    // Check key_policy on every existing configured_paths `.pub`.
    let mut pub_policy_results: BTreeMap<
        PathBuf,
        (Option<crate::key_policy::KeyInfo>, String, Option<String>),
    > = BTreeMap::new();
    if hk.check_key_policy {
        for cfg_path in &resolved_configured {
            let pub_file = pub_path_for(cfg_path);
            if pub_file.exists() {
                let res = check_host_key_pub_policy(
                    &pub_file,
                    &hk_vcfg.policy.key_policy,
                    today,
                    hk_level,
                    ssh_warnings,
                    report,
                    overall_fail,
                );
                if !entry_paths.contains(cfg_path) {
                    let owner = cfg_path.display().to_string();
                    let label = cfg_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| owner.clone());
                    report.items.push(EnforceItemReport {
                        scope: "ssh_host".into(),
                        owner,
                        label,
                        source: "key_policy_only".into(),
                        family: None,
                        fips_attested: false,
                        uv_asserted: None,
                        touch_asserted: None,
                        attestation_scope: None,
                        key_info: res.0.clone(),
                        waiver_expires: None,
                        policy_override_comment: None,
                        status: res.1.clone(),
                        detail: res.2.clone(),
                    });
                }
                pub_policy_results.insert(cfg_path.clone(), res);
            }
        }
    }

    // Verify every host_keys entry.
    for entry in &hk.entries {
        let resolved_path = resolve_path(base_dir, &entry.path);
        let pub_file = pub_path_for(&resolved_path);
        let owner = resolved_path.display().to_string();
        let label = resolved_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| owner.clone());

        if let Some(waiver) = &entry.waiver {
            let expires = waiver.parse_expires()?;
            let (mut status, mut detail) = if today > expires {
                let msg = format!(
                    "host_key={} waiver expired (expires={}; reason={})",
                    resolved_path.display(),
                    waiver.expires,
                    waiver.justification
                );
                record_host_key_issue(hk_level, msg, ssh_warnings, report, overall_fail);
                (
                    if hk_level == Level::Fail {
                        "failed".to_string()
                    } else {
                        "warn".to_string()
                    },
                    Some(format!(
                        "waiver expired ({}; {})",
                        waiver.expires, waiver.justification
                    )),
                )
            } else {
                let w = format!(
                    "WARN: unattestable_host_key_exempt path={} reason={} expires={}",
                    resolved_path.display(),
                    waiver.justification,
                    waiver.expires
                );
                ssh_warnings.push(w.clone());
                report.warnings.push(w);
                ("warn".to_string(), Some(waiver.justification.clone()))
            };

            // Check key_policy for waived host key if its `.pub` exists and wasn't
            // already checked in the configured_paths loop above.
            let already_checked = hk.check_key_policy && configured_set.contains(&resolved_path);
            let kp_res = if !already_checked && pub_file.exists() {
                Some(check_host_key_pub_policy(
                    &pub_file,
                    &hk_vcfg.policy.key_policy,
                    today,
                    hk_level,
                    ssh_warnings,
                    report,
                    overall_fail,
                ))
            } else {
                pub_policy_results.get(&resolved_path).cloned()
            };
            let mut key_info = None;
            if let Some((ki, kp_status, kp_detail)) = kp_res {
                key_info = ki;
                if kp_status == "failed" {
                    status = "failed".into();
                    detail = kp_detail;
                } else if kp_status == "warn" && status != "failed" {
                    status = "warn".into();
                    if let Some(kd) = kp_detail {
                        detail = Some(kd);
                    }
                }
            } else if pub_file.exists() {
                key_info = read_first_key_line(&pub_file)
                    .ok()
                    .and_then(|l| classify_key_str(&l).ok());
            }
            report.items.push(EnforceItemReport {
                scope: "ssh_host".into(),
                owner,
                label,
                source: "waiver".into(),
                family: None,
                fips_attested: false,
                uv_asserted: None,
                touch_asserted: None,
                attestation_scope: None,
                key_info,
                waiver_expires: Some(waiver.expires.clone()),
                policy_override_comment: None,
                status,
                detail,
            });
        } else if let Some(att_rel) = &entry.attestation {
            let att_path = resolve_path(base_dir, att_rel);
            if !pub_file.exists() {
                let msg = format!(
                    "host_key={} missing for attestation verification",
                    pub_file.display()
                );
                record_host_key_issue(hk_level, msg, ssh_warnings, report, overall_fail);
                report.items.push(EnforceItemReport {
                    scope: "ssh_host".into(),
                    owner,
                    label,
                    source: "attested".into(),
                    family: None,
                    fips_attested: false,
                    uv_asserted: None,
                    touch_asserted: None,
                    attestation_scope: None,
                    key_info: None,
                    waiver_expires: None,
                    policy_override_comment: None,
                    status: if hk_level == Level::Fail {
                        "failed".into()
                    } else {
                        "warn".into()
                    },
                    detail: Some("host key .pub missing for attestation verification".into()),
                });
                continue;
            }
            let pub_line = match read_first_key_line(&pub_file) {
                Ok(l) => l,
                Err(e) => {
                    let msg = format!("host_key={} read error: {e}", pub_file.display());
                    record_host_key_issue(hk_level, msg, ssh_warnings, report, overall_fail);
                    report.items.push(EnforceItemReport {
                        scope: "ssh_host".into(),
                        owner,
                        label,
                        source: "attested".into(),
                        family: None,
                        fips_attested: false,
                        uv_asserted: None,
                        touch_asserted: None,
                        attestation_scope: None,
                        key_info: None,
                        waiver_expires: None,
                        policy_override_comment: None,
                        status: if hk_level == Level::Fail {
                            "failed".into()
                        } else {
                            "warn".into()
                        },
                        detail: Some(format!("read error: {e}")),
                    });
                    continue;
                }
            };
            match verify_ssh_attestation(&att_path, &pub_line, &hk_vcfg, opts) {
                Ok(att_report) => {
                    for w in &att_report.key_policy_warnings {
                        let line = format!("WARN: host_key={} {w}", pub_file.display());
                        ssh_warnings.push(line.clone());
                        report.warnings.push(line);
                    }
                    report.items.push(make_item_from_attestation(
                        "ssh_host",
                        owner,
                        label,
                        &att_report,
                        classify_key_str(&pub_line).ok(),
                        None,
                    ));
                }
                Err(e) => {
                    let msg = format!(
                        "host_key={} attestation failed ({}): {e}",
                        pub_file.display(),
                        att_path.display()
                    );
                    record_host_key_issue(hk_level, msg, ssh_warnings, report, overall_fail);
                    report.items.push(EnforceItemReport {
                        scope: "ssh_host".into(),
                        owner,
                        label,
                        source: "attested".into(),
                        family: None,
                        fips_attested: false,
                        uv_asserted: None,
                        touch_asserted: None,
                        attestation_scope: None,
                        key_info: classify_key_str(&pub_line).ok(),
                        waiver_expires: None,
                        policy_override_comment: None,
                        status: if hk_level == Level::Fail {
                            "failed".into()
                        } else {
                            "warn".into()
                        },
                        detail: Some(e.to_string()),
                    });
                }
            }
        }
    }

    Ok(())
}

fn check_host_key_pub_policy(
    pub_file: &Path,
    key_policy: &KeyPolicy,
    today: Date,
    level: Level,
    ssh_warnings: &mut Vec<String>,
    report: &mut EnforceReport,
    overall_fail: &mut bool,
) -> (Option<crate::key_policy::KeyInfo>, String, Option<String>) {
    let pub_line = match read_first_key_line(pub_file) {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("host_key={} read error: {e}", pub_file.display());
            record_host_key_issue(level, msg, ssh_warnings, report, overall_fail);
            return (
                None,
                if level == Level::Fail {
                    "failed".into()
                } else {
                    "warn".into()
                },
                Some(format!("read error: {e}")),
            );
        }
    };
    match classify_key_str(&pub_line) {
        Ok(info) => match key_policy.evaluate(info, today) {
            KeyPolicyOutcome::Ok(info) => (Some(info), "allowed".into(), None),
            KeyPolicyOutcome::Warn {
                info,
                reason,
                enforce_after,
            } => {
                let w = format!(
                    "WARN: host_key={} key_policy_violation: {reason} (enforce_after={enforce_after})",
                    pub_file.display()
                );
                ssh_warnings.push(w.clone());
                report.warnings.push(w);
                (
                    Some(info),
                    "warn".into(),
                    Some(format!(
                        "key_policy_violation: {reason} (enforce_after={enforce_after})"
                    )),
                )
            }
            KeyPolicyOutcome::Fail { info, reason } => {
                let msg = format!(
                    "host_key={} key_policy_violation: {reason}",
                    pub_file.display()
                );
                record_host_key_issue(level, msg, ssh_warnings, report, overall_fail);
                (
                    Some(info),
                    if level == Level::Fail {
                        "failed".into()
                    } else {
                        "warn".into()
                    },
                    Some(format!("key_policy_violation: {reason}")),
                )
            }
        },
        Err(e) => {
            let msg = format!("host_key={} key_policy error: {e}", pub_file.display());
            record_host_key_issue(level, msg, ssh_warnings, report, overall_fail);
            (
                None,
                if level == Level::Fail {
                    "failed".into()
                } else {
                    "warn".into()
                },
                Some(format!("key_policy error: {e}")),
            )
        }
    }
}

fn record_host_key_issue(
    level: Level,
    msg: String,
    ssh_warnings: &mut Vec<String>,
    report: &mut EnforceReport,
    overall_fail: &mut bool,
) {
    match level {
        Level::Fail => {
            report.errors.push(msg);
            *overall_fail = true;
        }
        Level::Warn => {
            let w = format!("WARN: {msg}");
            ssh_warnings.push(w.clone());
            report.warnings.push(w);
        }
        Level::Off => {}
    }
}

fn enforce_recipients(
    cfg: &RecipientsEnforceConfig,
    base_dir: &Path,
    opts: &EnforceOptions,
    today: Date,
    report: &mut EnforceReport,
    overall_fail: &mut bool,
) -> Result<(), Error> {
    let mut all_entries: Vec<(&str, &RecipientEntry)> = Vec::new();
    for (idx, e) in cfg.user_recipients.iter().enumerate() {
        validate_exactly_one(
            e.attestation.is_some(),
            e.waiver.is_some(),
            &format!("recipients.user_recipients[{idx}]"),
        )?;
        if let Some(w) = &e.waiver {
            w.parse_expires()?;
        }
        all_entries.push(("user", e));
    }
    for (idx, e) in cfg.host_recipients.iter().enumerate() {
        validate_exactly_one(
            e.attestation.is_some(),
            e.waiver.is_some(),
            &format!("recipients.host_recipients[{idx}]"),
        )?;
        if let Some(w) = &e.waiver {
            w.parse_expires()?;
        }
        all_entries.push(("host", e));
    }

    let mut recip_warnings: Vec<String> = Vec::new();

    if cfg.level != Level::Off {
        let recip_vcfg = cfg
            .policy
            .to_verifier_config(base_dir, opts.at, opts.no_online)?;

        // Check duplicate recipients across user_recipients + host_recipients.
        let mut declared_seen: HashSet<String> = HashSet::new();
        let mut declared_order: Vec<String> = Vec::new();
        for (_, e) in &all_entries {
            let trimmed = e.recipient.trim().to_string();
            if !declared_seen.insert(trimmed.clone()) {
                let msg = format!("recipients: duplicate recipient declared: {trimmed}");
                record_recipient_issue(cfg.level, msg, &mut recip_warnings, report, overall_fail);
            } else {
                declared_order.push(trimmed);
            }
        }

        // Bidirectional coverage checks against sops_file and/or age_recipients_file.
        let mut has_external_file = false;
        let mut file_seen: HashSet<String> = HashSet::new();
        let mut file_order: Vec<String> = Vec::new();

        if let Some(sops_rel) = &cfg.sops_file {
            has_external_file = true;
            let sops_path = resolve_path(base_dir, sops_rel);
            let text = std::fs::read_to_string(&sops_path)
                .map_err(|e| Error::Io(format!("read sops_file {}: {e}", sops_path.display())))?;
            for r in parse_sops_yaml_recipients(&text) {
                if file_seen.insert(r.clone()) {
                    file_order.push(r);
                }
            }
        }

        if let Some(age_rel) = &cfg.age_recipients_file {
            has_external_file = true;
            let age_path = resolve_path(base_dir, age_rel);
            let text = std::fs::read_to_string(&age_path).map_err(|e| {
                Error::Io(format!(
                    "read age_recipients_file {}: {e}",
                    age_path.display()
                ))
            })?;
            for r in parse_age_recipients_file(&text) {
                if file_seen.insert(r.clone()) {
                    file_order.push(r);
                }
            }
        }

        if has_external_file {
            for r in &file_order {
                if !declared_seen.contains(r) {
                    let msg = format!("recipients: undeclared recipient found in file: {r}");
                    record_recipient_issue(
                        cfg.level,
                        msg,
                        &mut recip_warnings,
                        report,
                        overall_fail,
                    );
                    let lbl = concise_key_label(r);
                    report.items.push(EnforceItemReport {
                        scope: "recipient".into(),
                        owner: lbl.clone(),
                        label: lbl,
                        source: "coverage".into(),
                        family: None,
                        fips_attested: false,
                        uv_asserted: None,
                        touch_asserted: None,
                        attestation_scope: None,
                        key_info: classify_key_str(r).ok(),
                        waiver_expires: None,
                        policy_override_comment: None,
                        status: if cfg.level == Level::Fail {
                            "failed".into()
                        } else {
                            "warn".into()
                        },
                        detail: Some("undeclared recipient found in file".into()),
                    });
                }
            }
            for r in &declared_order {
                if !file_seen.contains(r) {
                    let msg = format!("recipients: declared recipient missing from file: {r}");
                    record_recipient_issue(
                        cfg.level,
                        msg,
                        &mut recip_warnings,
                        report,
                        overall_fail,
                    );
                    let lbl = concise_key_label(r);
                    report.items.push(EnforceItemReport {
                        scope: "recipient".into(),
                        owner: lbl.clone(),
                        label: lbl,
                        source: "coverage".into(),
                        family: None,
                        fips_attested: false,
                        uv_asserted: None,
                        touch_asserted: None,
                        attestation_scope: None,
                        key_info: classify_key_str(r).ok(),
                        waiver_expires: None,
                        policy_override_comment: None,
                        status: if cfg.level == Level::Fail {
                            "failed".into()
                        } else {
                            "warn".into()
                        },
                        detail: Some("declared recipient missing from file".into()),
                    });
                }
            }
        }

        // Verify each recipient entry.
        for (klass, entry) in &all_entries {
            let recipient = entry.recipient.trim();
            let ctx = match &entry.name {
                Some(name) => format!("class={klass} name={name}"),
                None => format!("class={klass}"),
            };
            let label = concise_key_label(recipient);
            let owner = entry
                .name
                .clone()
                .unwrap_or_else(|| format!("{klass}:{label}"));

            if let Some(waiver) = &entry.waiver {
                let expires = waiver.parse_expires()?;
                let (mut status, mut detail) = if today > expires {
                    let msg = format!(
                        "recipient {ctx} ({recipient}) waiver expired (expires={}; reason={})",
                        waiver.expires, waiver.justification
                    );
                    record_recipient_issue(
                        cfg.level,
                        msg,
                        &mut recip_warnings,
                        report,
                        overall_fail,
                    );
                    (
                        if cfg.level == Level::Fail {
                            "failed".to_string()
                        } else {
                            "warn".to_string()
                        },
                        Some(format!(
                            "waiver expired ({}; {})",
                            waiver.expires, waiver.justification
                        )),
                    )
                } else {
                    let w = format!(
                        "WARN: unattestable_age_recipient_exempt {ctx} recipient={recipient} reason={} expires={}",
                        waiver.justification, waiver.expires
                    );
                    recip_warnings.push(w.clone());
                    report.warnings.push(w);
                    ("warn".to_string(), Some(waiver.justification.clone()))
                };

                let key_info = match classify_key_str(recipient) {
                    Ok(info) => match recip_vcfg.policy.key_policy.evaluate(info, today) {
                        KeyPolicyOutcome::Ok(info) => Some(info),
                        KeyPolicyOutcome::Warn {
                            info,
                            reason,
                            enforce_after,
                        } => {
                            let w = format!(
                                "WARN: recipient {ctx} ({recipient}) key_policy_violation: {reason} (enforce_after={enforce_after})"
                            );
                            recip_warnings.push(w.clone());
                            report.warnings.push(w);
                            if status != "failed" {
                                detail = Some(format!(
                                    "key_policy_violation: {reason} (enforce_after={enforce_after})"
                                ));
                            }
                            Some(info)
                        }
                        KeyPolicyOutcome::Fail { info, reason } => {
                            let msg = format!(
                                "recipient {ctx} ({recipient}) key_policy_violation: {reason}"
                            );
                            record_recipient_issue(
                                cfg.level,
                                msg,
                                &mut recip_warnings,
                                report,
                                overall_fail,
                            );
                            if cfg.level == Level::Fail {
                                status = "failed".into();
                            }
                            detail = Some(format!("key_policy_violation: {reason}"));
                            Some(info)
                        }
                    },
                    Err(e) => {
                        let msg = format!("recipient {ctx} ({recipient}) key_policy error: {e}");
                        record_recipient_issue(
                            cfg.level,
                            msg,
                            &mut recip_warnings,
                            report,
                            overall_fail,
                        );
                        if cfg.level == Level::Fail {
                            status = "failed".into();
                        }
                        detail = Some(format!("key_policy error: {e}"));
                        None
                    }
                };
                report.items.push(EnforceItemReport {
                    scope: "recipient".into(),
                    owner,
                    label,
                    source: "waiver".into(),
                    family: None,
                    fips_attested: false,
                    uv_asserted: None,
                    touch_asserted: None,
                    attestation_scope: None,
                    key_info,
                    waiver_expires: Some(waiver.expires.clone()),
                    policy_override_comment: None,
                    status,
                    detail,
                });
            } else if let Some(att_rel) = &entry.attestation {
                let att_path = resolve_path(base_dir, att_rel);
                let res = if is_age_recipient(recipient) {
                    verify_age_attestation(&att_path, recipient, &recip_vcfg, opts)
                } else {
                    verify_ssh_attestation(&att_path, recipient, &recip_vcfg, opts)
                };
                match res {
                    Ok(att_report) => {
                        for w in &att_report.key_policy_warnings {
                            let line = format!("WARN: recipient {ctx} ({recipient}) {w}");
                            recip_warnings.push(line.clone());
                            report.warnings.push(line);
                        }
                        report.items.push(make_item_from_attestation(
                            "recipient",
                            owner,
                            label,
                            &att_report,
                            classify_key_str(recipient).ok(),
                            None,
                        ));
                    }
                    Err(e) => {
                        let msg = format!(
                            "recipient {ctx} ({recipient}) attestation failed ({}): {e}",
                            att_path.display()
                        );
                        record_recipient_issue(
                            cfg.level,
                            msg,
                            &mut recip_warnings,
                            report,
                            overall_fail,
                        );
                        report.items.push(EnforceItemReport {
                            scope: "recipient".into(),
                            owner,
                            label,
                            source: "attested".into(),
                            family: None,
                            fips_attested: false,
                            uv_asserted: None,
                            touch_asserted: None,
                            attestation_scope: None,
                            key_info: classify_key_str(recipient).ok(),
                            waiver_expires: None,
                            policy_override_comment: None,
                            status: if cfg.level == Level::Fail {
                                "failed".into()
                            } else {
                                "warn".into()
                            },
                            detail: Some(e.to_string()),
                        });
                    }
                }
            }
        }
    }

    if !opts.dry_run {
        let warn_path = resolve_path(base_dir, &cfg.warnings_file);
        atomic_write_0644(&warn_path, &format_lines(&recip_warnings))?;
    }

    Ok(())
}

fn record_recipient_issue(
    level: Level,
    msg: String,
    recip_warnings: &mut Vec<String>,
    report: &mut EnforceReport,
    overall_fail: &mut bool,
) {
    match level {
        Level::Fail => {
            report.errors.push(msg);
            *overall_fail = true;
        }
        Level::Warn => {
            let w = format!("WARN: {msg}");
            recip_warnings.push(w.clone());
            report.warnings.push(w);
        }
        Level::Off => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_age_recipients_file_handles_comments_and_ssh() {
        let input = "\
# header comment

  age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p # alice laptop
age1pq1examplekey12345
ssh-mldsa44-ed25519 AAAAtest comment # with hash
ecdsa-sha2-nistp384 AAAAtest user@host
";
        let got = parse_age_recipients_file(input);
        assert_eq!(
            got,
            vec![
                "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
                "age1pq1examplekey12345",
                "ssh-mldsa44-ed25519 AAAAtest comment # with hash",
                "ecdsa-sha2-nistp384 AAAAtest user@host",
            ]
        );
    }

    #[test]
    fn parse_sops_yaml_handles_anchors_multiline_comma_and_comments() {
        let yaml = r#"
# Commented out key should be ignored: age1ignoredkey1234567890
keys:
  - &alice age1alicekey1234567890 # old: age1commentedout12345
  - &bob age1bobkey1234567890
creation_rules:
  - path_regex: secrets/stage1/.*\.yaml$
    key_groups:
      - age:
          - *alice
          - *bob
          - age1inlinekey1234567890
  - path_regex: other\.yaml$
    age: age1commaone1234567890,age1commatwo1234567890
  - path_regex: multi\.yaml$
    age: >-
      age1multione1234567890,
      age1alicekey1234567890,
      age1multitwo1234567890
  - path_regex: flow\.yaml$
    age: ["age1flowone1234567890", 'age1flowtwo1234567890']
"#;
        let got = parse_sops_yaml_recipients(yaml);
        assert_eq!(
            got,
            vec![
                "age1alicekey1234567890",
                "age1bobkey1234567890",
                "age1inlinekey1234567890",
                "age1commaone1234567890",
                "age1commatwo1234567890",
                "age1multione1234567890",
                "age1multitwo1234567890",
                "age1flowone1234567890",
                "age1flowtwo1234567890",
            ]
        );
    }

    #[test]
    fn policy_config_aliases_deserialize() {
        let json = r#"{
            "require_user_presence": true,
            "requireUserVerification": true,
            "minFirmware": "5.7.0",
            "requireFips": true,
            "requireGeneratedOnCard": false,
            "allowImported": true,
            "allowedAaguids": ["00112233-4455-6677-8899-aabbccddeeff"]
        }"#;
        let cfg: PolicyConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.require_touch);
        assert_eq!(cfg.require_user_verification, Some(true));
        assert_eq!(cfg.min_firmware.as_deref(), Some("5.7.0"));
        assert_eq!(cfg.require_fips, Some(true));
        assert_eq!(cfg.require_generated_on_card, Some(false));
        assert_eq!(cfg.allow_imported, Some(true));
        let vcfg = cfg.to_verifier_config(Path::new("."), None, true).unwrap();
        assert!(vcfg.policy.require_touch);
        assert!(vcfg.policy.require_user_verification);
        assert_eq!(vcfg.policy.min_firmware, Some((5, 7, 0)));
        assert!(vcfg.policy.require_fips);
        assert!(!vcfg.policy.require_generated_on_card);
        assert!(vcfg.policy.allow_imported);
        assert_eq!(vcfg.extra_aaguids_allowed.len(), 1);
    }

    #[test]
    fn policy_config_profile_with_partial_overrides() {
        let json = r#"{
            "profile": "fips-140-3",
            "key_policy": {
                "enforce_after": "2027-03-31",
                "classical": {
                    "min_rsa_bits": 4096
                }
            }
        }"#;
        let cfg: PolicyConfig = serde_json::from_str(json).unwrap();
        let vcfg = cfg.to_verifier_config(Path::new("."), None, true).unwrap();
        assert!(vcfg.policy.require_fips);
        assert_eq!(vcfg.policy.key_policy.classical.min_rsa_bits, 4096);
        assert_eq!(vcfg.policy.key_policy.classical.min_ecc_bits, 256);
        assert_eq!(vcfg.policy.key_policy.hybrid.min_rsa_bits, 3072);
        assert_eq!(vcfg.policy.key_policy.hybrid.min_ecc_bits, 256);
        assert!(!vcfg.policy.key_policy.pure_pqc.allow);
        assert_eq!(
            vcfg.policy.key_policy.curve_allowlist.as_deref(),
            Some(
                &[
                    "P-256".to_string(),
                    "P-384".to_string(),
                    "P-521".to_string(),
                    "Ed25519".to_string(),
                    "Ed448".to_string(),
                ][..]
            )
        );
        assert_eq!(
            vcfg.policy.key_policy.enforce_after,
            Some(Date::from_calendar_date(2027, time::Month::March, 31).unwrap())
        );
    }

    #[test]
    fn contrib_example_policy_json_deserializes() {
        let raw = include_str!("../contrib/syna-policy.example.json");
        let cfg: EnforceConfig =
            serde_json::from_str(raw).expect("contrib/syna-policy.example.json must deserialize");
        let ssh = cfg.ssh.expect("ssh section present");
        assert!(ssh.enable);
        assert_eq!(ssh.enforcement_mode, EnforcementMode::FilterKeys);
        let alice_keys = ssh.user_keys.get("alice").expect("alice keys present");
        assert_eq!(alice_keys.len(), 3);
        assert_eq!(alice_keys[1].require_user_verification, Some(false));
        assert_eq!(alice_keys[1].require_touch, Some(false));
        assert!(alice_keys[1].comment.is_some());
        let recip = cfg.recipients.expect("recipients section present");
        assert!(recip.enable);
    }

    #[test]
    fn ssh_defaults_uv_true_while_host_keys_and_recipients_default_false() {
        let ssh: SshEnforceConfig = serde_json::from_str(r#"{"enable": true}"#).unwrap();
        assert_eq!(ssh.policy.require_user_verification, None);
        let ssh_vcfg = ssh
            .policy
            .to_verifier_config_with_default_uv(Path::new("."), None, true, true)
            .unwrap();
        assert!(ssh_vcfg.policy.require_user_verification);

        let recip: RecipientsEnforceConfig = serde_json::from_str(r#"{"enable": true}"#).unwrap();
        let recip_vcfg = recip
            .policy
            .to_verifier_config(Path::new("."), None, true)
            .unwrap();
        assert!(!recip_vcfg.policy.require_user_verification);

        let hk: HostKeysConfig = serde_json::from_str(r#"{"enable": true}"#).unwrap();
        assert!(hk.policy.is_none());
        let mut hk_fallback = ssh.policy.clone();
        hk_fallback.require_touch = false;
        hk_fallback.require_user_verification = Some(false);
        let hk_vcfg = hk_fallback
            .to_verifier_config(Path::new("."), None, true)
            .unwrap();
        assert!(!hk_vcfg.policy.require_user_verification);
    }

    #[test]
    fn ssh_override_relaxation_requires_non_empty_comment() {
        let base_entry = UserKeyEntry {
            key: "ssh-ed25519 AAAAtest alice@test".into(),
            attestation: Some(PathBuf::from("nonexistent.syna")),
            waiver: None,
            require_user_verification: Some(false),
            require_touch: None,
            comment: None,
        };

        let make_cfg = |policy: PolicyConfig, entry: UserKeyEntry| EnforceConfig {
            ssh: Some(SshEnforceConfig {
                enable: true,
                level: Level::Off,
                policy,
                user_keys: BTreeMap::from([("alice".to_string(), vec![entry])]),
                ..Default::default()
            }),
            recipients: None,
        };

        // 1. Relaxing default UV (true -> false) without comment fails with Error::Parse
        let err = run_enforce(
            &make_cfg(PolicyConfig::default(), base_entry.clone()),
            Path::new("."),
            &EnforceOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ssh.user_keys.alice[0]"), "got: {msg}");
        assert!(msg.contains("require_user_verification"), "got: {msg}");
        assert!(msg.contains("comment"), "got: {msg}");

        // 2. Whitespace-only comment also fails
        let mut blank = base_entry.clone();
        blank.comment = Some("   \t\n ".into());
        assert!(matches!(
            run_enforce(
                &make_cfg(PolicyConfig::default(), blank),
                Path::new("."),
                &EnforceOptions {
                    dry_run: true,
                    ..Default::default()
                },
            ),
            Err(Error::Parse(_))
        ));

        // 3. Relaxing require_touch (true -> false) without comment fails
        let touch_entry = UserKeyEntry {
            key: "ssh-ed25519 AAAAtest alice@test".into(),
            attestation: Some(PathBuf::from("nonexistent.syna")),
            waiver: None,
            require_user_verification: None,
            require_touch: Some(false),
            comment: None,
        };
        let touch_policy = PolicyConfig {
            require_touch: true,
            ..Default::default()
        };
        let err_touch = run_enforce(
            &make_cfg(touch_policy, touch_entry),
            Path::new("."),
            &EnforceOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err_touch.to_string().contains("require_touch"));

        // 4. Tightening (false -> true) without comment is allowed
        let tighten_policy = PolicyConfig {
            require_user_verification: Some(false),
            ..Default::default()
        };
        let tighten_entry = UserKeyEntry {
            key: "ssh-ed25519 AAAAtest alice@test".into(),
            attestation: Some(PathBuf::from("nonexistent.syna")),
            waiver: None,
            require_user_verification: Some(true),
            require_touch: None,
            comment: None,
        };
        let report = run_enforce(
            &make_cfg(tighten_policy, tighten_entry),
            Path::new("."),
            &EnforceOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(report.ok);
    }
}
