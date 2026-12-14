//! Post-quantum and classical algorithm strength policy and key classification.
//!
//! Classifies SSH public keys, age recipients, and X.509 DER SPKI keys into
//! [`KeyClass::Classical`], [`KeyClass::Hybrid`], or [`KeyClass::PurePqc`],
//! evaluates them against a [`KeyPolicy`] (with optional `enforce_after` grace
//! period), and maps DER SPKIs to canonical OpenSSH wire-format public key
//! blobs for fingerprint/line matching.

use crate::Error;
use base64::Engine;
use bech32::primitives::checksum::Checksum;
use bech32::primitives::decode::CheckedHrpstring;
use const_oid::ObjectIdentifier;
use der::Decode;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use serde::{Deserialize, Serialize};
use spki::SubjectPublicKeyInfoOwned;
use ssh_encoding::Decode as SshDecode;

// SPKI algorithm OIDs
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_X448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.111");

// EC named curve OIDs
pub(crate) const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
pub(crate) const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
pub(crate) const OID_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_BRAINPOOL_P256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
const OID_BRAINPOOL_P384R1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");

// NIST FIPS 204 (ML-DSA) & FIPS 203 (ML-KEM) SPKI OIDs
const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
const OID_ML_KEM_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.1");
const OID_ML_KEM_768: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");
const OID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");

/// Bech32 checksum parameters identical to `bech32::Bech32` without the
/// 1023-character code-length cap, because PQ age recipients (e.g. `age1pq1...`
/// with 1184-byte ML-KEM-768 + 32-byte X25519 keys) exceed 1900 characters.
pub(crate) enum Bech32Unlimited {}

impl Checksum for Bech32Unlimited {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = 6;
    const GENERATOR_SH: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    const TARGET_RESIDUE: u32 = 1;
}

pub(crate) mod serde_opt_date {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::format_description::FormatItem;
    use time::macros::format_description;

    const DATE_FMT: &[FormatItem<'_>] = format_description!("[year]-[month]-[day]");

    pub fn serialize<S>(date: &Option<time::Date>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match date {
            Some(d) => {
                let s = d.format(DATE_FMT).map_err(serde::ser::Error::custom)?;
                serializer.serialize_some(&s)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<time::Date>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(s) => time::Date::parse(&s, DATE_FMT)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// Policy thresholds for purely classical (non-PQ) keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassicalPolicy {
    pub allow: bool,
    #[serde(alias = "minRsaBits")]
    pub min_rsa_bits: u32,
    #[serde(alias = "minEccBits")]
    pub min_ecc_bits: u32,
}

impl Default for ClassicalPolicy {
    fn default() -> Self {
        Self {
            allow: true,
            min_rsa_bits: 4096,
            min_ecc_bits: 384,
        }
    }
}

/// Policy thresholds for PQ/classical hybrid keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HybridPolicy {
    pub allow: bool,
    #[serde(alias = "minRsaBits")]
    pub min_rsa_bits: u32,
    #[serde(alias = "minEccBits")]
    pub min_ecc_bits: u32,
}

impl Default for HybridPolicy {
    fn default() -> Self {
        Self {
            allow: true,
            min_rsa_bits: 4096,
            min_ecc_bits: 256,
        }
    }
}

/// Policy governing pure post-quantum keys (without a classical fallback).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PurePqcPolicy {
    pub allow: bool,
}

/// Algorithm-strength and PQ-transition policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyPolicy {
    pub classical: ClassicalPolicy,
    pub hybrid: HybridPolicy,
    #[serde(alias = "purePqc")]
    pub pure_pqc: PurePqcPolicy,
    /// Optional NIST post-quantum security category floor (`1`, `2`, `3`, or `5`)
    /// enforced on `Hybrid` and `PurePqc` keys.
    #[serde(default, alias = "minPqcCategory")]
    pub min_pqc_category: Option<u8>,
    /// Optional case-insensitive ECC curve allowlist (e.g. `["P-384", "P-521"]`)
    /// enforced on classical and hybrid ECC keys. RSA keys are unaffected.
    #[serde(default, alias = "curveAllowlist")]
    pub curve_allowlist: Option<Vec<String>>,
    #[serde(default, alias = "enforceAfter", with = "serde_opt_date")]
    pub enforce_after: Option<time::Date>,
}

/// Named compliance policy profiles combining key-strength, PQ-category,
/// curve-allowlist, and FIPS attestation requirements.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyProfile {
    #[default]
    Default,
    PqHybridOnly,
    #[serde(rename = "cnsa-2.0")]
    Cnsa20,
    #[serde(rename = "fips-140-3")]
    Fips1403,
    #[serde(rename = "bsi-tr-02102")]
    BsiTr02102,
}

impl PolicyProfile {
    /// Parse a profile name (`default`, `pq-hybrid-only`, `cnsa-2.0`,
    /// `fips-140-3`, `bsi-tr-02102`).
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "pq-hybrid-only" => Ok(Self::PqHybridOnly),
            "cnsa-2.0" => Ok(Self::Cnsa20),
            "fips-140-3" => Ok(Self::Fips1403),
            "bsi-tr-02102" => Ok(Self::BsiTr02102),
            other => Err(Error::Parse(format!(
                "unknown policy profile `{other}` (expected one of: default, pq-hybrid-only, cnsa-2.0, fips-140-3, bsi-tr-02102)"
            ))),
        }
    }

    /// Canonical kebab-case profile identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::PqHybridOnly => "pq-hybrid-only",
            Self::Cnsa20 => "cnsa-2.0",
            Self::Fips1403 => "fips-140-3",
            Self::BsiTr02102 => "bsi-tr-02102",
        }
    }

    /// Build the [`KeyPolicy`] preset for this compliance profile.
    pub fn key_policy(self) -> KeyPolicy {
        match self {
            Self::Default => KeyPolicy {
                classical: ClassicalPolicy {
                    allow: true,
                    min_rsa_bits: 4096,
                    min_ecc_bits: 384,
                },
                hybrid: HybridPolicy {
                    allow: true,
                    min_rsa_bits: 4096,
                    min_ecc_bits: 256,
                },
                pure_pqc: PurePqcPolicy { allow: false },
                min_pqc_category: None,
                curve_allowlist: None,
                enforce_after: None,
            },
            Self::PqHybridOnly => KeyPolicy {
                classical: ClassicalPolicy {
                    allow: false,
                    min_rsa_bits: 4096,
                    min_ecc_bits: 384,
                },
                hybrid: HybridPolicy {
                    allow: true,
                    min_rsa_bits: 4096,
                    min_ecc_bits: 256,
                },
                pure_pqc: PurePqcPolicy { allow: false },
                min_pqc_category: None,
                curve_allowlist: None,
                enforce_after: None,
            },
            Self::Cnsa20 => KeyPolicy {
                classical: ClassicalPolicy {
                    allow: true,
                    min_rsa_bits: 4096,
                    min_ecc_bits: 384,
                },
                hybrid: HybridPolicy {
                    allow: true,
                    min_rsa_bits: 4096,
                    min_ecc_bits: 384,
                },
                pure_pqc: PurePqcPolicy { allow: true },
                min_pqc_category: Some(5),
                curve_allowlist: Some(vec!["P-384".into(), "P-521".into()]),
                enforce_after: None,
            },
            Self::Fips1403 => KeyPolicy {
                classical: ClassicalPolicy {
                    allow: true,
                    min_rsa_bits: 3072,
                    min_ecc_bits: 256,
                },
                hybrid: HybridPolicy {
                    allow: true,
                    min_rsa_bits: 3072,
                    min_ecc_bits: 256,
                },
                pure_pqc: PurePqcPolicy { allow: false },
                min_pqc_category: None,
                curve_allowlist: Some(vec![
                    "P-256".into(),
                    "P-384".into(),
                    "P-521".into(),
                    "Ed25519".into(),
                    "Ed448".into(),
                ]),
                enforce_after: None,
            },
            Self::BsiTr02102 => KeyPolicy {
                classical: ClassicalPolicy {
                    allow: true,
                    min_rsa_bits: 3072,
                    min_ecc_bits: 256,
                },
                hybrid: HybridPolicy {
                    allow: true,
                    min_rsa_bits: 3072,
                    min_ecc_bits: 256,
                },
                pure_pqc: PurePqcPolicy { allow: false },
                min_pqc_category: Some(3),
                curve_allowlist: Some(vec![
                    "P-256".into(),
                    "P-384".into(),
                    "P-521".into(),
                    "brainpoolP256r1".into(),
                    "brainpoolP384r1".into(),
                ]),
                enforce_after: None,
            },
        }
    }

    /// Build the full [`crate::Policy`] preset for this compliance profile.
    pub fn into_policy(self) -> crate::Policy {
        crate::Policy {
            require_fips: matches!(self, Self::Fips1403),
            require_generated_on_card: true,
            allow_imported: false,
            key_policy: self.key_policy(),
            ..crate::Policy::default()
        }
    }
}

/// Map a post-quantum algorithm name to its NIST security category (`1`, `2`, `3`, or `5`).
pub fn pqc_category(name: &str) -> Option<u8> {
    let lower = name.trim().to_ascii_lowercase();
    let base = lower.strip_suffix("@openssh.com").unwrap_or(&lower);
    if base == "ml-dsa-44"
        || base == "mldsa44"
        || base == "ssh-mldsa44"
        || base.starts_with("ssh-mldsa44-")
    {
        return Some(2);
    }
    if base == "ml-dsa-65"
        || base == "mldsa65"
        || base == "ssh-mldsa65"
        || base.starts_with("ssh-mldsa65-")
    {
        return Some(3);
    }
    if base == "ml-dsa-87"
        || base == "mldsa87"
        || base == "ssh-mldsa87"
        || base.starts_with("ssh-mldsa87-")
    {
        return Some(5);
    }
    if base == "ml-kem-512" || base == "mlkem512" {
        return Some(1);
    }
    if base == "ml-kem-768" || base == "mlkem768" || base == "fafnir-vpn-mlkem768-p256" {
        return Some(3);
    }
    if base == "ml-kem-1024"
        || base == "mlkem1024"
        || base == "fafnir-file-mlkem1024-p384"
        || base == "fafnir-vpn-mlkem1024-p384"
    {
        return Some(5);
    }
    if base.starts_with("slhdsa-")
        || base.starts_with("ssh-slhdsa-")
        || base.starts_with("slh-dsa-")
    {
        if base.contains("-128") {
            return Some(1);
        }
        if base.contains("-192") {
            return Some(3);
        }
        if base.contains("-256") {
            return Some(5);
        }
    }
    None
}

impl KeyPolicy {
    /// Permissive policy suitable for tests exercising P-256/Ed25519 attestation
    /// chains independently of strict key-strength enforcement.
    pub fn permissive() -> Self {
        Self {
            classical: ClassicalPolicy {
                allow: true,
                min_rsa_bits: 2048,
                min_ecc_bits: 256,
            },
            hybrid: HybridPolicy {
                allow: true,
                min_rsa_bits: 2048,
                min_ecc_bits: 256,
            },
            pure_pqc: PurePqcPolicy { allow: true },
            min_pqc_category: None,
            curve_allowlist: None,
            enforce_after: None,
        }
    }

    /// Evaluate a classified key against this policy at date `today`.
    pub fn evaluate(&self, info: KeyInfo, today: time::Date) -> KeyPolicyOutcome {
        let violation = match &info.class {
            KeyClass::Classical(alg) => check_classical_limits(
                alg,
                self.classical.allow,
                self.classical.min_rsa_bits,
                self.classical.min_ecc_bits,
                "classical",
                &info.description,
            )
            .or_else(|| check_curve_allowlist(alg, self.curve_allowlist.as_deref())),
            KeyClass::Hybrid { pq, classical } => {
                let label = format!("hybrid {pq} classical");
                check_classical_limits(
                    classical,
                    self.hybrid.allow,
                    self.hybrid.min_rsa_bits,
                    self.hybrid.min_ecc_bits,
                    &label,
                    &info.description,
                )
                .or_else(|| check_curve_allowlist(classical, self.curve_allowlist.as_deref()))
                .or_else(|| check_pqc_category(pq, self.min_pqc_category))
            }
            KeyClass::PurePqc { alg } => {
                if !self.pure_pqc.allow {
                    Some(format!(
                        "pure post-quantum key {alg} is disallowed by policy"
                    ))
                } else {
                    check_pqc_category(alg, self.min_pqc_category)
                }
            }
        };

        match violation {
            None => KeyPolicyOutcome::Ok(info),
            Some(reason) => match self.enforce_after {
                Some(enforce_after) if today <= enforce_after => KeyPolicyOutcome::Warn {
                    info,
                    reason,
                    enforce_after,
                },
                _ => KeyPolicyOutcome::Fail { info, reason },
            },
        }
    }
}

fn check_curve_allowlist(alg: &ClassicalAlg, allowlist: Option<&[String]>) -> Option<String> {
    let allowed = allowlist?;
    if let ClassicalAlg::Ecc { curve, .. } = alg {
        if !allowed.iter().any(|c| c.eq_ignore_ascii_case(curve)) {
            return Some(format!(
                "ECC curve {curve} is not in allowed curves [{}]",
                allowed.join(", ")
            ));
        }
    }
    None
}

fn check_pqc_category(alg: &str, min_pqc_category: Option<u8>) -> Option<String> {
    let min_cat = min_pqc_category?;
    match pqc_category(alg) {
        Some(cat) if cat >= min_cat => None,
        Some(cat) => Some(format!(
            "post-quantum algorithm {alg} (NIST category {cat}) is below minimum category {min_cat}"
        )),
        None => Some(format!(
            "post-quantum algorithm {alg} has unknown NIST category (minimum category {min_cat} required)"
        )),
    }
}

fn check_classical_limits(
    alg: &ClassicalAlg,
    allow: bool,
    min_rsa_bits: u32,
    min_ecc_bits: u32,
    label: &str,
    description: &str,
) -> Option<String> {
    if !allow {
        return Some(format!(
            "{label} keys are disallowed by policy ({description})"
        ));
    }
    match alg {
        ClassicalAlg::Rsa { bits } if *bits < min_rsa_bits => Some(format!(
            "{label} RSA-{bits} is below minimum {min_rsa_bits} bits"
        )),
        ClassicalAlg::Ecc { bits, curve } if *bits < min_ecc_bits => Some(format!(
            "{label} ECC {curve} ({bits} bits) is below minimum {min_ecc_bits} bits"
        )),
        _ => None,
    }
}

/// Classical cryptographic primitive and key size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassicalAlg {
    Rsa { bits: u32 },
    Ecc { bits: u32, curve: String },
}

/// Classification of a public key into classical, hybrid PQ, or pure PQ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyClass {
    Classical(ClassicalAlg),
    Hybrid { pq: String, classical: ClassicalAlg },
    PurePqc { alg: String },
}

/// Classified key metadata returned by classifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    pub class: KeyClass,
    pub description: String,
}

/// Result of evaluating a [`KeyInfo`] against a [`KeyPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyPolicyOutcome {
    Ok(KeyInfo),
    Warn {
        info: KeyInfo,
        reason: String,
        enforce_after: time::Date,
    },
    Fail {
        info: KeyInfo,
        reason: String,
    },
}

fn classical_info(alg: ClassicalAlg, description: String) -> KeyInfo {
    KeyInfo {
        class: KeyClass::Classical(alg),
        description,
    }
}

fn ecc_info(bits: u32, curve: &str, description: String) -> KeyInfo {
    classical_info(
        ClassicalAlg::Ecc {
            bits,
            curve: curve.to_string(),
        },
        description,
    )
}

fn hybrid_info(pq: &str, classical: ClassicalAlg, description: String) -> KeyInfo {
    KeyInfo {
        class: KeyClass::Hybrid {
            pq: pq.to_string(),
            classical,
        },
        description,
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nz..]
}

fn modulus_bits_be(n: &[u8]) -> Result<u32, Error> {
    let stripped = strip_leading_zeros(n);
    if stripped.is_empty() {
        return Err(Error::Parse("RSA modulus is zero".into()));
    }
    let bits = (stripped.len() - 1) * 8 + (8 - stripped[0].leading_zeros() as usize);
    u32::try_from(bits).map_err(|_| Error::Parse("RSA modulus bit length overflow".into()))
}

/// Split an OpenSSH public key / `authorized_keys` line on unquoted whitespace,
/// handling double-quoted option values and backslash escapes safely.
fn split_ssh_tokens(line: &str) -> Result<Vec<&str>, Error> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }

        if ch == '"' {
            if start.is_none() {
                start = Some(idx);
            }
            in_quotes = true;
        } else if ch.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                tokens.push(&line[s..idx]);
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }

    if in_quotes {
        return Err(Error::Parse(
            "unterminated quote in SSH public key line".into(),
        ));
    }
    if let Some(s) = start {
        tokens.push(&line[s..]);
    }
    Ok(tokens)
}

fn is_ssh_key_type_token(tok: &str) -> bool {
    tok.starts_with("ssh-")
        || tok.starts_with("ecdsa-")
        || tok.starts_with("sk-")
        || tok.starts_with("rsa-sha2-")
        || tok.starts_with("fafnir-file-")
        || tok.starts_with("fafnir-vpn-")
}

/// Extract `(key_type, optional_base64_token)` from an OpenSSH public key line,
/// skipping any leading `authorized_keys` options safely.
fn extract_ssh_key_type_and_b64(line: &str) -> Result<(&str, Option<&str>), Error> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err(Error::Parse(
            "empty or commented SSH public key line".into(),
        ));
    }
    let tokens = split_ssh_tokens(trimmed)?;
    if let Some(pos) = tokens.iter().position(|t| is_ssh_key_type_token(t)) {
        return Ok((tokens[pos], tokens.get(pos + 1).copied()));
    }
    if tokens.len() >= 2 {
        return Err(Error::PolicyViolation {
            reason: format!("unsupported or disallowed SSH key type: {}", tokens[0]),
        });
    }
    Err(Error::Parse(
        "could not locate SSH key type token in line".into(),
    ))
}

/// Decode the base64 wire blob from an OpenSSH public key / `authorized_keys`
/// line (ignoring any leading options and trailing comments).
pub fn extract_ssh_pubkey_blob(line: &str) -> Option<Vec<u8>> {
    let (_, b64) = extract_ssh_key_type_and_b64(line).ok()?;
    let b64 = b64?;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// Extract the key type token from an OpenSSH line, skipping any leading
/// `authorized_keys` options. Uses the same quote-aware token scan as
/// [`extract_ssh_pubkey_blob`], so an option argument such as
/// `command="echo ssh-rsa fake"` cannot be mistaken for the key type.
pub fn extract_ssh_key_type(line: &str) -> Option<String> {
    let (key_type, _) = extract_ssh_key_type_and_b64(line).ok()?;
    Some(key_type.to_string())
}

fn parse_ssh_rsa_bits(key_type: &str, b64: Option<&str>) -> Result<u32, Error> {
    let b64 = b64.ok_or_else(|| {
        Error::Parse(format!(
            "SSH RSA public key ({key_type}) missing base64 blob"
        ))
    })?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| Error::Parse(format!("SSH RSA base64: {e}")))?;
    let mut reader: &[u8] = &blob;
    let wire_type = <String as SshDecode>::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("SSH RSA wire type: {e}")))?;
    if wire_type != "ssh-rsa" && wire_type != key_type {
        return Err(Error::Parse(format!(
            "SSH RSA wire type mismatch: line `{key_type}`, blob `{wire_type}`"
        )));
    }
    let _e = <Vec<u8> as SshDecode>::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("SSH RSA exponent: {e}")))?;
    let n = <Vec<u8> as SshDecode>::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("SSH RSA modulus: {e}")))?;
    modulus_bits_be(&n)
}

fn classify_mldsa_ssh(key_type: &str) -> Result<KeyInfo, Error> {
    let base = key_type.strip_suffix("@openssh.com").unwrap_or(key_type);
    let rest = base.strip_prefix("ssh-").unwrap_or(base);
    let mut parts = rest.splitn(2, '-');
    let pq_raw = parts.next().unwrap_or("");
    let pq_name = match pq_raw {
        "mldsa44" => "ML-DSA-44",
        "mldsa65" => "ML-DSA-65",
        "mldsa87" => "ML-DSA-87",
        _ => {
            return Err(Error::PolicyViolation {
                reason: format!("unsupported or disallowed SSH key type: {key_type}"),
            })
        }
    };

    let Some(classical_part) = parts.next() else {
        return Ok(KeyInfo {
            class: KeyClass::PurePqc {
                alg: key_type.to_string(),
            },
            description: format!("SSH pure PQ {pq_name} ({key_type})"),
        });
    };

    let classical = match classical_part {
        "ed25519" => ClassicalAlg::Ecc {
            bits: 256,
            curve: "Ed25519".to_string(),
        },
        "nistp256" | "p256" => ClassicalAlg::Ecc {
            bits: 256,
            curve: "P-256".to_string(),
        },
        "nistp384" | "p384" => ClassicalAlg::Ecc {
            bits: 384,
            curve: "P-384".to_string(),
        },
        "nistp521" | "p521" => ClassicalAlg::Ecc {
            bits: 521,
            curve: "P-521".to_string(),
        },
        s if s.starts_with("rsa") => {
            let bits_str = s.strip_prefix("rsa").unwrap_or("");
            let bits = bits_str
                .parse::<u32>()
                .map_err(|_| Error::PolicyViolation {
                    reason: format!("unsupported or disallowed SSH key type: {key_type}"),
                })?;
            ClassicalAlg::Rsa { bits }
        }
        _ => {
            return Err(Error::PolicyViolation {
                reason: format!("unsupported or disallowed SSH key type: {key_type}"),
            })
        }
    };

    let desc = match &classical {
        ClassicalAlg::Rsa { bits } => format!("SSH hybrid {pq_name} + RSA-{bits} ({key_type})"),
        ClassicalAlg::Ecc { curve, .. } => {
            format!("SSH hybrid {pq_name} + {curve} ({key_type})")
        }
    };
    Ok(hybrid_info(pq_name, classical, desc))
}

fn is_pure_slhdsa_ssh(key_type: &str) -> bool {
    let base = key_type.strip_suffix("@openssh.com").unwrap_or(key_type);
    if !base.starts_with("ssh-slhdsa-") {
        return false;
    }
    !base.ends_with("-ed25519")
        && !base.ends_with("-nistp256")
        && !base.ends_with("-p256")
        && !base.ends_with("-nistp384")
        && !base.ends_with("-p384")
        && !base.ends_with("-nistp521")
        && !base.ends_with("-p521")
        && !base.contains("-rsa")
}

/// Classify an OpenSSH public key line (with optional leading `authorized_keys`
/// options and trailing comment).
pub fn classify_ssh_pubkey(line: &str) -> Result<KeyInfo, Error> {
    let (key_type, b64) = extract_ssh_key_type_and_b64(line)?;
    match key_type {
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => {
            let bits = parse_ssh_rsa_bits(key_type, b64)?;
            Ok(classical_info(
                ClassicalAlg::Rsa { bits },
                format!("SSH RSA-{bits} ({key_type})"),
            ))
        }
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => Ok(ecc_info(
            256,
            "P-256",
            format!("SSH ECDSA P-256 ({key_type})"),
        )),
        "ecdsa-sha2-nistp384" | "sk-ecdsa-sha2-nistp384@openssh.com" => Ok(ecc_info(
            384,
            "P-384",
            format!("SSH ECDSA P-384 ({key_type})"),
        )),
        "ecdsa-sha2-nistp521" | "sk-ecdsa-sha2-nistp521@openssh.com" => Ok(ecc_info(
            521,
            "P-521",
            format!("SSH ECDSA P-521 ({key_type})"),
        )),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => Ok(ecc_info(
            256,
            "Ed25519",
            format!("SSH Ed25519 ({key_type})"),
        )),
        "fafnir-file-mlkem1024-p384" => Ok(hybrid_info(
            "ML-KEM-1024",
            ClassicalAlg::Ecc {
                bits: 384,
                curve: "P-384".to_string(),
            },
            "Fafnir CNSA 2.0 hybrid ML-KEM-1024 + P-384 file recipient (fafnir-file-mlkem1024-p384)"
                .into(),
        )),
        "fafnir-vpn-mlkem1024-p384" => Ok(hybrid_info(
            "ML-KEM-1024",
            ClassicalAlg::Ecc {
                bits: 384,
                curve: "P-384".to_string(),
            },
            "Fafnir CNSA 2.0 hybrid ML-KEM-1024 + P-384 VPN identity (fafnir-vpn-mlkem1024-p384)"
                .into(),
        )),
        "fafnir-vpn-mlkem768-p256" => Ok(hybrid_info(
            "ML-KEM-768",
            ClassicalAlg::Ecc {
                bits: 256,
                curve: "P-256".to_string(),
            },
            "Fafnir hybrid ML-KEM-768 + P-256 VPN identity (fafnir-vpn-mlkem768-p256)".into(),
        )),
        t if t.starts_with("ssh-mldsa") => classify_mldsa_ssh(t),
        t if is_pure_slhdsa_ssh(t) => Ok(KeyInfo {
            class: KeyClass::PurePqc { alg: t.to_string() },
            description: format!("SSH pure PQ ({t})"),
        }),
        other => Err(Error::PolicyViolation {
            reason: format!("unsupported or disallowed SSH key type: {other}"),
        }),
    }
}

/// Classify a bech32-encoded `age1*` recipient string.
pub fn classify_age_recipient(recipient: &str) -> Result<KeyInfo, Error> {
    let s = recipient.trim();
    let parsed = CheckedHrpstring::new::<Bech32Unlimited>(s)
        .map_err(|e| Error::Parse(format!("age recipient bech32: {e}")))?;
    let hrp = parsed.hrp();
    match hrp.as_str() {
        "age" => Ok(ecc_info(
            256,
            "X25519",
            "age native X25519 recipient (age1...)".into(),
        )),
        "age1yubikey" => Ok(ecc_info(
            256,
            "P-256",
            "age-plugin-yubikey P-256 recipient (age1yubikey1...)".into(),
        )),
        "age1tpm" => Ok(ecc_info(
            256,
            "P-256",
            "age-plugin-tpm P-256 recipient (age1tpm1...)".into(),
        )),
        "age1tag" => Ok(ecc_info(
            256,
            "P-256",
            "age-plugin-tag P-256 recipient (age1tag1...)".into(),
        )),
        "age1pq" => Ok(hybrid_info(
            "ML-KEM-768",
            ClassicalAlg::Ecc {
                bits: 256,
                curve: "X25519".to_string(),
            },
            "age 1.3 hybrid ML-KEM-768 + X25519 recipient (age1pq1...)".into(),
        )),
        "age1tagpq" => Ok(hybrid_info(
            "ML-KEM-768",
            ClassicalAlg::Ecc {
                bits: 256,
                curve: "P-256".to_string(),
            },
            "age-plugin-tag hybrid ML-KEM-768 + P-256 recipient (age1tagpq1...)".into(),
        )),
        other => Err(Error::Parse(format!(
            "unrecognized age recipient HRP: {other}"
        ))),
    }
}

fn rsa_public_key_from_spki(
    spki_der: &[u8],
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<rsa::RsaPublicKey, Error> {
    if let Ok(pk) = rsa::RsaPublicKey::from_public_key_der(spki_der) {
        return Ok(pk);
    }
    let raw = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| Error::Parse("RSA SPKI bit string is not byte-aligned".into()))?;
    rsa::RsaPublicKey::from_pkcs1_der(raw)
        .map_err(|e| Error::Parse(format!("RSA SPKI public key: {e}")))
}

fn ec_curve_oid(spki: &SubjectPublicKeyInfoOwned) -> Result<ObjectIdentifier, Error> {
    let params = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| Error::Parse("EC SPKI missing curve parameter".into()))?;
    params
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| Error::Parse(format!("EC SPKI curve OID: {e}")))
}

fn is_direct_ec_curve_oid(oid: ObjectIdentifier) -> bool {
    oid == OID_P256
        || oid == OID_P384
        || oid == OID_P521
        || oid == OID_BRAINPOOL_P256R1
        || oid == OID_BRAINPOOL_P384R1
}

/// Extract the EC named-curve OID from an X.509 `SubjectPublicKeyInfo`.
///
/// Accepts both standard RFC 5480 encoding (`id-ecPublicKey` with namedCurve
/// parameter) and vendor/TPM SPKIs that place the named-curve OID directly in
/// `algorithm.oid` (with absent, NULL, or matching curve-OID parameters).
/// Returns `Ok(None)` when `algorithm.oid` is not an EC algorithm OID.
pub(crate) fn ec_curve_oid_from_spki(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<Option<ObjectIdentifier>, Error> {
    let oid = spki.algorithm.oid;
    if oid == OID_EC_PUBLIC_KEY {
        return ec_curve_oid(spki).map(Some);
    }
    if is_direct_ec_curve_oid(oid) {
        if let Some(params) = &spki.algorithm.parameters {
            if params.decode_as::<der::asn1::Null>().is_err() {
                let param_oid = params
                    .decode_as::<ObjectIdentifier>()
                    .map_err(|e| Error::Parse(format!("EC SPKI direct curve params: {e}")))?;
                if param_oid != oid {
                    return Err(Error::Parse(format!(
                        "EC SPKI curve parameter {param_oid} mismatches algorithm OID {oid}"
                    )));
                }
            }
        }
        return Ok(Some(oid));
    }
    Ok(None)
}

fn ec_raw_sec1_bytes<'a>(
    spki: &'a SubjectPublicKeyInfoOwned,
    expected_curve: ObjectIdentifier,
    label: &str,
) -> Result<&'a [u8], Error> {
    let curve_oid = ec_curve_oid_from_spki(spki)?.ok_or_else(|| {
        Error::Parse(format!(
            "{label} key: unsupported algorithm OID: {}",
            spki.algorithm.oid
        ))
    })?;
    if curve_oid != expected_curve {
        return Err(Error::Parse(format!(
            "{label} key: unexpected curve OID: {curve_oid}"
        )));
    }
    spki.subject_public_key
        .as_bytes()
        .ok_or_else(|| Error::Parse(format!("{label} key: bit string not byte-aligned")))
}

/// Parse a NIST P-256 public key from an X.509 `SubjectPublicKeyInfo`,
/// accepting both `id-ecPublicKey` + `prime256v1` and direct `1.2.840.10045.3.1.7`.
pub(crate) fn p256_public_key_from_spki(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<p256::PublicKey, Error> {
    let raw = ec_raw_sec1_bytes(spki, OID_P256, "P-256")?;
    p256::PublicKey::from_sec1_bytes(raw).map_err(|e| Error::Parse(format!("P-256 key: {e}")))
}

/// Parse a NIST P-384 public key from an X.509 `SubjectPublicKeyInfo`,
/// accepting both `id-ecPublicKey` + `secp384r1` and direct `1.3.132.0.34`.
pub(crate) fn p384_public_key_from_spki(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<p384::PublicKey, Error> {
    let raw = ec_raw_sec1_bytes(spki, OID_P384, "P-384")?;
    p384::PublicKey::from_sec1_bytes(raw).map_err(|e| Error::Parse(format!("P-384 key: {e}")))
}

/// Parse a NIST P-521 public key from an X.509 `SubjectPublicKeyInfo`,
/// accepting both `id-ecPublicKey` + `secp521r1` and direct `1.3.132.0.35`.
pub(crate) fn p521_public_key_from_spki(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<p521::PublicKey, Error> {
    let raw = ec_raw_sec1_bytes(spki, OID_P521, "P-521")?;
    p521::PublicKey::from_sec1_bytes(raw).map_err(|e| Error::Parse(format!("P-521 key: {e}")))
}

/// Classify a DER-encoded X.509 `SubjectPublicKeyInfo`.
pub fn classify_spki(spki_der: &[u8]) -> Result<KeyInfo, Error> {
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| Error::Parse(format!("SPKI DER: {e}")))?;
    let oid = spki.algorithm.oid;

    if oid == OID_RSA_ENCRYPTION || oid == OID_RSASSA_PSS {
        let pk = rsa_public_key_from_spki(spki_der, &spki)?;
        let bits = modulus_bits_be(&pk.n().to_bytes_be())?;
        return Ok(classical_info(
            ClassicalAlg::Rsa { bits },
            format!("SPKI RSA-{bits}"),
        ));
    }

    if let Some(curve_oid) = ec_curve_oid_from_spki(&spki)? {
        return match curve_oid {
            o if o == OID_P256 => Ok(ecc_info(256, "P-256", "SPKI EC P-256".into())),
            o if o == OID_P384 => Ok(ecc_info(384, "P-384", "SPKI EC P-384".into())),
            o if o == OID_P521 => Ok(ecc_info(521, "P-521", "SPKI EC P-521".into())),
            o if o == OID_BRAINPOOL_P256R1 => Ok(ecc_info(
                256,
                "brainpoolP256r1",
                "SPKI EC brainpoolP256r1".into(),
            )),
            o if o == OID_BRAINPOOL_P384R1 => Ok(ecc_info(
                384,
                "brainpoolP384r1",
                "SPKI EC brainpoolP384r1".into(),
            )),
            other => Err(Error::PolicyViolation {
                reason: format!("unsupported EC curve OID in SPKI: {other}"),
            }),
        };
    }

    match oid {
        o if o == OID_ED25519 => Ok(ecc_info(256, "Ed25519", "SPKI Ed25519".into())),
        o if o == OID_ED448 => Ok(ecc_info(448, "Ed448", "SPKI Ed448".into())),
        o if o == OID_X25519 => Ok(ecc_info(256, "X25519", "SPKI X25519".into())),
        o if o == OID_X448 => Ok(ecc_info(448, "X448", "SPKI X448".into())),
        o if o == OID_ML_DSA_44 => Ok(KeyInfo {
            class: KeyClass::PurePqc {
                alg: "ML-DSA-44".into(),
            },
            description: "SPKI pure PQ ML-DSA-44".into(),
        }),
        o if o == OID_ML_DSA_65 => Ok(KeyInfo {
            class: KeyClass::PurePqc {
                alg: "ML-DSA-65".into(),
            },
            description: "SPKI pure PQ ML-DSA-65".into(),
        }),
        o if o == OID_ML_DSA_87 => Ok(KeyInfo {
            class: KeyClass::PurePqc {
                alg: "ML-DSA-87".into(),
            },
            description: "SPKI pure PQ ML-DSA-87".into(),
        }),
        o if o == OID_ML_KEM_512 => Ok(KeyInfo {
            class: KeyClass::PurePqc {
                alg: "ML-KEM-512".into(),
            },
            description: "SPKI pure PQ ML-KEM-512".into(),
        }),
        o if o == OID_ML_KEM_768 => Ok(KeyInfo {
            class: KeyClass::PurePqc {
                alg: "ML-KEM-768".into(),
            },
            description: "SPKI pure PQ ML-KEM-768".into(),
        }),
        o if o == OID_ML_KEM_1024 => Ok(KeyInfo {
            class: KeyClass::PurePqc {
                alg: "ML-KEM-1024".into(),
            },
            description: "SPKI pure PQ ML-KEM-1024".into(),
        }),
        other => Err(Error::PolicyViolation {
            reason: format!("unsupported algorithm OID in SPKI: {other}"),
        }),
    }
}

/// Classify either an `age1*` recipient string or an OpenSSH public key line.
pub fn classify_key_str(input: &str) -> Result<KeyInfo, Error> {
    let trimmed = input.trim();
    if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("age1") {
        classify_age_recipient(trimmed)
    } else {
        classify_ssh_pubkey(trimmed)
    }
}

fn write_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn write_ssh_mpint(out: &mut Vec<u8>, big_endian: &[u8]) {
    let stripped = strip_leading_zeros(big_endian);
    if stripped.is_empty() {
        out.extend_from_slice(&0u32.to_be_bytes());
    } else if stripped[0] & 0x80 != 0 {
        let len = (stripped.len() + 1) as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.push(0x00);
        out.extend_from_slice(stripped);
    } else {
        let len = stripped.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(stripped);
    }
}

fn build_ssh_ecdsa_blob(alg: &[u8], curve: &[u8], q: &[u8], app: Option<&[u8]>) -> Vec<u8> {
    let mut blob = Vec::with_capacity(32 + q.len());
    write_ssh_string(&mut blob, alg);
    write_ssh_string(&mut blob, curve);
    write_ssh_string(&mut blob, q);
    if let Some(a) = app {
        write_ssh_string(&mut blob, a);
    }
    blob
}

/// Compute the canonical OpenSSH wire-format public key blob(s) corresponding
/// to a DER-encoded X.509 `SubjectPublicKeyInfo`.
///
/// For key types that have both standard and FIDO/SK OpenSSH encodings (P-256
/// and Ed25519), both blobs are returned (with default `"ssh:"` application
/// string for SK). Returns an empty `Vec` if the SPKI cannot be parsed or has
/// no OpenSSH representation.
pub fn spki_to_ssh_wire_blobs(spki_der: &[u8]) -> Vec<Vec<u8>> {
    let Ok(spki) = SubjectPublicKeyInfoOwned::from_der(spki_der) else {
        return Vec::new();
    };
    let oid = spki.algorithm.oid;

    if oid == OID_RSA_ENCRYPTION || oid == OID_RSASSA_PSS {
        let Ok(pk) = rsa_public_key_from_spki(spki_der, &spki) else {
            return Vec::new();
        };
        let mut blob = Vec::new();
        write_ssh_string(&mut blob, b"ssh-rsa");
        write_ssh_mpint(&mut blob, &pk.e().to_bytes_be());
        write_ssh_mpint(&mut blob, &pk.n().to_bytes_be());
        return vec![blob];
    }

    if let Ok(Some(curve_oid)) = ec_curve_oid_from_spki(&spki) {
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        if curve_oid == OID_P256 {
            let Ok(pk) = p256_public_key_from_spki(&spki) else {
                return Vec::new();
            };
            let q = pk.to_encoded_point(false);
            let qb = q.as_bytes();
            return vec![
                build_ssh_ecdsa_blob(b"ecdsa-sha2-nistp256", b"nistp256", qb, None),
                build_ssh_ecdsa_blob(
                    b"sk-ecdsa-sha2-nistp256@openssh.com",
                    b"nistp256",
                    qb,
                    Some(b"ssh:"),
                ),
            ];
        }
        if curve_oid == OID_P384 {
            let Ok(pk) = p384_public_key_from_spki(&spki) else {
                return Vec::new();
            };
            let q = pk.to_encoded_point(false);
            return vec![build_ssh_ecdsa_blob(
                b"ecdsa-sha2-nistp384",
                b"nistp384",
                q.as_bytes(),
                None,
            )];
        }
        if curve_oid == OID_P521 {
            let Ok(pk) = p521_public_key_from_spki(&spki) else {
                return Vec::new();
            };
            let q = pk.to_encoded_point(false);
            return vec![build_ssh_ecdsa_blob(
                b"ecdsa-sha2-nistp521",
                b"nistp521",
                q.as_bytes(),
                None,
            )];
        }
        return Vec::new();
    }

    if oid == OID_ED25519 {
        let Some(pk32) = spki.subject_public_key.as_bytes() else {
            return Vec::new();
        };
        if pk32.len() != 32 {
            return Vec::new();
        }
        let mut std_blob = Vec::with_capacity(4 + 11 + 4 + 32);
        write_ssh_string(&mut std_blob, b"ssh-ed25519");
        write_ssh_string(&mut std_blob, pk32);

        let mut sk_blob = Vec::with_capacity(4 + 27 + 4 + 32 + 4 + 4);
        write_ssh_string(&mut sk_blob, b"sk-ssh-ed25519@openssh.com");
        write_ssh_string(&mut sk_blob, pk32);
        write_ssh_string(&mut sk_blob, b"ssh:");

        return vec![std_blob, sk_blob];
    }

    Vec::new()
}

fn matches_last_or_suffix(last: Option<&Vec<u8>>, expected: &[u8]) -> bool {
    let Some(field) = last else {
        return false;
    };
    field.as_slice() == expected || (field.len() > expected.len() && field.ends_with(expected))
}

fn canonical_ssh_mpint_body(be: &[u8]) -> Vec<u8> {
    let stripped = strip_leading_zeros(be);
    if stripped.is_empty() {
        Vec::new()
    } else if stripped[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(stripped.len() + 1);
        out.push(0x00);
        out.extend_from_slice(stripped);
        out
    } else {
        stripped.to_vec()
    }
}

/// Check whether a hybrid OpenSSH public key line (`ssh-mldsa*-ed25519`,
/// `ssh-mldsa*-nistp*`, `ssh-mldsa*-p{256,384,521}`, `ssh-mldsa*-rsa*`)
/// embeds a classical component that matches `spki_der`.
///
/// Returns `Ok(false)` if `line` is not a hybrid SSH key, its wire blob is
/// missing/malformed, or its classical component does not match `spki_der`.
pub fn hybrid_ssh_classical_matches_spki(line: &str, spki_der: &[u8]) -> Result<bool, Error> {
    let info = classify_ssh_pubkey(line)?;
    let KeyClass::Hybrid { classical, .. } = info.class else {
        return Ok(false);
    };
    let (key_type, _) = extract_ssh_key_type_and_b64(line)?;
    let Some(blob) = extract_ssh_pubkey_blob(line) else {
        return Ok(false);
    };

    let mut reader: &[u8] = &blob;
    let Ok(wire_type) = <String as SshDecode>::decode(&mut reader) else {
        return Ok(false);
    };
    let line_base = key_type.strip_suffix("@openssh.com").unwrap_or(key_type);
    let wire_base = wire_type.strip_suffix("@openssh.com").unwrap_or(&wire_type);
    if wire_base != line_base {
        return Ok(false);
    }

    let mut fields: Vec<Vec<u8>> = Vec::new();
    while !reader.is_empty() {
        let Ok(f) = <Vec<u8> as SshDecode>::decode(&mut reader) else {
            return Ok(false);
        };
        fields.push(f);
    }
    if fields.is_empty() {
        return Ok(false);
    }

    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| Error::Parse(format!("SPKI DER: {e}")))?;
    let oid = spki.algorithm.oid;

    match classical {
        ClassicalAlg::Ecc { curve, .. } if curve == "Ed25519" => {
            if oid != OID_ED25519 {
                return Ok(false);
            }
            let Some(pk32) = spki.subject_public_key.as_bytes() else {
                return Ok(false);
            };
            if pk32.len() != 32 {
                return Ok(false);
            }
            Ok(matches_last_or_suffix(fields.last(), pk32))
        }
        ClassicalAlg::Ecc { curve, .. }
            if matches!(curve.as_str(), "P-256" | "P-384" | "P-521") =>
        {
            let Ok(Some(curve_oid)) = ec_curve_oid_from_spki(&spki) else {
                return Ok(false);
            };
            match curve.as_str() {
                "P-256" => {
                    if curve_oid != OID_P256 {
                        return Ok(false);
                    }
                    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
                    let Ok(pk) = p256_public_key_from_spki(&spki) else {
                        return Ok(false);
                    };
                    let q = pk.to_encoded_point(false);
                    Ok(matches_last_or_suffix(fields.last(), q.as_bytes()))
                }
                "P-384" => {
                    if curve_oid != OID_P384 {
                        return Ok(false);
                    }
                    use p384::elliptic_curve::sec1::ToEncodedPoint as _;
                    let Ok(pk) = p384_public_key_from_spki(&spki) else {
                        return Ok(false);
                    };
                    let q = pk.to_encoded_point(false);
                    Ok(matches_last_or_suffix(fields.last(), q.as_bytes()))
                }
                "P-521" => {
                    if curve_oid != OID_P521 {
                        return Ok(false);
                    }
                    use p521::elliptic_curve::sec1::ToEncodedPoint as _;
                    let Ok(pk) = p521_public_key_from_spki(&spki) else {
                        return Ok(false);
                    };
                    let q = pk.to_encoded_point(false);
                    Ok(matches_last_or_suffix(fields.last(), q.as_bytes()))
                }
                _ => Ok(false),
            }
        }
        ClassicalAlg::Rsa { bits } => {
            if oid != OID_RSA_ENCRYPTION && oid != OID_RSASSA_PSS {
                return Ok(false);
            }
            if fields.len() < 2 {
                return Ok(false);
            }
            let Ok(pk) = rsa_public_key_from_spki(spki_der, &spki) else {
                return Ok(false);
            };
            let spki_bits = modulus_bits_be(&pk.n().to_bytes_be())?;
            if spki_bits != bits {
                return Ok(false);
            }
            let expected_e = canonical_ssh_mpint_body(&pk.e().to_bytes_be());
            let expected_n = canonical_ssh_mpint_body(&pk.n().to_bytes_be());
            let e_field = &fields[fields.len() - 2];
            let n_field = &fields[fields.len() - 1];
            Ok(e_field == &expected_e && n_field == &expected_n)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RequiredPubkey;
    use bech32::{ByteIterExt, Fe32IterExt, Hrp};
    use p256::pkcs8::EncodePublicKey as _;
    use sha2::Digest;
    use ssh_encoding::Encode as SshEncode;
    use time::Month;

    fn today() -> time::Date {
        time::Date::from_calendar_date(2026, Month::December, 4).unwrap()
    }

    fn make_ssh_rsa_line(bits: usize, prefix_options: &str) -> String {
        // Construct a synthetic wire-format ssh-rsa blob with an exact `bits`-bit modulus
        // (highest bit set in byte 0, no extra sign padding needed check with MSB=1).
        let byte_len = bits.div_ceil(8);
        let top_bit_in_byte = (bits - 1) % 8;
        let mut n = vec![0u8; byte_len];
        n[0] = 1u8 << top_bit_in_byte;
        n[byte_len - 1] |= 1; // odd

        let mut blob = Vec::new();
        write_ssh_string(&mut blob, b"ssh-rsa");
        write_ssh_mpint(&mut blob, &[0x01, 0x00, 0x01]);
        write_ssh_mpint(&mut blob, &n);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
        if prefix_options.is_empty() {
            format!("ssh-rsa {b64} test@host")
        } else {
            format!("{prefix_options} ssh-rsa {b64} test@host")
        }
    }

    fn make_age_recipient(hrp_str: &str, payload_len: usize) -> String {
        let hrp = Hrp::parse(hrp_str).unwrap();
        let data = vec![0x42u8; payload_len];
        data.into_iter()
            .bytes_to_fes()
            .with_checksum::<Bech32Unlimited>(&hrp)
            .chars()
            .collect()
    }

    fn sha256_fp(blob: &[u8]) -> String {
        let h = sha2::Sha256::digest(blob);
        format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(h)
        )
    }

    #[test]
    fn default_policy_accepts_strong_classical_and_hybrid_keys() {
        let policy = KeyPolicy::default();
        let d = today();

        let accepted_inputs = [
            make_ssh_rsa_line(4096, ""),
            make_ssh_rsa_line(
                4096,
                r#"no-port-forwarding,command="echo ssh-ed25519 \"quoted\"" "#.trim_end(),
            ),
            "ecdsa-sha2-nistp384 AAAAtest".to_string(),
            "ecdsa-sha2-nistp521 AAAAtest".to_string(),
            "ssh-mldsa44-ed25519 AAAAtest".to_string(),
            "ssh-mldsa87-rsa4096 AAAAtest".to_string(),
            make_age_recipient("age1pq", 1216), // >1900 chars, tests Bech32Unlimited
            make_age_recipient("age1tagpq", 1249),
        ];

        for input in accepted_inputs {
            let info = classify_key_str(&input).unwrap_or_else(|e| panic!("{input}: {e}"));
            let outcome = policy.evaluate(info, d);
            assert!(
                matches!(outcome, KeyPolicyOutcome::Ok(_)),
                "expected Ok for {input}, got {outcome:?}"
            );
        }
    }

    #[test]
    fn default_policy_rejects_weak_classical_and_pure_pqc_and_weak_hybrid() {
        let policy = KeyPolicy::default();
        let d = today();

        let rejected_inputs = [
            make_ssh_rsa_line(2048, ""),
            make_ssh_rsa_line(3072, ""),
            "ecdsa-sha2-nistp256 AAAAtest".to_string(),
            "sk-ecdsa-sha2-nistp256@openssh.com AAAAtest".to_string(),
            "ssh-ed25519 AAAAtest".to_string(),
            "sk-ssh-ed25519@openssh.com AAAAtest".to_string(),
            make_age_recipient("age", 32),
            make_age_recipient("age1yubikey", 37),
            make_age_recipient("age1tag", 33),
            make_age_recipient("age1tpm", 40),
            "ssh-mldsa65-rsa3072 AAAAtest".to_string(), // hybrid RSA min is 4096
            "ssh-mldsa65 AAAAtest".to_string(),         // pure PQ disallowed by default
            "ssh-slhdsa-sha2-128s AAAAtest".to_string(),
        ];

        for input in rejected_inputs {
            let info = classify_key_str(&input).unwrap_or_else(|e| panic!("{input}: {e}"));
            let outcome = policy.evaluate(info, d);
            assert!(
                matches!(outcome, KeyPolicyOutcome::Fail { .. }),
                "expected Fail for {input}, got {outcome:?}"
            );
        }
    }

    #[test]
    fn permissive_policy_accepts_p256_ed25519_rsa2048_and_pure_pqc() {
        let policy = KeyPolicy::permissive();
        let d = today();
        for input in [
            make_ssh_rsa_line(2048, ""),
            "ecdsa-sha2-nistp256 AAAAtest".to_string(),
            "ssh-ed25519 AAAAtest".to_string(),
            make_age_recipient("age", 32),
            "ssh-mldsa65 AAAAtest".to_string(),
        ] {
            let info = classify_key_str(&input).unwrap();
            assert!(matches!(policy.evaluate(info, d), KeyPolicyOutcome::Ok(_)));
        }
    }

    #[test]
    fn enforce_after_warns_before_or_on_date_and_fails_after() {
        let cutoff = time::Date::from_calendar_date(2027, Month::January, 1).unwrap();
        let policy = KeyPolicy {
            enforce_after: Some(cutoff),
            ..KeyPolicy::default()
        };

        let before = time::Date::from_calendar_date(2026, Month::December, 4).unwrap();
        let on_date = cutoff;
        let after = time::Date::from_calendar_date(2027, Month::January, 2).unwrap();

        let info = classify_ssh_pubkey("ssh-ed25519 AAAAtest").unwrap();
        assert!(matches!(
            policy.evaluate(info.clone(), before),
            KeyPolicyOutcome::Warn {
                enforce_after,
                ..
            } if enforce_after == cutoff
        ));
        assert!(matches!(
            policy.evaluate(info.clone(), on_date),
            KeyPolicyOutcome::Warn {
                enforce_after,
                ..
            } if enforce_after == cutoff
        ));
        assert!(matches!(
            policy.evaluate(info, after),
            KeyPolicyOutcome::Fail { .. }
        ));
    }

    #[test]
    fn key_policy_serde_round_trip_with_enforce_after() {
        let cutoff = time::Date::from_calendar_date(2027, Month::June, 15).unwrap();
        let policy = KeyPolicy {
            enforce_after: Some(cutoff),
            ..KeyPolicy::default()
        };
        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains("\"2027-06-15\""));
        let decoded: KeyPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, policy);

        let minimal: KeyPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal, KeyPolicy::default());
    }

    #[test]
    fn classify_ssh_rejects_unknown_and_unterminated_quotes() {
        assert!(matches!(
            classify_ssh_pubkey("ssh-dss AAAAtest"),
            Err(Error::PolicyViolation { .. })
        ));
        assert!(matches!(
            classify_ssh_pubkey(r#"command="unterminated ssh-ed25519 AAAAtest"#),
            Err(Error::Parse(_))
        ));
    }

    #[test]
    fn classify_spki_handles_rsa_ec_ed25519_and_ml_dsa() {
        let mut rng = rand::thread_rng();
        let rsa_sk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_spki = rsa_sk.to_public_key().to_public_key_der().unwrap();
        let rsa_info = classify_spki(rsa_spki.as_bytes()).unwrap();
        assert_eq!(
            rsa_info.class,
            KeyClass::Classical(ClassicalAlg::Rsa { bits: 2048 })
        );

        let p256_sk = p256::ecdsa::SigningKey::random(&mut rng);
        let p256_spki = p256_sk.verifying_key().to_public_key_der().unwrap();
        let p256_info = classify_spki(p256_spki.as_bytes()).unwrap();
        assert_eq!(
            p256_info.class,
            KeyClass::Classical(ClassicalAlg::Ecc {
                bits: 256,
                curve: "P-256".into()
            })
        );

        let p384_sk = p384::ecdsa::SigningKey::random(&mut rng);
        let p384_spki = p384_sk.verifying_key().to_public_key_der().unwrap();
        let p384_info = classify_spki(p384_spki.as_bytes()).unwrap();
        assert_eq!(
            p384_info.class,
            KeyClass::Classical(ClassicalAlg::Ecc {
                bits: 384,
                curve: "P-384".into()
            })
        );

        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let ed_spki = ed_sk.verifying_key().to_public_key_der().unwrap();
        let ed_info = classify_spki(ed_spki.as_bytes()).unwrap();
        assert_eq!(
            ed_info.class,
            KeyClass::Classical(ClassicalAlg::Ecc {
                bits: 256,
                curve: "Ed25519".into()
            })
        );

        // Synthetic SPKI with ML-DSA-65 OID
        let mldsa_spki = spki::SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: OID_ML_DSA_65,
                parameters: None,
            },
            subject_public_key: der::asn1::BitString::from_bytes(&[1, 2, 3, 4]).unwrap(),
        };
        let mldsa_der = der::Encode::to_der(&mldsa_spki).unwrap();
        let mldsa_info = classify_spki(&mldsa_der).unwrap();
        assert_eq!(
            mldsa_info.class,
            KeyClass::PurePqc {
                alg: "ML-DSA-65".into()
            }
        );
    }

    #[test]
    fn required_pubkey_matches_spki_for_rsa_p256_p384_ed25519_and_sk() {
        let mut rng = rand::thread_rng();

        // 1. RSA-2048
        let rsa_sk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_spki = rsa_sk.to_public_key().to_public_key_der().unwrap();
        let rsa_ssh_pk = ssh_key::PublicKey::new(
            ssh_key::public::KeyData::Rsa(
                ssh_key::public::RsaPublicKey::try_from(rsa_sk.to_public_key()).unwrap(),
            ),
            "rsa@host",
        );
        let rsa_line = rsa_ssh_pk.to_openssh().unwrap();
        let rsa_fp = rsa_ssh_pk.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        assert!(RequiredPubkey::SshLine(rsa_line.clone()).matches(rsa_spki.as_bytes(), None));
        assert!(
            RequiredPubkey::SshFingerprintSha256(rsa_fp.clone()).matches(rsa_spki.as_bytes(), None)
        );
        assert!(RequiredPubkey::SshFingerprintSha256(
            rsa_fp.strip_prefix("SHA256:").unwrap().to_string()
        )
        .matches(rsa_spki.as_bytes(), None));

        // 2. P-256 (standard ecdsa-sha2-nistp256 AND sk-ecdsa-sha2-nistp256@openssh.com)
        let p256_sk = p256::ecdsa::SigningKey::random(&mut rng);
        let p256_vk = p256_sk.verifying_key();
        let p256_spki = p256_vk.to_public_key_der().unwrap();
        let p256_sec1 = p256_vk.to_encoded_point(false);
        let p256_ssh_pk = ssh_key::PublicKey::new(
            ssh_key::public::KeyData::Ecdsa(
                ssh_key::public::EcdsaPublicKey::from_sec1_bytes(p256_sec1.as_bytes()).unwrap(),
            ),
            "p256@host",
        );
        let p256_line = p256_ssh_pk.to_openssh().unwrap();
        let p256_fp = p256_ssh_pk
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string();
        assert!(RequiredPubkey::SshLine(p256_line).matches(p256_spki.as_bytes(), None));
        assert!(RequiredPubkey::SshFingerprintSha256(p256_fp).matches(p256_spki.as_bytes(), None));

        // SK P-256 wire blob & authorized_keys line with quoted options
        let sk_p256_blob = build_ssh_ecdsa_blob(
            b"sk-ecdsa-sha2-nistp256@openssh.com",
            b"nistp256",
            p256_sec1.as_bytes(),
            Some(b"ssh:"),
        );
        let sk_p256_b64 = base64::engine::general_purpose::STANDARD.encode(&sk_p256_blob);
        let sk_p256_line = format!(
            r#"no-touch-required,command="echo ssh-rsa fake" sk-ecdsa-sha2-nistp256@openssh.com {sk_p256_b64} sk@host"#
        );
        let sk_p256_fp = sha256_fp(&sk_p256_blob);
        assert!(RequiredPubkey::SshLine(sk_p256_line).matches(p256_spki.as_bytes(), None));
        assert!(
            RequiredPubkey::SshFingerprintSha256(sk_p256_fp).matches(p256_spki.as_bytes(), None)
        );

        // 3. P-384
        let p384_sk = p384::ecdsa::SigningKey::random(&mut rng);
        let p384_vk = p384_sk.verifying_key();
        let p384_spki = p384_vk.to_public_key_der().unwrap();
        let p384_sec1 = p384_vk.to_encoded_point(false);
        let p384_ssh_pk = ssh_key::PublicKey::new(
            ssh_key::public::KeyData::Ecdsa(
                ssh_key::public::EcdsaPublicKey::from_sec1_bytes(p384_sec1.as_bytes()).unwrap(),
            ),
            "p384@host",
        );
        let p384_line = p384_ssh_pk.to_openssh().unwrap();
        let p384_fp = p384_ssh_pk
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string();
        assert!(RequiredPubkey::SshLine(p384_line).matches(p384_spki.as_bytes(), None));
        assert!(RequiredPubkey::SshFingerprintSha256(p384_fp).matches(p384_spki.as_bytes(), None));

        // 4. Ed25519 (standard + sk-ssh-ed25519@openssh.com)
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let ed_vk = ed_sk.verifying_key();
        let ed_spki = ed_vk.to_public_key_der().unwrap();
        let ed_ssh_pk = ssh_key::PublicKey::new(
            ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(ed_vk.to_bytes())),
            "ed@host",
        );
        let ed_line = ed_ssh_pk.to_openssh().unwrap();
        let ed_fp = ed_ssh_pk.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        assert!(RequiredPubkey::SshLine(ed_line).matches(ed_spki.as_bytes(), None));
        assert!(RequiredPubkey::SshFingerprintSha256(ed_fp).matches(ed_spki.as_bytes(), None));

        let mut sk_ed_blob = Vec::new();
        "sk-ssh-ed25519@openssh.com"
            .encode(&mut sk_ed_blob)
            .unwrap();
        ed_vk.to_bytes().as_slice().encode(&mut sk_ed_blob).unwrap();
        "ssh:".encode(&mut sk_ed_blob).unwrap();
        let sk_ed_fp = sha256_fp(&sk_ed_blob);
        assert!(RequiredPubkey::SshFingerprintSha256(sk_ed_fp).matches(ed_spki.as_bytes(), None));

        // Cross-key mismatch must fail
        assert!(!RequiredPubkey::SshFingerprintSha256(rsa_fp).matches(ed_spki.as_bytes(), None));
    }

    #[test]
    fn age_tag_and_tagpq_classify_as_p256() {
        let tag_info = classify_age_recipient(&make_age_recipient("age1tag", 33)).unwrap();
        assert_eq!(
            tag_info.class,
            KeyClass::Classical(ClassicalAlg::Ecc {
                bits: 256,
                curve: "P-256".into(),
            })
        );

        let tagpq_info = classify_age_recipient(&make_age_recipient("age1tagpq", 1249)).unwrap();
        assert_eq!(
            tagpq_info.class,
            KeyClass::Hybrid {
                pq: "ML-KEM-768".into(),
                classical: ClassicalAlg::Ecc {
                    bits: 256,
                    curve: "P-256".into(),
                },
            }
        );
    }

    #[test]
    fn hybrid_ssh_classical_matches_spki_all_variants() {
        let mut rng = rand::thread_rng();
        let fake_pq = vec![0xAAu8; 64];

        // 1. Ed25519: separate field AND concatenated pq_pk || ed25519_32
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let ed_vk = ed_sk.verifying_key();
        let ed_spki = ed_vk.to_public_key_der().unwrap();
        let ed_bytes = ed_vk.to_bytes();

        let mut blob_sep = Vec::new();
        write_ssh_string(&mut blob_sep, b"ssh-mldsa44-ed25519");
        write_ssh_string(&mut blob_sep, &fake_pq);
        write_ssh_string(&mut blob_sep, &ed_bytes);
        let line_sep = format!(
            "ssh-mldsa44-ed25519 {} ed-sep",
            base64::engine::general_purpose::STANDARD.encode(&blob_sep)
        );
        assert!(hybrid_ssh_classical_matches_spki(&line_sep, ed_spki.as_bytes()).unwrap());

        let mut concat_ed = fake_pq.clone();
        concat_ed.extend_from_slice(&ed_bytes);
        let mut blob_concat = Vec::new();
        write_ssh_string(&mut blob_concat, b"ssh-mldsa44-ed25519");
        write_ssh_string(&mut blob_concat, &concat_ed);
        let line_concat = format!(
            "ssh-mldsa44-ed25519 {} ed-concat",
            base64::engine::general_purpose::STANDARD.encode(&blob_concat)
        );
        assert!(hybrid_ssh_classical_matches_spki(&line_concat, ed_spki.as_bytes()).unwrap());

        // Smuggled classical wire_type must be rejected
        let mut smuggled = Vec::new();
        write_ssh_string(&mut smuggled, b"ssh-ed25519");
        write_ssh_string(&mut smuggled, &ed_bytes);
        let smuggled_line = format!(
            "ssh-mldsa44-ed25519 {} smuggled",
            base64::engine::general_purpose::STANDARD.encode(&smuggled)
        );
        assert!(!hybrid_ssh_classical_matches_spki(&smuggled_line, ed_spki.as_bytes()).unwrap());

        // 2. P-256: separate AND concatenated
        let p256_sk = p256::ecdsa::SigningKey::random(&mut rng);
        let p256_vk = p256_sk.verifying_key();
        let p256_spki = p256_vk.to_public_key_der().unwrap();
        let p256_q = p256_vk.to_encoded_point(false);

        let mut blob_p256 = Vec::new();
        write_ssh_string(&mut blob_p256, b"ssh-mldsa65-nistp256");
        write_ssh_string(&mut blob_p256, &fake_pq);
        write_ssh_string(&mut blob_p256, p256_q.as_bytes());
        let line_p256 = format!(
            "ssh-mldsa65-nistp256 {} p256",
            base64::engine::general_purpose::STANDARD.encode(&blob_p256)
        );
        assert!(hybrid_ssh_classical_matches_spki(&line_p256, p256_spki.as_bytes()).unwrap());
        assert!(!hybrid_ssh_classical_matches_spki(&line_p256, ed_spki.as_bytes()).unwrap());

        let mut concat_p256 = fake_pq.clone();
        concat_p256.extend_from_slice(p256_q.as_bytes());
        let mut blob_p256_concat = Vec::new();
        write_ssh_string(&mut blob_p256_concat, b"ssh-mldsa65-nistp256");
        write_ssh_string(&mut blob_p256_concat, &concat_p256);
        let line_p256_concat = format!(
            "ssh-mldsa65-nistp256 {} p256-concat",
            base64::engine::general_purpose::STANDARD.encode(&blob_p256_concat)
        );
        assert!(
            hybrid_ssh_classical_matches_spki(&line_p256_concat, p256_spki.as_bytes()).unwrap()
        );

        // 3. P-384
        let p384_sk = p384::ecdsa::SigningKey::random(&mut rng);
        let p384_vk = p384_sk.verifying_key();
        let p384_spki = p384_vk.to_public_key_der().unwrap();
        let p384_q = p384_vk.to_encoded_point(false);
        let mut blob_p384 = Vec::new();
        write_ssh_string(&mut blob_p384, b"ssh-mldsa65-nistp384");
        write_ssh_string(&mut blob_p384, &fake_pq);
        write_ssh_string(&mut blob_p384, p384_q.as_bytes());
        let line_p384 = format!(
            "ssh-mldsa65-nistp384 {} p384",
            base64::engine::general_purpose::STANDARD.encode(&blob_p384)
        );
        assert!(hybrid_ssh_classical_matches_spki(&line_p384, p384_spki.as_bytes()).unwrap());
        assert!(!hybrid_ssh_classical_matches_spki(&line_p384, p256_spki.as_bytes()).unwrap());

        // 3b. draft-ietf-sshm-composite-sigs `ssh-mldsa87-p384` exact wire format:
        // string "ssh-mldsa87-p384" || string (byte[2592] mldsa_pk || string Q)
        let mut composite_p384 = vec![0x42u8; 2592];
        write_ssh_string(&mut composite_p384, p384_q.as_bytes());
        let mut blob_mldsa87_p384 = Vec::new();
        write_ssh_string(&mut blob_mldsa87_p384, b"ssh-mldsa87-p384");
        write_ssh_string(&mut blob_mldsa87_p384, &composite_p384);
        let line_mldsa87_p384 = format!(
            "ssh-mldsa87-p384 {} composite-p384",
            base64::engine::general_purpose::STANDARD.encode(&blob_mldsa87_p384)
        );
        assert!(
            hybrid_ssh_classical_matches_spki(&line_mldsa87_p384, p384_spki.as_bytes()).unwrap()
        );
        assert!(
            !hybrid_ssh_classical_matches_spki(&line_mldsa87_p384, p256_spki.as_bytes()).unwrap()
        );
        let other_p384_spki = p384::ecdsa::SigningKey::random(&mut rng)
            .verifying_key()
            .to_public_key_der()
            .unwrap();
        assert!(
            !hybrid_ssh_classical_matches_spki(&line_mldsa87_p384, other_p384_spki.as_bytes())
                .unwrap()
        );

        // 3c. Fafnir CNSA 2.0 file and VPN recipients (`fafnir-file-mlkem1024-p384`,
        // `fafnir-vpn-mlkem1024-p384`, `fafnir-vpn-mlkem768-p256`):
        // string "<type>" || string (byte[ek_len] mlkem_ek || string Q)
        let today_faf = time::Date::from_calendar_date(2026, time::Month::December, 5).unwrap();
        for faf_type in ["fafnir-file-mlkem1024-p384", "fafnir-vpn-mlkem1024-p384"] {
            let mut inner = vec![0x55u8; 1568];
            write_ssh_string(&mut inner, p384_q.as_bytes());
            let mut wb = Vec::new();
            write_ssh_string(&mut wb, faf_type.as_bytes());
            write_ssh_string(&mut wb, &inner);
            let line = format!(
                "{faf_type} {} fafnir-tpm@test",
                base64::engine::general_purpose::STANDARD.encode(&wb)
            );
            let info = classify_ssh_pubkey(&line).unwrap();
            assert_eq!(
                info.class,
                KeyClass::Hybrid {
                    pq: "ML-KEM-1024".to_string(),
                    classical: ClassicalAlg::Ecc {
                        bits: 384,
                        curve: "P-384".to_string(),
                    },
                }
            );
            assert_eq!(pqc_category(faf_type), Some(5));
            assert!(matches!(
                PolicyProfile::Cnsa20.key_policy().evaluate(info, today_faf),
                KeyPolicyOutcome::Ok(_)
            ));
            assert!(hybrid_ssh_classical_matches_spki(&line, p384_spki.as_bytes()).unwrap());
            assert!(!hybrid_ssh_classical_matches_spki(&line, p256_spki.as_bytes()).unwrap());
            assert!(!hybrid_ssh_classical_matches_spki(&line, other_p384_spki.as_bytes()).unwrap());
        }

        // Fafnir SuiteId 0x01 VPN key (`fafnir-vpn-mlkem768-p256`): binds P-256 SPKI,
        // rejected by CNSA 2.0 (requires Category 5 + P-384), accepted by PqHybridOnly.
        let mut inner_vpn01 = vec![0x66u8; 1184];
        write_ssh_string(&mut inner_vpn01, p256_q.as_bytes());
        let mut wb_vpn01 = Vec::new();
        write_ssh_string(&mut wb_vpn01, b"fafnir-vpn-mlkem768-p256");
        write_ssh_string(&mut wb_vpn01, &inner_vpn01);
        let line_vpn01 = format!(
            "fafnir-vpn-mlkem768-p256 {} fafnir-vpn@test",
            base64::engine::general_purpose::STANDARD.encode(&wb_vpn01)
        );
        let info_vpn01 = classify_ssh_pubkey(&line_vpn01).unwrap();
        assert_eq!(pqc_category("fafnir-vpn-mlkem768-p256"), Some(3));
        assert!(matches!(
            PolicyProfile::PqHybridOnly
                .key_policy()
                .evaluate(info_vpn01.clone(), today_faf),
            KeyPolicyOutcome::Ok(_)
        ));
        assert!(matches!(
            PolicyProfile::Cnsa20
                .key_policy()
                .evaluate(info_vpn01, today_faf),
            KeyPolicyOutcome::Fail { .. }
        ));
        assert!(hybrid_ssh_classical_matches_spki(&line_vpn01, p256_spki.as_bytes()).unwrap());
        assert!(!hybrid_ssh_classical_matches_spki(&line_vpn01, p384_spki.as_bytes()).unwrap());

        // Short curve names classify and evaluate cleanly across all profiles.
        let info_87_p384 = classify_ssh_pubkey(&line_mldsa87_p384).unwrap();
        assert_eq!(
            info_87_p384.class,
            KeyClass::Hybrid {
                pq: "ML-DSA-87".to_string(),
                classical: ClassicalAlg::Ecc {
                    bits: 384,
                    curve: "P-384".to_string(),
                },
            }
        );
        assert_eq!(pqc_category("ssh-mldsa87-p384"), Some(5));
        let today = time::Date::from_calendar_date(2026, time::Month::December, 5).unwrap();
        for profile in [
            PolicyProfile::Default,
            PolicyProfile::PqHybridOnly,
            PolicyProfile::Cnsa20,
            PolicyProfile::Fips1403,
            PolicyProfile::BsiTr02102,
        ] {
            assert!(
                matches!(
                    profile.key_policy().evaluate(info_87_p384.clone(), today),
                    KeyPolicyOutcome::Ok(_)
                ),
                "ssh-mldsa87-p384 should satisfy profile {profile:?}"
            );
        }
        assert_eq!(
            classify_ssh_pubkey("ssh-mldsa65-p256 AAAAtest")
                .unwrap()
                .class,
            KeyClass::Hybrid {
                pq: "ML-DSA-65".to_string(),
                classical: ClassicalAlg::Ecc {
                    bits: 256,
                    curve: "P-256".to_string(),
                },
            }
        );
        assert_eq!(
            classify_ssh_pubkey("ssh-mldsa87-p521 AAAAtest")
                .unwrap()
                .class,
            KeyClass::Hybrid {
                pq: "ML-DSA-87".to_string(),
                classical: ClassicalAlg::Ecc {
                    bits: 521,
                    curve: "P-521".to_string(),
                },
            }
        );

        // 4. RSA-2048 (matching and mismatched bits/modulus)
        let rsa_sk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_pk = rsa_sk.to_public_key();
        let rsa_spki = rsa_pk.to_public_key_der().unwrap();
        let mut blob_rsa = Vec::new();
        write_ssh_string(&mut blob_rsa, b"ssh-mldsa87-rsa2048");
        write_ssh_string(&mut blob_rsa, &fake_pq);
        write_ssh_mpint(&mut blob_rsa, &rsa_pk.e().to_bytes_be());
        write_ssh_mpint(&mut blob_rsa, &rsa_pk.n().to_bytes_be());
        let line_rsa = format!(
            "ssh-mldsa87-rsa2048 {} rsa",
            base64::engine::general_purpose::STANDARD.encode(&blob_rsa)
        );
        assert!(hybrid_ssh_classical_matches_spki(&line_rsa, rsa_spki.as_bytes()).unwrap());

        let mut blob_rsa_wrong_bits = Vec::new();
        write_ssh_string(&mut blob_rsa_wrong_bits, b"ssh-mldsa87-rsa4096");
        write_ssh_string(&mut blob_rsa_wrong_bits, &fake_pq);
        write_ssh_mpint(&mut blob_rsa_wrong_bits, &rsa_pk.e().to_bytes_be());
        write_ssh_mpint(&mut blob_rsa_wrong_bits, &rsa_pk.n().to_bytes_be());
        let line_rsa_wrong_bits = format!(
            "ssh-mldsa87-rsa4096 {} rsa-wrong-bits",
            base64::engine::general_purpose::STANDARD.encode(&blob_rsa_wrong_bits)
        );
        assert!(
            !hybrid_ssh_classical_matches_spki(&line_rsa_wrong_bits, rsa_spki.as_bytes()).unwrap()
        );

        // Non-hybrid SSH line returns Ok(false)
        assert!(!hybrid_ssh_classical_matches_spki(
            "ecdsa-sha2-nistp256 AAAAtest",
            p256_spki.as_bytes()
        )
        .unwrap());
    }

    fn make_ec_spki_for_oid(curve_oid: ObjectIdentifier) -> Vec<u8> {
        let spki = spki::SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: OID_EC_PUBLIC_KEY,
                parameters: Some(der::Any::encode_from(&curve_oid).unwrap()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(&[0x04, 1, 2, 3]).unwrap(),
        };
        der::Encode::to_der(&spki).unwrap()
    }

    #[test]
    fn pqc_category_maps_all_known_algorithms_and_rejects_unknown() {
        assert_eq!(pqc_category("ML-DSA-44"), Some(2));
        assert_eq!(pqc_category("ssh-mldsa44"), Some(2));
        assert_eq!(pqc_category("ssh-mldsa44@openssh.com"), Some(2));
        assert_eq!(pqc_category("ssh-mldsa44-ed25519"), Some(2));
        assert_eq!(pqc_category("ML-DSA-65"), Some(3));
        assert_eq!(pqc_category("ssh-mldsa65"), Some(3));
        assert_eq!(pqc_category("ssh-mldsa65-nistp256"), Some(3));
        assert_eq!(pqc_category("ML-DSA-87"), Some(5));
        assert_eq!(pqc_category("ssh-mldsa87"), Some(5));
        assert_eq!(pqc_category("ssh-mldsa87-nistp384"), Some(5));
        assert_eq!(pqc_category("ML-KEM-512"), Some(1));
        assert_eq!(pqc_category("ML-KEM-768"), Some(3));
        assert_eq!(pqc_category("ML-KEM-1024"), Some(5));
        assert_eq!(pqc_category("slhdsa-128s"), Some(1));
        assert_eq!(pqc_category("ssh-slhdsa-sha2-128s"), Some(1));
        assert_eq!(pqc_category("slhdsa-192f"), Some(3));
        assert_eq!(pqc_category("ssh-slhdsa-shake-192f"), Some(3));
        assert_eq!(pqc_category("slhdsa-256s"), Some(5));
        assert_eq!(pqc_category("ssh-slhdsa-sha2-256s"), Some(5));
        assert_eq!(pqc_category("unknown-pq-alg"), None);
    }

    #[test]
    fn policy_profile_parse_and_serde_round_trip() {
        let cases = [
            (PolicyProfile::Default, "default"),
            (PolicyProfile::PqHybridOnly, "pq-hybrid-only"),
            (PolicyProfile::Cnsa20, "cnsa-2.0"),
            (PolicyProfile::Fips1403, "fips-140-3"),
            (PolicyProfile::BsiTr02102, "bsi-tr-02102"),
        ];
        for (variant, name) in cases {
            assert_eq!(variant.as_str(), name);
            assert_eq!(PolicyProfile::parse(name).unwrap(), variant);
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let parsed: PolicyProfile = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, variant);
        }
        assert!(PolicyProfile::parse("nonexistent").is_err());
    }

    #[test]
    fn profile_cnsa_2_0_enforces_cat5_and_nist_p384_p521_or_rsa4096() {
        let d = today();
        let policy = PolicyProfile::Cnsa20.into_policy();
        assert!(!policy.require_fips);
        assert!(policy.require_generated_on_card);
        assert!(!policy.allow_imported);
        let kp = &policy.key_policy;

        for ok_input in [
            "ssh-mldsa87 AAAAtest".to_string(),
            "ssh-mldsa87-nistp384 AAAAtest".to_string(),
            "ssh-mldsa87-rsa4096 AAAAtest".to_string(),
            "ecdsa-sha2-nistp384 AAAAtest".to_string(),
            make_ssh_rsa_line(4096, ""),
        ] {
            let info = classify_key_str(&ok_input).unwrap();
            let out = kp.evaluate(info, d);
            assert!(
                matches!(out, KeyPolicyOutcome::Ok(_)),
                "cnsa-2.0 should accept {ok_input}, got {out:?}"
            );
        }

        for fail_input in [
            "ssh-mldsa44-ed25519 AAAAtest".to_string(),
            "ssh-mldsa65-nistp256 AAAAtest".to_string(),
            "ssh-mldsa65-nistp384 AAAAtest".to_string(),
            "ssh-mldsa65 AAAAtest".to_string(),
            make_age_recipient("age1pq", 1216),
            make_age_recipient("age1tagpq", 1249),
            "ssh-ed25519 AAAAtest".to_string(),
            "ecdsa-sha2-nistp256 AAAAtest".to_string(),
        ] {
            let info = classify_key_str(&fail_input).unwrap();
            let out = kp.evaluate(info, d);
            assert!(
                matches!(out, KeyPolicyOutcome::Fail { .. }),
                "cnsa-2.0 should reject {fail_input}, got {out:?}"
            );
        }

        // Brainpool SPKI must be rejected by cnsa-2.0 curve allowlist.
        let bp384 = classify_spki(&make_ec_spki_for_oid(OID_BRAINPOOL_P384R1)).unwrap();
        assert!(matches!(
            kp.evaluate(bp384, d),
            KeyPolicyOutcome::Fail { .. }
        ));
    }

    #[test]
    fn profile_fips_140_3_enforces_fips_flag_and_fips186_5_curves() {
        let d = today();
        let policy = PolicyProfile::Fips1403.into_policy();
        assert!(policy.require_fips);
        let kp = &policy.key_policy;

        for ok_input in [
            "ecdsa-sha2-nistp256 AAAAtest".to_string(),
            "ecdsa-sha2-nistp384 AAAAtest".to_string(),
            "ssh-ed25519 AAAAtest".to_string(),
            make_ssh_rsa_line(3072, ""),
            make_ssh_rsa_line(4096, ""),
            make_age_recipient("age1tagpq", 1249),
            "ssh-mldsa44-ed25519 AAAAtest".to_string(),
        ] {
            let info = classify_key_str(&ok_input).unwrap();
            let out = kp.evaluate(info, d);
            assert!(
                matches!(out, KeyPolicyOutcome::Ok(_)),
                "fips-140-3 should accept {ok_input}, got {out:?}"
            );
        }

        for fail_input in [
            make_age_recipient("age", 32),
            make_age_recipient("age1pq", 1216),
            make_ssh_rsa_line(2048, ""),
            "ssh-mldsa87 AAAAtest".to_string(),
        ] {
            let info = classify_key_str(&fail_input).unwrap();
            let out = kp.evaluate(info, d);
            assert!(
                matches!(out, KeyPolicyOutcome::Fail { .. }),
                "fips-140-3 should reject {fail_input}, got {out:?}"
            );
        }

        // Brainpool SPKI rejected by fips-140-3 curve allowlist.
        for oid in [OID_BRAINPOOL_P256R1, OID_BRAINPOOL_P384R1] {
            let bp = classify_spki(&make_ec_spki_for_oid(oid)).unwrap();
            match kp.evaluate(bp, d) {
                KeyPolicyOutcome::Fail { reason, .. } => {
                    assert!(reason.contains("not in allowed curves"), "{reason}");
                }
                other => panic!("expected Fail for Brainpool in fips-140-3, got {other:?}"),
            }
        }
    }

    #[test]
    fn profile_bsi_tr_02102_enforces_cat3_hybrid_and_bsi_curves() {
        let d = today();
        let policy = PolicyProfile::BsiTr02102.into_policy();
        assert!(!policy.require_fips);
        let kp = &policy.key_policy;

        for ok_input in [
            make_ssh_rsa_line(3072, ""),
            "ecdsa-sha2-nistp256 AAAAtest".to_string(),
            "ssh-mldsa65-nistp256 AAAAtest".to_string(),
            make_age_recipient("age1tagpq", 1249),
        ] {
            let info = classify_key_str(&ok_input).unwrap();
            let out = kp.evaluate(info, d);
            assert!(
                matches!(out, KeyPolicyOutcome::Ok(_)),
                "bsi-tr-02102 should accept {ok_input}, got {out:?}"
            );
        }

        // Brainpool P256r1 SPKI accepted by bsi-tr-02102.
        let bp256 = classify_spki(&make_ec_spki_for_oid(OID_BRAINPOOL_P256R1)).unwrap();
        assert!(matches!(kp.evaluate(bp256, d), KeyPolicyOutcome::Ok(_)));

        for fail_input in [
            "ssh-mldsa44-ed25519 AAAAtest".to_string(),
            "ssh-mldsa44-nistp256 AAAAtest".to_string(),
            "ssh-mldsa87 AAAAtest".to_string(),
            make_ssh_rsa_line(2048, ""),
        ] {
            let info = classify_key_str(&fail_input).unwrap();
            let out = kp.evaluate(info, d);
            assert!(
                matches!(out, KeyPolicyOutcome::Fail { .. }),
                "bsi-tr-02102 should reject {fail_input}, got {out:?}"
            );
        }
    }

    #[test]
    fn profile_pq_hybrid_only_rejects_classical_and_pure_pqc() {
        let d = today();
        let kp = PolicyProfile::PqHybridOnly.key_policy();

        for ok_input in [
            make_age_recipient("age1tagpq", 1249),
            make_age_recipient("age1pq", 1216),
            "ssh-mldsa44-ed25519 AAAAtest".to_string(),
        ] {
            let info = classify_key_str(&ok_input).unwrap();
            assert!(matches!(kp.evaluate(info, d), KeyPolicyOutcome::Ok(_)));
        }

        for fail_input in [
            make_ssh_rsa_line(4096, ""),
            "ecdsa-sha2-nistp384 AAAAtest".to_string(),
            "ssh-mldsa87 AAAAtest".to_string(),
        ] {
            let info = classify_key_str(&fail_input).unwrap();
            assert!(matches!(
                kp.evaluate(info, d),
                KeyPolicyOutcome::Fail { .. }
            ));
        }
    }

    #[test]
    fn unknown_pqc_algorithm_fails_when_min_pqc_category_set() {
        let d = today();
        let kp = KeyPolicy {
            pure_pqc: PurePqcPolicy { allow: true },
            min_pqc_category: Some(3),
            ..KeyPolicy::default()
        };
        let info = KeyInfo {
            class: KeyClass::PurePqc {
                alg: "mystery-pq-99".into(),
            },
            description: "mystery pure PQ".into(),
        };
        match kp.evaluate(info, d) {
            KeyPolicyOutcome::Fail { reason, .. } => {
                assert!(reason.contains("unknown NIST category"), "{reason}");
            }
            other => panic!("expected Fail for unknown PQ alg, got {other:?}"),
        }
    }

    #[test]
    fn direct_ec_curve_oid_spki_classifies_and_matches_hybrid_ssh() {
        use der::Encode as _;
        let mut rng = rand::thread_rng();
        let p384_sk = p384::ecdsa::SigningKey::random(&mut rng);
        let p384_q = p384_sk.verifying_key().to_encoded_point(false);

        let direct_spki = SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: OID_P384,
                parameters: None,
            },
            subject_public_key: der::asn1::BitString::from_bytes(p384_q.as_bytes()).unwrap(),
        };
        let direct_der = direct_spki.to_der().unwrap();

        let info = classify_spki(&direct_der).expect("direct OID_P384 SPKI must classify");
        assert_eq!(
            info.class,
            KeyClass::Classical(ClassicalAlg::Ecc {
                curve: "P-384".into(),
                bits: 384,
            })
        );
        assert_eq!(spki_to_ssh_wire_blobs(&direct_der).len(), 1);

        let mut composite = vec![0x42u8; 2592];
        write_ssh_string(&mut composite, p384_q.as_bytes());
        let mut blob = Vec::new();
        write_ssh_string(&mut blob, b"ssh-mldsa87-p384");
        write_ssh_string(&mut blob, &composite);
        let line = format!(
            "ssh-mldsa87-p384 {} direct-oid",
            base64::engine::general_purpose::STANDARD.encode(&blob)
        );
        assert!(hybrid_ssh_classical_matches_spki(&line, &direct_der).unwrap());
    }
}
