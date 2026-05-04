//! Op definitions (placeholder).
//!
//! NOTE: The real `Op` enum (with execute() bodies and per-op error
//! contracts) is owned by slice 1 (`stage-e/op-recipes`). This file is
//! a minimal stub so the harness slice (Stage E.5, this branch) can
//! compile its registry against a stable `OpKind` discriminant set
//! without conflicting with slice 1. When the two branches merge,
//! slice 1's `ops.rs` replaces this stub. Keep additions here additive
//! at the END of the enum so the explicit discriminants stay stable
//! and existing pinned recipe hashes (M2) do not silently churn.

use serde::{Deserialize, Serialize};

/// Static enumeration of every op kind. Used by recipe registration code
/// (`STRONG_TEMPLATE_PER_FAMILY`, hash computation) before slice 1 lands
/// the executable `Op` enum.
///
/// **Stability contract**: explicit `#[repr(u8)]` discriminants. NEVER
/// reorder, renumber, or remove a variant; adding new variants at the
/// end is fine. Discriminants feed directly into `compute_recipe_hash`
/// and into `STRONG_TEMPLATE_PER_FAMILY` selector matching, so renaming
/// without bumping the pinned hash table (M2) is a silent weakening.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum OpKind {
    X509Chain = 0,
    SignatureVerify = 1,
    SpkiCompare = 2,
    Equal = 3,
    OidExtensionExtract = 4,
    AaguidCompare = 5,
    AuthDataParse = 6,
    ClientDataHashRecompute = 7,
    TpmParseAttest = 8,
    TpmParsePublic = 9,
    TpmKeyName = 10,
    TpmActivateCredential = 11,
    TpmObjectAttribute = 12,
    AppleAttestParse = 13,
    Reserved = 255,
}

impl OpKind {
    /// Stable name used in canonical recipe encoding and as the
    /// `&'static str` form referenced by `OpKindSelector`. MUST match
    /// the `#[serde(rename_all = "snake_case")]` form.
    pub const fn as_static_str(self) -> &'static str {
        match self {
            OpKind::X509Chain => "x509_chain",
            OpKind::SignatureVerify => "signature_verify",
            OpKind::SpkiCompare => "spki_compare",
            OpKind::Equal => "equal",
            OpKind::OidExtensionExtract => "oid_extension_extract",
            OpKind::AaguidCompare => "aaguid_compare",
            OpKind::AuthDataParse => "auth_data_parse",
            OpKind::ClientDataHashRecompute => "client_data_hash_recompute",
            OpKind::TpmParseAttest => "tpm_parse_attest",
            OpKind::TpmParsePublic => "tpm_parse_public",
            OpKind::TpmKeyName => "tpm_key_name",
            OpKind::TpmActivateCredential => "tpm_activate_credential",
            OpKind::TpmObjectAttribute => "tpm_object_attribute",
            OpKind::AppleAttestParse => "apple_attest_parse",
            OpKind::Reserved => "reserved",
        }
    }
}

/// Empty op container. Slice 1 replaces this with the real executable
/// `Op` enum carrying parameters per kind plus an `execute()` method.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Op {}

impl Op {
    pub fn kind(&self) -> OpKind {
        // Uninhabited: the empty match is exhaustive.
        match *self {}
    }
}
