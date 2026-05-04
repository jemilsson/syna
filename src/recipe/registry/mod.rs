//! Recipe registry: catalogue of pinned op-sequences per (family, proof_kind).
//!
//! Stage E.5 lands ONLY the type definitions, lookup surface, and the
//! integrity helpers used by the mitigation harness in `tests/`. The
//! registry is INTENTIONALLY empty in this slice; slices 4-8 register
//! the actual per-family recipes and at the same time pin their hashes
//! in `integrity::EXPECTED_HASHES` (M2) and their op templates in
//! `integrity::STRONG_TEMPLATE_PER_FAMILY` (M3).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod integrity;
pub mod macros;

/// Strength of the `hardware_bound` verdict a recipe claims to produce
/// when all its asserts pass. Mirrors `BindingStrength` in the plan's
/// "primary verdict" section. Discriminants are explicit because they
/// feed `compute_recipe_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum BindingStrength {
    Strong = 0,
    Structural = 1,
    Unproven = 2,
}

/// Routing label for the kind of proof a recipe handles within a family.
/// Pre-enumerated so a typo in a family migration cannot silently land
/// a recipe under a previously-unknown proof_kind that no test covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum ProofKind {
    /// Default kind: a complete attestation chain proving hardware binding.
    AttestationChain = 0,
    /// Derivation evidence (TPM2_CertifyCreation, HKDF-with-witness, ...).
    DerivationEvidence = 1,
    /// SSH-key binding only (SPKI compare without hardware claim).
    SshBinding = 2,
}

/// Asserts a recipe makes about the resulting attestation report when
/// the op sequence runs to completion successfully. Slice 1's
/// interpreter cross-checks each field against the real verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecipeAsserts {
    /// Verdict strength this recipe is permitted to assert. Drives
    /// the M3 template constraint: a recipe with `Strong` MUST contain
    /// every op in `STRONG_TEMPLATE_PER_FAMILY[family]`.
    pub hardware_bound: BindingStrength,
    /// Recipe expects user verification to be asserted by the device
    /// (PIN, biometric, UV bit). Independent of `Policy.require_uv`.
    pub user_verification_asserted: bool,
    /// Recipe expects user presence (touch / UP) to be asserted.
    pub presence_asserted: bool,
}

impl RecipeAsserts {
    pub const fn structural() -> Self {
        Self {
            hardware_bound: BindingStrength::Structural,
            user_verification_asserted: false,
            presence_asserted: false,
        }
    }
}

/// Selector used by `STRONG_TEMPLATE_PER_FAMILY` to require that a
/// recipe contain certain op kinds (optionally with required predicate
/// values).
///
/// **Decoupled from `ops::OpKind`** by design: this slice (E.5) and
/// slice 1 (`stage-e/op-recipes`) both touch `src/recipe/`; using a
/// `&'static str` here means slice 1 can renumber/rename `OpKind`
/// variants without breaking the registry. Slice 1 will add a
/// `From<OpKind> for OpKindSelector` shim when wiring the interpreter.
#[derive(Debug, Clone, Copy)]
pub enum OpKindSelector {
    /// Match by stable string name (see `OpKind::as_static_str`).
    Kind(&'static str),
    /// Match a `tpm_object_attribute` op AND require it to set every
    /// listed attribute bit (e.g. `["sensitive_data_origin",
    /// "fixed_tpm", "fixed_parent"]`).
    TpmObjectAttribute {
        require_set: &'static [&'static str],
    },
}

impl OpKindSelector {
    /// Stable name of the op kind this selector matches against. Used
    /// by template-matching to walk a recipe's op sequence.
    pub const fn op_kind_name(&self) -> &'static str {
        match self {
            OpKindSelector::Kind(s) => s,
            OpKindSelector::TpmObjectAttribute { .. } => "tpm_object_attribute",
        }
    }
}

/// A single registered recipe. Stored as `&'static` so the entire
/// registry table is statically allocated and can be walked at test
/// time without any heap traffic.
#[derive(Debug)]
pub struct Recipe {
    pub family: &'static str,
    pub proof_kind: ProofKind,
    /// Op sequence as stable string names. Slice 1 will add a parallel
    /// `ops_executable: &'static [Op]` field; for now the harness only
    /// needs the names to walk for template / hash matching.
    pub ops: &'static [&'static str],
    pub asserts: RecipeAsserts,
}

/// Look up the registered recipe for a (family, proof_kind) pair.
/// Returns `None` if no recipe matches; the CLI's strict-mode default
/// MUST treat `None` as a hard refusal (see `tests/strict_mode.rs`).
pub fn lookup(family: &str, proof_kind: ProofKind) -> Option<&'static Recipe> {
    all()
        .iter()
        .copied()
        .find(|r| r.family == family && r.proof_kind == proof_kind)
}

/// Every registered recipe. Initially empty; populated by slices 4-8.
pub fn all() -> &'static [&'static Recipe] {
    REGISTRY
}

static REGISTRY: &[&Recipe] = &[];

/// Compute the canonical hash of a recipe.
///
/// Encoding: SHA-256 over a hand-rolled, field-name-prefixed byte stream
/// (no `bincode`/`postcard` -- those crates are not guaranteed stable
/// across versions, and a silent encoding change would silently churn
/// every pinned hash). Each field is preceded by its own ASCII tag
/// followed by `=` so the stream is unambiguous (`family=`, `pk=`, ...).
///
/// MUST stay stable across compiler / dependency upgrades. If you ever
/// need to change the encoding, every entry in
/// `integrity::EXPECTED_HASHES` has to be re-pinned in the same commit
/// (which is the whole point of M2: the diff is loud).
pub fn compute_recipe_hash(recipe: &Recipe) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"recipe-v1\0");
    h.update(b"family=");
    h.update(recipe.family.as_bytes());
    h.update(b"\0pk=");
    h.update([recipe.proof_kind as u8]);
    h.update(b"\0ops=");
    h.update((recipe.ops.len() as u32).to_be_bytes());
    for op in recipe.ops {
        h.update((op.len() as u32).to_be_bytes());
        h.update(op.as_bytes());
    }
    h.update(b"\0asserts=");
    h.update([recipe.asserts.hardware_bound as u8]);
    h.update([recipe.asserts.user_verification_asserted as u8]);
    h.update([recipe.asserts.presence_asserted as u8]);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_registry_lookup_returns_none() {
        assert!(lookup("tpm2", ProofKind::AttestationChain).is_none());
        assert!(lookup("yubikey_piv", ProofKind::AttestationChain).is_none());
        assert!(lookup("nonexistent", ProofKind::SshBinding).is_none());
    }

    #[test]
    fn hash_is_deterministic_and_distinguishes_fields() {
        let r1 = Recipe {
            family: "tpm2",
            proof_kind: ProofKind::AttestationChain,
            ops: &["x509_chain", "signature_verify"],
            asserts: RecipeAsserts {
                hardware_bound: BindingStrength::Strong,
                user_verification_asserted: false,
                presence_asserted: false,
            },
        };
        let h1a = compute_recipe_hash(&r1);
        let h1b = compute_recipe_hash(&r1);
        assert_eq!(h1a, h1b, "deterministic");

        let r2 = Recipe {
            family: "tpm2",
            proof_kind: ProofKind::AttestationChain,
            ops: &["x509_chain", "signature_verify"],
            asserts: RecipeAsserts {
                hardware_bound: BindingStrength::Structural, // changed
                user_verification_asserted: false,
                presence_asserted: false,
            },
        };
        assert_ne!(
            h1a,
            compute_recipe_hash(&r2),
            "hardware_bound change must change hash"
        );

        let r3 = Recipe {
            family: "tpm2",
            proof_kind: ProofKind::AttestationChain,
            ops: &["x509_chain"], // removed an op
            asserts: r1.asserts,
        };
        assert_ne!(
            h1a,
            compute_recipe_hash(&r3),
            "op-sequence change must change hash"
        );
    }
}
