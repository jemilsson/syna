//! Pinned integrity tables that the M2 / M3 mitigation tests check.
//!
//! Both tables are intentionally empty in Stage E.5. Each subsequent
//! slice that registers a recipe MUST add the matching entries here in
//! the same commit:
//!
//! * **M2** -- `EXPECTED_HASHES` pins the SHA-256 of the recipe's
//!   canonical encoding (see `super::compute_recipe_hash`). The hash
//!   key is `"<family>:<proof_kind_serde_name>"` so a single family
//!   can register multiple proof kinds. Adding or modifying a recipe
//!   without touching this table causes `tests/recipe_hashes.rs` to
//!   fail with a clear "you weakened/strengthened this claim" diff.
//!
//! * **M3** -- `STRONG_TEMPLATE_PER_FAMILY` enumerates the canonical
//!   op set required for any recipe whose `RecipeAsserts.hardware_bound
//!   == Strong`. `tests/recipe_template_constraint.rs` walks every
//!   `Strong` recipe and asserts each selector matches some op in the
//!   recipe's sequence. Forgetting a required op in a Strong recipe
//!   fails CI.
//!
//! See `docs/recipe-mitigations.md` for the slice-by-slice add workflow.

use super::OpKindSelector;

/// `(key, sha256)` where `key` is `"<family>:<proof_kind>"`. Empty
/// today; populated by slices 4-8.
pub static EXPECTED_HASHES: &[(&str, [u8; 32])] = &[];

/// `(family, &[selector])`. Each entry says "any Strong-asserting
/// recipe in this family MUST contain at least these op kinds". The
/// canonical TPM2 example from the plan:
///
/// ```ignore
/// ("tpm2", &[
///     OpKindSelector::Kind("x509_chain"),
///     OpKindSelector::Kind("tpm_activate_credential"),
///     OpKindSelector::Kind("signature_verify"),
///     OpKindSelector::Kind("tpm_parse_attest"),
///     OpKindSelector::Kind("tpm_key_name"),
///     OpKindSelector::Kind("equal"),
///     OpKindSelector::TpmObjectAttribute {
///         require_set: &["sensitive_data_origin", "fixed_tpm", "fixed_parent"],
///     },
/// ]),
/// ```
///
/// Empty today; populated by slices 4-8.
pub static STRONG_TEMPLATE_PER_FAMILY: &[(&str, &[OpKindSelector])] = &[];
