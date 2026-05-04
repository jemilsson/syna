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

use super::{BindingStrength, OpKindSelector, ProofKind, RequiredPredicate, VerdictRequirements};
use sha2::{Digest, Sha256};

/// `(key, sha256)` where `key` is `"<family>:<proof_kind>"`. Empty
/// today; populated by slices 4-8.
pub static EXPECTED_HASHES: &[(&str, [u8; 32])] = &[];

/// Pinned canonical hashes for the predicate-based VerdictRequirements
/// registry (slice 3+). Same M2 contract: every entry in
/// `VERDICT_REGISTRY` MUST appear here. Drift fails the
/// `verdict_requirements_hashes_match_pinned` test in tests/recipe_hashes.rs.
///
/// Slice 3 leaves this unpinned (registry is small + still in flux as the
/// family migrations land in slices 4-8). Slice 4 will pin these.
pub static EXPECTED_REQUIREMENTS_HASHES: &[(&str, [u8; 32])] = &[];

/// Compute canonical hash of a VerdictRequirements entry.
pub fn compute_requirements_hash(req: &VerdictRequirements) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"verdict-req-v1\0");
    h.update(b"family=");
    h.update(req.family.as_bytes());
    h.update(b"\0pk=");
    h.update([req.proof_kind as u8]);
    h.update(b"\0strength=");
    h.update([req.claimed_strength as u8]);
    h.update(b"\0pred=");
    h.update((req.required.len() as u32).to_be_bytes());
    for p in req.required {
        hash_predicate(&mut h, p);
    }
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hash_predicate(h: &mut Sha256, p: &RequiredPredicate) {
    match p {
        RequiredPredicate::ChainTerminatesIn { roots } => {
            h.update([0u8]);
            h.update((roots.len() as u32).to_be_bytes());
            for r in *roots {
                h.update((r.len() as u32).to_be_bytes());
                h.update(r.as_bytes());
            }
        }
        RequiredPredicate::HasOp(sel) => {
            h.update([1u8]);
            let name = sel.op_kind_name();
            h.update((name.len() as u32).to_be_bytes());
            h.update(name.as_bytes());
        }
        RequiredPredicate::TpmAttributeBitsSet(bits) => {
            h.update([2u8]);
            for b in *bits {
                h.update((b.len() as u32).to_be_bytes());
                h.update(b.as_bytes());
            }
        }
        RequiredPredicate::TpmAttributeBitsUnset(bits) => {
            h.update([3u8]);
            for b in *bits {
                h.update((b.len() as u32).to_be_bytes());
                h.update(b.as_bytes());
            }
        }
        RequiredPredicate::BindsAttestedNameToUserKey => h.update([4u8]),
        RequiredPredicate::CertExtensionPresent { oid } => {
            h.update([5u8]);
            h.update((oid.len() as u32).to_be_bytes());
            h.update(oid.as_bytes());
        }
        RequiredPredicate::WebauthnFlagSet(b) => {
            h.update([6u8]);
            h.update([*b]);
        }
        RequiredPredicate::AaguidBindsToCertExt => h.update([7u8]),
    }
}

// Force-use of the BindingStrength + ProofKind imports above so future maint
// edits keep them compiled in.
const _: () = {
    let _ = BindingStrength::Strong as u8;
    let _ = ProofKind::AttestationChain as u8;
    let _: OpKindSelector = OpKindSelector::Kind("");
};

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
