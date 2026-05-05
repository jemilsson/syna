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
pub static EXPECTED_REQUIREMENTS_HASHES: &[(&str, [u8; 32])] = &[
    // Slice 3 entries (pinned in slice 4 alongside the first family migration).
    (
        "tpm2:hardware_bound_structural",
        [
            0x01, 0x5d, 0x39, 0x08, 0xad, 0xf2, 0xb9, 0x56, 0x77, 0xe8, 0xd7, 0x88, 0x98, 0x9c,
            0xcc, 0x03, 0x67, 0xea, 0x2b, 0xb6, 0x7e, 0xdd, 0x7b, 0xe6, 0xba, 0x46, 0x24, 0x16,
            0x5d, 0x84, 0x20, 0xed,
        ],
    ),
    (
        "tpm2:attestation_chain",
        [
            0x8a, 0x58, 0xf8, 0x28, 0xef, 0xf5, 0x94, 0x15, 0x20, 0xce, 0x3c, 0xeb, 0x70, 0x1b,
            0xfb, 0xac, 0x50, 0xba, 0x5b, 0x91, 0xc1, 0x76, 0x15, 0xb9, 0xee, 0xd4, 0x07, 0x00,
            0xbb, 0x69, 0x3b, 0x22,
        ],
    ),
    (
        "fido_sk:hardware_bound_strong",
        [
            0xb6, 0x45, 0xa7, 0xf4, 0x1a, 0x7d, 0x9b, 0xff, 0x47, 0xb3, 0x01, 0x73, 0xf8, 0x9b,
            0x27, 0x34, 0xa2, 0x2f, 0x73, 0x08, 0xb6, 0x92, 0xe3, 0x11, 0xc0, 0x4c, 0x45, 0x08,
            0xef, 0x3a, 0x89, 0xfb,
        ],
    ),
    // Slice 4: YubiKey PIV strong hardware-binding (the first migrated family).
    (
        "yubikey_piv:hardware_bound_strong",
        [
            0x7a, 0xe9, 0x94, 0x64, 0xeb, 0xfa, 0x2c, 0xe1, 0xe0, 0xa2, 0x4e, 0x42, 0x43, 0xcb,
            0xcc, 0x6c, 0x97, 0xb3, 0x2c, 0x84, 0x87, 0x3c, 0xb2, 0x03, 0xf2, 0x81, 0x58, 0x53,
            0x4a, 0x1d, 0x6c, 0xf0,
        ],
    ),
    // Slice 5: OpenPGP strong hardware-binding.
    (
        "openpgp:hardware_bound_strong",
        [
            0x15, 0x3a, 0x24, 0xbf, 0x6a, 0x01, 0x08, 0x3e, 0xd5, 0x89, 0xb4, 0x9b, 0xa0, 0x37,
            0xc5, 0x0f, 0xe2, 0xbf, 0xb7, 0xe3, 0x43, 0xee, 0x5f, 0xfa, 0xab, 0xa6, 0xd1, 0xa8,
            0x8c, 0x9d, 0xe5, 0xf1,
        ],
    ),
    // Slice 6: Nitrokey FIDO strong hardware-binding.
    (
        "nitrokey_fido:hardware_bound_strong",
        [
            0xbb, 0x13, 0xa7, 0x1a, 0x0c, 0x72, 0xeb, 0x1c, 0xea, 0x2a, 0xff, 0x0f, 0x4a, 0xff,
            0x38, 0xa0, 0x90, 0x11, 0xd3, 0x1c, 0x8b, 0xbb, 0xc8, 0x40, 0x57, 0x92, 0x2e, 0x68,
            0xbb, 0x4c, 0x3d, 0x31,
        ],
    ),
    // Slice 7: TPM2 strong hardware-binding.
    (
        "tpm2:hardware_bound_strong",
        [
            0x06, 0xb5, 0xf0, 0x7f, 0x4f, 0x7b, 0x26, 0x64, 0xfe, 0x32, 0x41, 0xe5, 0x04, 0x5d,
            0x2c, 0xe2, 0x59, 0x64, 0xc4, 0x52, 0x2c, 0xb0, 0x36, 0x62, 0xeb, 0x88, 0xba, 0x85,
            0xa0, 0xce, 0xb8, 0x67,
        ],
    ),
    // Apple SE entries.
    (
        "apple_se:hardware_bound_strong",
        [
            0xbb, 0x42, 0xbe, 0x91, 0xd2, 0xb6, 0x09, 0xfe, 0xd9, 0xb4, 0x1f, 0x90, 0xbb, 0x16,
            0x94, 0x6a, 0x07, 0xd9, 0x7b, 0xcd, 0xcc, 0x18, 0x2f, 0x14, 0x19, 0x57, 0xb6, 0xe0,
            0x8b, 0x15, 0x97, 0x5b,
        ],
    ),
    (
        "apple_se:hardware_bound_structural",
        [
            0xf0, 0x87, 0x91, 0x5e, 0x0b, 0xa7, 0xa9, 0x7a, 0x9a, 0x87, 0x23, 0xc3, 0x41, 0xed,
            0xad, 0xff, 0x21, 0x5a, 0xf3, 0x91, 0x7b, 0x88, 0xfd, 0xb1, 0x87, 0x5f, 0x33, 0x37,
            0x5a, 0x03, 0x40, 0xd2,
        ],
    ),
];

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
        RequiredPredicate::LeafSpkiBindsToCallerPubkey => h.update([8u8]),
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
