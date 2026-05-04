//! M2 -- recipe canonical-hash lint.
//!
//! Walks every registered Recipe, computes its canonical hash, and
//! asserts the hash appears in the pinned `EXPECTED_HASHES` table.
//! Today the registry is empty so the test passes trivially. The day
//! a slice registers a recipe without pinning its hash, this test
//! fails with the recipe key + computed hash for paste-into-pin.
//!
//! See `docs/recipe-mitigations.md` for the M2 add workflow.

use key_attestation_verifier::recipe::registry::{
    self, compute_recipe_hash,
    integrity::{compute_requirements_hash, EXPECTED_HASHES, EXPECTED_REQUIREMENTS_HASHES},
};

fn key(family: &str, pk: registry::ProofKind) -> String {
    let pk_name = match pk {
        registry::ProofKind::AttestationChain => "attestation_chain",
        registry::ProofKind::DerivationEvidence => "derivation_evidence",
        registry::ProofKind::SshBinding => "ssh_binding",
        registry::ProofKind::HardwareBoundStructural => "hardware_bound_structural",
        registry::ProofKind::HardwareBoundStrong => "hardware_bound_strong",
    };
    format!("{family}:{pk_name}")
}

#[test]
fn recipe_hashes_match_pinned() {
    for recipe in registry::all() {
        let computed = compute_recipe_hash(recipe);
        let k = key(recipe.family, recipe.proof_kind);
        let pinned = EXPECTED_HASHES.iter().find(|(name, _)| *name == k.as_str());
        match pinned {
            None => panic!(
                "recipe {k} has no pinned hash in EXPECTED_HASHES; computed = {}\n\
                 Add it in src/recipe/registry/integrity.rs (see docs/recipe-mitigations.md M2).",
                hex::encode(computed)
            ),
            Some((_, expected)) => assert_eq!(
                &computed,
                expected,
                "recipe {k} hash drift: computed {} != pinned {}",
                hex::encode(computed),
                hex::encode(expected)
            ),
        }
    }
}

#[test]
fn verdict_requirements_hashes_match_pinned() {
    for req in registry::all_requirements() {
        let computed = compute_requirements_hash(req);
        let k = key(req.family, req.proof_kind);
        let pinned = EXPECTED_REQUIREMENTS_HASHES
            .iter()
            .find(|(name, _)| *name == k.as_str());
        match pinned {
            None => panic!(
                "verdict requirements {k} has no pinned hash in \
                 EXPECTED_REQUIREMENTS_HASHES; computed = {}\n\
                 Add it in src/recipe/registry/integrity.rs (M2).",
                hex::encode(computed)
            ),
            Some((_, expected)) => assert_eq!(
                &computed,
                expected,
                "verdict requirements {k} hash drift: computed {} != pinned {}",
                hex::encode(computed),
                hex::encode(expected)
            ),
        }
    }
}
