//! M3 -- Strong-recipe template constraint.
//!
//! Every recipe with `RecipeAsserts.hardware_bound == Strong` MUST
//! contain at least the op kinds enumerated in
//! `STRONG_TEMPLATE_PER_FAMILY[family]`. Forgetting a required op (the
//! "silent weakening" failure mode of the op-recipe v2 design) fails
//! this test loudly.
//!
//! Empty registry passes trivially. See `docs/recipe-mitigations.md`.

use key_attestation_verifier::recipe::registry::{
    self, integrity::STRONG_TEMPLATE_PER_FAMILY, BindingStrength, OpKindSelector,
};

fn op_satisfies(op_name: &str, sel: &OpKindSelector) -> bool {
    // Today the recipe stores op names only; predicate-bearing
    // selectors (e.g. TpmObjectAttribute { require_set }) match by op
    // kind name. Slice 1 will replace this with predicate-aware
    // matching against the executable Op enum.
    op_name == sel.op_kind_name()
}

#[test]
fn strong_recipes_meet_template() {
    for recipe in registry::all() {
        if recipe.asserts.hardware_bound != BindingStrength::Strong {
            continue;
        }
        let template = STRONG_TEMPLATE_PER_FAMILY
            .iter()
            .find(|(fam, _)| *fam == recipe.family)
            .map(|(_, t)| *t)
            .unwrap_or_else(|| {
                panic!(
                    "family `{}` has a Strong recipe but no STRONG_TEMPLATE_PER_FAMILY entry; \
                     declare the required op set in src/recipe/registry/integrity.rs (M3).",
                    recipe.family
                );
            });
        for sel in template {
            let satisfied = recipe.ops.iter().any(|op| op_satisfies(op, sel));
            assert!(
                satisfied,
                "recipe {}::{:?} asserts Strong but is missing required op `{}` \
                 (see STRONG_TEMPLATE_PER_FAMILY in integrity.rs, M3).",
                recipe.family,
                recipe.proof_kind,
                sel.op_kind_name()
            );
        }
    }
}
