//! M3 -- Strong-recipe template constraint.
//!
//! Every recipe with `RecipeAsserts.hardware_bound == Strong` MUST
//! contain at least the op kinds enumerated in
//! `STRONG_TEMPLATE_PER_FAMILY[family]`. Forgetting a required op (the
//! "silent weakening" failure mode of the op-recipe v2 design) fails
//! this test loudly.
//!
//! See `docs/recipe-mitigations.md`. The previous Stage E.5 version of
//! this test passed vacuously against an empty registry + empty
//! template table; the assertions below now require at least one
//! Strong recipe to be registered AND every Strong recipe's family to
//! have a non-empty template.

use syna::recipe::registry::{
    self, integrity::STRONG_TEMPLATE_PER_FAMILY, BindingStrength, OpKindSelector,
};

fn op_satisfies(op_name: &str, sel: &OpKindSelector) -> bool {
    // The recipe stores op names only; predicate-bearing selectors
    // (e.g. TpmObjectAttribute { require_set }) match by op kind name.
    op_name == sel.op_kind_name()
}

#[test]
fn strong_recipes_meet_template() {
    let mut strong_count = 0usize;
    for recipe in registry::all() {
        if recipe.asserts.hardware_bound != BindingStrength::Strong {
            continue;
        }
        strong_count += 1;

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

        assert!(
            !template.is_empty(),
            "STRONG_TEMPLATE_PER_FAMILY entry for `{}` is empty; M3 requires a non-vacuous \
             canonical op set for every Strong recipe family.",
            recipe.family
        );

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

    assert!(
        strong_count > 0,
        "M3 mitigation is vacuous: no Strong-asserting recipes are registered. \
         Add Recipe entries to src/recipe/registry/mod.rs::REGISTRY."
    );
}

/// Every entry in `STRONG_TEMPLATE_PER_FAMILY` MUST correspond to a
/// registered Strong recipe. Orphaned templates would silently rot.
#[test]
fn no_orphaned_strong_templates() {
    for (fam, sels) in STRONG_TEMPLATE_PER_FAMILY {
        assert!(
            !sels.is_empty(),
            "STRONG_TEMPLATE_PER_FAMILY entry for `{fam}` is empty; remove it or populate it.",
        );
        let has_strong_recipe = registry::all()
            .iter()
            .any(|r| r.family == *fam && r.asserts.hardware_bound == BindingStrength::Strong);
        assert!(
            has_strong_recipe,
            "STRONG_TEMPLATE_PER_FAMILY has an entry for `{fam}` but no Strong recipe is \
             registered for that family. Either register the recipe or drop the template.",
        );
    }
}
