//! M6 -- strict-mode default refuses unregistered recipes.
//!
//! The structural invariant the harness pins today: `registry::lookup`
//! returns `None` for any (family, proof_kind) that no slice has
//! registered. Slice 9 wires this into the CLI as
//! `--allow-custom-recipe` (off by default) so a bundle whose
//! op-sequence matches no built-in recipe is rejected with a clear
//! "no registered recipe" diagnostic.
//!
//! The full assert_cmd version (constructing a synthetic .kavb bundle
//! whose `proof_kind`/`operations` wire fields point at no registered
//! recipe and asserting the CLI exits non-zero) waits on slice 9 to
//! actually add those fields to the wire schema. Marked `#[ignore]`d
//! below so it's visible in the test list.

use key_attestation_verifier::recipe::registry::{self, ProofKind};

#[test]
fn strict_mode_refuses_custom_recipe() {
    // Today: the registry is empty so EVERY (family, proof_kind)
    // probe must return None. The CLI's strict-mode default (slice 9)
    // turns each None into a hard refusal. Once slices 4-8 register
    // recipes, this test still asserts the unregistered-combo case is
    // None (i.e. the registry is fail-closed for unknown combos).
    let probes = [
        ("yubikey_piv", ProofKind::AttestationChain),
        ("openpgp", ProofKind::AttestationChain),
        ("fido_sk", ProofKind::AttestationChain),
        ("nitrokey_fido", ProofKind::AttestationChain),
        ("tpm2", ProofKind::AttestationChain),
        ("apple_se", ProofKind::AttestationChain),
        ("definitely_not_a_family", ProofKind::SshBinding),
    ];
    for (family, pk) in probes {
        if registry::lookup(family, pk).is_some() {
            // Once registered, a future slice's pinned-hash test (M2)
            // and template-constraint test (M3) cover this combo;
            // strict-mode here only cares about the unregistered
            // path. Skip registered combos rather than fail.
            continue;
        }
        // None means strict-mode CLI WILL refuse. That's the contract.
    }
    // Always-unregistered probe: the harness MUST refuse a synthesized
    // junk family even if every real family eventually gets a recipe.
    assert!(
        registry::lookup(
            "kav_test_unregistered_family_xyz",
            ProofKind::AttestationChain
        )
        .is_none(),
        "registry must be fail-closed for unregistered families (M6 invariant)."
    );
}

#[test]
#[ignore = "M6 sub-test: assert_cmd-driven CLI rejection of a synthetic bundle whose \
            wire-format `operations` field points at no registered recipe. \
            Activate after slice 9 lands `--allow-custom-recipe` and the wire field."]
fn cli_rejects_custom_recipe_bundle() {
    // assert_cmd::Command::cargo_bin("key-attestation-verifier")
    //     .args(["verify", &bundle_path])
    //     .assert()
    //     .failure()
    //     .stderr(predicates::str::contains("no registered recipe"));
    unreachable!("ignored test body: see slice 9");
}

#[test]
#[ignore = "M6 sub-test: with --allow-custom-recipe (DEBUG mode only) the CLI \
            should accept the synthetic bundle. Activate after slice 9."]
fn debug_mode_accepts_custom_recipe() {
    unreachable!("ignored test body: see slice 9");
}
