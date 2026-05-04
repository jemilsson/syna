//! M4 -- random-mutation property test (framework only this slice).
//!
//! For each fixture: build the passing bundle, mutate a random byte in
//! the encoded form, and assert the verifier rejects with a non-vague
//! (non-`Unimplemented`) error.
//!
//! `#[ignore]`d until slice 3 lands the interpreter. Re-enable by
//! removing the `#[ignore]` once the interpreter is wired.
//!
//! Where to add fixtures: see the same `FIXTURES` pattern as
//! `tests/recipe_equivalence.rs`. Slices 4-8 add one fixture per
//! family.

#![allow(deprecated)] // verify_bundle is the v1-path harness; slices 4-8 remove it.

use key_attestation_verifier::{
    bundle::{verify_bundle, AttestationBundle},
    Error, VerifierConfig,
};
use proptest::prelude::*;

#[allow(dead_code)]
pub struct Fixture {
    pub name: &'static str,
    pub family: &'static str,
    pub build_bundle: fn() -> AttestationBundle,
}

pub static FIXTURES: &[Fixture] = &[];

#[test]
#[ignore = "M4: enable when slice 3 wires the interpreter; until then \
            verify_bundle alone is the v1 path and is already tested elsewhere."]
fn random_mutation_rejected() {
    if FIXTURES.is_empty() {
        eprintln!("random_mutation_rejected: no fixtures registered yet (slices 4-8).");
        return;
    }
    let cfg = VerifierConfig::default();
    for fix in FIXTURES {
        let bundle = (fix.build_bundle)();
        let bytes = bundle.to_cbor().expect("encode passing bundle");
        proptest!(ProptestConfig::with_cases(1000), |(idx in 0..bytes.len(), delta in 1u8..=255)| {
            let mut mutated = bytes.clone();
            mutated[idx] ^= delta;
            let res = AttestationBundle::from_cbor(&mutated)
                .and_then(|b| verify_bundle(&b, &cfg));
            match res {
                Ok(_) => prop_assert!(false, "fixture {}: mutation at byte {idx} (^{delta:#x}) was accepted", fix.name),
                Err(Error::Unimplemented(_)) => prop_assert!(false, "fixture {}: mutation produced Unimplemented (vague error)", fix.name),
                Err(_) => {}
            }
        });
    }
}
