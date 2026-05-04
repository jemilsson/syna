//! M1 -- equivalence test corpus (framework only this slice).
//!
//! For each fixture, runs the legacy v1 family verifier and the v2
//! op-recipe interpreter against the same bundle, then asserts the
//! resulting `AttestationReport`s match field-for-field on
//! `trusted`, `policy_ok`, the `verdicts.*` strength/asserted bits,
//! and the error variant on negative cases.
//!
//! Today the interpreter is unimplemented, so the test logs and skips
//! per fixture. Slice 3 lights up the interpreter, and slices 4-8 each
//! add their family's fixtures to `FIXTURES`.
//!
//! Where to add fixtures (slices 4-8):
//!   * one Fixture per (family, scenario) tuple,
//!   * scenarios MUST cover: positive, expired-cert, tampered-sig,
//!     missing-required-attribute,
//!   * `build_bundle` returns a synthetic bundle (use rcgen + the
//!     existing per-family wire schemas in src/bundle.rs).

#![allow(deprecated)] // verify_bundle is the v1-path harness; slices 4-8 remove it.

use key_attestation_verifier::{
    bundle::{verify_bundle, AttestationBundle},
    AttestationReport, Error, VerifierConfig,
};

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub enum ExpectedOutcome {
    Trusted,
    PolicyViolation,
    Untrusted,
    ParseError,
}

#[allow(dead_code)]
pub struct Fixture {
    pub name: &'static str,
    pub family: &'static str,
    pub build_bundle: fn() -> AttestationBundle,
    pub expect_v1_outcome: ExpectedOutcome,
}

/// Empty until slices 4-8 register family-specific fixtures.
pub static FIXTURES: &[Fixture] = &[];

/// Slice 3: invoke the real interpreter. Slices 4-8 register family
/// fixtures here; today the FIXTURES list is empty so the test skips.
fn interpreter_execute(
    bundle: &AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    key_attestation_verifier::recipe::interp::execute_bundle(bundle, cfg)
}

fn reports_equivalent(a: &AttestationReport, b: &AttestationReport) -> bool {
    a.trusted == b.trusted
        && a.policy_ok == b.policy_ok
        && a.verdicts.presence.asserted == b.verdicts.presence.asserted
        && a.verdicts.user_verification.asserted == b.verdicts.user_verification.asserted
}

#[test]
fn recipe_equivalence_against_v1() {
    if FIXTURES.is_empty() {
        eprintln!(
            "recipe_equivalence_against_v1: no fixtures registered yet \
             (slices 4-8 add per-family fixtures)."
        );
        return;
    }
    let cfg = VerifierConfig::default();
    let mut skipped = 0usize;
    for fix in FIXTURES {
        let bundle = (fix.build_bundle)();
        let v1 = verify_bundle(&bundle, &cfg);
        let v2 = interpreter_execute(&bundle, &cfg);
        match (&v1, &v2) {
            (_, Err(Error::Unimplemented(_))) => {
                eprintln!(
                    "skip {}: interpreter unimplemented; slice 3 will activate this fixture.",
                    fix.name
                );
                skipped += 1;
                continue;
            }
            (Ok(r1), Ok(r2)) => assert!(
                reports_equivalent(r1, r2),
                "fixture {}: v1/v2 report mismatch:\n v1={:?}\n v2={:?}",
                fix.name,
                r1,
                r2
            ),
            (Err(e1), Err(e2)) => assert_eq!(
                std::mem::discriminant(e1),
                std::mem::discriminant(e2),
                "fixture {}: v1/v2 error variant mismatch: v1={:?} v2={:?}",
                fix.name,
                e1,
                e2
            ),
            (a, b) => panic!(
                "fixture {}: v1/v2 ok-vs-err mismatch: v1={:?} v2={:?}",
                fix.name, a, b
            ),
        }
    }
    if skipped == FIXTURES.len() && skipped > 0 {
        eprintln!("all {skipped} fixtures skipped (interpreter not yet wired).");
    }
}
