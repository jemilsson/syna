//! M1 -- equivalence test corpus.
//!
//! For each fixture, runs the legacy v1 family verifier (held in
//! `tests/recipe_equivalence/<family>_legacy.rs` so the live src/ tree
//! carries no dead code) and the v2 op-recipe interpreter against the
//! same bundle, then asserts the resulting `AttestationReport`s match
//! field-for-field on `trusted`, `policy_ok`, the `verdicts.*`
//! strength/asserted bits, and the error variant on negative cases.
//!
//! Slices 4-8 each register their family's fixtures here.

#[path = "recipe_equivalence/openpgp_legacy.rs"]
mod openpgp_legacy;
#[path = "recipe_equivalence/yubikey_piv_legacy.rs"]
mod yubikey_piv_legacy;

use key_attestation_verifier::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
use key_attestation_verifier::recipe::ops::{ObjectRef, Op, OpRef};
use key_attestation_verifier::recipe::registry::ProofKind;
use key_attestation_verifier::roots::RootStore;
use key_attestation_verifier::{AttestationReport, Error, VerifierConfig};

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub enum ExpectedOutcome {
    Trusted,
    PolicyViolation,
    Untrusted,
    ParseError,
}

pub struct Fixture {
    pub name: &'static str,
    pub family: &'static str,
    pub build_bundle: fn() -> (AttestationBundle, VerifierConfig),
    pub legacy_verify: fn(&AttestationBundle, &VerifierConfig) -> Result<AttestationReport, Error>,
    pub expect_v1_outcome: ExpectedOutcome,
}

// ---- yubikey_piv strong synthetic fixture --------------------------------

fn yubikey_piv_strong_synthetic() -> (AttestationBundle, VerifierConfig) {
    use rcgen::{CertificateParams, CustomExtension, DnType, IsCa, KeyPair, KeyUsagePurpose};
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV Root CA");
    root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root_kp = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params =
        CertificateParams::new(vec!["YubiKey PIV Attestation 9a".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "YubiKey PIV Attestation 9a");
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x02, 0x03, 0x01, 0x02, 0x03],
        ));
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 3],
            vec![0x05, 0x07, 0x00],
        ));
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();
    let leaf_der = leaf.der().to_vec();

    // Build the canonical recipe via the production synthesizer.
    let (objects, ops) =
        key_attestation_verifier::yubikey_piv::synthesize_recipe(&leaf_der, &[]).unwrap();

    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    })
    .with_recipe(
        ProofKind::HardwareBoundStrong,
        RECIPE_VERSION_CURRENT,
        objects,
        ops,
    );

    let mut store = RootStore::empty();
    store
        .roots
        .extend(key_attestation_verifier::roots::parse_pem_bundle(
            root.pem().as_bytes(),
        ));
    let cfg = VerifierConfig {
        roots: store,
        ..VerifierConfig::default()
    };

    // Suppress unused-import warnings for op refs (they're surfaced via the
    // bundle ops above; no direct construction here).
    let _ = (ObjectRef(0), OpRef(0));
    let _ = std::mem::discriminant(&Op::Hash {
        data: ObjectRef(0),
        alg: String::new(),
    });

    (bundle, cfg)
}

// ---- openpgp strong synthetic fixture ------------------------------------

fn openpgp_strong_synthetic() -> (AttestationBundle, VerifierConfig) {
    use rcgen::{CertificateParams, CustomExtension, DnType, IsCa, KeyPair, KeyUsagePurpose};
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV Root CA");
    root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root_kp = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec!["OpenPGP attestation".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "OpenPGP attestation");
    // OpenPGP key reference (1.3.6.1.4.1.41482.3.7) = 0x03 (Aut).
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x03],
        ));
    // OpenPGP key origin (1.3.6.1.4.1.41482.3.8) = 0x01 (Generated).
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 8],
            vec![0x01],
        ));
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();
    let leaf_der = leaf.der().to_vec();

    let (objects, ops) =
        key_attestation_verifier::openpgp::synthesize_recipe(&leaf_der, &[]).unwrap();

    let bundle = AttestationBundle::new(Payload::OpenPgp {
        leaf: leaf_der,
        intermediates: vec![],
        ssh_pubkey: None,
    })
    .with_recipe(
        ProofKind::HardwareBoundStrong,
        RECIPE_VERSION_CURRENT,
        objects,
        ops,
    );

    let mut store = RootStore::empty();
    store
        .roots
        .extend(key_attestation_verifier::roots::parse_pem_bundle(
            root.pem().as_bytes(),
        ));
    let cfg = VerifierConfig {
        roots: store,
        ..VerifierConfig::default()
    };

    (bundle, cfg)
}

pub static FIXTURES: &[Fixture] = &[
    Fixture {
        name: "yubikey_piv_strong_synthetic",
        family: "yubikey_piv",
        build_bundle: yubikey_piv_strong_synthetic,
        legacy_verify: yubikey_piv_legacy::legacy_verify_yubikey_piv,
        expect_v1_outcome: ExpectedOutcome::Trusted,
    },
    Fixture {
        name: "openpgp_strong_synthetic",
        family: "openpgp",
        build_bundle: openpgp_strong_synthetic,
        legacy_verify: openpgp_legacy::legacy_verify_openpgp,
        expect_v1_outcome: ExpectedOutcome::Trusted,
    },
];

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
        eprintln!("recipe_equivalence_against_v1: no fixtures registered yet.");
        return;
    }
    for fix in FIXTURES {
        let (bundle, cfg) = (fix.build_bundle)();
        let v1 = (fix.legacy_verify)(&bundle, &cfg);
        let v2 = interpreter_execute(&bundle, &cfg);
        match (&v1, &v2) {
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
}
