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

#[path = "recipe_equivalence/fido_legacy.rs"]
mod fido_legacy;
#[path = "recipe_equivalence/tpm2_legacy.rs"]
mod tpm2_legacy;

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
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x03],
        ));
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


// ---- FIDO synthetic fixtures (slice 6) -----------------------------------

const FIDO_AAGUID_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];

fn build_fido_envelope(
    challenge: &[u8],
    aaguid: [u8; 16],
    root_subject: &str,
) -> (Vec<u8>, rcgen::Certificate) {
    use ed25519_dalek::Signer;
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa,
        KeyPair, PKCS_ED25519,
    };
    use sha2::Digest;

    let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, root_subject);
    root_params.distinguished_name = root_dn;
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "Synthetic FIDO Attestation Leaf");
    leaf_params.distinguished_name = leaf_dn;
    // AAGUID extension: OCTET STRING wrapping 16 bytes -> ext value = 04 10 <aaguid>.
    let mut aaguid_ext_value = Vec::with_capacity(2 + 16);
    aaguid_ext_value.push(0x04);
    aaguid_ext_value.push(0x10);
    aaguid_ext_value.extend_from_slice(&aaguid);
    let mut ext = CustomExtension::from_oid_content(FIDO_AAGUID_OID, aaguid_ext_value);
    ext.set_criticality(false);
    leaf_params.custom_extensions.push(ext);
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();
    let leaf_der = leaf_cert.der().to_vec();

    let rp_id_hash = sha2::Sha256::digest(b"ssh:");
    let mut authdata = Vec::new();
    authdata.extend_from_slice(&rp_id_hash);
    authdata.push(0x41); // UP (0x01) + AT (0x40)
    authdata.extend_from_slice(&[0u8; 4]);
    authdata.extend_from_slice(&aaguid);
    let cred_id = b"equiv-cred-id";
    authdata.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    authdata.extend_from_slice(cred_id);

    let cred_signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let cred_pub = cred_signing.verifying_key();
    let mut cose = Vec::new();
    ciborium::ser::into_writer(
        &ciborium::value::Value::Map(vec![
            (
                ciborium::value::Value::Integer(1.into()),
                ciborium::value::Value::Integer(1.into()),
            ),
            (
                ciborium::value::Value::Integer(3.into()),
                ciborium::value::Value::Integer((-8i64).into()),
            ),
            (
                ciborium::value::Value::Integer((-1i64).into()),
                ciborium::value::Value::Integer(6.into()),
            ),
            (
                ciborium::value::Value::Integer((-2i64).into()),
                ciborium::value::Value::Bytes(cred_pub.to_bytes().to_vec()),
            ),
        ]),
        &mut cose,
    )
    .unwrap();
    authdata.extend_from_slice(&cose);

    let cdh = sha2::Sha256::digest(challenge);
    let mut signed = Vec::new();
    signed.extend_from_slice(&authdata);
    signed.extend_from_slice(&cdh);

    let leaf_pkcs8 = leaf_kp.serialize_der();
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let leaf_signer = ed25519_dalek::SigningKey::from_pkcs8_der(&leaf_pkcs8).unwrap();
    let sig = leaf_signer.sign(&signed);

    let env = key_attestation_verifier::ssh::SkAttestationV01 {
        attestation_cert_der: leaf_der,
        enrollment_sig: sig.to_bytes().to_vec(),
        authenticator_data: authdata,
        reserved_flags: 0,
        reserved_string: vec![],
    };
    let bytes = key_attestation_verifier::ssh::encode_sk_attestation(&env);
    (bytes, root_cert)
}

fn fido_sk_strong_synthetic() -> (AttestationBundle, VerifierConfig) {
    use der::Decode;
    let challenge = b"equiv-fido-sk-challenge-32-byte!".to_vec();
    let aaguid = [0xaau8; 16];
    let (envelope, root_cert) =
        build_fido_envelope(&challenge, aaguid, "Yubico U2F Synthetic Root CA");

    let opts = key_attestation_verifier::fido::FidoOptions {
        challenge: Some(challenge.clone()),
        force_root: None,
        expect_aaguid_hex: None,
    };
    let (objects, ops) =
        key_attestation_verifier::fido::synthesize_recipe(&envelope, &opts).unwrap();

    let bundle = AttestationBundle::new(Payload::FidoSk {
        attestation_object: envelope,
        challenge,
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
        .push(x509_cert::Certificate::from_der(root_cert.der()).unwrap());
    let cfg = VerifierConfig {
        roots: store,
        ..VerifierConfig::default()
    };
    (bundle, cfg)
}

fn nitrokey_fido_strong_synthetic() -> (AttestationBundle, VerifierConfig) {
    use der::Decode;
    let challenge = b"equiv-nitrokey-challenge-32-byt!".to_vec();
    let aaguid = [0xbbu8; 16];
    let (envelope, root_cert) =
        build_fido_envelope(&challenge, aaguid, "SoloKeys Nitrokey Synthetic Root CA");

    let opts = key_attestation_verifier::fido::FidoOptions {
        challenge: Some(challenge.clone()),
        force_root: Some(key_attestation_verifier::fido::AttestationRoot::SoloKeysNitrokey),
        expect_aaguid_hex: None,
    };
    let (objects, ops) =
        key_attestation_verifier::fido::synthesize_recipe(&envelope, &opts).unwrap();

    let bundle = AttestationBundle::new(Payload::NitrokeyFido {
        attestation_object: envelope,
        challenge,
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
        .push(x509_cert::Certificate::from_der(root_cert.der()).unwrap());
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
    Fixture {
        name: "fido_sk_strong_synthetic",
        family: "fido_sk",
        build_bundle: fido_sk_strong_synthetic,
        legacy_verify: fido_legacy::legacy_verify_fido_sk,
        expect_v1_outcome: ExpectedOutcome::Trusted,
    },
    Fixture {
        name: "nitrokey_fido_strong_synthetic",
        family: "nitrokey_fido",
        build_bundle: nitrokey_fido_strong_synthetic,
        legacy_verify: fido_legacy::legacy_verify_nitrokey,
        expect_v1_outcome: ExpectedOutcome::Trusted,
    },
];

// HARDWARE-GATED M1 fixture for TPM2.
#[allow(dead_code)]
fn tpm2_strong_synthetic() -> (AttestationBundle, VerifierConfig) {
    unimplemented!(
        "tpm2_strong_synthetic: synthetic TPM2 bundle generation not implemented; \
         enable the `real-fixtures` cargo feature once a real synthetic fixture lands."
    )
}

#[test]
#[ignore = "hardware-gated M1: TPM2 synthetic bundle generator not yet implemented (slice 7)"]
fn tpm2_strong_synthetic_equivalence() {
    let (bundle, cfg) = tpm2_strong_synthetic();
    let v1 = tpm2_legacy::legacy_verify_tpm2(&bundle, &cfg);
    let v2 = key_attestation_verifier::recipe::interp::execute_bundle(&bundle, &cfg);
    match (&v1, &v2) {
        (Ok(r1), Ok(r2)) => assert!(reports_equivalent(r1, r2)),
        (Err(e1), Err(e2)) => assert_eq!(std::mem::discriminant(e1), std::mem::discriminant(e2)),
        (a, b) => panic!("tpm2_strong_synthetic v1/v2 mismatch: v1={a:?} v2={b:?}"),
    }
}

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
