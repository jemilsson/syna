//! M5 -- per-op error contracts.
//!
//! Every Op variant's `execute()` failure (when surfaced through the
//! interpreter) must produce an Error whose Display includes (a) the op
//! index, (b) the op kind name, and (c) a specific failure reason. Each
//! `OpErrorCase` builds a v2 bundle whose interpreter run is expected to
//! fail, then asserts the resulting error message contains the three
//! required fragments.
//!
//! Slice 3 lands the interpreter + the first three cases (X509Chain with
//! no chain to root; SignatureVerify with tampered sig; TpmParseAttest
//! with bad magic). Later slices extend per family.

use key_attestation_verifier::bundle::{AttestationBundle, Payload};
use key_attestation_verifier::recipe::interp::execute_bundle;
use key_attestation_verifier::recipe::ops::{ObjectRef, Op, OpRef};
use key_attestation_verifier::recipe::registry::ProofKind;
use key_attestation_verifier::roots::RootStore;
use key_attestation_verifier::{Error, VerifierConfig};

pub type CaseInputs = (Vec<Vec<u8>>, Vec<Op>, VerifierConfig);

pub struct OpErrorCase {
    pub name: &'static str,
    pub op_kind: &'static str,
    pub op_index: usize,
    pub reason_substr: &'static str,
    pub build: fn() -> CaseInputs,
}

fn cfg_empty_roots() -> VerifierConfig {
    VerifierConfig {
        roots: RootStore::empty(),
        allow_unknown_recipe: true, // we only care about op error surfacing
        ..Default::default()
    }
}

fn rcgen_leaf_der() -> Vec<u8> {
    use rcgen::{CertificateParams, DnType, IsCa, KeyPair};
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.distinguished_name
        .push(DnType::CommonName, "op-error-leaf");
    p.is_ca = IsCa::NoCa;
    let kp = KeyPair::generate().unwrap();
    let c = p.self_signed(&kp).unwrap();
    c.der().to_vec()
}

fn case_x509_no_chain() -> (Vec<Vec<u8>>, Vec<Op>, VerifierConfig) {
    let leaf = rcgen_leaf_der();
    let ops = vec![Op::X509Chain {
        leaf: ObjectRef(0),
        intermediates: vec![],
        to_root_set: "all".into(),
    }];
    (vec![leaf], ops, cfg_empty_roots())
}

fn case_sig_verify_tampered() -> (Vec<Vec<u8>>, Vec<Op>, VerifierConfig) {
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey};
    use p256::pkcs8::EncodePublicKey;
    use spki::SubjectPublicKeyInfoOwned;
    let scalar = [0x42u8; 32];
    let sk = SigningKey::from_bytes((&scalar).into()).unwrap();
    let der = sk
        .verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    use der::Decode;
    let _spki = SubjectPublicKeyInfoOwned::from_der(&der).unwrap();
    let msg = b"hello world".to_vec();
    let sig: DerSignature = sk.sign(&msg);
    let mut tampered = msg.clone();
    tampered[0] ^= 0xFF;
    // Build via two-op recipe: first an X509Chain (to obtain Spki), but
    // simpler: bundle the SPKI bytes as object[2] and a fake Cert via a
    // self-signed rcgen chain. That overcomplicates the test. Instead we
    // exercise the SignatureVerify op-error via a pre-staged X509Chain so
    // SignatureVerify has an Spki source. Use rcgen to build a chain.
    use rcgen::{CertificateParams, DnType, IsCa, KeyPair};
    let mut root_p = CertificateParams::new(vec![]).unwrap();
    root_p
        .distinguished_name
        .push(DnType::CommonName, "Op Error Root");
    root_p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root_kp = KeyPair::generate().unwrap();
    let root = root_p.self_signed(&root_kp).unwrap();
    let mut leaf_p = CertificateParams::new(vec![]).unwrap();
    leaf_p
        .distinguished_name
        .push(DnType::CommonName, "Op Error Leaf");
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf = leaf_p.signed_by(&leaf_kp, &root, &root_kp).unwrap();

    let mut store = RootStore::empty();
    store
        .roots
        .extend(key_attestation_verifier::roots::parse_pem_bundle(
            root.pem().as_bytes(),
        ));
    let cfg = VerifierConfig {
        roots: store,
        allow_unknown_recipe: true,
        ..Default::default()
    };

    // objects[0]=leaf DER, [1]=tampered msg, [2]=signature
    let objects = vec![leaf.der().to_vec(), tampered, sig.as_bytes().to_vec()];
    let ops = vec![
        Op::X509Chain {
            leaf: ObjectRef(0),
            intermediates: vec![],
            to_root_set: "all".into(),
        },
        Op::SignatureVerify {
            data: ObjectRef(1),
            sig: ObjectRef(2),
            spki_from: OpRef(0),
            alg_oid: "1.2.840.10045.4.3.2".into(),
        },
    ];
    (objects, ops, cfg)
}

fn case_tpm_parse_attest_bad_magic() -> (Vec<Vec<u8>>, Vec<Op>, VerifierConfig) {
    let bad = vec![0xFFu8; 64];
    let ops = vec![Op::TpmParseAttest {
        bytes: ObjectRef(0),
    }];
    (vec![bad], ops, cfg_empty_roots())
}

pub static OP_ERROR_CASES: &[OpErrorCase] = &[
    OpErrorCase {
        name: "x509_chain_no_chain",
        op_kind: "x509_chain",
        op_index: 0,
        reason_substr: "X509Chain",
        build: case_x509_no_chain,
    },
    OpErrorCase {
        name: "signature_verify_tampered",
        op_kind: "signature_verify",
        op_index: 1,
        reason_substr: "signature",
        build: case_sig_verify_tampered,
    },
    OpErrorCase {
        name: "tpm_parse_attest_bad_magic",
        op_kind: "tpm_parse_attest",
        op_index: 0,
        reason_substr: "TPMS_ATTEST",
        build: case_tpm_parse_attest_bad_magic,
    },
];

#[test]
fn op_errors_are_specific() {
    for case in OP_ERROR_CASES {
        let (objects, ops, cfg) = (case.build)();
        let bundle = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1],
            intermediates: vec![],
        })
        .with_recipe(ProofKind::AttestationChain, 1, objects, ops);
        let err = execute_bundle(&bundle, &cfg).expect_err(case.name);
        let msg = format!("{err}");
        assert!(
            matches!(err, Error::PolicyViolation { .. }),
            "case {}: expected PolicyViolation, got {err:?}",
            case.name
        );
        // (a) op index
        let idx_needle = format!("op {}", case.op_index);
        assert!(
            msg.contains(&idx_needle),
            "case {}: missing op-index `{idx_needle}` in message: {msg}",
            case.name
        );
        // (b) op kind name
        assert!(
            msg.contains(case.op_kind),
            "case {}: missing op-kind `{}` in message: {msg}",
            case.name,
            case.op_kind
        );
        // (c) a specific reason fragment
        assert!(
            msg.to_ascii_lowercase()
                .contains(&case.reason_substr.to_ascii_lowercase()),
            "case {}: missing reason fragment `{}` in message: {msg}",
            case.name,
            case.reason_substr
        );
    }
}
