//! Stage D `.syna` bundle integration tests.

use assert_cmd::Command;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair};
use syna::bundle::{AttestationBundle, Payload};

fn bin() -> Command {
    Command::cargo_bin("syna").expect("binary built")
}

fn make_chain() -> (Vec<u8>, Vec<u8>, String) {
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test KAVB Root CA");
    root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root_kp = KeyPair::generate().unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "YubiKey PIV Attestation 9a");
    leaf_params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x02, 0x03, 0x01, 0x02, 0x03],
        ));
    leaf_params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 3],
            vec![0x05, 0x07, 0x00],
        ));
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();

    (
        leaf_cert.der().to_vec(),
        root_cert.der().to_vec(),
        root_cert.pem(),
    )
}

#[test]
fn yubikey_piv_bundle_round_trip_and_verify() {
    let (leaf_der, _root_der, root_pem) = make_chain();

    // Stage the trust root in a roots-dir.
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("root.pem");
    std::fs::write(&root_path, &root_pem).unwrap();

    // Build bundle. Intermediates is empty (leaf chains directly to root).
    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der.clone(),
        intermediates: vec![],
    })
    .with_principal("synthetic@syna-test")
    .with_created_at_now();

    let bundle_path = dir.path().join("test.syna");
    bundle.write_to(&bundle_path).expect("write_to");

    // Round trip from disk.
    let read = AttestationBundle::read_from(&bundle_path).expect("read_from");
    assert_eq!(read.payload, bundle.payload);
    assert_eq!(read.fingerprint(), bundle.fingerprint());

    // CLI verify succeeds via direct typed verification (synthetic leaf is P-256).
    bin()
        .args([
            "--roots-dir",
            dir.path().to_str().unwrap(),
            "--classical-min-ecc-bits",
            "256",
        ])
        .arg(&bundle_path)
        .assert()
        .success();

    // CLI bundle inspect prints fingerprint.
    let out = bin()
        .args(["bundle", "inspect"])
        .arg(&bundle_path)
        .assert()
        .success();
    let s = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    assert!(s.contains("yubikey_piv"));
    assert!(s.contains("fingerprint_sha256"));

    // Fingerprint subcommand emits 64-hex-char SHA256.
    let out = bin()
        .args(["bundle", "fingerprint"])
        .arg(&bundle_path)
        .assert()
        .success();
    let s = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    let trimmed = s.trim();
    assert_eq!(trimmed.len(), 64, "fingerprint should be 32 bytes hex");
    assert!(trimmed.chars().all(|c| c.is_ascii_hexdigit()));
    // Stable across invocations.
    assert_eq!(trimmed, hex::encode(read.fingerprint()));
}

#[test]
fn tampered_bundle_fails_verify() {
    let (leaf_der, _root_der, root_pem) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("root.pem");
    std::fs::write(&root_path, &root_pem).unwrap();

    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    let bundle_path = dir.path().join("tampered.syna");
    bundle.write_to(&bundle_path).unwrap();

    // Flip a byte well inside the payload (the leaf DER) to corrupt the
    // certificate signature without breaking the outer CBOR framing.
    let mut bytes = std::fs::read(&bundle_path).unwrap();
    let n = bytes.len();
    // Flip a byte ~80% of the way through (deep inside the leaf cert).
    let idx = (n * 4) / 5;
    bytes[idx] ^= 0xff;
    std::fs::write(&bundle_path, &bytes).unwrap();

    bin()
        .args(["--roots-dir", dir.path().to_str().unwrap()])
        .arg(&bundle_path)
        .assert()
        .failure();
}

#[test]
fn family_payload_mismatch_rejected_by_cli() {
    // Construct a bundle, then surgically rewrite the family text on disk
    // to claim openpgp while the payload is yubikey_piv. The CBOR text
    // strings "yubikey_piv" (11 bytes) -> "openpgp" (7 bytes) differ in
    // length so we instead mutate via the library: build a bundle with a
    // forged-looking family by re-encoding through ciborium directly.
    let (leaf_der, _root_der, _root_pem) = make_chain();
    let mut bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    bundle.family = "openpgp".to_string();
    let bytes = bundle.to_cbor().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("mismatch.syna");
    std::fs::write(&p, &bytes).unwrap();

    bin().arg(&p).assert().failure();
}

/// Slice 3: a minimal v2 bundle with an X509Chain op against a synthetic
/// root succeeds end-to-end via the CLI's interpreter path.
#[test]
fn verify_v2_bundle_minimal_succeeds() {
    use syna::recipe::ops::{ObjectRef, Op};
    use syna::recipe::registry::ProofKind;

    let (leaf_der, _root_der, root_pem) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("root.pem");
    std::fs::write(&root_path, &root_pem).unwrap();

    let objects = vec![leaf_der.clone()];
    let ops = vec![Op::X509Chain {
        leaf: ObjectRef(0),
        intermediates: vec![],
        to_root_set: "all".into(),
    }];
    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    })
    .with_principal("v2-min@syna-test")
    .with_created_at_now()
    .with_recipe(ProofKind::AttestationChain, 1, objects, ops);
    let bundle_path = dir.path().join("v2.syna");
    bundle.write_to(&bundle_path).expect("write_to");

    // CLI verifies directly via typed family verifier (ignoring untrusted ops).
    bin()
        .arg("--roots-dir")
        .arg(dir.path())
        .args(["--classical-min-ecc-bits", "256"])
        .arg(&bundle_path)
        .assert()
        .success();
}
