//! Stage E.6 -- Apple SE HardwareBoundStrong CLI integration.
//!
//! These tests synthesize a fake "Apple-like" cert chain (a CA whose subject
//! contains "apple" so the `apple-app-attestation-root` named-set matches),
//! pack it as an Apple SE bundle with `--claim-strong`, then exercise the
//! verify path with and without `--require-pubkey-matches`.
//!
//! Hermetic: all crypto material is generated in-process via rcgen; no
//! network, no shared fixtures, no clock dependence.

#![cfg(feature = "apple_se")]

use assert_cmd::Command;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

fn bin() -> Command {
    Command::cargo_bin("key-attestation-verifier").expect("binary built")
}

/// Build a synthetic Apple-like chain: CA subject contains "apple", leaf
/// carries the Apple SEP key-properties OID so the structural-policy guard
/// is satisfied. Returns (leaf_pem, root_pem, leaf_spki_der_b64).
fn synth_apple_chain() -> (String, String, String) {
    use base64::Engine;
    use der::Encode;

    let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Synthetic Apple App Attestation Root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_kp = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec!["Synthetic Apple SE Leaf".into()]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "Synthetic Apple SE Leaf");
    leaf_params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 3],
            vec![0x04, 0x02, 0xAA, 0xBB],
        ));
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();

    let leaf_pem = leaf.pem();
    let root_pem = root.pem();
    let leaf_der = leaf.der().to_vec();
    let parsed_leaf = <x509_cert::Certificate as der::Decode>::from_der(&leaf_der).unwrap();
    let spki = parsed_leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    let spki_b64 = base64::engine::general_purpose::STANDARD.encode(&spki);
    (leaf_pem, root_pem, spki_b64)
}

#[test]
fn cli_apple_se_strong_with_pubkey_binding_succeeds() {
    let (leaf_pem, root_pem, spki_b64) = synth_apple_chain();
    let dir = tempfile::tempdir().unwrap();
    let chain_path = dir.path().join("chain.pem");
    let root_path = dir.path().join("root.pem");
    let bundle_path = dir.path().join("apple.kavb");
    std::fs::write(&chain_path, &leaf_pem).unwrap();
    std::fs::write(&root_path, &root_pem).unwrap();

    bin()
        .args(["bundle", "pack", "apple-se"])
        .arg("--chain")
        .arg(&chain_path)
        .arg("--out")
        .arg(&bundle_path)
        .arg("--claim-strong")
        .assert()
        .success();

    bin()
        .arg("--roots-dir")
        .arg(dir.path())
        .arg("--require-pubkey-matches")
        .arg(format!("spki:{spki_b64}"))
        .args(["verify"])
        .arg(&bundle_path)
        .assert()
        .success();
}

#[test]
fn cli_apple_se_strong_without_pubkey_fails() {
    let (leaf_pem, root_pem, _) = synth_apple_chain();
    let dir = tempfile::tempdir().unwrap();
    let chain_path = dir.path().join("chain.pem");
    let root_path = dir.path().join("root.pem");
    let bundle_path = dir.path().join("apple.kavb");
    std::fs::write(&chain_path, &leaf_pem).unwrap();
    std::fs::write(&root_path, &root_pem).unwrap();

    bin()
        .args(["bundle", "pack", "apple-se"])
        .arg("--chain")
        .arg(&chain_path)
        .arg("--out")
        .arg(&bundle_path)
        .arg("--claim-strong")
        .assert()
        .success();

    let out = bin()
        .arg("--roots-dir")
        .arg(dir.path())
        .args(["verify"])
        .arg(&bundle_path)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(
        stderr.contains("LeafSpkiBindsToCallerPubkey")
            || stderr.contains("require-pubkey-matches")
            || stderr.contains("not supplied"),
        "expected SPKI-binding error in stderr; got: {stderr}"
    );
}
