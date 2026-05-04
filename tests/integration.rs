//! End-to-end CLI tests via assert_cmd. Hardware-dependent fixtures are not available;
//! we synthesize chains via rcgen and write them to tmp files for the binary to read.

use assert_cmd::Command;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair};
use std::io::Write;

fn make_synthetic(slot_cn: &str) -> (tempfile::NamedTempFile, tempfile::NamedTempFile) {
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV Root CA");
    root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root_kp = KeyPair::generate().unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, slot_cn);
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();

    let mut root_file = tempfile::NamedTempFile::new().unwrap();
    root_file.write_all(root_cert.pem().as_bytes()).unwrap();
    let mut leaf_file = tempfile::NamedTempFile::new().unwrap();
    leaf_file.write_all(leaf_cert.pem().as_bytes()).unwrap();
    (root_file, leaf_file)
}

#[test]
fn list_roots_runs() {
    let mut cmd = Command::cargo_bin("key-attestation-verifier").unwrap();
    cmd.arg("list-roots").assert().success();
}

#[test]
fn yubikey_piv_synthetic_chain_with_roots_dir() {
    let (root_file, leaf_file) = make_synthetic("YubiKey PIV Attestation 9a");
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("root.pem");
    std::fs::copy(root_file.path(), &root_path).unwrap();

    let mut cmd = Command::cargo_bin("key-attestation-verifier").unwrap();
    cmd.args([
        "--roots-dir",
        dir.path().to_str().unwrap(),
        "--json",
        "yubikey-piv",
    ])
    .arg(leaf_file.path())
    .assert()
    .success()
    .stdout(predicates::str::contains("\"trusted\":true"));
}

#[test]
fn openpgp_synthetic_chain_with_roots_dir() {
    let (root_file, leaf_file) = make_synthetic("OpenPGP attestation");
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("root.pem");
    std::fs::copy(root_file.path(), &root_path).unwrap();

    let mut cmd = Command::cargo_bin("key-attestation-verifier").unwrap();
    cmd.args([
        "--roots-dir",
        dir.path().to_str().unwrap(),
        "--json",
        "openpgp",
        "--require-generated-on-card=false",
    ])
    .arg(leaf_file.path())
    .assert()
    .success()
    .stdout(predicates::str::contains("\"trusted\":true"));
}
