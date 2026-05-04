//! Stage D integration test: hermetic round-trip of `export yubikey-piv` by
//! mocking `ykman` on PATH. The fake binary emits a synthetic rcgen-built
//! leaf and intermediate; the export subcommand must round-trip-verify them
//! against a `--roots-dir` containing the matching synthetic root.

use assert_cmd::Command;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn synth_chain() -> (String, String, String) {
    // Root
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV Root CA");
    root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root_kp = KeyPair::generate().unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();
    let root_pem = root_cert.pem();

    // Intermediate (signed by root)
    let mut inter_params = CertificateParams::new(vec![]).unwrap();
    inter_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV Intermediate");
    inter_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let inter_kp = KeyPair::generate().unwrap();
    let inter_cert = inter_params
        .signed_by(&inter_kp, &root_cert, &root_kp)
        .unwrap();
    let inter_pem = inter_cert.pem();

    // Leaf signed by intermediate
    let mut leaf_params =
        CertificateParams::new(vec!["YubiKey PIV Attestation 9a".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "YubiKey PIV Attestation 9a");
    // Slice 4: emit the Yubico slot + firmware OID extensions so the strong
    // recipe predicates (CertExtensionPresent { 1.3.6.1.4.1.41482.3.7 / 3.3 })
    // hold against the synthetic chain in strict-mode verify.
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
        .signed_by(&leaf_kp, &inter_cert, &inter_kp)
        .unwrap();
    let leaf_pem = leaf_cert.pem();

    (root_pem, inter_pem, leaf_pem)
}

#[test]
fn export_yubikey_piv_round_trips_against_fake_ykman() {
    let (root_pem, inter_pem, leaf_pem) = synth_chain();

    let workdir = tempfile::tempdir().unwrap();
    // roots-dir must contain the synthetic root.
    let roots_dir = workdir.path().join("roots");
    fs::create_dir_all(&roots_dir).unwrap();
    fs::write(roots_dir.join("synth-root.pem"), &root_pem).unwrap();

    // Stash leaf + intermediate where the fake ykman can find them.
    let pem_dir = workdir.path().join("pems");
    fs::create_dir_all(&pem_dir).unwrap();
    fs::write(pem_dir.join("leaf.pem"), &leaf_pem).unwrap();
    fs::write(pem_dir.join("inter.pem"), &inter_pem).unwrap();

    // Fake ykman: dispatch on argv to print leaf or intermediate.
    let bin_dir = workdir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let ykman = bin_dir.join("ykman");
    let script = format!(
        "#!/bin/sh\n\
         case \"$3\" in\n\
           attest) cat {leaf} ;;\n\
           export) cat {inter} ;;\n\
           *) echo \"unknown ykman invocation: $*\" >&2; exit 64 ;;\n\
         esac\n",
        leaf = pem_dir.join("leaf.pem").display(),
        inter = pem_dir.join("inter.pem").display(),
    );
    fs::write(&ykman, script).unwrap();
    let mut perm = fs::metadata(&ykman).unwrap().permissions();
    perm.set_mode(0o755);
    fs::set_permissions(&ykman, perm).unwrap();

    let out = workdir.path().join("out");

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let assert = Command::cargo_bin("key-attestation-verifier")
        .unwrap()
        .env("PATH", &path_env)
        .args(["--roots-dir"])
        .arg(&roots_dir)
        .args(["export", "yubikey-piv", "--slot", "9a", "--out"])
        .arg(&out)
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).to_string();
    assert!(stdout.contains("leaf.pem"), "stdout: {stdout}");
    assert!(stdout.contains("intermediate.pem"), "stdout: {stdout}");
    assert!(out.join("leaf.pem").exists());
    assert!(out.join("intermediate.pem").exists());
}

#[test]
fn export_refuses_nonempty_out_without_force() {
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("preexisting"), b"x").unwrap();

    // Use a guaranteed-missing PATH so we fail at ensure_out_dir, not at ykman.
    Command::cargo_bin("key-attestation-verifier")
        .unwrap()
        .env("PATH", "/nonexistent")
        .args(["export", "yubikey-piv", "--slot", "9a", "--out"])
        .arg(&out)
        .assert()
        .failure();
}

/// Manual TPM2 test invocation (requires a real or swtpm device):
///
///     key-attestation-verifier export tpm2 --user-handle 0x81010001 --out /tmp/tpm2-bundle
///
/// Faking the entire tpm2-tools surface (createek/createak/makecredential/
/// activatecredential/certify) hermetically is impractical because the
/// outputs must satisfy actual TPM2 cryptographic invariants that the
/// verifier checks. Run the above on a host with `tpm2-tools` and a TPM
/// (hardware or `swtpm_setup`) available.
#[test]
#[ignore = "requires real TPM + tpm2-tools; run explicitly with `cargo test -- --ignored export_tpm2_real_hardware`"]
fn export_tpm2_real_hardware() {
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");
    Command::cargo_bin("key-attestation-verifier")
        .unwrap()
        .args(["export", "tpm2", "--user-handle", "0x81010001", "--out"])
        .arg(&out)
        .assert()
        .success();
}
