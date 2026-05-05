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
    // OpenPGP key origin (1.3.6.1.4.1.41482.3.8) = 0x01 (Generated). Required
    // by REQ_OPENPGP_STRONG; harmless for yubikey_piv.
    leaf_params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 8],
            vec![0x01],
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

#[test]
fn export_openpgp_auto_fetches_intermediate() {
    // Synthetic chain: root -> intermediate -> leaf, all rcgen.
    let (root_pem, inter_pem, leaf_pem) = synth_chain();
    // Decode intermediate to DER and hex-encode for the fake
    // gpg-connect-agent's "D " line emission.
    let inter_der = pem_to_der(&inter_pem);
    let inter_hex = hex_uppercase(&inter_der);

    let workdir = tempfile::tempdir().unwrap();
    let roots_dir = workdir.path().join("roots");
    fs::create_dir_all(&roots_dir).unwrap();
    fs::write(roots_dir.join("synth-root.pem"), &root_pem).unwrap();

    let pem_dir = workdir.path().join("pems");
    fs::create_dir_all(&pem_dir).unwrap();
    fs::write(pem_dir.join("leaf.pem"), &leaf_pem).unwrap();

    let bin_dir = workdir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Fake gpg-card: respond to `attest --key X` (no-op) and `list` (emit a
    // 40-char hex fingerprint). The Rust code uses positional argv parsing
    // (`$1 == attest` or `$1 == list`).
    let gpg_card = bin_dir.join("gpg-card");
    let gpg_card_script = "#!/bin/sh\n\
         case \"$1\" in\n\
           attest) exit 0 ;;\n\
           list) echo 'Key Reference: 0123456789ABCDEF0123456789ABCDEF01234567' ;;\n\
           *) exit 64 ;;\n\
         esac\n";
    write_executable(&gpg_card, gpg_card_script);

    // Fake gpg: `--export-attestations <fpr>` -> emit leaf PEM.
    let gpg = bin_dir.join("gpg");
    let gpg_script = format!(
        "#!/bin/sh\n\
         case \"$1\" in\n\
           --export-attestations) cat {leaf} ;;\n\
           *) exit 64 ;;\n\
         esac\n",
        leaf = pem_dir.join("leaf.pem").display(),
    );
    write_executable(&gpg, &gpg_script);

    // Fake gpg-connect-agent: emit Assuan-style D lines with the hex DER,
    // chunked across multiple lines to exercise the multi-line accumulator.
    let gca = bin_dir.join("gpg-connect-agent");
    // Chunk the hex into ~60-char pieces to force multi-line.
    let mut chunked = String::new();
    let mut i = 0;
    while i < inter_hex.len() {
        let j = (i + 60).min(inter_hex.len());
        chunked.push_str(&format!("echo 'D {}'\n", &inter_hex[i..j]));
        i = j;
    }
    let gca_script = format!(
        "#!/bin/sh\n\
         echo 'S SERIALNO D2760001240100000000000000000000'\n\
         echo 'OK'\n\
         {chunked}\n\
         echo 'OK'\n"
    );
    write_executable(&gca, &gca_script);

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
        .args(["export", "openpgp", "--key-ref", "OPENPGP.1", "--out"])
        .arg(&out)
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).to_string();
    assert!(stdout.contains("leaf.pem"), "stdout: {stdout}");
    assert!(
        stdout.contains("intermediate.pem"),
        "expected intermediate.pem in stdout (auto-fetch path), got: {stdout}"
    );
    assert!(out.join("leaf.pem").exists());
    assert!(out.join("intermediate.pem").exists());

    // Round-trip: the written intermediate should hex-decode-equal to the
    // synthetic intermediate DER (i.e., we did not garble it during
    // Assuan parsing or PEM wrapping).
    let written_pem = std::fs::read_to_string(out.join("intermediate.pem")).unwrap();
    let written_der = pem_to_der(&written_pem);
    assert_eq!(
        written_der, inter_der,
        "intermediate DER round-trip mismatch"
    );
}

fn pem_to_der(pem: &str) -> Vec<u8> {
    use base64::Engine as _;
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .expect("pem base64")
}

fn hex_uppercase(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{byte:02X}"));
    }
    s
}

fn write_executable(path: &std::path::Path, script: &str) {
    fs::write(path, script).unwrap();
    let mut perm = fs::metadata(path).unwrap().permissions();
    perm.set_mode(0o755);
    fs::set_permissions(path, perm).unwrap();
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
