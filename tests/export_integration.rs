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

    let assert = Command::cargo_bin("syna")
        .unwrap()
        .env("PATH", &path_env)
        .args(["--roots-dir"])
        .arg(&roots_dir)
        .args(["--classical-min-ecc-bits", "256"])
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
    Command::cargo_bin("syna")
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

    let assert = Command::cargo_bin("syna")
        .unwrap()
        .env("PATH", &path_env)
        .args(["--roots-dir"])
        .arg(&roots_dir)
        .args(["--classical-min-ecc-bits", "256"])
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
///     syna export tpm2 --user-handle 0x81010001 --out /tmp/tpm2-bundle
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
    Command::cargo_bin("syna")
        .unwrap()
        .args(["export", "tpm2", "--user-handle", "0x81010001", "--out"])
        .arg(&out)
        .assert()
        .success();
}

// -- fafnir IPC adapter ----------------------------------------------------

/// Run a one-shot fake fafnir tpm-ops.sock that accepts a single
/// `{"kind":"Attest"}` request and returns whatever JSON `response` produces.
/// Returns the socket path; the server thread exits after one connection.
fn spawn_fake_fafnir<F: FnOnce() -> serde_json::Value + Send + 'static>(
    response: F,
) -> (
    std::path::PathBuf,
    tempfile::TempDir,
    std::thread::JoinHandle<()>,
) {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("tpm-ops.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).unwrap();
        let n = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).unwrap();
        // Sanity-check the request (best-effort, don't fail the test on it).
        let _ = std::str::from_utf8(&body)
            .ok()
            .map(|s| assert!(s.contains("Attest"), "got: {s}"));
        let resp = response();
        let resp_bytes = serde_json::to_vec(&resp).unwrap();
        let resp_len = (resp_bytes.len() as u32).to_be_bytes();
        stream.write_all(&resp_len).unwrap();
        stream.write_all(&resp_bytes).unwrap();
        stream.flush().unwrap();
    });
    (sock, dir, handle)
}

#[test]
fn export_fafnir_relays_fafnir_error() {
    let (sock, _dir, handle) =
        spawn_fake_fafnir(|| serde_json::json!({"kind": "Error", "message": "TPM is locked"}));
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");
    let assert = Command::cargo_bin("syna")
        .unwrap()
        .args(["export", "fafnir", "--socket"])
        .arg(&sock)
        .args(["--out"])
        .arg(&out)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
    assert!(
        stderr.contains("fafnir refused Attest") && stderr.contains("TPM is locked"),
        "expected daemon-error passthrough, got: {stderr}"
    );
    handle.join().unwrap();
}

#[test]
fn export_fafnir_rejects_unsupported_schema() {
    let (sock, _dir, handle) = spawn_fake_fafnir(|| {
        // Empty fields are fine; the schema-version check fires before any
        // evidence parsing happens.
        serde_json::json!({
            "kind": "AttestationBundle",
            "ek_cert": [], "ak_public": [], "make_credential": [],
            "secret": [], "certify": [], "signature": [], "user_key": [],
            "schema_version": 99,
        })
    });
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");
    let assert = Command::cargo_bin("syna")
        .unwrap()
        .args(["export", "fafnir", "--socket"])
        .arg(&sock)
        .args(["--out"])
        .arg(&out)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
    assert!(
        stderr.contains("schema_version 99 not supported"),
        "expected schema-version rejection, got: {stderr}"
    );
    handle.join().unwrap();
}

#[test]
fn export_fafnir_rejects_invalid_evidence_via_round_trip() {
    // schema_version=1 (accepted by the IPC layer) but all evidence empty;
    // syna's tpm2::verify_bundle then refuses the round-trip and we surface
    // a PolicyViolation. Proves the fail-closed pipeline works.
    let (sock, _dir, handle) = spawn_fake_fafnir(|| {
        serde_json::json!({
            "kind": "AttestationBundle",
            "ek_cert": [], "ak_public": [], "make_credential": [],
            "secret": [], "certify": [], "signature": [], "user_key": [],
            "schema_version": 1,
        })
    });
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");
    let assert = Command::cargo_bin("syna")
        .unwrap()
        .args(["export", "fafnir", "--socket"])
        .arg(&sock)
        .args(["--out"])
        .arg(&out)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
    assert!(
        stderr.contains("round-trip fafnir verify failed"),
        "expected round-trip rejection, got: {stderr}"
    );
    handle.join().unwrap();
}

/// Run a one-shot fake fafnir that captures the request body and replies with
/// `response`. Returns the captured request bytes via the join handle.
fn spawn_fake_fafnir_capture<F: FnOnce() -> serde_json::Value + Send + 'static>(
    response: F,
) -> (
    std::path::PathBuf,
    tempfile::TempDir,
    std::thread::JoinHandle<Vec<u8>>,
) {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("tpm-ops.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).unwrap();
        let n = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).unwrap();
        let resp = response();
        let resp_bytes = serde_json::to_vec(&resp).unwrap();
        let resp_len = (resp_bytes.len() as u32).to_be_bytes();
        stream.write_all(&resp_len).unwrap();
        stream.write_all(&resp_bytes).unwrap();
        stream.flush().unwrap();
        body
    });
    (sock, dir, handle)
}

#[test]
fn list_fafnir_keys_prints_entries() {
    let (sock, _dir, handle) = spawn_fake_fafnir_capture(|| {
        serde_json::json!({
            "kind": "KeyList",
            "keys": [
                {
                    "label": "ecc-p256/decrypt+sign/v1/default",
                    "ssh_pubkey_line": "ecdsa-sha2-nistp256 AAAA fafnir-tpm@host",
                    "ssh_fingerprint_sha256": "deadbeef"
                },
                {
                    "label": "rsa/sign/v1/default",
                    "ssh_pubkey_line": "ssh-rsa AAAA fafnir-tpm@host [rsa]",
                    "ssh_fingerprint_sha256": "feedface"
                }
            ]
        })
    });
    let assert = Command::cargo_bin("syna")
        .unwrap()
        .args(["list-fafnir-keys", "--socket"])
        .arg(&sock)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).to_string();
    assert!(
        stdout.contains("SHA256:deadbeef") && stdout.contains("SHA256:feedface"),
        "expected both fingerprints in output, got: {stdout}"
    );
    let req = handle.join().unwrap();
    let req_s = String::from_utf8_lossy(&req);
    assert!(
        req_s.contains("ListKeys"),
        "expected ListKeys request, got: {req_s}"
    );
}

#[test]
fn export_fafnir_with_key_sends_selector() {
    // Daemon still returns an Error so we don't have to construct a valid
    // bundle; the test only verifies that --key produces a selector field
    // in the request frame.
    let (sock, _dir, handle) = spawn_fake_fafnir_capture(
        || serde_json::json!({"kind": "Error", "message": "intentional"}),
    );
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");
    let _ = Command::cargo_bin("syna")
        .unwrap()
        .args(["export", "fafnir", "--socket"])
        .arg(&sock)
        .args(["--out"])
        .arg(&out)
        .args(["--key", "SHA256:abc123xyz"])
        .assert()
        .failure();
    let req = handle.join().unwrap();
    let req_s = String::from_utf8_lossy(&req);
    assert!(
        req_s.contains("PubkeyFingerprintSha256") && req_s.contains("abc123xyz"),
        "expected selector with stripped fingerprint in request, got: {req_s}"
    );
    // Also ensure the SHA256: prefix was stripped before going on the wire.
    assert!(
        !req_s.contains("SHA256:"),
        "fingerprint should be sent without SHA256: prefix, got: {req_s}"
    );
}

#[test]
fn export_fafnir_without_key_omits_selector() {
    // Backward-compat: no --key means parameterless Attest, matching old daemons.
    let (sock, _dir, handle) = spawn_fake_fafnir_capture(
        || serde_json::json!({"kind": "Error", "message": "intentional"}),
    );
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");
    let _ = Command::cargo_bin("syna")
        .unwrap()
        .args(["export", "fafnir", "--socket"])
        .arg(&sock)
        .args(["--out"])
        .arg(&out)
        .assert()
        .failure();
    let req = handle.join().unwrap();
    let req_s = String::from_utf8_lossy(&req);
    assert_eq!(
        req_s.trim(),
        r#"{"kind":"Attest"}"#,
        "no --key should produce parameterless Attest, got: {req_s}"
    );
}
