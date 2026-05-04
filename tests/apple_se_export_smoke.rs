//! Smoke test: on Linux, `kav export apple-se` must refuse with a clear
//! Unimplemented message that points the user at the Swift helper. This
//! prevents a future refactor from accidentally trying to shell out to
//! `swift` on non-macOS hosts.

use assert_cmd::Command;

#[test]
#[cfg(not(target_os = "macos"))]
fn export_apple_se_refuses_on_linux() {
    let workdir = tempfile::tempdir().unwrap();
    let out = workdir.path().join("out");

    let assert = Command::cargo_bin("key-attestation-verifier")
        .unwrap()
        .args(["export", "apple-se", "--keychain-tag", "test-tag", "--out"])
        .arg(&out)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
    assert!(
        stderr.contains("apple-se export only on macOS"),
        "expected macOS-only message, got: {stderr}"
    );
    assert!(
        stderr.contains("apple-se-attest.swift"),
        "expected pointer to manual workaround, got: {stderr}"
    );
    // Out dir must not have been created.
    assert!(!out.exists());
}

#[test]
fn swift_helper_script_is_committed() {
    // The Rust side resolves the path via env!("CARGO_MANIFEST_DIR"); the
    // file must exist alongside the crate even on non-macOS.
    let p =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("nix/darwin/apple-se-attest.swift");
    assert!(p.is_file(), "expected committed: {}", p.display());
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.contains("SecKeyCreateAttestation"));
    assert!(text.contains("--label"));
    assert!(text.contains("--out"));
}
