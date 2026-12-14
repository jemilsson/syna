//! Hermetic integration tests for `syna check-github`.
//!
//! A local in-process HTTP server (wiremock on loopback) serves fake
//! `.keys` responses; the binary is invoked with `--base-url` pointing
//! at it. No live network, no DNS. Covers: untracked key, unproven
//! (waiver-only) key, attested+tracked key (no warning), and a fetch
//! failure for one user.

use assert_cmd::Command;
use base64::Engine as _;
use std::io::Write;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ATTESTED_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACOWNCUgLfpMoQ5eHGA4OhOYWTIBb+hLA0EPIBbTnbd alice@test";
const WAIVED_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHhOKyre3nhUjQ0bcklu1CaItr4n6BhDt9cX+yw2IkSZ alice@test";

fn bin() -> Command {
    Command::cargo_bin("syna").expect("binary built")
}

/// Mint a syntactically valid ssh-ed25519 line with raw key bytes, for
/// untracked keys the config never mentions.
fn ed_line(seed: u8) -> String {
    let mut blob = Vec::new();
    let ty = b"ssh-ed25519";
    blob.extend_from_slice(&(ty.len() as u32).to_be_bytes());
    blob.extend_from_slice(ty);
    let key = [seed; 32];
    blob.extend_from_slice(&(key.len() as u32).to_be_bytes());
    blob.extend_from_slice(&key);
    format!(
        "ssh-ed25519 {} untracked@test",
        base64::engine::general_purpose::STANDARD.encode(&blob)
    )
}

fn fingerprint_of(line: &str) -> String {
    use sha2::Digest as _;
    let blob = syna::key_policy::extract_ssh_pubkey_blob(line).expect("valid blob");
    let digest = sha2::Sha256::digest(&blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

fn write_config(dir: &std::path::Path, warnings_file: &str) -> std::path::PathBuf {
    let cfg = serde_json::json!({
        "ssh": {
            "enable": true,
            "warningsFile": warnings_file,
            "githubUsers": { "alice": "alice-gh", "bob": "bob-gh" },
            "userKeys": {
                "alice": [
                    { "key": ATTESTED_KEY, "attestation": "/tmp/alice.syna" },
                    { "key": WAIVED_KEY, "waiver": { "justification": "offline", "expires": "2099-01-01" } }
                ]
            }
        }
    });
    let path = dir.join("policy.json");
    let mut f = std::fs::File::create(&path).unwrap();
    writeln!(f, "{cfg}").unwrap();
    path
}

#[tokio::test]
async fn check_github_warns_untracked_unproven_and_fetch_failure() {
    let server = MockServer::start().await;
    let untracked = ed_line(7);
    // alice-gh publishes: her attested key (different comment, must not
    // warn), her waived key (unproven only), and an untracked key
    // (untracked + unproven).
    let body = format!(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACOWNCUgLfpMoQ5eHGA4OhOYWTIBb+hLA0EPIBbTnbd other@host\n{WAIVED_KEY}\n{untracked}\n"
    );
    Mock::given(method("GET"))
        .and(path("/alice-gh.keys"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;
    // bob-gh: fetch failure (404). Must be a warning line, not a crash.
    Mock::given(method("GET"))
        .and(path("/bob-gh.keys"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let warnings_path = dir.path().join("ssh.warnings");
    let config = write_config(dir.path(), warnings_path.to_str().unwrap());

    let assert = bin()
        .args([
            "check-github",
            "--config",
            config.to_str().unwrap(),
            "--base-url",
            &server.uri(),
            "--write-warnings",
        ])
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();

    // Untracked key: both kinds, with user, login, key type, fingerprint.
    let untracked_fp = fingerprint_of(&untracked);
    assert!(
        stdout.contains(&format!(
            "github_untracked user=alice login=alice-gh key_type=ssh-ed25519 fingerprint={untracked_fp}"
        )),
        "stdout missing untracked line:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(&format!(
            "github_unproven user=alice login=alice-gh key_type=ssh-ed25519 fingerprint={untracked_fp}"
        )),
        "stdout missing unproven-undtracked line:\n{stdout}"
    );
    // Waived configured key: unproven only, never untracked.
    let waived_fp = fingerprint_of(WAIVED_KEY);
    assert!(
        stdout.contains(&format!(
            "github_unproven user=alice login=alice-gh key_type=ssh-ed25519 fingerprint={waived_fp}"
        )),
        "stdout missing unproven-waived line:\n{stdout}"
    );
    assert!(
        !stdout.contains(&format!("github_untracked user=alice login=alice-gh key_type=ssh-ed25519 fingerprint={waived_fp}")),
        "waived key must not warn untracked:\n{stdout}"
    );
    // Attested + tracked key: no warning at all (its fingerprint must
    // not appear on any warning line).
    let attested_fp = fingerprint_of(ATTESTED_KEY);
    assert!(
        !stdout.contains(&attested_fp),
        "attested key must not warn:\n{stdout}"
    );
    // Fetch failure for bob: one warning line, exit stayed 0.
    assert!(
        stdout.contains("github_fetch_failed user=bob login=bob-gh"),
        "stdout missing fetch_failed line:\n{stdout}"
    );

    // --write-warnings landed the same lines in the configured file.
    let written = std::fs::read_to_string(&warnings_path).unwrap();
    assert!(written.contains("github_untracked user=alice"), "{written}");
    assert!(
        written.contains("github_fetch_failed user=bob"),
        "{written}"
    );
}

#[tokio::test]
async fn check_github_no_warnings_when_all_attested() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/alice-gh.keys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("{ATTESTED_KEY}\nextra-comment-line\n")),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/bob-gh.keys"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        dir.path().join("ssh.warnings").to_str().unwrap(),
    );

    let assert = bin()
        .args([
            "check-github",
            "--config",
            config.to_str().unwrap(),
            "--base-url",
            &server.uri(),
        ])
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(
        !stdout.contains("WARN:"),
        "expected no warnings, got:\n{stdout}"
    );
}

#[tokio::test]
async fn check_github_unreadable_config_is_hard_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.json");
    bin()
        .args([
            "check-github",
            "--config",
            missing.to_str().unwrap(),
            "--base-url",
            "http://127.0.0.1:9",
        ])
        .assert()
        .failure();
}
