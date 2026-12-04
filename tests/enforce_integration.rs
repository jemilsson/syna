//! Integration tests for `--require-user-presence`, `syna check-recipients`,
//! and `syna enforce --config <policy.json>` (SSH user keys, SSH host keys,
//! and age/sops recipients).

use assert_cmd::Command;
use base64::Engine as _;
use bech32::primitives::checksum::Checksum;
use bech32::{ByteIterExt, Fe32IterExt, Hrp};
use der::{Decode, Encode};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384,
};
use syna::bundle::{AttestationBundle, Payload};
use syna::key_policy::spki_to_ssh_wire_blobs;

fn bin() -> Command {
    Command::cargo_bin("syna").expect("binary built")
}

enum TestBech32Unlimited {}

impl Checksum for TestBech32Unlimited {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = 6;
    const GENERATOR_SH: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    const TARGET_RESIDUE: u32 = 1;
}

fn encode_age_recipient(hrp_str: &str, payload: &[u8]) -> String {
    let hrp = Hrp::parse(hrp_str).unwrap();
    payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<TestBech32Unlimited>(&hrp)
        .chars()
        .collect()
}

fn make_ssh_rsa_line(bits: usize) -> String {
    let byte_len = bits.div_ceil(8);
    let top_bit_in_byte = (bits - 1) % 8;
    let mut n = vec![0u8; byte_len];
    n[0] = 1u8 << top_bit_in_byte;
    n[byte_len - 1] |= 1;

    fn write_str(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    fn write_mpint(out: &mut Vec<u8>, be: &[u8]) {
        let mut s = be;
        while s.first() == Some(&0) {
            s = &s[1..];
        }
        if s[0] & 0x80 != 0 {
            out.extend_from_slice(&((s.len() + 1) as u32).to_be_bytes());
            out.push(0);
            out.extend_from_slice(s);
        } else {
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s);
        }
    }

    let mut blob = Vec::new();
    write_str(&mut blob, b"ssh-rsa");
    write_mpint(&mut blob, &[0x01, 0x00, 0x01]);
    write_mpint(&mut blob, &n);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    format!("ssh-rsa {b64} rsa{bits}@test")
}

/// Build a synthetic YubiKey PIV P-384 chain with configurable `pin_policy`
/// (`0x01` = never, `0x02` = once, `0x03` = always) and `touch_policy`
/// (`0x01` = never, `0x02` = always), returning `(bundle, root_pem, ssh_line)`.
fn make_piv_p384_fixture_with_policies(
    pin_policy: u8,
    touch_policy: u8,
) -> (AttestationBundle, String, String) {
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV P-384 Root CA");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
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
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 8],
            vec![pin_policy, touch_policy],
        ));
    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let parsed_leaf = x509_cert::Certificate::from_der(&leaf_der).unwrap();
    let spki_der = parsed_leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();

    let blobs = spki_to_ssh_wire_blobs(&spki_der);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blobs[0]);
    let ssh_line = format!("ecdsa-sha2-nistp384 {b64} p384@test");

    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    (bundle, root_cert.pem(), ssh_line)
}

/// Build a synthetic YubiKey PIV P-384 chain with `pin_policy = 0x02` (once) and
/// configurable `touch_policy` (`0x01` = never, `0x02` = always).
fn make_piv_p384_fixture(touch_policy: u8) -> (AttestationBundle, String, String) {
    make_piv_p384_fixture_with_policies(0x02, touch_policy)
}

/// Build a synthetic YubiKey PIV P-256 chain with configurable touch_policy
/// and return `(bundle, root_pem, spki_der)`.
fn make_piv_p256_fixture(touch_policy: u8) -> (AttestationBundle, String, Vec<u8>) {
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV P-256 Root CA");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root_kp = KeyPair::generate().unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "YubiKey PIV P-256 Attestation 9a");
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x02, 0x03, 0x01, 0x02, 0x04],
        ));
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 3],
            vec![0x05, 0x07, 0x00],
        ));
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 8],
            vec![0x02, touch_policy],
        ));
    let leaf_kp = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let parsed_leaf = x509_cert::Certificate::from_der(&leaf_der).unwrap();
    let spki_der = parsed_leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();

    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    (bundle, root_cert.pem(), spki_der)
}

fn p256_uncompressed_from_spki(spki_der: &[u8]) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::pkcs8::DecodePublicKey;
    let pk = p256::PublicKey::from_public_key_der(spki_der).unwrap();
    pk.to_encoded_point(false).as_bytes().to_vec()
}

fn make_hybrid_ssh_p256_line(spki_der: &[u8]) -> String {
    fn write_ssh_str(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    let q = p256_uncompressed_from_spki(spki_der);
    let fake_mldsa65_pk = vec![0x5Au8; 1952];
    let mut blob = Vec::new();
    write_ssh_str(&mut blob, b"ssh-mldsa65-nistp256");
    write_ssh_str(&mut blob, &fake_mldsa65_pk);
    write_ssh_str(&mut blob, &q);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    format!("ssh-mldsa65-nistp256 {b64} hybrid-p256@test")
}

#[test]
fn require_user_presence_alias_matches_require_touch() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    // Bundle with touch_policy = 0x01 (never)
    let (no_touch_bundle, root_no_touch, _) = make_piv_p384_fixture(0x01);
    std::fs::write(roots_dir.join("root-no-touch.pem"), &root_no_touch).unwrap();
    let no_touch_path = dir.path().join("no-touch.syna");
    no_touch_bundle.write_to(&no_touch_path).unwrap();

    // Bundle with touch_policy = 0x02 (always)
    let (touch_bundle, root_touch, _) = make_piv_p384_fixture(0x02);
    std::fs::write(roots_dir.join("root-touch.pem"), &root_touch).unwrap();
    let touch_path = dir.path().join("touch.syna");
    touch_bundle.write_to(&touch_path).unwrap();

    // Both --require-touch and --require-user-presence reject no-touch bundle (exit 3)
    for flag in ["--require-touch", "--require-user-presence"] {
        bin()
            .args(["--roots-dir"])
            .arg(&roots_dir)
            .arg(flag)
            .arg(&no_touch_path)
            .assert()
            .code(3);

        // Both accept touch-always bundle (exit 0)
        bin()
            .args(["--roots-dir"])
            .arg(&roots_dir)
            .arg(flag)
            .arg(&touch_path)
            .assert()
            .success();
    }
}

#[test]
fn check_recipients_file_and_sops_default_and_grace_period() {
    let dir = tempfile::tempdir().unwrap();

    let age_pq = encode_age_recipient("age1pq", &[0x11u8; 1216]);
    let age_tagpq = encode_age_recipient("age1tagpq", &[0x22u8; 1249]);
    let rsa4096 = make_ssh_rsa_line(4096);
    let age_yk = encode_age_recipient("age1yubikey", &[0x33u8; 37]);

    // 1. Plain recipients.txt with strong keys only -> exit 0
    let strong_file = dir.path().join("strong-recipients.txt");
    std::fs::write(
        &strong_file,
        format!(
            "# PQ and strong classical recipients\n\n{age_pq} # inline comment\n{age_tagpq}\n{rsa4096}\n"
        ),
    )
    .unwrap();

    bin()
        .args(["check-recipients", "--file"])
        .arg(&strong_file)
        .assert()
        .success()
        .stdout(predicates::str::contains("ok:"));

    // 2. Plain recipients.txt containing legacy age1yubikey1 + ssh-ed25519
    let mixed_file = dir.path().join("mixed-recipients.txt");
    std::fs::write(
        &mixed_file,
        format!("{age_pq}\n{age_yk} # legacy yubikey\nssh-ed25519 AAAAtest legacy@host\n"),
    )
    .unwrap();

    // Without grace period -> exit 3
    bin()
        .args(["check-recipients", "--file"])
        .arg(&mixed_file)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("FAIL:"));

    // Before --key-policy-enforce-after -> exit 0 + WARN:
    bin()
        .args([
            "--key-policy-enforce-after",
            "2027-01-01",
            "--at",
            "2026-12-04",
            "check-recipients",
            "--file",
        ])
        .arg(&mixed_file)
        .assert()
        .success()
        .stderr(predicates::str::contains("WARN: key_policy_violation:"));

    // After --key-policy-enforce-after -> exit 3
    bin()
        .args([
            "--key-policy-enforce-after",
            "2027-01-01",
            "--at",
            "2027-01-02",
            "check-recipients",
            "--file",
        ])
        .arg(&mixed_file)
        .assert()
        .code(3);

    // 3. .sops.yaml with anchors/aliases, multiline, comments
    let sops_strong = dir.path().join("strong.sops.yaml");
    std::fs::write(
        &sops_strong,
        format!(
            "# ignored comment: {age_yk}\nkeys:\n  - &alice {age_pq}\n  - &host {age_tagpq}\ncreation_rules:\n  - path_regex: secrets/.*\\.yaml$\n    key_groups:\n      - age:\n          - *alice\n          - *host\n"
        ),
    )
    .unwrap();

    bin()
        .args(["--json", "check-recipients", "--sops"])
        .arg(&sops_strong)
        .assert()
        .success()
        .stdout(predicates::str::contains("\"ok\":true"))
        .stdout(predicates::str::contains("\"total\":2"));

    let sops_legacy = dir.path().join("legacy.sops.yaml");
    std::fs::write(
        &sops_legacy,
        format!("creation_rules:\n  - age: >-\n      {age_pq},\n      {age_yk}\n"),
    )
    .unwrap();

    // Before cutoff: warns and exits 0
    bin()
        .args([
            "--key-policy-enforce-after",
            "2027-01-01",
            "--at",
            "2026-12-04",
            "check-recipients",
            "--sops",
        ])
        .arg(&sops_legacy)
        .assert()
        .success()
        .stderr(predicates::str::contains("WARN: key_policy_violation:"));

    // After cutoff: fails with exit 3
    bin()
        .args([
            "--key-policy-enforce-after",
            "2027-01-01",
            "--at",
            "2027-01-02",
            "check-recipients",
            "--sops",
        ])
        .arg(&sops_legacy)
        .assert()
        .code(3);
}

#[test]
fn enforce_ssh_filter_keys_live_and_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    // Valid attested P-384 key
    let (p384_bundle, p384_root, p384_ssh) = make_piv_p384_fixture(0x02);
    std::fs::write(roots_dir.join("p384-root.pem"), &p384_root).unwrap();
    let p384_bundle_path = dir.path().join("alice-p384.syna");
    p384_bundle.write_to(&p384_bundle_path).unwrap();

    // Valid attested hybrid ssh-mldsa65-nistp256 key (classical P-256 bound to PIV bundle)
    let (p256_bundle, p256_root, p256_spki) = make_piv_p256_fixture(0x02);
    std::fs::write(roots_dir.join("p256-root.pem"), &p256_root).unwrap();
    let p256_bundle_path = dir.path().join("alice-hybrid.syna");
    p256_bundle.write_to(&p256_bundle_path).unwrap();
    let hybrid_ssh = make_hybrid_ssh_p256_line(&p256_spki);

    // Valid non-expired waiver for strong RSA-4096 recovery key
    let rsa4096_ssh = make_ssh_rsa_line(4096);
    // Expired waiver key (should be excluded/revoked)
    let expired_ssh = make_ssh_rsa_line(4096).replace("rsa4096@test", "expired@test");
    // Active waiver but weak RSA-2048 key (should be excluded/revoked by key_policy)
    let weak_rsa2048_ssh = make_ssh_rsa_line(2048);

    let out_dir = dir.path().join("authorized_keys.d");
    let warnings_file = dir.path().join("ssh.warnings");

    let policy = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": out_dir,
            "warnings_file": warnings_file,
            "policy": {
                "require_user_presence": true,
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": p384_ssh,
                        "attestation": "alice-p384.syna"
                    },
                    {
                        "key": hybrid_ssh,
                        "attestation": "alice-hybrid.syna"
                    },
                    {
                        "key": rsa4096_ssh,
                        "waiver": {
                            "justification": "offline break-glass key",
                            "expires": "2027-06-01"
                        }
                    },
                    {
                        "key": expired_ssh,
                        "waiver": {
                            "justification": "old temporary key",
                            "expires": "2026-01-01"
                        }
                    },
                    {
                        "key": weak_rsa2048_ssh,
                        "waiver": {
                            "justification": "legacy appliance",
                            "expires": "2027-06-01"
                        }
                    }
                ]
            }
        }
    });

    let config_path = dir.path().join("policy.json");
    std::fs::write(&config_path, serde_json::to_string_pretty(&policy).unwrap()).unwrap();

    // --dry-run must exit 3 because keys would be revoked, and must NOT write files
    bin()
        .args(["--at", "2026-12-04", "enforce", "--dry-run", "--config"])
        .arg(&config_path)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("REVOKED:"));
    assert!(!out_dir.exists(), "dry-run must not create output_dir");
    assert!(
        !warnings_file.exists(),
        "dry-run must not write warnings_file"
    );

    // Live run in filter-keys mode exits 0 and writes filtered authorized_keys + warnings
    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&config_path)
        .assert()
        .success()
        .stdout(predicates::str::contains("users_written=1"));

    let alice_keys = std::fs::read_to_string(out_dir.join("alice")).unwrap();
    assert!(
        alice_keys.contains(&p384_ssh),
        "attested P-384 key must be present"
    );
    assert!(
        alice_keys.contains(&hybrid_ssh),
        "attested hybrid ssh-mldsa65-nistp256 key must be present"
    );
    assert!(
        alice_keys.contains(&rsa4096_ssh),
        "valid waived RSA-4096 key must be present"
    );
    assert!(
        !alice_keys.contains(&expired_ssh),
        "expired-waiver key must be excluded"
    );
    assert!(
        !alice_keys.contains(&weak_rsa2048_ssh),
        "weak RSA-2048 key must be excluded"
    );

    let warnings = std::fs::read_to_string(&warnings_file).unwrap();
    assert!(warnings.contains("unattestable_user_key_exempt user=alice"));
    assert!(warnings.contains("revoked_expired_waiver"));
    assert!(warnings.contains("revoked_key_policy"));
}

#[test]
fn enforce_ssh_fail_unit_rejects_expired_waiver_and_bad_attestation() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    // Case 1: expired waiver in fail-unit mode -> exit 3
    let policy_expired = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "fail-unit",
            "warnings_file": dir.path().join("w1.warnings"),
            "user_keys": {
                "bob": [
                    {
                        "key": make_ssh_rsa_line(4096),
                        "waiver": {
                            "justification": "expired",
                            "expires": "2025-01-01"
                        }
                    }
                ]
            }
        }
    });
    let cfg1 = dir.path().join("fail-expired.json");
    std::fs::write(&cfg1, serde_json::to_string(&policy_expired).unwrap()).unwrap();
    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg1)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("FAIL:"));

    // Case 2: failed attestation (untrusted root / wrong pubkey) in fail-unit mode -> exit 3
    let (bundle, _untrusted_root, ssh_line) = make_piv_p384_fixture(0x02);
    let bundle_path = dir.path().join("untrusted.syna");
    bundle.write_to(&bundle_path).unwrap();

    let policy_bad_att = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "fail-unit",
            "warnings_file": dir.path().join("w2.warnings"),
            "policy": {
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "bob": [
                    {
                        "key": ssh_line,
                        "attestation": "untrusted.syna"
                    }
                ]
            }
        }
    });
    let cfg2 = dir.path().join("fail-att.json");
    std::fs::write(&cfg2, serde_json::to_string(&policy_bad_att).unwrap()).unwrap();
    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg2)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("FAIL:"));
}

#[test]
fn enforce_host_keys_policy_attestation_and_no_touch_inheritance() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    // Host key attested with touch_policy = 0x01 (NO touch), while ssh.policy has require_touch = true.
    // Because host_keys.policy is None, it inherits ssh.policy with require_touch=false & require_uv=false!
    let (hk_bundle, hk_root, hk_ssh_line) = make_piv_p384_fixture(0x01);
    std::fs::write(roots_dir.join("hk-root.pem"), &hk_root).unwrap();
    let hk_bundle_path = dir.path().join("host-p384.syna");
    hk_bundle.write_to(&hk_bundle_path).unwrap();

    let host_key_priv = dir.path().join("ssh_host_ecdsa_p384_key");
    let host_key_pub = dir.path().join("ssh_host_ecdsa_p384_key.pub");
    std::fs::write(&host_key_pub, format!("{hk_ssh_line}\n")).unwrap();

    // 1. Valid host key with require_attestation=true and ssh.policy.require_touch=true -> succeeds!
    let cfg_ok = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": dir.path().join("ak"),
            "warnings_file": dir.path().join("hk.warnings"),
            "policy": {
                "require_touch": true,
                "require_user_verification": true,
                "trusted_roots_dir": "roots"
            },
            "host_keys": {
                "enable": true,
                "check_key_policy": true,
                "require_attestation": true,
                "configured_paths": [host_key_priv],
                "entries": [
                    {
                        "path": host_key_priv,
                        "attestation": "host-p384.syna"
                    }
                ]
            }
        }
    });
    let cfg_ok_path = dir.path().join("hk-ok.json");
    std::fs::write(&cfg_ok_path, serde_json::to_string_pretty(&cfg_ok).unwrap()).unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_ok_path)
        .assert()
        .success();

    // 2. Missing entry in host_keys.entries when require_attestation=true -> fails (exit 3)
    let cfg_missing = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "output_dir": dir.path().join("ak2"),
            "warnings_file": dir.path().join("hk2.warnings"),
            "policy": {
                "trusted_roots_dir": "roots"
            },
            "host_keys": {
                "enable": true,
                "check_key_policy": true,
                "require_attestation": true,
                "configured_paths": [host_key_priv],
                "entries": []
            }
        }
    });
    let cfg_missing_path = dir.path().join("hk-missing.json");
    std::fs::write(
        &cfg_missing_path,
        serde_json::to_string(&cfg_missing).unwrap(),
    )
    .unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_missing_path)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("missing attestation or waiver"));

    // 3. Weak host key detected by check_key_policy (even in filter-keys mode, host key failure fails unit!)
    let weak_hk_priv = dir.path().join("ssh_host_ed25519_key");
    let weak_hk_pub = dir.path().join("ssh_host_ed25519_key.pub");
    std::fs::write(&weak_hk_pub, "ssh-ed25519 AAAAtest host@weak\n").unwrap();

    let cfg_weak = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": dir.path().join("ak3"),
            "warnings_file": dir.path().join("hk3.warnings"),
            "host_keys": {
                "enable": true,
                "check_key_policy": true,
                "require_attestation": false,
                "configured_paths": [weak_hk_priv]
            }
        }
    });
    let cfg_weak_path = dir.path().join("hk-weak.json");
    std::fs::write(&cfg_weak_path, serde_json::to_string(&cfg_weak).unwrap()).unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_weak_path)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("key_policy_violation"));
}

#[test]
fn enforce_recipients_sops_bidirectional_and_bound_age1tagpq() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    // Build a P-256 PIV bundle + bound age1tagpq1... recipient (1184B ML-KEM-768 || 65B uncompressed P-256)
    let (bundle, root_pem, spki_der) = make_piv_p256_fixture(0x02);
    std::fs::write(roots_dir.join("piv-p256-root.pem"), &root_pem).unwrap();
    let bundle_path = dir.path().join("alice-tagpq.syna");
    bundle.write_to(&bundle_path).unwrap();

    let q65 = p256_uncompressed_from_spki(&spki_der);
    let mut payload = vec![0x33u8; 1184];
    payload.extend_from_slice(&q65);
    let bound_tagpq = encode_age_recipient("age1tagpq", &payload);

    // A second host recipient covered by a valid waiver (age1pq1... passes default KeyPolicy)
    let waived_pq = encode_age_recipient("age1pq", &[0x44u8; 1216]);

    // Matching .sops.yaml
    let sops_path = dir.path().join(".sops.yaml");
    std::fs::write(
        &sops_path,
        format!(
            "keys:\n  - &alice {bound_tagpq}\n  - &host1 {waived_pq}\ncreation_rules:\n  - path_regex: .*\\.yaml$\n    key_groups:\n      - age:\n          - *alice\n          - *host1\n"
        ),
    )
    .unwrap();

    let warnings_file = dir.path().join("recipients.warnings");
    let cfg_ok = serde_json::json!({
        "recipients": {
            "enable": true,
            "level": "fail",
            "warnings_file": warnings_file,
            "policy": {
                "trusted_roots_dir": "roots"
            },
            "sops_file": ".sops.yaml",
            "user_recipients": [
                {
                    "name": "alice",
                    "recipient": bound_tagpq,
                    "attestation": "alice-tagpq.syna"
                }
            ],
            "host_recipients": [
                {
                    "name": "host1",
                    "recipient": waived_pq,
                    "waiver": {
                        "justification": "host PQ age key without TPM attestation",
                        "expires": "2027-06-01"
                    }
                }
            ]
        }
    });
    let cfg_ok_path = dir.path().join("recip-ok.json");
    std::fs::write(&cfg_ok_path, serde_json::to_string_pretty(&cfg_ok).unwrap()).unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_ok_path)
        .assert()
        .success();

    let warn_text = std::fs::read_to_string(&warnings_file).unwrap();
    assert!(warn_text.contains("unattestable_age_recipient_exempt"));
    assert!(warn_text.contains("name=host1"));

    // Bidirectional check 1: extra undeclared recipient in .sops.yaml -> fails (exit 3)
    let extra_pq = encode_age_recipient("age1pq", &[0x77u8; 1216]);
    let sops_extra = dir.path().join("extra.sops.yaml");
    std::fs::write(
        &sops_extra,
        format!("creation_rules:\n  - age: {bound_tagpq},{waived_pq},{extra_pq}\n"),
    )
    .unwrap();
    let mut cfg_extra = cfg_ok.clone();
    cfg_extra["recipients"]["sops_file"] = serde_json::json!("extra.sops.yaml");
    let cfg_extra_path = dir.path().join("recip-extra.json");
    std::fs::write(&cfg_extra_path, serde_json::to_string(&cfg_extra).unwrap()).unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_extra_path)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("undeclared recipient"));

    // Bidirectional check 2: declared recipient missing from .sops.yaml -> fails (exit 3)
    let sops_missing = dir.path().join("missing.sops.yaml");
    std::fs::write(
        &sops_missing,
        format!("creation_rules:\n  - age: {bound_tagpq}\n"),
    )
    .unwrap();
    let mut cfg_missing = cfg_ok.clone();
    cfg_missing["recipients"]["sops_file"] = serde_json::json!("missing.sops.yaml");
    let cfg_missing_path = dir.path().join("recip-missing.json");
    std::fs::write(
        &cfg_missing_path,
        serde_json::to_string(&cfg_missing).unwrap(),
    )
    .unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_missing_path)
        .assert()
        .code(3)
        .stderr(predicates::str::contains(
            "declared recipient missing from file",
        ));

    // Mismatched attestation bundle for age1tagpq1... -> fails (exit 3)
    let (other_bundle, other_root, _) = make_piv_p256_fixture(0x02);
    std::fs::write(roots_dir.join("other-root.pem"), &other_root).unwrap();
    let other_bundle_path = dir.path().join("other-tagpq.syna");
    other_bundle.write_to(&other_bundle_path).unwrap();

    let mut cfg_mismatch = cfg_ok.clone();
    cfg_mismatch["recipients"]["user_recipients"][0]["attestation"] =
        serde_json::json!("other-tagpq.syna");
    let cfg_mismatch_path = dir.path().join("recip-mismatch.json");
    std::fs::write(
        &cfg_mismatch_path,
        serde_json::to_string(&cfg_mismatch).unwrap(),
    )
    .unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_mismatch_path)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("attestation failed"));
}

/// Build a synthetic YubiKey PIV P-384 chain with optional Yubico FIPS OID
/// `1.3.6.1.4.1.41482.3.10`.
fn make_piv_p384_fips_fixture(with_fips_oid: bool) -> (AttestationBundle, String, String) {
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV FIPS P-384 Root CA");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "YubiKey PIV Attestation 9a");
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x02, 0x03, 0x01, 0x02, 0x09],
        ));
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 3],
            vec![0x05, 0x07, 0x00],
        ));
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 8],
            vec![0x02, 0x02],
        ));
    if with_fips_oid {
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 41482, 3, 10],
                vec![0x05, 0x00],
            ));
    }
    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let parsed_leaf = x509_cert::Certificate::from_der(&leaf_der).unwrap();
    let spki_der = parsed_leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();

    let blobs = spki_to_ssh_wire_blobs(&spki_der);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blobs[0]);
    let ssh_line = format!("ecdsa-sha2-nistp384 {b64} p384-fips@test");

    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    (bundle, root_cert.pem(), ssh_line)
}

/// Build a synthetic OpenPGP P-384 attestation bundle (non-PIV family).
fn make_openpgp_p384_fixture() -> (AttestationBundle, String) {
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test Yubico PIV OpenPGP Root CA");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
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
    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();

    let bundle = AttestationBundle::new(Payload::OpenPgp {
        leaf: leaf_cert.der().to_vec(),
        intermediates: vec![],
        ssh_pubkey: None,
    });
    (bundle, root_cert.pem())
}

#[test]
fn require_fips_fails_closed_on_non_fips_piv_and_openpgp_and_accepts_fips_piv() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    let (non_fips_piv, root_non_fips, _) = make_piv_p384_fips_fixture(false);
    std::fs::write(roots_dir.join("piv-non-fips.pem"), &root_non_fips).unwrap();
    let non_fips_path = dir.path().join("piv-non-fips.syna");
    non_fips_piv.write_to(&non_fips_path).unwrap();

    let (fips_piv, root_fips, _) = make_piv_p384_fips_fixture(true);
    std::fs::write(roots_dir.join("piv-fips.pem"), &root_fips).unwrap();
    let fips_path = dir.path().join("piv-fips.syna");
    fips_piv.write_to(&fips_path).unwrap();

    let (openpgp_bundle, root_openpgp) = make_openpgp_p384_fixture();
    std::fs::write(roots_dir.join("openpgp.pem"), &root_openpgp).unwrap();
    let openpgp_path = dir.path().join("openpgp.syna");
    openpgp_bundle.write_to(&openpgp_path).unwrap();

    // Baseline: OpenPGP bundle verifies cleanly without --require-fips.
    bin()
        .args(["--roots-dir"])
        .arg(&roots_dir)
        .arg(&openpgp_path)
        .assert()
        .success();

    // Fail-closed: OpenPGP bundle fails under --require-fips AND --profile fips-140-3.
    for args in [vec!["--require-fips"], vec!["--profile", "fips-140-3"]] {
        bin()
            .args(["--roots-dir"])
            .arg(&roots_dir)
            .args(&args)
            .arg(&openpgp_path)
            .assert()
            .code(3)
            .stderr(predicates::str::contains(
                "did not cryptographically prove FIPS 140",
            ));

        // Non-FIPS YubiKey PIV fails under both --require-fips and --profile fips-140-3.
        bin()
            .args(["--roots-dir"])
            .arg(&roots_dir)
            .args(&args)
            .arg(&non_fips_path)
            .assert()
            .code(3)
            .stderr(predicates::str::contains("require_fips"));

        // FIPS YubiKey PIV carrying OID 1.3.6.1.4.1.41482.3.10 succeeds under both.
        bin()
            .args(["--roots-dir"])
            .arg(&roots_dir)
            .args(&args)
            .arg(&fips_path)
            .assert()
            .success();
    }
}

#[test]
fn cli_check_key_profiles_and_explicit_overrides() {
    let rsa2048 = make_ssh_rsa_line(2048);
    let rsa3072 = make_ssh_rsa_line(3072);
    let rsa4096 = make_ssh_rsa_line(4096);
    let age_native = encode_age_recipient("age", &[0x11u8; 32]);
    let age_pq = encode_age_recipient("age1pq", &[0x22u8; 1216]);
    let age_tagpq = encode_age_recipient("age1tagpq", &[0x33u8; 1249]);

    // 1. cnsa-2.0
    for ok_key in [
        "ssh-mldsa87 AAAAtest",
        "ssh-mldsa87-nistp384 AAAAtest",
        "ssh-mldsa87-rsa4096 AAAAtest",
        "ecdsa-sha2-nistp384 AAAAtest",
        rsa4096.as_str(),
    ] {
        bin()
            .args(["check-key", "--profile", "cnsa-2.0", ok_key])
            .assert()
            .success();
    }
    for bad_key in [
        "ssh-mldsa44-ed25519 AAAAtest",
        "ssh-mldsa65-nistp256 AAAAtest",
        age_pq.as_str(),
        age_tagpq.as_str(),
        "ssh-ed25519 AAAAtest",
    ] {
        bin()
            .args(["check-key", "--profile", "cnsa-2.0", bad_key])
            .assert()
            .code(3);
    }

    // 2. fips-140-3
    for ok_key in [
        "ecdsa-sha2-nistp256 AAAAtest",
        "ecdsa-sha2-nistp384 AAAAtest",
        "ssh-ed25519 AAAAtest",
        rsa3072.as_str(),
        rsa4096.as_str(),
        age_tagpq.as_str(),
        "ssh-mldsa44-ed25519 AAAAtest",
    ] {
        bin()
            .args(["check-key", "--profile", "fips-140-3", ok_key])
            .assert()
            .success();
    }
    for bad_key in [
        age_native.as_str(),
        age_pq.as_str(),
        rsa2048.as_str(),
        "ssh-mldsa87 AAAAtest",
    ] {
        bin()
            .args(["check-key", "--profile", "fips-140-3", bad_key])
            .assert()
            .code(3);
    }

    // 3. bsi-tr-02102
    for ok_key in [
        rsa3072.as_str(),
        "ecdsa-sha2-nistp256 AAAAtest",
        "ssh-mldsa65-nistp256 AAAAtest",
        age_tagpq.as_str(),
    ] {
        bin()
            .args(["check-key", "--profile", "bsi-tr-02102", ok_key])
            .assert()
            .success();
    }
    for bad_key in [
        "ssh-mldsa44-ed25519 AAAAtest",
        "ssh-mldsa87 AAAAtest",
        rsa2048.as_str(),
    ] {
        bin()
            .args(["check-key", "--profile", "bsi-tr-02102", bad_key])
            .assert()
            .code(3);
    }

    // 4. pq-hybrid-only
    for ok_key in [
        age_tagpq.as_str(),
        age_pq.as_str(),
        "ssh-mldsa44-ed25519 AAAAtest",
    ] {
        bin()
            .args(["check-key", "--profile", "pq-hybrid-only", ok_key])
            .assert()
            .success();
    }
    for bad_key in [
        rsa4096.as_str(),
        "ecdsa-sha2-nistp384 AAAAtest",
        "ssh-mldsa87 AAAAtest",
    ] {
        bin()
            .args(["check-key", "--profile", "pq-hybrid-only", bad_key])
            .assert()
            .code(3);
    }

    // 5. Explicit CLI flag override on top of --profile (e.g. grace period on cnsa-2.0)
    bin()
        .args([
            "--profile",
            "cnsa-2.0",
            "--key-policy-enforce-after",
            "2027-03-31",
            "--at",
            "2026-12-04",
            "check-key",
            "ssh-ed25519 AAAAtest",
        ])
        .assert()
        .success()
        .stderr(predicates::str::contains("WARN: key_policy_violation:"));

    bin()
        .args([
            "--profile",
            "cnsa-2.0",
            "--key-policy-enforce-after",
            "2027-03-31",
            "--at",
            "2027-04-01",
            "check-key",
            "ssh-ed25519 AAAAtest",
        ])
        .assert()
        .code(3);

    // Explicit --min-pqc-category and --allowed-curve overrides
    bin()
        .args([
            "--profile",
            "default",
            "--min-pqc-category",
            "3",
            "check-key",
            "ssh-mldsa44-ed25519 AAAAtest",
        ])
        .assert()
        .code(3);
    bin()
        .args([
            "--profile",
            "default",
            "--allowed-curve",
            "P-521",
            "check-key",
            "ecdsa-sha2-nistp384 AAAAtest",
        ])
        .assert()
        .code(3);
}

#[test]
fn enforce_profile_fips_140_3_and_cnsa_2_0_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    let (fips_bundle, fips_root, fips_ssh) = make_piv_p384_fips_fixture(true);
    std::fs::write(roots_dir.join("fips-root.pem"), &fips_root).unwrap();
    let fips_bundle_path = dir.path().join("alice-fips.syna");
    fips_bundle.write_to(&fips_bundle_path).unwrap();

    let (non_fips_bundle, non_fips_root, non_fips_ssh) = make_piv_p384_fips_fixture(false);
    std::fs::write(roots_dir.join("non-fips-root.pem"), &non_fips_root).unwrap();
    let non_fips_bundle_path = dir.path().join("bob-non-fips.syna");
    non_fips_bundle.write_to(&non_fips_bundle_path).unwrap();

    // 1. profile: "fips-140-3" in policy.json fails closed on non-FIPS attestation,
    //    accepts FIPS PIV attestation and RSA-3072 waived key.
    let out_dir = dir.path().join("ak-fips");
    let warn_file = dir.path().join("fips.warnings");
    let rsa3072 = make_ssh_rsa_line(3072);
    let cfg_fips = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": out_dir,
            "warnings_file": warn_file,
            "policy": {
                "profile": "fips-140-3",
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": fips_ssh,
                        "attestation": "alice-fips.syna"
                    },
                    {
                        "key": rsa3072,
                        "waiver": {
                            "justification": "FIPS RSA-3072 recovery",
                            "expires": "2027-06-01"
                        }
                    }
                ],
                "bob": [
                    {
                        "key": non_fips_ssh,
                        "attestation": "bob-non-fips.syna"
                    }
                ]
            }
        }
    });
    let cfg_fips_path = dir.path().join("enforce-fips.json");
    std::fs::write(
        &cfg_fips_path,
        serde_json::to_string_pretty(&cfg_fips).unwrap(),
    )
    .unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_fips_path)
        .assert()
        .success();

    let alice_ak = std::fs::read_to_string(out_dir.join("alice")).unwrap();
    assert!(alice_ak.contains(&fips_ssh), "FIPS PIV key must pass");
    assert!(alice_ak.contains(&rsa3072), "RSA-3072 must pass fips-140-3");

    let bob_ak = std::fs::read_to_string(out_dir.join("bob")).unwrap();
    assert!(
        bob_ak.trim().is_empty(),
        "non-FIPS PIV key must be stripped under fips-140-3"
    );

    // 2. profile: "cnsa-2.0" in policy.json accepts ssh-mldsa87 and rejects ssh-mldsa65-nistp256.
    let cnsa_out = dir.path().join("ak-cnsa");
    let cnsa_warn = dir.path().join("cnsa.warnings");
    let cfg_cnsa = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": cnsa_out,
            "warnings_file": cnsa_warn,
            "policy": {
                "profile": "cnsa-2.0"
            },
            "user_keys": {
                "carol": [
                    {
                        "key": "ssh-mldsa87 AAAAtest carol@cat5",
                        "waiver": {
                            "justification": "pure Cat-5 PQ",
                            "expires": "2027-06-01"
                        }
                    },
                    {
                        "key": "ssh-mldsa65-nistp256 AAAAtest carol@cat3",
                        "waiver": {
                            "justification": "Cat-3 below CNSA 2.0",
                            "expires": "2027-06-01"
                        }
                    }
                ]
            }
        }
    });
    let cfg_cnsa_path = dir.path().join("enforce-cnsa.json");
    std::fs::write(
        &cfg_cnsa_path,
        serde_json::to_string_pretty(&cfg_cnsa).unwrap(),
    )
    .unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_cnsa_path)
        .assert()
        .success();

    let carol_ak = std::fs::read_to_string(cnsa_out.join("carol")).unwrap();
    assert!(carol_ak.contains("ssh-mldsa87 AAAAtest carol@cat5"));
    assert!(!carol_ak.contains("ssh-mldsa65-nistp256"));
}

#[test]
fn enforce_ssh_default_uv_and_per_key_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    // Bundle without PIN/UV (pin_policy = 0x01, touch_policy = 0x02)
    let (no_uv_bundle, no_uv_root, no_uv_ssh) = make_piv_p384_fixture_with_policies(0x01, 0x02);
    std::fs::write(roots_dir.join("no-uv-root.pem"), &no_uv_root).unwrap();
    let no_uv_bundle_path = dir.path().join("no-uv.syna");
    no_uv_bundle.write_to(&no_uv_bundle_path).unwrap();

    // Bundle with PIN/UV (pin_policy = 0x02, touch_policy = 0x02)
    let (uv_bundle, uv_root, uv_ssh) = make_piv_p384_fixture_with_policies(0x02, 0x02);
    std::fs::write(roots_dir.join("uv-root.pem"), &uv_root).unwrap();
    let uv_bundle_path = dir.path().join("uv.syna");
    uv_bundle.write_to(&uv_bundle_path).unwrap();

    // 1. Default SSH user policy (require_user_verification omitted => true):
    //    no-UV bundle fails under fail-unit mode.
    let cfg_default = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "fail-unit",
            "warnings_file": dir.path().join("default.warnings"),
            "policy": {
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": no_uv_ssh,
                        "attestation": "no-uv.syna"
                    }
                ]
            }
        }
    });
    let cfg_default_path = dir.path().join("default.json");
    std::fs::write(
        &cfg_default_path,
        serde_json::to_string_pretty(&cfg_default).unwrap(),
    )
    .unwrap();
    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_default_path)
        .assert()
        .code(3)
        .stderr(predicates::str::contains("FAIL:"));

    // 2. Per-key relaxation require_user_verification=false WITHOUT comment -> fails parse
    let cfg_no_comment = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "warnings_file": dir.path().join("nocomment.warnings"),
            "policy": {
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": no_uv_ssh,
                        "attestation": "no-uv.syna",
                        "require_user_verification": false
                    }
                ]
            }
        }
    });
    let cfg_no_comment_path = dir.path().join("nocomment.json");
    std::fs::write(
        &cfg_no_comment_path,
        serde_json::to_string_pretty(&cfg_no_comment).unwrap(),
    )
    .unwrap();
    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_no_comment_path)
        .assert()
        .failure()
        .stderr(predicates::str::contains("require_user_verification"))
        .stderr(predicates::str::contains("comment"));

    // 3. Blank comment also fails parse
    let cfg_blank_comment = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "warnings_file": dir.path().join("blankcomment.warnings"),
            "policy": {
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": no_uv_ssh,
                        "attestation": "no-uv.syna",
                        "require_user_verification": false,
                        "comment": "   "
                    }
                ]
            }
        }
    });
    let cfg_blank_comment_path = dir.path().join("blankcomment.json");
    std::fs::write(
        &cfg_blank_comment_path,
        serde_json::to_string_pretty(&cfg_blank_comment).unwrap(),
    )
    .unwrap();
    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_blank_comment_path)
        .assert()
        .failure()
        .stderr(predicates::str::contains("comment"));

    // 4. Per-key relaxation WITH comment succeeds, keeps key, and records audit note
    let out_dir = dir.path().join("ak-override");
    let comment_text = "user verification is done through fafnir, but cannot be attested";
    let cfg_ok = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": out_dir,
            "warnings_file": dir.path().join("ok.warnings"),
            "policy": {
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": no_uv_ssh,
                        "attestation": "no-uv.syna",
                        "require_user_verification": false,
                        "comment": comment_text
                    },
                    {
                        "key": uv_ssh,
                        "attestation": "uv.syna"
                    }
                ]
            }
        }
    });
    let cfg_ok_path = dir.path().join("ok.json");
    std::fs::write(&cfg_ok_path, serde_json::to_string_pretty(&cfg_ok).unwrap()).unwrap();

    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_ok_path)
        .assert()
        .success()
        .stderr(predicates::str::contains(
            "NOTE: policy_override user=alice",
        ))
        .stderr(predicates::str::contains(comment_text));

    let alice_ak = std::fs::read_to_string(out_dir.join("alice")).unwrap();
    assert!(alice_ak.contains(&no_uv_ssh));
    assert!(alice_ak.contains(&uv_ssh));

    // Also verify --json output includes `notes`
    bin()
        .args([
            "--json",
            "--at",
            "2026-12-04",
            "enforce",
            "--dry-run",
            "--config",
        ])
        .arg(&cfg_ok_path)
        .assert()
        .success()
        .stdout(predicates::str::contains("\"notes\""))
        .stdout(predicates::str::contains(comment_text));

    // 5. Tightening (ssh.policy require_user_verification=false, entry true without comment)
    //    is enforced and requires no comment.
    let tighten_out = dir.path().join("ak-tighten");
    let cfg_tighten = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": tighten_out,
            "warnings_file": dir.path().join("tighten.warnings"),
            "policy": {
                "require_user_verification": false,
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": no_uv_ssh,
                        "attestation": "no-uv.syna",
                        "require_user_verification": true
                    },
                    {
                        "key": uv_ssh,
                        "attestation": "uv.syna"
                    }
                ]
            }
        }
    });
    let cfg_tighten_path = dir.path().join("tighten.json");
    std::fs::write(
        &cfg_tighten_path,
        serde_json::to_string_pretty(&cfg_tighten).unwrap(),
    )
    .unwrap();
    bin()
        .args(["--at", "2026-12-04", "enforce", "--config"])
        .arg(&cfg_tighten_path)
        .assert()
        .success()
        .stderr(predicates::str::contains(
            "NOTE: policy_override user=alice",
        ));

    let tighten_ak = std::fs::read_to_string(tighten_out.join("alice")).unwrap();
    assert!(
        !tighten_ak.contains(&no_uv_ssh),
        "tightened key without UV must be stripped"
    );
    assert!(tighten_ak.contains(&uv_ssh), "UV-capable key must remain");
}

#[test]
fn cli_format_diagrams_and_markdown_for_enforce_single_and_age() {
    let dir = tempfile::tempdir().unwrap();
    let roots_dir = dir.path().join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();

    // 1. Single-key hybrid SSH verification (passing): P-256 PIV + ssh-mldsa65-nistp256
    let (p256_bundle, p256_root, p256_spki) = make_piv_p256_fixture(0x02);
    std::fs::write(roots_dir.join("p256-root.pem"), &p256_root).unwrap();
    let hybrid_bundle_path = dir.path().join("alice-hybrid.syna");
    p256_bundle.write_to(&hybrid_bundle_path).unwrap();
    let hybrid_ssh = make_hybrid_ssh_p256_line(&p256_spki);

    bin()
        .args([
            "--roots-dir",
            roots_dir.to_str().unwrap(),
            "--require-pubkey-matches",
            &hybrid_ssh,
            "--require-touch",
            "--format",
            "mermaid",
        ])
        .arg(&hybrid_bundle_path)
        .assert()
        .success()
        .stdout(predicates::str::starts_with("flowchart TD\n"))
        .stdout(predicates::str::contains("P-256"))
        .stdout(predicates::str::contains("ML-DSA-65"))
        .stdout(predicates::str::contains("NOT hardware-attested"));

    bin()
        .args([
            "--roots-dir",
            roots_dir.to_str().unwrap(),
            "--require-pubkey-matches",
            &hybrid_ssh,
            "--require-touch",
            "--format",
            "svg",
        ])
        .arg(&hybrid_bundle_path)
        .assert()
        .success()
        .stdout(predicates::str::contains("<svg"))
        .stdout(predicates::str::contains("ML-DSA-65"))
        .stdout(predicates::str::contains("NOT hardware-attested"));

    bin()
        .args([
            "--roots-dir",
            roots_dir.to_str().unwrap(),
            "--require-pubkey-matches",
            &hybrid_ssh,
            "--require-touch",
            "--format",
            "diagram",
        ])
        .arg(&hybrid_bundle_path)
        .assert()
        .success()
        .stdout(predicates::str::contains("P-256"))
        .stdout(predicates::str::contains("ML-DSA-65"))
        .stdout(predicates::str::contains("NOT hardware-attested"));

    // 2. Single-key verification FAILING (--require-touch on no-touch bundle):
    //    must exit non-zero (3) AND emit fenced Mermaid + exact failure reason in Markdown!
    let (no_touch_bundle, no_touch_root, _) = make_piv_p384_fixture(0x01);
    std::fs::write(roots_dir.join("no-touch-root.pem"), &no_touch_root).unwrap();
    let no_touch_path = dir.path().join("no-touch.syna");
    no_touch_bundle.write_to(&no_touch_path).unwrap();

    bin()
        .args([
            "--roots-dir",
            roots_dir.to_str().unwrap(),
            "--require-touch",
            "--format",
            "markdown",
        ])
        .arg(&no_touch_path)
        .assert()
        .code(3)
        .stdout(predicates::str::contains(
            "### Syna Verification Report — FAIL",
        ))
        .stdout(predicates::str::contains("```mermaid"))
        .stdout(predicates::str::contains("#### Failure Reasons"))
        .stdout(predicates::str::contains("presence not asserted"));

    bin()
        .args([
            "--roots-dir",
            roots_dir.to_str().unwrap(),
            "--require-touch",
            "--format",
            "svg",
        ])
        .arg(&no_touch_path)
        .assert()
        .code(3)
        .stdout(predicates::str::contains("<svg"))
        .stdout(predicates::str::contains("Verdict: FAIL"));

    // 3. Hybrid age recipient (`age1tagpq1...`) via `syna age --format ...`
    let q65 = p256_uncompressed_from_spki(&p256_spki);
    let mut payload = vec![0x33u8; 1184];
    payload.extend_from_slice(&q65);
    let bound_tagpq = encode_age_recipient("age1tagpq", &payload);

    bin()
        .args([
            "--roots-dir",
            roots_dir.to_str().unwrap(),
            "--format",
            "md",
            "age",
            "--recipient",
            &bound_tagpq,
            "--attestation",
            hybrid_bundle_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicates::str::contains("```mermaid"))
        .stdout(predicates::str::contains("ML-KEM-768"))
        .stdout(predicates::str::contains("NOT hardware-attested"));

    // 4. `syna enforce --config ... --format mermaid/svg/diagram/markdown`
    //    Includes attested hybrid key, UV-override key with comment, and expired waiver (fails dry-run).
    let (no_uv_bundle, no_uv_root, no_uv_ssh) = make_piv_p384_fixture_with_policies(0x01, 0x02);
    std::fs::write(roots_dir.join("no-uv-root.pem"), &no_uv_root).unwrap();
    let no_uv_path = dir.path().join("alice-fafnir.syna");
    no_uv_bundle.write_to(&no_uv_path).unwrap();

    let expired_ssh = make_ssh_rsa_line(4096).replace("rsa4096@test", "expired@test");
    let comment_text = "user verification is done through fafnir, but cannot be attested";

    let policy = serde_json::json!({
        "ssh": {
            "enable": true,
            "level": "fail",
            "enforcement_mode": "filter-keys",
            "output_dir": dir.path().join("ak"),
            "warnings_file": dir.path().join("ssh.warnings"),
            "policy": {
                "require_touch": true,
                "trusted_roots_dir": "roots"
            },
            "user_keys": {
                "alice": [
                    {
                        "key": hybrid_ssh,
                        "attestation": "alice-hybrid.syna"
                    },
                    {
                        "key": no_uv_ssh,
                        "attestation": "alice-fafnir.syna",
                        "require_user_verification": false,
                        "comment": comment_text
                    },
                    {
                        "key": expired_ssh,
                        "waiver": {
                            "justification": "old temp recovery key",
                            "expires": "2026-01-01"
                        }
                    }
                ]
            }
        }
    });
    let cfg_path = dir.path().join("enforce-diagram.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&policy).unwrap()).unwrap();

    // --dry-run exits 3 because of expired waiver, AND emits clean mermaid / svg / diagram / markdown!
    bin()
        .args([
            "--at",
            "2026-12-04",
            "--format",
            "mermaid",
            "enforce",
            "--dry-run",
            "--config",
        ])
        .arg(&cfg_path)
        .assert()
        .code(3)
        .stdout(predicates::str::starts_with("flowchart TD\n"))
        .stdout(predicates::str::contains("ML-DSA-65"))
        .stdout(predicates::str::contains("NOT hardware-attested"))
        .stdout(predicates::str::contains("REVOKED"))
        .stdout(predicates::str::contains("waiver expired"));

    bin()
        .args([
            "--at",
            "2026-12-04",
            "--format",
            "svg",
            "enforce",
            "--dry-run",
            "--config",
        ])
        .arg(&cfg_path)
        .assert()
        .code(3)
        .stdout(predicates::str::contains("<svg"))
        .stdout(predicates::str::contains("ML-DSA-65"))
        .stdout(predicates::str::contains("REVOKED"));

    bin()
        .args([
            "--at",
            "2026-12-04",
            "--format",
            "diagram",
            "enforce",
            "--dry-run",
            "--config",
        ])
        .arg(&cfg_path)
        .assert()
        .code(3)
        .stdout(predicates::str::contains("ML-DSA-65"))
        .stdout(predicates::str::contains("REVOKED"));

    bin()
        .args([
            "--at",
            "2026-12-04",
            "--format",
            "markdown",
            "enforce",
            "--dry-run",
            "--config",
        ])
        .arg(&cfg_path)
        .assert()
        .code(3)
        .stdout(predicates::str::contains(
            "### Syna Enforcement Report — FAIL",
        ))
        .stdout(predicates::str::contains("```mermaid"))
        .stdout(predicates::str::contains("#### Failure Reasons"))
        .stdout(predicates::str::contains("waiver expired"))
        .stdout(predicates::str::contains("#### Policy Override Notes"))
        .stdout(predicates::str::contains(comment_text))
        .stdout(predicates::str::contains(
            "#### Hybrid Post-Quantum Trust Boundary",
        ));
}
