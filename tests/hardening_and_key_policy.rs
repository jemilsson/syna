//! End-to-end security hardening & key-policy tests (Layer 3).
//!
//! Covers:
//! - Default `KeyPolicy` via `syna check-key` and attestation verification (P-384
//!   accepted by default, P-256/Ed25519/RSA-2048/RSA-3072/pure-PQ rejected).
//! - `--key-policy-enforce-after` + `--at` grace-period semantics (before/on =
//!   exit 0 + `WARN:` on stderr; after = exit 3).
//! - Forged `.syna` bundles with attacker-controlled `operations[]` are rejected
//!   by both `bundle::verify_bundle` and the CLI (even with `--allow-unknown-recipe`).
//! - `--require-pubkey-matches SHA256:<fp>` enforced across `.syna` bundles.
//! - `syna tpm2` exits non-zero on verification failure.
//! - Runtime FIDO AAGUID denylist rejection (`trust-anchors/fido/denylist.tsv`).
//! - Android Key Attestation: imported key rejected by default; unlocked
//!   bootloader / unverified boot / software keymaster downgraded to
//!   `hardware_bound_structural`; locked + verified + TEE/StrongBox + GENERATED
//!   obtains `hardware_bound_strong`.
//! - OpenPGP `.3.7` / `.3.8` OID disambiguation (no shadowing).

use assert_cmd::Command;
use base64::Engine as _;
use der::{Decode, DecodePem, Encode};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
};
use sha2::Digest;
use syna::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
use syna::key_policy::{spki_to_ssh_wire_blobs, KeyPolicy};
use syna::recipe::ops::{ObjectRef, Op, OpRef};
use syna::recipe::registry::ProofKind;
use syna::roots::RootStore;
use syna::{Error, VerifierConfig};

fn bin() -> Command {
    Command::cargo_bin("syna").expect("binary built")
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

fn make_piv_chain_p384() -> (Vec<u8>, String, Vec<u8>) {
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
    (leaf_der, root_cert.pem(), spki_der)
}

#[test]
fn cli_check_key_default_policy_accepts_and_rejects() {
    // Accepted under default policy (classical RSA-4096 / P-384, hybrid PQ+ECC-256 / PQ+RSA-4096)
    for key in [
        make_ssh_rsa_line(4096),
        "ecdsa-sha2-nistp384 AAAAtest".to_string(),
        "ssh-mldsa44-ed25519 AAAAtest".to_string(),
        "ssh-mldsa87-rsa4096 AAAAtest".to_string(),
    ] {
        bin()
            .args(["check-key", &key])
            .assert()
            .success()
            .stdout(predicates::str::contains("ok:"));
    }

    // Rejected under default policy with exit code 3 (PolicyViolation)
    for key in [
        make_ssh_rsa_line(2048),
        make_ssh_rsa_line(3072),
        "ecdsa-sha2-nistp256 AAAAtest".to_string(),
        "ssh-ed25519 AAAAtest".to_string(),
        "ssh-mldsa65 AAAAtest".to_string(),
    ] {
        bin().args(["check-key", &key]).assert().code(3);
    }

    // Custom overrides allow Ed25519 and pure PQ
    bin()
        .args([
            "--classical-min-ecc-bits",
            "256",
            "check-key",
            "ssh-ed25519 AAAAtest",
        ])
        .assert()
        .success();

    bin()
        .args(["--pure-pqc-allow=true", "check-key", "ssh-mldsa65 AAAAtest"])
        .assert()
        .success();

    // --file reads first non-empty non-comment line
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("id.pub");
    std::fs::write(
        &key_file,
        "# comment line\n\necdsa-sha2-nistp384 AAAAtest user@host\n",
    )
    .unwrap();
    bin()
        .args(["--json", "check-key", "--file"])
        .arg(&key_file)
        .assert()
        .success()
        .stdout(predicates::str::contains("\"status\":\"ok\""));
}

#[test]
fn cli_check_key_enforce_after_grace_period() {
    // Before cutoff: exit 0 + WARN: on stderr
    bin()
        .args([
            "--key-policy-enforce-after",
            "2027-01-01",
            "--at",
            "2026-12-04",
            "check-key",
            "ssh-ed25519 AAAAtest",
        ])
        .assert()
        .success()
        .stderr(predicates::str::contains("WARN: key_policy_violation:"));

    // On cutoff date: exit 0 + WARN: on stderr
    bin()
        .args([
            "--key-policy-enforce-after",
            "2027-01-01",
            "--at",
            "2027-01-01",
            "check-key",
            "ssh-ed25519 AAAAtest",
        ])
        .assert()
        .success()
        .stderr(predicates::str::contains("WARN: key_policy_violation:"));

    // After cutoff date: exit 3 (PolicyViolation)
    bin()
        .args([
            "--key-policy-enforce-after",
            "2027-01-01",
            "--at",
            "2027-01-02",
            "check-key",
            "ssh-ed25519 AAAAtest",
        ])
        .assert()
        .code(3);
}

#[test]
fn forged_bundle_with_attacker_operations_is_rejected() {
    // Construct a bogus FIDO bundle whose payload is garbage (untrusted / invalid),
    // but whose attacker-supplied `operations[]` execute a valid self-signed
    // LoadSpki + SignatureVerify(b"", sig) + fake WebauthnFlagBit.
    // Direct typed verification in `bundle::verify_bundle` and the CLI MUST
    // ignore `operations[]` and reject the bundle (even with --allow-unknown-recipe).
    use ed25519_dalek::Signer;

    let attacker_sk = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let attacker_vk = attacker_sk.verifying_key();
    use ed25519_dalek::pkcs8::EncodePublicKey;
    let spki_der = attacker_vk.to_public_key_der().unwrap().as_bytes().to_vec();
    let empty_msg = Vec::<u8>::new();
    let sig = attacker_sk.sign(&empty_msg).to_bytes().to_vec();

    // Synthetic authData with UP bit set
    let mut fake_authdata = vec![0u8; 32]; // bogus rpIdHash
    fake_authdata.push(0x41); // AT | UP
    fake_authdata.extend_from_slice(&[0u8; 4]);
    fake_authdata.extend_from_slice(&[0u8; 16]); // aaguid
    fake_authdata.extend_from_slice(&0u16.to_be_bytes()); // cred_id len = 0
    fake_authdata.push(0xa0); // empty CBOR map

    let objects = vec![spki_der, empty_msg, sig, fake_authdata];
    let attacker_ops = vec![
        Op::LoadSpki {
            bytes: ObjectRef(0),
        },
        Op::SignatureVerify {
            data: ObjectRef(1),
            sig: ObjectRef(2),
            spki_from: OpRef(0),
            alg_oid: "1.3.101.112".into(),
        },
        Op::WebauthnParseAuthData {
            bytes: ObjectRef(3),
        },
        Op::WebauthnFlagBit {
            authdata_op: OpRef(2),
            bit: 0,
            expect: true,
        },
    ];

    let forged = AttestationBundle::new(Payload::FidoSk {
        attestation_object: b"not-a-real-attestation".to_vec(),
        challenge: b"fake-challenge".to_vec(),
    })
    .with_recipe(
        ProofKind::HardwareBoundStrong,
        RECIPE_VERSION_CURRENT,
        objects,
        attacker_ops,
    );

    let cfg = VerifierConfig {
        allow_unknown_recipe: true,
        ..Default::default()
    };
    assert!(
        syna::bundle::verify_bundle(&forged, &cfg).is_err(),
        "forged bundle must be rejected by bundle::verify_bundle"
    );

    let dir = tempfile::tempdir().unwrap();
    let bundle_path = dir.path().join("forged.syna");
    forged.write_to(&bundle_path).unwrap();
    bin()
        .args(["--allow-unknown-recipe"])
        .arg(&bundle_path)
        .assert()
        .failure();
}

#[test]
fn require_pubkey_matches_sha256_enforced_on_syna_bundle() {
    let (leaf_der, root_pem, spki_der) = make_piv_chain_p384();
    let blobs = spki_to_ssh_wire_blobs(&spki_der);
    assert_eq!(blobs.len(), 1, "P-384 SPKI should produce 1 SSH blob");
    let fp = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(&blobs[0]))
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("root.pem"), &root_pem).unwrap();
    let bundle_path = dir.path().join("piv384.syna");
    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    bundle.write_to(&bundle_path).unwrap();

    // Matching SHA256 fingerprint passes under DEFAULT key policy (P-384 >= 384 bits)!
    bin()
        .arg("--roots-dir")
        .arg(dir.path())
        .args(["--require-pubkey-matches", &fp])
        .arg(&bundle_path)
        .assert()
        .success();

    // Mismatched SHA256 fingerprint fails with exit code 3
    bin()
        .arg("--roots-dir")
        .arg(dir.path())
        .args([
            "--require-pubkey-matches",
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ])
        .arg(&bundle_path)
        .assert()
        .code(3);
}

#[test]
fn cli_tpm2_exits_nonzero_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, data: &[u8]| {
        let p = dir.path().join(name);
        std::fs::write(&p, data).unwrap();
        p
    };
    let ek = write("ek.der", b"not-a-cert");
    let ak = write("ak.pub", b"bad");
    let mc = write("mc.bin", b"bad");
    let sec = write("sec.bin", b"bad");
    let cert = write("cert.bin", b"bad");
    let sig = write("sig.bin", b"bad");
    let uk = write("uk.pub", b"bad");

    bin()
        .arg("tpm2")
        .args(["--ek"])
        .arg(&ek)
        .args(["--ak-public"])
        .arg(&ak)
        .args(["--makecred"])
        .arg(&mc)
        .args(["--secret"])
        .arg(&sec)
        .args(["--certify"])
        .arg(&cert)
        .args(["--signature"])
        .arg(&sig)
        .args(["--user-key"])
        .arg(&uk)
        .assert()
        .failure();
}

#[test]
fn fido_denylisted_aaguid_rejected_at_runtime() {
    use ed25519_dalek::Signer;
    // ToothPic Passkey Provider AAGUID from trust-anchors/fido/denylist.tsv:
    let denied_aaguid: [u8; 16] = [
        0xcc, 0x45, 0xf6, 0x4e, 0x52, 0xa2, 0x45, 0x1b, 0x83, 0x1a, 0x4e, 0xdd, 0x80, 0x22, 0xa2,
        0x02,
    ];
    let challenge = b"denylist-test-challenge-32bytes!".to_vec();

    let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, "Yubico FIDO2 Synthetic Root CA");
    root_params.distinguished_name = root_dn;
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "Denied Authenticator Leaf");
    leaf_params.distinguished_name = leaf_dn;
    let mut ext_val = vec![0x04, 0x10];
    ext_val.extend_from_slice(&denied_aaguid);
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4],
            ext_val,
        ));
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();

    let mut authdata = Vec::new();
    authdata.extend_from_slice(&sha2::Sha256::digest(b"ssh:"));
    authdata.push(0x41); // AT | UP
    authdata.extend_from_slice(&[0u8; 4]);
    authdata.extend_from_slice(&denied_aaguid);
    authdata.extend_from_slice(&4u16.to_be_bytes());
    authdata.extend_from_slice(b"cred");
    let cred_sk = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
    let mut cose = Vec::new();
    ciborium::ser::into_writer(
        &ciborium::value::Value::Map(vec![
            (
                ciborium::value::Value::Integer(1.into()),
                ciborium::value::Value::Integer(1.into()),
            ),
            (
                ciborium::value::Value::Integer(3.into()),
                ciborium::value::Value::Integer((-8i64).into()),
            ),
            (
                ciborium::value::Value::Integer((-1i64).into()),
                ciborium::value::Value::Integer(6.into()),
            ),
            (
                ciborium::value::Value::Integer((-2i64).into()),
                ciborium::value::Value::Bytes(cred_sk.verifying_key().to_bytes().to_vec()),
            ),
        ]),
        &mut cose,
    )
    .unwrap();
    authdata.extend_from_slice(&cose);

    let mut signed = authdata.clone();
    signed.extend_from_slice(&sha2::Sha256::digest(&challenge));
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let leaf_signer = ed25519_dalek::SigningKey::from_pkcs8_der(&leaf_kp.serialize_der()).unwrap();
    let sig = leaf_signer.sign(&signed);
    let env = syna::ssh::SkAttestationV01 {
        attestation_cert_der: leaf_cert.der().to_vec(),
        enrollment_sig: sig.to_bytes().to_vec(),
        authenticator_data: authdata,
        reserved_flags: 0,
        reserved_string: vec![],
    };
    let bytes = syna::ssh::encode_sk_attestation(&env);

    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.policy.key_policy = KeyPolicy::permissive();
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root_cert.der()).unwrap());
    let opts = syna::fido::FidoOptions {
        challenge: Some(challenge),
        force_root: None,
        expect_aaguid_hex: None,
    };
    let err = syna::fido::verify(&bytes, &cfg, &opts).unwrap_err();
    match err {
        Error::PolicyViolation { reason } => {
            assert!(
                reason.contains("denylisted"),
                "expected denylisted reason, got: {reason}"
            );
        }
        other => panic!("expected PolicyViolation, got {other:?}"),
    }
}

#[cfg(feature = "android_key")]
#[test]
fn android_key_origin_and_root_of_trust_enforcement() {
    fn build_android_leaf(
        att_sec_level: u8,
        km_sec_level: u8,
        origin: u8,
        device_locked: bool,
        boot_state: u8,
    ) -> (Vec<u8>, x509_cert::Certificate) {
        let mut root_params = CertificateParams::new(vec![]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Synthetic Android Attestation Root");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let root_cert = root_params.self_signed(&root_kp).unwrap();

        // Build hardwareEnforced AuthorizationList containing:
        //   [702] EXPLICIT INTEGER <origin>
        //   [704] EXPLICIT SEQUENCE { OCTET STRING(4), BOOLEAN, ENUMERATED }
        let mut hw_body = Vec::new();
        // tag 702 = 0x2BE -> BF 85 3E
        hw_body.extend_from_slice(&[0xBF, 0x85, 0x3E, 0x03, 0x02, 0x01, origin]);
        // RootOfTrust SEQUENCE
        let rot_inner = vec![
            0x04,
            0x04,
            0xde,
            0xad,
            0xbe,
            0xef, // verifiedBootKey
            0x01,
            0x01,
            if device_locked { 0xFF } else { 0x00 }, // deviceLocked
            0x0A,
            0x01,
            boot_state, // verifiedBootState
        ];
        let mut rot_seq = vec![0x30, rot_inner.len() as u8];
        rot_seq.extend_from_slice(&rot_inner);
        // tag 704 = 0x2C0 -> BF 85 40
        hw_body.extend_from_slice(&[0xBF, 0x85, 0x40, rot_seq.len() as u8]);
        hw_body.extend_from_slice(&rot_seq);

        let mut kd_inner = vec![
            0x02,
            0x02,
            0x00,
            0xC8, // attestationVersion = 200
            0x0A,
            0x01,
            att_sec_level,
            0x02,
            0x01,
            0x64, // keymasterVersion = 100
            0x0A,
            0x01,
            km_sec_level,
            0x04,
            0x04,
            b't',
            b'e',
            b's',
            b't', // challenge
            0x04,
            0x00, // uniqueId
            0x30,
            0x00, // softwareEnforced {}
            0x30,
            hw_body.len() as u8,
        ];
        kd_inner.extend_from_slice(&hw_body);
        let mut kd_outer = vec![0x30, kd_inner.len() as u8];
        kd_outer.extend_from_slice(&kd_inner);

        let mut leaf_params = CertificateParams::new(vec![]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "Synthetic Android Key Leaf");
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
                kd_outer,
            ));
        let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_kp, &root_cert, &root_kp)
            .unwrap();
        let parsed_root = x509_cert::Certificate::from_der(root_cert.der()).unwrap();
        (leaf_cert.der().to_vec(), parsed_root)
    }

    // 1. StrongBox + StrongBox KM + GENERATED(0) + locked + Verified(0) => Strong
    let (leaf, root) = build_android_leaf(2, 2, 0, true, 0);
    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots.roots.push(root);
    let r = syna::android_key::verify(&leaf, &cfg).expect("strong android key verifies");
    assert_eq!(r.details["proof_kind"], "hardware_bound_strong");
    assert_eq!(r.details["device_locked"], true);
    assert_eq!(r.details["verified_boot_state"], 0);

    // 2. Unlocked bootloader => cannot obtain HardwareBoundStrong
    let (leaf, root) = build_android_leaf(2, 2, 0, false, 2);
    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots.roots.push(root);
    let r = syna::android_key::verify(&leaf, &cfg).expect("unlocked verifies as structural");
    assert_eq!(r.details["proof_kind"], "hardware_bound_structural");
    assert_eq!(r.details["device_locked"], false);

    // 3. Software keymaster (km_sec_level=0) => cannot obtain HardwareBoundStrong
    let (leaf, root) = build_android_leaf(2, 0, 0, true, 0);
    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots.roots.push(root);
    let r = syna::android_key::verify(&leaf, &cfg).expect("sw keymaster verifies as structural");
    assert_eq!(r.details["proof_kind"], "hardware_bound_structural");

    // 4. Imported key (origin = 2) => rejected by default, accepted only with allow_imported
    let (leaf, root) = build_android_leaf(2, 2, 2, true, 0);
    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots.roots.push(root);
    let err = syna::android_key::verify(&leaf, &cfg).unwrap_err();
    assert!(
        matches!(err, Error::PolicyViolation { ref reason } if reason.contains("IMPORTED")),
        "expected IMPORTED PolicyViolation, got {err:?}"
    );

    cfg.policy.allow_imported = true;
    let r = syna::android_key::verify(&leaf, &cfg).expect("allow_imported succeeds");
    assert_eq!(r.details["proof_kind"], "hardware_bound_structural");
}

#[cfg(feature = "openpgp")]
#[test]
fn openpgp_extract_policy_handles_shared_oids_without_shadowing() {
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Test OpenPGP Root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "OpenPGP Imported Key");
    // .3.7 = 1-byte key_reference = Aut (0x03)
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x03],
        ));
    // .3.8 = 1-byte key_origin = Imported (0x02)
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 8],
            vec![0x02],
        ));
    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();

    let parsed = syna::openpgp::parse_leaf(leaf_cert.der()).unwrap();
    let pol = syna::openpgp::extract_policy(&parsed);
    assert_eq!(pol.key_reference, Some(syna::openpgp::KeyReference::Aut));
    assert_eq!(pol.key_origin, Some(syna::openpgp::KeyOrigin::Imported));

    // Default policy rejects Imported key!
    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root_cert.der()).unwrap());
    let err = syna::openpgp::verify(leaf_cert.der(), &cfg).unwrap_err();
    assert!(matches!(err, Error::PolicyViolation { .. }));

    // With allow_imported=true and matching expected_key_ref=Aut, succeeds!
    cfg.policy.allow_imported = true;
    let r = syna::openpgp::verify_with_options(
        leaf_cert.der(),
        &[],
        &cfg,
        Some(syna::openpgp::KeyReference::Aut),
        None,
    )
    .expect("imported OpenPGP key allowed when allow_imported=true");
    assert!(r.trusted && r.policy_ok);

    // Mismatched expected_key_ref=Sig fails!
    let err = syna::openpgp::verify_with_options(
        leaf_cert.der(),
        &[],
        &cfg,
        Some(syna::openpgp::KeyReference::Sig),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, Error::PolicyViolation { .. }));
}

enum TestBech32Unlimited {}

impl bech32::primitives::checksum::Checksum for TestBech32Unlimited {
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
    use bech32::{ByteIterExt, Fe32IterExt, Hrp};
    let hrp = Hrp::parse(hrp_str).unwrap();
    payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<TestBech32Unlimited>(&hrp)
        .chars()
        .collect()
}

fn make_piv_chain_p256() -> (Vec<u8>, String, Vec<u8>) {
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
            vec![0x02, 0x03, 0x01, 0x02, 0x03],
        ));
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 3],
            vec![0x05, 0x07, 0x00],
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
    (leaf_der, root_cert.pem(), spki_der)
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
fn hybrid_age1tagpq_passes_default_policy_when_bound_and_fails_on_mismatch() {
    let (leaf_der, root_pem, spki_der) = make_piv_chain_p256();
    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    let bundle_cbor = bundle.to_cbor().unwrap();

    // 1184B ML-KEM-768 || 65B uncompressed P-256
    let q65 = p256_uncompressed_from_spki(&spki_der);
    assert_eq!(q65.len(), 65);
    let mut payload = vec![0x33u8; 1184];
    payload.extend_from_slice(&q65);
    let recipient = encode_age_recipient("age1tagpq", &payload);

    let root_cert = x509_cert::Certificate::from_pem(root_pem.as_bytes()).unwrap();
    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots.roots.push(root_cert);

    // (a) Matching P-256 YubiKey PIV .syna bundle passes under DEFAULT KeyPolicy
    let report = syna::age::verify(&recipient, &bundle_cbor, &cfg)
        .expect("matching age1tagpq1 recipient passes under default KeyPolicy");
    assert!(report.trusted);
    assert!(report.policy_ok);
    assert_eq!(
        report.details["attestation_scope"],
        "classical_component_of_hybrid"
    );

    // (b) Mismatched P-256 .syna bundle fails closed with PolicyViolation
    let (other_leaf, other_root_pem, _other_spki) = make_piv_chain_p256();
    let other_bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: other_leaf,
        intermediates: vec![],
    })
    .to_cbor()
    .unwrap();
    let mut other_cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    other_cfg
        .roots
        .roots
        .push(x509_cert::Certificate::from_pem(other_root_pem.as_bytes()).unwrap());
    let err = syna::age::verify(&recipient, &other_bundle, &other_cfg).unwrap_err();
    assert!(
        matches!(err, Error::PolicyViolation { .. }),
        "expected PolicyViolation for mismatched P-256 bundle, got {err:?}"
    );
}

#[test]
fn hybrid_age1pq_rejects_p256_bundle_as_wrong_key_type() {
    let (leaf_der, root_pem, _spki_der) = make_piv_chain_p256();
    let bundle_cbor = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    })
    .to_cbor()
    .unwrap();

    // 1184B ML-KEM-768 || 32B X25519
    let payload = vec![0x77u8; 1184 + 32];
    let recipient = encode_age_recipient("age1pq", &payload);

    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_pem(root_pem.as_bytes()).unwrap());

    // (c) age1pq1 with a P-256 .syna bundle must fail closed (PolicyViolation)
    let err = syna::age::verify(&recipient, &bundle_cbor, &cfg).unwrap_err();
    assert!(
        matches!(err, Error::PolicyViolation { .. }),
        "expected PolicyViolation when binding age1pq1 to P-256 bundle, got {err:?}"
    );
}

#[test]
fn hybrid_ssh_mldsa65_nistp256_passes_default_policy_when_bound_and_fails_on_mismatch() {
    let (leaf_der, root_pem, spki_der) = make_piv_chain_p256();
    let hybrid_line = make_hybrid_ssh_p256_line(&spki_der);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("root.pem"), &root_pem).unwrap();
    let bundle_path = dir.path().join("piv256.syna");
    let bundle = AttestationBundle::new(Payload::YubikeyPiv {
        leaf: leaf_der,
        intermediates: vec![],
    });
    bundle.write_to(&bundle_path).unwrap();

    // (d) Library check under default KeyPolicy
    let mut cfg = VerifierConfig {
        roots: RootStore::empty(),
        ..Default::default()
    };
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_pem(root_pem.as_bytes()).unwrap());
    cfg.require_pubkey_matches = Some(syna::RequiredPubkey::SshLine(hybrid_line.clone()));
    let report = syna::bundle::verify_bundle(&bundle, &cfg)
        .expect("matching hybrid ssh-mldsa65-nistp256 passes under default KeyPolicy");
    assert_eq!(
        report.details["attestation_scope"],
        "classical_component_of_hybrid"
    );

    // CLI check via --require-pubkey-matches under default KeyPolicy
    let output = bin()
        .arg("--json")
        .arg("--roots-dir")
        .arg(dir.path())
        .args(["--require-pubkey-matches", &hybrid_line])
        .arg(&bundle_path)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let parsed: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        parsed["details"]["attestation_scope"],
        "classical_component_of_hybrid"
    );

    // Mismatched P-256 subkey fails closed (exit code 3 = PolicyViolation)
    let (_other_leaf, _other_root, other_spki) = make_piv_chain_p256();
    let mismatched_hybrid_line = make_hybrid_ssh_p256_line(&other_spki);
    bin()
        .arg("--roots-dir")
        .arg(dir.path())
        .args(["--require-pubkey-matches", &mismatched_hybrid_line])
        .arg(&bundle_path)
        .assert()
        .code(3);
}
