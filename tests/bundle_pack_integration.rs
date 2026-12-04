//! Integration tests for the `bundle pack` CLI subcommand (slice E).
//!
//! Coverage matrix:
//! - YubikeyPiv: full end-to-end (rcgen synthetic chain, pack -> verify ok).
//! - AppleSe: structural pack -> read-back -> CLI inspect (no E2E verify
//!   because there's no synthetic Apple roots fixture in the repo).
//! - Tpm2: structural pack -> read-back. TODO(fixtures): add an E2E
//!   pack -> verify test once a synthetic verifiable TPM2 fixture exists
//!   (requires TPMS_ATTEST + RSA-PSS + MakeCredential KDF synthesis).
//! - --force / overwrite gate.

use assert_cmd::Command;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair};
use syna::bundle::{AttestationBundle, Payload};

fn bin() -> Command {
    Command::cargo_bin("syna").expect("binary built")
}

/// Minimal valid TPM2B_PUBLIC wrapping a TPMT_PUBLIC for RSA-2048 / SHA-256
/// with no auth policy. Sufficient for `tpm2::public::parse_tpm2b_public` and
/// the `synthesize_recipe` SPKI-build path; not crypto-verifiable.
fn synth_tpm2b_rsa_public() -> Vec<u8> {
    let modulus = vec![0xABu8; 256];
    let mut inner = Vec::new();
    inner.extend_from_slice(&0x0001u16.to_be_bytes()); // TPM_ALG_RSA
    inner.extend_from_slice(&0x000Bu16.to_be_bytes()); // TPM_ALG_SHA256 (nameAlg)
    inner.extend_from_slice(&0u32.to_be_bytes()); // objectAttributes
    inner.extend_from_slice(&0u16.to_be_bytes()); // authPolicy.size
    inner.extend_from_slice(&0x0010u16.to_be_bytes()); // sym = TPM_ALG_NULL
    inner.extend_from_slice(&0x0010u16.to_be_bytes()); // scheme = TPM_ALG_NULL
    inner.extend_from_slice(&2048u16.to_be_bytes()); // keyBits
    inner.extend_from_slice(&65537u32.to_be_bytes()); // exponent
    inner.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
    inner.extend_from_slice(&modulus);
    let mut outer = Vec::new();
    outer.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    outer.extend_from_slice(&inner);
    outer
}

/// Minimal TPMT_SIGNATURE for RSASSA-SHA256 with a 256-byte raw signature.
/// Parseable but not crypto-valid; the pack path only canonicalises the
/// bytes, verification happens later.
fn synth_tpmt_rsa_signature() -> Vec<u8> {
    let raw = vec![0xE5u8; 256];
    let mut v = Vec::new();
    v.extend_from_slice(&0x0014u16.to_be_bytes()); // sigAlg = RSASSA
    v.extend_from_slice(&0x000Bu16.to_be_bytes()); // hashAlg = SHA256
    v.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    v.extend_from_slice(&raw);
    v
}

fn make_chain() -> (Vec<u8>, String, String) {
    // Use a Yubico-PIV-shaped root subject and seed the leaf with the
    // Yubico slot + firmware OIDs so the strong recipe predicates hold.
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

    (leaf_cert.der().to_vec(), root_cert.pem(), leaf_cert.pem())
}

#[test]
fn pack_yubikey_piv_round_trips() {
    let (leaf_der, root_pem, _leaf_pem) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let leaf_path = dir.path().join("leaf.der");
    std::fs::write(&leaf_path, &leaf_der).unwrap();
    let root_path = dir.path().join("root.pem");
    std::fs::write(&root_path, &root_pem).unwrap();
    let out_path = dir.path().join("out.syna");

    bin()
        .args(["bundle", "pack", "yubikey-piv"])
        .arg("--leaf")
        .arg(&leaf_path)
        .arg("--out")
        .arg(&out_path)
        .arg("--principal-id")
        .arg("alice@pack-test")
        .assert()
        .success();

    // Bundle parses, payload matches, contains created_at and principal.
    let read = AttestationBundle::read_from(&out_path).expect("read_from");
    match &read.payload {
        Payload::YubikeyPiv {
            leaf,
            intermediates,
        } => {
            assert_eq!(leaf, &leaf_der);
            assert!(intermediates.is_empty());
        }
        other => panic!("wrong payload variant: {other:?}"),
    }
    assert_eq!(read.principal_id.as_deref(), Some("alice@pack-test"));
    assert!(read.created_at.is_some());

    // Full E2E: verify the just-packed bundle against the synthetic root.
    // Slice 4: the (yubikey_piv, HardwareBoundStrong) recipe is registered, so
    // strict-mode verification works without --allow-unknown-recipe.
    bin()
        .args([
            "--roots-dir",
            dir.path().to_str().unwrap(),
            "--classical-min-ecc-bits",
            "256",
        ])
        .arg(&out_path)
        .assert()
        .success();
}

#[test]
fn pack_yubikey_piv_with_intermediate() {
    // Use the same self-signed root as a stand-in "intermediate" to exercise
    // the multi-cert path; the bundle is structurally valid, even if the
    // chain doesn't terminate at a *different* root. We only assert that
    // the packer correctly stuffed the intermediate into the payload.
    let (leaf_der, root_pem, _) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let leaf_path = dir.path().join("leaf.der");
    std::fs::write(&leaf_path, &leaf_der).unwrap();
    let int_path = dir.path().join("intermediate.pem");
    std::fs::write(&int_path, &root_pem).unwrap();
    let out_path = dir.path().join("out.syna");

    bin()
        .args(["bundle", "pack", "yubikey-piv"])
        .arg("--leaf")
        .arg(&leaf_path)
        .arg("--intermediate")
        .arg(&int_path)
        .arg("--out")
        .arg(&out_path)
        .assert()
        .success();

    let read = AttestationBundle::read_from(&out_path).unwrap();
    match read.payload {
        Payload::YubikeyPiv {
            leaf,
            intermediates,
        } => {
            assert_eq!(leaf, leaf_der);
            assert_eq!(intermediates.len(), 1);
        }
        other => panic!("wrong payload variant: {other:?}"),
    }
}

#[test]
fn pack_refuses_nonempty_out_without_force() {
    let (leaf_der, _root_pem, _) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let leaf_path = dir.path().join("leaf.der");
    std::fs::write(&leaf_path, &leaf_der).unwrap();
    let out_path = dir.path().join("out.syna");
    std::fs::write(&out_path, b"pre-existing not-empty content").unwrap();
    let before = std::fs::read(&out_path).unwrap();

    bin()
        .args(["bundle", "pack", "yubikey-piv"])
        .arg("--leaf")
        .arg(&leaf_path)
        .arg("--out")
        .arg(&out_path)
        .assert()
        .failure();

    // Output file untouched.
    let after = std::fs::read(&out_path).unwrap();
    assert_eq!(before, after);

    // With --force it succeeds and overwrites.
    bin()
        .args(["bundle", "pack", "yubikey-piv"])
        .arg("--leaf")
        .arg(&leaf_path)
        .arg("--out")
        .arg(&out_path)
        .arg("--force")
        .assert()
        .success();
    let after = std::fs::read(&out_path).unwrap();
    assert_ne!(before, after);
    assert!(AttestationBundle::read_from(&out_path).is_ok());
}

#[test]
fn pack_apple_se_chain_round_trip() {
    // Synthetic "apple-se chain": a single rcgen-generated PEM. We don't
    // run `verify` here because Apple's roots aren't synthesizable; we
    // assert the bundle reads back with the cert in `chain[0]`.
    let (leaf_der, _root_pem, leaf_pem) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let chain_path = dir.path().join("chain.pem");
    std::fs::write(&chain_path, &leaf_pem).unwrap();
    let out_path = dir.path().join("apple.syna");

    bin()
        .args(["bundle", "pack", "apple-se"])
        .arg("--chain")
        .arg(&chain_path)
        .arg("--out")
        .arg(&out_path)
        .assert()
        .success();

    let read = AttestationBundle::read_from(&out_path).unwrap();
    match read.payload {
        Payload::AppleSe { chain } => {
            assert_eq!(chain.len(), 1);
            assert_eq!(chain[0], leaf_der);
        }
        other => panic!("wrong payload variant: {other:?}"),
    }
    assert_eq!(read.family, "apple_se");
    assert_eq!(read.format, "application/vnd.syna.apple_se+cbor");
}

/// Structural packing of TPM2: feed 7 random/dummy input files and assert
/// the resulting bundle is well-formed CBOR with the right family/format
/// and that every TPM2 sub-field round-trips byte-for-byte.
///
/// TODO(fixtures): replace dummies with a synthetic verifiable TPM2 bundle
/// (rcgen EK chain + TPMS_ATTEST + RSA-PSS sig + MakeCredential KDF) and
/// extend this test to a full pack -> CLI verify cycle.
#[test]
fn pack_tpm2_structural_round_trip() {
    let (ek_der, _root_pem, _leaf_pem) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let ek_path = dir.path().join("ek.crt");
    std::fs::write(&ek_path, &ek_der).unwrap();

    let write = |name: &str, content: &[u8]| {
        let p = dir.path().join(name);
        std::fs::write(&p, content).unwrap();
        p
    };
    // Slice 7: bundle pack now synthesizes the canonical TPM2 op recipe,
    // which requires the AK pub bytes to be valid TPM2B_PUBLIC and the
    // signature to be a marshalled TPMT_SIGNATURE. Build a minimal
    // RSA-SHA256 valid-shape blob; round-trip stability is what we
    // exercise here, not crypto verification.
    let ak_pub_bytes = synth_tpm2b_rsa_public();
    let user_pub_bytes = synth_tpm2b_rsa_public();
    let sig_bytes = synth_tpmt_rsa_signature();
    let ak_public = write("ak.pub", &ak_pub_bytes);
    let makecred = write("makecred.bin", &[0xb2; 96]);
    let secret = write("secret.bin", &[0xc3; 32]);
    let certify = write("certify.bin", &[0xd4; 64]);
    let signature = write("signature.bin", &sig_bytes);
    let user_key = write("user.pub", &user_pub_bytes);
    let out_path = dir.path().join("tpm2.syna");

    bin()
        .args(["bundle", "pack", "tpm2"])
        .arg("--ek")
        .arg(&ek_path)
        .arg("--ak-public")
        .arg(&ak_public)
        .arg("--makecred")
        .arg(&makecred)
        .arg("--secret")
        .arg(&secret)
        .arg("--certify")
        .arg(&certify)
        .arg("--signature")
        .arg(&signature)
        .arg("--user-key")
        .arg(&user_key)
        .arg("--out")
        .arg(&out_path)
        .assert()
        .success();

    let read = AttestationBundle::read_from(&out_path).unwrap();
    assert_eq!(read.family, "tpm2");
    match read.payload {
        Payload::Tpm2(t) => {
            assert_eq!(t.ek_cert, ek_der);
            assert!(t.ek_intermediates.is_empty());
            assert_eq!(t.ak_public.as_slice(), ak_pub_bytes.as_slice());
            assert_eq!(t.makecred.as_slice(), &[0xb2u8; 96][..]);
            assert_eq!(t.secret.as_slice(), &[0xc3u8; 32][..]);
            assert_eq!(t.certify.as_slice(), &[0xd4u8; 64][..]);
            assert_eq!(t.signature.as_slice(), sig_bytes.as_slice());
            assert_eq!(t.user_key.as_slice(), user_pub_bytes.as_slice());
            assert_eq!(t.hash_alg, "sha256");
            assert!(t.strict_binding);
        }
        other => panic!("wrong payload variant: {other:?}"),
    }
}

#[test]
fn pack_then_to_json_then_from_json_then_verify() {
    let (leaf_der, root_pem, _leaf_pem) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let leaf_path = dir.path().join("leaf.der");
    std::fs::write(&leaf_path, &leaf_der).unwrap();
    let root_path = dir.path().join("root.pem");
    std::fs::write(&root_path, &root_pem).unwrap();
    let bundle1 = dir.path().join("alice.syna");
    let json_path = dir.path().join("alice.json");
    let bundle2 = dir.path().join("alice2.syna");

    // 1. pack
    bin()
        .args(["bundle", "pack", "yubikey-piv"])
        .arg("--leaf")
        .arg(&leaf_path)
        .arg("--out")
        .arg(&bundle1)
        .arg("--principal-id")
        .arg("alice@json-rt")
        .assert()
        .success();

    // 2. to-json
    bin()
        .args(["bundle", "to-json"])
        .arg(&bundle1)
        .arg("--out")
        .arg(&json_path)
        .assert()
        .success();

    // 3. from-json
    bin()
        .args(["bundle", "from-json"])
        .arg(&json_path)
        .arg("--out")
        .arg(&bundle2)
        .assert()
        .success();

    // 4. byte-equal at the CBOR level
    let a = std::fs::read(&bundle1).unwrap();
    let b = std::fs::read(&bundle2).unwrap();
    assert_eq!(a, b, "round-tripped .syna must be byte-identical");

    // 5. verify the round-tripped bundle
    bin()
        .args([
            "--roots-dir",
            dir.path().to_str().unwrap(),
            "--classical-min-ecc-bits",
            "256",
        ])
        .arg(&bundle2)
        .assert()
        .success();
}

#[test]
fn to_json_stdout_pretty_round_trips_through_from_json() {
    let (leaf_der, _root_pem, _) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let leaf_path = dir.path().join("leaf.der");
    std::fs::write(&leaf_path, &leaf_der).unwrap();
    let bundle1 = dir.path().join("a.syna");
    bin()
        .args(["bundle", "pack", "yubikey-piv"])
        .arg("--leaf")
        .arg(&leaf_path)
        .arg("--out")
        .arg(&bundle1)
        .assert()
        .success();

    // to-json without --out -> stdout
    let out = bin()
        .args(["bundle", "to-json"])
        .arg(&bundle1)
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("\"family\": \"yubikey_piv\""));
    assert!(stdout.contains("\"b64:"));

    // Feed it back through from-json via a tmp file and assert .syna equality.
    let json_path = dir.path().join("a.json");
    std::fs::write(&json_path, &stdout).unwrap();
    let bundle2 = dir.path().join("a2.syna");
    bin()
        .args(["bundle", "from-json"])
        .arg(&json_path)
        .arg("--out")
        .arg(&bundle2)
        .assert()
        .success();
    assert_eq!(
        std::fs::read(&bundle1).unwrap(),
        std::fs::read(&bundle2).unwrap()
    );
}

#[test]
fn from_json_refuses_overwrite_without_force() {
    let (leaf_der, _root_pem, _) = make_chain();
    let dir = tempfile::tempdir().unwrap();
    let leaf_path = dir.path().join("leaf.der");
    std::fs::write(&leaf_path, &leaf_der).unwrap();
    let bundle1 = dir.path().join("x.syna");
    let json_path = dir.path().join("x.json");
    bin()
        .args(["bundle", "pack", "yubikey-piv"])
        .arg("--leaf")
        .arg(&leaf_path)
        .arg("--out")
        .arg(&bundle1)
        .assert()
        .success();
    bin()
        .args(["bundle", "to-json"])
        .arg(&bundle1)
        .arg("--out")
        .arg(&json_path)
        .assert()
        .success();
    // Prefill the destination.
    std::fs::write(&bundle1, b"PRE-EXISTING").unwrap();
    bin()
        .args(["bundle", "from-json"])
        .arg(&json_path)
        .arg("--out")
        .arg(&bundle1)
        .assert()
        .failure();
    assert_eq!(std::fs::read(&bundle1).unwrap(), b"PRE-EXISTING");
    bin()
        .args(["bundle", "from-json"])
        .arg(&json_path)
        .arg("--out")
        .arg(&bundle1)
        .arg("--force")
        .assert()
        .success();
    assert_ne!(std::fs::read(&bundle1).unwrap(), b"PRE-EXISTING");
}

#[test]
fn pack_fido_sk_reconstructs_packed_attestation_object_from_envelope() {
    use syna::ssh;

    // Build a minimal valid envelope: real authData with AT flag + a COSE_Key
    // carrying alg=-8 (Ed25519), plus a placeholder cert + sig. We don't
    // verify chain here; only that the pack succeeds and the resulting
    // .syna's attestationObject is a CBOR map with fmt="packed".
    let aaguid = [0x11u8; 16];
    use sha2::Digest;
    let rp_id_hash = sha2::Sha256::digest(b"ssh:");
    let mut authdata = Vec::new();
    authdata.extend_from_slice(&rp_id_hash);
    authdata.push(0x40); // AT
    authdata.extend_from_slice(&[0u8; 4]); // signCount
    authdata.extend_from_slice(&aaguid);
    let cred_id = b"cred-id-x";
    authdata.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    authdata.extend_from_slice(cred_id);
    // COSE_Key Ed25519: kty=1, alg=-8, crv=6, -2 = 32-byte pub.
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
                ciborium::value::Value::Bytes(vec![7u8; 32]),
            ),
        ]),
        &mut cose,
    )
    .unwrap();
    authdata.extend_from_slice(&cose);

    // Build a real ed25519 cert so synthesize_recipe accepts the leaf DER.
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
    let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Yubico U2F EE Test");
    params.distinguished_name = dn;
    let cert = params.self_signed(&kp).unwrap();
    let cert_der = cert.der().to_vec();

    let env = ssh::SkAttestationV01 {
        attestation_cert_der: cert_der,
        enrollment_sig: vec![0u8; 64],
        authenticator_data: authdata,
        reserved_flags: 0,
        reserved_string: vec![],
    };
    let envelope_bytes = ssh::encode_sk_attestation(&env);

    let dir = tempfile::tempdir().unwrap();
    let att_path = dir.path().join("att.bin");
    std::fs::write(&att_path, &envelope_bytes).unwrap();
    let challenge_path = dir.path().join("challenge.bin");
    std::fs::write(&challenge_path, [9u8; 32]).unwrap();
    let out_path = dir.path().join("fido.syna");

    bin()
        .args(["bundle", "pack", "fido-sk"])
        .arg("--attestation")
        .arg(&att_path)
        .arg("--challenge")
        .arg(&challenge_path)
        .arg("--out")
        .arg(&out_path)
        .assert()
        .success();

    // Read back the bundle, decode the attestationObject, check shape.
    let syna = std::fs::read(&out_path).unwrap();
    let bundle = AttestationBundle::from_cbor(&syna).expect("syna decodes");
    let attobj = match &bundle.payload {
        Payload::FidoSk {
            attestation_object, ..
        } => attestation_object.clone(),
        _ => panic!("expected FidoSk payload"),
    };
    let val: ciborium::value::Value =
        ciborium::de::from_reader(attobj.as_slice()).expect("attestationObject is CBOR");
    let map = val.as_map().expect("attestationObject is a map");
    let fmt = map
        .iter()
        .find_map(|(k, v)| match (k.as_text(), v.as_text()) {
            (Some("fmt"), Some(s)) => Some(s.to_string()),
            _ => None,
        })
        .expect("fmt key");
    assert_eq!(fmt, "packed");
    let attstmt = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("attStmt") {
                v.as_map()
            } else {
                None
            }
        })
        .expect("attStmt map");
    let alg = attstmt
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("alg") {
                v.as_integer().and_then(|i| i64::try_from(i).ok())
            } else {
                None
            }
        })
        .expect("alg int");
    assert_eq!(alg, -8, "alg should be Ed25519 (-8)");
}

#[test]
fn pack_fido_sk_rejects_malformed_envelope() {
    // Sniff matches but the body fails to parse (truncated). Pack must
    // fail before producing a .syna.
    let tag = b"ssh-sk-attest-v01";
    let mut env = Vec::new();
    env.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    env.extend_from_slice(tag);
    env.extend_from_slice(&[0u8; 4]); // truncated cert-len, no body

    let dir = tempfile::tempdir().unwrap();
    let att_path = dir.path().join("att.bin");
    std::fs::write(&att_path, &env).unwrap();
    let challenge_path = dir.path().join("challenge.bin");
    std::fs::write(&challenge_path, [0u8; 32]).unwrap();
    let out_path = dir.path().join("fido.syna");

    bin()
        .args(["bundle", "pack", "fido-sk"])
        .arg("--attestation")
        .arg(&att_path)
        .arg("--challenge")
        .arg(&challenge_path)
        .arg("--out")
        .arg(&out_path)
        .assert()
        .failure();
    assert!(!out_path.exists());
}
