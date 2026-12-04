//! Hermetic integration tests for the new FIDO2 vendor families: Token2,
//! Google Titan, Feitian.
//!
//! Each test builds a synthetic attestation chain whose root subject DN
//! contains a substring that `roots::RootStore::named_set` and
//! `fido::classify_root` recognize as the corresponding vendor. Because the
//! real vendor PEMs are not yet bundled (see roots/<vendor>.pem.MISSING),
//! these tests inject the synthetic root directly into the RootStore — the
//! same pattern fido_integration.rs uses for the Yubico path.
//!
//! Asserts:
//!   * verifier returns `trusted=true` and `policy_ok=true`
//!   * `details.root_used` equals the vendor key string

use ed25519_dalek::Signer;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, KeyPair,
    PKCS_ED25519,
};
use sha2::Digest;
use syna::{fido, ssh, Family, VerifierConfig};

const FIDO_AAGUID_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];

fn build_envelope(
    challenge: &[u8],
    aaguid: [u8; 16],
    root_subject: &str,
) -> (Vec<u8>, rcgen::Certificate) {
    let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, root_subject);
    root_params.distinguished_name = root_dn;
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "Synthetic FIDO Attestation Leaf");
    leaf_params.distinguished_name = leaf_dn;

    let mut aaguid_ext_value = Vec::with_capacity(2 + 16);
    aaguid_ext_value.push(0x04);
    aaguid_ext_value.push(0x10);
    aaguid_ext_value.extend_from_slice(&aaguid);
    let mut ext = CustomExtension::from_oid_content(FIDO_AAGUID_OID, aaguid_ext_value);
    ext.set_criticality(false);
    leaf_params.custom_extensions.push(ext);
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &root_cert, &root_kp)
        .unwrap();
    let leaf_der = leaf_cert.der().to_vec();

    let rp_id_hash = sha2::Sha256::digest(b"ssh:");
    let mut authdata = Vec::new();
    authdata.extend_from_slice(&rp_id_hash);
    // UP (0x01) + AT (0x40) — see advisor note: align flag with WebauthnFlagSet(0)
    // so this fixture is consistent with the registry predicate when slice 4
    // wires enforcement.
    authdata.push(0x41);
    authdata.extend_from_slice(&[0u8; 4]);
    authdata.extend_from_slice(&aaguid);
    let cred_id = b"vendor-cred-id";
    authdata.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    authdata.extend_from_slice(cred_id);

    let cred_signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let cred_pub = cred_signing.verifying_key();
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
                ciborium::value::Value::Bytes(cred_pub.to_bytes().to_vec()),
            ),
        ]),
        &mut cose,
    )
    .unwrap();
    authdata.extend_from_slice(&cose);

    let cdh = sha2::Sha256::digest(challenge);
    let mut signed = Vec::new();
    signed.extend_from_slice(&authdata);
    signed.extend_from_slice(&cdh);

    let leaf_pkcs8 = leaf_kp.serialize_der();
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let leaf_signer = ed25519_dalek::SigningKey::from_pkcs8_der(&leaf_pkcs8).unwrap();
    let sig = leaf_signer.sign(&signed);

    let env = ssh::SkAttestationV01 {
        attestation_cert_der: leaf_der,
        enrollment_sig: sig.to_bytes().to_vec(),
        authenticator_data: authdata,
        reserved_flags: 0,
        reserved_string: vec![],
    };
    let bytes = ssh::encode_sk_attestation(&env);
    (bytes, root_cert)
}

fn run_vendor(root_subject: &str, expected_root_key: &str) {
    use der::Decode;
    let challenge = b"vendor-test-challenge-32-bytes!!".to_vec();
    let aaguid: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    let (envelope, root) = build_envelope(&challenge, aaguid, root_subject);
    let mut cfg = VerifierConfig {
        roots: syna::roots::RootStore::empty(),
        ..VerifierConfig::default()
    };
    cfg.policy.key_policy = syna::key_policy::KeyPolicy::permissive();
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root.der()).unwrap());
    let opts = fido::FidoOptions {
        challenge: Some(challenge),
        force_root: None,
        expect_aaguid_hex: Some(hex::encode(aaguid)),
    };
    let report = fido::verify(&envelope, &cfg, &opts).expect("verify should succeed");
    assert!(report.trusted, "report.trusted false for {root_subject}");
    assert!(
        report.policy_ok,
        "report.policy_ok false for {root_subject}"
    );
    assert_eq!(report.family, Family::FidoSk);
    assert_eq!(
        report.details["root_used"], expected_root_key,
        "root_used mismatch for {root_subject}"
    );
}

#[test]
fn token2_synthetic_chain_classifies() {
    run_vendor("Token2 T2F2 Synthetic Root CA", "token2-fido2");
}

#[test]
fn google_titan_synthetic_chain_classifies() {
    run_vendor("Google Titan Synthetic Root CA", "google-titan-fido");
}

#[test]
fn feitian_synthetic_chain_classifies() {
    run_vendor("Feitian ePass Synthetic Root CA", "feitian-fido");
}
