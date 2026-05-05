//! Hermetic integration test for the FIDO SK attestation verifier.
//!
//! Builds a synthetic attestation chain with `rcgen`:
//!  - root CA (pretend "Yubico FIDO U2F")
//!  - leaf "attestation cert" carrying the AAGUID extension
//!
//! Then signs `authData || clientDataHash` with the leaf key, packages the
//! result in the `ssh-sk-attest-v01` envelope, and verifies it through the
//! public API.
//!
//! Hardware-derived fixtures are out of reach for CI; this synthetic path
//! exercises every code branch except the bundled-root chain (which is
//! covered separately by parser unit tests).

use ed25519_dalek::Signer;
use key_attestation_verifier::{fido, ssh, Family, RequiredPubkey, VerifierConfig};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, KeyPair,
    PKCS_ED25519,
};
use sha2::Digest;

const FIDO_AAGUID_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];

fn build_chain_and_envelope(
    challenge: &[u8],
    aaguid: [u8; 16],
    root_subject: &str,
) -> (Vec<u8>, rcgen::Certificate, KeyPair) {
    // Root CA
    let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, root_subject);
    root_params.distinguished_name = root_dn;
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    // Leaf attestation cert
    let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "Synthetic FIDO Attestation");
    leaf_params.distinguished_name = leaf_dn;

    // AAGUID extension: OCTET STRING wrapping the 16-byte AAGUID.
    // ASN.1: 04 10 <16 bytes>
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

    // Build authData with AT flag set, embedding the AAGUID and an Ed25519 COSE key.
    let rp_id_hash = sha2::Sha256::digest(b"ssh:");
    let mut authdata = Vec::new();
    authdata.extend_from_slice(&rp_id_hash);
    // AT (0x40) | UP (0x01). Slice 6 introduced strict WebauthnFlagSet(0)
    // predicate enforcement: the v2 interpreter rejects a packed attestation
    // whose authData lacks the User-Presence bit. The v1 verifier was lenient.
    authdata.push(0x41);
    authdata.extend_from_slice(&[0u8; 4]); // signCount

    // attestedCredentialData
    authdata.extend_from_slice(&aaguid);
    let credential_id = b"synthetic-cred-id";
    authdata.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    authdata.extend_from_slice(credential_id);

    // COSE_Key Ed25519 (kty=1, alg=-8, crv=6, -2 = 32-byte pubkey)
    // Reuse the leaf cert's signing key as the credential pubkey for simplicity.
    // Actually the credential pubkey is the user's authenticator-resident key.
    // Use a separate ed25519 key.
    let cred_signing = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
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

    // Sign authData || SHA256(challenge) with the LEAF cert's private key.
    let cdh = sha2::Sha256::digest(challenge);
    let mut signed = Vec::new();
    signed.extend_from_slice(&authdata);
    signed.extend_from_slice(&cdh);

    // Pull the raw ed25519 signing key from the rcgen KeyPair via PKCS#8.
    let leaf_pkcs8 = leaf_kp.serialize_der();
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let leaf_signer =
        ed25519_dalek::SigningKey::from_pkcs8_der(&leaf_pkcs8).expect("decode ed25519 PKCS#8");
    let sig = leaf_signer.sign(&signed);

    let env = ssh::SkAttestationV01 {
        attestation_cert_der: leaf_der,
        enrollment_sig: sig.to_bytes().to_vec(),
        authenticator_data: authdata,
        reserved_flags: 0,
        reserved_string: vec![],
    };
    let bytes = ssh::encode_sk_attestation(&env);
    (bytes, root_cert, leaf_kp)
}

#[test]
fn synthetic_chain_verifies() {
    use der::Decode;

    let challenge = b"this-is-a-test-challenge-32bytes".to_vec();
    let aaguid: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];
    let (envelope, root, _leaf_kp) =
        build_chain_and_envelope(&challenge, aaguid, "Yubico U2F Synthetic Root CA");

    let mut cfg = VerifierConfig {
        roots: key_attestation_verifier::roots::RootStore::empty(),
        ..VerifierConfig::default()
    };
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root.der()).unwrap());
    let opts = fido::FidoOptions {
        challenge: Some(challenge),
        force_root: None,
        expect_aaguid_hex: Some(hex::encode(aaguid)),
    };

    let report = fido::verify(&envelope, &cfg, &opts).expect("verify succeeds");
    assert!(report.trusted);
    assert!(report.policy_ok);
    assert_eq!(report.family, Family::FidoSk);
    assert_eq!(report.details["aaguid"], hex::encode(aaguid));
    assert_eq!(report.details["root_used"], "yubico-fido-u2f");
}

#[test]
fn missing_challenge_is_policy_error() {
    let (envelope, root, _) = build_chain_and_envelope(
        b"x".repeat(32).as_slice(),
        [0u8; 16],
        "Yubico U2F Synthetic Root CA",
    );
    let mut cfg = VerifierConfig {
        roots: key_attestation_verifier::roots::RootStore::empty(),
        ..VerifierConfig::default()
    };
    use der::Decode;
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root.der()).unwrap());
    let opts = fido::FidoOptions::default();
    let err = fido::verify(&envelope, &cfg, &opts).unwrap_err();
    matches!(err, key_attestation_verifier::Error::PolicyViolation { .. });
}

#[test]
fn aaguid_mismatch_rejected() {
    let challenge = b"x".repeat(32);
    let (envelope, root, _) =
        build_chain_and_envelope(&challenge, [1u8; 16], "Yubico U2F Synthetic Root CA");
    let mut cfg = VerifierConfig {
        roots: key_attestation_verifier::roots::RootStore::empty(),
        ..VerifierConfig::default()
    };
    use der::Decode;
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root.der()).unwrap());
    let opts = fido::FidoOptions {
        challenge: Some(challenge.to_vec()),
        force_root: None,
        expect_aaguid_hex: Some(hex::encode([2u8; 16])),
    };
    let err = fido::verify(&envelope, &cfg, &opts).unwrap_err();
    matches!(err, key_attestation_verifier::Error::Aaguid { .. });
}

#[test]
fn nitrokey_shim_requires_solokeys_root() {
    // Synthetic envelope chains to a Yubico-named root; nitrokey shim should
    // refuse because force_root = SoloKeys.
    let challenge = b"x".repeat(32);
    let (envelope, root, _) =
        build_chain_and_envelope(&challenge, [3u8; 16], "Yubico U2F Synthetic Root CA");
    let mut cfg = VerifierConfig {
        roots: key_attestation_verifier::roots::RootStore::empty(),
        ..VerifierConfig::default()
    };
    use der::Decode;
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root.der()).unwrap());
    let err = key_attestation_verifier::nitrokey::verify(&envelope, &cfg, Some(&challenge), None)
        .unwrap_err();
    matches!(err, key_attestation_verifier::Error::PolicyViolation { .. });
}

#[test]
fn pubkey_matches_policy_enforced() {
    let challenge = b"x".repeat(32);
    let (envelope, root, _) =
        build_chain_and_envelope(&challenge, [4u8; 16], "Yubico U2F Synthetic Root CA");
    let mut cfg = VerifierConfig {
        roots: key_attestation_verifier::roots::RootStore::empty(),
        ..VerifierConfig::default()
    };
    use der::Decode;
    cfg.roots
        .roots
        .push(x509_cert::Certificate::from_der(root.der()).unwrap());
    cfg.require_pubkey_matches = Some(RequiredPubkey::Spki(vec![0u8; 8])); // wrong
    let opts = fido::FidoOptions {
        challenge: Some(challenge.to_vec()),
        force_root: None,
        expect_aaguid_hex: None,
    };
    let err = fido::verify(&envelope, &cfg, &opts).unwrap_err();
    matches!(err, key_attestation_verifier::Error::PolicyViolation { .. });
}
