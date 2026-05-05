//! SmartCard-HSM CVC integration tests against real (non-synthesized)
//! Card Verifiable Certificates.
//!
//! Honesty disclaimer: at the time of writing, NO real-device 4-cert
//! attestation chain (CVREQ + C.DevAut + C.DICA) from an actual
//! SmartCard-HSM / Nitrokey HSM 2 has been located in any public
//! source. The smartcard-hsm.com blog only shows partial TLV dumps; no
//! OSS test corpus we surveyed (scsh-scripts, sc-hsm-embedded, OpenSC,
//! pycvc, ejbca-cert-cvc, Nitrokey support forum) ships a complete
//! captured chain. See `tests/fixtures/smartcard-hsm/NOTES.md` for the
//! sources searched.
//!
//! What this file therefore tests is the next-best thing: the *test*
//! Scheme Root CA `UTSRCACC100001`, distributed by CardContact in
//! `scsh-scripts/sc-hsm/lib/smartcardhsm.js` for use against the
//! universal-test PKI. It is a real, signed, distinct CVC with the same
//! TR-03110 layout and brainpoolP256r1 + id-TA-ECDSA-SHA-256 algorithm
//! pair as the bundled production root, but with a different identity
//! and a different key. Verifying its self-signature exercises the
//! parser, body-hash extraction, and ECDSA verification path on data
//! the existing unit tests have never seen.
//!
//! It does NOT prove that a real device chain works end-to-end; that
//! claim has to wait for a published capture.

use bp256::r1::{ecdsa::Signature as BpSig, BrainpoolP256r1};
use ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256};
use syna::smartcard_hsm::parse_cvc;

type BpVk = ecdsa::VerifyingKey<BrainpoolP256r1>;

const UTSRCACC100001: &[u8] =
    include_bytes!("fixtures/smartcard-hsm/UTSRCACC100001.cvc");

/// id-TA-ECDSA-SHA-256: 0.4.0.127.0.7.2.2.2.2.3
const OID_TA_ECDSA_SHA256: &[u8] =
    &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03];

#[test]
fn utsrcacc_fixture_size_and_hash() {
    // Pin the fixture so a silent corruption / replacement is caught.
    assert_eq!(UTSRCACC100001.len(), 441);
    let digest = Sha256::digest(UTSRCACC100001);
    assert_eq!(
        hex::encode(digest),
        "03fc6de4527c8e914eb02cd90b0beb105832562e8fd0a097d6ce047e87fe4a55"
    );
}

#[test]
fn utsrcacc_parses_to_expected_fields() {
    let cvc = parse_cvc(UTSRCACC100001).expect("UTSRCACC must parse");
    assert_eq!(cvc.car, b"UTSRCACC100001", "CAR");
    assert_eq!(cvc.chr, b"UTSRCACC100001", "CHR (self-issued root)");
    assert_eq!(cvc.pubkey_oid, OID_TA_ECDSA_SHA256, "pubkey OID");
    assert_eq!(cvc.signature.len(), 64, "ECDSA r||s on bp256");
    let q = cvc.pubkey_q.expect("UTSRCACC must carry tag 86 Q");
    assert_eq!(q.len(), 65);
    assert_eq!(q[0], 0x04, "SEC1 uncompressed point prefix");
    let params = cvc
        .params
        .expect("SRCA carries full brainpool domain params (tags 81-87)");
    // Cofactor is always 1 for brainpoolP256r1.
    assert_eq!(params.cofactor, &[0x01]);
}

/// The UT root must self-sign correctly under bp256 + SHA-256: identical
/// algorithm pair to the production root, distinct key, independent
/// data. If this verifies, the parser/hash/ECDSA path is exercised on
/// material the unit tests don't touch.
#[test]
fn utsrcacc_self_signature_verifies() {
    let cvc = parse_cvc(UTSRCACC100001).expect("UTSRCACC parse");
    let q = cvc.pubkey_q.expect("Q present");

    let vk = BpVk::from_sec1_bytes(q).expect("decode UTSRCACC pubkey");
    let sig_arr: [u8; 64] = cvc.signature.try_into().expect("64-byte sig");
    let sig = BpSig::from_bytes(&sig_arr.into()).expect("decode UTSRCACC signature");
    let hash = Sha256::digest(cvc.body_raw);
    vk.verify_prehash(&hash, &sig)
        .expect("UTSRCACC self-signature must verify");
}

/// Cross-root negative: UTSRCACC's signature must NOT verify under
/// DESRCACC's pubkey (different curves of trust). Catches a verifier
/// that accidentally accepts any well-formed brainpool signature.
#[test]
fn utsrcacc_signature_does_not_verify_under_desrcacc_pubkey() {
    let ut = parse_cvc(UTSRCACC100001).expect("UT parse");
    let de = parse_cvc(syna::smartcard_hsm::SRCA_DESRCACC100001).expect("DE parse");
    let de_q = de.pubkey_q.expect("DE Q");

    let vk = BpVk::from_sec1_bytes(de_q).expect("decode DE pubkey");
    let sig_arr: [u8; 64] = ut.signature.try_into().expect("64-byte sig");
    let sig = BpSig::from_bytes(&sig_arr.into()).expect("decode UT signature");
    let hash = Sha256::digest(ut.body_raw);
    assert!(
        vk.verify_prehash(&hash, &sig).is_err(),
        "cross-root signature must reject"
    );
}

/// Full-verifier negative: feed UTSRCACC bytes as a "chain" to
/// `verify_chain`, which is anchored on DESRCACC. The CAR
/// (`UTSRCACC100001`) won't match the bundled DE root's CHR
/// (`DESRCACC100001`), so the verifier must fail closed. This is the
/// "rogue self-signed root" attack, and is the only end-to-end
/// `verify_chain` assertion we can make against real (non-DE) data.
#[test]
fn verify_chain_rejects_ut_root_against_de_anchor() {
    let result =
        syna::smartcard_hsm::verify_chain(UTSRCACC100001, &syna::VerifierConfig::default());
    assert!(
        result.is_err(),
        "verify_chain must reject a UT-rooted CVC because the bundled anchor is DE; got {result:?}"
    );
}
