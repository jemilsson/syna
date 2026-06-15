//! Apple Secure Enclave attestation verifier.
//!
//! # Background and format
//!
//! Apple Secure Enclave (SE) backed keys created on macOS via
//! `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave` and an access
//! control object can produce an attestation via `SecKeyCreateAttestation`
//! (Security framework, macOS 10.12+, iOS 10+). This is the mechanism used by
//! Secretive (<https://github.com/maxgoedjen/secretive>) for SSH keys and by
//! the App Attest API on iOS/iPadOS for app-attestation.
//!
//! There are two related-but-distinct flavors:
//!
//! 1. **App Attest** (DeviceCheck `DCAppAttestService`): the TEE produces a
//!    CBOR-encoded WebAuthn-style attestation with `fmt = "apple-appattest"`
//!    that contains an `x5c` chain of two certificates anchoring at
//!    "Apple App Attestation Root CA"
//!    (<https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>).
//!    Documented in Apple's "Validating apps that connect to your server"
//!    guide (<https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server>).
//!    The leaf carries OID `1.2.840.113635.100.8.2` whose value is an
//!    `OCTET STRING` wrapping a SEQUENCE { [1] nonce } containing
//!    `SHA-256(authenticatorData || clientDataHash)`.
//!
//! 2. **SEP key attestation** (`SecKeyCreateAttestation`): the chain is
//!    produced as a sequence of DER X.509 certificates. Secretive's
//!    `Sources/Packages/Sources/SecretKit/SecureEnclave/SecureEnclaveStore.swift`
//!    invokes `SecKeyCreateAttestation` with the two attestation key types
//!    `kSecKeyAttestationKeyTypeSecureEnclave` and
//!    `kSecKeyAttestationKeyTypeGID`, concatenating them into the on-disk
//!    blob. The chain anchors at the **same** "Apple App Attestation Root CA"
//!    on modern OS releases; older OS versions used the now-superseded
//!    "Apple Anonymous Attestation Root" / Apple Application Integration CA.
//!    The leaf's subject is anonymous; the leaf carries Apple-private OIDs
//!    under `1.2.840.113635.100.8.*` (most notably `.10.1` and `.8.2`)
//!    encoding the SEP-attested key properties (e.g. ACL flags such as
//!    "presence required" / biometric requirement).
//!
//! Apple's PEN (Private Enterprise Number) is `1.2.840.113635`. Custom OIDs
//! relevant here (per WebAuthn registry + Apple developer forum threads):
//! - `1.2.840.113635.100.8.2`  AppleAppAttestNonce        (App Attest)
//! - `1.2.840.113635.100.8.3`  AppleSepKeyProperties      (SEP attestation)
//! - `1.2.840.113635.100.10.1` AppleSepUikKeyProperties   (SEP attestation)
//!
//! Sources cross-checked while implementing this module:
//! - <https://developer.apple.com/documentation/security/seckeycreateattestation>
//! - <https://developer.apple.com/documentation/devicecheck/validating_apps_that_connect_to_your_server>
//! - <https://github.com/maxgoedjen/secretive> (SecureEnclaveStore.swift)
//! - WebAuthn formal `apple` attestation statement format
//!   (W3C WebAuthn-Level-2 §8.8) which uses identical chain mechanics.
//!
//! # Implementation status
//!
//! Stage B implements the **structural** layer: parse a PEM/DER chain, build
//! and verify it against the bundled Apple root, surface basic policy
//! signals derived from extension presence. Decoding the inner SEP property
//! ASN.1 (the bit-flag for "presence required" / biometric / device passcode
//! gating) is **not** yet decoded byte-for-byte: Apple's encoding is not
//! formally documented and reverse-engineering against a real fixture is
//! deferred to Stage C when hardware captures arrive. The presence of the
//! `.10.1` / `.8.3` extension is reported in `details` so the user can
//! manually inspect.
//!
//! `--require-touch` and `--require-biometric` therefore behave as follows
//! today: they require that the SEP property OID be **present** in the leaf
//! (a necessary but not sufficient condition); when bit-decoding lands in
//! Stage C, the same flags will additionally enforce the relevant ACL bits.
//! This is documented in `--help` and surfaced in the JSON report under
//! `details.policy_decoding = "structural-only-stage-b"`.

use crate::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
use crate::recipe::registry::ProofKind;
use crate::{AttestationReport, Error, Family, VerifierConfig};
use const_oid::ObjectIdentifier;
use der::{Decode, Encode};
use serde_json::json;
use x509_cert::Certificate;

/// Apple's PEN: 1.2.840.113635.
pub const APPLE_PEN: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113635");
pub const APPLE_APPATTEST_NONCE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.2");
pub const APPLE_SEP_KEY_PROPERTIES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.3");
pub const APPLE_SEP_UIK_KEY_PROPERTIES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113635.100.10.1");

/// SEP ACL flag set decoded from the leaf certificate's Apple-private
/// extensions. Every field is `Option<bool>` because the on-wire layout of
/// the `1.2.840.113635.100.10.x` / `100.8.3` extensions is not published in
/// any open-source Apple drop and we have not yet reverse-engineered it
/// against real hardware captures: see `docs/apple-se-acl-research.md` for
/// the full audit trail. `None` therefore means "the ACL extension was
/// present in the cert but this bit's meaning is undecoded"; `Some(true)` /
/// `Some(false)` are reserved for once decoding is implemented and the bit
/// was observed set / clear respectively. The bit names mirror
/// `SecAccessControlCreateFlags` from Apple's
/// `header_symlinks/Security/SecAccessControl.h`.
#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct SepAclFlags {
    pub user_presence: Option<bool>,
    pub biometry_any: Option<bool>,
    pub biometry_current_set: Option<bool>,
    pub device_passcode: Option<bool>,
    pub companion: Option<bool>,
    pub or_combinator: Option<bool>,
    pub and_combinator: Option<bool>,
    pub private_key_usage: Option<bool>,
    pub application_password: Option<bool>,
    /// OIDs under `1.2.840.113635.100.*` that were observed on the leaf and
    /// whose value bytes contributed to this struct.
    pub source_oids: Vec<String>,
}

/// Try to decode SEP ACL flags from a leaf cert. Returns `None` when no
/// candidate Apple SEP key-properties extension is present at all; returns
/// `Some(SepAclFlags { source_oids: [...], <every flag>: None })` when an
/// extension is present but its byte layout is not yet decoded. The latter
/// is the current state for all real Apple SE leaves until the layout is
/// reverse-engineered against hardware fixtures: see
/// `docs/apple-se-acl-research.md`.
pub fn decode_sep_acl(cert: &Certificate) -> Option<SepAclFlags> {
    let exts = collect_apple_exts(cert);
    let candidates: Vec<String> = exts
        .iter()
        .filter_map(|(o, _)| {
            if *o == APPLE_SEP_KEY_PROPERTIES || *o == APPLE_SEP_UIK_KEY_PROPERTIES {
                Some(o.to_string())
            } else {
                None
            }
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    Some(SepAclFlags {
        source_oids: candidates,
        ..SepAclFlags::default()
    })
}

/// Parsed certificate chain from the input bundle.
struct Bundle {
    leaf: Certificate,
    intermediates: Vec<Certificate>,
}

#[derive(Default, Debug, Clone, serde::Serialize)]
pub struct ApplePolicy {
    pub require_touch: bool,
    pub require_biometric: bool,
}

/// Apple SE attestation verifier entry point.
///
/// Accepts the on-disk attestation as either a PEM bundle (concatenated
/// `-----BEGIN CERTIFICATE-----` blocks, leaf first) or a single DER
/// certificate. CBOR App Attest envelopes (`fmt = "apple-appattest"`) are not
/// yet handled in Stage B (autodetect routes them here but verify will return
/// `Parse` with a clear message until Stage C).
pub fn verify(input: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_with_policy(input, cfg, &ApplePolicy::default())
}

pub fn verify_with_policy(
    input: &[u8],
    cfg: &VerifierConfig,
    policy: &ApplePolicy,
) -> Result<AttestationReport, Error> {
    let parsed = parse_input(input)?;

    // Build the on-the-fly bundle: object 0 = leaf DER, objects 1..N =
    // intermediate DERs. The single op is X509Chain against the Apple
    // App Attestation root named-set.
    let leaf_der = parsed
        .leaf
        .to_der()
        .map_err(|e| Error::Parse(format!("apple_se: leaf to_der: {e}")))?;
    let intermediates_der: Vec<Vec<u8>> = parsed
        .intermediates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            c.to_der()
                .map_err(|e| Error::Parse(format!("apple_se: intermediates[{i}] to_der: {e}")))
        })
        .collect::<Result<_, _>>()?;
    let (objects, ops) = crate::chain_helpers::build_x509_chain_recipe(
        &leaf_der,
        &intermediates_der,
        "apple-app-attestation-root",
        "apple_se",
    )?;

    // Pick proof_kind based on whether the caller supplied a pubkey to bind.
    // If they did, we attempt Strong; otherwise we fall back to Structural so
    // existing chain-only callers still succeed.
    let proof_kind = if cfg.require_pubkey_matches.is_some() {
        ProofKind::HardwareBoundStrong
    } else {
        ProofKind::HardwareBoundStructural
    };

    let payload_chain = {
        let mut v = Vec::with_capacity(1 + parsed.intermediates.len());
        v.push(
            parsed
                .leaf
                .to_der()
                .map_err(|e| Error::Parse(format!("apple_se: leaf to_der (payload): {e}")))?,
        );
        for (i, c) in parsed.intermediates.iter().enumerate() {
            v.push(c.to_der().map_err(|e| {
                Error::Parse(format!(
                    "apple_se: intermediates[{i}] to_der (payload): {e}"
                ))
            })?);
        }
        v
    };
    let bundle = AttestationBundle::new(Payload::AppleSe {
        chain: payload_chain,
    })
    .with_recipe(proof_kind, RECIPE_VERSION_CURRENT, objects, ops);

    let mut report = crate::recipe::interp::execute_bundle(&bundle, cfg)?;
    // The interpreter sets trusted=true; force the Family discriminant.
    report.family = Family::AppleSecureEnclave;

    let leaf_exts = collect_apple_exts(&parsed.leaf);

    // Cross-cutting verdicts. Apple SEP ACL bit layout is undocumented; we
    // cannot decode userPresence / biometryAny / devicePasscode flags reliably
    // yet. Mark structural-only and refuse to assert presence/UV until a real
    // fixture lets us reverse-engineer the layout.
    report.verdicts.presence.asserted = false;
    report.verdicts.presence.source = "apple-acl-structural".into();
    report.verdicts.user_verification.asserted = false;
    report.verdicts.user_verification.source = "apple-acl-structural".into();

    // Stage-B policy bits the interpreter does not own.
    let mut policy_ok = true;
    let mut policy_errors: Vec<String> = Vec::new();
    if (policy.require_touch || policy.require_biometric)
        && !leaf_exts
            .iter()
            .any(|(o, _)| *o == APPLE_SEP_KEY_PROPERTIES || *o == APPLE_SEP_UIK_KEY_PROPERTIES)
    {
        policy_ok = false;
        policy_errors.push("Apple SEP key properties extension absent; cannot enforce ACL".into());
    }
    if let Err(e) = report.enforce_presence_uv(&cfg.policy) {
        policy_ok = false;
        policy_errors.push(format!("{e}"));
    }
    report.policy_ok = report.policy_ok && policy_ok;
    report.errors.extend(policy_errors);

    let interp_details = report.details.clone();
    report.details = json!({
        "apple_extensions_present": leaf_exts
            .iter()
            .map(|(o, _)| o.to_string())
            .collect::<Vec<_>>(),
        "policy_decoding": "structural-only-stage-b",
        "sep_acl": decode_sep_acl(&parsed.leaf),
        "interpreter": interp_details,
        "proof_kind": match proof_kind {
            ProofKind::HardwareBoundStrong => "hardware_bound_strong",
            ProofKind::HardwareBoundStructural => "hardware_bound_structural",
            _ => "other",
        },
    });

    Ok(report)
}

fn parse_input(input: &[u8]) -> Result<Bundle, Error> {
    // Try PEM bundle first.
    if input.starts_with(b"-----BEGIN") || contains_pem_marker(input) {
        let mut certs = crate::roots::parse_pem_bundle(input);
        if certs.is_empty() {
            return Err(Error::Parse(
                "Apple SE: PEM-marked input contained no parseable certificates".into(),
            ));
        }
        let leaf = certs.remove(0);
        return Ok(Bundle {
            leaf,
            intermediates: certs,
        });
    }
    // Fall back to single DER cert.
    let leaf = Certificate::from_der(input)
        .map_err(|e| Error::Parse(format!("Apple SE: not PEM and not DER cert: {e}")))?;
    Ok(Bundle {
        leaf,
        intermediates: Vec::new(),
    })
}

fn contains_pem_marker(input: &[u8]) -> bool {
    let needle = b"-----BEGIN CERTIFICATE-----";
    input.windows(needle.len()).any(|w| w == needle)
}

fn collect_apple_exts(cert: &Certificate) -> Vec<(ObjectIdentifier, Vec<u8>)> {
    let mut out = Vec::new();
    if let Some(exts) = &cert.tbs_certificate.extensions {
        for ext in exts {
            // Apple OIDs all live under the PEN 1.2.840.113635.
            let oid_str = ext.extn_id.to_string();
            if oid_str.starts_with("1.2.840.113635.") {
                out.push((ext.extn_id, ext.extn_value.as_bytes().to_vec()));
            }
        }
    }
    out
}

/// Cheap sniffer for autodetect: returns true if any certificate in the input
/// (PEM or DER) carries an Apple PEN extension.
pub fn looks_like_apple_attestation(input: &[u8]) -> bool {
    // Quick textual sniff for PEM bundles: parse and check OIDs.
    let needle_pen_oid_str = b"1.2.840.113635.100.8";
    if input
        .windows(needle_pen_oid_str.len())
        .any(|w| w == needle_pen_oid_str)
    {
        return true;
    }
    if let Ok(bundle) = parse_input(input) {
        if !collect_apple_exts(&bundle.leaf).is_empty() {
            return true;
        }
    }
    // Heuristic: bundled with the root cert subject string.
    let needle = b"Apple App Attestation";
    input.windows(needle.len()).any(|w| w == needle)
}

// --- Tests ---------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, Certificate as RcgenCert, CertificateParams, CustomExtension, DnType,
        IsCa, KeyPair,
    };

    fn synth_chain() -> (Vec<u8>, String) {
        // Root CA.
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Synthetic Apple Root");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_kp = KeyPair::generate().unwrap();
        let root: RcgenCert = root_params.self_signed(&root_kp).unwrap();

        // Leaf with an Apple PEN extension to exercise the OID extraction path.
        let mut leaf_params =
            CertificateParams::new(vec!["Synthetic Apple SE Leaf".into()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "Synthetic Apple SE Leaf");
        // 1.2.840.113635.100.8.3 with arbitrary OCTET STRING payload.
        let custom = CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 3],
            vec![0x04, 0x02, 0xAA, 0xBB],
        );
        leaf_params.custom_extensions.push(custom);
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();

        let leaf_pem = leaf.pem();
        let root_pem = root.pem();
        let bundle = format!("{leaf_pem}\n{root_pem}");
        (bundle.into_bytes(), root_pem)
    }

    #[test]
    fn synthetic_apple_chain_verifies() {
        let (bundle_pem, root_pem) = synth_chain();
        // Inject the synthetic root into a fresh trust store.
        let mut store = crate::roots::RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(root_pem.as_bytes()));

        let cfg = VerifierConfig {
            roots: store,
            ..Default::default()
        };
        let report = verify(&bundle_pem, &cfg).expect("verify");
        assert!(report.trusted);
        assert_eq!(report.family, Family::AppleSecureEnclave);
        let exts = report.details.get("apple_extensions_present").unwrap();
        assert!(
            exts.as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some("1.2.840.113635.100.8.3")),
            "expected Apple SEP key properties OID present"
        );
    }

    #[test]
    fn require_touch_fails_when_extension_absent() {
        // Build a chain WITHOUT the SEP properties OID. Subject still needs
        // "apple" so the named-set "apple-app-attestation-root" matches.
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Apple-Like Plain Root");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_kp = KeyPair::generate().unwrap();
        let root: RcgenCert = root_params.self_signed(&root_kp).unwrap();
        let leaf_params = CertificateParams::new(vec!["Plain Leaf".into()]).unwrap();
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();
        let leaf_pem = leaf.pem();
        let root_pem = root.pem();
        let bundle = format!("{leaf_pem}\n{root_pem}");

        let mut store = crate::roots::RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(root_pem.as_bytes()));
        let cfg = VerifierConfig {
            roots: store,
            ..Default::default()
        };
        let report = verify_with_policy(
            bundle.as_bytes(),
            &cfg,
            &ApplePolicy {
                require_touch: true,
                require_biometric: false,
            },
        )
        .expect("verify");
        assert!(report.trusted);
        assert!(!report.policy_ok, "policy should fail without SEP ext");
    }

    #[test]
    fn decode_sep_acl_present_but_undecoded() {
        // synth_chain() injects 1.2.840.113635.100.8.3 (APPLE_SEP_KEY_PROPERTIES).
        let (bundle_pem, _) = synth_chain();
        let mut certs = crate::roots::parse_pem_bundle(&bundle_pem);
        let leaf = certs.remove(0);
        let acl = decode_sep_acl(&leaf).expect("ext present, struct should be Some");
        assert!(
            acl.source_oids
                .iter()
                .any(|s| s == "1.2.840.113635.100.8.3"),
            "source_oids should record the SEP key properties OID, got {:?}",
            acl.source_oids
        );
        // Every named flag is None until the layout is reverse-engineered:
        // docs/apple-se-acl-research.md outcome (3).
        assert_eq!(acl.user_presence, None);
        assert_eq!(acl.biometry_any, None);
        assert_eq!(acl.biometry_current_set, None);
        assert_eq!(acl.device_passcode, None);
        assert_eq!(acl.companion, None);
        assert_eq!(acl.or_combinator, None);
        assert_eq!(acl.and_combinator, None);
        assert_eq!(acl.private_key_usage, None);
        assert_eq!(acl.application_password, None);
    }

    #[test]
    fn decode_sep_acl_returns_none_when_no_extension() {
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Plain Root");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_kp = KeyPair::generate().unwrap();
        let root: RcgenCert = root_params.self_signed(&root_kp).unwrap();
        let leaf_params = CertificateParams::new(vec!["Plain Leaf".into()]).unwrap();
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf_rc = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();
        let leaf = Certificate::from_der(leaf_rc.der()).expect("rcgen leaf parses as DER");
        assert!(decode_sep_acl(&leaf).is_none());
    }

    #[test]
    fn looks_like_apple_attestation_recognizes_pen() {
        let (bundle, _) = synth_chain();
        assert!(looks_like_apple_attestation(&bundle));
        assert!(!looks_like_apple_attestation(b"hello world"));
    }

    // -- Stage E.6: HardwareBoundStrong via SPKI binding ----------------

    #[test]
    fn apple_se_strong_succeeds_when_spki_matches() {
        use der::Encode;
        let (bundle_pem, root_pem) = synth_chain();
        // Extract leaf SPKI from the synth chain.
        let mut certs = crate::roots::parse_pem_bundle(&bundle_pem);
        let leaf = certs.remove(0);
        let spki = leaf
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();

        let mut store = crate::roots::RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(root_pem.as_bytes()));
        let cfg = VerifierConfig {
            roots: store,
            require_pubkey_matches: Some(crate::RequiredPubkey::Spki(spki)),
            ..Default::default()
        };
        let report = verify(&bundle_pem, &cfg).expect("verify");
        assert!(report.trusted);
        assert!(report.policy_ok);
        let pk = report.details.get("proof_kind").unwrap();
        assert_eq!(pk.as_str(), Some("hardware_bound_strong"));
    }

    #[test]
    fn apple_se_strong_fails_when_spki_mismatched() {
        let (bundle_pem, root_pem) = synth_chain();
        let mut store = crate::roots::RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(root_pem.as_bytes()));
        let cfg = VerifierConfig {
            roots: store,
            // Wrong SPKI bytes: 32 zero bytes will never match.
            require_pubkey_matches: Some(crate::RequiredPubkey::Spki(vec![0u8; 32])),
            ..Default::default()
        };
        let err = verify(&bundle_pem, &cfg).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("LeafSpkiBindsToCallerPubkey") && msg.contains("does not match"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn apple_se_strong_fails_without_binding() {
        // Pack a Strong-claiming bundle but verify without a caller pubkey:
        // the LeafSpkiBindsToCallerPubkey predicate must fail closed.
        use crate::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
        use crate::recipe::ops::{ObjectRef, Op};
        use crate::recipe::registry::ProofKind;
        let (bundle_pem, root_pem) = synth_chain();
        let mut certs = crate::roots::parse_pem_bundle(&bundle_pem);
        let leaf = certs.remove(0);
        let leaf_der = der::Encode::to_der(&leaf).unwrap();

        let mut store = crate::roots::RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(root_pem.as_bytes()));
        let cfg = VerifierConfig {
            roots: store,
            ..Default::default()
        };
        let bundle = AttestationBundle::new(Payload::AppleSe {
            chain: vec![leaf_der.clone()],
        })
        .with_recipe(
            ProofKind::HardwareBoundStrong,
            RECIPE_VERSION_CURRENT,
            vec![leaf_der],
            vec![Op::X509Chain {
                leaf: ObjectRef(0),
                intermediates: vec![],
                to_root_set: "apple-app-attestation-root".into(),
            }],
        );
        let err = crate::recipe::interp::execute_bundle(&bundle, &cfg).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("LeafSpkiBindsToCallerPubkey") && msg.contains("not supplied"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn apple_se_structural_still_works_without_binding() {
        let (bundle_pem, root_pem) = synth_chain();
        let mut store = crate::roots::RootStore::empty();
        store
            .roots
            .extend(crate::roots::parse_pem_bundle(root_pem.as_bytes()));
        let cfg = VerifierConfig {
            roots: store,
            ..Default::default()
        };
        let report = verify(&bundle_pem, &cfg).expect("verify");
        assert!(report.trusted);
        assert!(report.policy_ok);
        let pk = report.details.get("proof_kind").unwrap();
        assert_eq!(pk.as_str(), Some("hardware_bound_structural"));
    }

    #[test]
    #[ignore = "requires bundled Apple root chain to a real SE attestation; supply a fixture"]
    fn real_apple_se_attestation() {
        // Place a real Secretive-exported attestation at
        // tests/fixtures/apple-se/secretive.pem and remove the #[ignore].
        let bytes = std::fs::read("tests/fixtures/apple-se/secretive.pem").unwrap();
        let cfg = VerifierConfig::default();
        let report = verify(&bytes, &cfg).expect("verify");
        assert!(report.trusted);
    }
}
