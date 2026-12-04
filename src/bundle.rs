//! Stage D: self-contained CBOR attestation bundle (`.syna`).
//!
//! Wire format: an outer CBOR map shaped like RFC 9787 CMW (Conceptual
//! Messaging Wrapper). The bundle is a single CBOR item containing every
//! input the offline verifier needs to validate the attestation: leaf,
//! every intermediate up to (but not including) a bundled root, plus
//! family-specific signing/binding inputs (TPM2 Make/ActivateCredential
//! blobs, FIDO challenge, etc.).
//!
//! Critical invariant: the bundle is **self-contained**. The proof maker
//! is responsible for walking AIA at capture time and embedding every
//! intermediate. The verifier never needs network access for `.syna` input.
//!
//! Per-family payload schemas are documented inline on each [`Payload`]
//! variant and on the `MEDIA_TYPE_*` constants. The on-the-wire encoding
//! is plain `ciborium`-emitted CBOR (definite-length, struct-field order).
//!
//! Fingerprint stability: [`AttestationBundle::fingerprint`] uses a hand-
//! rolled canonical RFC 8949 §4.2.1 encoder for the outer map (definite
//! lengths, lexically sorted text keys, minimal integer encoding) so the
//! 32-byte SHA-256 stays stable across `ciborium` versions and across
//! independent re-implementations in other languages.

use crate::{Error, Family, Policy, RequiredPubkey, VerifierConfig};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const SCHEMA_VERSION: u8 = 2;

pub const MEDIA_TYPE_WEBAUTHN: &str = "application/webauthn-attestation+cbor";
pub const MEDIA_TYPE_YUBIKEY_PIV: &str = "application/vnd.syna.yubikey_piv+cbor";
pub const MEDIA_TYPE_OPENPGP: &str = "application/vnd.syna.openpgp+cbor";
pub const MEDIA_TYPE_TPM2: &str = "application/vnd.syna.tpm2+cbor";
pub const MEDIA_TYPE_APPLE_SE: &str = "application/vnd.syna.apple_se+cbor";
pub const MEDIA_TYPE_FAFNIR: &str = "application/vnd.syna.fafnir+cbor";
pub const MEDIA_TYPE_U2F: &str = "application/vnd.syna.u2f+cbor";
pub const MEDIA_TYPE_YUBIHSM: &str = "application/vnd.syna.yubihsm+cbor";
pub const MEDIA_TYPE_SMARTCARD_HSM: &str = "application/vnd.syna.smartcard_hsm+cbor";
pub const MEDIA_TYPE_ANDROID_KEY: &str = "application/vnd.syna.android_key+cbor";

pub const KNOWN_MEDIA_TYPES: &[&str] = &[
    MEDIA_TYPE_WEBAUTHN,
    MEDIA_TYPE_YUBIKEY_PIV,
    MEDIA_TYPE_OPENPGP,
    MEDIA_TYPE_TPM2,
    MEDIA_TYPE_APPLE_SE,
    MEDIA_TYPE_FAFNIR,
    MEDIA_TYPE_U2F,
    MEDIA_TYPE_YUBIHSM,
    MEDIA_TYPE_SMARTCARD_HSM,
    MEDIA_TYPE_ANDROID_KEY,
];

/// Family discriminator stored on the wire as snake_case text.
pub mod family_str {
    pub const YUBIKEY_PIV: &str = "yubikey_piv";
    pub const OPENPGP: &str = "openpgp";
    pub const FIDO_SK: &str = "fido_sk";
    pub const NITROKEY_FIDO: &str = "nitrokey_fido";
    pub const TPM2: &str = "tpm2";
    pub const APPLE_SE: &str = "apple_se";
    pub const FAFNIR: &str = "fafnir";
    pub const U2F: &str = "u2f";
    pub const YUBIHSM: &str = "yubihsm";
    pub const SMARTCARD_HSM: &str = "smartcard_hsm";
    pub const ANDROID_KEY: &str = "android_key";
}

/// Wire image of [`crate::Policy`]; a small struct repeated here so we never
/// accidentally serialize private fields if `Policy` grows them later.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyHint {
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_touch: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_user_verification: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_firmware: Option<(u8, u8, u8)>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_fips: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_generated_on_card: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_imported: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl From<&Policy> for PolicyHint {
    fn from(p: &Policy) -> Self {
        Self {
            require_touch: p.require_touch,
            require_user_verification: p.require_user_verification,
            min_firmware: p.min_firmware,
            require_fips: p.require_fips,
            require_generated_on_card: p.require_generated_on_card,
            allow_imported: p.allow_imported,
        }
    }
}

impl PolicyHint {
    pub fn into_policy(self) -> Policy {
        Policy {
            require_touch: self.require_touch,
            require_user_verification: self.require_user_verification,
            min_firmware: self.min_firmware,
            require_fips: self.require_fips,
            require_generated_on_card: self.require_generated_on_card,
            allow_imported: self.allow_imported,
            require_capabilities: Vec::new(),
            key_policy: Default::default(),
        }
    }
}

/// Wire-format binding hint: the proof maker may pin the bundle to a
/// specific public key so the verifier can cross-check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum BindingHint {
    SshLine(String),
    SshFingerprintSha256(String),
    Spki(#[serde(with = "serde_bytes")] Vec<u8>),
}

impl From<&RequiredPubkey> for BindingHint {
    fn from(r: &RequiredPubkey) -> Self {
        match r {
            RequiredPubkey::SshLine(s) => BindingHint::SshLine(s.clone()),
            RequiredPubkey::SshFingerprintSha256(s) => BindingHint::SshFingerprintSha256(s.clone()),
            RequiredPubkey::Spki(b) => BindingHint::Spki(b.clone()),
        }
    }
}

impl BindingHint {
    pub fn into_required(self) -> RequiredPubkey {
        match self {
            BindingHint::SshLine(s) => RequiredPubkey::SshLine(s),
            BindingHint::SshFingerprintSha256(s) => RequiredPubkey::SshFingerprintSha256(s),
            BindingHint::Spki(b) => RequiredPubkey::Spki(b),
        }
    }
}

/// Per-family payload variants.
///
/// # Schemas (CBOR maps with text keys)
///
/// **YubikeyPiv** (`application/vnd.syna.yubikey_piv+cbor`)
/// ```text
/// { "leaf": bytes(DER), "intermediates": [bytes(DER)] }
/// ```
///
/// **OpenPgp** (`application/vnd.syna.openpgp+cbor`)
/// ```text
/// { "leaf": bytes(DER), "intermediates": [bytes(DER)],
///   "ssh_pubkey": text? }
/// ```
///
/// **FidoSk / NitrokeyFido** (`application/webauthn-attestation+cbor`)
/// The outer `payload` field is a verbatim WebAuthn `attestationObject`.
/// The challenge required to recompute clientDataHash is carried in this
/// `Payload` variant (out-of-band of the attestationObject) so we keep
/// browser/passkey-tool interop on the raw payload bytes. At write time
/// the wrapper serializer puts the attestationObject in `outer.payload`
/// and the challenge in `outer.fido_challenge`.
///
/// **Tpm2** (`application/vnd.syna.tpm2+cbor`)
/// ```text
/// { "ek_cert": bytes(DER), "ek_intermediates": [bytes(DER)],
///   "ak_public": bytes(TPM2B_PUBLIC),
///   "makecred": bytes, "secret": bytes,
///   "certify": bytes(TPMS_ATTEST), "signature": bytes,
///   "user_key": bytes(TPM2B_PUBLIC),
///   "hash_alg": text ("sha256"|"sha384"|"sha512"),
///   "strict_binding": bool }
/// ```
///
/// **AppleSe** (`application/vnd.syna.apple_se+cbor`)
/// ```text
/// { "chain": [bytes(DER)] }    -- leaf first; intermediates follow
/// ```
///
/// **Fafnir** (`application/vnd.syna.fafnir+cbor`) - alias of Tpm2 for
/// Fafnir-platform proofs; same inner schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    YubikeyPiv {
        leaf: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
    },
    OpenPgp {
        leaf: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
        ssh_pubkey: Option<String>,
    },
    FidoSk {
        attestation_object: Vec<u8>,
        challenge: Vec<u8>,
    },
    NitrokeyFido {
        attestation_object: Vec<u8>,
        challenge: Vec<u8>,
    },
    Tpm2(Tpm2Payload),
    AppleSe {
        chain: Vec<Vec<u8>>,
    },
    Fafnir(Tpm2Payload),
    /// FIDO U2F (CTAP1) raw register-response attestation. Verifier
    /// reconstructs the device-signed message from the three fields
    /// and chains the embedded attestation cert to the bundled vendor
    /// FIDO U2F root (today: Yubico).
    U2f {
        register_response: Vec<u8>,
        application_param: Vec<u8>, // sha256(appId)
        challenge_param: Vec<u8>,   // sha256(clientData)
    },
    /// YubiHSM 2 per-key attestation. Same shape as YubiKey PIV
    /// (leaf + intermediates) but chains to Yubico's unified
    /// "Yubico Attestation Root 1" hierarchy rather than the older
    /// per-product PIV root.
    YubiHsm {
        leaf: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
    },
    /// SmartCard-HSM key attestation (Nitrokey HSM 2 and other
    /// CardContact-based devices). Carries the raw concatenated CVC
    /// chain (CVREQ + DevAut + DICA, leaf-first); the SRCA root is
    /// bundled in syna and not transported. Verifier is currently a
    /// stub: see `src/smartcard_hsm.rs` for the pending CVC parser
    /// and brainpoolP256r1 ECDSA work.
    SmartCardHsm {
        cvc_chain: Vec<u8>,
    },
    /// Android Keystore (StrongBox / TEE) per-key attestation. The leaf
    /// carries the KeyDescription extension at OID 1.3.6.1.4.1.11129.2.1.17;
    /// the chain anchors at one of Google's published Hardware Attestation
    /// roots (see `trust-anchors/android-key/`).
    AndroidKey {
        leaf: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2Payload {
    #[serde(with = "serde_bytes")]
    pub ek_cert: Vec<u8>,
    pub ek_intermediates: Vec<serde_bytes::ByteBuf>,
    #[serde(with = "serde_bytes")]
    pub ak_public: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub makecred: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub secret: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub certify: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub user_key: Vec<u8>,
    #[serde(default = "default_hash_alg")]
    pub hash_alg: String,
    #[serde(default)]
    pub strict_binding: bool,
}

fn default_hash_alg() -> String {
    "sha256".into()
}

impl Payload {
    pub fn family(&self) -> Family {
        match self {
            Payload::YubikeyPiv { .. } => Family::YubikeyPiv,
            Payload::OpenPgp { .. } => Family::OpenPgp,
            Payload::FidoSk { .. } => Family::FidoSk,
            Payload::NitrokeyFido { .. } => Family::NitrokeyFido,
            Payload::Tpm2(_) | Payload::Fafnir(_) => Family::Tpm2,
            #[cfg(feature = "apple_se")]
            Payload::AppleSe { .. } => Family::AppleSecureEnclave,
            // The `Family::AppleSecureEnclave` discriminant is gated on
            // `feature = "apple_se"`, but the `Payload::AppleSe` variant itself is
            // always present in the enum. In a build without the `apple_se` feature
            // no code path constructs a `Payload::AppleSe` (parsers and recipe
            // interpreters for that family are gated identically), so reaching this
            // arm indicates a programming error rather than a runtime condition.
            // Returning a wrong-family sentinel here previously was a foot-gun.
            #[cfg(not(feature = "apple_se"))]
            Payload::AppleSe { .. } => {
                unreachable!("Payload::AppleSe constructed without `apple_se` feature")
            }
            Payload::U2f { .. } => Family::U2f,
            Payload::YubiHsm { .. } => Family::YubiHsm,
            Payload::SmartCardHsm { .. } => Family::SmartCardHsm,
            #[cfg(feature = "android_key")]
            Payload::AndroidKey { .. } => Family::AndroidKey,
            // See note on `apple_se` above: `Family::AndroidKey` is feature-gated,
            // but the payload variant is not. Construction without the feature is
            // impossible by construction.
            #[cfg(not(feature = "android_key"))]
            Payload::AndroidKey { .. } => {
                unreachable!("Payload::AndroidKey constructed without `android_key` feature")
            }
        }
    }

    pub fn family_str(&self) -> &'static str {
        match self {
            Payload::YubikeyPiv { .. } => family_str::YUBIKEY_PIV,
            Payload::OpenPgp { .. } => family_str::OPENPGP,
            Payload::FidoSk { .. } => family_str::FIDO_SK,
            Payload::NitrokeyFido { .. } => family_str::NITROKEY_FIDO,
            Payload::Tpm2(_) => family_str::TPM2,
            Payload::Fafnir(_) => family_str::FAFNIR,
            Payload::AppleSe { .. } => family_str::APPLE_SE,
            Payload::U2f { .. } => family_str::U2F,
            Payload::YubiHsm { .. } => family_str::YUBIHSM,
            Payload::SmartCardHsm { .. } => family_str::SMARTCARD_HSM,
            Payload::AndroidKey { .. } => family_str::ANDROID_KEY,
        }
    }

    pub fn media_type(&self) -> &'static str {
        match self {
            Payload::YubikeyPiv { .. } => MEDIA_TYPE_YUBIKEY_PIV,
            Payload::OpenPgp { .. } => MEDIA_TYPE_OPENPGP,
            Payload::FidoSk { .. } | Payload::NitrokeyFido { .. } => MEDIA_TYPE_WEBAUTHN,
            Payload::Tpm2(_) => MEDIA_TYPE_TPM2,
            Payload::Fafnir(_) => MEDIA_TYPE_FAFNIR,
            Payload::AppleSe { .. } => MEDIA_TYPE_APPLE_SE,
            Payload::U2f { .. } => MEDIA_TYPE_U2F,
            Payload::YubiHsm { .. } => MEDIA_TYPE_YUBIHSM,
            Payload::SmartCardHsm { .. } => MEDIA_TYPE_SMARTCARD_HSM,
            Payload::AndroidKey { .. } => MEDIA_TYPE_ANDROID_KEY,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationBundle {
    pub schema_version: u8,
    pub format: String,
    pub family: String,
    pub principal_id: Option<String>,
    pub created_at: Option<String>,
    pub policy_hint: Option<PolicyHint>,
    pub binding: Option<BindingHint>,
    pub payload: Payload,

    // ----- Op-recipe v2 schema (slice 2) ----------------------------------
    /// What this bundle claims (e.g. HardwareBoundStrong). Absent => legacy v1.
    pub proof_kind: Option<crate::recipe::registry::ProofKind>,
    /// Op-recipe schema version. Required iff `proof_kind` is set.
    /// Verifier rejects unknown majors with [`Error::Parse`].
    pub recipe_version: Option<u32>,
    /// Flat byte arrays referenced by ops via `ObjectRef` indices.
    /// Required iff `proof_kind` is set.
    pub objects: Option<Vec<Vec<u8>>>,
    /// The recipe instance: ordered op sequence the verifier replays.
    /// Required iff `proof_kind` is set.
    pub operations: Option<Vec<crate::recipe::ops::Op>>,
}

/// Currently-supported op-recipe major version. Decoded bundles whose
/// `recipe_version` is anything else are rejected by
/// [`AttestationBundle::validate_v2_invariants`].
pub const RECIPE_VERSION_CURRENT: u32 = 1;

impl AttestationBundle {
    /// Construct a bundle with a minimal v2 op-recipe (empty ops + objects,
    /// proof_kind = AttestationChain). This is the only sanctioned entry
    /// point because v2 fields are mandatory; callers that need a real op
    /// sequence chain `.with_recipe(...)` to overwrite.
    pub fn new(payload: Payload) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            format: payload.media_type().to_string(),
            family: payload.family_str().to_string(),
            principal_id: None,
            created_at: None,
            policy_hint: None,
            binding: None,
            payload,
            proof_kind: Some(crate::recipe::registry::ProofKind::AttestationChain),
            recipe_version: Some(RECIPE_VERSION_CURRENT),
            objects: Some(Vec::new()),
            operations: Some(Vec::new()),
        }
    }

    /// Attach an op-recipe v2 instance (proof_kind, recipe_version, objects,
    /// operations). All four fields move from `None` to `Some` together; this
    /// is the only sanctioned way to construct a v2 bundle. The result still
    /// has to pass [`Self::validate_v2_invariants`] before encoding.
    pub fn with_recipe(
        mut self,
        proof_kind: crate::recipe::registry::ProofKind,
        recipe_version: u32,
        objects: Vec<Vec<u8>>,
        operations: Vec<crate::recipe::ops::Op>,
    ) -> Self {
        self.proof_kind = Some(proof_kind);
        self.recipe_version = Some(recipe_version);
        self.objects = Some(objects);
        self.operations = Some(operations);
        self
    }

    pub fn with_principal(mut self, p: impl Into<String>) -> Self {
        self.principal_id = Some(p.into());
        self
    }

    pub fn with_created_at_now(mut self) -> Self {
        let now = time::OffsetDateTime::now_utc();
        self.created_at = Some(
            now.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
        );
        self
    }

    pub fn with_policy(mut self, p: PolicyHint) -> Self {
        self.policy_hint = Some(p);
        self
    }

    pub fn with_binding(mut self, b: BindingHint) -> Self {
        self.binding = Some(b);
        self
    }

    /// Encode the bundle to CBOR bytes via `ciborium`.
    pub fn to_cbor(&self) -> Result<Vec<u8>, Error> {
        let wire = WireBundle::from(self);
        let mut buf = Vec::with_capacity(256);
        ciborium::ser::into_writer(&wire, &mut buf)
            .map_err(|e| Error::Parse(format!("bundle ciborium encode: {e}")))?;
        Ok(buf)
    }

    /// Decode a bundle from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
        let wire: WireBundle = ciborium::de::from_reader(bytes)
            .map_err(|e| Error::Parse(format!("bundle ciborium decode: {e}")))?;
        wire.into_bundle()
    }

    /// Read a `.syna` from disk.
    pub fn read_from(path: &Path) -> Result<Self, Error> {
        let bytes = std::fs::read(path)?;
        Self::from_cbor(&bytes)
    }

    /// Atomic write: temp file in same dir, mode 0600, rename into place.
    pub fn write_to(&self, path: &Path) -> Result<(), Error> {
        let bytes = self.to_cbor()?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::Builder::new()
            .prefix(".syna-")
            .suffix(".tmp")
            .tempfile_in(dir)?;
        use std::io::Write;
        tmp.write_all(&bytes)?;
        tmp.flush()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
        }
        tmp.persist(path)
            .map_err(|e| Error::Io(format!("persist .syna: {e}")))?;
        Ok(())
    }

    /// Stable 32-byte bundle identifier: SHA-256 of a strictly canonical
    /// (RFC 8949 §4.2.1) re-encoding of the outer map. Independent of
    /// `ciborium` version so cross-implementation hashes match.
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::Digest;
        let canonical = canonical::encode_outer(self);
        let mut h = sha2::Sha256::new();
        h.update(&canonical);
        h.finalize().into()
    }

    /// Validate the schema_version + format/family agree with the payload.
    pub fn validate_consistency(&self) -> Result<(), Error> {
        if self.schema_version == 1 {
            return Err(Error::Parse(
                "v1 bundles are no longer supported; rebuild with syna export".into(),
            ));
        }
        if self.schema_version != SCHEMA_VERSION {
            return Err(Error::Parse(format!(
                "unsupported bundle schema_version {}; this build supports {}",
                self.schema_version, SCHEMA_VERSION
            )));
        }
        if !KNOWN_MEDIA_TYPES.contains(&self.format.as_str()) {
            return Err(Error::Parse(format!(
                "unknown bundle format media-type: {}",
                self.format
            )));
        }
        let expected = self.payload.family_str();
        if self.family != expected {
            return Err(Error::Parse(format!(
                "bundle family mismatch: outer says `{}` but payload is `{}`",
                self.family, expected
            )));
        }
        let expected_format = self.payload.media_type();
        if self.format != expected_format {
            return Err(Error::Parse(format!(
                "bundle format mismatch: outer says `{}` but payload requires `{}`",
                self.format, expected_format
            )));
        }
        Ok(())
    }

    /// Validate the op-recipe v2 schema invariants:
    /// - all four v2 fields MUST be `Some` (v1 bundles with all-`None` are
    ///   rejected; v2 is mandatory),
    /// - `recipe_version` equals [`RECIPE_VERSION_CURRENT`].
    ///
    /// A bundle that fails this check is malformed at the schema level and
    /// MUST NOT be handed to the interpreter. Decode invokes this so
    /// `from_cbor` rejects partial bundles and v1 inputs.
    pub fn validate_v2_invariants(&self) -> Result<(), Error> {
        let presence = [
            self.proof_kind.is_some(),
            self.recipe_version.is_some(),
            self.objects.is_some(),
            self.operations.is_some(),
        ];
        let all = presence.iter().all(|p| *p);
        if !all {
            return Err(Error::Parse(format!(
                "bundle v2 fields must all be present; got proof_kind={} recipe_version={} objects={} operations={}",
                presence[0], presence[1], presence[2], presence[3],
            )));
        }
        if let Some(v) = self.recipe_version {
            if v != RECIPE_VERSION_CURRENT {
                return Err(Error::Parse(format!(
                    "unsupported op-recipe major version {v}; this build supports {RECIPE_VERSION_CURRENT}",
                )));
            }
        }
        Ok(())
    }
}

/// First-byte-and-shape sniff for `verify <path>` autodetect.
pub fn looks_like_bundle(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    // Major type 5 (map): 0xa0..=0xb7 small, 0xb8 (1B len), 0xb9 (2B len),
    // 0xba (4B len), 0xbb (8B len). Indefinite-length map = 0xbf.
    let is_map_start =
        (0xa0..=0xb7).contains(&first) || (0xb8..=0xbb).contains(&first) || first == 0xbf;
    if !is_map_start {
        return false;
    }
    // Try a cheap full decode; bundles are small.
    if let Ok(wire) = ciborium::de::from_reader::<WireBundle, _>(bytes) {
        return KNOWN_MEDIA_TYPES.contains(&wire.format.as_str());
    }
    false
}

// ---------------------------------------------------------------------------
// Wire serde representation
// ---------------------------------------------------------------------------

/// On-the-wire shape. Field order here is the order ciborium emits CBOR
/// map entries; round-trip stability is preserved because we always go
/// through this struct.
#[derive(Debug, Serialize, Deserialize)]
struct WireBundle {
    schema_version: u8,
    format: String,
    family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_hint: Option<PolicyHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<BindingHint>,
    /// FIDO families: raw WebAuthn challenge bytes. Sibling (not nested in
    /// payload) so the payload can be a verbatim attestationObject for
    /// browser-tooling interop.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_bytes")]
    fido_challenge: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,

    // ----- Op-recipe v2 fields. Omitted from the wire when None so that
    // every existing v1 bundle round-trips byte-for-byte. -------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof_kind: Option<crate::recipe::registry::ProofKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipe_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    objects: Option<Vec<serde_bytes::ByteBuf>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operations: Option<Vec<crate::recipe::ops::Op>>,
}

mod opt_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => serde_bytes::Serialize::serialize(&serde_bytes::Bytes::new(b), s),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(d)?;
        Ok(opt.map(|b| b.into_vec()))
    }
}

impl From<&AttestationBundle> for WireBundle {
    fn from(b: &AttestationBundle) -> Self {
        let (payload_bytes, fido_challenge) = encode_payload(&b.payload);
        Self {
            schema_version: b.schema_version,
            format: b.format.clone(),
            family: b.family.clone(),
            principal_id: b.principal_id.clone(),
            created_at: b.created_at.clone(),
            policy_hint: b.policy_hint.clone(),
            binding: b.binding.clone(),
            fido_challenge,
            payload: payload_bytes,
            proof_kind: b.proof_kind,
            recipe_version: b.recipe_version,
            objects: b
                .objects
                .as_ref()
                .map(|v| v.iter().cloned().map(serde_bytes::ByteBuf::from).collect()),
            operations: b.operations.clone(),
        }
    }
}

impl WireBundle {
    fn into_bundle(self) -> Result<AttestationBundle, Error> {
        let payload = decode_payload(&self.family, &self.payload, self.fido_challenge.as_deref())?;
        let bundle = AttestationBundle {
            schema_version: self.schema_version,
            format: self.format,
            family: self.family,
            principal_id: self.principal_id,
            created_at: self.created_at,
            policy_hint: self.policy_hint,
            binding: self.binding,
            payload,
            proof_kind: self.proof_kind,
            recipe_version: self.recipe_version,
            objects: self
                .objects
                .map(|v| v.into_iter().map(|b| b.into_vec()).collect()),
            operations: self.operations,
        };
        bundle.validate_consistency()?;
        bundle.validate_v2_invariants()?;
        Ok(bundle)
    }
}

#[derive(Serialize, Deserialize)]
struct CertChainPayload {
    #[serde(with = "serde_bytes")]
    leaf: Vec<u8>,
    intermediates: Vec<serde_bytes::ByteBuf>,
}

#[derive(Serialize, Deserialize)]
struct OpenPgpPayload {
    #[serde(with = "serde_bytes")]
    leaf: Vec<u8>,
    intermediates: Vec<serde_bytes::ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh_pubkey: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct AppleSePayload {
    chain: Vec<serde_bytes::ByteBuf>,
}

#[derive(Serialize, Deserialize)]
struct U2fPayloadWire {
    #[serde(with = "serde_bytes")]
    register_response: Vec<u8>,
    #[serde(with = "serde_bytes")]
    application_param: Vec<u8>,
    #[serde(with = "serde_bytes")]
    challenge_param: Vec<u8>,
}

fn encode_payload(p: &Payload) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut buf = Vec::with_capacity(256);
    let challenge = match p {
        Payload::YubikeyPiv {
            leaf,
            intermediates,
        } => {
            let v = CertChainPayload {
                leaf: leaf.clone(),
                intermediates: intermediates
                    .iter()
                    .map(|b| serde_bytes::ByteBuf::from(b.clone()))
                    .collect(),
            };
            ciborium::ser::into_writer(&v, &mut buf).expect("infallible vec writer");
            None
        }
        Payload::OpenPgp {
            leaf,
            intermediates,
            ssh_pubkey,
        } => {
            let v = OpenPgpPayload {
                leaf: leaf.clone(),
                intermediates: intermediates
                    .iter()
                    .map(|b| serde_bytes::ByteBuf::from(b.clone()))
                    .collect(),
                ssh_pubkey: ssh_pubkey.clone(),
            };
            ciborium::ser::into_writer(&v, &mut buf).expect("infallible vec writer");
            None
        }
        Payload::FidoSk {
            attestation_object,
            challenge,
        }
        | Payload::NitrokeyFido {
            attestation_object,
            challenge,
        } => {
            buf.extend_from_slice(attestation_object);
            return (buf, Some(challenge.clone()));
        }
        Payload::Tpm2(t) | Payload::Fafnir(t) => {
            ciborium::ser::into_writer(t, &mut buf).expect("infallible vec writer");
            None
        }
        Payload::AppleSe { chain } => {
            let v = AppleSePayload {
                chain: chain
                    .iter()
                    .map(|b| serde_bytes::ByteBuf::from(b.clone()))
                    .collect(),
            };
            ciborium::ser::into_writer(&v, &mut buf).expect("infallible vec writer");
            None
        }
        Payload::U2f {
            register_response,
            application_param,
            challenge_param,
        } => {
            let v = U2fPayloadWire {
                register_response: register_response.clone(),
                application_param: application_param.clone(),
                challenge_param: challenge_param.clone(),
            };
            ciborium::ser::into_writer(&v, &mut buf).expect("infallible vec writer");
            None
        }
        Payload::YubiHsm {
            leaf,
            intermediates,
        } => {
            let v = CertChainPayload {
                leaf: leaf.clone(),
                intermediates: intermediates
                    .iter()
                    .map(|b| serde_bytes::ByteBuf::from(b.clone()))
                    .collect(),
            };
            ciborium::ser::into_writer(&v, &mut buf).expect("infallible vec writer");
            None
        }
        Payload::SmartCardHsm { cvc_chain } => {
            // CVC chain is opaque TR-03110 binary; store as-is.
            buf.extend_from_slice(cvc_chain);
            None
        }
        Payload::AndroidKey {
            leaf,
            intermediates,
        } => {
            let v = CertChainPayload {
                leaf: leaf.clone(),
                intermediates: intermediates
                    .iter()
                    .map(|b| serde_bytes::ByteBuf::from(b.clone()))
                    .collect(),
            };
            ciborium::ser::into_writer(&v, &mut buf).expect("infallible vec writer");
            None
        }
    };
    (buf, challenge)
}

fn decode_payload(family: &str, bytes: &[u8], challenge: Option<&[u8]>) -> Result<Payload, Error> {
    match family {
        family_str::YUBIKEY_PIV => {
            let v: CertChainPayload = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("yubikey_piv payload: {e}")))?;
            Ok(Payload::YubikeyPiv {
                leaf: v.leaf,
                intermediates: v.intermediates.into_iter().map(|b| b.into_vec()).collect(),
            })
        }
        family_str::OPENPGP => {
            let v: OpenPgpPayload = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("openpgp payload: {e}")))?;
            Ok(Payload::OpenPgp {
                leaf: v.leaf,
                intermediates: v.intermediates.into_iter().map(|b| b.into_vec()).collect(),
                ssh_pubkey: v.ssh_pubkey,
            })
        }
        family_str::FIDO_SK => Ok(Payload::FidoSk {
            attestation_object: bytes.to_vec(),
            challenge: challenge.unwrap_or_default().to_vec(),
        }),
        family_str::NITROKEY_FIDO => Ok(Payload::NitrokeyFido {
            attestation_object: bytes.to_vec(),
            challenge: challenge.unwrap_or_default().to_vec(),
        }),
        family_str::TPM2 => {
            let t: Tpm2Payload = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("tpm2 payload: {e}")))?;
            Ok(Payload::Tpm2(t))
        }
        family_str::FAFNIR => {
            let t: Tpm2Payload = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("fafnir payload: {e}")))?;
            Ok(Payload::Fafnir(t))
        }
        family_str::APPLE_SE => {
            let v: AppleSePayload = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("apple_se payload: {e}")))?;
            Ok(Payload::AppleSe {
                chain: v.chain.into_iter().map(|b| b.into_vec()).collect(),
            })
        }
        family_str::YUBIHSM => {
            let v: CertChainPayload = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("yubihsm payload: {e}")))?;
            Ok(Payload::YubiHsm {
                leaf: v.leaf,
                intermediates: v.intermediates.into_iter().map(|b| b.into_vec()).collect(),
            })
        }
        family_str::SMARTCARD_HSM => Ok(Payload::SmartCardHsm {
            cvc_chain: bytes.to_vec(),
        }),
        family_str::ANDROID_KEY => {
            let v: CertChainPayload = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("android_key payload: {e}")))?;
            Ok(Payload::AndroidKey {
                leaf: v.leaf,
                intermediates: v.intermediates.into_iter().map(|b| b.into_vec()).collect(),
            })
        }
        family_str::U2F => {
            let v: U2fPayloadWire = ciborium::de::from_reader(bytes)
                .map_err(|e| Error::Parse(format!("u2f payload: {e}")))?;
            if v.application_param.len() != 32 {
                return Err(Error::Parse(format!(
                    "u2f application_param must be 32 bytes (got {})",
                    v.application_param.len()
                )));
            }
            if v.challenge_param.len() != 32 {
                return Err(Error::Parse(format!(
                    "u2f challenge_param must be 32 bytes (got {})",
                    v.challenge_param.len()
                )));
            }
            Ok(Payload::U2f {
                register_response: v.register_response,
                application_param: v.application_param,
                challenge_param: v.challenge_param,
            })
        }
        other => Err(Error::Parse(format!("unknown bundle family: {other}"))),
    }
}

// ---------------------------------------------------------------------------
// Direct typed bundle verification
// ---------------------------------------------------------------------------

/// Verify an [`AttestationBundle`] by validating outer consistency and
/// dispatching directly on `&bundle.payload` to the typed family verifier.
///
/// Untrusted `bundle.operations` and `bundle.objects` fields are completely
/// ignored during verification.
pub fn verify_bundle(
    bundle: &AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<crate::AttestationReport, Error> {
    bundle.validate_consistency()?;
    match &bundle.payload {
        Payload::YubikeyPiv {
            leaf,
            intermediates,
        } => {
            #[cfg(feature = "yubikey")]
            {
                let extras = parse_der_chain(intermediates)?;
                crate::yubikey_piv::verify_with_extras(leaf, &extras, cfg)
            }
            #[cfg(not(feature = "yubikey"))]
            {
                let _ = (leaf, intermediates);
                Err(Error::Unimplemented("yubikey feature disabled"))
            }
        }
        Payload::OpenPgp {
            leaf,
            intermediates,
            ssh_pubkey,
        } => {
            #[cfg(feature = "openpgp")]
            {
                let extras = parse_der_chain(intermediates)?;
                crate::openpgp::verify_with_options(leaf, &extras, cfg, None, ssh_pubkey.as_deref())
            }
            #[cfg(not(feature = "openpgp"))]
            {
                let _ = (leaf, intermediates, ssh_pubkey);
                Err(Error::Unimplemented("openpgp feature disabled"))
            }
        }
        Payload::FidoSk {
            attestation_object,
            challenge,
        } => {
            #[cfg(feature = "fido")]
            {
                let opts = crate::fido::FidoOptions {
                    challenge: Some(challenge.clone()),
                    force_root: None,
                    expect_aaguid_hex: None,
                };
                crate::fido::verify(attestation_object, cfg, &opts)
            }
            #[cfg(not(feature = "fido"))]
            {
                let _ = (attestation_object, challenge);
                Err(Error::Unimplemented("fido feature disabled"))
            }
        }
        Payload::NitrokeyFido {
            attestation_object,
            challenge,
        } => {
            #[cfg(feature = "fido")]
            {
                crate::nitrokey::verify(attestation_object, cfg, Some(challenge), None)
            }
            #[cfg(not(feature = "fido"))]
            {
                let _ = (attestation_object, challenge);
                Err(Error::Unimplemented("fido feature disabled"))
            }
        }
        Payload::Tpm2(t) | Payload::Fafnir(t) => {
            #[cfg(feature = "tpm2")]
            {
                let bundle = crate::tpm2::Tpm2Bundle {
                    ek_cert_der: t.ek_cert.clone(),
                    ek_intermediates: t.ek_intermediates.iter().map(|b| b.to_vec()).collect(),
                    ak_public_tpm2b: t.ak_public.clone(),
                    make_credential_blob: t.makecred.clone(),
                    recovered_secret: t.secret.clone(),
                    certify: t.certify.clone(),
                    signature: t.signature.clone(),
                    user_key_tpm2b: t.user_key.clone(),
                };
                let opts = crate::tpm2::Tpm2Options {
                    strict_tpm_binding: t.strict_binding,
                    ..Default::default()
                };
                crate::tpm2::verify_bundle(&bundle, cfg, &opts)
            }
            #[cfg(not(feature = "tpm2"))]
            {
                let _ = t;
                Err(Error::Unimplemented("tpm2 feature disabled"))
            }
        }
        Payload::AppleSe { chain } => {
            #[cfg(feature = "apple_se")]
            {
                if bundle.proof_kind
                    == Some(crate::recipe::registry::ProofKind::HardwareBoundStrong)
                    && cfg.require_pubkey_matches.is_none()
                {
                    return Err(Error::PolicyViolation {
                        reason: "Apple SE HardwareBoundStrong bundle requires --require-pubkey-matches (not supplied)".into(),
                    });
                }
                // The apple_se verifier accepts a concatenation of PEM blocks
                // or a single DER. For multi-cert chains we serialize as PEM.
                let pem = der_chain_to_pem(chain)?;
                crate::apple_se::verify(pem.as_bytes(), cfg)
            }
            #[cfg(not(feature = "apple_se"))]
            {
                let _ = chain;
                Err(Error::Unimplemented("apple_se feature disabled"))
            }
        }
        Payload::U2f {
            register_response,
            application_param,
            challenge_param,
        } => {
            #[cfg(feature = "fido")]
            {
                crate::u2f::verify(register_response, application_param, challenge_param, cfg)
            }
            #[cfg(not(feature = "fido"))]
            {
                let _ = (register_response, application_param, challenge_param);
                Err(Error::Unimplemented("fido feature disabled"))
            }
        }
        Payload::YubiHsm {
            leaf,
            intermediates,
        } => {
            #[cfg(feature = "yubikey")]
            {
                crate::yubihsm::verify_with_intermediates(leaf, intermediates, cfg)
            }
            #[cfg(not(feature = "yubikey"))]
            {
                let _ = (leaf, intermediates);
                Err(Error::Unimplemented("yubikey feature disabled"))
            }
        }
        Payload::SmartCardHsm { cvc_chain } => crate::smartcard_hsm::verify_chain(cvc_chain, cfg),
        Payload::AndroidKey {
            leaf,
            intermediates,
        } => {
            #[cfg(feature = "android_key")]
            {
                crate::android_key::verify_with_intermediates(leaf, intermediates, cfg)
            }
            #[cfg(not(feature = "android_key"))]
            {
                let _ = (leaf, intermediates);
                Err(Error::Unimplemented("android_key feature disabled"))
            }
        }
    }
}

#[cfg(any(feature = "yubikey", feature = "openpgp"))]
fn parse_der_chain(ders: &[Vec<u8>]) -> Result<Vec<x509_cert::Certificate>, Error> {
    use der::Decode;
    let mut out = Vec::with_capacity(ders.len());
    for d in ders {
        let c = x509_cert::Certificate::from_der(d)
            .map_err(|e| Error::Parse(format!("intermediate DER: {e}")))?;
        out.push(c);
    }
    Ok(out)
}

#[cfg(feature = "apple_se")]
fn der_chain_to_pem(ders: &[Vec<u8>]) -> Result<String, Error> {
    use base64::Engine;
    let mut s = String::new();
    for d in ders {
        let b64 = base64::engine::general_purpose::STANDARD.encode(d);
        s.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(chunk).unwrap());
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// Canonical (RFC 8949 §4.2.1) encoder for the outer map fingerprint.
// Hand-rolled, ~150 lines, library-version-independent.
// ---------------------------------------------------------------------------
mod canonical {
    use super::{AttestationBundle, BindingHint, PolicyHint, WireBundle};
    use crate::recipe::registry::ProofKind;

    /// Snake-case wire spelling of [`ProofKind`]. Matches the
    /// `#[serde(rename_all = "snake_case")]` derive on the enum so the
    /// hand-rolled canonical encoder agrees with the ciborium-decoded
    /// representation byte-for-byte.
    pub(super) fn proof_kind_str(p: ProofKind) -> &'static str {
        match p {
            ProofKind::AttestationChain => "attestation_chain",
            ProofKind::DerivationEvidence => "derivation_evidence",
            ProofKind::SshBinding => "ssh_binding",
            ProofKind::HardwareBoundStructural => "hardware_bound_structural",
            ProofKind::HardwareBoundStrong => "hardware_bound_strong",
        }
    }

    pub(super) fn encode_outer(b: &AttestationBundle) -> Vec<u8> {
        let wire = WireBundle::from(b);
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        entries.push(("schema_version".into(), uint(wire.schema_version as u64)));
        entries.push(("format".into(), tstr(&wire.format)));
        entries.push(("family".into(), tstr(&wire.family)));
        if let Some(s) = &wire.principal_id {
            entries.push(("principal_id".into(), tstr(s)));
        }
        if let Some(s) = &wire.created_at {
            entries.push(("created_at".into(), tstr(s)));
        }
        if let Some(p) = &wire.policy_hint {
            entries.push(("policy_hint".into(), encode_policy(p)));
        }
        if let Some(b) = &wire.binding {
            entries.push(("binding".into(), encode_binding(b)));
        }
        if let Some(c) = &wire.fido_challenge {
            entries.push(("fido_challenge".into(), bstr(c)));
        }
        entries.push(("payload".into(), bstr(&wire.payload)));
        // ----- Op-recipe v2 fields -----------------------------------------
        // CRITICAL: only push when Some so a v1 bundle's canonical encoding
        // (and thus its `fingerprint()`) is byte-identical to what it was
        // before the schema extension landed.
        if let Some(pk) = wire.proof_kind {
            entries.push(("proof_kind".into(), tstr(proof_kind_str(pk))));
        }
        if let Some(rv) = wire.recipe_version {
            entries.push(("recipe_version".into(), uint(rv as u64)));
        }
        if let Some(objs) = &wire.objects {
            let mut arr = head(4, objs.len() as u64);
            for o in objs {
                arr.extend(bstr(o.as_slice()));
            }
            entries.push(("objects".into(), arr));
        }
        if let Some(ops) = &wire.operations {
            // Op encoding is delegated to ciborium; v2 fingerprint stability
            // is pinned to the (Cargo.lock-pinned) ciborium version per the
            // slice-2 contract. Future slices can replace this with a fully
            // hand-canonical op encoder if cross-impl reproducibility for v2
            // ever becomes a hard requirement.
            let mut buf = Vec::with_capacity(64);
            ciborium::ser::into_writer(ops, &mut buf).expect("infallible vec writer");
            entries.push(("operations".into(), buf));
        }
        // Lexicographic sort of text keys, length-then-bytewise per RFC 8949
        // §4.2.1; for ASCII-only key set the ordering matches plain lex.
        entries.sort_by(|a, b| {
            a.0.len()
                .cmp(&b.0.len())
                .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
        });
        let mut out = head(5, entries.len() as u64);
        for (k, v) in entries {
            out.extend(tstr(&k));
            out.extend(v);
        }
        out
    }

    fn encode_policy(p: &PolicyHint) -> Vec<u8> {
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        if p.require_touch {
            entries.push(("require_touch".into(), bool_(true)));
        }
        if p.require_user_verification {
            entries.push(("require_user_verification".into(), bool_(true)));
        }
        if let Some((a, b, c)) = p.min_firmware {
            let mut arr = head(4, 3);
            arr.extend(uint(a as u64));
            arr.extend(uint(b as u64));
            arr.extend(uint(c as u64));
            entries.push(("min_firmware".into(), arr));
        }
        if p.require_fips {
            entries.push(("require_fips".into(), bool_(true)));
        }
        if p.require_generated_on_card {
            entries.push(("require_generated_on_card".into(), bool_(true)));
        }
        if p.allow_imported {
            entries.push(("allow_imported".into(), bool_(true)));
        }
        entries.sort_by(|a, b| {
            a.0.len()
                .cmp(&b.0.len())
                .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
        });
        let mut out = head(5, entries.len() as u64);
        for (k, v) in entries {
            out.extend(tstr(&k));
            out.extend(v);
        }
        out
    }

    fn encode_binding(b: &BindingHint) -> Vec<u8> {
        let (kind, value) = match b {
            BindingHint::SshLine(s) => ("ssh_line", tstr(s)),
            BindingHint::SshFingerprintSha256(s) => ("ssh_fingerprint_sha256", tstr(s)),
            BindingHint::Spki(b) => ("spki", bstr(b)),
        };
        let mut entries: Vec<(&str, Vec<u8>)> = vec![("kind", tstr(kind)), ("value", value)];
        entries.sort_by(|a, c| {
            a.0.len()
                .cmp(&c.0.len())
                .then_with(|| a.0.as_bytes().cmp(c.0.as_bytes()))
        });
        let mut out = head(5, entries.len() as u64);
        for (k, v) in entries {
            out.extend(tstr(k));
            out.extend(v);
        }
        out
    }

    fn head(major: u8, n: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(9);
        let mt = major << 5;
        if n < 24 {
            out.push(mt | n as u8);
        } else if n < 0x100 {
            out.push(mt | 24);
            out.push(n as u8);
        } else if n < 0x10000 {
            out.push(mt | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        } else if n < 0x1_0000_0000 {
            out.push(mt | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        } else {
            out.push(mt | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
        out
    }

    fn uint(n: u64) -> Vec<u8> {
        head(0, n)
    }
    fn bstr(b: &[u8]) -> Vec<u8> {
        let mut out = head(2, b.len() as u64);
        out.extend_from_slice(b);
        out
    }
    fn tstr(s: &str) -> Vec<u8> {
        let mut out = head(3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
        out
    }
    fn bool_(b: bool) -> Vec<u8> {
        vec![if b { 0xf5 } else { 0xf4 }]
    }
}

// ---------------------------------------------------------------------------
// JSON presentation layer (bundle to-json / from-json)
//
// Goal: a human-readable, diff-friendly JSON form that round-trips back to
// the exact same CBOR bytes (and therefore the same `fingerprint()`).
//
// Strategy:
//  - Build `serde_json::Map` (BTreeMap-backed when `preserve_order` is off,
//    which is our case) so output keys are alphabetical -> stable diffs.
//  - Every raw byte field is encoded as a JSON string with a leading `"b64:"`
//    sentinel followed by base64 (STANDARD_NO_PAD). On decode we require the
//    sentinel; a plain text string in a byte slot is rejected.
//  - The per-family payload is decoded from its inner CBOR, then re-emitted
//    as a structured JSON object so individual fields (e.g. `ek_cert`) diff
//    cleanly, instead of being one giant base64 blob.
//  - For FidoSk / NitrokeyFido the WebAuthn `attestationObject` itself stays
//    a single opaque `b64:` blob (verbatim CBOR); a future enhancement can
//    decode it further.
//  - Unknown fields at top level or in known nested objects are rejected.
//    Reserved keys starting with `_` (e.g. `_comment`, `_fingerprint_sha256`)
//    are ignored on decode.
// ---------------------------------------------------------------------------

mod json_layer {
    use super::{
        family_str, AttestationBundle, BindingHint, Payload, PolicyHint, Tpm2Payload, WireBundle,
    };
    use crate::Error;
    use base64::Engine;
    use serde_json::{Map, Value};

    const B64_PREFIX: &str = "b64:";
    const FIDO_PAYLOAD_COMMENT: &str = "verbatim WebAuthn attestationObject CBOR";

    fn b64_engine() -> &'static base64::engine::GeneralPurpose {
        use std::sync::OnceLock;
        static E: OnceLock<base64::engine::GeneralPurpose> = OnceLock::new();
        E.get_or_init(|| {
            base64::engine::GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                base64::engine::general_purpose::NO_PAD,
            )
        })
    }

    fn enc_bytes(b: &[u8]) -> Value {
        let s = b64_engine().encode(b);
        Value::String(format!("{B64_PREFIX}{s}"))
    }

    fn dec_bytes(v: &Value, field: &str) -> Result<Vec<u8>, Error> {
        let s = v
            .as_str()
            .ok_or_else(|| Error::Parse(format!("json field `{field}`: expected b64 string")))?;
        let rest = s.strip_prefix(B64_PREFIX).ok_or_else(|| {
            Error::Parse(format!(
                "json field `{field}`: expected `{B64_PREFIX}<base64>` string"
            ))
        })?;
        b64_engine()
            .decode(rest)
            .map_err(|e| Error::Parse(format!("json field `{field}`: base64 decode: {e}")))
    }

    fn enc_bytes_array(v: &[Vec<u8>]) -> Value {
        Value::Array(v.iter().map(|b| enc_bytes(b)).collect())
    }

    fn dec_bytes_array(v: &Value, field: &str) -> Result<Vec<Vec<u8>>, Error> {
        let arr = v
            .as_array()
            .ok_or_else(|| Error::Parse(format!("json field `{field}`: expected array")))?;
        let mut out = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            out.push(dec_bytes(item, &format!("{field}[{i}]"))?);
        }
        Ok(out)
    }

    fn take_required(map: &mut Map<String, Value>, key: &str, ctx: &str) -> Result<Value, Error> {
        map.remove(key)
            .ok_or_else(|| Error::Parse(format!("json {ctx}: missing required field `{key}`")))
    }

    /// Reject any leftover keys that aren't `_`-prefixed reserved comments.
    fn reject_unknown(map: &Map<String, Value>, ctx: &str) -> Result<(), Error> {
        for k in map.keys() {
            if k.starts_with('_') {
                continue;
            }
            return Err(Error::Parse(format!("json {ctx}: unknown field `{k}`")));
        }
        Ok(())
    }

    fn binding_to_json(b: &BindingHint) -> Value {
        let mut m = Map::new();
        match b {
            BindingHint::SshLine(s) => {
                m.insert("kind".into(), Value::String("ssh_line".into()));
                m.insert("value".into(), Value::String(s.clone()));
            }
            BindingHint::SshFingerprintSha256(s) => {
                m.insert(
                    "kind".into(),
                    Value::String("ssh_fingerprint_sha256".into()),
                );
                m.insert("value".into(), Value::String(s.clone()));
            }
            BindingHint::Spki(b) => {
                m.insert("kind".into(), Value::String("spki".into()));
                m.insert("value".into(), enc_bytes(b));
            }
        }
        Value::Object(m)
    }

    fn binding_from_json(v: Value) -> Result<BindingHint, Error> {
        let mut m = match v {
            Value::Object(m) => m,
            _ => return Err(Error::Parse("json binding: expected object".into())),
        };
        let kind = take_required(&mut m, "kind", "binding")?
            .as_str()
            .ok_or_else(|| Error::Parse("json binding.kind: expected string".into()))?
            .to_string();
        let value = take_required(&mut m, "value", "binding")?;
        reject_unknown(&m, "binding")?;
        match kind.as_str() {
            "ssh_line" => Ok(BindingHint::SshLine(
                value
                    .as_str()
                    .ok_or_else(|| Error::Parse("json binding.value: expected string".into()))?
                    .to_string(),
            )),
            "ssh_fingerprint_sha256" => Ok(BindingHint::SshFingerprintSha256(
                value
                    .as_str()
                    .ok_or_else(|| Error::Parse("json binding.value: expected string".into()))?
                    .to_string(),
            )),
            "spki" => Ok(BindingHint::Spki(dec_bytes(&value, "binding.value")?)),
            other => Err(Error::Parse(format!(
                "json binding.kind: unknown variant `{other}`"
            ))),
        }
    }

    fn tpm2_to_json(t: &Tpm2Payload) -> Value {
        let mut m = Map::new();
        m.insert("ak_public".into(), enc_bytes(&t.ak_public));
        m.insert("certify".into(), enc_bytes(&t.certify));
        m.insert("ek_cert".into(), enc_bytes(&t.ek_cert));
        m.insert(
            "ek_intermediates".into(),
            Value::Array(
                t.ek_intermediates
                    .iter()
                    .map(|b| enc_bytes(b.as_slice()))
                    .collect(),
            ),
        );
        m.insert("hash_alg".into(), Value::String(t.hash_alg.clone()));
        m.insert("makecred".into(), enc_bytes(&t.makecred));
        m.insert("secret".into(), enc_bytes(&t.secret));
        m.insert("signature".into(), enc_bytes(&t.signature));
        m.insert("strict_binding".into(), Value::Bool(t.strict_binding));
        m.insert("user_key".into(), enc_bytes(&t.user_key));
        Value::Object(m)
    }

    fn tpm2_from_json(v: Value, ctx: &str) -> Result<Tpm2Payload, Error> {
        let mut m = match v {
            Value::Object(m) => m,
            _ => return Err(Error::Parse(format!("json {ctx}: expected object"))),
        };
        let ek_cert = dec_bytes(&take_required(&mut m, "ek_cert", ctx)?, "ek_cert")?;
        let ek_intermediates = {
            let arr = take_required(&mut m, "ek_intermediates", ctx)?;
            let bs = dec_bytes_array(&arr, "ek_intermediates")?;
            bs.into_iter().map(serde_bytes::ByteBuf::from).collect()
        };
        let ak_public = dec_bytes(&take_required(&mut m, "ak_public", ctx)?, "ak_public")?;
        let makecred = dec_bytes(&take_required(&mut m, "makecred", ctx)?, "makecred")?;
        let secret = dec_bytes(&take_required(&mut m, "secret", ctx)?, "secret")?;
        let certify = dec_bytes(&take_required(&mut m, "certify", ctx)?, "certify")?;
        let signature = dec_bytes(&take_required(&mut m, "signature", ctx)?, "signature")?;
        let user_key = dec_bytes(&take_required(&mut m, "user_key", ctx)?, "user_key")?;
        let hash_alg = take_required(&mut m, "hash_alg", ctx)?
            .as_str()
            .ok_or_else(|| Error::Parse(format!("json {ctx}.hash_alg: expected string")))?
            .to_string();
        let strict_binding = take_required(&mut m, "strict_binding", ctx)?
            .as_bool()
            .ok_or_else(|| Error::Parse(format!("json {ctx}.strict_binding: expected bool")))?;
        reject_unknown(&m, ctx)?;
        Ok(Tpm2Payload {
            ek_cert,
            ek_intermediates,
            ak_public,
            makecred,
            secret,
            certify,
            signature,
            user_key,
            hash_alg,
            strict_binding,
        })
    }

    fn payload_to_json(p: &Payload) -> Value {
        let mut m = Map::new();
        match p {
            Payload::YubikeyPiv {
                leaf,
                intermediates,
            } => {
                m.insert("intermediates".into(), enc_bytes_array(intermediates));
                m.insert("leaf".into(), enc_bytes(leaf));
            }
            Payload::OpenPgp {
                leaf,
                intermediates,
                ssh_pubkey,
            } => {
                m.insert("intermediates".into(), enc_bytes_array(intermediates));
                m.insert("leaf".into(), enc_bytes(leaf));
                if let Some(s) = ssh_pubkey {
                    m.insert("ssh_pubkey".into(), Value::String(s.clone()));
                }
            }
            Payload::FidoSk {
                attestation_object,
                challenge,
            }
            | Payload::NitrokeyFido {
                attestation_object,
                challenge,
            } => {
                m.insert(
                    "_comment".into(),
                    Value::String(FIDO_PAYLOAD_COMMENT.into()),
                );
                m.insert("attestation_object".into(), enc_bytes(attestation_object));
                m.insert("challenge".into(), enc_bytes(challenge));
            }
            Payload::Tpm2(t) | Payload::Fafnir(t) => return tpm2_to_json(t),
            Payload::AppleSe { chain } => {
                m.insert("chain".into(), enc_bytes_array(chain));
            }
            Payload::U2f {
                register_response,
                application_param,
                challenge_param,
            } => {
                m.insert("register_response".into(), enc_bytes(register_response));
                m.insert("application_param".into(), enc_bytes(application_param));
                m.insert("challenge_param".into(), enc_bytes(challenge_param));
            }
            Payload::YubiHsm {
                leaf,
                intermediates,
            } => {
                m.insert("intermediates".into(), enc_bytes_array(intermediates));
                m.insert("leaf".into(), enc_bytes(leaf));
            }
            Payload::SmartCardHsm { cvc_chain } => {
                m.insert("cvc_chain".into(), enc_bytes(cvc_chain));
            }
            Payload::AndroidKey {
                leaf,
                intermediates,
            } => {
                m.insert("intermediates".into(), enc_bytes_array(intermediates));
                m.insert("leaf".into(), enc_bytes(leaf));
            }
        }
        Value::Object(m)
    }

    fn payload_from_json(family: &str, v: Value) -> Result<Payload, Error> {
        let ctx = "payload";
        let mut m = match v {
            Value::Object(m) => m,
            _ => return Err(Error::Parse(format!("json {ctx}: expected object"))),
        };
        match family {
            family_str::YUBIKEY_PIV => {
                let leaf = dec_bytes(&take_required(&mut m, "leaf", ctx)?, "payload.leaf")?;
                let intermediates = dec_bytes_array(
                    &take_required(&mut m, "intermediates", ctx)?,
                    "payload.intermediates",
                )?;
                reject_unknown(&m, ctx)?;
                Ok(Payload::YubikeyPiv {
                    leaf,
                    intermediates,
                })
            }
            family_str::OPENPGP => {
                let leaf = dec_bytes(&take_required(&mut m, "leaf", ctx)?, "payload.leaf")?;
                let intermediates = dec_bytes_array(
                    &take_required(&mut m, "intermediates", ctx)?,
                    "payload.intermediates",
                )?;
                let ssh_pubkey = match m.remove("ssh_pubkey") {
                    Some(Value::String(s)) => Some(s),
                    Some(Value::Null) | None => None,
                    Some(_) => {
                        return Err(Error::Parse(
                            "json payload.ssh_pubkey: expected string or null".into(),
                        ))
                    }
                };
                reject_unknown(&m, ctx)?;
                Ok(Payload::OpenPgp {
                    leaf,
                    intermediates,
                    ssh_pubkey,
                })
            }
            family_str::FIDO_SK | family_str::NITROKEY_FIDO => {
                let attestation_object = dec_bytes(
                    &take_required(&mut m, "attestation_object", ctx)?,
                    "payload.attestation_object",
                )?;
                let challenge = dec_bytes(
                    &take_required(&mut m, "challenge", ctx)?,
                    "payload.challenge",
                )?;
                reject_unknown(&m, ctx)?;
                Ok(if family == family_str::FIDO_SK {
                    Payload::FidoSk {
                        attestation_object,
                        challenge,
                    }
                } else {
                    Payload::NitrokeyFido {
                        attestation_object,
                        challenge,
                    }
                })
            }
            family_str::TPM2 => Ok(Payload::Tpm2(tpm2_from_json(Value::Object(m), ctx)?)),
            family_str::FAFNIR => Ok(Payload::Fafnir(tpm2_from_json(Value::Object(m), ctx)?)),
            family_str::APPLE_SE => {
                let chain =
                    dec_bytes_array(&take_required(&mut m, "chain", ctx)?, "payload.chain")?;
                reject_unknown(&m, ctx)?;
                Ok(Payload::AppleSe { chain })
            }
            family_str::YUBIHSM => {
                let leaf = dec_bytes(&take_required(&mut m, "leaf", ctx)?, "payload.leaf")?;
                let intermediates = dec_bytes_array(
                    &take_required(&mut m, "intermediates", ctx)?,
                    "payload.intermediates",
                )?;
                reject_unknown(&m, ctx)?;
                Ok(Payload::YubiHsm {
                    leaf,
                    intermediates,
                })
            }
            family_str::SMARTCARD_HSM => {
                let cvc_chain = dec_bytes(
                    &take_required(&mut m, "cvc_chain", ctx)?,
                    "payload.cvc_chain",
                )?;
                reject_unknown(&m, ctx)?;
                Ok(Payload::SmartCardHsm { cvc_chain })
            }
            family_str::ANDROID_KEY => {
                let leaf = dec_bytes(&take_required(&mut m, "leaf", ctx)?, "payload.leaf")?;
                let intermediates = dec_bytes_array(
                    &take_required(&mut m, "intermediates", ctx)?,
                    "payload.intermediates",
                )?;
                reject_unknown(&m, ctx)?;
                Ok(Payload::AndroidKey {
                    leaf,
                    intermediates,
                })
            }
            family_str::U2F => {
                let register_response = dec_bytes(
                    &take_required(&mut m, "register_response", ctx)?,
                    "payload.register_response",
                )?;
                let application_param = dec_bytes(
                    &take_required(&mut m, "application_param", ctx)?,
                    "payload.application_param",
                )?;
                let challenge_param = dec_bytes(
                    &take_required(&mut m, "challenge_param", ctx)?,
                    "payload.challenge_param",
                )?;
                if application_param.len() != 32 {
                    return Err(Error::Parse(
                        "u2f application_param must be 32 bytes".into(),
                    ));
                }
                if challenge_param.len() != 32 {
                    return Err(Error::Parse("u2f challenge_param must be 32 bytes".into()));
                }
                reject_unknown(&m, ctx)?;
                Ok(Payload::U2f {
                    register_response,
                    application_param,
                    challenge_param,
                })
            }
            other => Err(Error::Parse(format!(
                "json bundle: unknown family `{other}`"
            ))),
        }
    }

    pub fn to_json(b: &AttestationBundle, pretty: bool) -> Result<String, Error> {
        let mut m = Map::new();
        m.insert(
            "_fingerprint_sha256".into(),
            Value::String(hex::encode(b.fingerprint())),
        );
        m.insert(
            "schema_version".into(),
            Value::Number(b.schema_version.into()),
        );
        m.insert("format".into(), Value::String(b.format.clone()));
        m.insert("family".into(), Value::String(b.family.clone()));
        if let Some(s) = &b.principal_id {
            m.insert("principal_id".into(), Value::String(s.clone()));
        }
        if let Some(s) = &b.created_at {
            m.insert("created_at".into(), Value::String(s.clone()));
        }
        if let Some(p) = &b.policy_hint {
            let v = serde_json::to_value(p)
                .map_err(|e| Error::Parse(format!("json policy_hint serialize: {e}")))?;
            m.insert("policy_hint".into(), v);
        }
        if let Some(bn) = &b.binding {
            m.insert("binding".into(), binding_to_json(bn));
        }
        m.insert("payload".into(), payload_to_json(&b.payload));
        if let Some(pk) = b.proof_kind {
            let v = serde_json::to_value(pk)
                .map_err(|e| Error::Parse(format!("json proof_kind serialize: {e}")))?;
            m.insert("proof_kind".into(), v);
        }
        if let Some(rv) = b.recipe_version {
            m.insert("recipe_version".into(), Value::Number(rv.into()));
        }
        if let Some(objs) = &b.objects {
            m.insert("objects".into(), enc_bytes_array(objs));
        }
        if let Some(ops) = &b.operations {
            let v = serde_json::to_value(ops)
                .map_err(|e| Error::Parse(format!("json operations serialize: {e}")))?;
            m.insert("operations".into(), v);
        }
        let val = Value::Object(m);
        let s = if pretty {
            serde_json::to_string_pretty(&val)
        } else {
            serde_json::to_string(&val)
        }
        .map_err(|e| Error::Parse(format!("json serialize: {e}")))?;
        Ok(s)
    }

    pub fn from_json(s: &str) -> Result<AttestationBundle, Error> {
        let val: Value =
            serde_json::from_str(s).map_err(|e| Error::Parse(format!("json parse: {e}")))?;
        let mut m = match val {
            Value::Object(m) => m,
            _ => return Err(Error::Parse("json bundle: expected object".into())),
        };
        let schema_version = take_required(&mut m, "schema_version", "bundle")?
            .as_u64()
            .ok_or_else(|| Error::Parse("json schema_version: expected u8".into()))?
            as u8;
        let format = take_required(&mut m, "format", "bundle")?
            .as_str()
            .ok_or_else(|| Error::Parse("json format: expected string".into()))?
            .to_string();
        let family = take_required(&mut m, "family", "bundle")?
            .as_str()
            .ok_or_else(|| Error::Parse("json family: expected string".into()))?
            .to_string();
        let principal_id = match m.remove("principal_id") {
            Some(Value::String(s)) => Some(s),
            Some(Value::Null) | None => None,
            Some(_) => return Err(Error::Parse("json principal_id: expected string".into())),
        };
        let created_at = match m.remove("created_at") {
            Some(Value::String(s)) => Some(s),
            Some(Value::Null) | None => None,
            Some(_) => return Err(Error::Parse("json created_at: expected string".into())),
        };
        let policy_hint = match m.remove("policy_hint") {
            Some(v) => Some(
                serde_json::from_value::<PolicyHint>(v)
                    .map_err(|e| Error::Parse(format!("json policy_hint: {e}")))?,
            ),
            None => None,
        };
        let binding = match m.remove("binding") {
            Some(v) => Some(binding_from_json(v)?),
            None => None,
        };
        let payload_v = take_required(&mut m, "payload", "bundle")?;
        let payload = payload_from_json(&family, payload_v)?;

        let proof_kind = match m.remove("proof_kind") {
            Some(v) => Some(
                serde_json::from_value(v)
                    .map_err(|e| Error::Parse(format!("json proof_kind: {e}")))?,
            ),
            None => None,
        };
        let recipe_version = match m.remove("recipe_version") {
            Some(Value::Number(n)) => Some(
                n.as_u64()
                    .ok_or_else(|| Error::Parse("json recipe_version: expected u32".into()))?
                    as u32,
            ),
            Some(Value::Null) | None => None,
            Some(_) => return Err(Error::Parse("json recipe_version: expected number".into())),
        };
        let objects = match m.remove("objects") {
            Some(v) => Some(dec_bytes_array(&v, "objects")?),
            None => None,
        };
        let operations = match m.remove("operations") {
            Some(v) => Some(
                serde_json::from_value(v)
                    .map_err(|e| Error::Parse(format!("json operations: {e}")))?,
            ),
            None => None,
        };

        reject_unknown(&m, "bundle")?;

        let bundle = AttestationBundle {
            schema_version,
            format,
            family,
            principal_id,
            created_at,
            policy_hint,
            binding,
            payload,
            proof_kind,
            recipe_version,
            objects,
            operations,
        };
        bundle.validate_consistency()?;
        bundle.validate_v2_invariants()?;
        // Force a wire round-trip to catch any payload/family mismatches that
        // would surface only at CBOR decode time.
        let _ = WireBundle::from(&bundle);
        Ok(bundle)
    }
}

/// Encode the bundle as a human-readable JSON string. Pretty-printed when
/// `pretty == true`. Round-trips byte-identical CBOR via [`from_json`].
pub fn to_json(b: &AttestationBundle, pretty: bool) -> Result<String, Error> {
    json_layer::to_json(b, pretty)
}

/// Decode a bundle from the JSON form produced by [`to_json`]. Strict on
/// unknown top-level / payload fields; reserved `_`-prefixed keys are ignored.
pub fn from_json(s: &str) -> Result<AttestationBundle, Error> {
    json_layer::from_json(s)
}

// ---------------------------------------------------------------------------
// v1 -> v2 op-recipe synthesizer (slice 2 stub)
// ---------------------------------------------------------------------------

/// Tuple returned by [`synthesize_v1_recipe`]: `(proof_kind, recipe_version,
/// objects, operations)`.
pub type SynthesizedRecipe = (
    crate::recipe::registry::ProofKind,
    u32,
    Vec<Vec<u8>>,
    Vec<crate::recipe::ops::Op>,
);

/// Synthesize the canonical op-recipe instance that, when executed by the
/// (future) interpreter, reproduces the v1 verifier's verdicts for `bundle`.
///
/// **Slice 2: stub.** Always returns `Error::Unimplemented`. Slice 3 fills
/// in the per-family op sequences. The function exists at the schema layer
/// so slice 3 can implement family-by-family without touching bundle.rs
/// again.
///
/// TODO(slice 3) per-family op recipes:
///
/// - YubikeyPiv: `X509Chain(leaf, intermediates, "yubico-piv-ca-1")` then
///   `X509ExtensionPresent` for the device serial OID, then policy asserts
///   (touch, FIPS, generated-on-card via attestation extensions).
/// - OpenPgp: `X509Chain(leaf, intermediates, "yubico-openpgp-ca-1")` then
///   optional ssh-binding `Equal` against the leaf SPKI.
/// - FidoSk: `WebauthnParseAuthData` + `WebauthnFlagBit(UP/UV)` +
///   format-specific signature replay (packed/fido-u2f/none).
/// - NitrokeyFido: same shape as FidoSk, AAGUID pinned to Nitrokey set.
/// - Tpm2: `X509Chain` (EK) + `TpmKeyName` + `TpmObjectAttribute` +
///   `TpmActivateCredential` + `TpmParseAttest` + `SignatureVerify`.
/// - AppleSe: chain build against Apple Anonymous Attestation roots +
///   nonce extension extract + `Equal` against caller-provided nonce.
/// - Fafnir: same op shape as Tpm2 with the Fafnir-platform root set.
pub fn synthesize_v1_recipe(bundle: &AttestationBundle) -> Result<SynthesizedRecipe, Error> {
    let _ = bundle;
    Err(Error::Unimplemented("v1 recipe synthesis: slice 3"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(p: Payload) {
        let b = AttestationBundle::new(p.clone()).with_principal("alice@example");
        let bytes = b.to_cbor().expect("encode");
        let decoded = AttestationBundle::from_cbor(&bytes).expect("decode");
        assert_eq!(decoded.payload, p);
        assert_eq!(decoded.format, b.format);
        assert_eq!(decoded.family, b.family);
        // Re-encode produces identical bytes (round-trip stability).
        let bytes2 = decoded.to_cbor().expect("re-encode");
        assert_eq!(bytes, bytes2);
        // Fingerprint stable across encode/decode cycle.
        assert_eq!(b.fingerprint(), decoded.fingerprint());
    }

    #[test]
    fn roundtrip_yubikey_piv() {
        rt(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3, 4, 5],
            intermediates: vec![vec![9, 9, 9], vec![8, 8]],
        });
    }

    #[test]
    fn roundtrip_openpgp() {
        rt(Payload::OpenPgp {
            leaf: vec![0xde, 0xad, 0xbe, 0xef],
            intermediates: vec![vec![1]],
            ssh_pubkey: Some("ssh-ed25519 AAAA... user@host".into()),
        });
    }

    #[test]
    fn roundtrip_fido_sk() {
        rt(Payload::FidoSk {
            attestation_object: vec![0xa3, 0x63, b'f', b'm', b't'],
            challenge: vec![0; 32],
        });
    }

    #[test]
    fn roundtrip_nitrokey_fido() {
        rt(Payload::NitrokeyFido {
            attestation_object: vec![
                0xa1, 0x63, b'f', b'm', b't', 0x66, b'p', b'a', b'c', b'k', b'e', b'd',
            ],
            challenge: vec![1; 32],
        });
    }

    #[test]
    fn roundtrip_tpm2() {
        rt(Payload::Tpm2(Tpm2Payload {
            ek_cert: vec![1; 8],
            ek_intermediates: vec![serde_bytes::ByteBuf::from(vec![2; 4])],
            ak_public: vec![3; 16],
            makecred: vec![4; 8],
            secret: vec![5; 16],
            certify: vec![6; 32],
            signature: vec![7; 64],
            user_key: vec![8; 16],
            hash_alg: "sha256".into(),
            strict_binding: true,
        }));
    }

    #[test]
    fn roundtrip_fafnir() {
        rt(Payload::Fafnir(Tpm2Payload {
            ek_cert: vec![1; 4],
            ek_intermediates: vec![],
            ak_public: vec![2; 8],
            makecred: vec![3; 4],
            secret: vec![4; 8],
            certify: vec![5; 16],
            signature: vec![6; 32],
            user_key: vec![7; 8],
            hash_alg: "sha384".into(),
            strict_binding: false,
        }));
    }

    #[test]
    fn roundtrip_apple_se() {
        rt(Payload::AppleSe {
            chain: vec![vec![0xaa; 32], vec![0xbb; 32]],
        });
    }

    #[test]
    fn fingerprint_stable_across_encode_decode_cycles() {
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![vec![4, 5, 6]],
        })
        .with_principal("bob");
        let f1 = b.fingerprint();
        let bytes = b.to_cbor().unwrap();
        let d = AttestationBundle::from_cbor(&bytes).unwrap();
        let f2 = d.fingerprint();
        let bytes2 = d.to_cbor().unwrap();
        let d2 = AttestationBundle::from_cbor(&bytes2).unwrap();
        let f3 = d2.fingerprint();
        assert_eq!(f1, f2);
        assert_eq!(f2, f3);
    }

    #[test]
    fn detects_bundle_first_byte() {
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![],
        });
        let bytes = b.to_cbor().unwrap();
        assert!(looks_like_bundle(&bytes));
    }

    #[test]
    fn rejects_non_bundle_cbor_map() {
        let buf = [
            0xa1u8, 0x63, b'f', b'm', b't', 0x66, b'p', b'a', b'c', b'k', b'e', b'd',
        ];
        assert!(!looks_like_bundle(&buf));
    }

    #[test]
    fn rejects_non_cbor_input() {
        assert!(!looks_like_bundle(b"-----BEGIN CERTIFICATE-----\n"));
    }

    #[test]
    fn family_payload_mismatch_rejected() {
        // Build a valid bundle, then forge a wire image whose `family`
        // disagrees with the payload's media type.
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![],
        });
        let mut wire = WireBundle::from(&b);
        wire.family = family_str::OPENPGP.into();
        // openpgp expects a different inner schema; decode fails on payload parse.
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&wire, &mut buf).unwrap();
        let err = AttestationBundle::from_cbor(&buf).unwrap_err();
        match err {
            Error::Parse(msg) => assert!(msg.contains("openpgp") || msg.contains("payload")),
            other => panic!("wrong err: {other:?}"),
        }
    }

    // ---------- Op-recipe v2 schema tests (slice 2) -----------------------

    fn sample_v1_yubikey() -> AttestationBundle {
        AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3, 4, 5],
            intermediates: vec![vec![9, 9, 9], vec![8, 8]],
        })
        .with_principal("alice@example")
    }

    fn sample_recipe_ops() -> Vec<crate::recipe::ops::Op> {
        use crate::recipe::ops::{ObjectRef, Op};
        vec![Op::X509Chain {
            leaf: ObjectRef(0),
            intermediates: vec![ObjectRef(1)],
            to_root_set: "yubico-piv-ca-1".into(),
        }]
    }

    #[test]
    fn v2_bundle_round_trips() {
        use crate::recipe::registry::ProofKind;
        let ops = sample_recipe_ops();
        let objects = vec![vec![0xAAu8; 4], vec![0xBBu8; 8]];
        let b = sample_v1_yubikey().with_recipe(
            ProofKind::AttestationChain,
            RECIPE_VERSION_CURRENT,
            objects.clone(),
            ops.clone(),
        );
        let bytes = b.to_cbor().unwrap();
        let d = AttestationBundle::from_cbor(&bytes).unwrap();
        assert_eq!(d.proof_kind, Some(ProofKind::AttestationChain));
        assert_eq!(d.recipe_version, Some(RECIPE_VERSION_CURRENT));
        assert_eq!(d.objects.as_deref(), Some(objects.as_slice()));
        assert_eq!(d.operations, Some(ops));
        // Re-encode is byte-identical (deterministic).
        let bytes2 = d.to_cbor().unwrap();
        assert_eq!(bytes, bytes2);
        assert_eq!(b.fingerprint(), d.fingerprint());
    }

    #[test]
    fn v2_bundle_partial_v2_fields_rejected() {
        let mut b = sample_v1_yubikey();
        b.operations = None;
        let err = b.validate_v2_invariants().unwrap_err();
        match err {
            Error::Parse(m) => assert!(m.contains("must all be present"), "msg: {m}"),
            other => panic!("wrong err: {other:?}"),
        }
    }

    #[test]
    fn v2_bundle_unknown_recipe_version_rejected() {
        let b = sample_v1_yubikey().with_recipe(
            crate::recipe::registry::ProofKind::AttestationChain,
            999,
            vec![vec![0u8; 1]],
            sample_recipe_ops(),
        );
        let err = b.validate_v2_invariants().unwrap_err();
        match err {
            Error::Parse(m) => assert!(m.contains("op-recipe major version"), "msg: {m}"),
            other => panic!("wrong err: {other:?}"),
        }
    }

    #[test]
    fn v2_bundle_partial_decode_rejected() {
        // Hand-build a wire image with proof_kind set but operations missing.
        let mut wire = WireBundle::from(&sample_v1_yubikey());
        wire.operations = None; // others remain Some
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&wire, &mut buf).unwrap();
        let err = AttestationBundle::from_cbor(&buf).unwrap_err();
        assert!(matches!(err, Error::Parse(_)));
    }

    #[test]
    fn v1_schema_version_rejected() {
        let mut b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1],
            intermediates: vec![],
        });
        b.schema_version = 1;
        let bytes = b.to_cbor().unwrap();
        let err = AttestationBundle::from_cbor(&bytes).unwrap_err();
        match err {
            Error::Parse(msg) => assert!(
                msg.contains("v1 bundles are no longer supported"),
                "msg: {msg}"
            ),
            other => panic!("wrong err: {other:?}"),
        }
    }

    // ---------- JSON presentation layer tests -----------------------------

    fn assert_json_round_trip(b: &AttestationBundle) {
        let cbor1 = b.to_cbor().unwrap();
        let f1 = b.fingerprint();
        let js = super::to_json(b, true).unwrap();
        let b2 = super::from_json(&js).unwrap();
        let cbor2 = b2.to_cbor().unwrap();
        assert_eq!(
            cbor1, cbor2,
            "from_json(to_json(b)).to_cbor() must equal b.to_cbor()"
        );
        assert_eq!(f1, b2.fingerprint(), "fingerprint must be preserved");
    }

    #[test]
    fn to_json_from_json_round_trip_yubikey_piv() {
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3, 4, 5],
            intermediates: vec![vec![9, 9, 9], vec![8, 8]],
        })
        .with_principal("alice@example")
        .with_policy(PolicyHint {
            require_touch: true,
            require_fips: true,
            ..Default::default()
        })
        .with_binding(BindingHint::SshFingerprintSha256("AAAA".into()));
        assert_json_round_trip(&b);
    }

    #[test]
    fn to_json_from_json_round_trip_tpm2() {
        let b = AttestationBundle::new(Payload::Tpm2(Tpm2Payload {
            ek_cert: vec![1; 8],
            ek_intermediates: vec![serde_bytes::ByteBuf::from(vec![2; 4])],
            ak_public: vec![3; 16],
            makecred: vec![4; 8],
            secret: vec![5; 16],
            certify: vec![6; 32],
            signature: vec![7; 64],
            user_key: vec![8; 16],
            hash_alg: "sha256".into(),
            strict_binding: true,
        }))
        .with_principal("bob")
        .with_binding(BindingHint::Spki(vec![0xab, 0xcd, 0xef]));
        assert_json_round_trip(&b);
    }

    #[test]
    fn to_json_from_json_round_trip_fido_sk() {
        let b = AttestationBundle::new(Payload::FidoSk {
            attestation_object: vec![0xa3, 0x63, b'f', b'm', b't', 0x66, b'p', b'a'],
            challenge: vec![0xcc; 32],
        });
        assert_json_round_trip(&b);
    }

    #[test]
    fn to_json_from_json_round_trip_apple_se() {
        let b = AttestationBundle::new(Payload::AppleSe {
            chain: vec![vec![0xaa; 16], vec![0xbb; 8]],
        });
        assert_json_round_trip(&b);
    }

    #[test]
    fn to_json_from_json_round_trip_v2_recipe() {
        use crate::recipe::registry::ProofKind;
        let ops = vec![crate::recipe::ops::Op::X509Chain {
            leaf: crate::recipe::ops::ObjectRef(0),
            intermediates: vec![crate::recipe::ops::ObjectRef(1)],
            to_root_set: "yubico-piv-ca-1".into(),
        }];
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![vec![4, 5]],
        })
        .with_recipe(
            ProofKind::AttestationChain,
            RECIPE_VERSION_CURRENT,
            vec![vec![0xAA; 4], vec![0xBB; 8]],
            ops,
        );
        assert_json_round_trip(&b);
    }

    #[test]
    fn to_json_pretty_format_is_stable() {
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![],
        })
        .with_principal("x");
        let a = super::to_json(&b, true).unwrap();
        let c = super::to_json(&b, true).unwrap();
        assert_eq!(a, c);
        // Top-level keys appear in alphabetical order in pretty output.
        let pos_family = a.find("\"family\"").unwrap();
        let pos_format = a.find("\"format\"").unwrap();
        let pos_payload = a.find("\"payload\"").unwrap();
        let pos_schema = a.find("\"schema_version\"").unwrap();
        assert!(pos_family < pos_format);
        assert!(pos_format < pos_payload);
        assert!(pos_payload < pos_schema);
    }

    #[test]
    fn from_json_rejects_invalid_b64_prefix() {
        // Strip the b64: prefix from `payload.leaf` and ensure decode fails.
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![],
        });
        let js = super::to_json(&b, true).unwrap();
        let bad = js.replace("\"b64:", "\"");
        let err = super::from_json(&bad).unwrap_err();
        match err {
            Error::Parse(m) => assert!(m.contains("b64") || m.contains("base64"), "msg: {m}"),
            other => panic!("wrong err: {other:?}"),
        }
    }

    #[test]
    fn from_json_rejects_unknown_top_level_field() {
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![],
        });
        let js = super::to_json(&b, true).unwrap();
        // Insert an unknown top-level key.
        let mut v: serde_json::Value = serde_json::from_str(&js).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("not_a_field".into(), serde_json::Value::Bool(true));
        let bad = serde_json::to_string(&v).unwrap();
        let err = super::from_json(&bad).unwrap_err();
        match err {
            Error::Parse(m) => assert!(m.contains("not_a_field") || m.contains("unknown")),
            other => panic!("wrong err: {other:?}"),
        }
    }

    #[test]
    fn from_json_ignores_underscore_reserved_keys() {
        let b = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![1, 2, 3],
            intermediates: vec![],
        });
        let js = super::to_json(&b, true).unwrap();
        // _fingerprint_sha256 is already there; from_json must accept it.
        let _ = super::from_json(&js).unwrap();
        // Add another underscore-prefixed comment.
        let mut v: serde_json::Value = serde_json::from_str(&js).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("_note".into(), serde_json::Value::String("hi".into()));
        let s = serde_json::to_string(&v).unwrap();
        let _ = super::from_json(&s).unwrap();
    }

    #[test]
    fn unknown_schema_version_rejected() {
        let b = AttestationBundle {
            schema_version: 99,
            ..AttestationBundle::new(Payload::YubikeyPiv {
                leaf: vec![1],
                intermediates: vec![],
            })
        };
        let bytes = b.to_cbor().unwrap();
        let err = AttestationBundle::from_cbor(&bytes).unwrap_err();
        match err {
            Error::Parse(msg) => assert!(msg.contains("schema_version")),
            other => panic!("wrong err: {other:?}"),
        }
    }
}
