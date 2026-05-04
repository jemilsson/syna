//! Stage D: self-contained CBOR attestation bundle (`.kavb`).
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
//! intermediate. The verifier never needs network access for `.kavb` input.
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

pub const SCHEMA_VERSION: u8 = 1;

pub const MEDIA_TYPE_WEBAUTHN: &str = "application/webauthn-attestation+cbor";
pub const MEDIA_TYPE_YUBIKEY_PIV: &str = "application/vnd.kav.yubikey_piv+cbor";
pub const MEDIA_TYPE_OPENPGP: &str = "application/vnd.kav.openpgp+cbor";
pub const MEDIA_TYPE_TPM2: &str = "application/vnd.kav.tpm2+cbor";
pub const MEDIA_TYPE_APPLE_SE: &str = "application/vnd.kav.apple_se+cbor";
pub const MEDIA_TYPE_FAFNIR: &str = "application/vnd.kav.fafnir+cbor";

pub const KNOWN_MEDIA_TYPES: &[&str] = &[
    MEDIA_TYPE_WEBAUTHN,
    MEDIA_TYPE_YUBIKEY_PIV,
    MEDIA_TYPE_OPENPGP,
    MEDIA_TYPE_TPM2,
    MEDIA_TYPE_APPLE_SE,
    MEDIA_TYPE_FAFNIR,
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
/// **YubikeyPiv** (`application/vnd.kav.yubikey_piv+cbor`)
/// ```text
/// { "leaf": bytes(DER), "intermediates": [bytes(DER)] }
/// ```
///
/// **OpenPgp** (`application/vnd.kav.openpgp+cbor`)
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
/// **Tpm2** (`application/vnd.kav.tpm2+cbor`)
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
/// **AppleSe** (`application/vnd.kav.apple_se+cbor`)
/// ```text
/// { "chain": [bytes(DER)] }    -- leaf first; intermediates follow
/// ```
///
/// **Fafnir** (`application/vnd.kav.fafnir+cbor`) - alias of Tpm2 for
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
            #[cfg(not(feature = "apple_se"))]
            Payload::AppleSe { .. } => Family::Tpm2, // unreachable in default build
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
}

impl AttestationBundle {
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
        }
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

    /// Read a `.kavb` from disk.
    pub fn read_from(path: &Path) -> Result<Self, Error> {
        let bytes = std::fs::read(path)?;
        Self::from_cbor(&bytes)
    }

    /// Atomic write: temp file in same dir, mode 0600, rename into place.
    pub fn write_to(&self, path: &Path) -> Result<(), Error> {
        let bytes = self.to_cbor()?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::Builder::new()
            .prefix(".kavb-")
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
            .map_err(|e| Error::Io(format!("persist .kavb: {e}")))?;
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
        };
        bundle.validate_consistency()?;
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
        other => Err(Error::Parse(format!("unknown bundle family: {other}"))),
    }
}

// ---------------------------------------------------------------------------
// verify_bundle adapter
// ---------------------------------------------------------------------------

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
            ssh_pubkey: _,
        } => {
            #[cfg(feature = "openpgp")]
            {
                let extras = parse_der_chain(intermediates)?;
                crate::openpgp::verify_with_intermediate(leaf, &extras, cfg)
            }
            #[cfg(not(feature = "openpgp"))]
            {
                let _ = (leaf, intermediates);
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
