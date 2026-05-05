//! Op vocabulary + pure per-op `execute()`.
//!
//! Slice 1 of the op-recipe v2 architecture. There is intentionally NO
//! interpreter, NO registry, NO bundle integration here, only the typed
//! primitives that future slices will compose.
//!
//! Each op is a small, side-effect-free transformation over an [`OpContext`]
//! (the recipe's input objects, the previous ops' outputs, and the trust
//! store) into a typed [`OpOutput`]. Ops that fail return a [`crate::Error`]
//! with `Error::Parse("<who>: <reason>")` for indexing / type-shape mistakes
//! so the future interpreter can surface a stable error string. Bounds and
//! type checks happen in `obj`/`out`/`out_*` helpers; ops never index raw.

use crate::roots::RootStore;
use crate::Error;
use der::Decode;
use spki::SubjectPublicKeyInfoOwned;
use time::OffsetDateTime;
use x509_cert::Certificate;

// ---------- Typed references ---------------------------------------------

/// Reference into the recipe's input `objects` array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct ObjectRef(pub u32);

/// Reference into the recipe's `outputs` array (i.e. a previous op's output).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct OpRef(pub u32);

/// Polymorphic reference: either a previous op's output or a raw input object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpOrObjectRef {
    Op(OpRef),
    Object(ObjectRef),
}

// ---------- Re-exports / helper types -------------------------------------

/// WebAuthn authData parsed shape, surfaced as an op output. Mirrors
/// `crate::fido::AuthData` (which slice 1 keeps as the canonical parser).
#[derive(Debug, Clone)]
pub struct WebauthnAuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub cose_pubkey_cbor: Vec<u8>,
}

#[cfg(feature = "fido")]
impl From<crate::fido::AuthData> for WebauthnAuthData {
    fn from(a: crate::fido::AuthData) -> Self {
        Self {
            rp_id_hash: a.rp_id_hash,
            flags: a.flags,
            sign_count: a.sign_count,
            aaguid: a.aaguid,
            credential_id: a.credential_id,
            cose_pubkey_cbor: a.cose_pubkey_cbor,
        }
    }
}

// ---------- Outputs ------------------------------------------------------

/// Typed output of an op. The interpreter (slice 3) will use this enum to
/// dispatch downstream op references with type-shape checking up front.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum OpOutput {
    Bytes(Vec<u8>),
    Spki(SubjectPublicKeyInfoOwned),
    Cert(Certificate),
    Chain(Vec<Certificate>),
    AuthData(WebauthnAuthData),
    Bool(bool),
    Empty,
}

// ---------- Op vocabulary -------------------------------------------------

/// The op vocabulary. Final for slice 1.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Build + validate X.509 chain leaf -> root from a named root set in the
    /// trust store. Output: `OpOutput::Chain` (full chain leaf .. root in order).
    X509Chain {
        leaf: ObjectRef,
        intermediates: Vec<ObjectRef>,
        to_root_set: String,
    },

    /// Verify signature `sig` over `data` using SPKI extracted from a previous
    /// op output. Output: `OpOutput::Empty` (Ok if valid).
    SignatureVerify {
        data: ObjectRef,
        sig: ObjectRef,
        spki_from: OpRef,
        alg_oid: String,
    },

    /// Hash bytes with named alg (`sha256` | `sha384` | `sha512`).
    /// Output: `OpOutput::Bytes` (digest).
    Hash { data: ObjectRef, alg: String },

    /// Parse a TPMS_ATTEST struct. Output: `OpOutput::Bytes` (`attested.name`).
    TpmParseAttest { bytes: ObjectRef },

    /// Compute TPM2 Name() = nameAlg(UINT16) || H_nameAlg(TPMT_PUBLIC).
    /// Output: `OpOutput::Bytes` (Name).
    TpmKeyName { tpm2b_public: ObjectRef },

    /// Constant-time equality between two op outputs (Bytes only).
    /// Output: `OpOutput::Bool`.
    Equal { lhs: OpRef, rhs: OpOrObjectRef },

    /// Check TPMA_OBJECT bits on a TPMT_PUBLIC.
    /// `require_set` and `require_unset` accept bit-name strings:
    /// `fixed_tpm` | `fixed_parent` | `sensitive_data_origin` | `sign` |
    /// `decrypt` | `restricted` | `user_with_auth`.
    /// Output: `OpOutput::Bool` (true iff all conditions met).
    TpmObjectAttribute {
        tpm2b_public: ObjectRef,
        require_set: Vec<String>,
        require_unset: Vec<String>,
    },

    /// TPM2 ActivateCredential strict replay (delegates to
    /// `tpm2::activate::replay_with_seed`). Output: `OpOutput::Empty`.
    ///
    /// Note: this op deviates from the original slice-1 spec by adding
    /// `seed: ObjectRef` so the strict replay path is structurally distinct
    /// from `expected_secret`. Per advisor (avoid binary packing in crypto
    /// critical paths). The wire format change is trivial vs migrating a
    /// packed buffer in slice 3.
    TpmActivateCredential {
        ek_spki_from: OpRef,
        ak_name_from: OpRef,
        blob: ObjectRef,
        expected_secret: ObjectRef,
        seed: ObjectRef,
        hash_alg: String,
    },

    /// Extract a custom X.509 extension OID value from a chain's leaf cert.
    /// Output: `OpOutput::Bytes` (the extension's `extn_value`).
    X509ExtensionValue { chain_from: OpRef, oid: String },

    /// Predicate: a custom X.509 extension is present (or absent if expect=false).
    /// Output: `OpOutput::Bool`.
    X509ExtensionPresent {
        chain_from: OpRef,
        oid: String,
        expect: bool,
    },

    /// Parse WebAuthn authData. Output: `OpOutput::AuthData`.
    WebauthnParseAuthData { bytes: ObjectRef },

    /// Predicate: an authData flag bit is set/unset. Output: `OpOutput::Bool`.
    WebauthnFlagBit {
        authdata_op: OpRef,
        bit: u8,
        expect: bool,
    },

    /// Equality between authData AAGUID and a cert extension OID value.
    /// Output: `OpOutput::Bool`.
    AaguidMatchesCertExt { authdata_op: OpRef, ext_op: OpRef },

    /// Parse a SubjectPublicKeyInfo from raw DER bytes. Used by the TPM2
    /// recipe (slice 7) where the AK SPKI must be reconstructed from a
    /// TPM2B_PUBLIC blob outside the op vocabulary and surfaced as an
    /// `OpOutput::Spki` for downstream `SignatureVerify` ops.
    ///
    /// Output: `OpOutput::Spki`.
    LoadSpki { bytes: ObjectRef },
}

// ---------- Execution context --------------------------------------------

/// Read-only execution context for a single op invocation.
pub struct OpContext<'a> {
    pub objects: &'a [Vec<u8>],
    pub outputs: &'a [OpOutput],
    pub roots: &'a RootStore,
    pub at: OffsetDateTime,
}

// ---------- Helpers -------------------------------------------------------

fn obj<'a>(ctx: &'a OpContext<'a>, r: ObjectRef, who: &str) -> Result<&'a [u8], Error> {
    ctx.objects
        .get(r.0 as usize)
        .map(|v| v.as_slice())
        .ok_or_else(|| Error::Parse(format!("{who}: object index {} out of range", r.0)))
}

fn out<'a>(ctx: &'a OpContext<'a>, r: OpRef, who: &str) -> Result<&'a OpOutput, Error> {
    ctx.outputs
        .get(r.0 as usize)
        .ok_or_else(|| Error::Parse(format!("{who}: op index {} out of range", r.0)))
}

fn out_bytes<'a>(ctx: &'a OpContext<'a>, r: OpRef, who: &str) -> Result<&'a [u8], Error> {
    match out(ctx, r, who)? {
        OpOutput::Bytes(b) => Ok(b.as_slice()),
        other => Err(Error::Parse(format!(
            "{who}: op {} output expected Bytes, got {}",
            r.0,
            output_kind(other)
        ))),
    }
}

fn out_chain<'a>(ctx: &'a OpContext<'a>, r: OpRef, who: &str) -> Result<&'a [Certificate], Error> {
    match out(ctx, r, who)? {
        OpOutput::Chain(c) => Ok(c.as_slice()),
        other => Err(Error::Parse(format!(
            "{who}: op {} output expected Chain, got {}",
            r.0,
            output_kind(other)
        ))),
    }
}

fn out_spki(ctx: &OpContext, r: OpRef, who: &str) -> Result<SubjectPublicKeyInfoOwned, Error> {
    match out(ctx, r, who)? {
        OpOutput::Spki(s) => Ok(s.clone()),
        OpOutput::Cert(c) => Ok(c.tbs_certificate.subject_public_key_info.clone()),
        OpOutput::Chain(c) => c
            .first()
            .map(|leaf| leaf.tbs_certificate.subject_public_key_info.clone())
            .ok_or_else(|| Error::Parse(format!("{who}: op {} chain empty", r.0))),
        other => Err(Error::Parse(format!(
            "{who}: op {} output expected Spki/Cert/Chain, got {}",
            r.0,
            output_kind(other)
        ))),
    }
}

fn out_authdata<'a>(
    ctx: &'a OpContext<'a>,
    r: OpRef,
    who: &str,
) -> Result<&'a WebauthnAuthData, Error> {
    match out(ctx, r, who)? {
        OpOutput::AuthData(a) => Ok(a),
        other => Err(Error::Parse(format!(
            "{who}: op {} output expected AuthData, got {}",
            r.0,
            output_kind(other)
        ))),
    }
}

fn output_kind(o: &OpOutput) -> &'static str {
    match o {
        OpOutput::Bytes(_) => "Bytes",
        OpOutput::Spki(_) => "Spki",
        OpOutput::Cert(_) => "Cert",
        OpOutput::Chain(_) => "Chain",
        OpOutput::AuthData(_) => "AuthData",
        OpOutput::Bool(_) => "Bool",
        OpOutput::Empty => "Empty",
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_oid(s: &str, who: &str) -> Result<const_oid::ObjectIdentifier, Error> {
    s.parse::<const_oid::ObjectIdentifier>()
        .map_err(|e| Error::Parse(format!("{who}: bad OID `{s}`: {e}")))
}

fn parse_cert(bytes: &[u8], who: &str) -> Result<Certificate, Error> {
    if bytes.starts_with(b"-----BEGIN") {
        use der::DecodePem;
        Certificate::from_pem(bytes).map_err(|e| Error::Parse(format!("{who}: PEM cert: {e}")))
    } else {
        Certificate::from_der(bytes).map_err(|e| Error::Parse(format!("{who}: DER cert: {e}")))
    }
}

fn tpma_object_bit(name: &str) -> Result<u32, Error> {
    use crate::tpm2::public as p;
    Ok(match name {
        "fixed_tpm" => p::TPMA_OBJECT_FIXED_TPM,
        "fixed_parent" => p::TPMA_OBJECT_FIXED_PARENT,
        "sensitive_data_origin" => p::TPMA_OBJECT_SENSITIVE_DATA_ORIGIN,
        "sign" => p::TPMA_OBJECT_SIGN,
        "decrypt" => p::TPMA_OBJECT_DECRYPT,
        "restricted" => p::TPMA_OBJECT_RESTRICTED,
        // userWithAuth = bit 6 (TPM 2.0 Part 2, TPMA_OBJECT).
        "user_with_auth" => 1u32 << 6,
        other => {
            return Err(Error::Parse(format!(
                "TpmObjectAttribute: unknown bit name `{other}`"
            )))
        }
    })
}

// ---------- execute() ----------------------------------------------------

/// Pure executor: deterministic, no I/O beyond reading the trust store.
pub fn execute(op: &Op, ctx: &OpContext) -> Result<OpOutput, Error> {
    match op {
        Op::X509Chain {
            leaf,
            intermediates,
            to_root_set,
        } => exec_x509_chain(ctx, *leaf, intermediates, to_root_set),
        Op::SignatureVerify {
            data,
            sig,
            spki_from,
            alg_oid,
        } => exec_sig_verify(ctx, *data, *sig, *spki_from, alg_oid),
        Op::Hash { data, alg } => exec_hash(ctx, *data, alg),
        Op::TpmParseAttest { bytes } => exec_tpm_parse_attest(ctx, *bytes),
        Op::TpmKeyName { tpm2b_public } => exec_tpm_key_name(ctx, *tpm2b_public),
        Op::Equal { lhs, rhs } => exec_equal(ctx, *lhs, *rhs),
        Op::TpmObjectAttribute {
            tpm2b_public,
            require_set,
            require_unset,
        } => exec_tpm_obj_attr(ctx, *tpm2b_public, require_set, require_unset),
        Op::TpmActivateCredential {
            ek_spki_from,
            ak_name_from,
            blob,
            expected_secret,
            seed,
            hash_alg,
        } => exec_tpm_activate(
            ctx,
            *ek_spki_from,
            *ak_name_from,
            *blob,
            *expected_secret,
            *seed,
            hash_alg,
        ),
        Op::X509ExtensionValue { chain_from, oid } => exec_ext_value(ctx, *chain_from, oid),
        Op::X509ExtensionPresent {
            chain_from,
            oid,
            expect,
        } => exec_ext_present(ctx, *chain_from, oid, *expect),
        Op::WebauthnParseAuthData { bytes } => exec_webauthn_parse(ctx, *bytes),
        Op::WebauthnFlagBit {
            authdata_op,
            bit,
            expect,
        } => exec_webauthn_flag(ctx, *authdata_op, *bit, *expect),
        Op::AaguidMatchesCertExt {
            authdata_op,
            ext_op,
        } => exec_aaguid_match(ctx, *authdata_op, *ext_op),
        Op::LoadSpki { bytes } => exec_load_spki(ctx, *bytes),
    }
}

fn exec_load_spki(ctx: &OpContext, bytes: ObjectRef) -> Result<OpOutput, Error> {
    let b = obj(ctx, bytes, "LoadSpki.bytes")?;
    let spki = SubjectPublicKeyInfoOwned::from_der(b)
        .map_err(|e| Error::Parse(format!("LoadSpki: SPKI DER: {e}")))?;
    Ok(OpOutput::Spki(spki))
}

fn exec_x509_chain(
    ctx: &OpContext,
    leaf_ref: ObjectRef,
    intermediates: &[ObjectRef],
    set_name: &str,
) -> Result<OpOutput, Error> {
    let leaf_bytes = obj(ctx, leaf_ref, "X509Chain.leaf")?;
    let leaf = parse_cert(leaf_bytes, "X509Chain.leaf")?;
    let mut inters: Vec<Certificate> = Vec::with_capacity(intermediates.len());
    for (i, r) in intermediates.iter().enumerate() {
        let b = obj(ctx, *r, &format!("X509Chain.intermediates[{i}]"))?;
        inters.push(parse_cert(b, &format!("X509Chain.intermediates[{i}]"))?);
    }

    // Build a scoped RootStore containing only the named subset (plus the
    // global intermediates so existing chain machinery can hop through them).
    let named: Vec<&Certificate> = ctx.roots.named_set(set_name);
    if named.is_empty() {
        return Err(Error::Parse(format!(
            "X509Chain: root set `{set_name}` is empty in trust store"
        )));
    }
    let mut scoped = RootStore::default();
    for r in &named {
        scoped.roots.push((*r).clone());
    }
    for i in &ctx.roots.intermediates {
        scoped.intermediates.push(i.clone());
    }

    let chain_refs = crate::chain::build_and_verify(&leaf, &inters, &scoped, ctx.at)?;
    let chain: Vec<Certificate> = chain_refs.into_iter().cloned().collect();
    Ok(OpOutput::Chain(chain))
}

fn exec_sig_verify(
    ctx: &OpContext,
    data: ObjectRef,
    sig: ObjectRef,
    spki_from: OpRef,
    alg_oid: &str,
) -> Result<OpOutput, Error> {
    let data = obj(ctx, data, "SignatureVerify.data")?;
    let sig = obj(ctx, sig, "SignatureVerify.sig")?;
    let spki = out_spki(ctx, spki_from, "SignatureVerify.spki_from")?;
    let oid = parse_oid(alg_oid, "SignatureVerify.alg_oid")?;
    crate::chain::verify_signature(data, sig, &spki, oid, None)?;
    Ok(OpOutput::Empty)
}

fn exec_hash(ctx: &OpContext, data: ObjectRef, alg: &str) -> Result<OpOutput, Error> {
    use sha2::Digest;
    let data = obj(ctx, data, "Hash.data")?;
    let out = match alg {
        "sha256" => sha2::Sha256::digest(data).to_vec(),
        "sha384" => sha2::Sha384::digest(data).to_vec(),
        "sha512" => sha2::Sha512::digest(data).to_vec(),
        other => return Err(Error::Parse(format!("Hash: unknown alg `{other}`"))),
    };
    Ok(OpOutput::Bytes(out))
}

fn exec_tpm_parse_attest(ctx: &OpContext, bytes: ObjectRef) -> Result<OpOutput, Error> {
    let bytes = obj(ctx, bytes, "TpmParseAttest.bytes")?;
    let attest = crate::tpm2::attest::parse(bytes)?;
    Ok(OpOutput::Bytes(attest.attested_name))
}

fn exec_tpm_key_name(ctx: &OpContext, tpm2b_public: ObjectRef) -> Result<OpOutput, Error> {
    let bytes = obj(ctx, tpm2b_public, "TpmKeyName.tpm2b_public")?;
    let parsed = crate::tpm2::public::parse_tpm2b_public(bytes)?;
    let n = crate::tpm2::public::name(&parsed)?;
    Ok(OpOutput::Bytes(n))
}

fn exec_equal(ctx: &OpContext, lhs: OpRef, rhs: OpOrObjectRef) -> Result<OpOutput, Error> {
    let l = out_bytes(ctx, lhs, "Equal.lhs")?;
    let r: Vec<u8> = match rhs {
        OpOrObjectRef::Op(o) => out_bytes(ctx, o, "Equal.rhs")?.to_vec(),
        OpOrObjectRef::Object(o) => obj(ctx, o, "Equal.rhs")?.to_vec(),
    };
    Ok(OpOutput::Bool(ct_eq(l, &r)))
}

fn exec_tpm_obj_attr(
    ctx: &OpContext,
    tpm2b_public: ObjectRef,
    set: &[String],
    unset: &[String],
) -> Result<OpOutput, Error> {
    let bytes = obj(ctx, tpm2b_public, "TpmObjectAttribute.tpm2b_public")?;
    let parsed = crate::tpm2::public::parse_tpm2b_public(bytes)?;
    let attrs = parsed.object_attributes;
    for s in set {
        let bit = tpma_object_bit(s)?;
        if attrs & bit == 0 {
            return Ok(OpOutput::Bool(false));
        }
    }
    for s in unset {
        let bit = tpma_object_bit(s)?;
        if attrs & bit != 0 {
            return Ok(OpOutput::Bool(false));
        }
    }
    Ok(OpOutput::Bool(true))
}

fn exec_tpm_activate(
    ctx: &OpContext,
    ek_spki_from: OpRef,
    ak_name_from: OpRef,
    blob: ObjectRef,
    expected_secret: ObjectRef,
    seed: ObjectRef,
    hash_alg: &str,
) -> Result<OpOutput, Error> {
    use crate::tpm2::activate;
    // ek_spki_from is reserved for the future ECDH-EK derivation path; we
    // type-check it now so recipes can be linted statically.
    let _ek_spki = out_spki(ctx, ek_spki_from, "TpmActivateCredential.ek_spki_from")?;
    let ak_name = out_bytes(ctx, ak_name_from, "TpmActivateCredential.ak_name_from")?;
    let blob_bytes = obj(ctx, blob, "TpmActivateCredential.blob")?;
    let expected = obj(
        ctx,
        expected_secret,
        "TpmActivateCredential.expected_secret",
    )?;
    let seed_bytes = obj(ctx, seed, "TpmActivateCredential.seed")?;
    let alg = match hash_alg {
        "sha256" => activate::HashAlg::Sha256,
        other => {
            return Err(Error::Parse(format!(
                "TpmActivateCredential: unsupported hash_alg `{other}` (only sha256 in slice 1)"
            )));
        }
    };
    let parsed = activate::parse_make_credential_blob(blob_bytes)?;
    activate::replay_with_seed(seed_bytes, alg, ak_name, &parsed, expected)?;
    Ok(OpOutput::Empty)
}

fn cert_extension(
    cert: &Certificate,
    oid: const_oid::ObjectIdentifier,
) -> Option<&x509_cert::ext::Extension> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id == oid)
}

fn exec_ext_value(ctx: &OpContext, chain_from: OpRef, oid: &str) -> Result<OpOutput, Error> {
    let chain = out_chain(ctx, chain_from, "X509ExtensionValue.chain_from")?;
    let leaf = chain
        .first()
        .ok_or_else(|| Error::Parse("X509ExtensionValue: chain empty".into()))?;
    let oid_p = parse_oid(oid, "X509ExtensionValue.oid")?;
    let ext = cert_extension(leaf, oid_p).ok_or_else(|| {
        Error::Parse(format!(
            "X509ExtensionValue: extension `{oid}` not present in leaf"
        ))
    })?;
    Ok(OpOutput::Bytes(ext.extn_value.as_bytes().to_vec()))
}

fn exec_ext_present(
    ctx: &OpContext,
    chain_from: OpRef,
    oid: &str,
    expect: bool,
) -> Result<OpOutput, Error> {
    let chain = out_chain(ctx, chain_from, "X509ExtensionPresent.chain_from")?;
    let leaf = chain
        .first()
        .ok_or_else(|| Error::Parse("X509ExtensionPresent: chain empty".into()))?;
    let oid_p = parse_oid(oid, "X509ExtensionPresent.oid")?;
    let present = cert_extension(leaf, oid_p).is_some();
    Ok(OpOutput::Bool(present == expect))
}

fn exec_webauthn_parse(ctx: &OpContext, bytes: ObjectRef) -> Result<OpOutput, Error> {
    #[cfg(feature = "fido")]
    {
        let bytes = obj(ctx, bytes, "WebauthnParseAuthData.bytes")?;
        let ad = crate::fido::parse_auth_data(bytes)?;
        Ok(OpOutput::AuthData(ad.into()))
    }
    #[cfg(not(feature = "fido"))]
    {
        let _ = (ctx, bytes);
        Err(Error::Parse(
            "WebauthnParseAuthData: built without `fido` feature".into(),
        ))
    }
}

fn exec_webauthn_flag(
    ctx: &OpContext,
    authdata_op: OpRef,
    bit: u8,
    expect: bool,
) -> Result<OpOutput, Error> {
    let ad = out_authdata(ctx, authdata_op, "WebauthnFlagBit.authdata_op")?;
    if bit > 7 {
        return Err(Error::Parse(format!(
            "WebauthnFlagBit: bit {bit} out of range (0..=7)"
        )));
    }
    let mask: u8 = 1u8 << bit;
    let set = ad.flags & mask != 0;
    Ok(OpOutput::Bool(set == expect))
}

fn exec_aaguid_match(
    ctx: &OpContext,
    authdata_op: OpRef,
    ext_op: OpRef,
) -> Result<OpOutput, Error> {
    let ad = out_authdata(ctx, authdata_op, "AaguidMatchesCertExt.authdata_op")?;
    let ext_value = out_bytes(ctx, ext_op, "AaguidMatchesCertExt.ext_op")?;
    // Yubico/FIDO AAGUID extensions store the AAGUID either as the raw 16
    // bytes or wrapped in an OCTET STRING; accept both.
    if ext_value.len() == 16 {
        return Ok(OpOutput::Bool(ct_eq(&ad.aaguid[..], ext_value)));
    }
    if let Ok(os) = der::asn1::OctetString::from_der(ext_value) {
        let bytes = os.as_bytes();
        if bytes.len() != 16 {
            return Ok(OpOutput::Bool(false));
        }
        return Ok(OpOutput::Bool(ct_eq(&ad.aaguid[..], bytes)));
    }
    Ok(OpOutput::Bool(false))
}

// ---------- Tests ---------------------------------------------------------

#[cfg(test)]
fn synth_rsa_tpmt_public(modulus: &[u8], attrs: u32) -> Vec<u8> {
    use crate::tpm2::public::{TPM_ALG_NULL, TPM_ALG_RSA, TPM_ALG_SHA256};
    let mut v = Vec::new();
    v.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
    v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    v.extend_from_slice(&attrs.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // sym
    v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme
    v.extend_from_slice(&2048u16.to_be_bytes());
    v.extend_from_slice(&65537u32.to_be_bytes());
    v.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
    v.extend_from_slice(modulus);
    v
}

#[cfg(test)]
fn wrap_2b(inner: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    v.extend_from_slice(inner);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roots::RootStore;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    // ------- rcgen helpers --------------------------------------------------

    fn rcgen_chain() -> (Vec<u8>, Vec<u8>) {
        use rcgen::{CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
        let mut root_params = CertificateParams::new(vec![]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Yubico PIV Root CA Test");
        root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_kp = KeyPair::generate().unwrap();
        let root = root_params.self_signed(&root_kp).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["recipe-test-leaf".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "recipe-test-leaf");
        // Yubico-style serial extension OID 1.3.6.1.4.1.41482.3.7. Body is the
        // raw extn_value bytes (rcgen wraps them as the extension value).
        let yubico_serial = rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 41482, 3, 7],
            vec![0x02, 0x03, 0x01, 0x02, 0x03],
        );
        leaf_params.custom_extensions.push(yubico_serial);
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();
        (root.pem().into_bytes(), leaf.pem().into_bytes())
    }

    fn store_with_root(root_pem: &[u8]) -> RootStore {
        let mut s = RootStore::empty();
        s.roots.extend(crate::roots::parse_pem_bundle(root_pem));
        s
    }

    // ---- X509Chain --------------------------------------------------------

    #[test]
    fn x509_chain_succeeds_with_valid_chain() {
        let (root_pem, leaf_pem) = rcgen_chain();
        let store = store_with_root(&root_pem);
        let objects = vec![leaf_pem];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::X509Chain {
            leaf: ObjectRef(0),
            intermediates: vec![],
            to_root_set: "yubico-piv-ca-1".into(),
        };
        match execute(&op, &ctx).expect("chain ok") {
            OpOutput::Chain(c) => assert_eq!(c.len(), 2),
            _ => panic!("expected Chain"),
        }
    }

    #[test]
    fn x509_chain_fails_on_unknown_root() {
        let (_root_pem, leaf_pem) = rcgen_chain();
        let store = RootStore::empty();
        let objects = vec![leaf_pem];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::X509Chain {
            leaf: ObjectRef(0),
            intermediates: vec![],
            to_root_set: "yubico-piv-ca-1".into(),
        };
        let err = execute(&op, &ctx).unwrap_err();
        assert!(matches!(err, Error::Parse(_)));
    }

    // ---- SignatureVerify --------------------------------------------------

    fn p256_sign(msg: &[u8]) -> (SubjectPublicKeyInfoOwned, Vec<u8>) {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{DerSignature, SigningKey};
        use p256::pkcs8::EncodePublicKey;
        // Deterministic key for hermetic tests (no RNG dep).
        let scalar = [0x42u8; 32];
        let sk = SigningKey::from_bytes((&scalar).into()).expect("p256 scalar");
        let vk = sk.verifying_key();
        let der = vk.to_public_key_der().unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_der(der.as_bytes()).unwrap();
        let sig: DerSignature = sk.sign(msg);
        (spki, sig.as_bytes().to_vec())
    }

    #[test]
    fn signature_verify_succeeds() {
        let msg = b"hello world".to_vec();
        let (spki, sig) = p256_sign(&msg);
        let store = RootStore::empty();
        let objects = vec![msg, sig];
        let outputs = vec![OpOutput::Spki(spki)];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::SignatureVerify {
            data: ObjectRef(0),
            sig: ObjectRef(1),
            spki_from: OpRef(0),
            alg_oid: "1.2.840.10045.4.3.2".into(),
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Empty));
    }

    #[test]
    fn signature_verify_fails_on_tamper() {
        let msg = b"hello world".to_vec();
        let (spki, sig) = p256_sign(&msg);
        let mut tampered = msg.clone();
        tampered[0] ^= 0xFF;
        let store = RootStore::empty();
        let objects = vec![tampered, sig];
        let outputs = vec![OpOutput::Spki(spki)];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::SignatureVerify {
            data: ObjectRef(0),
            sig: ObjectRef(1),
            spki_from: OpRef(0),
            alg_oid: "1.2.840.10045.4.3.2".into(),
        };
        let err = execute(&op, &ctx).unwrap_err();
        assert!(matches!(err, Error::Signature(_)));
    }

    // ---- Hash -------------------------------------------------------------

    #[test]
    fn hash_sha256_matches_known_vector() {
        let store = RootStore::empty();
        let objects = vec![b"abc".to_vec()];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::Hash {
            data: ObjectRef(0),
            alg: "sha256".into(),
        };
        let expected =
            hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap();
        match execute(&op, &ctx).unwrap() {
            OpOutput::Bytes(b) => assert_eq!(b, expected),
            _ => panic!("expected Bytes"),
        }
    }

    // ---- TpmParseAttest ---------------------------------------------------

    fn build_certify_bytes(name: &[u8]) -> Vec<u8> {
        use crate::tpm2::attest::{TPM_GENERATED_VALUE, TPM_ST_ATTEST_CERTIFY};
        let mut v = Vec::new();
        v.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        v.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
        let qs = vec![0u8; 34];
        v.extend_from_slice(&(qs.len() as u16).to_be_bytes());
        v.extend_from_slice(&qs);
        v.extend_from_slice(&0u16.to_be_bytes()); // extraData
        v.extend_from_slice(&0u64.to_be_bytes()); // clock
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.push(0);
        v.extend_from_slice(&0u64.to_be_bytes());
        v.extend_from_slice(&(name.len() as u16).to_be_bytes());
        v.extend_from_slice(name);
        v.extend_from_slice(&0u16.to_be_bytes());
        v
    }

    #[test]
    fn tpm_parse_attest_succeeds() {
        let mut name = vec![0x00, 0x0B];
        name.extend_from_slice(&[0x77u8; 32]);
        let bytes = build_certify_bytes(&name);
        let store = RootStore::empty();
        let objects = vec![bytes];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::TpmParseAttest {
            bytes: ObjectRef(0),
        };
        match execute(&op, &ctx).unwrap() {
            OpOutput::Bytes(b) => assert_eq!(b, name),
            _ => panic!(),
        }
    }

    #[test]
    fn tpm_parse_attest_fails_on_bad_magic() {
        let mut bad = build_certify_bytes(&[0x00, 0x0B]);
        bad[0] ^= 0xFF;
        let store = RootStore::empty();
        let objects = vec![bad];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::TpmParseAttest {
            bytes: ObjectRef(0),
        };
        assert!(matches!(execute(&op, &ctx).unwrap_err(), Error::Parse(_)));
    }

    // ---- TpmKeyName -------------------------------------------------------

    #[test]
    fn tpm_key_name_matches_spec_vector() {
        let modulus = vec![0xABu8; 256];
        let inner = synth_rsa_tpmt_public(&modulus, 0);
        let outer = wrap_2b(&inner);
        let store = RootStore::empty();
        let objects = vec![outer];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::TpmKeyName {
            tpm2b_public: ObjectRef(0),
        };
        use sha2::Digest;
        let mut expected = vec![0x00, 0x0B];
        expected.extend_from_slice(&sha2::Sha256::digest(&inner));
        match execute(&op, &ctx).unwrap() {
            OpOutput::Bytes(b) => assert_eq!(b, expected),
            _ => panic!(),
        }
    }

    // ---- Equal ------------------------------------------------------------

    #[test]
    fn equal_constant_time_true() {
        let store = RootStore::empty();
        let objects: Vec<Vec<u8>> = vec![b"abc".to_vec()];
        let outputs = vec![OpOutput::Bytes(b"abc".to_vec())];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::Equal {
            lhs: OpRef(0),
            rhs: OpOrObjectRef::Object(ObjectRef(0)),
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(true)));
    }

    #[test]
    fn equal_false_on_diff() {
        let store = RootStore::empty();
        let objects: Vec<Vec<u8>> = vec![b"abd".to_vec()];
        let outputs = vec![OpOutput::Bytes(b"abc".to_vec())];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::Equal {
            lhs: OpRef(0),
            rhs: OpOrObjectRef::Object(ObjectRef(0)),
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(false)));
    }

    // ---- TpmObjectAttribute ----------------------------------------------

    #[test]
    fn tpm_object_attribute_passes_when_all_set() {
        use crate::tpm2::public::*;
        let attrs = TPMA_OBJECT_FIXED_TPM | TPMA_OBJECT_FIXED_PARENT | TPMA_OBJECT_SIGN;
        let inner = synth_rsa_tpmt_public(&vec![0xAB; 256], attrs);
        let outer = wrap_2b(&inner);
        let store = RootStore::empty();
        let objects = vec![outer];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::TpmObjectAttribute {
            tpm2b_public: ObjectRef(0),
            require_set: vec!["fixed_tpm".into(), "fixed_parent".into(), "sign".into()],
            require_unset: vec!["decrypt".into()],
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(true)));
    }

    #[test]
    fn tpm_object_attribute_fails_when_one_unset() {
        use crate::tpm2::public::*;
        let attrs = TPMA_OBJECT_FIXED_TPM;
        let inner = synth_rsa_tpmt_public(&vec![0xAB; 256], attrs);
        let outer = wrap_2b(&inner);
        let store = RootStore::empty();
        let objects = vec![outer];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::TpmObjectAttribute {
            tpm2b_public: ObjectRef(0),
            require_set: vec!["fixed_tpm".into(), "fixed_parent".into()],
            require_unset: vec![],
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(false)));
    }

    // ---- WebAuthn parse + flag bit + AAGUID ------------------------------

    fn build_authdata(aaguid: [u8; 16], flags: u8) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&[0u8; 32]); // rp_id_hash
        v.push(flags | 0x40); // ensure AT bit set
        v.extend_from_slice(&0u32.to_be_bytes()); // sign count
        v.extend_from_slice(&aaguid);
        let cred_id = [0u8; 8];
        v.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        v.extend_from_slice(&cred_id);
        v.push(0xa0); // empty CBOR map
        v
    }

    #[test]
    fn webauthn_parse_authdata_succeeds() {
        let aaguid = [0x11u8; 16];
        let bytes = build_authdata(aaguid, 0x05);
        let store = RootStore::empty();
        let objects = vec![bytes];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::WebauthnParseAuthData {
            bytes: ObjectRef(0),
        };
        match execute(&op, &ctx).unwrap() {
            OpOutput::AuthData(a) => {
                assert_eq!(a.aaguid, aaguid);
                assert_eq!(a.flags & 0x40, 0x40);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn webauthn_parse_authdata_fails_on_at_flag_unset() {
        let mut v = Vec::new();
        v.extend_from_slice(&[0u8; 32]);
        v.push(0x00); // no AT flag
        v.extend_from_slice(&0u32.to_be_bytes());
        let store = RootStore::empty();
        let objects = vec![v];
        let outputs: Vec<OpOutput> = vec![];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::WebauthnParseAuthData {
            bytes: ObjectRef(0),
        };
        assert!(matches!(execute(&op, &ctx).unwrap_err(), Error::Parse(_)));
    }

    fn parsed_authdata_ctx<'a>(
        objects: &'a [Vec<u8>],
        outputs_buf: &'a mut Vec<OpOutput>,
        store: &'a RootStore,
    ) -> OpContext<'a> {
        let ctx0 = OpContext {
            objects,
            outputs: &[],
            roots: store,
            at: now(),
        };
        let parsed = execute(
            &Op::WebauthnParseAuthData {
                bytes: ObjectRef(0),
            },
            &ctx0,
        )
        .unwrap();
        outputs_buf.push(parsed);
        OpContext {
            objects,
            outputs: outputs_buf,
            roots: store,
            at: now(),
        }
    }

    #[test]
    fn webauthn_flag_bit_up() {
        let bytes = build_authdata([0u8; 16], 0x01);
        let store = RootStore::empty();
        let objects = vec![bytes];
        let mut buf = Vec::new();
        let ctx = parsed_authdata_ctx(&objects, &mut buf, &store);
        let op = Op::WebauthnFlagBit {
            authdata_op: OpRef(0),
            bit: 0,
            expect: true,
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(true)));
    }

    #[test]
    fn webauthn_flag_bit_uv_unset() {
        let bytes = build_authdata([0u8; 16], 0x01);
        let store = RootStore::empty();
        let objects = vec![bytes];
        let mut buf = Vec::new();
        let ctx = parsed_authdata_ctx(&objects, &mut buf, &store);
        let op = Op::WebauthnFlagBit {
            authdata_op: OpRef(0),
            bit: 2,
            expect: false,
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(true)));
    }

    // ---- AaguidMatchesCertExt --------------------------------------------

    #[test]
    fn aaguid_matches_cert_ext_true() {
        let aaguid = [0x33u8; 16];
        let bytes = build_authdata(aaguid, 0x05);
        let store = RootStore::empty();
        let objects = vec![bytes];
        let mut buf = Vec::new();
        let ctx0 = OpContext {
            objects: &objects,
            outputs: &[],
            roots: &store,
            at: now(),
        };
        let parsed = execute(
            &Op::WebauthnParseAuthData {
                bytes: ObjectRef(0),
            },
            &ctx0,
        )
        .unwrap();
        buf.push(parsed);
        buf.push(OpOutput::Bytes(aaguid.to_vec()));
        let ctx = OpContext {
            objects: &objects,
            outputs: &buf,
            roots: &store,
            at: now(),
        };
        let op = Op::AaguidMatchesCertExt {
            authdata_op: OpRef(0),
            ext_op: OpRef(1),
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(true)));
    }

    #[test]
    fn aaguid_matches_cert_ext_false_on_diff() {
        let bytes = build_authdata([0x33u8; 16], 0x05);
        let store = RootStore::empty();
        let objects = vec![bytes];
        let mut buf = Vec::new();
        let ctx0 = OpContext {
            objects: &objects,
            outputs: &[],
            roots: &store,
            at: now(),
        };
        let parsed = execute(
            &Op::WebauthnParseAuthData {
                bytes: ObjectRef(0),
            },
            &ctx0,
        )
        .unwrap();
        buf.push(parsed);
        buf.push(OpOutput::Bytes(vec![0x44u8; 16]));
        let ctx = OpContext {
            objects: &objects,
            outputs: &buf,
            roots: &store,
            at: now(),
        };
        let op = Op::AaguidMatchesCertExt {
            authdata_op: OpRef(0),
            ext_op: OpRef(1),
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(false)));
    }

    // ---- X509ExtensionValue / Present ------------------------------------

    fn build_chain_with_yubico_serial() -> (RootStore, Certificate) {
        let (root_pem, leaf_pem) = rcgen_chain();
        let store = store_with_root(&root_pem);
        let leaf = parse_cert(&leaf_pem, "test").unwrap();
        (store, leaf)
    }

    #[test]
    fn x509_extension_value_extracts_yubico_serial() {
        let (store, leaf) = build_chain_with_yubico_serial();
        let chain = OpOutput::Chain(vec![leaf]);
        let objects: Vec<Vec<u8>> = vec![];
        let outputs = vec![chain];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::X509ExtensionValue {
            chain_from: OpRef(0),
            oid: "1.3.6.1.4.1.41482.3.7".into(),
        };
        match execute(&op, &ctx).unwrap() {
            OpOutput::Bytes(b) => assert_eq!(b, vec![0x02, 0x03, 0x01, 0x02, 0x03]),
            _ => panic!(),
        }
    }

    #[test]
    fn x509_extension_present_yes_no() {
        let (store, leaf) = build_chain_with_yubico_serial();
        let chain = OpOutput::Chain(vec![leaf]);
        let objects: Vec<Vec<u8>> = vec![];
        let outputs = vec![chain];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::X509ExtensionPresent {
            chain_from: OpRef(0),
            oid: "1.3.6.1.4.1.41482.3.7".into(),
            expect: true,
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(true)));
        let op = Op::X509ExtensionPresent {
            chain_from: OpRef(0),
            oid: "1.3.6.1.4.1.41482.3.99".into(),
            expect: false,
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Bool(true)));
    }

    // ---- TpmActivateCredential -------------------------------------------

    fn aes128_cfb_encrypt(key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
        use aes::cipher::{BlockEncrypt, KeyInit};
        let cipher = aes::Aes128::new_from_slice(key).expect("aes key");
        let mut out = Vec::with_capacity(pt.len());
        let mut feedback = *iv;
        let mut i = 0;
        while i < pt.len() {
            let mut block = feedback;
            cipher.encrypt_block((&mut block[..]).into());
            let take = (pt.len() - i).min(16);
            let mut next = [0u8; 16];
            for j in 0..take {
                let c = pt[i + j] ^ block[j];
                out.push(c);
                next[j] = c;
            }
            if take == 16 {
                feedback = next;
            }
            i += take;
        }
        out
    }

    fn hmac_sha256_test(key: &[u8], msg: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, Mac};
        let mut m = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    }

    #[test]
    fn tpm_activate_credential_replay() {
        use crate::tpm2::activate;
        let seed = [0xA5u8; 32];
        let mut ak_name = vec![0x00, 0x0B];
        ak_name.extend_from_slice(&[0x42u8; 32]);
        let secret = b"verifier-chosen-secret-32-bytes!".to_vec();

        let sym_key = activate::kdfa(
            activate::HashAlg::Sha256,
            &seed,
            "STORAGE",
            &ak_name,
            &[],
            128,
        );
        let iv = [0u8; 16];
        let mut tpm2b_secret = Vec::new();
        tpm2b_secret.extend_from_slice(&(secret.len() as u16).to_be_bytes());
        tpm2b_secret.extend_from_slice(&secret);
        let enc_identity = aes128_cfb_encrypt(&sym_key, &iv, &tpm2b_secret);
        let hmac_key = activate::kdfa(activate::HashAlg::Sha256, &seed, "INTEGRITY", &[], &[], 256);
        let mut hmac_input = Vec::new();
        hmac_input.extend_from_slice(&enc_identity);
        hmac_input.extend_from_slice(&ak_name);
        let integrity = hmac_sha256_test(&hmac_key, &hmac_input);

        let mut id_body = Vec::new();
        id_body.extend_from_slice(&(integrity.len() as u16).to_be_bytes());
        id_body.extend_from_slice(&integrity);
        id_body.extend_from_slice(&enc_identity);
        let mut blob = Vec::new();
        blob.extend_from_slice(&(id_body.len() as u16).to_be_bytes());
        blob.extend_from_slice(&id_body);
        let dummy = vec![0u8; 16];
        blob.extend_from_slice(&(dummy.len() as u16).to_be_bytes());
        blob.extend_from_slice(&dummy);

        // EK SPKI shape only (not used by replay_with_seed).
        let (spki, _sig) = p256_sign(b"x");

        let store = RootStore::empty();
        let objects = vec![blob, secret.clone(), seed.to_vec()];
        let outputs = vec![OpOutput::Spki(spki), OpOutput::Bytes(ak_name)];
        let ctx = OpContext {
            objects: &objects,
            outputs: &outputs,
            roots: &store,
            at: now(),
        };
        let op = Op::TpmActivateCredential {
            ek_spki_from: OpRef(0),
            ak_name_from: OpRef(1),
            blob: ObjectRef(0),
            expected_secret: ObjectRef(1),
            seed: ObjectRef(2),
            hash_alg: "sha256".into(),
        };
        assert!(matches!(execute(&op, &ctx).unwrap(), OpOutput::Empty));
    }
}
