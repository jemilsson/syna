//! TPM2 attestation verification orchestrator.
//!
//! Performs direct typed TPM2 verification:
//! 1. Verifies the EK certificate chain against the scoped
//!    [`crate::roots::RootPool::TpmEk`] trust store (enforcing EKU + AKI/SKI).
//! 2. Parses `ak_public`, `user_key`, and `certify` (`TPMS_ATTEST`).
//! 3. Verifies `certify.attested_name == Name(user_key)` and verifies the AK
//!    signature over `certify`.
//! 4. Enforces `FIXED_TPM` / `FIXED_PARENT` object attributes and runs the
//!    unified post-verification policy gate (`finalize_with_policy`).

use crate::recipe::ops::{ObjectRef, Op, OpOrObjectRef, OpRef};
use crate::roots::RootPool;
use crate::{AttestationReport, Error, Family, VerifierConfig};
use der::{Decode, DecodePem};
use std::path::PathBuf;
use x509_cert::Certificate;

pub mod activate;
pub mod attest;
pub mod ek;
pub mod public;
pub mod ssh_tpm;

/// Bundle of verifier inputs for the `tpm2` subcommand.
#[derive(Debug, Clone, Default)]
pub struct Tpm2Bundle {
    pub ek_cert_der: Vec<u8>,
    /// EK certificate chain intermediates (DER), nearest-leaf-first. Empty
    /// when the verifier should rely on `--intermediates-dir` or the
    /// bundled trust store alone.
    pub ek_intermediates: Vec<Vec<u8>>,
    pub ak_public_tpm2b: Vec<u8>,
    pub make_credential_blob: Vec<u8>,
    pub recovered_secret: Vec<u8>,
    /// TPMS_ATTEST bytes (the `--certify` output).
    pub certify: Vec<u8>,
    /// AK signature over `certify` (TPMT_SIGNATURE marshalled, or just sig bytes).
    pub signature: Vec<u8>,
    /// User key TPM2B_PUBLIC bytes (the key being attested).
    pub user_key_tpm2b: Vec<u8>,
}

impl Tpm2Bundle {
    #[allow(clippy::too_many_arguments)]
    pub fn from_paths(
        ek: &PathBuf,
        ek_intermediates: &[PathBuf],
        ak_public: &PathBuf,
        makecred: &PathBuf,
        secret: &PathBuf,
        certify: &PathBuf,
        signature: &PathBuf,
        user_key: &PathBuf,
    ) -> Result<Self, Error> {
        let mut ints = Vec::with_capacity(ek_intermediates.len());
        for p in ek_intermediates {
            ints.push(read_cert_der(p)?);
        }
        Ok(Self {
            ek_cert_der: read_cert_der(ek)?,
            ek_intermediates: ints,
            ak_public_tpm2b: std::fs::read(ak_public)?,
            make_credential_blob: std::fs::read(makecred)?,
            recovered_secret: std::fs::read(secret)?,
            certify: std::fs::read(certify)?,
            signature: std::fs::read(signature)?,
            user_key_tpm2b: std::fs::read(user_key)?,
        })
    }
}

fn read_cert_der(p: &PathBuf) -> Result<Vec<u8>, Error> {
    let bytes = std::fs::read(p)?;
    // Try PEM first, fall back to raw DER.
    if let Ok(s) = std::str::from_utf8(&bytes) {
        if s.contains("BEGIN CERTIFICATE") {
            let cert =
                Certificate::from_pem(&bytes).map_err(|e| Error::Parse(format!("EK PEM: {e}")))?;
            return cert
                .to_der_vec()
                .map_err(|e| Error::Parse(format!("EK PEM->DER: {e}")));
        }
    }
    Ok(bytes)
}

trait CertToDerVec {
    fn to_der_vec(&self) -> Result<Vec<u8>, der::Error>;
}
impl CertToDerVec for Certificate {
    fn to_der_vec(&self) -> Result<Vec<u8>, der::Error> {
        use der::Encode;
        self.to_der()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Tpm2Options {
    pub strict_tpm_binding: bool,
    pub require_fixed_tpm: bool,
    pub require_fixed_parent: bool,
}

/// Build the canonical TPM2 op sequence for a [`Tpm2Bundle`].
///
/// Slice 7 always emits the **Structural** recipe (matching
/// `REQ_TPM2_STRUCTURAL`): EK chain + AK name + user key name + parsed
/// attestation + name-bind equality + AK SPKI load + signature verify.
///
/// The Strong recipe (`REQ_TPM2_STRONG`) requires a real TPM-shared seed
/// to drive `Op::TpmActivateCredential`'s KDFa replay; the verifier never
/// possesses that seed (only `recovered_secret`), so the Strong path is
/// reserved for synthetic / hardware fixtures that DO carry it. See
/// docs/recipe-mitigations.md "Slice 7" for the migration notes.
pub fn synthesize_recipe(
    bundle: &Tpm2Bundle,
    _opts: &Tpm2Options,
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    // Pre-compute the AK SPKI bytes outside the op vocabulary; the recipe
    // surfaces them via `Op::LoadSpki` so `SignatureVerify` has an Spki output
    // to bind to. Pre-compute the canonicalized signature bytes (TPMT_SIGNATURE
    // unwrapped, ECDSA r||s -> DER) and the alg OID for the same reason.
    let ak_public = public::parse_tpm2b_public(&bundle.ak_public_tpm2b)?;
    let ak_spki_der = build_spki_from_user_key(&ak_public)?;
    let (canonical_sig, alg_oid_str) = canonicalize_ak_signature(&ak_public, &bundle.signature)?;

    let mut objects: Vec<Vec<u8>> = vec![
        bundle.ek_cert_der.clone(),     // 0
        bundle.ak_public_tpm2b.clone(), // 1
        bundle.user_key_tpm2b.clone(),  // 2
        bundle.certify.clone(),         // 3
        canonical_sig,                  // 4
        ak_spki_der,                    // 5
    ];
    let mut intermediate_refs: Vec<ObjectRef> = Vec::with_capacity(bundle.ek_intermediates.len());
    for int_der in &bundle.ek_intermediates {
        let idx: u32 = objects
            .len()
            .try_into()
            .expect("intermediate index fits u32");
        objects.push(int_der.clone());
        intermediate_refs.push(ObjectRef(idx));
    }

    let ops = vec![
        Op::X509Chain {
            leaf: ObjectRef(0),
            intermediates: intermediate_refs,
            to_root_set: "tpm-ek".into(),
        },
        Op::TpmKeyName {
            tpm2b_public: ObjectRef(1),
        }, // op1: AK name
        Op::TpmKeyName {
            tpm2b_public: ObjectRef(2),
        }, // op2: user key name
        Op::TpmParseAttest {
            bytes: ObjectRef(3),
        }, // op3: attested.name
        Op::Equal {
            lhs: OpRef(3),
            rhs: OpOrObjectRef::Op(OpRef(2)),
        }, // op4: bind attested.name to user key
        Op::LoadSpki {
            bytes: ObjectRef(5),
        }, // op5: AK SPKI
        Op::SignatureVerify {
            data: ObjectRef(3),
            sig: ObjectRef(4),
            spki_from: OpRef(5),
            alg_oid: alg_oid_str,
        }, // op6: AK signature over TPMS_ATTEST
    ];

    Ok((objects, ops))
}

pub fn verify_bundle(
    bundle: &Tpm2Bundle,
    cfg: &VerifierConfig,
    opts: &Tpm2Options,
) -> Result<AttestationReport, Error> {
    let ek_cert = Certificate::from_der(&bundle.ek_cert_der)
        .map_err(|e| Error::Parse(format!("EK cert DER: {e}")))?;
    let mut extras = Vec::with_capacity(bundle.ek_intermediates.len());
    for (i, d) in bundle.ek_intermediates.iter().enumerate() {
        let c = Certificate::from_der(d)
            .map_err(|e| Error::Parse(format!("EK intermediate[{i}] DER: {e}")))?;
        extras.push(c);
    }

    let scoped = cfg.roots.scoped(RootPool::TpmEk);
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let ek_chain = match ek::verify_chain(&ek_cert, &extras, &scoped, now) {
        Ok(c) => c,
        Err(first_err) => {
            #[cfg(feature = "aia")]
            if cfg.fetch_intermediates && !cfg.no_online {
                if let Ok(fetched) =
                    crate::aia::fetch_chain_with_store(&ek_cert, &scoped, now, cfg.no_online)
                {
                    let mut combined = extras.clone();
                    combined.extend(fetched);
                    ek::verify_chain(&ek_cert, &combined, &scoped, now)?
                } else {
                    return Err(first_err);
                }
            } else {
                return Err(first_err);
            }
            #[cfg(not(feature = "aia"))]
            {
                return Err(first_err);
            }
        }
    };

    let ak_public = public::parse_tpm2b_public(&bundle.ak_public_tpm2b)?;
    let user_key = public::parse_tpm2b_public(&bundle.user_key_tpm2b)?;
    let certify = attest::parse(&bundle.certify)?;

    let ak_name = public::name(&ak_public)?;
    let user_name = public::name(&user_key)?;
    if certify.attested_name != user_name {
        return Err(Error::TpmBindingMismatch);
    }

    verify_ak_signature(&ak_public, &bundle.certify, &bundle.signature)?;

    if (opts.require_fixed_tpm || opts.strict_tpm_binding)
        && (user_key.object_attributes & public::TPMA_OBJECT_FIXED_TPM == 0)
    {
        return Err(Error::PolicyViolation {
            reason: "user key fixedTPM attribute not set".into(),
        });
    }
    if (opts.require_fixed_parent || opts.strict_tpm_binding)
        && (user_key.object_attributes & public::TPMA_OBJECT_FIXED_PARENT == 0)
    {
        return Err(Error::PolicyViolation {
            reason: "user key fixedParent attribute not set".into(),
        });
    }

    let uv_asserted = !user_key.auth_policy.iter().all(|b| *b == 0);
    let ek_info = ek::parse_ek_info(&ek_cert);

    let mut report = AttestationReport::new(Family::Tpm2);
    report.trusted = true;
    report.policy_ok = true;
    report.verdicts.presence.asserted = false;
    report.verdicts.presence.source = "tpm-no-presence-sensor".into();
    report.verdicts.user_verification.asserted = uv_asserted;
    report.verdicts.user_verification.source =
        "tpm-authPolicy-nonzero (userWithAuth alone is password, not UV)".into();
    report.details = serde_json::json!({
        "ek_info": {
            "manufacturer": ek_info.manufacturer,
            "model": ek_info.model,
            "version": ek_info.version,
        },
        "ek_chain_len": ek_chain.len(),
        "ak_name_hex": hex::encode(&ak_name),
        "user_key_name_hex": hex::encode(&user_name),
        "user_key_object_attributes": format!("0x{:08x}", user_key.object_attributes),
        "strict_tpm_binding": opts.strict_tpm_binding,
        "proof_kind": "hardware_bound_structural",
        "offline_activate_credential_note": "offline ActivateCredential cannot prove EK-AK co-residency without an interactive verifier challenge or Privacy CA AIK cert",
    });

    let user_spki_der = build_spki_from_user_key(&user_key)?;
    report.finalize_with_policy(cfg, Some(&user_spki_der), None, None)?;
    Ok(report)
}

/// Verify the AK signature over the TPMS_ATTEST bytes.
///
/// The TPM marshals the signature as TPMT_SIGNATURE: UINT16 sigAlg || TPMS_SIGNATURE_<scheme>.
/// For RSA: TPMT_SIGNATURE = sigAlg || hashAlg || TPM2B_PUBLIC_KEY_RSA.
/// For ECDSA: sigAlg || hashAlg || TPM2B_ECC_PARAMETER signatureR || TPM2B_ECC_PARAMETER signatureS.
pub fn verify_ak_signature(
    ak_public: &public::TpmtPublic,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let (raw_sig, alg_oid_str) = canonicalize_ak_signature(ak_public, sig)?;
    let spki = build_spki_from_user_key_owned(ak_public)?;
    let alg_oid = alg_oid_str
        .parse::<const_oid::ObjectIdentifier>()
        .map_err(|e| Error::Parse(format!("AK alg OID `{alg_oid_str}`: {e}")))?;
    crate::chain::verify_signature(signed, &raw_sig, &spki, alg_oid, None)
}

/// Canonicalise the AK signature bytes returned by `tpm2_certify`:
///   * unwrap a TPMT_SIGNATURE wrapper if present;
///   * convert ECDSA `r||s` raw to DER;
///   * derive the X.509 signature-algorithm OID from `(alg_type, hash_alg)`.
///
/// Used by both [`verify_ak_signature`] (legacy) and [`synthesize_recipe`]
/// (slice 7) so the v1 and v2 paths agree on what bytes go into
/// `chain::verify_signature`.
pub fn canonicalize_ak_signature(
    ak_public: &public::TpmtPublic,
    sig: &[u8],
) -> Result<(Vec<u8>, String), Error> {
    use byteorder::{BigEndian, ReadBytesExt};
    use std::io::{Cursor, Read};

    let mut c = Cursor::new(sig);
    // If this looks like a TPMT_SIGNATURE, parse it; otherwise treat sig as a raw signature.
    let raw_sig: Vec<u8>;
    let hash_alg: u16;
    if sig.len() >= 4 {
        let alg = c.read_u16::<BigEndian>().unwrap();
        if matches!(
            alg,
            public::TPM_ALG_RSA | 0x0014 /* RSASSA */ | 0x0016 /* RSAPSS */ | 0x0018 /* ECDSA */
        ) {
            hash_alg = c
                .read_u16::<BigEndian>()
                .map_err(|e| Error::Parse(format!("TPMT_SIGNATURE.hashAlg: {e}")))?;
            // Body depends on alg; we treat the rest as concatenated TPM2B_* bytes.
            let mut rest = Vec::new();
            c.read_to_end(&mut rest)
                .map_err(|e| Error::Parse(e.to_string()))?;
            raw_sig = decode_tpmt_signature_body(alg, &rest)?;
        } else {
            // Treat as raw bytes; assume SHA-256.
            raw_sig = sig.to_vec();
            hash_alg = public::TPM_ALG_SHA256;
        }
    } else {
        raw_sig = sig.to_vec();
        hash_alg = public::TPM_ALG_SHA256;
    }

    let alg_oid_str: &str = match (ak_public.alg_type, hash_alg) {
        (public::TPM_ALG_RSA, public::TPM_ALG_SHA256) => "1.2.840.113549.1.1.11",
        (public::TPM_ALG_RSA, public::TPM_ALG_SHA384) => "1.2.840.113549.1.1.12",
        (public::TPM_ALG_ECC, public::TPM_ALG_SHA256) => "1.2.840.10045.4.3.2",
        (public::TPM_ALG_ECC, public::TPM_ALG_SHA384) => "1.2.840.10045.4.3.3",
        (t, h) => {
            return Err(Error::Signature(format!(
                "unsupported AK alg combination type=0x{t:04x} hash=0x{h:04x}"
            )))
        }
    };
    // For ECDSA, convert (r||s) raw to DER if needed.
    let sig_for_verify = if ak_public.alg_type == public::TPM_ALG_ECC {
        ecdsa_raw_to_der(&raw_sig)?
    } else {
        raw_sig
    };

    Ok((sig_for_verify, alg_oid_str.to_string()))
}

fn decode_tpmt_signature_body(_alg: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    // Most schemes (RSASSA, RSAPSS) carry a single TPM2B_PUBLIC_KEY_RSA.
    // ECDSA carries two TPM2B_ECC_PARAMETER values; concat r||s for downstream conversion.
    if body.len() < 2 {
        return Err(Error::Parse("TPMT_SIGNATURE body too short".into()));
    }
    let l1 = u16::from_be_bytes([body[0], body[1]]) as usize;
    if 2 + l1 > body.len() {
        return Err(Error::Parse("TPMT_SIGNATURE first param overruns".into()));
    }
    let first = &body[2..2 + l1];
    let after = 2 + l1;
    if after >= body.len() {
        return Ok(first.to_vec());
    }
    if after + 2 > body.len() {
        return Ok(first.to_vec());
    }
    let l2 = u16::from_be_bytes([body[after], body[after + 1]]) as usize;
    if after + 2 + l2 > body.len() {
        return Ok(first.to_vec());
    }
    let second = &body[after + 2..after + 2 + l2];
    let mut out = Vec::with_capacity(first.len() + second.len());
    out.extend_from_slice(first);
    out.extend_from_slice(second);
    Ok(out)
}

fn ecdsa_raw_to_der(rs: &[u8]) -> Result<Vec<u8>, Error> {
    // Expect exactly 2*N bytes; split into r and s.
    if rs.is_empty() || rs.len() % 2 != 0 {
        return Err(Error::Parse(format!(
            "ECDSA raw r||s has odd length {}",
            rs.len()
        )));
    }
    let n = rs.len() / 2;
    let r = trim_lead_zeros(&rs[..n]);
    let s = trim_lead_zeros(&rs[n..]);
    Ok(der_seq2_int(r, s))
}

fn trim_lead_zeros(v: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i < v.len() && v[i] == 0 {
        i += 1;
    }
    let mut out = v[i..].to_vec();
    if out.is_empty() {
        out.push(0);
    }
    if out[0] & 0x80 != 0 {
        out.insert(0, 0);
    }
    out
}

fn der_seq2_int(r: Vec<u8>, s: Vec<u8>) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0x02);
    body.push(r.len() as u8);
    body.extend_from_slice(&r);
    body.push(0x02);
    body.push(s.len() as u8);
    body.extend_from_slice(&s);
    let mut out = Vec::new();
    out.push(0x30);
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        out.push(0x81);
        out.push(body.len() as u8);
    }
    out.extend_from_slice(&body);
    out
}

/// Build an SPKI from a TPMT_PUBLIC for use in chain::verify_signature.
pub fn build_spki_from_user_key(p: &public::TpmtPublic) -> Result<Vec<u8>, Error> {
    use der::Encode;
    let owned = build_spki_from_user_key_owned(p)?;
    owned
        .to_der()
        .map_err(|e| Error::Parse(format!("SPKI DER: {e}")))
}

fn build_spki_from_user_key_owned(
    p: &public::TpmtPublic,
) -> Result<spki::SubjectPublicKeyInfoOwned, Error> {
    use der::asn1::{BitString, Null};
    use der::Encode;
    use spki::AlgorithmIdentifierOwned;

    match p.alg_type {
        public::TPM_ALG_RSA => {
            // unique = modulus bytes; exponent is in `parameters` (last 4 bytes).
            if p.parameters.len() < 4 {
                return Err(Error::Parse("RSA parameters too short".into()));
            }
            let exp_bytes = &p.parameters[p.parameters.len() - 4..];
            let mut exp =
                u32::from_be_bytes([exp_bytes[0], exp_bytes[1], exp_bytes[2], exp_bytes[3]]);
            if exp == 0 {
                exp = 65537;
            }
            // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            let n = mk_int_be(&p.unique);
            let e = mk_int_be(&exp.to_be_bytes());
            let mut body = Vec::new();
            body.extend_from_slice(&n);
            body.extend_from_slice(&e);
            let mut rsapub = vec![0x30];
            push_len(&mut rsapub, body.len());
            rsapub.extend_from_slice(&body);

            let alg = AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
                parameters: Some(der::Any::from_der(&Null.to_der().unwrap()).unwrap()),
            };
            Ok(spki::SubjectPublicKeyInfoOwned {
                algorithm: alg,
                subject_public_key: BitString::from_bytes(&rsapub)
                    .map_err(|e| Error::Parse(e.to_string()))?,
            })
        }
        public::TPM_ALG_ECC => {
            // unique = TPMS_ECC_POINT { TPM2B x, TPM2B y }
            if p.unique.len() < 4 {
                return Err(Error::Parse("ECC unique too short".into()));
            }
            let xl = u16::from_be_bytes([p.unique[0], p.unique[1]]) as usize;
            if 2 + xl + 2 > p.unique.len() {
                return Err(Error::Parse("ECC point bad x".into()));
            }
            let x = &p.unique[2..2 + xl];
            let yl_off = 2 + xl;
            let yl = u16::from_be_bytes([p.unique[yl_off], p.unique[yl_off + 1]]) as usize;
            if yl_off + 2 + yl > p.unique.len() {
                return Err(Error::Parse("ECC point bad y".into()));
            }
            let y = &p.unique[yl_off + 2..yl_off + 2 + yl];
            let mut sec1 = Vec::with_capacity(1 + xl + yl);
            sec1.push(0x04);
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);

            // Determine curve from parameters: curveID is the UINT16 immediately after
            // the symmetric + scheme blocks. We support P-256 (0x0003) and P-384 (0x0004).
            let curve_oid = detect_ecc_curve(&p.parameters)?;
            let alg = AlgorithmIdentifierOwned {
                oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
                parameters: Some(
                    der::Any::from_der(&curve_oid.to_der().unwrap())
                        .map_err(|e| Error::Parse(e.to_string()))?,
                ),
            };
            Ok(spki::SubjectPublicKeyInfoOwned {
                algorithm: alg,
                subject_public_key: BitString::from_bytes(&sec1)
                    .map_err(|e| Error::Parse(e.to_string()))?,
            })
        }
        other => Err(Error::Parse(format!(
            "build_spki: unsupported type 0x{other:04x}"
        ))),
    }
}

fn detect_ecc_curve(parameters: &[u8]) -> Result<const_oid::ObjectIdentifier, Error> {
    // Walk: sym (2 or 6 bytes), scheme (2 or 4 bytes), curveID (2 bytes).
    if parameters.len() < 2 {
        return Err(Error::Parse("ECC parameters too short".into()));
    }
    let mut i = 0;
    let sym_alg = u16::from_be_bytes([parameters[i], parameters[i + 1]]);
    i += 2;
    if sym_alg != public::TPM_ALG_NULL {
        i += 4;
    }
    if i + 2 > parameters.len() {
        return Err(Error::Parse("ECC parameters truncated at scheme".into()));
    }
    let scheme = u16::from_be_bytes([parameters[i], parameters[i + 1]]);
    i += 2;
    if scheme != public::TPM_ALG_NULL {
        i += 2;
    }
    if i + 2 > parameters.len() {
        return Err(Error::Parse("ECC parameters truncated at curve".into()));
    }
    let curve = u16::from_be_bytes([parameters[i], parameters[i + 1]]);
    match curve {
        0x0003 => Ok(const_oid::ObjectIdentifier::new_unwrap(
            "1.2.840.10045.3.1.7",
        )), // P-256
        0x0004 => Ok(const_oid::ObjectIdentifier::new_unwrap("1.3.132.0.34")), // P-384
        other => Err(Error::Parse(format!("unsupported curve 0x{other:04x}"))),
    }
}

fn mk_int_be(be: &[u8]) -> Vec<u8> {
    let mut v = be.to_vec();
    while v.len() > 1 && v[0] == 0 {
        v.remove(0);
    }
    if v.is_empty() {
        v.push(0);
    }
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    let mut out = vec![0x02];
    push_len(&mut out, v.len());
    out.extend_from_slice(&v);
    out
}

fn push_len(out: &mut Vec<u8>, l: usize) {
    if l < 0x80 {
        out.push(l as u8);
    } else if l < 0x100 {
        out.push(0x81);
        out.push(l as u8);
    } else {
        out.push(0x82);
        out.push((l >> 8) as u8);
        out.push((l & 0xFF) as u8);
    }
}

/// Family-level entrypoint for the autodetected `verify` path. TPM2 inputs are too varied
/// to autodetect from a single file, so we currently return an unimplemented marker.
pub fn verify(_input: &[u8], _cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    Err(Error::Unimplemented(
        "tpm2::verify autodetect: use the `tpm2` subcommand explicitly with --ek/--ak-public/...",
    ))
}
