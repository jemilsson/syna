//! TPM2 attestation verification orchestrator.

use crate::{chain, AttestationReport, Error, Family, VerifierConfig};
use der::{Decode, DecodePem};
use std::path::PathBuf;
use time::OffsetDateTime;
use x509_cert::Certificate;

pub mod activate;
pub mod attest;
pub mod ek;
pub mod public;
pub mod ssh_tpm;

/// Bundle of verifier inputs for the `tpm2` subcommand.
#[derive(Debug, Clone)]
pub struct Tpm2Bundle {
    pub ek_cert_der: Vec<u8>,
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
    pub fn from_paths(
        ek: &PathBuf,
        ak_public: &PathBuf,
        makecred: &PathBuf,
        secret: &PathBuf,
        certify: &PathBuf,
        signature: &PathBuf,
        user_key: &PathBuf,
    ) -> Result<Self, Error> {
        Ok(Self {
            ek_cert_der: read_cert_der(ek)?,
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

pub fn verify_bundle(
    bundle: &Tpm2Bundle,
    cfg: &VerifierConfig,
    opts: &Tpm2Options,
) -> Result<AttestationReport, Error> {
    let at = cfg.at.unwrap_or_else(OffsetDateTime::now_utc);

    // 1. EK chain.
    let ek_cert = Certificate::from_der(&bundle.ek_cert_der)
        .map_err(|e| Error::Parse(format!("EK cert DER: {e}")))?;
    let ek_chain = ek::verify_chain(&ek_cert, &[], &cfg.roots, at)?;
    let ek_info = ek::parse_ek_info(&ek_cert);

    // 2. Parse AK public + compute Name(AK).
    let ak_public = public::parse_tpm2b_public(&bundle.ak_public_tpm2b)?;
    let ak_name = public::name(&ak_public)?;

    // 3. ActivateCredential replay.
    let blob = activate::parse_make_credential_blob(&bundle.make_credential_blob)?;
    if opts.strict_tpm_binding {
        // Strict mode requires the seed; in v1 we accept that the orchestrator does not have
        // the EK private key. We therefore enforce the integrityHMAC + equality check via the
        // umbrella replay() and surface a clear error if the caller did not supply enough info.
        activate::replay(
            &ek_cert.tbs_certificate.subject_public_key_info,
            &ak_name,
            &bundle.make_credential_blob,
            &bundle.recovered_secret,
        )?;
        // We cannot re-derive without the seed, so additionally we sanity-check the blob shape.
        if blob.integrity_hmac.is_empty() {
            return Err(Error::TpmActivateCredential(
                "integrityHMAC empty in MakeCredential blob".into(),
            ));
        }
    } else {
        // Non-strict: log a loud warning and require structural validity only.
        tracing::warn!(
            "tpm2: --strict-tpm-binding not set; AK->EK binding NOT cryptographically verified"
        );
        if cfg.policy.allow_imported {
            // Honor explicit policy.
        } else {
            // Default policy refuses to silently weaken the trust claim.
            return Err(Error::PolicyViolation {
                reason: "TPM2 AK->EK binding skipped without --strict-tpm-binding; refusing to weaken trust claim".into(),
            });
        }
    }

    // 4. Verify AK signature over TPMS_ATTEST.
    let attestation = attest::parse(&bundle.certify)?;
    if attestation.magic != attest::TPM_GENERATED_VALUE {
        return Err(Error::Parse("TPMS_ATTEST.magic mismatch".into()));
    }
    if attestation.st_type != attest::TPM_ST_ATTEST_CERTIFY {
        return Err(Error::Parse(format!(
            "TPMS_ATTEST.type 0x{:04x} not ATTEST_CERTIFY",
            attestation.st_type
        )));
    }
    verify_ak_signature(&ak_public, &bundle.certify, &bundle.signature)?;

    // 5. Bind attested.name to user-key Name.
    let user_key = public::parse_tpm2b_public(&bundle.user_key_tpm2b)?;
    let user_name = public::name(&user_key)?;
    if attestation.attested_name != user_name {
        return Err(Error::TpmBindingMismatch);
    }

    // 6. Optional objectAttribute checks on the *user* key.
    if opts.require_fixed_tpm && (user_key.object_attributes & public::TPMA_OBJECT_FIXED_TPM == 0) {
        return Err(Error::PolicyViolation {
            reason: "user key fixedTPM attribute not set".into(),
        });
    }
    if opts.require_fixed_parent
        && (user_key.object_attributes & public::TPMA_OBJECT_FIXED_PARENT == 0)
    {
        return Err(Error::PolicyViolation {
            reason: "user key fixedParent attribute not set".into(),
        });
    }

    // 7. Optional --require-pubkey-matches.
    let mut policy_ok = true;
    if let Some(req) = &cfg.require_pubkey_matches {
        let candidate_spki = build_spki_from_user_key(&user_key)?;
        if !req.matches(&candidate_spki, None) {
            policy_ok = false;
        }
    }

    // Cross-cutting verdicts. TPMs have no touch sensor.
    // UV is asserted iff a non-empty authPolicy is bound (per advisor: userWithAuth
    // alone is plain password auth, which is NOT user verification in attestation terms).
    let uv_asserted = !user_key.auth_policy.iter().all(|b| *b == 0);
    let mut report = AttestationReport::new(Family::Tpm2);
    report.trusted = true;
    report.verdicts.presence.asserted = false;
    report.verdicts.presence.source = "tpm-no-presence-sensor".into();
    report.verdicts.user_verification.asserted = uv_asserted;
    report.verdicts.user_verification.source =
        "tpm-authPolicy-nonzero (userWithAuth alone is password, not UV)".into();
    report.enforce_presence_uv(&cfg.policy)?;
    report.policy_ok = policy_ok;
    report.details = serde_json::json!({
        "ek_chain_len": ek_chain.len(),
        "ek_info": {
            "manufacturer": ek_info.manufacturer,
            "model": ek_info.model,
            "version": ek_info.version,
        },
        "ak_name_hex": hex::encode(&ak_name),
        "user_key_name_hex": hex::encode(&user_name),
        "user_key_object_attributes": format!("0x{:08x}", user_key.object_attributes),
        "strict_tpm_binding": opts.strict_tpm_binding,
    });
    Ok(report)
}

/// Verify the AK signature over the TPMS_ATTEST bytes.
///
/// The TPM marshals the signature as TPMT_SIGNATURE: UINT16 sigAlg || TPMS_SIGNATURE_<scheme>.
/// For RSA: TPMT_SIGNATURE = sigAlg || hashAlg || TPM2B_PUBLIC_KEY_RSA.
/// For ECDSA: sigAlg || hashAlg || TPM2B_ECC_PARAMETER signatureR || TPM2B_ECC_PARAMETER signatureS.
fn verify_ak_signature(
    ak_public: &public::TpmtPublic,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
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

    let spki = build_spki_from_user_key_owned(ak_public)?;
    let alg_oid = match (ak_public.alg_type, hash_alg) {
        (public::TPM_ALG_RSA, public::TPM_ALG_SHA256) => {
            const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11")
        }
        (public::TPM_ALG_RSA, public::TPM_ALG_SHA384) => {
            const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12")
        }
        (public::TPM_ALG_ECC, public::TPM_ALG_SHA256) => {
            const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2")
        }
        (public::TPM_ALG_ECC, public::TPM_ALG_SHA384) => {
            const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3")
        }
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

    chain::verify_signature(signed, &sig_for_verify, &spki, alg_oid, None)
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
fn build_spki_from_user_key(p: &public::TpmtPublic) -> Result<Vec<u8>, Error> {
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
