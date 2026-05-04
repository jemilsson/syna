//! Test-only legacy v1 verifier for the FIDO families.
//!
//! Mirrors what `src/fido.rs::verify` did before slice 6 of the op-recipe
//! v2 migration: hand-rolled chain build + signature replay + AAGUID +
//! UP-flag check, no recipe interpreter dependency. Lives here so the M1
//! equivalence harness in `tests/recipe_equivalence.rs` can compare the v1
//! and v2 paths against the same input on every CI run.
//!
//! The shipping production verifier IS the v2 path; this file is
//! intentionally cordoned off here so the live src/ tree carries no dead
//! legacy code.

#![allow(dead_code)]

use ciborium::value::Value as CborValue;
use der::{Decode, Encode};
use key_attestation_verifier::bundle::{AttestationBundle, Payload};
use key_attestation_verifier::oids;
use key_attestation_verifier::{chain, ssh, AttestationReport, Error, Family, VerifierConfig};
use sha2::Digest;
use x509_cert::Certificate;

const AT_FLAG: u8 = 0x40;

#[derive(Debug, Clone)]
struct AuthData {
    rp_id_hash: [u8; 32],
    flags: u8,
    aaguid: [u8; 16],
}

fn parse_auth_data(buf: &[u8]) -> Result<AuthData, Error> {
    if buf.len() < 37 {
        return Err(Error::Parse(format!(
            "authData too short: {} < 37",
            buf.len()
        )));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&buf[..32]);
    let flags = buf[32];
    if flags & AT_FLAG == 0 {
        return Err(Error::Parse("authData AT flag not set".into()));
    }
    if buf.len() < 37 + 18 {
        return Err(Error::Parse("authData too short for AT header".into()));
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&buf[37..53]);
    Ok(AuthData {
        rp_id_hash,
        flags,
        aaguid,
    })
}

#[derive(Debug, Clone)]
struct Parsed {
    leaf_cert_der: Vec<u8>,
    enrollment_sig: Vec<u8>,
    authenticator_data: Vec<u8>,
    sig_alg: Option<i64>,
}

fn parse_attestation_object(bytes: &[u8]) -> Result<Parsed, Error> {
    let val: CborValue =
        ciborium::de::from_reader(bytes).map_err(|e| Error::Parse(format!("attObj CBOR: {e}")))?;
    let map = val
        .as_map()
        .ok_or_else(|| Error::Parse("attObj not a map".into()))?;
    let mut fmt: Option<String> = None;
    let mut auth_data: Option<Vec<u8>> = None;
    let mut att_stmt: Option<&CborValue> = None;
    for (k, v) in map {
        match k.as_text() {
            Some("fmt") => fmt = v.as_text().map(|s| s.to_string()),
            Some("authData") => auth_data = v.as_bytes().cloned(),
            Some("attStmt") => att_stmt = Some(v),
            _ => {}
        }
    }
    let fmt = fmt.ok_or_else(|| Error::Parse("attObj missing fmt".into()))?;
    if fmt != "packed" {
        return Err(Error::Parse(format!("fmt {fmt} unsupported")));
    }
    let auth_data = auth_data.ok_or_else(|| Error::Parse("attObj missing authData".into()))?;
    let att_stmt = att_stmt.ok_or_else(|| Error::Parse("attObj missing attStmt".into()))?;
    let stmt_map = att_stmt
        .as_map()
        .ok_or_else(|| Error::Parse("attStmt not a map".into()))?;
    let mut sig: Option<Vec<u8>> = None;
    let mut alg: Option<i64> = None;
    let mut x5c: Option<Vec<Vec<u8>>> = None;
    for (k, v) in stmt_map {
        match k.as_text() {
            Some("alg") => alg = v.as_integer().and_then(|i| i64::try_from(i).ok()),
            Some("sig") => sig = v.as_bytes().cloned(),
            Some("x5c") => {
                if let Some(arr) = v.as_array() {
                    let mut certs = Vec::new();
                    for c in arr {
                        if let Some(b) = c.as_bytes() {
                            certs.push(b.clone());
                        }
                    }
                    x5c = Some(certs);
                }
            }
            _ => {}
        }
    }
    let sig = sig.ok_or_else(|| Error::Parse("attStmt missing sig".into()))?;
    let x5c = x5c.ok_or_else(|| Error::Parse("attStmt missing x5c".into()))?;
    let leaf = x5c
        .into_iter()
        .next()
        .ok_or_else(|| Error::Parse("x5c empty".into()))?;
    Ok(Parsed {
        leaf_cert_der: leaf,
        enrollment_sig: sig,
        authenticator_data: auth_data,
        sig_alg: alg,
    })
}

fn parse_input(bytes: &[u8]) -> Result<Parsed, Error> {
    if ssh::looks_like_sk_attest(bytes) {
        let env = ssh::parse_sk_attestation(bytes)?;
        Ok(Parsed {
            leaf_cert_der: env.attestation_cert_der,
            enrollment_sig: env.enrollment_sig,
            authenticator_data: env.authenticator_data,
            sig_alg: None,
        })
    } else {
        parse_attestation_object(bytes)
    }
}

fn cert_aaguid(cert: &Certificate) -> Result<Option<[u8; 16]>, Error> {
    let ext = match cert
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == oids::FIDO_AAGUID))
    {
        Some(e) => e,
        None => return Ok(None),
    };
    let raw = ext.extn_value.as_bytes();
    let inner = der::asn1::OctetString::from_der(raw)
        .map_err(|e| Error::Parse(format!("AAGUID OCTET: {e}")))?;
    let bytes = inner.as_bytes();
    if bytes.len() != 16 {
        return Err(Error::Parse("AAGUID len != 16".into()));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    Ok(Some(out))
}

fn sig_alg_oid(
    parsed_alg: Option<i64>,
    leaf: &Certificate,
) -> Result<const_oid::ObjectIdentifier, Error> {
    if let Some(alg) = parsed_alg {
        Ok(match alg {
            -7 => const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            -8 => const_oid::ObjectIdentifier::new_unwrap("1.3.101.112"),
            -257 => const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
            other => return Err(Error::Parse(format!("no X.509 OID for alg {other}"))),
        })
    } else {
        Ok(leaf.signature_algorithm.oid)
    }
}

fn legacy_verify_inner(
    family: Family,
    input: &[u8],
    challenge: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let parsed = parse_input(input)?;
    let leaf = Certificate::from_der(&parsed.leaf_cert_der)
        .map_err(|e| Error::Parse(format!("leaf DER: {e}")))?;
    let cdh = sha2::Sha256::digest(challenge);
    let mut signed = Vec::with_capacity(parsed.authenticator_data.len() + 32);
    signed.extend_from_slice(&parsed.authenticator_data);
    signed.extend_from_slice(&cdh);

    let sig_oid = sig_alg_oid(parsed.sig_alg, &leaf)?;
    chain::verify_signature(
        &signed,
        &parsed.enrollment_sig,
        &leaf.tbs_certificate.subject_public_key_info,
        sig_oid,
        leaf.signature_algorithm.parameters.as_ref(),
    )?;

    let ad = parse_auth_data(&parsed.authenticator_data)?;
    let expected_rp = sha2::Sha256::digest(b"ssh:");
    if ad.rp_id_hash[..] != expected_rp[..] {
        return Err(Error::PolicyViolation {
            reason: "rpIdHash mismatch".into(),
        });
    }
    if let Some(cag) = cert_aaguid(&leaf)? {
        if cag != ad.aaguid {
            return Err(Error::Aaguid {
                expected: hex::encode(ad.aaguid),
                got: hex::encode(cag),
            });
        }
    }
    if ad.flags & 0x01 == 0 {
        return Err(Error::PolicyViolation {
            reason: "UP flag not set".into(),
        });
    }

    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    if cfg.roots.roots.is_empty() {
        return Err(Error::ChainBuild("no FIDO roots bundled".into()));
    }
    let _chain = chain::build_and_verify(&leaf, &[], &cfg.roots, at)?;

    let mut report = AttestationReport::new(family);
    report.trusted = true;
    let up = ad.flags & 0x01 != 0;
    let uv = ad.flags & 0x04 != 0;
    report.verdicts.presence.asserted = up;
    report.verdicts.presence.source = format!("fido-authdata-up flags=0x{:02x}", ad.flags);
    report.verdicts.user_verification.asserted = uv;
    report.verdicts.user_verification.source = format!("fido-authdata-uv flags=0x{:02x}", ad.flags);
    report.enforce_presence_uv(&cfg.policy)?;
    report.policy_ok = true;
    let _ = leaf.to_der();
    Ok(report)
}

pub fn legacy_verify_fido_sk(
    bundle: &AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let (att, ch) = match &bundle.payload {
        Payload::FidoSk {
            attestation_object,
            challenge,
        } => (attestation_object.as_slice(), challenge.as_slice()),
        other => {
            return Err(Error::Parse(format!(
                "legacy_verify_fido_sk: wrong payload variant: {other:?}"
            )))
        }
    };
    legacy_verify_inner(Family::FidoSk, att, ch, cfg)
}

pub fn legacy_verify_nitrokey(
    bundle: &AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let (att, ch) = match &bundle.payload {
        Payload::NitrokeyFido {
            attestation_object,
            challenge,
        } => (attestation_object.as_slice(), challenge.as_slice()),
        other => {
            return Err(Error::Parse(format!(
                "legacy_verify_nitrokey: wrong payload variant: {other:?}"
            )))
        }
    };
    legacy_verify_inner(Family::NitrokeyFido, att, ch, cfg)
}
