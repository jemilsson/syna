//! Test-only legacy v1 verifier for YubiKey PIV.
//!
//! This module mirrors what `src/yubikey_piv.rs` did before slice 4 of the
//! op-recipe v2 migration: a hand-rolled chain build + manual extension
//! extraction, with no dependency on the recipe interpreter. It exists
//! solely so the M1 equivalence harness in `tests/recipe_equivalence.rs`
//! can compare the v1 and v2 code paths against the same input bundle on
//! every CI run.
//!
//! The shipping production verifier IS the v2 path; this file is intentionally
//! cordoned off here so the live src/ tree carries no dead legacy code.

#![allow(dead_code)]

use der::{Decode, DecodePem};
use key_attestation_verifier::bundle::{AttestationBundle, Payload};
use key_attestation_verifier::yubikey_piv::extract_policy;
use key_attestation_verifier::{chain, AttestationReport, Error, Family, VerifierConfig};
use x509_cert::Certificate;

fn parse_cert(b: &[u8]) -> Result<Certificate, Error> {
    if b.starts_with(b"-----BEGIN") {
        Certificate::from_pem(b).map_err(|e| Error::Parse(format!("PEM cert: {e}")))
    } else {
        Certificate::from_der(b).map_err(|e| Error::Parse(format!("DER cert: {e}")))
    }
}

/// Pre-slice-4 verify path: chain::build_and_verify + manual policy + presence/UV.
pub fn legacy_verify_yubikey_piv(
    bundle: &AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let (leaf_bytes, inter_bytes) = match &bundle.payload {
        Payload::YubikeyPiv {
            leaf,
            intermediates,
        } => (leaf.as_slice(), intermediates),
        other => {
            return Err(Error::Parse(format!(
                "legacy_verify_yubikey_piv: wrong payload variant: {other:?}"
            )))
        }
    };
    let leaf = parse_cert(leaf_bytes)?;
    let mut extras = Vec::with_capacity(inter_bytes.len());
    for b in inter_bytes {
        extras.push(parse_cert(b)?);
    }

    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let mut report = AttestationReport::new(Family::YubikeyPiv);

    let chain_certs = chain::build_and_verify(&leaf, &extras, &cfg.roots, at)?;
    report.trusted = true;

    let policy = extract_policy(&leaf);
    report.verdicts.presence.asserted = matches!(policy.touch_policy, Some(2) | Some(3));
    report.verdicts.presence.source = format!(
        "yubico-touch-policy={}",
        policy
            .touch_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );
    report.verdicts.user_verification.asserted = matches!(policy.pin_policy, Some(2) | Some(3));
    report.verdicts.user_verification.source = format!(
        "yubico-pin-policy={}",
        policy
            .pin_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );

    let mut errors = Vec::new();
    if let Some((rmaj, rmin, rpat)) = cfg.policy.min_firmware {
        match policy.firmware {
            Some((a, b, c)) => {
                let got = (a as u32) * 10000 + (b as u32) * 100 + (c as u32);
                let want = (rmaj as u32) * 10000 + (rmin as u32) * 100 + (rpat as u32);
                if got < want {
                    errors.push(format!(
                        "min_firmware: have {a}.{b}.{c}, require {rmaj}.{rmin}.{rpat}"
                    ));
                }
            }
            None => errors.push("min_firmware: cert has no firmware OID".into()),
        }
    }
    if cfg.policy.require_fips && !policy.fips {
        errors.push("require_fips: cert lacks FIPS OID".into());
    }
    if !errors.is_empty() {
        return Err(Error::PolicyViolation {
            reason: errors.join("; "),
        });
    }
    report.enforce_presence_uv(&cfg.policy)?;
    report.policy_ok = true;
    report.details = serde_json::json!({
        "policy": policy,
        "chain_len": chain_certs.len(),
        "subject": leaf.tbs_certificate.subject.to_string(),
        "issuer": leaf.tbs_certificate.issuer.to_string(),
    });
    Ok(report)
}
