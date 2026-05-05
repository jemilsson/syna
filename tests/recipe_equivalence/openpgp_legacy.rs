//! Test-only legacy v1 verifier for OpenPGP.
//!
//! Mirrors what `src/openpgp.rs` did before slice 5 of the op-recipe v2
//! migration: a hand-rolled chain build + manual extension extraction, with
//! no dependency on the recipe interpreter. Exists solely so the M1
//! equivalence harness in `tests/recipe_equivalence.rs` can compare the v1
//! and v2 code paths against the same input bundle on every CI run.

#![allow(dead_code)]

use der::{Decode, DecodePem};
use key_attestation_verifier::bundle::{AttestationBundle, Payload};
use key_attestation_verifier::openpgp::{extract_policy, KeyOrigin};
use key_attestation_verifier::{chain, AttestationReport, Error, Family, VerifierConfig};
use x509_cert::Certificate;

fn parse_cert(b: &[u8]) -> Result<Certificate, Error> {
    if b.starts_with(b"-----BEGIN") {
        Certificate::from_pem(b).map_err(|e| Error::Parse(format!("PEM cert: {e}")))
    } else {
        Certificate::from_der(b).map_err(|e| Error::Parse(format!("DER cert: {e}")))
    }
}

/// Pre-slice-5 verify path: chain::build_and_verify + manual policy + presence/UV.
pub fn legacy_verify_openpgp(
    bundle: &AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let (leaf_bytes, inter_bytes) = match &bundle.payload {
        Payload::OpenPgp {
            leaf,
            intermediates,
            ..
        } => (leaf.as_slice(), intermediates),
        other => {
            return Err(Error::Parse(format!(
                "legacy_verify_openpgp: wrong payload variant: {other:?}"
            )))
        }
    };
    let leaf = parse_cert(leaf_bytes)?;
    let mut extras = Vec::with_capacity(inter_bytes.len());
    for b in inter_bytes {
        extras.push(parse_cert(b)?);
    }

    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let mut report = AttestationReport::new(Family::OpenPgp);

    let chain_certs = chain::build_and_verify(&leaf, &extras, &cfg.roots, at)?;
    report.trusted = true;

    let policy = extract_policy(&leaf);
    let mut errors = Vec::new();

    if !cfg.policy.allow_imported {
        if let Some(KeyOrigin::Imported) = policy.key_origin {
            return Err(Error::PolicyViolation {
                reason: "OpenPGP key origin = Imported; pass --allow-imported to bypass".into(),
            });
        }
    }
    if cfg.policy.require_generated_on_card
        && !matches!(policy.key_origin, Some(KeyOrigin::Generated))
    {
        errors.push("require_generated_on_card: key origin not Generated".into());
    }

    report.verdicts.presence.asserted = matches!(policy.touch_policy, Some(1) | Some(2));
    report.verdicts.presence.source = format!(
        "openpgp-touch-policy={}",
        policy
            .touch_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );
    report.verdicts.user_verification.asserted = matches!(policy.pin_policy, Some(1) | Some(2));
    report.verdicts.user_verification.source = format!(
        "openpgp-pin-policy={}",
        policy
            .pin_policy
            .map(|b| b.to_string())
            .unwrap_or_else(|| "missing".into())
    );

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
    });
    Ok(report)
}
