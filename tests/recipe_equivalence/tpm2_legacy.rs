//! Test-only legacy v1 verifier for TPM2.
//!
//! Mirrors the pre-slice-7 `src/tpm2/mod.rs::verify_bundle`: hand-rolled
//! EK-chain build, MakeCredential `replay()` for strict mode, AK signature
//! verification over the TPMS_ATTEST, attested.name -> user-key binding,
//! and TPMA_OBJECT bit checks.
//!
//! Lives here purely so the M1 equivalence harness in
//! `tests/recipe_equivalence.rs` can compare the v1 path to the slice-7
//! v2 interpreter on the same bundle. The shipping production path is the
//! v2 one in `src/tpm2/mod.rs`.

#![allow(dead_code)]

use der::Decode;
use key_attestation_verifier::bundle::{AttestationBundle, Payload};
use key_attestation_verifier::tpm2::{
    activate, attest, build_spki_from_user_key, ek, public, verify_ak_signature,
};
use key_attestation_verifier::{AttestationReport, Error, Family, VerifierConfig};
use x509_cert::Certificate;

pub fn legacy_verify_tpm2(
    bundle: &AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    let t = match &bundle.payload {
        Payload::Tpm2(t) | Payload::Fafnir(t) => t,
        other => {
            return Err(Error::Parse(format!(
                "legacy_verify_tpm2: wrong payload variant: {other:?}"
            )))
        }
    };

    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let ek_cert =
        Certificate::from_der(&t.ek_cert).map_err(|e| Error::Parse(format!("EK cert DER: {e}")))?;
    let ek_chain = ek::verify_chain(&ek_cert, &[], &cfg.roots, at)?;
    let ek_info = ek::parse_ek_info(&ek_cert);

    let ak_public = public::parse_tpm2b_public(&t.ak_public)?;
    let ak_name = public::name(&ak_public)?;

    let blob = activate::parse_make_credential_blob(&t.makecred)?;
    if t.strict_binding {
        activate::replay(
            &ek_cert.tbs_certificate.subject_public_key_info,
            &ak_name,
            &t.makecred,
            &t.secret,
        )?;
        if blob.integrity_hmac.is_empty() {
            return Err(Error::TpmActivateCredential(
                "integrityHMAC empty in MakeCredential blob".into(),
            ));
        }
    } else if !cfg.policy.allow_imported {
        return Err(Error::PolicyViolation {
            reason: "TPM2 AK->EK binding skipped without --strict-tpm-binding; refusing to weaken trust claim".into(),
        });
    }

    let attestation = attest::parse(&t.certify)?;
    if attestation.magic != attest::TPM_GENERATED_VALUE {
        return Err(Error::Parse("TPMS_ATTEST.magic mismatch".into()));
    }
    if attestation.st_type != attest::TPM_ST_ATTEST_CERTIFY {
        return Err(Error::Parse(format!(
            "TPMS_ATTEST.type 0x{:04x} not ATTEST_CERTIFY",
            attestation.st_type
        )));
    }
    verify_ak_signature(&ak_public, &t.certify, &t.signature)?;

    let user_key = public::parse_tpm2b_public(&t.user_key)?;
    let user_name = public::name(&user_key)?;
    if attestation.attested_name != user_name {
        return Err(Error::TpmBindingMismatch);
    }

    let mut policy_ok = true;
    if let Some(req) = &cfg.require_pubkey_matches {
        let candidate_spki = build_spki_from_user_key(&user_key)?;
        if !req.matches(&candidate_spki, None) {
            policy_ok = false;
        }
    }

    let uv_asserted = !user_key.auth_policy.iter().all(|b| *b == 0);
    let mut report = AttestationReport::new(Family::Tpm2);
    report.trusted = true;
    report.verdicts.presence.asserted = false;
    report.verdicts.presence.source = "tpm-no-presence-sensor".into();
    report.verdicts.user_verification.asserted = uv_asserted;
    report.verdicts.user_verification.source =
        "tpm-authPolicy-nonzero (userWithAuth alone is password, not UV)".into();
    report.policy_ok = policy_ok;
    report.enforce_presence_uv(&cfg.policy)?;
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
        "strict_tpm_binding": t.strict_binding,
    });
    Ok(report)
}
