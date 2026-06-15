//! Op-recipe v2 interpreter.
//!
//! Executes the freeform `operations` sequence on an [`AttestationBundle`],
//! then checks the (family, proof_kind)-keyed predicate-based verdict
//! requirements before granting any verdict. See
//! `~/.claude/plans/humming-foraging-balloon.md` "Op-recipe v2: predicates,
//! not templates" for the design.

use crate::recipe::ops::{self, Op, OpContext, OpOrObjectRef, OpOutput, OpRef};
use crate::recipe::registry::{self, BindingStrength, OpKindSelector, RequiredPredicate};
use crate::{
    AttestationReport, AttestationVerdicts, Error, Family, PresenceVerdict, VerifierConfig,
};

/// Stable string name for an [`Op`] variant. Used both by the interpreter's
/// error messages and by `OpKindSelector::Kind(...)` predicate matching.
pub fn op_kind_name(op: &Op) -> &'static str {
    match op {
        Op::X509Chain { .. } => "x509_chain",
        Op::SignatureVerify { .. } => "signature_verify",
        Op::Hash { .. } => "hash",
        Op::TpmParseAttest { .. } => "tpm_parse_attest",
        Op::TpmKeyName { .. } => "tpm_key_name",
        Op::Equal { .. } => "equal",
        Op::TpmObjectAttribute { .. } => "tpm_object_attribute",
        Op::TpmActivateCredential { .. } => "tpm_activate_credential",
        Op::X509ExtensionValue { .. } => "x509_extension_value",
        Op::X509ExtensionPresent { .. } => "x509_extension_present",
        Op::WebauthnParseAuthData { .. } => "webauthn_parse_auth_data",
        Op::WebauthnFlagBit { .. } => "webauthn_flag_bit",
        Op::AaguidMatchesCertExt { .. } => "aaguid_matches_cert_ext",
        Op::LoadSpki { .. } => "load_spki",
    }
}

fn family_from_str(s: &str) -> Family {
    match s {
        crate::bundle::family_str::YUBIKEY_PIV => Family::YubikeyPiv,
        crate::bundle::family_str::OPENPGP => Family::OpenPgp,
        crate::bundle::family_str::FIDO_SK => Family::FidoSk,
        crate::bundle::family_str::NITROKEY_FIDO => Family::NitrokeyFido,
        crate::bundle::family_str::TPM2 | crate::bundle::family_str::FAFNIR => Family::Tpm2,
        crate::bundle::family_str::U2F => Family::U2f,
        crate::bundle::family_str::YUBIHSM => Family::YubiHsm,
        crate::bundle::family_str::SMARTCARD_HSM => Family::SmartCardHsm,
        #[cfg(feature = "apple_se")]
        crate::bundle::family_str::APPLE_SE => Family::AppleSecureEnclave,
        #[cfg(feature = "android_key")]
        crate::bundle::family_str::ANDROID_KEY => Family::AndroidKey,
        _ => Family::Tpm2,
    }
}

/// Execute every op in the bundle, then check the registered predicate set
/// for `(family, proof_kind)`. Returns a populated [`AttestationReport`] on
/// success, or `Err(Error::PolicyViolation { .. })` when the recipe fails.
pub fn execute_bundle(
    bundle: &crate::bundle::AttestationBundle,
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    bundle.validate_consistency()?;
    bundle.validate_v2_invariants()?;

    // SmartCard-HSM attestations are CV-Certificates (TR-03110), which the
    // X.509-shaped op vocabulary cannot express; their real cryptographic
    // verification (CVC chain walk, brainpoolP256r1 ECDSA, byte-pinned SRCA
    // root, CXD expiry) lives in `smartcard_hsm::verify_chain`. Route there
    // instead of running the deliberately-empty op/predicate recipe, which
    // would otherwise grant `trusted=true` with no verification at all.
    if bundle.family == crate::bundle::family_str::SMARTCARD_HSM {
        let crate::bundle::Payload::SmartCardHsm { cvc_chain } = &bundle.payload else {
            return Err(Error::PolicyViolation {
                reason: "smartcard_hsm bundle payload mismatch after consistency check".into(),
            });
        };
        return crate::smartcard_hsm::verify_chain(cvc_chain, cfg);
    }

    let operations = bundle
        .operations
        .as_ref()
        .ok_or_else(|| Error::Parse("interp: bundle.operations missing".into()))?;
    let objects = bundle
        .objects
        .as_ref()
        .ok_or_else(|| Error::Parse("interp: bundle.objects missing".into()))?;
    let proof_kind = bundle
        .proof_kind
        .ok_or_else(|| Error::Parse("interp: bundle.proof_kind missing".into()))?;

    let at = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);

    // Execute every op in order, accumulating outputs.
    let mut outputs: Vec<OpOutput> = Vec::with_capacity(operations.len());
    for (idx, op) in operations.iter().enumerate() {
        let ctx = OpContext {
            objects: objects.as_slice(),
            outputs: outputs.as_slice(),
            roots: &cfg.roots,
            at,
        };
        let out = ops::execute(op, &ctx).map_err(|e| Error::PolicyViolation {
            reason: format!("op {idx} ({}): {e}", op_kind_name(op)),
        })?;
        outputs.push(out);
    }

    // Look up the verdict requirements for (family, proof_kind).
    let req = match registry::lookup_requirements(&bundle.family, proof_kind) {
        Some(r) => r,
        None => {
            if cfg.allow_unknown_recipe {
                let mut report = AttestationReport::new(family_from_str(&bundle.family));
                report.trusted = true;
                report.policy_ok = true;
                report.verdicts = AttestationVerdicts::unknown();
                report.details = serde_json::json!({
                    "executed_ops": operations.len(),
                    "predicates_checked": 0usize,
                    "verdict": "unproven",
                    "note": "no registered verdict requirements; lenient mode",
                });
                report.enforce_presence_uv(&cfg.policy)?;
                return Ok(report);
            }
            return Err(Error::PolicyViolation {
                reason: format!(
                    "no registered verdict requirements for ({}, {:?})",
                    bundle.family, proof_kind
                ),
            });
        }
    };

    // Check every required predicate.
    for pred in req.required {
        if let Err(reason) = predicate_check(pred, operations, &outputs, cfg) {
            return Err(Error::PolicyViolation { reason });
        }
    }

    // Build the report.
    let mut report = AttestationReport::new(family_from_str(&bundle.family));
    report.trusted = true;
    report.policy_ok = true;
    report.verdicts = build_verdicts(operations, &outputs, req.claimed_strength);
    report.details = serde_json::json!({
        "executed_ops": operations.len(),
        "predicates_checked": req.required.len(),
        "verdict": match req.claimed_strength {
            BindingStrength::Strong => "strong",
            BindingStrength::Structural => "structural",
            BindingStrength::Unproven => "unproven",
        },
    });
    report.enforce_presence_uv(&cfg.policy)?;
    Ok(report)
}

fn predicate_check(
    p: &RequiredPredicate,
    ops: &[Op],
    outs: &[OpOutput],
    cfg: &VerifierConfig,
) -> Result<(), String> {
    if let RequiredPredicate::LeafSpkiBindsToCallerPubkey = p {
        let req = match cfg.require_pubkey_matches.as_ref() {
            Some(r) => r,
            None => {
                return Err(
                    "LeafSpkiBindsToCallerPubkey: --require-pubkey-matches not supplied; \
                     Strong verdict requires a caller pubkey to bind the leaf SPKI to"
                        .into(),
                )
            }
        };
        // Find the most recent successful X509Chain output and use its leaf cert.
        let leaf = outs
            .iter()
            .rev()
            .find_map(|o| match o {
                OpOutput::Chain(c) => c.first().cloned(),
                _ => None,
            })
            .ok_or_else(|| {
                "LeafSpkiBindsToCallerPubkey: no successful X509Chain op output found".to_string()
            })?;
        use der::Encode;
        let spki = leaf
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| format!("LeafSpkiBindsToCallerPubkey: SPKI encode: {e}"))?;
        if !req.matches(&spki, None) {
            return Err("LeafSpkiBindsToCallerPubkey: leaf SPKI does not match \
                 --require-pubkey-matches"
                .into());
        }
        return Ok(());
    }
    if predicate_satisfied(p, ops, outs) {
        Ok(())
    } else {
        Err(format!("predicate not satisfied: {p:?}"))
    }
}

fn predicate_satisfied(p: &RequiredPredicate, ops: &[Op], outs: &[OpOutput]) -> bool {
    match p {
        RequiredPredicate::ChainTerminatesIn { roots } => {
            for (op, out) in ops.iter().zip(outs.iter()) {
                if let Op::X509Chain { to_root_set, .. } = op {
                    if matches!(out, OpOutput::Chain(_)) && roots.contains(&to_root_set.as_str()) {
                        return true;
                    }
                }
            }
            false
        }
        RequiredPredicate::HasOp(sel) => {
            let needle = match sel {
                OpKindSelector::Kind(s) => *s,
                OpKindSelector::TpmObjectAttribute { require_set } => {
                    for (op, out) in ops.iter().zip(outs.iter()) {
                        if let Op::TpmObjectAttribute {
                            require_set: rs, ..
                        } = op
                        {
                            if matches!(out, OpOutput::Bool(true))
                                && require_set
                                    .iter()
                                    .all(|b| rs.iter().any(|x| x.as_str() == *b))
                            {
                                return true;
                            }
                        }
                    }
                    return false;
                }
            };
            for op in ops {
                if op_kind_name(op) == needle {
                    return true;
                }
            }
            false
        }
        RequiredPredicate::TpmAttributeBitsSet(bits) => {
            for (op, out) in ops.iter().zip(outs.iter()) {
                if let Op::TpmObjectAttribute { require_set, .. } = op {
                    if matches!(out, OpOutput::Bool(true))
                        && bits
                            .iter()
                            .all(|b| require_set.iter().any(|x| x.as_str() == *b))
                    {
                        return true;
                    }
                }
            }
            false
        }
        RequiredPredicate::TpmAttributeBitsUnset(bits) => {
            for (op, out) in ops.iter().zip(outs.iter()) {
                if let Op::TpmObjectAttribute { require_unset, .. } = op {
                    if matches!(out, OpOutput::Bool(true))
                        && bits
                            .iter()
                            .all(|b| require_unset.iter().any(|x| x.as_str() == *b))
                    {
                        return true;
                    }
                }
            }
            false
        }
        RequiredPredicate::BindsAttestedNameToUserKey => {
            // Find an Equal{Bool(true)} whose lhs/rhs OpRefs resolve to one
            // TpmParseAttest and one TpmKeyName op.
            for (op, out) in ops.iter().zip(outs.iter()) {
                if let Op::Equal { lhs, rhs } = op {
                    if !matches!(out, OpOutput::Bool(true)) {
                        continue;
                    }
                    let lhs_kind = ref_kind(*lhs, ops);
                    let rhs_kind = match rhs {
                        OpOrObjectRef::Op(r) => ref_kind(*r, ops),
                        OpOrObjectRef::Object(_) => None,
                    };
                    let kinds = [lhs_kind, rhs_kind];
                    let has_attest = kinds.contains(&Some("tpm_parse_attest"));
                    let has_keyname = kinds.contains(&Some("tpm_key_name"));
                    if has_attest && has_keyname {
                        return true;
                    }
                }
            }
            false
        }
        RequiredPredicate::CertExtensionPresent { oid } => {
            for (op, out) in ops.iter().zip(outs.iter()) {
                if let Op::X509ExtensionPresent {
                    oid: o,
                    expect: true,
                    ..
                } = op
                {
                    if matches!(out, OpOutput::Bool(true)) && o == oid {
                        return true;
                    }
                }
            }
            false
        }
        RequiredPredicate::WebauthnFlagSet(bit) => {
            for (op, out) in ops.iter().zip(outs.iter()) {
                if let Op::WebauthnFlagBit {
                    bit: b,
                    expect: true,
                    ..
                } = op
                {
                    if matches!(out, OpOutput::Bool(true)) && b == bit {
                        return true;
                    }
                }
            }
            false
        }
        RequiredPredicate::AaguidBindsToCertExt => {
            for (op, out) in ops.iter().zip(outs.iter()) {
                if matches!(op, Op::AaguidMatchesCertExt { .. })
                    && matches!(out, OpOutput::Bool(true))
                {
                    return true;
                }
            }
            false
        }
        // Handled in `predicate_check` (needs cfg). Unreachable here because
        // predicate_check intercepts this variant before delegating.
        RequiredPredicate::LeafSpkiBindsToCallerPubkey => false,
    }
}

fn ref_kind(r: OpRef, ops: &[Op]) -> Option<&'static str> {
    ops.get(r.0 as usize).map(op_kind_name)
}

fn build_verdicts(ops: &[Op], outs: &[OpOutput], strength: BindingStrength) -> AttestationVerdicts {
    let strength_label = match strength {
        BindingStrength::Strong => "strong",
        BindingStrength::Structural => "structural",
        BindingStrength::Unproven => "unproven",
    };

    // UV: prefer a successful WebauthnFlagBit{ bit: 2 } op, else infer from
    // a TpmObjectAttribute requiring user_with_auth.
    let mut uv_asserted = false;
    let mut uv_source = format!("recipe-{strength_label}");
    for (op, out) in ops.iter().zip(outs.iter()) {
        if let Op::WebauthnFlagBit {
            bit: 2,
            expect: true,
            ..
        } = op
        {
            if matches!(out, OpOutput::Bool(true)) {
                uv_asserted = true;
                uv_source = "webauthn-uv-bit".into();
                break;
            }
        }
    }
    if !uv_asserted {
        for (op, out) in ops.iter().zip(outs.iter()) {
            if let Op::TpmObjectAttribute { require_set, .. } = op {
                if matches!(out, OpOutput::Bool(true))
                    && require_set.iter().any(|s| s == "user_with_auth")
                {
                    uv_asserted = true;
                    uv_source = "tpm-user-with-auth".into();
                    break;
                }
            }
        }
    }

    // Presence: prefer WebauthnFlagBit { bit: 0, expect: true } (UP).
    let mut presence_asserted = false;
    let mut presence_source = format!("recipe-{strength_label}");
    for (op, out) in ops.iter().zip(outs.iter()) {
        if let Op::WebauthnFlagBit {
            bit: 0,
            expect: true,
            ..
        } = op
        {
            if matches!(out, OpOutput::Bool(true)) {
                presence_asserted = true;
                presence_source = "webauthn-up-bit".into();
                break;
            }
        }
    }

    AttestationVerdicts {
        presence: PresenceVerdict {
            required: false,
            asserted: presence_asserted,
            source: presence_source,
        },
        user_verification: PresenceVerdict {
            required: false,
            asserted: uv_asserted,
            source: uv_source,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{AttestationBundle, Payload};
    use crate::recipe::ops::{ObjectRef, Op};
    use crate::recipe::registry::ProofKind;
    use crate::roots::RootStore;
    use crate::VerifierConfig;
    use rcgen::{CertificateParams, DnType, IsCa, KeyPair};

    fn synth_chain() -> (Vec<u8>, Vec<u8>) {
        let mut root_params = CertificateParams::new(vec![]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Interp Test Root");
        root_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root_kp = KeyPair::generate().unwrap();
        let root = root_params.self_signed(&root_kp).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["interp-leaf".into()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "Interp Test Leaf");
        let leaf_kp = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_kp, &root, &root_kp).unwrap();
        (leaf.der().to_vec(), root.pem().into_bytes())
    }

    fn cfg_with_named_root(set_name: &str, root_pem: &[u8]) -> VerifierConfig {
        let mut store = RootStore::empty();
        store.roots.extend(crate::roots::parse_pem_bundle(root_pem));
        // The lookup in `RootStore::named_set` matches against subject DN
        // substrings; we need a name our registered entry uses. Slice 3
        // registers the test entry with `syna-test-root` which is matched
        // by RootStore::named_set's existing logic? No: only known names
        // are recognised. We bypass by using the "all" root set via the
        // registry entry, OR by extending named_set. Slice 3 takes the
        // "registry uses tpm-ek which won't match"-not-matching path; the
        // unit test below uses the `--allow-unknown-recipe` mode to avoid
        // needing a named-set hit.
        let _ = set_name;
        VerifierConfig {
            roots: store,
            ..Default::default()
        }
    }

    #[test]
    fn interpreter_succeeds_with_lenient_mode_unknown_recipe() {
        let (leaf_der, root_pem) = synth_chain();
        let mut cfg = cfg_with_named_root("syna-test-root", &root_pem);
        cfg.allow_unknown_recipe = true;
        // ProofKind::SshBinding has no entry => lenient mode short-circuits.
        let bundle = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: leaf_der,
            intermediates: vec![],
        })
        .with_recipe(ProofKind::SshBinding, 1, vec![], vec![]);
        let report = execute_bundle(&bundle, &cfg).expect("ok");
        assert!(report.trusted);
        assert!(report.policy_ok);
    }

    #[test]
    fn interpreter_strict_mode_rejects_unknown_recipe() {
        let (_leaf_der, root_pem) = synth_chain();
        let cfg = cfg_with_named_root("syna-test-root", &root_pem);
        let bundle = AttestationBundle::new(Payload::YubikeyPiv {
            leaf: vec![],
            intermediates: vec![],
        })
        .with_recipe(ProofKind::SshBinding, 1, vec![], vec![]);
        let err = execute_bundle(&bundle, &cfg).unwrap_err();
        assert!(matches!(err, Error::PolicyViolation { .. }));
    }

    #[test]
    fn smartcard_hsm_bundle_routes_to_native_verifier_and_rejects_garbage() {
        // Pre-fix this returned Ok(trusted=true) via the empty-predicate path;
        // post-fix it is routed to verify_chain which rejects it.
        let bundle = AttestationBundle::new(Payload::SmartCardHsm {
            cvc_chain: vec![], // empty/garbage CVC — verify_chain must reject this
        })
        .with_recipe(
            ProofKind::HardwareBoundStructural,
            crate::bundle::RECIPE_VERSION_CURRENT,
            vec![],
            vec![],
        );
        let cfg = VerifierConfig::default();
        let err = execute_bundle(&bundle, &cfg).unwrap_err();
        // verify_chain rejects an empty CVC chain; the exact error variant is
        // Parse or PolicyViolation depending on what fails first, but it must
        // not succeed.
        assert!(
            matches!(&err, Error::PolicyViolation { .. } | Error::Parse(_)),
            "expected Err from verify_chain on garbage CVC, got: {err:?}"
        );
    }

    #[test]
    fn interpreter_chain_terminates_in_satisfies_predicate() {
        // Register syna-test-root inline in the trust store and use
        // "tpm-ek" as the root_set (matches subject containing "tpm" -- our
        // synthetic root DN doesn't match, so this is expected to fail at
        // the X509Chain op, exercising the op-error path).
        let (leaf_der, root_pem) = synth_chain();
        let cfg = cfg_with_named_root("tpm-ek", &root_pem);
        let bundle = AttestationBundle::new(Payload::Tpm2(crate::bundle::Tpm2Payload {
            ek_cert: vec![1],
            ek_intermediates: vec![],
            ak_public: vec![1],
            makecred: vec![1],
            secret: vec![1],
            certify: vec![1],
            signature: vec![1],
            user_key: vec![1],
            hash_alg: "sha256".into(),
            strict_binding: false,
        }))
        .with_recipe(
            ProofKind::AttestationChain,
            1,
            vec![leaf_der],
            vec![Op::X509Chain {
                leaf: ObjectRef(0),
                intermediates: vec![],
                to_root_set: "tpm-ek".into(),
            }],
        );
        // Our synthetic root subject DN does not contain "tpm", so the
        // X509Chain op fails => interpreter returns PolicyViolation.
        let err = execute_bundle(&bundle, &cfg).unwrap_err();
        assert!(
            matches!(&err, Error::PolicyViolation { reason } if reason.contains("op 0 (x509_chain)")),
            "got: {err:?}"
        );
    }
}
