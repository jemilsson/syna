//! Recipe registry: catalogue of pinned op-sequences per (family, proof_kind).
//!
//! Stage E.5 lands ONLY the type definitions, lookup surface, and the
//! integrity helpers used by the mitigation harness in `tests/`. The
//! registry is INTENTIONALLY empty in this slice; slices 4-8 register
//! the actual per-family recipes and at the same time pin their hashes
//! in `integrity::EXPECTED_HASHES` (M2) and their op templates in
//! `integrity::STRONG_TEMPLATE_PER_FAMILY` (M3).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod integrity;
pub mod macros;

/// Strength of the `hardware_bound` verdict a recipe claims to produce
/// when all its asserts pass. Mirrors `BindingStrength` in the plan's
/// "primary verdict" section. Discriminants are explicit because they
/// feed `compute_recipe_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum BindingStrength {
    Strong = 0,
    Structural = 1,
    Unproven = 2,
}

/// Routing label for the kind of proof a recipe handles within a family.
/// Pre-enumerated so a typo in a family migration cannot silently land
/// a recipe under a previously-unknown proof_kind that no test covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum ProofKind {
    /// Default kind: a complete attestation chain proving hardware binding.
    AttestationChain = 0,
    /// Derivation evidence (TPM2_CertifyCreation, HKDF-with-witness, ...).
    DerivationEvidence = 1,
    /// SSH-key binding only (SPKI compare without hardware claim).
    SshBinding = 2,
    /// Structural-strength hardware binding (e.g. TPM2 EK chain + key
    /// activation) without a Strong-template attestation extension proof.
    HardwareBoundStructural = 3,
    /// Strongest claim: hardware binding with full attestation extension
    /// + signature replay (TPM2 strict, FIDO packed with AAGUID).
    HardwareBoundStrong = 4,
}

/// Asserts a recipe makes about the resulting attestation report when
/// the op sequence runs to completion successfully. Slice 1's
/// interpreter cross-checks each field against the real verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecipeAsserts {
    /// Verdict strength this recipe is permitted to assert. Drives
    /// the M3 template constraint: a recipe with `Strong` MUST contain
    /// every op in `STRONG_TEMPLATE_PER_FAMILY[family]`.
    pub hardware_bound: BindingStrength,
    /// Recipe expects user verification to be asserted by the device
    /// (PIN, biometric, UV bit). Independent of `Policy.require_uv`.
    pub user_verification_asserted: bool,
    /// Recipe expects user presence (touch / UP) to be asserted.
    pub presence_asserted: bool,
}

impl RecipeAsserts {
    pub const fn structural() -> Self {
        Self {
            hardware_bound: BindingStrength::Structural,
            user_verification_asserted: false,
            presence_asserted: false,
        }
    }
}

/// Selector used by `STRONG_TEMPLATE_PER_FAMILY` to require that a
/// recipe contain certain op kinds (optionally with required predicate
/// values).
///
/// **Decoupled from `ops::OpKind`** by design: this slice (E.5) and
/// slice 1 (`stage-e/op-recipes`) both touch `src/recipe/`; using a
/// `&'static str` here means slice 1 can renumber/rename `OpKind`
/// variants without breaking the registry. Slice 1 will add a
/// `From<OpKind> for OpKindSelector` shim when wiring the interpreter.
#[derive(Debug, Clone, Copy)]
pub enum OpKindSelector {
    /// Match by stable string name (see `OpKind::as_static_str`).
    Kind(&'static str),
    /// Match a `tpm_object_attribute` op AND require it to set every
    /// listed attribute bit (e.g. `["sensitive_data_origin",
    /// "fixed_tpm", "fixed_parent"]`).
    TpmObjectAttribute {
        require_set: &'static [&'static str],
    },
}

impl OpKindSelector {
    /// Stable name of the op kind this selector matches against. Used
    /// by template-matching to walk a recipe's op sequence.
    pub const fn op_kind_name(&self) -> &'static str {
        match self {
            OpKindSelector::Kind(s) => s,
            OpKindSelector::TpmObjectAttribute { .. } => "tpm_object_attribute",
        }
    }
}

/// A single registered recipe. Stored as `&'static` so the entire
/// registry table is statically allocated and can be walked at test
/// time without any heap traffic.
#[derive(Debug)]
pub struct Recipe {
    pub family: &'static str,
    pub proof_kind: ProofKind,
    /// Op sequence as stable string names. Slice 1 will add a parallel
    /// `ops_executable: &'static [Op]` field; for now the harness only
    /// needs the names to walk for template / hash matching.
    pub ops: &'static [&'static str],
    pub asserts: RecipeAsserts,
}

/// Look up the registered recipe for a (family, proof_kind) pair.
/// Returns `None` if no recipe matches; the CLI's strict-mode default
/// MUST treat `None` as a hard refusal (see `tests/strict_mode.rs`).
pub fn lookup(family: &str, proof_kind: ProofKind) -> Option<&'static Recipe> {
    all()
        .iter()
        .copied()
        .find(|r| r.family == family && r.proof_kind == proof_kind)
}

/// Every registered recipe. Initially empty; populated by slices 4-8.
pub fn all() -> &'static [&'static Recipe] {
    REGISTRY
}

/// Strong-asserting recipes for each migrated family. The op-name lists
/// MUST mirror exactly what the corresponding `synthesize_recipe` function
/// emits unconditionally (best-effort/optional ops are excluded so
/// `STRONG_TEMPLATE_PER_FAMILY` can require them as canonical without
/// false positives). M2 pins these via `EXPECTED_HASHES`; M3 walks each
/// recipe's `ops` against the per-family template.
const STRONG_ASSERTS: RecipeAsserts = RecipeAsserts {
    hardware_bound: BindingStrength::Strong,
    user_verification_asserted: false,
    presence_asserted: false,
};

static R_YUBIKEY_PIV_STRONG: Recipe = Recipe {
    family: "yubikey_piv",
    proof_kind: ProofKind::HardwareBoundStrong,
    // synthesize_recipe in src/yubikey_piv.rs always emits these three ops;
    // the trailing X509ExtensionValue is best-effort and excluded.
    ops: &[
        "x509_chain",
        "x509_extension_present",
        "x509_extension_present",
    ],
    asserts: STRONG_ASSERTS,
};

static R_OPENPGP_STRONG: Recipe = Recipe {
    family: "openpgp",
    proof_kind: ProofKind::HardwareBoundStrong,
    // synthesize_recipe in src/openpgp.rs; trailing X509ExtensionValue is
    // best-effort and excluded.
    ops: &[
        "x509_chain",
        "x509_extension_present",
        "x509_extension_present",
    ],
    asserts: STRONG_ASSERTS,
};

static R_FIDO_SK_STRONG: Recipe = Recipe {
    family: "fido_sk",
    proof_kind: ProofKind::HardwareBoundStrong,
    // src/fido.rs::synthesize_recipe (Family::FidoSk).
    ops: &[
        "x509_chain",
        "webauthn_parse_auth_data",
        "signature_verify",
        "x509_extension_value",
        "aaguid_matches_cert_ext",
        "webauthn_flag_bit",
    ],
    asserts: STRONG_ASSERTS,
};

static R_NITROKEY_FIDO_STRONG: Recipe = Recipe {
    family: "nitrokey_fido",
    proof_kind: ProofKind::HardwareBoundStrong,
    // src/fido.rs::synthesize_recipe (Family::NitrokeyFido shares the path).
    ops: &[
        "x509_chain",
        "webauthn_parse_auth_data",
        "signature_verify",
        "x509_extension_value",
        "aaguid_matches_cert_ext",
        "webauthn_flag_bit",
    ],
    asserts: STRONG_ASSERTS,
};

static R_TPM2_STRONG: Recipe = Recipe {
    family: "tpm2",
    proof_kind: ProofKind::HardwareBoundStrong,
    // src/tpm2/mod.rs::synthesize_recipe. Note: tpm_activate_credential
    // and tpm_object_attribute are NOT emitted by the current recipe and
    // therefore cannot appear in the canonical Strong template (M3
    // would reject the recipe as non-conformant).
    ops: &[
        "x509_chain",
        "tpm_key_name",
        "tpm_key_name",
        "tpm_parse_attest",
        "equal",
        "load_spki",
        "signature_verify",
    ],
    asserts: STRONG_ASSERTS,
};

static R_APPLE_SE_STRONG: Recipe = Recipe {
    family: "apple_se",
    proof_kind: ProofKind::HardwareBoundStrong,
    // Apple SE Strong is predicate-only (LeafSpkiBindsToCallerPubkey is
    // the binding gate; the recipe itself is just the chain op).
    ops: &["x509_chain"],
    asserts: STRONG_ASSERTS,
};

static R_ANDROID_KEY_STRONG: Recipe = Recipe {
    family: "android_key",
    proof_kind: ProofKind::HardwareBoundStrong,
    // src/android_key.rs::synthesize_recipe.
    ops: &["x509_chain", "x509_extension_present"],
    asserts: STRONG_ASSERTS,
};

static REGISTRY: &[&Recipe] = &[
    &R_YUBIKEY_PIV_STRONG,
    &R_OPENPGP_STRONG,
    &R_FIDO_SK_STRONG,
    &R_NITROKEY_FIDO_STRONG,
    &R_TPM2_STRONG,
    &R_APPLE_SE_STRONG,
    &R_ANDROID_KEY_STRONG,
];

// ---------------------------------------------------------------------------
// Slice 3: predicate-based verdict requirements registry.
// ---------------------------------------------------------------------------

/// One predicate the interpreter must observe a successfully-executed op
/// satisfying before granting the recipe's claimed verdict strength.
#[derive(Debug)]
pub enum RequiredPredicate {
    /// At least one X509Chain op executed successfully against one of these
    /// named root sets.
    ChainTerminatesIn { roots: &'static [&'static str] },
    /// At least one op of this kind appears AND executed successfully.
    HasOp(OpKindSelector),
    /// At least one TpmObjectAttribute op required ALL these bits set AND
    /// produced `Bool(true)`.
    TpmAttributeBitsSet(&'static [&'static str]),
    /// Same, all bits unset.
    TpmAttributeBitsUnset(&'static [&'static str]),
    /// At least one Equal op compared a TpmParseAttest output to a TpmKeyName
    /// output and produced `Bool(true)`.
    BindsAttestedNameToUserKey,
    /// At least one X509ExtensionPresent op asserted this OID with expect=true
    /// and produced `Bool(true)`.
    CertExtensionPresent { oid: &'static str },
    /// At least one WebauthnFlagBit op required this bit set AND produced
    /// `Bool(true)`.
    WebauthnFlagSet(u8),
    /// At least one AaguidMatchesCertExt op produced `Bool(true)`.
    AaguidBindsToCertExt,
    /// The leaf cert SPKI (extracted from the most recent successful
    /// X509Chain op output) MUST match the caller-supplied
    /// `cfg.require_pubkey_matches`. Granting Strong without a caller
    /// pubkey to bind to is meaningless, so a missing
    /// `require_pubkey_matches` fails this predicate.
    LeafSpkiBindsToCallerPubkey,
}

/// Verdict requirements registered for a (family, proof_kind) pair.
#[derive(Debug)]
pub struct VerdictRequirements {
    pub family: &'static str,
    pub proof_kind: ProofKind,
    /// Verdict the bundle is granted iff every predicate is satisfied.
    pub claimed_strength: BindingStrength,
    pub required: &'static [RequiredPredicate],
}

/// Look up the verdict requirements for a (family, proof_kind) pair.
pub fn lookup_requirements(family: &str, kind: ProofKind) -> Option<&'static VerdictRequirements> {
    VERDICT_REGISTRY
        .iter()
        .copied()
        .find(|r| r.family == family && r.proof_kind == kind)
}

/// Iterate every registered verdict requirements entry. Used by the
/// integrity hash test.
pub fn all_requirements() -> &'static [&'static VerdictRequirements] {
    VERDICT_REGISTRY
}

// Slice 3 lands ONE entry: (tpm2, HardwareBoundStructural). We additionally
// register a tiny (tpm2, AttestationChain) entry whose only predicate is
// ChainTerminatesIn so the interpreter can be exercised end-to-end without
// constructing a real TPM2 attest+activate fixture (slice 4 lands those).
static REQ_TPM2_STRUCTURAL: VerdictRequirements = VerdictRequirements {
    family: "tpm2",
    proof_kind: ProofKind::HardwareBoundStructural,
    claimed_strength: BindingStrength::Structural,
    required: &[
        RequiredPredicate::ChainTerminatesIn { roots: &["tpm-ek"] },
        RequiredPredicate::HasOp(OpKindSelector::Kind("signature_verify")),
        RequiredPredicate::HasOp(OpKindSelector::Kind("tpm_parse_attest")),
        RequiredPredicate::BindsAttestedNameToUserKey,
    ],
};

/// Slice-3 internal: minimal entry exercised by the interpreter unit tests.
/// Slice 4 (the TPM2 family migration) replaces / supersedes this with the
/// canonical attestation-chain recipe.
static REQ_TPM2_ATTESTATION_CHAIN: VerdictRequirements = VerdictRequirements {
    family: "tpm2",
    proof_kind: ProofKind::AttestationChain,
    claimed_strength: BindingStrength::Structural,
    required: &[RequiredPredicate::ChainTerminatesIn {
        roots: &["tpm-ek", "syna-test-root"],
    }],
};

/// Stage-E "more-fido" entry: FIDO SK strong hardware-binding.
///
/// Granted iff the chain terminates at a known FIDO2 vendor root, the
/// packed-attestation signature verified, the AAGUID in `authData` matches
/// the AAGUID extension of the leaf cert, and the WebAuthn UP (User
/// Presence) flag is set.
///
/// `execute_bundle` enforces all listed predicates via `predicate_check`.
/// Note: rpIdHash binding, key-protection flags, and caller-pubkey binding
/// are NOT enforced on the bundle path; they are checked only in
/// `fido::verify_with_family` on the raw-input path. The `claimed_strength` is `Strong`.
static REQ_FIDO_SK_STRONG: VerdictRequirements = VerdictRequirements {
    family: "fido_sk",
    proof_kind: ProofKind::HardwareBoundStrong,
    claimed_strength: BindingStrength::Strong,
    required: &[
        RequiredPredicate::ChainTerminatesIn {
            roots: &[
                "yubico-fido-u2f",
                "yubico-fido2",
                "solokeys-fido",
                "token2-fido2",
                "google-titan-fido",
                "feitian-fido",
            ],
        },
        RequiredPredicate::HasOp(OpKindSelector::Kind("signature_verify")),
        RequiredPredicate::AaguidBindsToCertExt,
        RequiredPredicate::WebauthnFlagSet(0),
    ],
};

/// Slice 4: YubiKey PIV strong hardware-binding.
///
/// Granted iff the leaf chains to the Yubico PIV root and carries the
/// Yubico slot (1.3.6.1.4.1.41482.3.7) and firmware-version
/// (1.3.6.1.4.1.41482.3.3) extensions. Strength = `Strong`.
///
/// Slice 4 wires `yubikey_piv::verify` to synthesize this recipe and dispatch
/// to the interpreter; the legacy hand-rolled chain+policy code path moves to
/// the test-only `tests/recipe_equivalence/yubikey_piv_legacy.rs` so M1 can
/// compare both paths on every CI run.
pub static REQ_YUBIKEY_PIV_STRONG: VerdictRequirements = VerdictRequirements {
    family: "yubikey_piv",
    proof_kind: ProofKind::HardwareBoundStrong,
    claimed_strength: BindingStrength::Strong,
    required: &[
        RequiredPredicate::ChainTerminatesIn {
            roots: &["yubico-piv-ca-1"],
        },
        RequiredPredicate::CertExtensionPresent {
            oid: "1.3.6.1.4.1.41482.3.7",
        }, // slot
        RequiredPredicate::CertExtensionPresent {
            oid: "1.3.6.1.4.1.41482.3.3",
        }, // firmware version
    ],
};

/// Slice 5: OpenPGP card per-key strong hardware-binding.
pub static REQ_OPENPGP_STRONG: VerdictRequirements = VerdictRequirements {
    family: "openpgp",
    proof_kind: ProofKind::HardwareBoundStrong,
    claimed_strength: BindingStrength::Strong,
    required: &[
        RequiredPredicate::ChainTerminatesIn {
            roots: &["yubico-piv-ca-1"],
        },
        RequiredPredicate::CertExtensionPresent {
            oid: "1.3.6.1.4.1.41482.3.7",
        },
        RequiredPredicate::CertExtensionPresent {
            oid: "1.3.6.1.4.1.41482.3.8",
        },
    ],
};

/// Slice 6: Nitrokey FIDO strong hardware-binding.
pub static REQ_NITROKEY_FIDO_STRONG: VerdictRequirements = VerdictRequirements {
    family: "nitrokey_fido",
    proof_kind: ProofKind::HardwareBoundStrong,
    claimed_strength: BindingStrength::Strong,
    required: &[
        RequiredPredicate::ChainTerminatesIn {
            roots: &["solokeys-fido", "solokeys-nitrokey"],
        },
        RequiredPredicate::HasOp(OpKindSelector::Kind("signature_verify")),
        RequiredPredicate::AaguidBindsToCertExt,
        RequiredPredicate::WebauthnFlagSet(0),
    ],
};

/// Slice 7: TPM2 strong hardware-binding (Strong-template).
pub static REQ_TPM2_STRONG: VerdictRequirements = VerdictRequirements {
    family: "tpm2",
    proof_kind: ProofKind::HardwareBoundStrong,
    claimed_strength: BindingStrength::Strong,
    required: &[
        RequiredPredicate::ChainTerminatesIn { roots: &["tpm-ek"] },
        RequiredPredicate::HasOp(OpKindSelector::Kind("tpm_activate_credential")),
        RequiredPredicate::HasOp(OpKindSelector::Kind("signature_verify")),
        RequiredPredicate::HasOp(OpKindSelector::Kind("tpm_parse_attest")),
        RequiredPredicate::BindsAttestedNameToUserKey,
        RequiredPredicate::TpmAttributeBitsSet(&[
            "sensitive_data_origin",
            "fixed_tpm",
            "fixed_parent",
        ]),
    ],
};

/// Apple Secure Enclave strong hardware-binding (requires SPKI bind).
pub static REQ_APPLE_SE_STRONG: VerdictRequirements = VerdictRequirements {
    family: "apple_se",
    proof_kind: ProofKind::HardwareBoundStrong,
    claimed_strength: BindingStrength::Strong,
    required: &[
        RequiredPredicate::ChainTerminatesIn {
            roots: &["apple-app-attest", "apple-app-attestation-root"],
        },
        RequiredPredicate::LeafSpkiBindsToCallerPubkey,
    ],
};

/// Apple Secure Enclave structural hardware-binding (default, no SPKI bind).
pub static REQ_APPLE_SE_STRUCTURAL: VerdictRequirements = VerdictRequirements {
    family: "apple_se",
    proof_kind: ProofKind::HardwareBoundStructural,
    claimed_strength: BindingStrength::Structural,
    required: &[RequiredPredicate::ChainTerminatesIn {
        roots: &["apple-app-attest", "apple-app-attestation-root"],
    }],
};

/// FIDO U2F (CTAP1) raw register-response structural hardware-binding.
///
/// Granted iff the embedded attestation cert chains to a bundled FIDO U2F
/// vendor root (today: Yubico) AND the recipe contains a signature_verify
/// op. U2F has no AAGUID / authData / WebAuthn flags to bind to, so we
/// stop at structural; "strong" U2F doesn't exist by spec.
/// SmartCard-HSM CVC-chain key attestation, structural hardware-binding.
///
/// The actual cryptographic verification (CVC parsing, brainpoolP256r1
/// ECDSA, byte-equality SRCA pin) lives in `crate::smartcard_hsm::verify_chain`,
/// not in the recipe interpreter. The registry entry exists purely to
/// claim the `(smartcard_hsm, HardwareBoundStructural)` tuple as a known
/// supported verdict; `required` is intentionally empty because syna's
/// X.509-shaped predicates (`ChainTerminatesIn`, `HasOp`) do not apply to
/// CV Certificates. See `src/smartcard_hsm.rs` for the verifier.
pub static REQ_SMARTCARD_HSM_STRUCTURAL: VerdictRequirements = VerdictRequirements {
    family: "smartcard_hsm",
    proof_kind: ProofKind::HardwareBoundStructural,
    claimed_strength: BindingStrength::Structural,
    required: &[],
};

/// YubiHSM 2 per-key attestation, structural hardware-binding.
///
/// Granted iff the leaf chains to Yubico's unified attestation hierarchy
/// ("Yubico Attestation Root 1"). The same root anchors YubiKey 5.7+
/// PIV/FIDO2/OpenPGP attestation, so this verdict's scope is "chain to a
/// Yubico attestation root", not "device IS a YubiHSM 2". Family-specific
/// Strong policies (YubiHSM object capabilities, domain bits) layer on top
/// in a future Strong variant.
pub static REQ_YUBIHSM_STRUCTURAL: VerdictRequirements = VerdictRequirements {
    family: "yubihsm",
    proof_kind: ProofKind::HardwareBoundStructural,
    claimed_strength: BindingStrength::Structural,
    required: &[RequiredPredicate::ChainTerminatesIn {
        roots: &["yubico-attestation"],
    }],
};

/// Android Keystore (StrongBox / TEE-backed) per-key attestation.
///
/// Strong: chain to a Google Hardware Attestation root + KeyDescription
/// extension at OID `1.3.6.1.4.1.11129.2.1.17` present on the leaf. Granted
/// only when `attestationSecurityLevel >= TrustedEnvironment` (the verifier
/// in `src/android_key.rs` decides which proof_kind to claim before
/// dispatching here).
pub static REQ_ANDROID_KEY_STRONG: VerdictRequirements = VerdictRequirements {
    family: "android_key",
    proof_kind: ProofKind::HardwareBoundStrong,
    claimed_strength: BindingStrength::Strong,
    required: &[
        RequiredPredicate::ChainTerminatesIn {
            roots: &["google-android-attestation-root"],
        },
        RequiredPredicate::CertExtensionPresent {
            oid: "1.3.6.1.4.1.11129.2.1.17",
        },
    ],
};

/// Android Keystore software-only attestation (no TEE/StrongBox backing).
/// Useful for emulators and software keymaster on devices without a TEE.
pub static REQ_ANDROID_KEY_STRUCTURAL: VerdictRequirements = VerdictRequirements {
    family: "android_key",
    proof_kind: ProofKind::HardwareBoundStructural,
    claimed_strength: BindingStrength::Structural,
    required: &[RequiredPredicate::ChainTerminatesIn {
        roots: &["google-android-attestation-root"],
    }],
};

pub static REQ_U2F_STRUCTURAL: VerdictRequirements = VerdictRequirements {
    family: "u2f",
    proof_kind: ProofKind::HardwareBoundStructural,
    claimed_strength: BindingStrength::Structural,
    required: &[
        // U2F roots are not cleanly separable from FIDO2 roots at the cert
        // level: vendors typically sign both U2F and FIDO2 leafs out of the
        // same PKI. Accept any bundled FIDO vendor root.
        RequiredPredicate::ChainTerminatesIn {
            roots: &[
                "yubico-fido-u2f",
                "yubico-fido2",
                "solokeys-fido",
                "token2-fido2",
                "google-titan-fido",
                "feitian-fido",
            ],
        },
        RequiredPredicate::HasOp(OpKindSelector::Kind("signature_verify")),
    ],
};

static VERDICT_REGISTRY: &[&VerdictRequirements] = &[
    &REQ_TPM2_STRUCTURAL,
    &REQ_TPM2_ATTESTATION_CHAIN,
    &REQ_FIDO_SK_STRONG,
    &REQ_YUBIKEY_PIV_STRONG,
    &REQ_OPENPGP_STRONG,
    &REQ_NITROKEY_FIDO_STRONG,
    &REQ_TPM2_STRONG,
    &REQ_APPLE_SE_STRONG,
    &REQ_APPLE_SE_STRUCTURAL,
    &REQ_U2F_STRUCTURAL,
    &REQ_YUBIHSM_STRUCTURAL,
    &REQ_SMARTCARD_HSM_STRUCTURAL,
    &REQ_ANDROID_KEY_STRONG,
    &REQ_ANDROID_KEY_STRUCTURAL,
];

/// Compute the canonical hash of a recipe.
///
/// Encoding: SHA-256 over a hand-rolled, field-name-prefixed byte stream
/// (no `bincode`/`postcard` -- those crates are not guaranteed stable
/// across versions, and a silent encoding change would silently churn
/// every pinned hash). Each field is preceded by its own ASCII tag
/// followed by `=` so the stream is unambiguous (`family=`, `pk=`, ...).
///
/// MUST stay stable across compiler / dependency upgrades. If you ever
/// need to change the encoding, every entry in
/// `integrity::EXPECTED_HASHES` has to be re-pinned in the same commit
/// (which is the whole point of M2: the diff is loud).
pub fn compute_recipe_hash(recipe: &Recipe) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"recipe-v1\0");
    h.update(b"family=");
    h.update(recipe.family.as_bytes());
    h.update(b"\0pk=");
    h.update([recipe.proof_kind as u8]);
    h.update(b"\0ops=");
    h.update((recipe.ops.len() as u32).to_be_bytes());
    for op in recipe.ops {
        h.update((op.len() as u32).to_be_bytes());
        h.update(op.as_bytes());
    }
    h.update(b"\0asserts=");
    h.update([recipe.asserts.hardware_bound as u8]);
    h.update([recipe.asserts.user_verification_asserted as u8]);
    h.update([recipe.asserts.presence_asserted as u8]);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_registry_lookup_returns_none() {
        assert!(lookup("tpm2", ProofKind::AttestationChain).is_none());
        assert!(lookup("yubikey_piv", ProofKind::AttestationChain).is_none());
        assert!(lookup("nonexistent", ProofKind::SshBinding).is_none());
    }

    #[test]
    fn hash_is_deterministic_and_distinguishes_fields() {
        let r1 = Recipe {
            family: "tpm2",
            proof_kind: ProofKind::AttestationChain,
            ops: &["x509_chain", "signature_verify"],
            asserts: RecipeAsserts {
                hardware_bound: BindingStrength::Strong,
                user_verification_asserted: false,
                presence_asserted: false,
            },
        };
        let h1a = compute_recipe_hash(&r1);
        let h1b = compute_recipe_hash(&r1);
        assert_eq!(h1a, h1b, "deterministic");

        let r2 = Recipe {
            family: "tpm2",
            proof_kind: ProofKind::AttestationChain,
            ops: &["x509_chain", "signature_verify"],
            asserts: RecipeAsserts {
                hardware_bound: BindingStrength::Structural, // changed
                user_verification_asserted: false,
                presence_asserted: false,
            },
        };
        assert_ne!(
            h1a,
            compute_recipe_hash(&r2),
            "hardware_bound change must change hash"
        );

        let r3 = Recipe {
            family: "tpm2",
            proof_kind: ProofKind::AttestationChain,
            ops: &["x509_chain"], // removed an op
            asserts: r1.asserts,
        };
        assert_ne!(
            h1a,
            compute_recipe_hash(&r3),
            "op-sequence change must change hash"
        );
    }
}
