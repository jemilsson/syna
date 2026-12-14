use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use syna::{
    autodetect, diagram::DiagramFormat, json::JsonReport, AttestationReport, Error, Family,
    RequiredPubkey, VerifierConfig,
};

/// CLI output format for verification and enforcement reports.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Mermaid,
    #[value(alias = "md")]
    Markdown,
    Svg,
    Diagram,
    Unicode,
    Ascii,
}

impl OutputFormat {
    fn to_diagram_format(self) -> Option<DiagramFormat> {
        match self {
            OutputFormat::Mermaid => Some(DiagramFormat::Mermaid),
            OutputFormat::Svg => Some(DiagramFormat::Svg),
            OutputFormat::Diagram | OutputFormat::Unicode => Some(DiagramFormat::Unicode),
            OutputFormat::Ascii => Some(DiagramFormat::Ascii),
            OutputFormat::Text | OutputFormat::Json | OutputFormat::Markdown => None,
        }
    }
}

#[derive(Parser)]
#[command(name = "syna", version, about)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    /// Output format (`text`, `json`, `mermaid`, `markdown`/`md`, `svg`, `diagram`/`unicode`, `ascii`).
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    #[arg(long, global = true)]
    roots_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    intermediates_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    fido_mds: Option<PathBuf>,
    #[arg(long, global = true)]
    at: Option<String>,
    #[arg(long, global = true, alias = "online")]
    fetch_intermediates: bool,
    #[arg(long, global = true)]
    no_online: bool,
    #[arg(long, global = true)]
    require_pubkey_matches: Option<String>,
    /// Require hardware user-presence (touch) assertion on the attested key.
    #[arg(long, global = true, alias = "require-user-presence")]
    require_touch: bool,

    /// Require user verification (PIN/biometric/UV bit) on the attested key,
    /// in addition to (or independent of) `--require-touch`.
    #[arg(long, global = true)]
    require_user_verification: bool,

    /// Named compliance policy profile (`default`, `pq-hybrid-only`,
    /// `cnsa-2.0`, `fips-140-3`, `bsi-tr-02102`). Sets baseline policy flags
    /// and key-policy thresholds; explicit CLI flags override individual fields.
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Minimum hardware firmware version (`X.Y.Z`).
    #[arg(long, global = true)]
    min_firmware: Option<String>,

    /// Require FIPS-certified hardware attestation (fails closed on families
    /// that cannot cryptographically prove FIPS 140 certification).
    #[arg(long, global = true)]
    require_fips: bool,

    /// Require keys to be generated on the hardware token (default: true).
    #[arg(
        long,
        global = true,
        require_equals = true,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    require_generated_on_card: Option<bool>,

    /// Allow keys imported onto the hardware token.
    #[arg(long, global = true)]
    allow_imported: bool,

    /// Additional FIDO AAGUID (hex) permitted by policy. Repeatable.
    #[arg(long, global = true)]
    allowed_aaguid: Vec<String>,

    /// Whether purely classical (non-PQ) keys are allowed (default: profile value, `true` in `default`).
    #[arg(
        long,
        global = true,
        require_equals = true,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    classical_allow: Option<bool>,

    /// Minimum RSA modulus size in bits for purely classical keys (default: profile value, `4096` in `default`).
    #[arg(long, global = true)]
    classical_min_rsa_bits: Option<u32>,

    /// Minimum ECC curve strength in bits for purely classical keys (default: profile value, `384` in `default`).
    #[arg(long, global = true)]
    classical_min_ecc_bits: Option<u32>,

    /// Whether PQ/classical hybrid keys are allowed (default: profile value, `true` in `default`).
    #[arg(
        long,
        global = true,
        require_equals = true,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    hybrid_allow: Option<bool>,

    /// Minimum RSA modulus size in bits for PQ/classical hybrid keys (default: profile value, `4096` in `default`).
    #[arg(long, global = true)]
    hybrid_min_rsa_bits: Option<u32>,

    /// Minimum ECC curve strength in bits for PQ/classical hybrid keys (default: profile value, `256` in `default`).
    #[arg(long, global = true)]
    hybrid_min_ecc_bits: Option<u32>,

    /// Whether pure post-quantum keys without classical fallback are allowed (default: profile value, `false` in `default`).
    #[arg(
        long,
        global = true,
        require_equals = true,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    pure_pqc_allow: Option<bool>,

    /// Minimum NIST post-quantum security category (`1`, `2`, `3`, or `5`) for
    /// hybrid and pure-PQ keys (overrides profile default).
    #[arg(long, global = true)]
    min_pqc_category: Option<u8>,

    /// Restrict ECC keys (classical or hybrid) to an explicit curve allowlist
    /// (case-insensitive, repeatable; e.g. `--allowed-curve P-384 --allowed-curve P-521`).
    /// Overrides any profile curve allowlist when supplied.
    #[arg(long, global = true)]
    allowed_curve: Vec<String>,

    /// Optional UTC grace-period cutoff date (`YYYY-MM-DD`). Key-policy
    /// violations on or before this date warn; violations after this date fail.
    #[arg(long, global = true)]
    key_policy_enforce_after: Option<String>,

    /// Cross-cutting capability requirement. Each occurrence is substring-matched
    /// against `report.details.capabilities[]` (a free-form `string[]` per family).
    /// Repeatable. Absent or non-array `capabilities` is treated as the empty
    /// list, so any non-empty requirement fails with `PolicyViolation`.
    #[arg(long, global = true)]
    require_capability: Vec<String>,

    /// Lenient mode: accept v2 bundles whose (family, proof_kind) has no
    /// entry in the verdict requirements registry, downgraded to an
    /// `Unproven` verdict. Off by default (strict).
    #[arg(long, global = true)]
    allow_unknown_recipe: bool,

    /// Test-only short-circuit. Honored ONLY when the `test-stubs` Cargo feature
    /// is enabled (never in release builds shipped to users). When enabled,
    /// honors `SYNA_TEST_FORCE_OK=1` (always succeed) and `SYNA_TEST_FORCE_FAIL=1`
    /// (always fail), bypassing all attestation logic.
    #[arg(long, global = true, hide = true)]
    test_mode: bool,

    /// Bundle to verify. When given without a subcommand, syna verifies the
    /// bundle and emits the attestation report. No separate `verify`
    /// subcommand is needed.
    #[arg(value_name = "BUNDLE")]
    bundle: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum BundleSub {
    /// Print a structured summary of the bundle (format, family, sizes).
    Inspect { path: PathBuf },
    /// Print the canonical SHA-256 bundle fingerprint as hex.
    Fingerprint { path: PathBuf },
    /// Pack raw per-family input files into a single `.syna` bundle.
    ///
    /// TODO(slice 3): emits v1-shape bundles only. When the op-recipe
    /// interpreter and per-family op recipes land, switch this to populate
    /// `proof_kind` / `recipe_version` / `objects` / `operations` so packed
    /// bundles are v2-native instead of relying on the v1->v2 synthesizer.
    Pack {
        #[command(subcommand)]
        family: BundlePackFamily,
    },
    /// Convert a `.syna` CBOR bundle to a human-readable JSON form.
    /// Round-trips byte-for-byte at the CBOR level (preserves fingerprint).
    ToJson {
        path: PathBuf,
        /// Write JSON to this path (mode 0644). Default: stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit single-line JSON instead of pretty-printed.
        #[arg(long)]
        compact: bool,
    },
    /// Convert a JSON bundle (as produced by `to-json`) back into `.syna`.
    FromJson {
        path: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum BundlePackFamily {
    YubikeyPiv {
        #[arg(long)]
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    Openpgp {
        #[arg(long)]
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Vec<PathBuf>,
        #[arg(long)]
        ssh_pubkey: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    FidoSk {
        /// Either an OpenSSH ssh-sk-attest-v01 envelope OR a raw WebAuthn
        /// attestationObject. Slice E v1: only raw attestationObject is
        /// accepted. Envelopes will be rejected with a TODO error pointing
        /// at the future packed-attestation reconstruction step.
        #[arg(long)]
        attestation: PathBuf,
        #[arg(long)]
        challenge: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    NitrokeyFido {
        #[arg(long)]
        attestation: PathBuf,
        #[arg(long)]
        challenge: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    Tpm2 {
        #[arg(long)]
        ek: PathBuf,
        #[arg(long)]
        ek_intermediate: Vec<PathBuf>,
        #[arg(long)]
        ak_public: PathBuf,
        #[arg(long)]
        makecred: PathBuf,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        certify: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        user_key: PathBuf,
        #[arg(long, default_value = "sha256")]
        hash_alg: String,
        #[arg(long, default_value_t = true)]
        strict_binding: bool,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    AppleSe {
        /// Concatenated PEM cert chain (leaf first), or a single DER cert,
        /// or a directory of `.pem` / `.der` files. The packer decodes each
        /// cert and stores them in the bundle's `chain`, leaf first.
        #[arg(long)]
        chain: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
        /// Pack the bundle with `proof_kind = HardwareBoundStrong` (default
        /// is `HardwareBoundStructural`). Used by the negative-test fixture
        /// for the Strong path so a verifier can refuse it when the caller
        /// pubkey doesn't bind.
        #[arg(long)]
        claim_strong: bool,
    },
    /// Pack a SmartCard-HSM CVC attestation chain (Nitrokey HSM 2 and
    /// other CardContact-based devices). The verifier is a stub today
    /// (CVC parser + brainpoolP256r1 ECDSA pending); bundles still
    /// pack/inspect/round-trip and `syna <bundle.syna>` returns
    /// `Unimplemented` rather than silently accepting unverified
    /// chains.
    #[command(name = "smartcard-hsm")]
    SmartCardHsm {
        /// Raw concatenated CVC chain (CVREQ + DevAut + DICA, leaf
        /// first). The SRCA root is bundled in syna and not transported.
        #[arg(long)]
        cvc_chain: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Pack a YubiHSM 2 attestation cert (PEM/DER) plus zero-or-more
    /// intermediates into a `.syna`. Mirror of `bundle pack yubikey-piv`
    /// but chains to Yubico's unified attestation root (also covers
    /// YubiKey 5.7+ attestation; the verdict says "Yubico-attested
    /// hardware", not "device IS a YubiHSM").
    #[command(name = "yubihsm")]
    YubiHsm {
        #[arg(long)]
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Pack an Android Keystore (StrongBox / TEE-backed) per-key
    /// attestation chain into a `.syna`. The leaf must carry the
    /// KeyDescription extension at OID 1.3.6.1.4.1.11129.2.1.17 and
    /// the chain must anchor at one of Google's published Hardware
    /// Attestation roots (bundled in syna).
    #[command(name = "android-key")]
    AndroidKey {
        #[arg(long)]
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Pack a FIDO U2F (CTAP1) raw register-response into a `.syna`. Provide
    /// the raw register response from the device and the parameters the host
    /// passed during registration: either pre-hashed (`--application-param`,
    /// `--challenge-param`, each 32 bytes) or as a string `--app-id` + a
    /// `--challenge` file that the packer SHA-256s for you.
    U2f {
        /// Raw U2F register response bytes from the authenticator.
        #[arg(long)]
        register_response: PathBuf,
        /// 32-byte SHA-256 of the appId. Mutually exclusive with `--app-id`.
        #[arg(long, conflicts_with = "app_id")]
        application_param: Option<PathBuf>,
        /// Convenience: appId string (e.g. `"ssh:"`); SHA-256d to produce
        /// `application_param`. Mutually exclusive with `--application-param`.
        #[arg(long)]
        app_id: Option<String>,
        /// 32-byte SHA-256 of the clientData / challenge. Mutually exclusive
        /// with `--challenge`.
        #[arg(long, conflicts_with = "challenge")]
        challenge_param: Option<PathBuf>,
        /// Convenience: file containing raw clientData / challenge bytes;
        /// SHA-256d to produce `challenge_param`. Mutually exclusive with
        /// `--challenge-param`.
        #[arg(long)]
        challenge: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum Cmd {
    YubikeyPiv {
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Option<PathBuf>,
    },
    Openpgp {
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Option<PathBuf>,
        #[arg(long)]
        ssh_pubkey: Option<PathBuf>,
        #[arg(long)]
        key_reference: Option<String>,
    },
    FidoSk {
        attestation: PathBuf,
        #[arg(long)]
        intermediate: Option<PathBuf>,
        #[arg(long)]
        expect_aaguid: Option<String>,
        /// Path to the raw challenge bytes used at enrollment time
        /// (`ssh-keygen -O challenge=<file>`). Required: clientDataHash =
        /// SHA256(challenge_bytes).
        #[arg(long)]
        challenge: Option<PathBuf>,
    },
    NitrokeyFido {
        attestation: PathBuf,
        #[arg(long)]
        intermediate: Option<PathBuf>,
        #[arg(long)]
        expect_aaguid: Option<String>,
        #[arg(long)]
        challenge: Option<PathBuf>,
    },
    Tpm2 {
        #[arg(long)]
        ek: PathBuf,
        /// EK chain intermediates (DER or PEM), repeatable. When omitted,
        /// the EK leaf must chain directly to a bundled TPM EK root, which
        /// is rare; most TPMs ship a per-batch intermediate. `bundle pack
        /// tpm2` and `export fafnir`/`export tpm2` populate this for you.
        #[arg(long = "ek-intermediate")]
        ek_intermediate: Vec<PathBuf>,
        #[arg(long)]
        ak_public: PathBuf,
        #[arg(long)]
        makecred: PathBuf,
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        certify: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        user_key: PathBuf,
        #[arg(long)]
        strict_tpm_binding: bool,
    },
    Age {
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        attestation: Option<PathBuf>,
        #[arg(long)]
        intermediate: Option<PathBuf>,
    },
    /// Classify an SSH public key or age recipient and evaluate it against
    /// the configured key policy.
    CheckKey {
        /// Public key line or age recipient string (alternative to `--file`).
        key: Option<String>,
        /// Read the key/recipient from a file (first non-empty, non-`#` line).
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Parse an age/SSH recipients file and/or `.sops.yaml` and evaluate every
    /// recipient against the configured key policy.
    CheckRecipients {
        /// Plain age/SSH recipients file (e.g. `recipients.txt`).
        #[arg(long)]
        file: Option<PathBuf>,
        /// `.sops.yaml` file whose `age1*` recipients will be checked.
        #[arg(long)]
        sops: Option<PathBuf>,
    },
    /// Enforce declarative SSH and recipient attestation/key-policy rules from
    /// a JSON configuration file (non-NixOS hosts and CI).
    Enforce {
        /// Path to the JSON policy configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Validate and report without writing output or warnings files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Fetch each mapped user's GitHub-published keys (`<base-url>/<login>.keys`)
    /// and warn about keys untracked in, or unproven by, the userKeys config.
    /// Warnings only; exits 0 unless the config cannot be read. Optionally
    /// appends the warning lines to the SSH `warningsFile` from the config.
    CheckGithub {
        /// Path to the JSON policy configuration file (same shape as `enforce`).
        #[arg(long)]
        config: PathBuf,
        /// Base URL for `.keys` fetches (default `https://github.com`; tests
        /// point this at a local HTTP server).
        #[arg(long, default_value = syna::github::DEFAULT_BASE_URL)]
        base_url: String,
        /// Append warnings to the SSH `warningsFile` configured in the
        /// policy JSON, next to the files `run_enforce` writes.
        #[arg(long)]
        write_warnings: bool,
    },
    FetchIntermediates {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
    ListRoots,
    /// Drive native vendor tooling and produce a verifier-ready bundle.
    Export {
        #[command(subcommand)]
        family: ExportFamily,
    },
    /// Enumerate fafnir's TPM-resident keys via its `tpm-ops.sock`,
    /// printing one line per key with the SSH-style SHA-256
    /// fingerprint operators feed back as `--key SHA256:<fp>` to
    /// `syna export fafnir`.
    ListFafnirKeys {
        /// Path to fafnir's tpm-ops.sock unix socket
        /// (typically `/run/fafnir/tpm-ops.sock`).
        #[arg(long)]
        socket: PathBuf,
    },
    /// Read-only debug helpers for `.syna` CBOR bundles.
    Bundle {
        #[command(subcommand)]
        sub: BundleSub,
    },
    #[cfg(feature = "apple_se")]
    AppleSe {
        attestation: PathBuf,
        #[arg(long)]
        require_biometric: bool,
    },
}

#[derive(Subcommand)]
enum ExportFamily {
    YubikeyPiv {
        #[arg(long)]
        slot: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    Openpgp {
        #[arg(long)]
        key_ref: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    FidoSk {
        #[arg(long = "type")]
        key_type: String,
        #[arg(long)]
        key_name: Option<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    Tpm2 {
        #[arg(long)]
        user_handle: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    AppleSe {
        #[arg(long)]
        keychain_tag: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Capture a TPM2 attestation bundle from a running fafnir daemon's
    /// `tpm-ops.sock`. Fafnir owns the raw evidence (EK cert, AK pub,
    /// MakeCredential blob + recovered secret, Certify, signature, user
    /// key); syna owns the .syna wire format and constructs the bundle.
    /// The output is structurally identical to `syna export tpm2`, so
    /// consumers branch only on `family = "tpm2"` in the verdict.
    Fafnir {
        /// Path to fafnir's tpm-ops.sock unix socket
        /// (typically `/run/fafnir/tpm-ops.sock`).
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
        /// Pin the attestation to a specific TPM-resident fafnir key
        /// by SSH-style fingerprint (`SHA256:<base64>` as printed by
        /// `ssh-keygen -lf` or `syna list-fafnir-keys`). When omitted,
        /// fafnir attests its default ECC P-256 identity key, matching
        /// pre-selector behaviour. Plain-ECDSA and sk-ECDSA fingerprints
        /// both resolve to the same TPM key.
        #[arg(long = "key")]
        key: Option<String>,
    },
}

fn parse_required_pubkey(s: &str) -> Result<RequiredPubkey, Error> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("SHA256:") {
        return Ok(RequiredPubkey::SshFingerprintSha256(rest.to_string()));
    }
    if trimmed.starts_with("ssh-") || trimmed.starts_with("sk-") || trimmed.starts_with("ecdsa-") {
        return Ok(RequiredPubkey::SshLine(trimmed.to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix("spki:") {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(rest)
            .map_err(|e| Error::Parse(format!("--require-pubkey-matches spki: base64: {e}")))?;
        return Ok(RequiredPubkey::Spki(bytes));
    }
    Err(Error::Parse(
        "--require-pubkey-matches: expected `SHA256:<b64>`, an SSH pubkey line, or `spki:<b64>`"
            .into(),
    ))
}

fn parse_date_ymd(s: &str, flag: &str) -> Result<time::Date, Error> {
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    time::Date::parse(s.trim(), fmt)
        .map_err(|e| Error::Parse(format!("{flag}: expected YYYY-MM-DD, got `{s}` ({e})")))
}

fn parse_at_timestamp(s: &str) -> Result<time::OffsetDateTime, Error> {
    let trimmed = s.trim();
    if let Ok(dt) =
        time::OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc3339)
    {
        return Ok(dt);
    }
    if let Ok(date) = parse_date_ymd(trimmed, "--at") {
        return Ok(time::OffsetDateTime::new_utc(date, time::Time::MIDNIGHT));
    }
    Err(Error::Parse(format!(
        "--at: expected RFC 3339 timestamp or YYYY-MM-DD, got `{trimmed}`"
    )))
}

fn parse_aaguid_hex(s: &str) -> Result<[u8; 16], Error> {
    let cleaned: String = s
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .collect();
    let bytes =
        hex::decode(&cleaned).map_err(|e| Error::Parse(format!("--allowed-aaguid hex: {e}")))?;
    if bytes.len() != 16 {
        return Err(Error::Parse(format!(
            "--allowed-aaguid: expected 16 bytes (32 hex chars), got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

impl Cli {
    fn effective_format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else {
            self.format
        }
    }

    fn is_json(&self) -> bool {
        self.effective_format() == OutputFormat::Json
    }
}

fn print_clean(s: &str) {
    print!("{s}");
    if !s.ends_with('\n') {
        println!();
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    #[cfg(feature = "test-stubs")]
    if cli.test_mode && !matches!(cli.cmd, Some(Cmd::Enforce { .. } | Cmd::CheckGithub { .. })) {
        if std::env::var("SYNA_TEST_FORCE_FAIL").ok().as_deref() == Some("1") {
            eprintln!("test-stubs: SYNA_TEST_FORCE_FAIL=1 -> exiting nonzero");
            return ExitCode::from(2);
        }
        if std::env::var("SYNA_TEST_FORCE_OK").ok().as_deref() == Some("1") {
            if cli.is_json() {
                println!("{{\"trusted\":true,\"policy_ok\":true,\"test_stub\":true}}");
            } else {
                println!("test-stubs: SYNA_TEST_FORCE_OK=1 -> verification short-circuited OK");
            }
            return ExitCode::SUCCESS;
        }
        if !matches!(
            cli.cmd,
            Some(Cmd::CheckKey { .. } | Cmd::CheckRecipients { .. })
        ) {
            eprintln!(
                "test-stubs: --test-mode requires SYNA_TEST_FORCE_OK=1 or SYNA_TEST_FORCE_FAIL=1"
            );
            return ExitCode::from(2);
        }
    }

    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if cli.is_json() {
                let _ = serde_json::to_writer(std::io::stdout(), &e);
                println!();
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

fn read_intermediates(path: Option<&PathBuf>) -> Result<Vec<x509_cert::Certificate>, Error> {
    let p = match path {
        Some(p) => p,
        None => return Ok(Vec::new()),
    };
    let bytes = std::fs::read(p)?;
    let pem = std::str::from_utf8(&bytes)
        .map(|s| s.contains("-----BEGIN CERTIFICATE-----"))
        .unwrap_or(false);
    if pem {
        Ok(syna::roots::parse_pem_bundle(&bytes))
    } else {
        use der::Decode;
        let c = x509_cert::Certificate::from_der(&bytes)
            .map_err(|e| Error::Parse(format!("intermediate DER: {e}")))?;
        Ok(vec![c])
    }
}

/// Cross-cutting post-processor: ensures `report.details.capabilities` exists
/// for families that don't natively populate it. Runs in `main` (not in family
/// verifiers) so it stays additive and never mutates the wire format. Today
/// only `yubikey_piv` derives non-empty capabilities (from `details.policy.slot`,
/// per the PIV slot semantics: 9a = sign+auth, 9c = sign, 9d = decrypt,
/// 9e = auth). All other families default to `[]`, which makes
/// `--require-capability` fail-closed for them until they grow support.
fn ensure_capabilities(report: &mut AttestationReport) {
    if report
        .details
        .get("capabilities")
        .and_then(|v| v.as_array())
        .is_some()
    {
        return;
    }
    let derived: Vec<&str> = match report.family {
        Family::YubikeyPiv => {
            let slot = report
                .details
                .get("policy")
                .and_then(|p| p.get("slot"))
                .and_then(|s| s.as_u64())
                .map(|n| n as u8);
            match slot {
                Some(0x9a) => vec!["sign", "auth"],
                Some(0x9c) => vec!["sign"],
                Some(0x9d) => vec!["decrypt"],
                Some(0x9e) => vec!["auth"],
                _ => vec![],
            }
        }
        _ => vec![],
    };
    if let Some(obj) = report.details.as_object_mut() {
        obj.insert(
            "capabilities".into(),
            serde_json::Value::Array(
                derived
                    .into_iter()
                    .map(|s| serde_json::Value::String(s.into()))
                    .collect(),
            ),
        );
    } else {
        // details was Null or non-object: replace with a thin object that only
        // carries capabilities, preserving the prior value under `inner`.
        let prior = std::mem::replace(&mut report.details, serde_json::Value::Null);
        report.details = serde_json::json!({
            "capabilities": derived,
            "inner": prior,
        });
    }
}

fn render_error_output(cli: &Cli, target: &str, err: &Error) -> Result<(), Error> {
    let fmt = cli.effective_format();
    if fmt == OutputFormat::Markdown {
        print_clean(&syna::diagram::error_to_markdown(target, err));
    } else if let Some(diag_fmt) = fmt.to_diagram_format() {
        let mmd = syna::diagram::error_to_mermaid(target, err);
        let rendered = syna::diagram::render_mermaid(&mmd, diag_fmt)?;
        print_clean(&rendered);
    }
    Ok(())
}

fn emit_or_render_error(
    cli: &Cli,
    target: &str,
    res: Result<AttestationReport, Error>,
) -> Result<(), Error> {
    match res {
        Ok(mut report) => emit(cli, target, &mut report),
        Err(e) => {
            render_error_output(cli, target, &e)?;
            Err(e)
        }
    }
}

fn emit(cli: &Cli, target: &str, report: &mut AttestationReport) -> Result<(), Error> {
    ensure_capabilities(report);
    // Cross-cutting capability gate; runs before trusted/policy checks so its
    // PolicyViolation surfaces with the missing-capability reason rather than
    // being masked by a generic "policy checks failed".
    let cap_policy = syna::Policy {
        require_capabilities: cli.require_capability.clone(),
        ..Default::default()
    };
    if let Err(e) = report.enforce_capabilities(&cap_policy) {
        render_error_output(cli, target, &e)?;
        return Err(e);
    }
    let fmt = cli.effective_format();
    if matches!(fmt, OutputFormat::Text | OutputFormat::Json) {
        for w in &report.key_policy_warnings {
            eprintln!("WARN: {w}");
        }
    }
    match fmt {
        OutputFormat::Json => {
            let env = JsonReport::from_report(report);
            serde_json::to_writer(std::io::stdout(), &env)
                .map_err(|e| Error::Io(format!("json write: {e}")))?;
            println!();
        }
        OutputFormat::Text => {
            println!(
                "family={:?} trusted={} policy_ok={} errors={:?}",
                report.family, report.trusted, report.policy_ok, report.errors
            );
        }
        OutputFormat::Markdown => {
            print_clean(&syna::diagram::attestation_to_markdown(report));
        }
        OutputFormat::Mermaid
        | OutputFormat::Svg
        | OutputFormat::Diagram
        | OutputFormat::Unicode
        | OutputFormat::Ascii => {
            let diag_fmt = fmt.to_diagram_format().expect("diagram format");
            let mmd = syna::diagram::attestation_to_mermaid(report);
            let rendered = syna::diagram::render_mermaid(&mmd, diag_fmt)?;
            print_clean(&rendered);
        }
    }
    if !report.trusted {
        return Err(Error::RootNotTrusted);
    }
    if !report.policy_ok {
        return Err(Error::PolicyViolation {
            reason: if report.errors.is_empty() {
                "policy checks failed".into()
            } else {
                report.errors.join("; ")
            },
        });
    }
    Ok(())
}

fn run(cli: &Cli) -> Result<(), Error> {
    let mut cfg = VerifierConfig::default();
    if let Some(d) = &cli.roots_dir {
        cfg.roots.add_dir(d)?;
    }
    if let Some(d) = &cli.intermediates_dir {
        cfg.roots.add_intermediate_dir(d)?;
    }
    if let Some(at_str) = &cli.at {
        cfg.at = Some(parse_at_timestamp(at_str)?);
    }
    cfg.fetch_intermediates = cli.fetch_intermediates && !cli.no_online;
    cfg.no_online = cli.no_online;
    if let Some(s) = &cli.require_pubkey_matches {
        cfg.require_pubkey_matches = Some(parse_required_pubkey(s)?);
    }
    let profile = match cli.profile.as_deref() {
        Some(name) => syna::key_policy::PolicyProfile::parse(name)?,
        None => syna::key_policy::PolicyProfile::Default,
    };
    cfg.policy = profile.into_policy();

    cfg.policy.require_touch = cli.require_touch;
    cfg.policy.require_user_verification = cli.require_user_verification;
    if let Some(v) = &cli.min_firmware {
        cfg.policy.min_firmware = Some(parse_firmware(v)?);
    }
    cfg.policy.require_fips |= cli.require_fips;
    if let Some(v) = cli.require_generated_on_card {
        cfg.policy.require_generated_on_card = v;
    }
    cfg.policy.allow_imported |= cli.allow_imported;
    cfg.policy.require_capabilities = cli.require_capability.clone();

    if let Some(v) = cli.classical_allow {
        cfg.policy.key_policy.classical.allow = v;
    }
    if let Some(v) = cli.classical_min_rsa_bits {
        cfg.policy.key_policy.classical.min_rsa_bits = v;
    }
    if let Some(v) = cli.classical_min_ecc_bits {
        cfg.policy.key_policy.classical.min_ecc_bits = v;
    }
    if let Some(v) = cli.hybrid_allow {
        cfg.policy.key_policy.hybrid.allow = v;
    }
    if let Some(v) = cli.hybrid_min_rsa_bits {
        cfg.policy.key_policy.hybrid.min_rsa_bits = v;
    }
    if let Some(v) = cli.hybrid_min_ecc_bits {
        cfg.policy.key_policy.hybrid.min_ecc_bits = v;
    }
    if let Some(v) = cli.pure_pqc_allow {
        cfg.policy.key_policy.pure_pqc.allow = v;
    }
    if let Some(v) = cli.min_pqc_category {
        cfg.policy.key_policy.min_pqc_category = Some(v);
    }
    if !cli.allowed_curve.is_empty() {
        cfg.policy.key_policy.curve_allowlist = Some(cli.allowed_curve.clone());
    }
    if let Some(s) = cli.key_policy_enforce_after.as_deref() {
        cfg.policy.key_policy.enforce_after =
            Some(parse_date_ymd(s, "--key-policy-enforce-after")?);
    }
    for aaguid_hex in &cli.allowed_aaguid {
        cfg.extra_aaguids_allowed
            .push(parse_aaguid_hex(aaguid_hex)?);
    }
    cfg.fido_mds = cli.fido_mds.clone();
    cfg.allow_unknown_recipe = cli.allow_unknown_recipe;

    // Bare top-level path (no subcommand) means "verify this bundle".
    if let Some(path) = cli.bundle.as_ref() {
        let target = path.display().to_string();
        let res: Result<AttestationReport, Error> = (|| {
            let bytes = std::fs::read(path)?;
            if syna::bundle::looks_like_bundle(&bytes) {
                let bundle = syna::bundle::AttestationBundle::from_cbor(&bytes)?;
                tracing::info!(family = %bundle.family, format = %bundle.format, "syna bundle");
                return syna::bundle::verify_bundle(&bundle, &cfg);
            }
            let family = autodetect::detect(&bytes)?;
            tracing::info!(?family, "autodetected");
            dispatch(family, &bytes, &cfg)
        })();
        return emit_or_render_error(cli, &target, res);
    }

    let cmd = match cli.cmd.as_ref() {
        Some(c) => c,
        None => {
            // No bundle path and no subcommand: print help and exit 0.
            <Cli as clap::CommandFactory>::command().print_help().ok();
            return Ok(());
        }
    };

    match cmd {
        Cmd::Bundle { sub } => match sub {
            BundleSub::Inspect { path } => {
                let bundle = syna::bundle::AttestationBundle::read_from(path)?;
                let recipe_summary = match &bundle.proof_kind {
                    Some(pk) => serde_json::json!({
                        "proof_kind": pk,
                        "recipe_version": bundle.recipe_version,
                        "object_count": bundle.objects.as_ref().map(|v| v.len()).unwrap_or(0),
                        "operation_count": bundle.operations.as_ref().map(|v| v.len()).unwrap_or(0),
                    }),
                    None => serde_json::Value::String("v1 (no recipe)".into()),
                };
                let summary = serde_json::json!({
                    "schema_version": bundle.schema_version,
                    "format": bundle.format,
                    "family": bundle.family,
                    "principal_id": bundle.principal_id,
                    "created_at": bundle.created_at,
                    "fingerprint_sha256": hex::encode(bundle.fingerprint()),
                    "recipe": recipe_summary,
                });
                if cli.is_json() {
                    serde_json::to_writer_pretty(std::io::stdout(), &summary)
                        .map_err(|e| Error::Io(format!("inspect json: {e}")))?;
                    println!();
                } else {
                    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
                }
                Ok(())
            }
            BundleSub::Fingerprint { path } => {
                let bundle = syna::bundle::AttestationBundle::read_from(path)?;
                println!("{}", hex::encode(bundle.fingerprint()));
                Ok(())
            }
            BundleSub::Pack { family } => bundle_pack(family, cli.is_json()),
            BundleSub::ToJson { path, out, compact } => {
                let bundle = syna::bundle::AttestationBundle::read_from(path)?;
                let s = syna::bundle::to_json(&bundle, !*compact)?;
                match out {
                    Some(p) => {
                        let dir = p.parent().unwrap_or_else(|| std::path::Path::new("."));
                        let mut tmp = tempfile::Builder::new()
                            .prefix(".syna-json-")
                            .suffix(".tmp")
                            .tempfile_in(dir)?;
                        use std::io::Write;
                        tmp.write_all(s.as_bytes())?;
                        tmp.write_all(b"\n")?;
                        tmp.flush()?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            std::fs::set_permissions(
                                tmp.path(),
                                std::fs::Permissions::from_mode(0o644),
                            )?;
                        }
                        tmp.persist(p)
                            .map_err(|e| Error::Io(format!("persist json: {e}")))?;
                    }
                    None => {
                        println!("{s}");
                    }
                }
                Ok(())
            }
            BundleSub::FromJson { path, out, force } => {
                check_out_path(out, *force)?;
                let s = std::fs::read_to_string(path)?;
                let bundle = syna::bundle::from_json(&s)?;
                bundle.write_to(out)?;
                let fp = hex::encode(bundle.fingerprint());
                if cli.is_json() {
                    let summary = serde_json::json!({
                        "wrote": out.display().to_string(),
                        "family": bundle.family,
                        "format": bundle.format,
                        "fingerprint_sha256": fp,
                    });
                    let _ = serde_json::to_writer(std::io::stdout(), &summary);
                    println!();
                } else {
                    println!(
                        "wrote {} family={} fingerprint={}",
                        out.display(),
                        bundle.family,
                        fp
                    );
                }
                Ok(())
            }
        },
        Cmd::YubikeyPiv { leaf, intermediate } => {
            let target = leaf.display().to_string();
            let res: Result<AttestationReport, Error> = (|| {
                let bytes = std::fs::read(leaf)?;
                let extras = read_intermediates(intermediate.as_ref())?;
                #[cfg(feature = "yubikey")]
                {
                    syna::yubikey_piv::verify_with_extras(&bytes, &extras, &cfg)
                }
                #[cfg(not(feature = "yubikey"))]
                {
                    let _ = (bytes, extras);
                    Err(Error::Unimplemented("yubikey feature disabled"))
                }
            })();
            emit_or_render_error(cli, &target, res)
        }
        Cmd::Openpgp {
            leaf,
            intermediate,
            ssh_pubkey,
            key_reference,
        } => {
            let target = leaf.display().to_string();
            let res: Result<AttestationReport, Error> = (|| {
                let bytes = std::fs::read(leaf)?;
                let extras = read_intermediates(intermediate.as_ref())?;
                let ssh_hint = match ssh_pubkey {
                    Some(p) => Some(std::fs::read_to_string(p)?.trim().to_string()),
                    None => None,
                };
                #[cfg(feature = "openpgp")]
                {
                    let expected_ref = key_reference
                        .as_deref()
                        .map(syna::openpgp::KeyReference::parse)
                        .transpose()?;
                    syna::openpgp::verify_with_options(
                        &bytes,
                        &extras,
                        &cfg,
                        expected_ref,
                        ssh_hint.as_deref(),
                    )
                }
                #[cfg(not(feature = "openpgp"))]
                {
                    let _ = (bytes, extras, ssh_hint, key_reference);
                    Err(Error::Unimplemented("openpgp feature disabled"))
                }
            })();
            emit_or_render_error(cli, &target, res)
        }
        Cmd::Age {
            recipient,
            attestation,
            intermediate,
        } => {
            let target = if recipient.len() > 26 {
                format!(
                    "{}...{}",
                    &recipient[..14],
                    &recipient[recipient.len().saturating_sub(6)..]
                )
            } else {
                recipient.clone()
            };
            let res: Result<AttestationReport, Error> = (|| {
                let extras = read_intermediates(intermediate.as_ref())?;
                cfg.roots.intermediates.extend(extras);
                let path = match attestation {
                    Some(p) => p,
                    None => {
                        let kind = syna::age::sniff(recipient).ok_or_else(|| {
                            Error::Parse(format!("not an age recipient: {recipient}"))
                        })?;
                        return Err(syna::age::bare_recipient_error(kind));
                    }
                };
                let bytes = std::fs::read(path)?;
                syna::age::verify(recipient, &bytes, &cfg)
            })();
            emit_or_render_error(cli, &target, res)
        }
        Cmd::CheckKey { key, file } => {
            let raw = match (key, file) {
                (Some(k), _) => k.clone(),
                (None, Some(p)) => {
                    let contents = std::fs::read_to_string(p)?;
                    contents
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty() && !l.starts_with('#'))
                        .ok_or_else(|| {
                            Error::Parse(format!(
                                "check-key: no non-empty key line found in {}",
                                p.display()
                            ))
                        })?
                        .to_string()
                }
                (None, None) => {
                    return Err(Error::Parse(
                        "check-key: provide a positional KEY or --file <PATH>".into(),
                    ));
                }
            };
            let info = syna::key_policy::classify_key_str(&raw)?;
            let today = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc).date();
            match cfg.policy.key_policy.evaluate(info, today) {
                syna::key_policy::KeyPolicyOutcome::Ok(info) => {
                    if cli.is_json() {
                        let out = serde_json::json!({
                            "status": "ok",
                            "key": info,
                        });
                        serde_json::to_writer(std::io::stdout(), &out)
                            .map_err(|e| Error::Io(format!("json write: {e}")))?;
                        println!();
                    } else {
                        println!("ok: {}", info.description);
                    }
                    Ok(())
                }
                syna::key_policy::KeyPolicyOutcome::Warn {
                    info,
                    reason,
                    enforce_after,
                } => {
                    eprintln!(
                        "WARN: key_policy_violation: {reason} (enforce_after={enforce_after})"
                    );
                    if cli.is_json() {
                        let out = serde_json::json!({
                            "status": "warn",
                            "key": info,
                            "reason": reason,
                            "enforce_after": enforce_after.to_string(),
                        });
                        serde_json::to_writer(std::io::stdout(), &out)
                            .map_err(|e| Error::Io(format!("json write: {e}")))?;
                        println!();
                    } else {
                        println!(
                            "warn: {} ({reason}; enforce_after={enforce_after})",
                            info.description
                        );
                    }
                    Ok(())
                }
                syna::key_policy::KeyPolicyOutcome::Fail { reason, .. } => {
                    Err(Error::PolicyViolation { reason })
                }
            }
        }
        Cmd::CheckRecipients { file, sops } => {
            if file.is_none() && sops.is_none() {
                return Err(Error::Parse(
                    "check-recipients: provide --file <PATH> and/or --sops <PATH>".into(),
                ));
            }
            let mut seen = std::collections::HashSet::new();
            let mut recipients = Vec::new();
            if let Some(p) = file {
                let text = std::fs::read_to_string(p)?;
                for r in syna::enforce::parse_age_recipients_file(&text) {
                    if seen.insert(r.clone()) {
                        recipients.push(r);
                    }
                }
            }
            if let Some(p) = sops {
                let text = std::fs::read_to_string(p)?;
                for r in syna::enforce::parse_sops_yaml_recipients(&text) {
                    if seen.insert(r.clone()) {
                        recipients.push(r);
                    }
                }
            }

            let today = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc).date();
            let mut results = Vec::with_capacity(recipients.len());
            let mut failed: usize = 0;

            for r in &recipients {
                match syna::key_policy::classify_key_str(r) {
                    Ok(info) => match cfg.policy.key_policy.evaluate(info, today) {
                        syna::key_policy::KeyPolicyOutcome::Ok(info) => {
                            if !cli.is_json() {
                                println!("ok: {} ({r})", info.description);
                            }
                            results.push(serde_json::json!({
                                "status": "ok",
                                "recipient": r,
                                "key": info,
                            }));
                        }
                        syna::key_policy::KeyPolicyOutcome::Warn {
                            info,
                            reason,
                            enforce_after,
                        } => {
                            if !cli.is_json() {
                                eprintln!(
                                    "WARN: key_policy_violation: {reason} (enforce_after={enforce_after}) [{r}]"
                                );
                            }
                            results.push(serde_json::json!({
                                "status": "warn",
                                "recipient": r,
                                "key": info,
                                "reason": reason,
                                "enforce_after": enforce_after.to_string(),
                            }));
                        }
                        syna::key_policy::KeyPolicyOutcome::Fail { info, reason } => {
                            failed += 1;
                            if !cli.is_json() {
                                eprintln!("FAIL: key_policy_violation: {reason} [{r}]");
                            }
                            results.push(serde_json::json!({
                                "status": "fail",
                                "recipient": r,
                                "key": info,
                                "reason": reason,
                            }));
                        }
                    },
                    Err(e) => {
                        failed += 1;
                        let reason = e.to_string();
                        if !cli.is_json() {
                            eprintln!("FAIL: {reason} [{r}]");
                        }
                        results.push(serde_json::json!({
                            "status": "fail",
                            "recipient": r,
                            "reason": reason,
                        }));
                    }
                }
            }

            if cli.is_json() {
                let out = serde_json::json!({
                    "ok": failed == 0,
                    "total": recipients.len(),
                    "failed": failed,
                    "results": results,
                });
                serde_json::to_writer(std::io::stdout(), &out)
                    .map_err(|e| Error::Io(format!("json write: {e}")))?;
                println!();
            }

            if failed > 0 {
                Err(Error::PolicyViolation {
                    reason: format!("{failed} recipient(s) failed key policy"),
                })
            } else {
                Ok(())
            }
        }
        Cmd::Enforce { config, dry_run } => {
            let raw = std::fs::read_to_string(config)?;
            let enforce_cfg: syna::enforce::EnforceConfig = serde_json::from_str(&raw)
                .map_err(|e| Error::Parse(format!("enforce config {}: {e}", config.display())))?;
            let base_dir = match config.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => std::path::Path::new("."),
            };
            let opts = syna::enforce::EnforceOptions {
                dry_run: *dry_run,
                at: cfg.at,
                no_online: cli.no_online,
                test_mode: cli.test_mode,
            };
            let report = syna::enforce::run_enforce(&enforce_cfg, base_dir, &opts)?;

            let fmt = cli.effective_format();
            match fmt {
                OutputFormat::Json => {
                    serde_json::to_writer(std::io::stdout(), &report)
                        .map_err(|e| Error::Io(format!("json write: {e}")))?;
                    println!();
                }
                OutputFormat::Markdown => {
                    print_clean(&syna::diagram::enforce_to_markdown(&report));
                }
                OutputFormat::Mermaid
                | OutputFormat::Svg
                | OutputFormat::Diagram
                | OutputFormat::Unicode
                | OutputFormat::Ascii => {
                    let diag_fmt = fmt.to_diagram_format().expect("diagram format");
                    let mmd = syna::diagram::enforce_to_mermaid(&report);
                    let rendered = syna::diagram::render_mermaid(&mmd, diag_fmt)?;
                    print_clean(&rendered);
                }
                OutputFormat::Text => {
                    for n in &report.notes {
                        if n.starts_with("NOTE:") {
                            eprintln!("{n}");
                        } else {
                            eprintln!("NOTE: {n}");
                        }
                    }
                    for w in &report.warnings {
                        if w.starts_with("WARN:") {
                            eprintln!("{w}");
                        } else {
                            eprintln!("WARN: {w}");
                        }
                    }
                    for r in &report.revoked_keys {
                        eprintln!("REVOKED: {r}");
                    }
                    for e in &report.errors {
                        eprintln!("FAIL: {e}");
                    }
                    println!(
                        "enforce ok={} dry_run={} users_written={} warnings={} revoked={} errors={}",
                        report.ok,
                        report.dry_run,
                        report.users_written,
                        report.warnings.len(),
                        report.revoked_keys.len(),
                        report.errors.len(),
                    );
                }
            }

            if report.ok {
                Ok(())
            } else {
                let reason = if !report.errors.is_empty() {
                    report.errors.join("; ")
                } else if !report.revoked_keys.is_empty() {
                    format!(
                        "dry-run detected {} key(s) to revoke: {}",
                        report.revoked_keys.len(),
                        report.revoked_keys.join("; ")
                    )
                } else {
                    "enforcement policy checks failed".into()
                };
                Err(Error::PolicyViolation { reason })
            }
        }
        Cmd::CheckGithub {
            config,
            base_url,
            write_warnings,
        } => {
            let raw = std::fs::read_to_string(config)?;
            let mut enforce_cfg: syna::enforce::EnforceConfig = serde_json::from_str(&raw)
                .map_err(|e| {
                    Error::Parse(format!("check-github config {}: {e}", config.display()))
                })?;
            // Resolve a relative warningsFile against the config directory,
            // mirroring `enforce`, so `--write-warnings` lands next to the
            // `*.warnings` files the enforce run writes.
            if *write_warnings {
                if let Some(ssh) = enforce_cfg.ssh.as_mut() {
                    if !ssh.warnings_file.is_absolute() {
                        let base_dir = match config.parent() {
                            Some(p) if !p.as_os_str().is_empty() => p,
                            _ => std::path::Path::new("."),
                        };
                        ssh.warnings_file = base_dir.join(&ssh.warnings_file);
                    }
                }
            }
            let warnings = syna::github::check_github(&enforce_cfg, base_url, *write_warnings)?;
            if cli.is_json() {
                let out = serde_json::json!({
                    "warnings": warnings,
                });
                serde_json::to_writer(std::io::stdout(), &out)
                    .map_err(|e| Error::Io(format!("json write: {e}")))?;
                println!();
            } else {
                for w in &warnings {
                    println!("{}", w.to_warning_line());
                }
            }
            Ok(())
        }
        Cmd::FetchIntermediates { from, cache_dir: _ } => {
            #[cfg(feature = "aia")]
            {
                let bytes = std::fs::read(from)?;
                use der::{Decode, DecodePem};
                let leaf = if std::str::from_utf8(&bytes)
                    .map(|s| s.contains("-----BEGIN CERTIFICATE-----"))
                    .unwrap_or(false)
                {
                    x509_cert::Certificate::from_pem(&bytes)
                        .map_err(|e| Error::Parse(format!("PEM: {e}")))?
                } else {
                    x509_cert::Certificate::from_der(&bytes)
                        .map_err(|e| Error::Parse(format!("DER: {e}")))?
                };
                let chain = syna::aia::fetch_chain(&leaf, cfg.no_online)?;
                if cli.is_json() {
                    let summary: Vec<String> = chain
                        .iter()
                        .map(|c| format!("{}", c.tbs_certificate.subject))
                        .collect();
                    println!("{}", serde_json::to_string(&summary).unwrap());
                } else {
                    println!("fetched {} intermediates", chain.len());
                    for c in &chain {
                        println!("  - {}", c.tbs_certificate.subject);
                    }
                }
                Ok(())
            }
            #[cfg(not(feature = "aia"))]
            {
                let _ = from;
                Err(Error::Unimplemented("aia feature disabled"))
            }
        }
        Cmd::FidoSk {
            attestation,
            intermediate,
            expect_aaguid,
            challenge,
        } => {
            let target = attestation.display().to_string();
            let res: Result<AttestationReport, Error> = (|| {
                if let Some(p) = intermediate {
                    let bytes = std::fs::read(p)?;
                    cfg.roots
                        .intermediates
                        .extend(syna::roots::parse_pem_bundle(&bytes));
                }
                let bytes = std::fs::read(attestation)?;
                let challenge_bytes = match challenge {
                    Some(p) => Some(std::fs::read(p)?),
                    None => None,
                };
                #[cfg(feature = "fido")]
                {
                    let opts = syna::fido::FidoOptions {
                        challenge: challenge_bytes,
                        force_root: None,
                        expect_aaguid_hex: expect_aaguid.clone(),
                    };
                    syna::fido::verify(&bytes, &cfg, &opts)
                }
                #[cfg(not(feature = "fido"))]
                {
                    let _ = (bytes, challenge_bytes, expect_aaguid);
                    Err(Error::Unimplemented("fido feature disabled"))
                }
            })();
            emit_or_render_error(cli, &target, res)
        }
        Cmd::NitrokeyFido {
            attestation,
            intermediate,
            expect_aaguid,
            challenge,
        } => {
            let target = attestation.display().to_string();
            let res: Result<AttestationReport, Error> = (|| {
                if let Some(p) = intermediate {
                    let bytes = std::fs::read(p)?;
                    cfg.roots
                        .intermediates
                        .extend(syna::roots::parse_pem_bundle(&bytes));
                }
                let bytes = std::fs::read(attestation)?;
                let challenge_bytes = match challenge {
                    Some(p) => Some(std::fs::read(p)?),
                    None => None,
                };
                #[cfg(feature = "fido")]
                {
                    syna::nitrokey::verify(
                        &bytes,
                        &cfg,
                        challenge_bytes.as_deref(),
                        expect_aaguid.as_deref(),
                    )
                }
                #[cfg(not(feature = "fido"))]
                {
                    let _ = (bytes, challenge_bytes, expect_aaguid);
                    Err(Error::Unimplemented("fido feature disabled"))
                }
            })();
            emit_or_render_error(cli, &target, res)
        }
        Cmd::Tpm2 {
            ek,
            ek_intermediate,
            ak_public,
            makecred,
            secret,
            certify,
            signature,
            user_key,
            strict_tpm_binding,
        } => {
            let target = user_key.display().to_string();
            #[cfg(feature = "tpm2")]
            {
                let res: Result<AttestationReport, Error> = (|| {
                    use syna::tpm2;
                    let bundle = tpm2::Tpm2Bundle::from_paths(
                        ek,
                        ek_intermediate,
                        ak_public,
                        makecred,
                        secret,
                        certify,
                        signature,
                        user_key,
                    )?;
                    let opts = tpm2::Tpm2Options {
                        strict_tpm_binding: *strict_tpm_binding,
                        ..Default::default()
                    };
                    tpm2::verify_bundle(&bundle, &cfg, &opts)
                })();
                emit_or_render_error(cli, &target, res)
            }
            #[cfg(not(feature = "tpm2"))]
            {
                let _ = (
                    target,
                    ek,
                    ek_intermediate,
                    ak_public,
                    makecred,
                    secret,
                    certify,
                    signature,
                    user_key,
                    strict_tpm_binding,
                );
                Err(Error::Unimplemented(
                    "tpm2 feature disabled at compile time",
                ))
            }
        }
        #[cfg(feature = "apple_se")]
        Cmd::AppleSe {
            attestation,
            require_biometric,
        } => {
            let target = attestation.display().to_string();
            let res: Result<AttestationReport, Error> = (|| {
                let bytes = std::fs::read(attestation)?;
                let policy = syna::apple_se::ApplePolicy {
                    require_touch: cli.require_touch,
                    require_biometric: *require_biometric,
                };
                syna::apple_se::verify_with_policy(&bytes, &cfg, &policy)
            })();
            emit_or_render_error(cli, &target, res)
        }
        Cmd::Export { family } => {
            use syna::export;
            let mut outcome = match family {
                #[cfg(feature = "yubikey")]
                ExportFamily::YubikeyPiv { slot, out, force } => {
                    export::export_yubikey_piv(slot, out, *force, &cfg)?
                }
                #[cfg(not(feature = "yubikey"))]
                ExportFamily::YubikeyPiv { .. } => {
                    return Err(Error::Unimplemented("yubikey feature disabled"));
                }
                #[cfg(feature = "openpgp")]
                ExportFamily::Openpgp {
                    key_ref,
                    out,
                    force,
                } => export::export_openpgp(key_ref, out, *force, &cfg)?,
                #[cfg(not(feature = "openpgp"))]
                ExportFamily::Openpgp { .. } => {
                    return Err(Error::Unimplemented("openpgp feature disabled"));
                }
                #[cfg(feature = "fido")]
                ExportFamily::FidoSk {
                    key_type,
                    key_name,
                    out,
                    force,
                } => export::export_fido_sk(key_type, key_name.as_deref(), out, *force, &cfg)?,
                #[cfg(not(feature = "fido"))]
                ExportFamily::FidoSk { .. } => {
                    return Err(Error::Unimplemented("fido feature disabled"));
                }
                #[cfg(feature = "tpm2")]
                ExportFamily::Tpm2 {
                    user_handle,
                    out,
                    force,
                } => export::export_tpm2(user_handle, out, *force, &cfg)?,
                #[cfg(not(feature = "tpm2"))]
                ExportFamily::Tpm2 { .. } => {
                    return Err(Error::Unimplemented("tpm2 feature disabled"));
                }
                #[cfg(feature = "apple_se")]
                ExportFamily::AppleSe {
                    keychain_tag,
                    out,
                    force,
                } => export::export_apple_se(keychain_tag, out, *force, &cfg)?,
                #[cfg(not(feature = "apple_se"))]
                ExportFamily::AppleSe { .. } => {
                    return Err(Error::Unimplemented("apple_se feature disabled"));
                }
                #[cfg(feature = "tpm2")]
                ExportFamily::Fafnir {
                    socket,
                    out,
                    force,
                    key,
                } => export::export_fafnir(socket, out, *force, key.as_deref(), &cfg)?,
                #[cfg(not(feature = "tpm2"))]
                ExportFamily::Fafnir { .. } => {
                    return Err(Error::Unimplemented("tpm2 feature disabled"));
                }
            };
            for f in &outcome.files {
                println!("wrote {}", f.display());
            }
            emit(cli, "export", &mut outcome.report)
        }
        Cmd::ListFafnirKeys { socket } => {
            #[cfg(feature = "tpm2")]
            {
                use syna::export;
                let keys = export::list_fafnir_keys(socket)?;
                if cli.is_json() {
                    let arr: Vec<_> = keys
                        .iter()
                        .map(|k| {
                            serde_json::json!({
                                "label": k.label,
                                "ssh_pubkey_line": k.ssh_pubkey_line,
                                "ssh_fingerprint_sha256": format!("SHA256:{}", k.ssh_fingerprint_sha256),
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string(&arr).unwrap());
                } else {
                    for k in &keys {
                        println!(
                            "label={} fingerprint=SHA256:{} ssh={}",
                            k.label, k.ssh_fingerprint_sha256, k.ssh_pubkey_line
                        );
                    }
                }
                // Explicit return: the cfg(not(tpm2)) sibling arm diverges with
                // `return Err(...)`, so a tail expression here would not unify.
                #[allow(clippy::needless_return)]
                return Ok(());
            }
            #[cfg(not(feature = "tpm2"))]
            {
                let _ = socket;
                return Err(Error::Unimplemented("tpm2 feature disabled"));
            }
        }
        Cmd::ListRoots => {
            use sha2::Digest;
            if cli.is_json() {
                let mut arr = Vec::new();
                for r in &cfg.roots.roots {
                    use der::Encode;
                    let der = r
                        .to_der()
                        .map_err(|e| Error::Parse(format!("root encode: {e}")))?;
                    let mut h = sha2::Sha256::new();
                    h.update(&der);
                    arr.push(serde_json::json!({
                        "subject": format!("{}", r.tbs_certificate.subject),
                        "sha256": hex::encode(h.finalize()),
                    }));
                }
                println!("{}", serde_json::to_string(&arr).unwrap());
            } else {
                println!("bundled roots: {}", cfg.roots.roots.len());
                println!("bundled intermediates: {}", cfg.roots.intermediates.len());
                for r in &cfg.roots.roots {
                    use der::Encode;
                    let der = r
                        .to_der()
                        .map_err(|e| Error::Parse(format!("root encode: {e}")))?;
                    let mut h = sha2::Sha256::new();
                    h.update(&der);
                    println!(
                        "  root sha256={} subject={}",
                        hex::encode(h.finalize()),
                        r.tbs_certificate.subject
                    );
                }
            }
            Ok(())
        }
    }
}

fn parse_firmware(s: &str) -> Result<(u8, u8, u8), Error> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Parse(format!(
            "--min-firmware expects X.Y.Z, got {s}"
        )));
    }
    let a = parts[0]
        .parse()
        .map_err(|e| Error::Parse(format!("firmware: {e}")))?;
    let b = parts[1]
        .parse()
        .map_err(|e| Error::Parse(format!("firmware: {e}")))?;
    let c = parts[2]
        .parse()
        .map_err(|e| Error::Parse(format!("firmware: {e}")))?;
    Ok((a, b, c))
}

/// Read a single certificate file as DER, auto-converting from PEM if needed.
/// Returns the FIRST cert in the file when PEM contains multiple blocks; for
/// multi-cert PEM files use [`read_cert_chain_pem`].
fn read_cert_der_any(path: &std::path::Path) -> Result<Vec<u8>, Error> {
    let bytes = std::fs::read(path)?;
    if bytes
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .any(|w| w == b"-----BEGIN CERTIFICATE-----")
    {
        use der::{DecodePem, Encode};
        let cert = x509_cert::Certificate::from_pem(&bytes)
            .map_err(|e| Error::Parse(format!("PEM cert {}: {e}", path.display())))?;
        cert.to_der()
            .map_err(|e| Error::Parse(format!("re-encode DER {}: {e}", path.display())))
    } else {
        Ok(bytes)
    }
}

/// Decode a file (or directory of files) into a leaf-first DER cert chain.
/// Accepts: a single concatenated PEM bundle, a single DER cert, or a
/// directory containing `*.pem` / `*.der` files (sorted by file name).
fn read_cert_chain_any(path: &std::path::Path) -> Result<Vec<Vec<u8>>, Error> {
    if path.is_dir() {
        let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(path)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("pem") | Some("der") | Some("crt") | Some("cer")
                )
            })
            .collect();
        entries.sort();
        let mut out = Vec::new();
        for p in entries {
            let mut chain = read_cert_chain_any(&p)?;
            out.append(&mut chain);
        }
        return Ok(out);
    }
    let bytes = std::fs::read(path)?;
    if bytes
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .any(|w| w == b"-----BEGIN CERTIFICATE-----")
    {
        use der::Encode;
        let certs = syna::roots::parse_pem_bundle(&bytes);
        if certs.is_empty() {
            return Err(Error::Parse(format!(
                "no PEM certificates parsed from {}",
                path.display()
            )));
        }
        let mut out = Vec::with_capacity(certs.len());
        for c in certs {
            let der = c
                .to_der()
                .map_err(|e| Error::Parse(format!("re-encode DER {}: {e}", path.display())))?;
            out.push(der);
        }
        Ok(out)
    } else {
        Ok(vec![bytes])
    }
}

/// Out-path guard: refuse to overwrite an existing non-empty file unless
/// `--force` was given.
fn check_out_path(out: &std::path::Path, force: bool) -> Result<(), Error> {
    match std::fs::metadata(out) {
        Ok(m) if m.is_file() && m.len() > 0 && !force => Err(Error::Parse(format!(
            "refusing to overwrite non-empty {}: pass --force",
            out.display()
        ))),
        Ok(m) if m.is_dir() => Err(Error::Parse(format!(
            "--out {} is a directory",
            out.display()
        ))),
        _ => Ok(()),
    }
}

fn finish_pack(
    bundle: syna::bundle::AttestationBundle,
    out: &std::path::Path,
    json: bool,
) -> Result<(), Error> {
    // Structural check only. Cryptographic verifiability is the user's
    // responsibility (the producer often lacks the trust roots that the
    // remote consumer has). See advisor decision in the slice E commit.
    bundle.validate_consistency()?;
    bundle.validate_v2_invariants()?;
    bundle.write_to(out)?;
    let fp = hex::encode(bundle.fingerprint());
    if json {
        let summary = serde_json::json!({
            "wrote": out.display().to_string(),
            "family": bundle.family,
            "format": bundle.format,
            "fingerprint_sha256": fp,
        });
        let _ = serde_json::to_writer(std::io::stdout(), &summary);
        println!();
    } else {
        println!(
            "wrote {} family={} fingerprint={}",
            out.display(),
            bundle.family,
            fp
        );
    }
    Ok(())
}

/// Reconstruct a WebAuthn `fmt=packed` attestationObject (CBOR) from an
/// OpenSSH `ssh-sk-attest-v01` envelope. Re-derives the COSE algorithm by
/// reading label `3` (alg) from the credential public-key COSE_Key embedded
/// in `authenticator_data`, then encodes the canonical packed map:
///
///     { "fmt": "packed",
///       "attStmt": { "alg": <i64>, "sig": <bytes>, "x5c": [<cert bytes>] },
///       "authData": <bytes> }
///
/// Definite-length byte strings are guaranteed by ciborium's default
/// `Value::Bytes` encoding, so a strict downstream verifier (e.g. webauthn-rs)
/// will accept the reconstruction.
fn reconstruct_packed_attestation_object(envelope_bytes: &[u8]) -> Result<Vec<u8>, Error> {
    use ciborium::value::{Integer, Value as Cbor};
    let env = syna::ssh::parse_sk_attestation(envelope_bytes)?;
    let auth = syna::fido::parse_auth_data(&env.authenticator_data)?;

    // Extract COSE alg (label 3) from the credential pubkey COSE_Key.
    let cose: Cbor = ciborium::de::from_reader(auth.cose_pubkey_cbor.as_slice())
        .map_err(|e| Error::Parse(format!("COSE_Key decode: {e}")))?;
    let map = cose
        .as_map()
        .ok_or_else(|| Error::Parse("COSE_Key is not a CBOR map".into()))?;
    let alg = map
        .iter()
        .find_map(|(k, v)| {
            let ki = k.as_integer().and_then(|i| i64::try_from(i).ok())?;
            if ki == 3 {
                v.as_integer().and_then(|i| i64::try_from(i).ok())
            } else {
                None
            }
        })
        .ok_or_else(|| Error::Parse("COSE_Key missing alg (label 3)".into()))?;

    let attstmt = Cbor::Map(vec![
        (Cbor::Text("alg".into()), Cbor::Integer(Integer::from(alg))),
        (
            Cbor::Text("sig".into()),
            Cbor::Bytes(env.enrollment_sig.clone()),
        ),
        (
            Cbor::Text("x5c".into()),
            Cbor::Array(vec![Cbor::Bytes(env.attestation_cert_der.clone())]),
        ),
    ]);
    let attobj = Cbor::Map(vec![
        (Cbor::Text("fmt".into()), Cbor::Text("packed".into())),
        (Cbor::Text("attStmt".into()), attstmt),
        (
            Cbor::Text("authData".into()),
            Cbor::Bytes(env.authenticator_data.clone()),
        ),
    ]);
    let mut out = Vec::with_capacity(
        env.authenticator_data.len()
            + env.enrollment_sig.len()
            + env.attestation_cert_der.len()
            + 32,
    );
    ciborium::ser::into_writer(&attobj, &mut out)
        .map_err(|e| Error::Parse(format!("CBOR encode attestationObject: {e}")))?;
    Ok(out)
}

fn bundle_pack(family: &BundlePackFamily, json: bool) -> Result<(), Error> {
    use syna::bundle::{AttestationBundle, Payload, Tpm2Payload};
    match family {
        BundlePackFamily::YubikeyPiv {
            leaf,
            intermediate,
            out,
            principal_id,
            force,
        } => {
            check_out_path(out, *force)?;
            let leaf_der = read_cert_der_any(leaf)?;
            let mut intermediates = Vec::with_capacity(intermediate.len());
            for p in intermediate {
                intermediates.push(read_cert_der_any(p)?);
            }
            // Build the canonical (yubikey_piv, HardwareBoundStrong) recipe so
            // the produced bundle is a real v2 op-recipe instance, not an
            // empty-ops shell.
            use syna::recipe::registry::ProofKind;
            let extras_certs: Vec<x509_cert::Certificate> = intermediates
                .iter()
                .map(|d| {
                    use der::Decode;
                    x509_cert::Certificate::from_der(d)
                        .map_err(|e| Error::Parse(format!("intermediate: {e}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let (objects, ops) = syna::yubikey_piv::synthesize_recipe(&leaf_der, &extras_certs)?;
            let mut bundle = AttestationBundle::new(Payload::YubikeyPiv {
                leaf: leaf_der,
                intermediates,
            })
            .with_recipe(
                ProofKind::HardwareBoundStrong,
                syna::bundle::RECIPE_VERSION_CURRENT,
                objects,
                ops,
            )
            .with_created_at_now();
            if let Some(pid) = principal_id {
                bundle = bundle.with_principal(pid.clone());
            }
            finish_pack(bundle, out, json)
        }
        BundlePackFamily::Openpgp {
            leaf,
            intermediate,
            ssh_pubkey,
            out,
            principal_id,
            force,
        } => {
            check_out_path(out, *force)?;
            let leaf_der = read_cert_der_any(leaf)?;
            let mut intermediates = Vec::with_capacity(intermediate.len());
            for p in intermediate {
                intermediates.push(read_cert_der_any(p)?);
            }
            let ssh = match ssh_pubkey {
                Some(p) => Some(std::fs::read_to_string(p)?.trim().to_string()),
                None => None,
            };
            // Slice 5: build the canonical (openpgp, HardwareBoundStrong)
            // recipe so the produced bundle is a real v2 op-recipe instance.
            use syna::recipe::registry::ProofKind;
            let extras_certs: Vec<x509_cert::Certificate> = intermediates
                .iter()
                .map(|d| {
                    use der::Decode;
                    x509_cert::Certificate::from_der(d)
                        .map_err(|e| Error::Parse(format!("intermediate: {e}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let (objects, ops) = syna::openpgp::synthesize_recipe(&leaf_der, &extras_certs)?;
            let mut bundle = AttestationBundle::new(Payload::OpenPgp {
                leaf: leaf_der,
                intermediates,
                ssh_pubkey: ssh,
            })
            .with_recipe(
                ProofKind::HardwareBoundStrong,
                syna::bundle::RECIPE_VERSION_CURRENT,
                objects,
                ops,
            )
            .with_created_at_now();
            if let Some(pid) = principal_id {
                bundle = bundle.with_principal(pid.clone());
            }
            finish_pack(bundle, out, json)
        }
        BundlePackFamily::FidoSk {
            attestation,
            challenge,
            out,
            principal_id,
            force,
        } => {
            check_out_path(out, *force)?;
            let att_bytes = std::fs::read(attestation)?;
            let attestation_object = if syna::ssh::looks_like_sk_attest(&att_bytes) {
                reconstruct_packed_attestation_object(&att_bytes)?
            } else {
                att_bytes
            };
            let challenge_bytes = std::fs::read(challenge)?;
            // Slice 6: synthesize the canonical (fido_sk, HardwareBoundStrong)
            // op-recipe so the emitted .syna is a real v2 instance.
            use syna::recipe::registry::ProofKind;
            let opts = syna::fido::FidoOptions {
                challenge: Some(challenge_bytes.clone()),
                force_root: None,
                expect_aaguid_hex: None,
            };
            let (objects, ops) = syna::fido::synthesize_recipe(&attestation_object, &opts)?;
            let mut bundle = AttestationBundle::new(Payload::FidoSk {
                attestation_object,
                challenge: challenge_bytes,
            })
            .with_recipe(
                ProofKind::HardwareBoundStrong,
                syna::bundle::RECIPE_VERSION_CURRENT,
                objects,
                ops,
            )
            .with_created_at_now();
            if let Some(pid) = principal_id {
                bundle = bundle.with_principal(pid.clone());
            }
            finish_pack(bundle, out, json)
        }
        BundlePackFamily::NitrokeyFido {
            attestation,
            challenge,
            out,
            principal_id,
            force,
        } => {
            check_out_path(out, *force)?;
            let att_bytes = std::fs::read(attestation)?;
            if syna::ssh::looks_like_sk_attest(&att_bytes) {
                return Err(Error::Unimplemented(
                    "bundle pack nitrokey-fido: ssh-sk-attest-v01 envelope reconstruction is not \
                     yet implemented. Pass a raw WebAuthn attestationObject.",
                ));
            }
            let challenge_bytes = std::fs::read(challenge)?;
            // Slice 6: synthesize the canonical (nitrokey_fido,
            // HardwareBoundStrong) op-recipe pinned to the SoloKeys/Nitrokey
            // root set.
            use syna::recipe::registry::ProofKind;
            let opts = syna::fido::FidoOptions {
                challenge: Some(challenge_bytes.clone()),
                force_root: Some(syna::fido::AttestationRoot::SoloKeysNitrokey),
                expect_aaguid_hex: None,
            };
            let (objects, ops) = syna::fido::synthesize_recipe(&att_bytes, &opts)?;
            let mut bundle = AttestationBundle::new(Payload::NitrokeyFido {
                attestation_object: att_bytes,
                challenge: challenge_bytes,
            })
            .with_recipe(
                ProofKind::HardwareBoundStrong,
                syna::bundle::RECIPE_VERSION_CURRENT,
                objects,
                ops,
            )
            .with_created_at_now();
            if let Some(pid) = principal_id {
                bundle = bundle.with_principal(pid.clone());
            }
            finish_pack(bundle, out, json)
        }
        BundlePackFamily::Tpm2 {
            ek,
            ek_intermediate,
            ak_public,
            makecred,
            secret,
            certify,
            signature,
            user_key,
            hash_alg,
            strict_binding,
            out,
            principal_id,
            force,
        } => {
            check_out_path(out, *force)?;
            let ek_der = read_cert_der_any(ek)?;
            let mut ek_intermediates = Vec::with_capacity(ek_intermediate.len());
            for p in ek_intermediate {
                ek_intermediates.push(serde_bytes::ByteBuf::from(read_cert_der_any(p)?));
            }
            let ak_public_bytes = std::fs::read(ak_public)?;
            let makecred_bytes = std::fs::read(makecred)?;
            let secret_bytes = std::fs::read(secret)?;
            let certify_bytes = std::fs::read(certify)?;
            let signature_bytes = std::fs::read(signature)?;
            let user_key_bytes = std::fs::read(user_key)?;
            let payload = Tpm2Payload {
                ek_cert: ek_der.clone(),
                ek_intermediates,
                ak_public: ak_public_bytes.clone(),
                makecred: makecred_bytes.clone(),
                secret: secret_bytes.clone(),
                certify: certify_bytes.clone(),
                signature: signature_bytes.clone(),
                user_key: user_key_bytes.clone(),
                hash_alg: hash_alg.clone(),
                strict_binding: *strict_binding,
            };
            // Synthesize the canonical TPM2 op recipe so the produced bundle is
            // a real v2 op-recipe instance, not an empty-ops shell.
            use syna::recipe::registry::ProofKind;
            let tpm_bundle = syna::tpm2::Tpm2Bundle {
                ek_cert_der: ek_der,
                ek_intermediates: ek_intermediate
                    .iter()
                    .map(|p| read_cert_der_any(p))
                    .collect::<Result<Vec<_>, _>>()?,
                ak_public_tpm2b: ak_public_bytes,
                make_credential_blob: makecred_bytes,
                recovered_secret: secret_bytes,
                certify: certify_bytes,
                signature: signature_bytes,
                user_key_tpm2b: user_key_bytes,
            };
            let opts = syna::tpm2::Tpm2Options {
                strict_tpm_binding: *strict_binding,
                ..Default::default()
            };
            let (objects, ops) = syna::tpm2::synthesize_recipe(&tpm_bundle, &opts)?;
            let mut bundle = AttestationBundle::new(Payload::Tpm2(payload))
                .with_recipe(
                    ProofKind::HardwareBoundStructural,
                    syna::bundle::RECIPE_VERSION_CURRENT,
                    objects,
                    ops,
                )
                .with_created_at_now();
            if let Some(pid) = principal_id {
                bundle = bundle.with_principal(pid.clone());
            }
            finish_pack(bundle, out, json)
        }
        BundlePackFamily::AppleSe {
            chain,
            out,
            principal_id,
            force,
            claim_strong,
        } => {
            use syna::recipe::registry::ProofKind;
            check_out_path(out, *force)?;
            let chain_ders = read_cert_chain_any(chain)?;
            if chain_ders.is_empty() {
                return Err(Error::Parse(
                    "bundle pack apple-se: --chain produced 0 certificates".into(),
                ));
            }
            let proof_kind = if *claim_strong {
                ProofKind::HardwareBoundStrong
            } else {
                ProofKind::HardwareBoundStructural
            };
            let mut bundle = AttestationBundle::new(Payload::AppleSe {
                chain: chain_ders.clone(),
            })
            .with_created_at_now();
            // Synthesize the same op-recipe verify uses, so the packed
            // bundle's `proof_kind` field reflects what the verifier will
            // execute. objects[0] = leaf DER, objects[1..] = intermediates.
            let mut intermediates_refs = Vec::with_capacity(chain_ders.len().saturating_sub(1));
            for i in 1..chain_ders.len() {
                intermediates_refs.push(syna::recipe::ops::ObjectRef(i as u32));
            }
            let chain_op = syna::recipe::ops::Op::X509Chain {
                leaf: syna::recipe::ops::ObjectRef(0),
                intermediates: intermediates_refs,
                to_root_set: "apple-app-attestation-root".into(),
            };
            bundle = bundle.with_recipe(
                proof_kind,
                syna::bundle::RECIPE_VERSION_CURRENT,
                chain_ders,
                vec![chain_op],
            );
            if let Some(pid) = principal_id {
                bundle = bundle.with_principal(pid.clone());
            }
            finish_pack(bundle, out, json)
        }
        BundlePackFamily::U2f {
            register_response,
            application_param,
            app_id,
            challenge_param,
            challenge,
            out,
            principal_id,
            force,
        } => {
            #[cfg(feature = "fido")]
            {
                use syna::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
                use syna::recipe::registry::ProofKind;
                check_out_path(out, *force)?;
                let rr = std::fs::read(register_response)?;
                let parsed = syna::u2f::parse_register_response(&rr)?;

                let app_param: [u8; 32] = match (application_param, app_id) {
                    (Some(p), None) => {
                        let b = std::fs::read(p)?;
                        if b.len() != 32 {
                            return Err(Error::Parse(format!(
                                "bundle pack u2f: --application-param must be 32 bytes (got {})",
                                b.len()
                            )));
                        }
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&b);
                        a
                    }
                    (None, Some(s)) => syna::u2f::hash_param(s.as_bytes()),
                    (None, None) => {
                        return Err(Error::Parse(
                            "bundle pack u2f: provide --application-param OR --app-id".into(),
                        ));
                    }
                    (Some(_), Some(_)) => unreachable!("clap conflicts_with"),
                };

                let chal_param: [u8; 32] = match (challenge_param, challenge) {
                    (Some(p), None) => {
                        let b = std::fs::read(p)?;
                        if b.len() != 32 {
                            return Err(Error::Parse(format!(
                                "bundle pack u2f: --challenge-param must be 32 bytes (got {})",
                                b.len()
                            )));
                        }
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&b);
                        a
                    }
                    (None, Some(p)) => {
                        let b = std::fs::read(p)?;
                        syna::u2f::hash_param(&b)
                    }
                    (None, None) => {
                        return Err(Error::Parse(
                            "bundle pack u2f: provide --challenge-param OR --challenge".into(),
                        ));
                    }
                    (Some(_), Some(_)) => unreachable!("clap conflicts_with"),
                };

                let (objects, ops) =
                    syna::u2f::synthesize_recipe(&parsed, &app_param, &chal_param)?;

                let mut bundle = AttestationBundle::new(Payload::U2f {
                    register_response: rr,
                    application_param: app_param.to_vec(),
                    challenge_param: chal_param.to_vec(),
                })
                .with_recipe(
                    ProofKind::HardwareBoundStructural,
                    RECIPE_VERSION_CURRENT,
                    objects,
                    ops,
                )
                .with_created_at_now();
                if let Some(pid) = principal_id {
                    bundle = bundle.with_principal(pid.clone());
                }
                finish_pack(bundle, out, json)
            }
            #[cfg(not(feature = "fido"))]
            {
                let _ = (
                    register_response,
                    application_param,
                    app_id,
                    challenge_param,
                    challenge,
                    out,
                    principal_id,
                    force,
                );
                Err(Error::Unimplemented("fido feature disabled"))
            }
        }
        BundlePackFamily::SmartCardHsm {
            cvc_chain,
            out,
            principal_id,
            force,
        } => {
            use syna::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
            use syna::recipe::registry::ProofKind;
            check_out_path(out, *force)?;
            let bytes = std::fs::read(cvc_chain)?;
            // The bundle carries the raw CVC chain in its payload; objects/ops
            // are empty because CVC verification is native (not X.509-op-shaped)
            // and runs via smartcard_hsm::verify_chain, to which
            // recipe::interp::execute_bundle routes smartcard_hsm bundles.
            let mut bundle = AttestationBundle::new(Payload::SmartCardHsm { cvc_chain: bytes })
                .with_recipe(
                    ProofKind::HardwareBoundStructural,
                    RECIPE_VERSION_CURRENT,
                    vec![],
                    vec![],
                )
                .with_created_at_now();
            if let Some(pid) = principal_id {
                bundle = bundle.with_principal(pid.clone());
            }
            finish_pack(bundle, out, json)
        }
        BundlePackFamily::YubiHsm {
            leaf,
            intermediate,
            out,
            principal_id,
            force,
        } => {
            #[cfg(feature = "yubikey")]
            {
                use syna::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
                use syna::recipe::registry::ProofKind;
                check_out_path(out, *force)?;
                let leaf_der = read_cert_der_any(leaf)?;
                let mut intermediates = Vec::with_capacity(intermediate.len());
                for p in intermediate {
                    intermediates.push(read_cert_der_any(p)?);
                }
                let (objects, ops) = syna::yubihsm::synthesize_recipe(&leaf_der, &intermediates)?;
                let mut bundle = AttestationBundle::new(Payload::YubiHsm {
                    leaf: leaf_der,
                    intermediates,
                })
                .with_recipe(
                    ProofKind::HardwareBoundStructural,
                    RECIPE_VERSION_CURRENT,
                    objects,
                    ops,
                )
                .with_created_at_now();
                if let Some(pid) = principal_id {
                    bundle = bundle.with_principal(pid.clone());
                }
                finish_pack(bundle, out, json)
            }
            #[cfg(not(feature = "yubikey"))]
            {
                let _ = (leaf, intermediate, out, principal_id, force);
                Err(Error::Unimplemented("yubikey feature disabled"))
            }
        }
        BundlePackFamily::AndroidKey {
            leaf,
            intermediate,
            out,
            principal_id,
            force,
        } => {
            #[cfg(feature = "android_key")]
            {
                use syna::bundle::{AttestationBundle, Payload, RECIPE_VERSION_CURRENT};
                use syna::recipe::registry::ProofKind;
                check_out_path(out, *force)?;
                let leaf_der = read_cert_der_any(leaf)?;
                let mut intermediates = Vec::with_capacity(intermediate.len());
                for p in intermediate {
                    intermediates.push(read_cert_der_any(p)?);
                }
                // Decide proof_kind by inspecting the leaf's KeyDescription.
                let leaf_cert = <x509_cert::Certificate as der::Decode>::from_der(&leaf_der)
                    .map_err(|e| Error::Parse(format!("android-key leaf parse: {e}")))?;
                let proof_kind = match syna::android_key::decode_key_description(&leaf_cert) {
                    Ok(kd) if kd.attestation_security_level >= 1 => ProofKind::HardwareBoundStrong,
                    _ => ProofKind::HardwareBoundStructural,
                };
                let (objects, ops) =
                    syna::android_key::synthesize_recipe(&leaf_der, &intermediates)?;
                let mut bundle = AttestationBundle::new(Payload::AndroidKey {
                    leaf: leaf_der,
                    intermediates,
                })
                .with_recipe(proof_kind, RECIPE_VERSION_CURRENT, objects, ops)
                .with_created_at_now();
                if let Some(pid) = principal_id {
                    bundle = bundle.with_principal(pid.clone());
                }
                finish_pack(bundle, out, json)
            }
            #[cfg(not(feature = "android_key"))]
            {
                let _ = (leaf, intermediate, out, principal_id, force);
                Err(Error::Unimplemented("android_key feature disabled"))
            }
        }
    }
}

fn dispatch(
    family: Family,
    bytes: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    match family {
        Family::YubikeyPiv => {
            #[cfg(feature = "yubikey")]
            return syna::yubikey_piv::verify(bytes, cfg);
            #[cfg(not(feature = "yubikey"))]
            return Err(Error::Unimplemented("yubikey feature disabled"));
        }
        Family::OpenPgp => {
            #[cfg(feature = "openpgp")]
            return syna::openpgp::verify(bytes, cfg);
            #[cfg(not(feature = "openpgp"))]
            return Err(Error::Unimplemented("openpgp feature disabled"));
        }
        Family::FidoSk => {
            #[cfg(feature = "fido")]
            return syna::fido::verify(bytes, cfg, &syna::fido::FidoOptions::default());
            #[cfg(not(feature = "fido"))]
            return Err(Error::Unimplemented("fido feature disabled"));
        }
        Family::NitrokeyFido => {
            #[cfg(feature = "fido")]
            return syna::nitrokey::verify(bytes, cfg, None, None);
            #[cfg(not(feature = "fido"))]
            return Err(Error::Unimplemented("fido feature disabled"));
        }
        Family::Tpm2 => {
            #[cfg(feature = "tpm2")]
            return syna::tpm2::verify(bytes, cfg);
            #[cfg(not(feature = "tpm2"))]
            return Err(Error::Unimplemented("tpm2 feature disabled"));
        }
        #[cfg(feature = "apple_se")]
        Family::AppleSecureEnclave => syna::apple_se::verify(bytes, cfg),
        // U2F has no single-blob legacy path: the verifier needs the
        // register response plus 32-byte application_param + challenge_param,
        // which are only carried in a `.syna` bundle (Payload::U2f).
        Family::U2f => {
            let _ = bytes;
            let _ = cfg;
            Err(Error::Unimplemented(
                "u2f: use a .syna bundle (`syna bundle pack u2f ...`)",
            ))
        }
        Family::YubiHsm => {
            #[cfg(feature = "yubikey")]
            {
                syna::yubihsm::verify(bytes, cfg)
            }
            #[cfg(not(feature = "yubikey"))]
            {
                let _ = (bytes, cfg);
                Err(Error::Unimplemented("yubikey feature disabled"))
            }
        }
        Family::SmartCardHsm => {
            // No legacy single-blob input format defined for CVC
            // chains; use a `.syna` bundle (`syna bundle pack
            // smartcard-hsm ...`).
            let _ = (bytes, cfg);
            Err(Error::Unimplemented(
                "smartcard-hsm: use a .syna bundle (`syna bundle pack smartcard-hsm ...`)",
            ))
        }
        #[cfg(feature = "android_key")]
        Family::AndroidKey => syna::android_key::verify(bytes, cfg),
    }
}
