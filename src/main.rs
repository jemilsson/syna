use clap::{Parser, Subcommand};
use key_attestation_verifier::{
    autodetect, json::JsonReport, AttestationReport, Error, Family, RequiredPubkey, VerifierConfig,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "key-attestation-verifier", version, about)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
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
    /// Require user verification (PIN/biometric/UV bit) on the attested key,
    /// in addition to (or independent of) `--require-touch`.
    #[arg(long, global = true)]
    require_user_verification: bool,

    /// Lenient mode: accept v2 bundles whose (family, proof_kind) has no
    /// entry in the verdict requirements registry, downgraded to an
    /// `Unproven` verdict. Off by default (strict).
    #[arg(long, global = true)]
    allow_unknown_recipe: bool,

    /// Test-only short-circuit. Honored ONLY when the `test-stubs` Cargo feature
    /// is enabled (never in release builds shipped to users). When enabled,
    /// honors `KAV_TEST_FORCE_OK=1` (always succeed) and `KAV_TEST_FORCE_FAIL=1`
    /// (always fail), bypassing all attestation logic.
    #[arg(long, global = true, hide = true)]
    test_mode: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum BundleSub {
    /// Print a structured summary of the bundle (format, family, sizes).
    Inspect { path: PathBuf },
    /// Print the canonical SHA-256 bundle fingerprint as hex.
    Fingerprint { path: PathBuf },
}

#[derive(Subcommand)]
enum Cmd {
    Verify {
        path: PathBuf,
    },
    YubikeyPiv {
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Option<PathBuf>,
        #[arg(long)]
        require_touch: bool,
        #[arg(long)]
        min_firmware: Option<String>,
        #[arg(long)]
        require_fips: bool,
    },
    Openpgp {
        leaf: PathBuf,
        #[arg(long)]
        intermediate: Option<PathBuf>,
        #[arg(long)]
        ssh_pubkey: Option<PathBuf>,
        #[arg(long)]
        key_reference: Option<String>,
        #[arg(long)]
        require_touch: bool,
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "true",
            default_value = "true",
            action = clap::ArgAction::Set
        )]
        require_generated_on_card: bool,
        #[arg(long)]
        allow_imported: bool,
        #[arg(long)]
        min_firmware: Option<String>,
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
    /// Read-only debug helpers for `.kavb` CBOR bundles.
    Bundle {
        #[command(subcommand)]
        sub: BundleSub,
    },
    #[cfg(feature = "apple_se")]
    AppleSe {
        attestation: PathBuf,
        #[arg(long)]
        require_touch: bool,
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
}

fn emit_report(
    json: bool,
    report: &key_attestation_verifier::AttestationReport,
) -> Result<(), Error> {
    if json {
        let _ = serde_json::to_writer_pretty(std::io::stdout(), report);
        println!();
    } else {
        println!(
            "family={:?} trusted={} policy_ok={} details={}",
            report.family, report.trusted, report.policy_ok, report.details
        );
        for e in &report.errors {
            eprintln!("warning: {e}");
        }
    }
    if !report.trusted {
        return Err(Error::RootNotTrusted);
    }
    Ok(())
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

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    #[cfg(feature = "test-stubs")]
    if cli.test_mode {
        if std::env::var("KAV_TEST_FORCE_FAIL").ok().as_deref() == Some("1") {
            eprintln!("test-stubs: KAV_TEST_FORCE_FAIL=1 -> exiting nonzero");
            return ExitCode::from(2);
        }
        if std::env::var("KAV_TEST_FORCE_OK").ok().as_deref() == Some("1") {
            if cli.json {
                println!("{{\"trusted\":true,\"policy_ok\":true,\"test_stub\":true}}");
            } else {
                println!("test-stubs: KAV_TEST_FORCE_OK=1 -> verification short-circuited OK");
            }
            return ExitCode::SUCCESS;
        }
        eprintln!("test-stubs: --test-mode requires KAV_TEST_FORCE_OK=1 or KAV_TEST_FORCE_FAIL=1");
        return ExitCode::from(2);
    }

    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if cli.json {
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
        Ok(key_attestation_verifier::roots::parse_pem_bundle(&bytes))
    } else {
        use der::Decode;
        let c = x509_cert::Certificate::from_der(&bytes)
            .map_err(|e| Error::Parse(format!("intermediate DER: {e}")))?;
        Ok(vec![c])
    }
}

fn emit(cli: &Cli, report: &AttestationReport) -> Result<(), Error> {
    if cli.json {
        let env = JsonReport::from_report(report);
        serde_json::to_writer(std::io::stdout(), &env)
            .map_err(|e| Error::Io(format!("json write: {e}")))?;
        println!();
    } else {
        println!(
            "family={:?} trusted={} policy_ok={} errors={:?}",
            report.family, report.trusted, report.policy_ok, report.errors
        );
    }
    if !report.trusted {
        return Err(Error::RootNotTrusted);
    }
    if !report.policy_ok {
        return Err(Error::PolicyViolation {
            reason: "policy checks failed".into(),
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
    cfg.fetch_intermediates = cli.fetch_intermediates && !cli.no_online;
    cfg.no_online = cli.no_online;
    if let Some(s) = &cli.require_pubkey_matches {
        cfg.require_pubkey_matches = Some(parse_required_pubkey(s)?);
    }
    cfg.policy.require_user_verification = cli.require_user_verification;
    cfg.fido_mds = cli.fido_mds.clone();
    cfg.allow_unknown_recipe = cli.allow_unknown_recipe;

    match &cli.cmd {
        Cmd::Verify { path } => {
            let bytes = std::fs::read(path)?;
            if key_attestation_verifier::bundle::looks_like_bundle(&bytes) {
                let bundle =
                    key_attestation_verifier::bundle::AttestationBundle::from_cbor(&bytes)?;
                tracing::info!(family = %bundle.family, format = %bundle.format, "kavb bundle");
                let report =
                    key_attestation_verifier::recipe::interp::execute_bundle(&bundle, &cfg)?;
                return emit(cli, &report);
            }
            let family = autodetect::detect(&bytes)?;
            tracing::info!(?family, "autodetected");
            let report = dispatch(family, &bytes, &cfg)?;
            emit(cli, &report)
        }
        Cmd::Bundle { sub } => match sub {
            BundleSub::Inspect { path } => {
                let bundle = key_attestation_verifier::bundle::AttestationBundle::read_from(path)?;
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
                if cli.json {
                    serde_json::to_writer_pretty(std::io::stdout(), &summary)
                        .map_err(|e| Error::Io(format!("inspect json: {e}")))?;
                    println!();
                } else {
                    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
                }
                Ok(())
            }
            BundleSub::Fingerprint { path } => {
                let bundle = key_attestation_verifier::bundle::AttestationBundle::read_from(path)?;
                println!("{}", hex::encode(bundle.fingerprint()));
                Ok(())
            }
        },
        Cmd::YubikeyPiv {
            leaf,
            intermediate,
            require_touch,
            min_firmware,
            require_fips,
        } => {
            let bytes = std::fs::read(leaf)?;
            cfg.policy.require_touch = *require_touch;
            cfg.policy.require_fips = *require_fips;
            if let Some(v) = min_firmware {
                cfg.policy.min_firmware = parse_firmware(v).map(Some)?;
            }
            let extras = read_intermediates(intermediate.as_ref())?;
            #[cfg(feature = "yubikey")]
            let report =
                key_attestation_verifier::yubikey_piv::verify_with_extras(&bytes, &extras, &cfg)?;
            #[cfg(not(feature = "yubikey"))]
            let report = {
                let _ = (bytes, extras);
                return Err(Error::Unimplemented("yubikey feature disabled"));
            };
            emit(cli, &report)
        }
        Cmd::Openpgp {
            leaf,
            intermediate,
            ssh_pubkey: _,
            key_reference: _,
            require_touch,
            require_generated_on_card,
            allow_imported,
            min_firmware,
        } => {
            let bytes = std::fs::read(leaf)?;
            cfg.policy.require_touch = *require_touch;
            cfg.policy.require_generated_on_card = *require_generated_on_card;
            cfg.policy.allow_imported = *allow_imported;
            if let Some(v) = min_firmware {
                cfg.policy.min_firmware = parse_firmware(v).map(Some)?;
            }
            let _extras = read_intermediates(intermediate.as_ref())?;
            #[cfg(feature = "openpgp")]
            let report = key_attestation_verifier::openpgp::verify(&bytes, &cfg)?;
            #[cfg(not(feature = "openpgp"))]
            let report = return Err(Error::Unimplemented("openpgp feature disabled"));
            emit(cli, &report)
        }
        Cmd::Age {
            recipient,
            attestation,
            intermediate: _,
        } => {
            let path = match attestation {
                Some(p) => p,
                None => {
                    let kind =
                        key_attestation_verifier::age::sniff(recipient).ok_or_else(|| {
                            Error::Parse(format!("not an age recipient: {recipient}"))
                        })?;
                    return Err(key_attestation_verifier::age::bare_recipient_error(kind));
                }
            };
            let bytes = std::fs::read(path)?;
            let report = key_attestation_verifier::age::verify(recipient, &bytes, &cfg)?;
            emit(cli, &report)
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
                let chain = key_attestation_verifier::aia::fetch_chain(&leaf, cfg.no_online)?;
                if cli.json {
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
            if let Some(p) = intermediate {
                let bytes = std::fs::read(p)?;
                cfg.roots
                    .intermediates
                    .extend(key_attestation_verifier::roots::parse_pem_bundle(&bytes));
            }
            let bytes = std::fs::read(attestation)?;
            let challenge_bytes = match challenge {
                Some(p) => Some(std::fs::read(p)?),
                None => None,
            };
            let opts = key_attestation_verifier::fido::FidoOptions {
                challenge: challenge_bytes,
                force_root: None,
                expect_aaguid_hex: expect_aaguid.clone(),
            };
            let report = key_attestation_verifier::fido::verify(&bytes, &cfg, &opts)?;
            emit_report(cli.json, &report)
        }
        Cmd::NitrokeyFido {
            attestation,
            intermediate,
            expect_aaguid,
            challenge,
        } => {
            if let Some(p) = intermediate {
                let bytes = std::fs::read(p)?;
                cfg.roots
                    .intermediates
                    .extend(key_attestation_verifier::roots::parse_pem_bundle(&bytes));
            }
            let bytes = std::fs::read(attestation)?;
            let challenge_bytes = match challenge {
                Some(p) => Some(std::fs::read(p)?),
                None => None,
            };
            let report = key_attestation_verifier::nitrokey::verify(
                &bytes,
                &cfg,
                challenge_bytes.as_deref(),
                expect_aaguid.as_deref(),
            )?;
            emit_report(cli.json, &report)
        }
        Cmd::Tpm2 {
            ek,
            ak_public,
            makecred,
            secret,
            certify,
            signature,
            user_key,
            strict_tpm_binding,
        } => {
            #[cfg(feature = "tpm2")]
            {
                use key_attestation_verifier::tpm2;
                let bundle = tpm2::Tpm2Bundle::from_paths(
                    ek, ak_public, makecred, secret, certify, signature, user_key,
                )?;
                let opts = tpm2::Tpm2Options {
                    strict_tpm_binding: *strict_tpm_binding,
                    ..Default::default()
                };
                let report = tpm2::verify_bundle(&bundle, &cfg, &opts)?;
                if cli.json {
                    let _ = serde_json::to_writer(std::io::stdout(), &report);
                    println!();
                } else {
                    println!(
                        "tpm2 trusted={} policy_ok={} details={}",
                        report.trusted, report.policy_ok, report.details
                    );
                }
                Ok(())
            }
            #[cfg(not(feature = "tpm2"))]
            {
                let _ = (
                    ek,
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
            require_touch,
            require_biometric,
        } => {
            let bytes = std::fs::read(attestation)?;
            let policy = key_attestation_verifier::apple_se::ApplePolicy {
                require_touch: *require_touch,
                require_biometric: *require_biometric,
            };
            let report =
                key_attestation_verifier::apple_se::verify_with_policy(&bytes, &cfg, &policy)?;
            if cli.json {
                serde_json::to_writer(std::io::stdout(), &report)
                    .map_err(|e| Error::Parse(e.to_string()))?;
                println!();
            } else {
                println!(
                    "trusted={} policy_ok={} family={:?}",
                    report.trusted, report.policy_ok, report.family
                );
            }
            if !report.trusted {
                return Err(Error::RootNotTrusted);
            }
            if !report.policy_ok {
                return Err(Error::PolicyViolation {
                    reason: report.errors.join("; "),
                });
            }
            Ok(())
        }
        Cmd::Export { family } => {
            use key_attestation_verifier::export;
            let outcome = match family {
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
            };
            for f in &outcome.files {
                println!("wrote {}", f.display());
            }
            emit(cli, &outcome.report)
        }
        Cmd::ListRoots => {
            use sha2::Digest;
            if cli.json {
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

fn dispatch(
    family: Family,
    bytes: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    match family {
        Family::YubikeyPiv => {
            #[cfg(feature = "yubikey")]
            return key_attestation_verifier::yubikey_piv::verify(bytes, cfg);
            #[cfg(not(feature = "yubikey"))]
            return Err(Error::Unimplemented("yubikey feature disabled"));
        }
        Family::OpenPgp => {
            #[cfg(feature = "openpgp")]
            return key_attestation_verifier::openpgp::verify(bytes, cfg);
            #[cfg(not(feature = "openpgp"))]
            return Err(Error::Unimplemented("openpgp feature disabled"));
        }
        Family::FidoSk => {
            #[cfg(feature = "fido")]
            return key_attestation_verifier::fido::verify(
                bytes,
                cfg,
                &key_attestation_verifier::fido::FidoOptions::default(),
            );
            #[cfg(not(feature = "fido"))]
            return Err(Error::Unimplemented("fido feature disabled"));
        }
        Family::NitrokeyFido => {
            #[cfg(feature = "fido")]
            return key_attestation_verifier::nitrokey::verify(bytes, cfg, None, None);
            #[cfg(not(feature = "fido"))]
            return Err(Error::Unimplemented("fido feature disabled"));
        }
        Family::Tpm2 => {
            #[cfg(feature = "tpm2")]
            return key_attestation_verifier::tpm2::verify(bytes, cfg);
            #[cfg(not(feature = "tpm2"))]
            return Err(Error::Unimplemented("tpm2 feature disabled"));
        }
        #[cfg(feature = "apple_se")]
        Family::AppleSecureEnclave => key_attestation_verifier::apple_se::verify(bytes, cfg),
    }
}
