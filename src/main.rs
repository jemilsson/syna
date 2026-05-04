use clap::{Parser, Subcommand};
use key_attestation_verifier::{Error, RequiredPubkey, VerifierConfig};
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

    #[command(subcommand)]
    cmd: Cmd,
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
        #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value = "true", action = clap::ArgAction::Set)]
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
    },
    NitrokeyFido {
        attestation: PathBuf,
        #[arg(long)]
        intermediate: Option<PathBuf>,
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
        attestation: PathBuf,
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
    cfg.fido_mds = cli.fido_mds.clone();

    match &cli.cmd {
        Cmd::Verify { path } => {
            let bytes = std::fs::read(path)?;
            let family = key_attestation_verifier::autodetect::detect(&bytes)?;
            tracing::info!(?family, "autodetected");
            Err(Error::Unimplemented("verify dispatch (Stage B)"))
        }
        Cmd::ListRoots => {
            println!("bundled roots: {}", cfg.roots.roots.len());
            println!("bundled intermediates: {}", cfg.roots.intermediates.len());
            Ok(())
        }
        Cmd::YubikeyPiv {
            leaf,
            intermediate,
            require_touch,
            min_firmware,
            require_fips,
        } => {
            cfg.policy.require_touch = *require_touch;
            cfg.policy.require_fips = *require_fips;
            if let Some(s) = min_firmware {
                cfg.policy.min_firmware = Some(parse_version(s)?);
            }
            let bytes = std::fs::read(leaf)?;
            let extras = load_intermediate(intermediate.as_deref())?;
            let report = key_attestation_verifier::yubikey_piv::verify_with_intermediate(
                &bytes, &extras, &cfg,
            )?;
            emit_report(cli.json, &report)
        }
        Cmd::Openpgp {
            leaf,
            intermediate,
            ssh_pubkey,
            key_reference: _,
            require_touch,
            require_generated_on_card,
            allow_imported,
            min_firmware,
        } => {
            cfg.policy.require_touch = *require_touch;
            cfg.policy.require_generated_on_card = *require_generated_on_card;
            cfg.policy.allow_imported = *allow_imported;
            if let Some(s) = min_firmware {
                cfg.policy.min_firmware = Some(parse_version(s)?);
            }
            if let Some(p) = ssh_pubkey {
                let line = std::fs::read_to_string(p)?;
                cfg.require_pubkey_matches =
                    Some(key_attestation_verifier::RequiredPubkey::SshLine(
                        line.lines().next().unwrap_or("").trim().to_string(),
                    ));
            }
            let bytes = std::fs::read(leaf)?;
            let extras = load_intermediate(intermediate.as_deref())?;
            let report =
                key_attestation_verifier::openpgp::verify_with_intermediate(&bytes, &extras, &cfg)?;
            emit_report(cli.json, &report)
        }
        _ => Err(Error::Unimplemented("subcommand body (Stage B)")),
    }
}

fn emit_report(
    json: bool,
    report: &key_attestation_verifier::AttestationReport,
) -> Result<(), Error> {
    if json {
        let _ = serde_json::to_writer(std::io::stdout(), report);
        println!();
    } else {
        println!(
            "family={:?} trusted={} policy_ok={}",
            report.family, report.trusted, report.policy_ok
        );
    }
    Ok(())
}

fn parse_version(s: &str) -> Result<(u8, u8, u8), Error> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Parse(format!("version: expected X.Y.Z, got {s}")));
    }
    let a = parts[0]
        .parse()
        .map_err(|e| Error::Parse(format!("version major: {e}")))?;
    let b = parts[1]
        .parse()
        .map_err(|e| Error::Parse(format!("version minor: {e}")))?;
    let c = parts[2]
        .parse()
        .map_err(|e| Error::Parse(format!("version patch: {e}")))?;
    Ok((a, b, c))
}

fn load_intermediate(path: Option<&std::path::Path>) -> Result<Vec<x509_cert::Certificate>, Error> {
    let Some(p) = path else {
        return Ok(Vec::new());
    };
    let bytes = std::fs::read(p)?;
    Ok(key_attestation_verifier::roots::parse_pem_bundle(&bytes))
}
