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
        #[arg(long, default_value_t = true)]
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
        _ => Err(Error::Unimplemented("subcommand body (Stage B)")),
    }
}
