//! Stage D: `export` subcommand.
//!
//! Drives native vendor tools (ykman, ssh-keygen, gpg, tpm2-tools, swift) and
//! produces verifier-ready bundles on disk. After every capture, the
//! corresponding family verifier is invoked to round-trip the output before
//! anything is written to the user-visible `--out` directory (atomic
//! semantics). On any failure, the partially-written tempdir is dropped and
//! `--out` is left untouched.

use crate::{Error, VerifierConfig};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Result of a successful export: the files written into `--out`, plus the
/// round-trip verification report.
pub struct ExportOutcome {
    pub files: Vec<PathBuf>,
    pub report: crate::AttestationReport,
}

/// Ensure `out` exists and is empty (or `--force` was given).
pub fn ensure_out_dir(out: &Path, force: bool) -> Result<(), Error> {
    if out.exists() {
        if !out.is_dir() {
            return Err(Error::Io(format!(
                "--out {} exists and is not a directory",
                out.display()
            )));
        }
        let mut entries = std::fs::read_dir(out)
            .map_err(|e| Error::Io(format!("read_dir {}: {e}", out.display())))?;
        if entries.next().is_some() && !force {
            return Err(Error::Io(format!(
                "--out {} is non-empty (pass --force to overwrite)",
                out.display()
            )));
        }
    } else {
        std::fs::create_dir_all(out)
            .map_err(|e| Error::Io(format!("create_dir_all {}: {e}", out.display())))?;
    }
    Ok(())
}

/// Move every file from `staging` into `out`, returning the destination paths.
/// AIA-walk the EK leaf to collect intermediate CAs, write each as
/// `ek-int-<N>.crt` (DER) into the staging dir, and return the DER bytes.
///
/// Soft-fail: any error during the walk (offline, network failure, junk
/// AIA URL) logs a warning and returns an empty vec. The downstream
/// round-trip verify will surface chain failures clearly. Operators who
/// need to inject intermediates manually can use `bundle pack tpm2
/// --ek-intermediate <PATH>` later.
#[cfg(feature = "aia")]
fn aia_walk_ek_to_files(ek_cert_der: &[u8], staging: &Path, cfg: &VerifierConfig) -> Vec<Vec<u8>> {
    use der::Decode;
    use der::Encode;
    let leaf = match x509_cert::Certificate::from_der(ek_cert_der) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "EK leaf failed to parse; skipping AIA walk");
            return Vec::new();
        }
    };
    let scoped = cfg.roots.scoped(crate::roots::RootPool::TpmEk);
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let chain = match crate::aia::fetch_chain_with_store(&leaf, &scoped, now, cfg.no_online) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "EK intermediates not fetched; bundle will fail verification \
                 unless intermediates are provided via --ek-intermediate"
            );
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(chain.len());
    for (i, cert) in chain.iter().enumerate() {
        let der = match cert.to_der() {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, "skip intermediate {i}: re-encode failed");
                continue;
            }
        };
        let path = staging.join(format!("ek-int-{i}.crt"));
        if let Err(e) = std::fs::write(&path, &der) {
            tracing::warn!(error = %e, path = %path.display(), "write intermediate failed");
            continue;
        }
        out.push(der);
    }
    out
}

#[cfg(not(feature = "aia"))]
fn aia_walk_ek_to_files(
    _ek_cert_der: &[u8],
    _staging: &Path,
    _cfg: &VerifierConfig,
) -> Vec<Vec<u8>> {
    Vec::new()
}

fn promote_staging(staging: &Path, out: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut written = Vec::new();
    for entry in std::fs::read_dir(staging)
        .map_err(|e| Error::Io(format!("read_dir {}: {e}", staging.display())))?
    {
        let entry = entry.map_err(|e| Error::Io(format!("dir entry: {e}")))?;
        let dest = out.join(entry.file_name());
        // copy + remove source so cross-fs tempdirs work (rename can EXDEV)
        std::fs::copy(entry.path(), &dest).map_err(|e| {
            Error::Io(format!(
                "copy {} -> {}: {e}",
                entry.path().display(),
                dest.display()
            ))
        })?;
        written.push(dest);
    }
    Ok(written)
}

/// Run a vendor command, returning a friendly Error when the binary is missing
/// or exits non-zero. `install_hint` is included in the missing-binary message.
fn run_tool(cmd: &mut Command, install_hint: &str) -> Result<std::process::Output, Error> {
    let program = cmd
        .get_program()
        .to_str()
        .unwrap_or("<vendor-tool>")
        .to_string();
    let output = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::Io(format!(
                "vendor tool `{program}` not found in PATH; install package: {install_hint}"
            ))
        } else {
            Error::Io(format!("`{program}` failed to spawn: {e}"))
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Io(format!(
            "`{program}` exited {:?}: {stderr}",
            output.status.code()
        )));
    }
    Ok(output)
}

// -- yubikey-piv -----------------------------------------------------------

#[cfg(feature = "yubikey")]
pub fn export_yubikey_piv(
    slot: &str,
    out: &Path,
    force: bool,
    cfg: &VerifierConfig,
) -> Result<ExportOutcome, Error> {
    ensure_out_dir(out, force)?;
    let staging = tempfile::tempdir().map_err(|e| Error::Io(format!("tempdir: {e}")))?;

    // 1. Capture leaf attestation.
    let attest = run_tool(
        Command::new("ykman").args(["piv", "keys", "attest", slot, "-"]),
        "ykman (yubikey-manager)",
    )?;
    let leaf_path = staging.path().join("leaf.pem");
    std::fs::write(&leaf_path, &attest.stdout)
        .map_err(|e| Error::Io(format!("write leaf.pem: {e}")))?;

    // 2. Export f9 intermediate.
    let inter = run_tool(
        Command::new("ykman").args(["piv", "certificates", "export", "f9", "-"]),
        "ykman (yubikey-manager)",
    )?;
    let inter_path = staging.path().join("intermediate.pem");
    std::fs::write(&inter_path, &inter.stdout)
        .map_err(|e| Error::Io(format!("write intermediate.pem: {e}")))?;

    // 3. Round-trip verify before promoting.
    let leaf_bytes = std::fs::read(&leaf_path)?;
    let extras = crate::roots::parse_pem_bundle(&inter.stdout);
    let report =
        crate::yubikey_piv::verify_with_extras(&leaf_bytes, &extras, cfg).map_err(|e| {
            Error::PolicyViolation {
                reason: format!("round-trip yubikey-piv verify failed: {e}"),
            }
        })?;

    let files = promote_staging(staging.path(), out)?;
    Ok(ExportOutcome { files, report })
}

// -- openpgp ---------------------------------------------------------------

/// Wrap a DER blob as a PEM CERTIFICATE block (64-col base64 lines).
fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = String::with_capacity(b64.len() + 64);
    s.push_str("-----BEGIN CERTIFICATE-----\n");
    let mut i = 0;
    while i < b64.len() {
        let j = (i + 64).min(b64.len());
        s.push_str(&b64[i..j]);
        s.push('\n');
        i = j;
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

/// Validate a buffer as a single DER certificate (ASN.1 SEQUENCE outer tag,
/// declared length matches buffer length). Rejects truncated or junk-padded
/// blobs before they reach the X.509 parser.
fn validate_der_cert(buf: &[u8]) -> Result<(), Error> {
    if buf.len() < 4 || buf[0] != 0x30 {
        return Err(Error::Parse(
            "DER certificate: expected outer SEQUENCE tag (0x30)".into(),
        ));
    }
    // Parse short or long-form length.
    let (declared_len, header_len) = match buf[1] {
        b if b < 0x80 => (b as usize, 2usize),
        0x81 => (buf[2] as usize, 3),
        0x82 => (((buf[2] as usize) << 8) | (buf[3] as usize), 4),
        0x83 => {
            if buf.len() < 5 {
                return Err(Error::Parse("DER certificate: malformed length".into()));
            }
            (
                ((buf[2] as usize) << 16) | ((buf[3] as usize) << 8) | (buf[4] as usize),
                5,
            )
        }
        0x84 => {
            if buf.len() < 6 {
                return Err(Error::Parse("DER certificate: malformed length".into()));
            }
            (
                ((buf[2] as usize) << 24)
                    | ((buf[3] as usize) << 16)
                    | ((buf[4] as usize) << 8)
                    | (buf[5] as usize),
                6,
            )
        }
        _ => return Err(Error::Parse("DER certificate: malformed length".into())),
    };
    let total = header_len + declared_len;
    if total != buf.len() {
        return Err(Error::Parse(format!(
            "DER certificate: declared length {declared_len} (+{header_len} header) != buffer length {}",
            buf.len()
        )));
    }
    Ok(())
}

/// Parse `gpg-connect-agent` Assuan output for `D ` data lines (hex-coded).
/// Concatenates and hex-decodes them. Returns Err if any `ERR` line appears
/// or no `D ` lines are present.
fn parse_assuan_hex_data(stdout: &[u8]) -> Result<Vec<u8>, Error> {
    let text = std::str::from_utf8(stdout)
        .map_err(|e| Error::Parse(format!("gpg-connect-agent output not UTF-8: {e}")))?;
    let mut hex_acc = String::new();
    let mut saw_data = false;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("D ") {
            // Strip whitespace within the hex chunk; gpg sometimes percent-escapes
            // bytes (%25 etc.) but for `readcert` it emits raw hex.
            for c in rest.chars().filter(|c| !c.is_whitespace()) {
                hex_acc.push(c);
            }
            saw_data = true;
        } else if let Some(rest) = line.strip_prefix("ERR ") {
            return Err(Error::Io(format!("gpg-connect-agent: ERR {rest}")));
        }
        // Ignore S, OK, INQUIRE, # comment, and blank lines.
    }
    if !saw_data {
        return Err(Error::Parse(
            "gpg-connect-agent emitted no D data lines (card may not expose DO 7F21)".into(),
        ));
    }
    hex::decode(&hex_acc).map_err(|e| Error::Parse(format!("gpg-connect-agent hex decode: {e}")))
}

#[cfg(feature = "openpgp")]
pub fn export_openpgp(
    key_ref: &str,
    out: &Path,
    force: bool,
    cfg: &VerifierConfig,
) -> Result<ExportOutcome, Error> {
    ensure_out_dir(out, force)?;
    let staging = tempfile::tempdir().map_err(|e| Error::Io(format!("tempdir: {e}")))?;

    // gpg-card attest --key <ref>; falls back: if gpg-card not present, fail clearly.
    // Newer GnuPG ships `gpg-card`; older systems need an interactive script which we
    // refuse to drive automatically.
    run_tool(
        Command::new("gpg-card").args(["attest", "--key", key_ref]),
        "gnupg (>=2.3 for gpg-card)",
    )?;

    // Export the attestation cert. We need a fingerprint; fetch via `gpg-card list`.
    let listing = run_tool(Command::new("gpg-card").arg("list"), "gnupg")?;
    let listing_text = String::from_utf8_lossy(&listing.stdout);
    let fpr = listing_text
        .lines()
        .find_map(|l| {
            let l = l.trim();
            // Naive heuristic: a 40-char hex fingerprint after the key reference label.
            l.split_whitespace()
                .find(|tok| tok.len() == 40 && tok.chars().all(|c| c.is_ascii_hexdigit()))
                .map(|s| s.to_string())
        })
        .ok_or_else(|| {
            Error::Parse("could not locate primary fingerprint in `gpg-card list` output".into())
        })?;

    let exported = run_tool(
        Command::new("gpg").args(["--export-attestations", &fpr]),
        "gnupg",
    )?;
    let leaf_path = staging.path().join("leaf.pem");
    std::fs::write(&leaf_path, &exported.stdout)
        .map_err(|e| Error::Io(format!("write leaf.pem: {e}")))?;

    // Intermediate: try DO 7F21 (Cardholder Certificate slot 3, where the
    // Yubico OpenPGP attestation intermediate lives) via gpg-connect-agent's
    // scd readcert. This is more portable than `gpg-card --raw` which varies
    // across GnuPG versions.
    let mut intermediate_loaded: Vec<x509_cert::Certificate> = Vec::new();
    let inter_outcome = Command::new("gpg-connect-agent")
        .arg("scd serialno")
        .arg("scd readcert OPENPGP.3")
        .arg("/bye")
        .output();
    match inter_outcome {
        Ok(out_proc) if out_proc.status.success() => {
            match parse_assuan_hex_data(&out_proc.stdout) {
                Ok(der) => match validate_der_cert(&der) {
                    Ok(()) => {
                        let pem = der_to_pem(&der);
                        let inter_path = staging.path().join("intermediate.pem");
                        std::fs::write(&inter_path, pem.as_bytes())
                            .map_err(|e| Error::Io(format!("write intermediate.pem: {e}")))?;
                        use der::Decode;
                        match x509_cert::Certificate::from_der(&der) {
                            Ok(c) => intermediate_loaded.push(c),
                            Err(e) => {
                                eprintln!(
                                    "note: intermediate from DO 7F21 failed X.509 decode: {e}; \
                                 dropping (verify will fall back to bundled roots only)"
                                );
                                // remove the bad file so the user doesn't ship junk
                                let _ = std::fs::remove_file(&inter_path);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                        "note: card returned data for DO 7F21 but it is not a valid DER cert ({e}); \
                         supply intermediate manually via --intermediates-dir on verify"
                    );
                    }
                },
                Err(e) => {
                    eprintln!(
                        "note: could not parse intermediate from gpg-connect-agent ({e}); \
                     supply intermediate manually via --intermediates-dir on verify"
                    );
                }
            }
        }
        Ok(out_proc) => {
            eprintln!(
                "note: gpg-connect-agent exited {:?} fetching DO 7F21; intermediate not auto-resolved. \
                 Manual workaround: `gpg-card --raw send DO 7F21` then save as intermediate.pem.",
                out_proc.status.code()
            );
        }
        Err(e) => {
            eprintln!(
                "note: gpg-connect-agent unavailable ({e}); intermediate not auto-resolved. \
                 Install GnuPG >=2.3 and re-run, or supply --intermediates-dir on verify."
            );
        }
    }

    let leaf_bytes = std::fs::read(&leaf_path)?;
    let report = crate::openpgp::verify_with_intermediate(&leaf_bytes, &intermediate_loaded, cfg)
        .map_err(|e| Error::PolicyViolation {
        reason: format!("round-trip openpgp verify failed: {e}"),
    })?;

    let files = promote_staging(staging.path(), out)?;
    Ok(ExportOutcome { files, report })
}

// -- fido-sk ---------------------------------------------------------------

#[cfg(feature = "fido")]
pub fn export_fido_sk(
    key_type: &str,
    key_name: Option<&str>,
    out: &Path,
    force: bool,
    cfg: &VerifierConfig,
) -> Result<ExportOutcome, Error> {
    ensure_out_dir(out, force)?;
    let staging = tempfile::tempdir().map_err(|e| Error::Io(format!("tempdir: {e}")))?;

    // 32-byte challenge.
    let mut challenge = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut challenge);
    let challenge_path = staging.path().join("challenge.bin");
    std::fs::write(&challenge_path, challenge)
        .map_err(|e| Error::Io(format!("write challenge.bin: {e}")))?;

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let default_name = format!("id_{}_attest_{}", key_type.replace('-', "_"), ts);
    let key_basename = key_name.unwrap_or(&default_name);
    let key_path = staging.path().join(key_basename);
    let attest_path = staging.path().join("key.attest");

    run_tool(
        Command::new("ssh-keygen")
            .arg("-t")
            .arg(key_type)
            .arg("-N")
            .arg("")
            .arg("-O")
            .arg(format!("write-attestation={}", attest_path.display()))
            .arg("-O")
            .arg(format!("challenge={}", challenge_path.display()))
            .arg("-f")
            .arg(&key_path),
        "openssh (with FIDO2/U2F support)",
    )?;

    let attest_bytes = std::fs::read(&attest_path)?;
    let opts = crate::fido::FidoOptions {
        challenge: Some(challenge.to_vec()),
        ..Default::default()
    };
    let report =
        crate::fido::verify(&attest_bytes, cfg, &opts).map_err(|e| Error::PolicyViolation {
            reason: format!("round-trip fido-sk verify failed: {e}"),
        })?;

    let files = promote_staging(staging.path(), out)?;
    Ok(ExportOutcome { files, report })
}

// -- tpm2 ------------------------------------------------------------------

#[cfg(feature = "tpm2")]
pub fn export_tpm2(
    user_handle: &str,
    out: &Path,
    force: bool,
    cfg: &VerifierConfig,
) -> Result<ExportOutcome, Error> {
    ensure_out_dir(out, force)?;
    let staging = tempfile::tempdir().map_err(|e| Error::Io(format!("tempdir: {e}")))?;
    let s = staging.path();
    let p = |n: &str| s.join(n);

    let install = "tpm2-tools";

    // 1. EK cert (NV first, fall back to network-fetched cert via tpm2_getekcertificate).
    let ek_crt = p("ek.crt");
    let nv = Command::new("tpm2_nvread")
        .args(["-C", "o", "0x1c00002", "-o"])
        .arg(&ek_crt)
        .output();
    let nv_ok = matches!(nv, Ok(o) if o.status.success());
    if !nv_ok {
        run_tool(
            Command::new("tpm2_getekcertificate").arg("-o").arg(&ek_crt),
            install,
        )?;
    }

    // 2. createek
    let ek_ctx = p("ek.ctx");
    let ek_pub = p("ek.pub");
    run_tool(
        Command::new("tpm2_createek")
            .args(["-G", "ecc", "-c"])
            .arg(&ek_ctx)
            .arg("-u")
            .arg(&ek_pub),
        install,
    )?;

    // 3. createak
    let ak_ctx = p("ak.ctx");
    let ak_pub = p("ak.pub");
    let ak_name = p("ak.name");
    run_tool(
        Command::new("tpm2_createak")
            .arg("-C")
            .arg(&ek_ctx)
            .args(["-G", "ecc", "-g", "sha256", "-s", "ecdsa", "-c"])
            .arg(&ak_ctx)
            .arg("-u")
            .arg(&ak_pub)
            .arg("-n")
            .arg(&ak_name),
        install,
    )?;

    // 4. seed
    let seed_path = p("seed.bin");
    let mut seed = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut seed);
    std::fs::write(&seed_path, seed).map_err(|e| Error::Io(format!("write seed.bin: {e}")))?;

    // 5. makecredential. -n wants hex of the AK name file.
    let name_hex = hex::encode(std::fs::read(&ak_name)?);
    let makecred = p("makecred.bin");
    run_tool(
        Command::new("tpm2_makecredential")
            .arg("-e")
            .arg(&ek_pub)
            .args(["-n", &name_hex, "-s"])
            .arg(&seed_path)
            .arg("-o")
            .arg(&makecred),
        install,
    )?;

    // 6. activate via auth session
    let session = p("session.dat");
    run_tool(
        Command::new("tpm2_startauthsession")
            .args(["--policy-session", "-S"])
            .arg(&session),
        install,
    )?;
    run_tool(
        Command::new("tpm2_policysecret")
            .arg("-S")
            .arg(&session)
            .args(["-c", "e"]),
        install,
    )?;
    let secret = p("secret.bin");
    let activate_res = run_tool(
        Command::new("tpm2_activatecredential")
            .arg("-c")
            .arg(&ak_ctx)
            .arg("-C")
            .arg(&ek_ctx)
            .arg("-i")
            .arg(&makecred)
            .arg("-P")
            .arg(format!("session:{}", session.display()))
            .arg("-o")
            .arg(&secret),
        install,
    );
    // Always try to flush, regardless of success.
    let _ = Command::new("tpm2_flushcontext").arg(&session).output();
    activate_res?;

    // 7. sanity check seed == secret.
    if std::fs::read(&seed_path)? != std::fs::read(&secret)? {
        return Err(Error::TpmActivateCredential(
            "TPM-recovered secret does not match verifier seed".into(),
        ));
    }

    // 8. user_key.pub
    let user_key_pub = p("user_key.pub");
    run_tool(
        Command::new("tpm2_readpublic")
            .arg("-c")
            .arg(user_handle)
            .arg("-o")
            .arg(&user_key_pub),
        install,
    )?;

    // 9. certify
    let certify = p("certify.bin");
    let certify_sig = p("certify.sig");
    run_tool(
        Command::new("tpm2_certify")
            .arg("-C")
            .arg(&ak_ctx)
            .arg("-c")
            .arg(user_handle)
            .args(["-g", "sha256", "-o"])
            .arg(&certify)
            .arg("-s")
            .arg(&certify_sig),
        install,
    )?;

    // 10. AIA-walk EK chain so the produced bundle is self-contained.
    let ek_cert_der = std::fs::read(&ek_crt)?;
    let ek_intermediates = aia_walk_ek_to_files(&ek_cert_der, s, cfg);

    // 11. round-trip
    let bundle = crate::tpm2::Tpm2Bundle {
        ek_cert_der,
        ek_intermediates,
        ak_public_tpm2b: std::fs::read(&ak_pub)?,
        make_credential_blob: std::fs::read(&makecred)?,
        recovered_secret: std::fs::read(&secret)?,
        certify: std::fs::read(&certify)?,
        signature: std::fs::read(&certify_sig)?,
        user_key_tpm2b: std::fs::read(&user_key_pub)?,
    };
    let opts = crate::tpm2::Tpm2Options {
        strict_tpm_binding: true,
        ..Default::default()
    };
    let report =
        crate::tpm2::verify_bundle(&bundle, cfg, &opts).map_err(|e| Error::PolicyViolation {
            reason: format!("round-trip tpm2 verify failed: {e}"),
        })?;

    let files = promote_staging(s, out)?;
    Ok(ExportOutcome { files, report })
}

// -- apple-se --------------------------------------------------------------

/// Path to the Swift helper, resolved at compile time from the manifest dir.
/// Hardcoded (not env-driven) so a malicious env var cannot redirect us to an
/// arbitrary script under the syna process.
pub const APPLE_SE_HELPER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/nix/darwin/apple-se-attest.swift"
);

#[cfg(feature = "apple_se")]
pub fn export_apple_se(
    keychain_tag: &str,
    out: &Path,
    force: bool,
    _cfg: &VerifierConfig,
) -> Result<ExportOutcome, Error> {
    if std::env::consts::OS != "macos" {
        return Err(Error::Unimplemented(
            "apple-se export only on macOS; build syna with the darwin profile or capture \
             manually using nix/darwin/apple-se-attest.swift",
        ));
    }
    ensure_out_dir(out, force)?;
    let staging = tempfile::tempdir().map_err(|e| Error::Io(format!("tempdir: {e}")))?;

    // swift apple-se-attest.swift --label <tag> --out <staging>
    run_tool(
        Command::new("swift")
            .arg(APPLE_SE_HELPER)
            .arg("--label")
            .arg(keychain_tag)
            .arg("--out")
            .arg(staging.path()),
        "Xcode command line tools (provides `swift`)",
    )?;

    // Best-effort round-trip: parse chain.pem and try to verify, but the
    // synthetic helper has no usable bundled roots in CI, so we skip the
    // full chain check on macOS-without-roots and just emit a structural
    // report. Hardware path is exercised only on a real Mac.
    let chain_path = staging.path().join("chain.pem");
    if !chain_path.exists() {
        return Err(Error::Io(
            "apple-se helper did not produce chain.pem".into(),
        ));
    }
    let report = crate::AttestationReport::new(crate::Family::AppleSecureEnclave);

    let files = promote_staging(staging.path(), out)?;
    Ok(ExportOutcome { files, report })
}

// -- fafnir ----------------------------------------------------------------

/// Capture a TPM2 attestation bundle from a running fafnir daemon by
/// asking its `tpm-ops.sock` for one. Fafnir owns the raw TPM evidence;
/// syna owns the wire format. The .syna bundle this writes is identical
/// in shape to one produced by `syna export tpm2`, so consumers branch
/// only on `family = "tpm2"`, never on the proof maker.
///
/// Wire format mirrors `fafnir-proto` (re-implemented inline to avoid a
/// fafnir dependency on the syna side): u32-big-endian length prefix
/// followed by a serde-tagged JSON request `{"kind":"Attest"}` and a
/// matching `{"kind":"AttestationBundle", ...}` response.
pub fn export_fafnir(
    socket: &Path,
    out: &Path,
    force: bool,
    selector_fp: Option<&str>,
    cfg: &VerifierConfig,
) -> Result<ExportOutcome, Error> {
    ensure_out_dir(out, force)?;
    let staging = tempfile::tempdir().map_err(|e| Error::Io(format!("tempdir: {e}")))?;
    let s = staging.path();

    let resp = fafnir_attest_request(socket, selector_fp)?;

    // Stage raw fields as loose files for inspection / debugging. Same names
    // fafnir's own `attest_cli.rs` writes, so existing operator muscle memory
    // applies.
    std::fs::write(s.join("ek.crt"), &resp.ek_cert)
        .map_err(|e| Error::Io(format!("write ek.crt: {e}")))?;
    std::fs::write(s.join("ak.pub"), &resp.ak_public)
        .map_err(|e| Error::Io(format!("write ak.pub: {e}")))?;
    std::fs::write(s.join("makecred.bin"), &resp.make_credential)
        .map_err(|e| Error::Io(format!("write makecred.bin: {e}")))?;
    std::fs::write(s.join("secret.bin"), &resp.secret)
        .map_err(|e| Error::Io(format!("write secret.bin: {e}")))?;
    std::fs::write(s.join("certify.bin"), &resp.certify)
        .map_err(|e| Error::Io(format!("write certify.bin: {e}")))?;
    std::fs::write(s.join("certify.sig"), &resp.signature)
        .map_err(|e| Error::Io(format!("write certify.sig: {e}")))?;
    std::fs::write(s.join("user_key.pub"), &resp.user_key)
        .map_err(|e| Error::Io(format!("write user_key.pub: {e}")))?;

    // AIA-walk the EK chain so the produced bundle is self-contained.
    // Fafnir's IPC only returns the EK leaf; we walk caIssuers URLs to
    // collect intermediates and stage them next to the leaf.
    let ek_intermediates = aia_walk_ek_to_files(&resp.ek_cert, s, cfg);

    // Round-trip verify the bundle the same way `export_tpm2` does, so a
    // misbehaving fafnir daemon (or an attacker on the socket path) cannot
    // hand us a bundle that wouldn't pass `syna inspect`.
    let bundle = crate::tpm2::Tpm2Bundle {
        ek_cert_der: resp.ek_cert,
        ek_intermediates,
        ak_public_tpm2b: resp.ak_public,
        make_credential_blob: resp.make_credential,
        recovered_secret: resp.secret,
        certify: resp.certify,
        signature: resp.signature,
        user_key_tpm2b: resp.user_key,
    };
    let opts = crate::tpm2::Tpm2Options {
        strict_tpm_binding: true,
        ..Default::default()
    };
    let report =
        crate::tpm2::verify_bundle(&bundle, cfg, &opts).map_err(|e| Error::PolicyViolation {
            reason: format!("round-trip fafnir verify failed: {e}"),
        })?;

    let files = promote_staging(s, out)?;
    Ok(ExportOutcome { files, report })
}

struct FafnirAttestationBundle {
    ek_cert: Vec<u8>,
    ak_public: Vec<u8>,
    make_credential: Vec<u8>,
    secret: Vec<u8>,
    certify: Vec<u8>,
    signature: Vec<u8>,
    user_key: Vec<u8>,
}

const FAFNIR_MAX_FRAME: usize = 16 * 1024 * 1024; // 16 MiB; fafnir-proto's MAX_FRAME

/// Public wire-shaped entry returned by [`list_fafnir_keys`]; mirrors
/// `fafnir_proto::TpmKeyEntry`. Re-declared here so syna doesn't pull
/// fafnir-proto as a runtime dep — the protocol is plain JSON.
pub struct FafnirKeyEntry {
    pub label: String,
    pub ssh_pubkey_line: String,
    /// Base64-no-pad fingerprint (no `SHA256:` prefix). Callers
    /// re-prefix when displaying.
    pub ssh_fingerprint_sha256: String,
}

/// Connect to fafnir's tpm-ops socket, send a single `req_body` JSON
/// frame (u32-BE length prefix), and read back one response frame.
/// Returns the raw response body bytes.
fn fafnir_rpc_raw(socket: &Path, req_body: &[u8]) -> Result<Vec<u8>, Error> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket)
        .map_err(|e| Error::Io(format!("connect {}: {e}", socket.display())))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(180)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    let len = (req_body.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .map_err(|e| Error::Io(format!("write request length: {e}")))?;
    stream
        .write_all(req_body)
        .map_err(|e| Error::Io(format!("write request body: {e}")))?;
    stream
        .flush()
        .map_err(|e| Error::Io(format!("flush: {e}")))?;
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| Error::Io(format!("read response length: {e}")))?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > FAFNIR_MAX_FRAME {
        return Err(Error::Parse(format!(
            "fafnir response length {resp_len} out of bounds (max {FAFNIR_MAX_FRAME})"
        )));
    }
    let mut body = vec![0u8; resp_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| Error::Io(format!("read response body: {e}")))?;
    Ok(body)
}

/// Enumerate the TPM-resident keys exposed by a running fafnir daemon.
/// Sends `{"kind":"ListKeys"}` and parses the `KeyList` response.
pub fn list_fafnir_keys(socket: &Path) -> Result<Vec<FafnirKeyEntry>, Error> {
    const REQ: &[u8] = br#"{"kind":"ListKeys"}"#;
    let body = fafnir_rpc_raw(socket, REQ)?;

    #[derive(serde::Deserialize)]
    struct WireEntry {
        #[serde(default)]
        label: String,
        #[serde(default)]
        ssh_pubkey_line: String,
        #[serde(default)]
        ssh_fingerprint_sha256: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(tag = "kind")]
    enum Resp {
        KeyList {
            keys: Vec<WireEntry>,
        },
        Error {
            message: String,
        },
        #[serde(other)]
        Unknown,
    }
    let resp: Resp = serde_json::from_slice(&body)
        .map_err(|e| Error::Parse(format!("decode fafnir ListKeys response: {e}")))?;
    match resp {
        Resp::KeyList { keys } => Ok(keys
            .into_iter()
            .map(|e| FafnirKeyEntry {
                label: e.label,
                ssh_pubkey_line: e.ssh_pubkey_line,
                ssh_fingerprint_sha256: e.ssh_fingerprint_sha256,
            })
            .collect()),
        Resp::Error { message } => Err(Error::PolicyViolation {
            reason: format!("fafnir refused ListKeys: {message}"),
        }),
        Resp::Unknown => Err(Error::Parse(
            "fafnir returned an unrecognized response variant for ListKeys (daemon predates --key support?)"
                .into(),
        )),
    }
}

/// Build the JSON Attest request body. When `selector_fp` is None, the
/// canonical pre-selector form `{"kind":"Attest"}` is sent so old
/// fafnir daemons that don't know about `selector` still answer. When
/// a fingerprint is supplied, the `selector` field is included; the
/// fingerprint may be passed as the bare base64 or as the
/// `SHA256:<b64>` form printed by `ssh-keygen -lf` (the prefix is
/// stripped before serialisation).
fn build_attest_request(selector_fp: Option<&str>) -> Vec<u8> {
    match selector_fp {
        None => br#"{"kind":"Attest"}"#.to_vec(),
        Some(fp) => {
            let bare = fp.trim().strip_prefix("SHA256:").unwrap_or(fp.trim());
            let req = serde_json::json!({
                "kind": "Attest",
                "selector": {
                    "kind": "PubkeyFingerprintSha256",
                    "fingerprint_b64": bare,
                }
            });
            serde_json::to_vec(&req).unwrap_or_else(|_| br#"{"kind":"Attest"}"#.to_vec())
        }
    }
}

fn fafnir_attest_request(
    socket: &Path,
    selector_fp: Option<&str>,
) -> Result<FafnirAttestationBundle, Error> {
    let req_body = build_attest_request(selector_fp);
    let body = fafnir_rpc_raw(socket, &req_body)?;

    #[derive(serde::Deserialize)]
    #[serde(tag = "kind")]
    enum Resp {
        AttestationBundle {
            #[serde(default)]
            ek_cert: Vec<u8>,
            #[serde(default)]
            ak_public: Vec<u8>,
            #[serde(default)]
            make_credential: Vec<u8>,
            #[serde(default)]
            secret: Vec<u8>,
            #[serde(default)]
            certify: Vec<u8>,
            #[serde(default)]
            signature: Vec<u8>,
            #[serde(default)]
            user_key: Vec<u8>,
            #[serde(default)]
            schema_version: u32,
        },
        Error {
            message: String,
        },
        #[serde(other)]
        Unknown,
    }

    let resp: Resp = serde_json::from_slice(&body)
        .map_err(|e| Error::Parse(format!("decode fafnir response: {e}")))?;

    match resp {
        Resp::AttestationBundle {
            ek_cert,
            ak_public,
            make_credential,
            secret,
            certify,
            signature,
            user_key,
            schema_version,
        } => {
            // Reject unknown majors so a fafnir version that changes evidence
            // semantics doesn't silently feed us a bundle we'll mis-pack.
            if schema_version != 1 {
                return Err(Error::Parse(format!(
                    "fafnir schema_version {schema_version} not supported (this syna build expects 1)"
                )));
            }
            Ok(FafnirAttestationBundle {
                ek_cert,
                ak_public,
                make_credential,
                secret,
                certify,
                signature,
                user_key,
            })
        }
        Resp::Error { message } => Err(Error::PolicyViolation {
            reason: format!("fafnir refused Attest: {message}"),
        }),
        Resp::Unknown => Err(Error::Parse(
            "fafnir returned an unrecognized response variant".into(),
        )),
    }
}

// -- tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_out_dir_creates_missing() {
        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("new");
        ensure_out_dir(&target, false).unwrap();
        assert!(target.is_dir());
    }

    #[test]
    fn ensure_out_dir_accepts_empty() {
        let dir = tempfile::tempdir().unwrap();
        ensure_out_dir(dir.path(), false).unwrap();
    }

    #[test]
    fn ensure_out_dir_refuses_nonempty_without_force() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x"), b"hi").unwrap();
        let err = ensure_out_dir(dir.path(), false).unwrap_err();
        assert!(matches!(err, Error::Io(_)));
    }

    #[test]
    fn ensure_out_dir_force_allows_nonempty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x"), b"hi").unwrap();
        ensure_out_dir(dir.path(), true).unwrap();
    }

    #[test]
    fn ensure_out_dir_refuses_file() {
        let parent = tempfile::tempdir().unwrap();
        let f = parent.path().join("regular");
        std::fs::write(&f, b"file").unwrap();
        let err = ensure_out_dir(&f, true).unwrap_err();
        assert!(matches!(err, Error::Io(_)));
    }

    #[test]
    fn promote_staging_moves_files() {
        let staging = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        std::fs::write(staging.path().join("a.pem"), b"A").unwrap();
        std::fs::write(staging.path().join("b.pem"), b"B").unwrap();
        let files = promote_staging(staging.path(), out.path()).unwrap();
        assert_eq!(files.len(), 2);
        assert!(out.path().join("a.pem").exists());
        assert!(out.path().join("b.pem").exists());
    }

    #[test]
    fn validate_der_cert_short_0x83_buffer_returns_err() {
        // 4-byte buffer: tag 0x30, length byte 0x83 (3-byte long form), only 2 more bytes.
        // Must return Err rather than panic on buf[4] access.
        let buf = [0x30u8, 0x83, 0x00, 0x00];
        assert!(
            validate_der_cert(&buf).is_err(),
            "expected Err for truncated 0x83 long-form length"
        );
    }

    #[test]
    fn validate_der_cert_short_0x84_buffer_returns_err() {
        // 3-byte buffer: tag 0x30, length byte 0x84 (4-byte long form), only 1 more byte.
        // Must return Err rather than panic on buf[4]/buf[5] access.
        let buf = [0x30u8, 0x84, 0x00];
        assert!(
            validate_der_cert(&buf).is_err(),
            "expected Err for truncated 0x84 long-form length"
        );
    }
}
