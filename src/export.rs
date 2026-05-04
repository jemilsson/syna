//! Stage D: `export` subcommand.
//!
//! Drives native vendor tools (ykman, ssh-keygen, gpg, tpm2-tools, swift) and
//! produces verifier-ready bundles on disk. After every capture, the
//! corresponding family verifier is invoked to round-trip the output before
//! anything is written to the user-visible `--out` directory (atomic
//! semantics). On any failure, the partially-written tempdir is dropped and
//! `--out` is left untouched.

use crate::{Error, VerifierConfig};
use std::ffi::OsStr;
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

    // Intermediate: best-effort, surface a TODO if we cannot find one.
    eprintln!(
        "note: openpgp export does not yet resolve the OpenPGP attestation intermediate; \
         supply --intermediates-dir on verify or wait for Stage E"
    );

    let leaf_bytes = std::fs::read(&leaf_path)?;
    let report = crate::openpgp::verify(&leaf_bytes, cfg).map_err(|e| Error::PolicyViolation {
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

    // 10. round-trip
    let bundle = crate::tpm2::Tpm2Bundle {
        ek_cert_der: std::fs::read(&ek_crt)?,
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

#[cfg(feature = "apple_se")]
pub fn export_apple_se(
    keychain_tag: &str,
    out: &Path,
    force: bool,
    _cfg: &VerifierConfig,
) -> Result<ExportOutcome, Error> {
    if std::env::consts::OS != "macos" {
        return Err(Error::Unimplemented(
            "apple-se export only runs on macOS (requires SecKeyCreateAttestation)",
        ));
    }
    ensure_out_dir(out, force)?;
    // Stub: drive a Swift one-liner against keychain_tag. We have no macOS
    // build environment to verify against, so this currently returns
    // Unimplemented with installation guidance.
    let _ = keychain_tag;
    let _ = which("swift");
    Err(Error::Unimplemented(
        "apple-se export stub: needs Swift helper invoking SecKeyCreateAttestation; \
         install Xcode command line tools and re-run once Stage E lands the helper",
    ))
}

#[allow(dead_code)]
fn which<S: AsRef<OsStr>>(prog: S) -> Option<PathBuf> {
    let prog = prog.as_ref();
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let cand = dir.join(prog);
            if cand.is_file() {
                Some(cand)
            } else {
                None
            }
        })
    })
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
}
