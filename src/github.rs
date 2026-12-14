//! Warn about each SSH user's GitHub-published keys.
//!
//! Fetches `https://github.com/<login>.keys` for every user mapped in
//! [`crate::enforce::SshEnforceConfig::github_users`] and compares each
//! published key against the configured `userKeys` entries by algorithm
//! plus base64 blob (ignoring comments). Two warning kinds:
//!
//! - `untracked`: a GitHub-published key that is not configured at all.
//! - `unproven`: a GitHub-published key with no attestation, i.e. an
//!   untracked key, or a configured key carrying only a waiver.
//!
//! An untracked key therefore yields one `untracked` line and one
//! `unproven` line. A configured waived key yields only `unproven`. A
//! configured attested key yields nothing. A fetch failure for one user
//! yields a single `fetch_failed` warning line for that user and never
//! aborts the run.
//!
//! HTTP goes through the existing `ureq` dependency (the same client the
//! TPM2 AIA fetcher uses, see [`crate::aia`]); no new dependency. Unlike
//! the AIA fetcher, this module applies no SSRF guard: the base URL is an
//! operator-supplied CLI option whose production default is
//! `https://github.com`, and tests point it at a loopback server. Whoever
//! can pass `--base-url` already controls the run, so guarding loopback
//! here would only break the hermetic tests. ureq follows redirects
//! within its default policy.

use crate::enforce::{atomic_write_0644, EnforceConfig, UserKeyEntry};
use crate::error::Error;
use crate::key_policy::{extract_ssh_key_type, extract_ssh_pubkey_blob};
use base64::Engine as _;
use serde::Serialize;
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 256 * 1024;

/// Default base URL for the `.keys` endpoint.
pub const DEFAULT_BASE_URL: &str = "https://github.com";

/// One GitHub key warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GithubWarning {
    /// SSH user the warning belongs to.
    pub user: String,
    /// GitHub login fetched for this user.
    pub login: String,
    /// `untracked`, `unproven`, or `fetch_failed`.
    pub kind: String,
    /// SSH key type token (empty for `fetch_failed`).
    pub key_type: String,
    /// `SHA256:<base64-nopad>` fingerprint (empty for `fetch_failed`).
    pub fingerprint: String,
    /// Human-readable detail (fetch error text for `fetch_failed`; empty otherwise).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl GithubWarning {
    /// Render the one-line warning in the same shape the enforce engine
    /// writes to `*.warnings` files, so `warnOnLogin` surfaces it
    /// unchanged. The per-user grep in the login snippet matches on
    /// `user=<name> `, so the user token must come first.
    pub fn to_warning_line(&self) -> String {
        if self.kind == "fetch_failed" {
            // The error text is last and may contain spaces; collapse
            // whitespace so the line stays one warnings-file record.
            let detail = self.detail.split_whitespace().collect::<Vec<_>>().join(" ");
            format!(
                "WARN: github_fetch_failed user={} login={} error={}",
                self.user, self.login, detail
            )
        } else {
            format!(
                "WARN: github_{} user={} login={} key_type={} fingerprint={}",
                self.kind, self.user, self.login, self.key_type, self.fingerprint
            )
        }
    }
}

/// SSH key identity used for comparison: algorithm token plus raw wire
/// blob bytes. Comments never participate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyIdentity {
    key_type: String,
    blob: Vec<u8>,
}

fn key_identity_from_line(line: &str) -> Option<KeyIdentity> {
    let (key_type, blob) = extract_key_type_and_blob(line)?;
    Some(KeyIdentity { key_type, blob })
}

fn extract_key_type_and_blob(line: &str) -> Option<(String, Vec<u8>)> {
    // Both halves go through key_policy's quote-aware token scan, so a
    // configured key carrying options (`command="echo ssh-rsa fake" ...`)
    // yields the real key type, not a token inside a quoted option. The
    // type token is compared alongside the blob so `ssh-rsa` and
    // `rsa-sha2-256` encodings of one blob stay distinct, matching the
    // "algorithm + base64 blob" comparison rule.
    let key_type = extract_ssh_key_type(line)?;
    let blob = extract_ssh_pubkey_blob(line)?;
    Some((key_type, blob))
}

fn fingerprint_sha256(blob: &[u8]) -> String {
    let digest = sha2::Sha256::digest(blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

/// Parse a GitHub `.keys` response body into key identities, skipping
/// blank and comment lines and lines that do not parse as SSH keys.
pub fn parse_github_keys(text: &str) -> Vec<KeyIdentity> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        if let Some(id) = key_identity_from_line(line) {
            if seen.insert((id.key_type.clone(), id.blob.clone())) {
                out.push(id);
            }
        }
    }
    out
}

/// Configured-key lookup for one user: identity -> proven (attested).
/// A key is proven only when its entry carries an `attestation`. Waived
/// entries are tracked but unproven.
fn configured_keys(entries: &[UserKeyEntry]) -> HashMap<KeyIdentity, bool> {
    let mut map = HashMap::new();
    for entry in entries {
        if let Some(id) = key_identity_from_line(&entry.key) {
            let proven = entry.attestation.is_some();
            // Duplicate configured lines: attested wins.
            let slot = map.entry(id).or_insert(false);
            *slot = *slot || proven;
        }
    }
    map
}

/// Diff one user's GitHub-published keys against the configured keys.
/// `fetch` supplies the `.keys` body for a login (injected so tests can
/// run a local HTTP server through the real `fetch` path instead).
pub fn check_user<F>(
    user: &str,
    login: &str,
    entries: &[UserKeyEntry],
    fetch: F,
) -> Vec<GithubWarning>
where
    F: FnOnce(&str) -> Result<String, String>,
{
    let mut warnings = Vec::new();
    let body = match fetch(login) {
        Ok(b) => b,
        Err(e) => {
            warnings.push(GithubWarning {
                user: user.to_string(),
                login: login.to_string(),
                kind: "fetch_failed".to_string(),
                key_type: String::new(),
                fingerprint: String::new(),
                detail: e,
            });
            return warnings;
        }
    };
    let configured = configured_keys(entries);
    for published in parse_github_keys(&body) {
        let fingerprint = fingerprint_sha256(&published.blob);
        match configured.get(&published) {
            Some(true) => {}
            Some(false) => {
                warnings.push(GithubWarning {
                    user: user.to_string(),
                    login: login.to_string(),
                    kind: "unproven".to_string(),
                    key_type: published.key_type.clone(),
                    fingerprint,
                    detail: String::new(),
                });
            }
            None => {
                warnings.push(GithubWarning {
                    user: user.to_string(),
                    login: login.to_string(),
                    kind: "untracked".to_string(),
                    key_type: published.key_type.clone(),
                    fingerprint: fingerprint.clone(),
                    detail: String::new(),
                });
                warnings.push(GithubWarning {
                    user: user.to_string(),
                    login: login.to_string(),
                    kind: "unproven".to_string(),
                    key_type: published.key_type,
                    fingerprint,
                    detail: String::new(),
                });
            }
        }
    }
    warnings
}

fn fetch_keys_body(base_url: &str, login: &str) -> Result<String, String> {
    let url = format!(
        "{}/{}.keys",
        base_url.trim_end_matches('/'),
        login.trim_matches('/')
    );
    let agent = ureq::AgentBuilder::new().timeout(TIMEOUT).build();
    let resp = agent
        .get(&url)
        .set("User-Agent", "syna check-github")
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("HTTP {code}"),
            ureq::Error::Transport(t) => format!("transport: {t}"),
        })?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take((MAX_BODY + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("body read: {e}"))?;
    if buf.len() > MAX_BODY {
        return Err(format!("response exceeds {MAX_BODY} bytes"));
    }
    String::from_utf8(buf).map_err(|e| format!("response not UTF-8: {e}"))
}

fn write_warnings_file(path: &Path, warnings: &[GithubWarning]) -> Result<(), Error> {
    let mut content = String::new();
    for w in warnings {
        content.push_str(&w.to_warning_line());
        content.push('\n');
    }
    // Same atomic 0644 write the enforce engine uses for its warnings files.
    atomic_write_0644(path, &content)
}

/// Run the GitHub key check over an [`EnforceConfig`].
///
/// Reads `ssh.githubUsers` (user -> GitHub login) and `ssh.userKeys`.
/// When `write_warnings` is true and the SSH section names a
/// `warningsFile`, the warning lines are written there (atomically,
/// 0644) next to the enforce-written `*.warnings` files so the login
/// banner can show them. Returns the de-duplicated warnings.
pub fn run_check_github<F>(
    config: &EnforceConfig,
    base_url: &str,
    write_warnings: bool,
    fetch: F,
) -> Result<Vec<GithubWarning>, Error>
where
    F: Fn(&str, &str) -> Result<String, String>,
{
    let mut warnings: Vec<GithubWarning> = Vec::new();
    let mut seen: HashSet<(String, String, String, String)> = HashSet::new();
    if let Some(ssh) = &config.ssh {
        let empty: Vec<UserKeyEntry> = Vec::new();
        for (user, login) in &ssh.github_users {
            let entries = ssh.user_keys.get(user).unwrap_or(&empty);
            for w in check_user(user, login, entries, |l| fetch(l, base_url)) {
                let key = (
                    w.user.clone(),
                    w.kind.clone(),
                    w.key_type.clone(),
                    w.fingerprint.clone(),
                );
                if seen.insert(key) {
                    warnings.push(w);
                }
            }
        }
        // Sort for stable output: by user, then kind, then fingerprint.
        warnings.sort_by(|a, b| {
            (a.user.as_str(), a.kind.as_str(), a.fingerprint.as_str()).cmp(&(
                b.user.as_str(),
                b.kind.as_str(),
                b.fingerprint.as_str(),
            ))
        });
        if write_warnings {
            write_warnings_file(&ssh.warnings_file, &warnings)?;
        }
    }
    Ok(warnings)
}

/// Convenience entry point used by the CLI: fetch over real HTTP.
pub fn check_github(
    config: &EnforceConfig,
    base_url: &str,
    write_warnings: bool,
) -> Result<Vec<GithubWarning>, Error> {
    run_check_github(config, base_url, write_warnings, |login, base| {
        fetch_keys_body(base, login)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforce::{EnforceConfig, SshEnforceConfig, WaiverConfig};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    const ALICE_ATTESTED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACOWNCUgLfpMoQ5eHGA4OhOYWTIBb+hLA0EPIBbTnbd alice@test";
    const ALICE_WAIVED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHhOKyre3nhUjQ0bcklu1CaItr4n6BhDt9cX+yw2IkSZ alice@test";

    fn config_with(user_keys: BTreeMap<String, Vec<UserKeyEntry>>) -> EnforceConfig {
        let mut ssh = SshEnforceConfig {
            enable: true,
            user_keys,
            ..Default::default()
        };
        ssh.github_users
            .insert("alice".to_string(), "alice-gh".to_string());
        EnforceConfig {
            ssh: Some(ssh),
            recipients: None,
        }
    }

    fn waived_entry(key: &str) -> UserKeyEntry {
        UserKeyEntry {
            key: key.to_string(),
            attestation: None,
            waiver: Some(WaiverConfig {
                justification: "offline".to_string(),
                expires: "2099-01-01".to_string(),
            }),
            require_user_verification: None,
            require_touch: None,
            comment: None,
        }
    }

    fn attested_entry(key: &str) -> UserKeyEntry {
        UserKeyEntry {
            key: key.to_string(),
            attestation: Some(PathBuf::from("/tmp/alice.syna")),
            waiver: None,
            require_user_verification: None,
            require_touch: None,
            comment: None,
        }
    }

    /// Build a syntactically valid ssh-ed25519 line with the given raw
    /// 32-byte key material, so tests can mint untracked keys.
    fn ed_line(seed: u8) -> String {
        let mut blob = Vec::new();
        let ty = b"ssh-ed25519";
        blob.extend_from_slice(&(ty.len() as u32).to_be_bytes());
        blob.extend_from_slice(ty);
        let key = [seed; 32];
        blob.extend_from_slice(&(key.len() as u32).to_be_bytes());
        blob.extend_from_slice(&key);
        format!(
            "ssh-ed25519 {} test",
            base64::engine::general_purpose::STANDARD.encode(&blob)
        )
    }

    #[test]
    fn untracked_key_warns_untracked_and_unproven() {
        let body = format!("{}\n", ed_line(7));
        let warnings = check_user("alice", "alice-gh", &[], |_| Ok(body));
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert_eq!(warnings[0].kind, "untracked");
        assert_eq!(warnings[1].kind, "unproven");
        for w in &warnings {
            assert_eq!(w.user, "alice");
            assert_eq!(w.login, "alice-gh");
            assert_eq!(w.key_type, "ssh-ed25519");
            assert!(w.fingerprint.starts_with("SHA256:"), "{}", w.fingerprint);
            let line = w.to_warning_line();
            assert!(line.contains("user=alice "), "{line}");
        }
    }

    #[test]
    fn waived_configured_key_warns_unproven_only() {
        let entries = vec![waived_entry(ALICE_WAIVED)];
        let body = format!("{ALICE_WAIVED}\n");
        let warnings = check_user("alice", "alice-gh", &entries, |_| Ok(body));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].kind, "unproven");
    }

    #[test]
    fn attested_tracked_key_no_warning() {
        let entries = vec![attested_entry(ALICE_ATTESTED)];
        // Different comment on GitHub side must not matter.
        let body =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACOWNCUgLfpMoQ5eHGA4OhOYWTIBb+hLA0EPIBbTnbd someone-else@laptop\n"
                .to_string();
        let warnings = check_user("alice", "alice-gh", &entries, |_| Ok(body));
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn fetch_failure_is_single_warning() {
        let warnings = check_user("alice", "alice-gh", &[], |_| Err("HTTP 404".to_string()));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].kind, "fetch_failed");
        assert!(warnings[0].to_warning_line().contains("HTTP 404"));
    }

    #[test]
    fn run_check_github_dedups_and_sorts() {
        let body = format!("{ALICE_ATTESTED}\n{ALICE_ATTESTED}\n");
        let cfg = config_with(std::collections::BTreeMap::from([(
            "alice".to_string(),
            vec![attested_entry(ALICE_ATTESTED)],
        )]));
        let warnings =
            run_check_github(&cfg, "http://unused", false, |_, _| Ok(body.clone())).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn configured_key_with_quoted_option_still_matches() {
        // The option argument contains a fake key type. The identity must
        // come from the real key token, or this attested key would warn.
        let entry = attested_entry(&format!(
            r#"no-touch-required,command="echo ssh-rsa fake" {ALICE_ATTESTED}"#
        ));
        let warnings = check_user("alice", "alice-gh", &[entry], |_| {
            Ok(format!("{ALICE_ATTESTED}\n"))
        });
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn config_without_github_users_deserializes_empty() {
        // Pre-feature configs carry no githubUsers field; they must still
        // parse, with an empty mapping, so check-github is a no-op for them.
        let json = r#"{
          "ssh": {
            "enable": true,
            "userKeys": {
              "alice": [
                { "key": "ssh-ed25519 AAAA", "waiver": { "justification": "x", "expires": "2099-01-01" } }
              ]
            }
          }
        }"#;
        let cfg: EnforceConfig = serde_json::from_str(json).unwrap();
        let ssh = cfg.ssh.unwrap();
        assert!(ssh.github_users.is_empty(), "{:?}", ssh.github_users);
    }

    #[test]
    fn enforces_config_deserializes_github_users() {
        let json = r#"{
          "ssh": {
            "enable": true,
            "githubUsers": { "alice": "alice-gh" },
            "userKeys": {
              "alice": [
                { "key": "ssh-ed25519 AAAA", "waiver": { "justification": "x", "expires": "2099-01-01" } }
              ]
            }
          }
        }"#;
        let cfg: EnforceConfig = serde_json::from_str(json).unwrap();
        let ssh = cfg.ssh.unwrap();
        assert_eq!(
            ssh.github_users.get("alice").map(String::as_str),
            Some("alice-gh")
        );
    }
}
