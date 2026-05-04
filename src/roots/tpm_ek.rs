//! Bundled vendor TPM EK roots.
//!
//! Stage B note: this directory is intentionally empty in the worktree. The fetch must come
//! from the upstream vendor PKI portals during a network-enabled prep step:
//!   - Infineon: https://pki.infineon.com/
//!   - AMD fTPM: https://ftpm.amd.com/pki/aia
//!   - Intel:    https://pki.intel.com/EkRootPubKey/EkRootPubKey.cer (and PTT subroots)
//!   - STMicro:  https://sw-center.st.com/STSAFE/...
//!   - Nuvoton:  vendor portal (manual fetch)
//!
//! Until those PEMs are checked into `roots/` and wired through `include_bytes!`, EK chains
//! must be supplied via `--roots-dir` at the CLI. `RootStore::add_dir` handles that path.
//!
//! Returning empty vectors here keeps Stage B testable without network access; Stage C can
//! drop bundled PEMs into `roots/tpm-ek-*.pem` and switch this to `parse_pem_bundle(...)`.

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
