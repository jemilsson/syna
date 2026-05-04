//! TPM EK vendor roots.
//!
//! NOT bundled. Each TPM vendor (Infineon, AMD, Intel, STM, Nuvoton) ships
//! per-batch manufacturer CAs without a single unified root, and the
//! canonical root URLs for AMD and Intel currently return 4xx. Until a
//! reliable source surfaces, EK chains MUST be supplied via `--roots-dir`.
//! See `docs/trust-roots.md` "TPM EK roots".

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
