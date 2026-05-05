//! TPM EK vendor roots, sourced from Microsoft's TrustedTpm.cab.
//!
//! The cab is a Microsoft-mediated unified bundle Windows uses for TPM EK
//! verification. We extract only the per-vendor *root* CAs at build time
//! (see `flake.nix` `trustRoots` derivation) and snapshot them into
//! `roots-snapshot/tpm-ek/roots.pem` for diffable auditing on each refresh.
//!
//! Bundled vendors: AMD, Atmel, Infineon, Intel, Nationz, Nuvoton, Qualcomm,
//! STMicroelectronics. Microsoft's own vTPM root is intentionally excluded;
//! syna's threat model is verifying real hardware, not Hyper-V/Azure
//! software TPMs.
//!
//! Intermediates are NOT bundled here. EK chains run leaf -> per-batch
//! intermediate -> root; the proof-creator side (`syna export`, `bundle
//! pack`, fafnir's Attest IPC) is responsible for embedding the
//! intermediate chain into the `.syna` bundle. Verifiers then need only
//! these bundled roots plus what's in the bundle itself.
//!
//! See `docs/trust-roots.md` "TPM EK roots".

use crate::roots::{generated, parse_pem_bundle};
use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    parse_pem_bundle(generated::TPM_EK_ROOTS_PEM)
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
