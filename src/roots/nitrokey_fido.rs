//! SoloKeys / Nitrokey FIDO trust anchors.
//!
//! TODO(stage-b): the SoloKeys attestation root used by Nitrokey 3 firmware
//! (Trussed/Solo-derived) was not located in upstream repos during the
//! best-effort fetch window. Candidate sources investigated and not yielding
//! a PEM:
//!   * github.com/solokeys/solo (404 on data/solo-fido2-root.pem)
//!   * github.com/solokeys/solo2 (404)
//!   * github.com/duo-labs/py_webauthn trusted_attestation_roots (404 for solo)
//!
//! The PEM is reportedly published at `docs.solokeys.io/solo/metadata-statements/`
//! but that path is no longer resolvable as of the implementation window.
//!
//! Until a verified PEM lands here as `solokeys-fido-ca.pem`, `nitrokey::verify`
//! will fail with `RootNotTrusted` unless the caller supplies the root via
//! `--roots-dir`. This is documented in README.

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
