//! Token2 FIDO2 trust anchors.
//!
//! TODO(stage-e/more-fido): the Token2 T2F2 attestation root PEM was not
//! retrievable from public URLs during the implementation window. See
//! `roots/token2-fido2.pem.MISSING` for the sources tried and the resolution
//! path. Until a verified PEM lands here, chains anchored on Token2's root
//! will fail with `RootNotTrusted` unless the caller supplies the root via
//! `--roots-dir`.

use std::sync::Once;
use x509_cert::Certificate;

static MISSING_WARNED: Once = Once::new();

pub fn roots() -> Vec<Certificate> {
    MISSING_WARNED.call_once(|| {
        tracing::warn!(
            target: "key_attestation_verifier::roots",
            "Token2 FIDO2 attestation root not bundled (see roots/token2-fido2.pem.MISSING). \
             Token2 chains will fail unless supplied via --roots-dir."
        );
    });
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
