//! Feitian FIDO trust anchors.
//!
//! TODO(stage-e/more-fido): the Feitian ePass FIDO2 attestation root PEM was
//! not retrievable from public URLs during the implementation window. See
//! `roots/feitian-fido.pem.MISSING` for the sources tried; the most likely
//! resolution path is to extract `rootCertificates` from the relevant FIDO
//! MDS3 entry.

use std::sync::Once;
use x509_cert::Certificate;

static MISSING_WARNED: Once = Once::new();

pub fn roots() -> Vec<Certificate> {
    MISSING_WARNED.call_once(|| {
        tracing::warn!(
            target: "key_attestation_verifier::roots",
            "Feitian FIDO attestation root not bundled (see roots/feitian-fido.pem.MISSING). \
             Feitian chains will fail unless supplied via --roots-dir."
        );
    });
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
