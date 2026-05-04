//! Google Titan FIDO trust anchors.
//!
//! TODO(stage-e/more-fido): the Google Titan v2 FIDO2 attestation root PEM was
//! not retrievable from public URLs during the implementation window. The
//! historical U2F root at gstatic.com is gone (HTTP 404), and the Titan v2
//! CTAP2/FIDO2 attestation chain anchors at a different, non-publicly-served
//! root. See `roots/google-titan-fido.pem.MISSING` for the sources tried.

use std::sync::Once;
use x509_cert::Certificate;

static MISSING_WARNED: Once = Once::new();

pub fn roots() -> Vec<Certificate> {
    MISSING_WARNED.call_once(|| {
        tracing::warn!(
            target: "key_attestation_verifier::roots",
            "Google Titan FIDO attestation root not bundled (see roots/google-titan-fido.pem.MISSING). \
             Google Titan chains will fail unless supplied via --roots-dir."
        );
    });
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
