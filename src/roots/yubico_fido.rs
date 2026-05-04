//! Yubico FIDO trust anchors.
//!
//! Combines two sources:
//!
//! * The Yubico Device Attestation CA bundle published at
//!   <https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt> (multi-PEM,
//!   anchors U2F-era + many FIDO2 SK keys).
//! * Any FIDO MDS3 attestation roots whose vendor slug is `yubico`
//!   (e.g. YubiKey 5.7+ FIDO2 attestation root, when published in MDS3).

use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    let mut out = super::parse_pem_bundle(super::generated::YUBICO_FIDO_U2F_BUNDLE_PEM);
    out.extend(super::fido_roots_for_vendor(&["yubico"]));
    out
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn yubico_fido_bundle_parses() {
        let certs = super::roots();
        assert!(!certs.is_empty(), "expected at least one Yubico FIDO root");
    }
}
