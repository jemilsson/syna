use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    // TODO(stage-b): include_bytes!("../../roots/yubico-piv-ca-1.pem") + parse via super::parse_pem_bundle
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    // TODO(stage-b): yubico-piv-intermediate-*.pem and yubico-openpgp-intermediate-*.pem
    Vec::new()
}
