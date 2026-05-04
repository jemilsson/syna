use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    // TODO(stage-b): yubico-fido-u2f-ca-1.pem + yubico-fido2-ca-1.pem
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
