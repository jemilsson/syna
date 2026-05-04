use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    // TODO(stage-b): solokeys-fido-ca.pem + nitrokey-batch-*.pem
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
