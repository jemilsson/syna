use x509_cert::Certificate;

pub fn roots() -> Vec<Certificate> {
    // TODO(stage-b): tpm-ek-{infineon,stm,nuvoton,amd,intel}-*.pem
    Vec::new()
}

pub fn intermediates() -> Vec<Certificate> {
    Vec::new()
}
