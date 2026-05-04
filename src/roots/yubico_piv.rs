use x509_cert::Certificate;

const PIV_ROOT_PEM: &[u8] = include_bytes!("../../roots/yubico-piv-ca-1.pem");

pub fn roots() -> Vec<Certificate> {
    super::parse_pem_bundle(PIV_ROOT_PEM)
}

pub fn intermediates() -> Vec<Certificate> {
    // TODO(stage-b): Yubico does not publish a static OpenPGP/PIV attestation
    // intermediate at a predictable URL; the per-device intermediate (slot f9
    // for PIV, the equivalent for OpenPGP) must currently be supplied via
    // `--intermediate` or `--intermediates-dir`. Best-effort search of
    // developers.yubico.com returned 404s. Stage C: revisit when Yubico
    // publishes static attestation intermediates.
    Vec::new()
}
