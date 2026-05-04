use crate::Error;
use x509_cert::Certificate;

pub fn fetch_chain(_leaf: &Certificate, _no_online: bool) -> Result<Vec<Certificate>, Error> {
    Err(Error::Unimplemented("aia::fetch_chain"))
}
