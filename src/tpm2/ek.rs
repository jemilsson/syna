use crate::{roots::RootStore, Error};
use x509_cert::Certificate;

pub fn verify_chain(_ek: &Certificate, _roots: &RootStore) -> Result<(), Error> {
    Err(Error::Unimplemented("tpm2::ek::verify_chain"))
}
