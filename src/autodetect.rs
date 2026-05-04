use crate::{Error, Family};

pub fn detect(_input: &[u8]) -> Result<Family, Error> {
    Err(Error::Unimplemented("autodetect"))
}
