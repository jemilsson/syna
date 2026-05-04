use crate::{Error, Family};

pub fn detect(input: &[u8]) -> Result<Family, Error> {
    #[cfg(feature = "apple_se")]
    {
        if crate::apple_se::looks_like_apple_attestation(input) {
            return Ok(Family::AppleSecureEnclave);
        }
    }
    let _ = input;
    Err(Error::Unimplemented("autodetect"))
}
