//! OpenSSH wire-format parsers used for FIDO/SK attestation.
//!
//! `sk-attest-v01` envelope produced by `ssh-keygen -O write-attestation=...`.
//! Per `openssh-portable/PROTOCOL.u2f` (the "ssh-sk-attest-v01 attestation format" section):
//!
//! ```text
//!     string  "ssh-sk-attest-v01"   (magic / version tag)
//!     string  attestation_cert      (X.509 DER, the leaf cert)
//!     string  enrollment_sig        (raw FIDO sig over authData || clientDataHash)
//!     string  authenticator_data    (raw authData bytes; CBOR-free)
//!     uint32  reserved_flags
//!     string  reserved_string
//! ```
//!
//! See: <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f>
//! ("ssh-sk-attest-v01" section, introduced in OpenSSH 8.4).

use crate::Error;
use ssh_encoding::Decode;

/// Magic / version tag for the OpenSSH SK attestation envelope.
pub const SK_ATTEST_V01_MAGIC: &str = "ssh-sk-attest-v01";

#[derive(Debug, Clone)]
pub struct SkAttestationV01 {
    pub attestation_cert_der: Vec<u8>,
    pub enrollment_sig: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub reserved_flags: u32,
    pub reserved_string: Vec<u8>,
}

/// Heuristic: is this byte stream an `ssh-sk-attest-v01` envelope?
///
/// The first wire field is a `string` (uint32 length || bytes) whose contents
/// equal the literal `"ssh-sk-attest-v01"`. Length is therefore 17.
pub fn looks_like_sk_attest(bytes: &[u8]) -> bool {
    if bytes.len() < 4 + SK_ATTEST_V01_MAGIC.len() {
        return false;
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len != SK_ATTEST_V01_MAGIC.len() {
        return false;
    }
    &bytes[4..4 + len] == SK_ATTEST_V01_MAGIC.as_bytes()
}

pub fn parse_sk_attestation(bytes: &[u8]) -> Result<SkAttestationV01, Error> {
    let mut reader: &[u8] = bytes;
    let magic =
        String::decode(&mut reader).map_err(|e| Error::Parse(format!("sk-attest magic: {e}")))?;
    if magic != SK_ATTEST_V01_MAGIC {
        return Err(Error::Parse(format!(
            "sk-attest envelope magic mismatch: expected `{SK_ATTEST_V01_MAGIC}`, got `{magic}`"
        )));
    }
    let attestation_cert_der = Vec::<u8>::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("sk-attest cert field: {e}")))?;
    let enrollment_sig = Vec::<u8>::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("sk-attest sig field: {e}")))?;
    let authenticator_data = Vec::<u8>::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("sk-attest authData field: {e}")))?;
    let reserved_flags = u32::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("sk-attest reserved_flags: {e}")))?;
    let reserved_string = Vec::<u8>::decode(&mut reader)
        .map_err(|e| Error::Parse(format!("sk-attest reserved_string: {e}")))?;

    Ok(SkAttestationV01 {
        attestation_cert_der,
        enrollment_sig,
        authenticator_data,
        reserved_flags,
        reserved_string,
    })
}

/// Encode an `ssh-sk-attest-v01` envelope. Used by tests/fixtures.
pub fn encode_sk_attestation(env: &SkAttestationV01) -> Vec<u8> {
    use ssh_encoding::Encode;
    let mut out = Vec::new();
    SK_ATTEST_V01_MAGIC.encode(&mut out).expect("encode magic");
    env.attestation_cert_der
        .as_slice()
        .encode(&mut out)
        .expect("encode cert");
    env.enrollment_sig
        .as_slice()
        .encode(&mut out)
        .expect("encode sig");
    env.authenticator_data
        .as_slice()
        .encode(&mut out)
        .expect("encode authData");
    env.reserved_flags.encode(&mut out).expect("encode flags");
    env.reserved_string
        .as_slice()
        .encode(&mut out)
        .expect("encode reserved_string");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_envelope() {
        let env = SkAttestationV01 {
            attestation_cert_der: vec![0x30, 0x82, 0x01, 0x02, 0x03],
            enrollment_sig: vec![1, 2, 3, 4, 5, 6, 7, 8],
            authenticator_data: vec![0xaa; 96],
            reserved_flags: 0,
            reserved_string: vec![],
        };
        let bytes = encode_sk_attestation(&env);
        assert!(looks_like_sk_attest(&bytes));
        let parsed = parse_sk_attestation(&bytes).unwrap();
        assert_eq!(parsed.attestation_cert_der, env.attestation_cert_der);
        assert_eq!(parsed.enrollment_sig, env.enrollment_sig);
        assert_eq!(parsed.authenticator_data, env.authenticator_data);
        assert_eq!(parsed.reserved_flags, env.reserved_flags);
        assert_eq!(parsed.reserved_string, env.reserved_string);
    }

    #[test]
    fn rejects_wrong_magic() {
        // Build envelope with bogus magic.
        use ssh_encoding::Encode;
        let mut bytes = Vec::new();
        "wrong-magic".encode(&mut bytes).unwrap();
        let err = parse_sk_attestation(&bytes).unwrap_err();
        assert!(matches!(err, Error::Parse(_)));
    }

    #[test]
    fn looks_like_negative() {
        assert!(!looks_like_sk_attest(&[]));
        assert!(!looks_like_sk_attest(&[
            0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o'
        ]));
    }
}
