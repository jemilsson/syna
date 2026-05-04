//! Heuristic family detection on the first ~256 bytes of input.

use crate::{Error, Family};

const SNIFF_BYTES: usize = 256;

pub fn detect(input: &[u8]) -> Result<Family, Error> {
    if crate::bundle::looks_like_bundle(input) {
        let b = crate::bundle::AttestationBundle::from_cbor(input)?;
        return Ok(b.payload.family());
    }
    #[cfg(feature = "apple_se")]
    {
        if crate::apple_se::looks_like_apple_attestation(input) {
            return Ok(Family::AppleSecureEnclave);
        }
    }
    let head = &input[..input.len().min(SNIFF_BYTES * 4)]; // allow a touch more for PEM headers
    let head_str = std::str::from_utf8(head).ok();

    // 1. PEM CERTIFICATE -> inspect contained OIDs to distinguish PIV vs OpenPGP.
    if let Some(s) = head_str {
        if s.contains("-----BEGIN CERTIFICATE-----") {
            return classify_certificate(input);
        }
        if s.contains("-----BEGIN TSS2 PRIVATE KEY-----") {
            return Ok(Family::Tpm2);
        }
        if let Some(kind) = crate::age::sniff(s) {
            // Bare recipient with no attestation context: report a clear policy error.
            return Err(crate::age::bare_recipient_error(kind));
        }
        // SSH SK informational pubkey lines
        if s.contains("sk-ed25519@openssh.com") || s.contains("sk-ecdsa-sha2-nistp256@openssh.com")
        {
            return Ok(Family::FidoSk);
        }
    }

    // 2. sk-attest-v01 envelope: first SSH "string" header is the literal "sk-attest-v01" tag in
    //    practice. The wire format starts with a uint32 length prefix; we sniff for the magic.
    if find_subslice(input, b"sk-attest-v01").is_some() {
        return Ok(Family::FidoSk);
    }

    // 3. Try DER certificate -> classify
    if Certificate_der_classifies(input).is_some() {
        return classify_certificate(input);
    }

    // 4. CBOR map containing "fmt" (raw WebAuthn attestation object)
    if looks_like_cbor_with_fmt(input) {
        return Ok(Family::FidoSk);
    }

    Err(Error::Parse(
        "could not autodetect attestation family from input".into(),
    ))
}

#[allow(non_snake_case)]
fn Certificate_der_classifies(bytes: &[u8]) -> Option<()> {
    use der::Decode;
    x509_cert::Certificate::from_der(bytes).ok().map(|_| ())
}

fn classify_certificate(bytes: &[u8]) -> Result<Family, Error> {
    use der::{Decode, DecodePem};
    let cert = if std::str::from_utf8(bytes)
        .map(|s| s.contains("-----BEGIN CERTIFICATE-----"))
        .unwrap_or(false)
    {
        x509_cert::Certificate::from_pem(bytes)
            .map_err(|e| Error::Parse(format!("PEM certificate: {e}")))?
    } else {
        x509_cert::Certificate::from_der(bytes)
            .map_err(|e| Error::Parse(format!("DER certificate: {e}")))?
    };
    let exts = match &cert.tbs_certificate.extensions {
        Some(e) => e,
        None => {
            return Err(Error::Parse(
                "certificate has no extensions to autodetect family".into(),
            ))
        }
    };
    let key_ref_oid = crate::oids::YUBICO_SERIAL; // 1.3.6.1.4.1.41482.3.7
    let key_origin_oid = der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.3.8");
    let mut has_key_ref = false;
    let mut has_key_origin = false;
    for ext in exts {
        if ext.extn_id == key_ref_oid {
            has_key_ref = true;
        }
        if ext.extn_id == key_origin_oid {
            has_key_origin = true;
        }
    }
    if has_key_ref && has_key_origin {
        // OpenPGP cards add the key-origin OID; PIV does not.
        Ok(Family::OpenPgp)
    } else if has_key_ref {
        Ok(Family::YubikeyPiv)
    } else {
        Err(Error::Parse(
            "certificate lacks Yubico PIV/OpenPGP marker OID 1.3.6.1.4.1.41482.3.7".into(),
        ))
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn looks_like_cbor_with_fmt(bytes: &[u8]) -> bool {
    // CBOR map (major type 5) initial byte is 0xa0..=0xbf for small maps or 0xb8/0xb9 for larger.
    let first = match bytes.first() {
        Some(b) => *b,
        None => return false,
    };
    let major = first >> 5;
    if major != 5 {
        return false;
    }
    // Search a small window for the text-string "fmt" key (0x63 'f' 'm' 't').
    let window = &bytes[..bytes.len().min(SNIFF_BYTES)];
    find_subslice(window, &[0x63, b'f', b'm', b't']).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_sk_pubkey_is_fido() {
        let s = b"sk-ed25519@openssh.com AAAA... user@h\n";
        assert_eq!(detect(s).unwrap(), Family::FidoSk);
    }

    #[test]
    fn tss2_pem_is_tpm2() {
        let s = b"-----BEGIN TSS2 PRIVATE KEY-----\nfoo\n-----END TSS2 PRIVATE KEY-----\n";
        assert_eq!(detect(s).unwrap(), Family::Tpm2);
    }

    #[test]
    fn sk_attest_envelope_is_fido() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0, 0, 0, 13]);
        buf.extend_from_slice(b"sk-attest-v01");
        buf.extend_from_slice(&[0u8; 16]);
        assert_eq!(detect(&buf).unwrap(), Family::FidoSk);
    }

    #[test]
    fn cbor_fmt_map_is_fido() {
        // Tiny CBOR map: {"fmt": "packed"} => a1 63 66 6d 74 66 70 61 63 6b 65 64
        let buf = [
            0xa1, 0x63, b'f', b'm', b't', 0x66, b'p', b'a', b'c', b'k', b'e', b'd',
        ];
        assert_eq!(detect(&buf).unwrap(), Family::FidoSk);
    }

    #[test]
    fn age_yubikey_recipient_returns_policy_error() {
        let s = b"age1yubikey1qfoobar\n";
        let err = detect(s).unwrap_err();
        match err {
            Error::PolicyViolation { reason } => assert!(reason.contains("attestation")),
            other => panic!("wrong err: {other:?}"),
        }
    }

    #[test]
    fn age_tpm_recipient_returns_policy_error() {
        let s = b"age1tpm1qfoobar\n";
        match detect(s).unwrap_err() {
            Error::PolicyViolation { .. } => {}
            other => panic!("wrong err: {other:?}"),
        }
    }

    #[test]
    fn random_bytes_fail() {
        let s = b"\x00\x01\x02not-a-known-format";
        assert!(detect(s).is_err());
    }
}
