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

    // 3. SmartCard-HSM CVC (Card Verifiable Certificate). The outer BER tag is
    //    `7F 21` ("CV Certificate"); this is checked BEFORE the X.509 DER arm
    //    because CVCs are ASN.1 but not parseable as X.509.
    if input.starts_with(&[0x7F, 0x21]) {
        return Ok(Family::SmartCardHsm);
    }

    // 4. Try DER certificate -> classify
    if Certificate_der_classifies(input).is_some() {
        return classify_certificate(input);
    }

    // 5. U2F register response. The wire format begins with the reserved byte
    //    0x05 followed by a 65-byte SEC1 uncompressed public key (`0x04 || X || Y`),
    //    then key handle length, key handle, attestation cert, signature.
    //    Real responses are ~700-1000 bytes; we require >200 bytes to suppress
    //    noise. We *recognize* but cannot *verify* a raw U2F response standalone,
    //    so this arm returns a `PolicyViolation` describing the missing context.
    if looks_like_u2f_register_response(input) {
        return Err(Error::PolicyViolation {
            reason: "U2F register response detected; raw U2F responses cannot be \
                     verified standalone (challenge_param + application_param are \
                     required). Repackage as a .syna bundle (`syna bundle pack u2f ...`)."
                .into(),
        });
    }

    // 6. CBOR map containing "fmt" (raw WebAuthn attestation object)
    if looks_like_cbor_with_fmt(input) {
        return Ok(Family::FidoSk);
    }

    Err(Error::Parse(
        "could not autodetect attestation family from input".into(),
    ))
}

/// Heuristic for raw U2F register response bytes.
///
/// Layout (per FIDO U2F Raw Message Formats v1.2 §4.3):
/// `0x05 || pubkey(65) || L_kh(1) || keyHandle || attestationCert(DER) || sig(DER)`.
fn looks_like_u2f_register_response(bytes: &[u8]) -> bool {
    bytes.len() > 200 && bytes.len() >= 66 && bytes[0] == 0x05 && bytes[1] == 0x04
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
        return Ok(Family::OpenPgp);
    } else if has_key_ref {
        return Ok(Family::YubikeyPiv);
    }

    // Android Keystore: search the decoded DER for the KeyDescription OID
    // (1.3.6.1.4.1.11129.2.1.17). We search the re-encoded DER form so this
    // works for both PEM and DER input paths.
    #[cfg(feature = "android_key")]
    {
        use der::Encode;
        if let Ok(der) = cert.to_der() {
            if crate::android_key::looks_like_android_attestation(&der) {
                return Ok(Family::AndroidKey);
            }
        }
    }

    Err(Error::Parse(
        "certificate lacks Yubico PIV/OpenPGP marker OID 1.3.6.1.4.1.41482.3.7".into(),
    ))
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

    // ---- SmartCard-HSM CVC ---------------------------------------------------

    #[test]
    fn smartcard_hsm_cvc_starts_with_7f21() {
        // Synthetic minimum: outer BER tag 7F 21 + length + filler.
        let mut buf: Vec<u8> = vec![0x7F, 0x21, 0x05];
        buf.extend_from_slice(&[0u8; 5]);
        assert_eq!(detect(&buf).unwrap(), Family::SmartCardHsm);
    }

    #[test]
    fn smartcard_hsm_cvc_real_fixture() {
        // Real DESRCACC100001 root CVC bundled under roots-snapshot/.
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("roots-snapshot/smartcard-hsm/DESRCACC100001.cvc");
        if !path.exists() {
            // Skip if the snapshot fixture isn't present (e.g. minimal checkout).
            return;
        }
        let bytes = std::fs::read(&path).expect("read CVC fixture");
        assert_eq!(detect(&bytes).unwrap(), Family::SmartCardHsm);
    }

    #[test]
    fn smartcard_hsm_negative_random_bytes() {
        let buf: [u8; 32] = [0x42; 32];
        // Random bytes should NOT be detected as SmartCardHsm.
        if let Ok(Family::SmartCardHsm) = detect(&buf) {
            panic!("false positive on random bytes");
        }
    }

    // ---- U2F register response ----------------------------------------------

    #[test]
    fn u2f_register_response_returns_policy_error() {
        // 0x05 reserved + 65-byte uncompressed pubkey (0x04 || X(32) || Y(32))
        // + padding to exceed 200 bytes.
        let mut buf = vec![0u8; 1024];
        buf[0] = 0x05;
        buf[1] = 0x04; // SEC1 uncompressed prefix
        match detect(&buf) {
            Err(Error::PolicyViolation { reason }) => {
                assert!(reason.contains("U2F"));
                assert!(reason.contains("bundle"));
            }
            other => panic!("expected PolicyViolation, got {other:?}"),
        }
    }

    #[test]
    fn u2f_short_buffer_not_detected() {
        // Same prefix bytes but too short -- must not be classified as U2F.
        let buf = [0x05u8, 0x04, 0x00, 0x00];
        // Either an unrelated arm matches or we get a parse error; the key point
        // is that the U2F policy violation MUST NOT fire.
        if let Err(Error::PolicyViolation { reason }) = detect(&buf) {
            assert!(
                !reason.contains("U2F"),
                "false positive U2F detection on short buffer"
            );
        }
    }

    #[test]
    fn u2f_negative_random_long_buffer() {
        // 1024 bytes of pseudo-random non-U2F data must not trip the heuristic.
        let mut buf = vec![0u8; 1024];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        // Force first two bytes away from the 0x05 0x04 prefix.
        buf[0] = 0xAA;
        buf[1] = 0xBB;
        if let Err(Error::PolicyViolation { reason }) = detect(&buf) {
            assert!(
                !reason.contains("U2F"),
                "false positive U2F detection on random buffer"
            );
        }
    }

    // ---- Android Keystore ---------------------------------------------------

    #[cfg(feature = "android_key")]
    #[test]
    fn android_keystore_oid_needle_in_pem_decoded_der() {
        // Build a synthetic byte buffer containing the KeyDescription OID
        // encoded form (06 09 2B 06 01 04 01 D6 79 02 01 11) and verify the
        // helper picks it up. This exercises the byte-needle path that
        // classify_certificate uses for Android detection.
        const NEEDLE: &[u8] = &[
            0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11,
        ];
        let mut buf = vec![0u8; 64];
        buf.extend_from_slice(NEEDLE);
        buf.extend_from_slice(&[0u8; 32]);
        assert!(crate::android_key::looks_like_android_attestation(&buf));
    }

    #[cfg(feature = "android_key")]
    #[test]
    fn android_keystore_negative_random() {
        let buf: [u8; 256] = [0x55; 256];
        assert!(!crate::android_key::looks_like_android_attestation(&buf));
    }
}
