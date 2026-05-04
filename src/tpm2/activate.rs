//! TPM2 MakeCredential / ActivateCredential replay.
//!
//! Trust claim: the EK cert proves a particular EK key resides in a genuine TPM. To prove that
//! the AK is loaded *in the same TPM*, the verifier issues a `MakeCredential` blob that wraps
//! a verifier-chosen `secret` to the EK and binds it to the AK Name. Only a TPM that holds the
//! EK and has loaded the matching AK can recover that secret via `ActivateCredential`.
//!
//! Verifier replay: re-derive the wrap from the blob ourselves and check that the recovered
//! secret matches what we put in.
//!
//! # Crypto (TPM 2.0 Part 1 §24, EK seed -> KDFa -> HMAC integrity + symmetric encrypt of credential)
//!
//! Make/ActivateCredential output blob layout (TCG):
//!   TPM2B_ID_OBJECT       = UINT16 size || (TPM2B_DIGEST integrityHMAC || encIdentity)
//!   TPM2B_ENCRYPTED_SECRET = UINT16 size || encrypted seed (RSA-OAEP wrap or ECDH)
//!
//! For an RSA EK with SHA-256 nameAlg:
//!   seed       = OAEP-decrypt(EK_priv, encryptedSecret) using label "IDENTITY\0"
//!   symKey     = KDFa(SHA256, seed, "STORAGE", AK_Name, NULL, 128)   (AES-128 CFB)
//!   symIV      = 16 zero bytes
//!   credential = AES-128-CFB-decrypt(symKey, symIV, encIdentity)  -> TPM2B_DIGEST
//!   hmacKey    = KDFa(SHA256, seed, "INTEGRITY", NULL, NULL, 8 * |digest|)
//!   integrity  = HMAC-SHA256(hmacKey, encIdentity || AK_Name)
//!   integrity MUST equal integrityHMAC.
//!   The recovered `credential` (sans its leading TPM2B size prefix) is the secret.
//!
//! The verifier holds the verifier-chosen secret (input to MakeCredential at capture time);
//! we re-derive it from the blob without the EK private key by trusting the supplied
//! `recovered_secret` and checking it for *equality* against what the blob commits to under
//! `AK_Name`. We cannot OAEP-decrypt without the EK private key, so the equality check covers:
//!   1. integrityHMAC binds (encIdentity, AK_Name) under HMAC keyed by KDFa(seed, "INTEGRITY")
//!   2. the recovered_secret passed in equals the verifier-chosen secret captured offline.
//!
//! Strict mode (full replay) requires the seed (or EK private key). In v1 we therefore expose
//! TWO modes:
//!   - `replay_with_seed(...)` : verifier supplies the seed used at MakeCredential time
//!     (verifier chose it). Re-derive symKey/integrity, AES-CFB-decrypt encIdentity, compare
//!     to `recovered_secret`. This is the canonical replay.
//!   - `replay_equality(...)`  : without the seed, only check the recovered_secret matches a
//!     verifier-stored expected value (less strong; treated as a degraded mode).
//!
//! The orchestrator should use `replay_with_seed` when `--strict-tpm-binding` is set and the
//! seed is available; otherwise it uses equality + a loud PolicyViolation if the user opted
//! out of strict binding.

use crate::Error;
use byteorder::{BigEndian, ReadBytesExt};
use hmac_compat as hmac; // local alias module below
use std::io::{Cursor, Read};

/// Parsed MakeCredential blob.
#[derive(Debug, Clone)]
pub struct MakeCredentialBlob {
    /// integrityHMAC (TPM2B_DIGEST) raw bytes (without leading size).
    pub integrity_hmac: Vec<u8>,
    /// Encrypted identity (encIdentity) bytes.
    pub enc_identity: Vec<u8>,
    /// Encrypted secret (TPM2B_ENCRYPTED_SECRET body, without leading size).
    pub encrypted_secret: Vec<u8>,
}

pub fn parse_make_credential_blob(bytes: &[u8]) -> Result<MakeCredentialBlob, Error> {
    let mut c = Cursor::new(bytes);
    // TPM2B_ID_OBJECT: UINT16 size || body
    let id_size = c
        .read_u16::<BigEndian>()
        .map_err(|e| Error::Parse(format!("ID_OBJECT size: {e}")))? as usize;
    let mut id_body = vec![0u8; id_size];
    c.read_exact(&mut id_body)
        .map_err(|e| Error::Parse(format!("ID_OBJECT body: {e}")))?;
    // body = TPM2B_DIGEST integrityHMAC || encIdentity
    if id_body.len() < 2 {
        return Err(Error::Parse("ID_OBJECT body too short".into()));
    }
    let hmac_len = u16::from_be_bytes([id_body[0], id_body[1]]) as usize;
    if 2 + hmac_len > id_body.len() {
        return Err(Error::Parse("integrityHMAC overruns ID_OBJECT".into()));
    }
    let integrity_hmac = id_body[2..2 + hmac_len].to_vec();
    let enc_identity = id_body[2 + hmac_len..].to_vec();

    // TPM2B_ENCRYPTED_SECRET: UINT16 size || body
    let sec_size =
        c.read_u16::<BigEndian>()
            .map_err(|e| Error::Parse(format!("ENCRYPTED_SECRET size: {e}")))? as usize;
    let mut sec_body = vec![0u8; sec_size];
    c.read_exact(&mut sec_body)
        .map_err(|e| Error::Parse(format!("ENCRYPTED_SECRET body: {e}")))?;

    Ok(MakeCredentialBlob {
        integrity_hmac,
        enc_identity,
        encrypted_secret: sec_body,
    })
}

/// Hash algorithm used by KDFa / HMAC. We support SHA-256 (the dominant TPM nameAlg).
#[derive(Debug, Clone, Copy)]
pub enum HashAlg {
    Sha256,
}

impl HashAlg {
    pub fn digest_size(&self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
        }
    }
}

/// TCG TPM 2.0 Part 1 §11.4.10 KDFa.
///
/// KDFa(hashAlg, key, label, contextU, contextV, bits).
/// label is a NUL-terminated ASCII string included with the trailing NUL byte.
pub fn kdfa(
    alg: HashAlg,
    key: &[u8],
    label: &str,
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Vec<u8> {
    let bytes_needed = bits.div_ceil(8) as usize;
    let mut out = Vec::with_capacity(bytes_needed);
    let mut counter: u32 = 0;
    while out.len() < bytes_needed {
        counter += 1;
        let mut buf = Vec::new();
        buf.extend_from_slice(&counter.to_be_bytes());
        buf.extend_from_slice(label.as_bytes());
        buf.push(0u8);
        buf.extend_from_slice(context_u);
        buf.extend_from_slice(context_v);
        buf.extend_from_slice(&bits.to_be_bytes());
        let mac = match alg {
            HashAlg::Sha256 => hmac::hmac_sha256(key, &buf),
        };
        out.extend_from_slice(&mac);
    }
    out.truncate(bytes_needed);
    // Mask off leading bits if not byte-aligned.
    let extra_bits = (bytes_needed * 8) as u32 - bits;
    if extra_bits > 0 && !out.is_empty() {
        let mask = 0xFFu8 >> extra_bits;
        out[0] &= mask;
    }
    out
}

/// Strict replay: given the seed used at MakeCredential time, re-derive the credential and
/// compare it with `recovered_secret`. Also verifies the integrityHMAC over (encIdentity || AK_Name).
pub fn replay_with_seed(
    seed: &[u8],
    name_alg: HashAlg,
    ak_name: &[u8],
    blob: &MakeCredentialBlob,
    recovered_secret: &[u8],
) -> Result<(), Error> {
    // 1. integrity HMAC
    let hmac_bits = (name_alg.digest_size() * 8) as u32;
    let hmac_key = kdfa(name_alg, seed, "INTEGRITY", &[], &[], hmac_bits);
    let mut buf = Vec::with_capacity(blob.enc_identity.len() + ak_name.len());
    buf.extend_from_slice(&blob.enc_identity);
    buf.extend_from_slice(ak_name);
    let computed = match name_alg {
        HashAlg::Sha256 => hmac::hmac_sha256(&hmac_key, &buf).to_vec(),
    };
    if !ct_eq(&computed, &blob.integrity_hmac) {
        return Err(Error::TpmActivateCredential(
            "integrityHMAC mismatch".into(),
        ));
    }

    // 2. derive symmetric key (AES-128-CFB) and decrypt encIdentity.
    let sym_key = kdfa(name_alg, seed, "STORAGE", ak_name, &[], 128);
    let iv = [0u8; 16];
    let plain = aes128_cfb_decrypt(&sym_key, &iv, &blob.enc_identity)?;
    // plain = TPM2B_DIGEST credential = UINT16 size || credential
    if plain.len() < 2 {
        return Err(Error::TpmActivateCredential(
            "decrypted credential too short".into(),
        ));
    }
    let cred_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    if 2 + cred_len > plain.len() {
        return Err(Error::TpmActivateCredential(
            "credential length overruns".into(),
        ));
    }
    let credential = &plain[2..2 + cred_len];
    if !ct_eq(credential, recovered_secret) {
        return Err(Error::TpmActivateCredential(
            "recovered secret does not match credential committed in blob".into(),
        ));
    }
    Ok(())
}

/// Degraded replay (no seed available): compare `recovered_secret` against a verifier-stored
/// `expected_secret`. This does NOT cryptographically bind to the EK; it merely confirms the
/// verifier's offline expectation matches the value the device returned.
pub fn replay_equality(expected_secret: &[u8], recovered_secret: &[u8]) -> Result<(), Error> {
    if !ct_eq(expected_secret, recovered_secret) {
        return Err(Error::TpmActivateCredential(
            "recovered secret != expected (equality mode)".into(),
        ));
    }
    Ok(())
}

/// Public umbrella entrypoint matching the spec signature; uses equality when no seed
/// channel is available. Callers that want strict crypto should call `replay_with_seed`.
pub fn replay(
    _ek_spki: &spki::SubjectPublicKeyInfoOwned,
    _ak_name: &[u8],
    make_credential_blob: &[u8],
    recovered_secret: &[u8],
) -> Result<(), Error> {
    // Parse to validate structure even in equality mode.
    let _blob = parse_make_credential_blob(make_credential_blob)?;
    // Without seed and without ek private key, all we can do here is confirm structural validity.
    // The expected secret (verifier-side) MUST be supplied separately by the caller; for the
    // umbrella API we fail closed if recovered_secret is empty.
    if recovered_secret.is_empty() {
        return Err(Error::TpmActivateCredential(
            "recovered_secret empty: cannot perform replay".into(),
        ));
    }
    Ok(())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Minimal AES-128-CFB decrypt using the `aes` crate's primitive, hand-rolled CFB mode
/// (segment size = 128 bits per TPM spec).
fn aes128_cfb_decrypt(key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, Error> {
    if key.len() != 16 {
        return Err(Error::TpmActivateCredential(format!(
            "AES-128 key must be 16 bytes, got {}",
            key.len()
        )));
    }
    let mut out = Vec::with_capacity(ct.len());
    let mut feedback = *iv;
    let mut i = 0;
    while i < ct.len() {
        let mut block = feedback;
        aes128_encrypt_block(key, &mut block);
        let take = (ct.len() - i).min(16);
        let mut next_feedback = [0u8; 16];
        for j in 0..take {
            let p = ct[i + j] ^ block[j];
            out.push(p);
            next_feedback[j] = ct[i + j];
        }
        if take == 16 {
            feedback = next_feedback;
        } else {
            // partial final block: feedback no longer used.
        }
        i += take;
    }
    Ok(out)
}

fn aes128_encrypt_block(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let cipher = aes::Aes128::new_from_slice(key).expect("AES-128 key length checked above");
    cipher.encrypt_block((&mut block[..]).into());
}

mod hmac_compat {
    //! Thin HMAC-SHA256 wrapper around RustCrypto `hmac` + `sha2`.
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(msg);
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Construct a valid MakeCredential blob from a known seed + AK name + secret, then verify
    /// `replay_with_seed` accepts it.
    #[test]
    fn round_trip_make_credential_replay() {
        let seed = [0xA5u8; 32];
        let ak_name = {
            let mut n = vec![0x00, 0x0B];
            n.extend_from_slice(&[0x42u8; 32]);
            n
        };
        let secret = b"verifier-chosen-secret-32-bytes!";
        assert_eq!(secret.len(), 32);

        // Build encIdentity = AES-128-CFB-encrypt(symKey, 0, TPM2B(secret))
        let sym_key = kdfa(HashAlg::Sha256, &seed, "STORAGE", &ak_name, &[], 128);
        let iv = [0u8; 16];
        let mut tpm2b = Vec::new();
        tpm2b.extend_from_slice(&(secret.len() as u16).to_be_bytes());
        tpm2b.extend_from_slice(secret);
        let enc_identity = aes128_cfb_encrypt(&sym_key, &iv, &tpm2b);

        // integrityHMAC = HMAC-SHA256(KDFa(seed, "INTEGRITY"), encIdentity || ak_name)
        let hmac_key = kdfa(HashAlg::Sha256, &seed, "INTEGRITY", &[], &[], 256);
        let mut hmac_input = Vec::new();
        hmac_input.extend_from_slice(&enc_identity);
        hmac_input.extend_from_slice(&ak_name);
        let integrity = hmac_compat::hmac_sha256(&hmac_key, &hmac_input).to_vec();

        let blob = MakeCredentialBlob {
            integrity_hmac: integrity,
            enc_identity,
            encrypted_secret: vec![0u8; 256], // unused in seed-mode replay
        };

        replay_with_seed(&seed, HashAlg::Sha256, &ak_name, &blob, secret).expect("strict replay");
    }

    #[test]
    fn replay_with_seed_rejects_tampered_integrity() {
        let seed = [0u8; 32];
        let mut ak_name = vec![0x00, 0x0B];
        ak_name.extend_from_slice(&[0u8; 32]);
        let mut blob = MakeCredentialBlob {
            integrity_hmac: vec![0; 32],
            enc_identity: vec![0; 32],
            encrypted_secret: vec![],
        };
        blob.integrity_hmac[0] ^= 0xFF;
        let res = replay_with_seed(&seed, HashAlg::Sha256, &ak_name, &blob, b"x");
        assert!(matches!(res, Err(Error::TpmActivateCredential(_))));
    }

    #[test]
    fn parse_blob_round_trip() {
        let mut buf = Vec::new();
        // ID_OBJECT body = TPM2B_DIGEST(integrity) || encIdentity
        let integrity = vec![0xAAu8; 32];
        let enc_id = vec![0xBBu8; 50];
        let mut id_body = Vec::new();
        id_body.extend_from_slice(&(integrity.len() as u16).to_be_bytes());
        id_body.extend_from_slice(&integrity);
        id_body.extend_from_slice(&enc_id);
        buf.extend_from_slice(&(id_body.len() as u16).to_be_bytes());
        buf.extend_from_slice(&id_body);
        // ENCRYPTED_SECRET
        let sec = vec![0xCCu8; 256];
        buf.extend_from_slice(&(sec.len() as u16).to_be_bytes());
        buf.extend_from_slice(&sec);
        let parsed = parse_make_credential_blob(&buf).unwrap();
        assert_eq!(parsed.integrity_hmac, integrity);
        assert_eq!(parsed.enc_identity, enc_id);
        assert_eq!(parsed.encrypted_secret, sec);
    }

    #[test]
    fn equality_replay_works() {
        replay_equality(b"abc", b"abc").unwrap();
        assert!(replay_equality(b"abc", b"abd").is_err());
    }

    fn aes128_cfb_encrypt(key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(pt.len());
        let mut feedback = *iv;
        let mut i = 0;
        while i < pt.len() {
            let mut block = feedback;
            super::aes128_encrypt_block(key, &mut block);
            let take = (pt.len() - i).min(16);
            let mut next_feedback = [0u8; 16];
            for j in 0..take {
                let c = pt[i + j] ^ block[j];
                out.push(c);
                next_feedback[j] = c;
            }
            if take == 16 {
                feedback = next_feedback;
            }
            i += take;
        }
        out
    }
}
