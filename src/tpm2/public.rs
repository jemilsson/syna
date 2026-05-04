//! TPM2B_PUBLIC / TPMT_PUBLIC parsing and Name() computation.
//!
//! References:
//! - TPM 2.0 Library Part 2 Structures
//! - TPM 2.0 Library Part 1 §16 (Names)
//!
//! Parsing is hand-rolled big-endian per TPM marshalling rules. We parse only
//! what is required for verification + Name() computation; for unknown
//! `parameters`/`unique` shapes we keep the raw remaining bytes.

use crate::Error;
use byteorder::{BigEndian, ReadBytesExt};
use sha2::Digest;
use std::io::{Cursor, Read};

// TPM_ALG_ID
pub const TPM_ALG_RSA: u16 = 0x0001;
pub const TPM_ALG_SHA1: u16 = 0x0004;
pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_ALG_SHA384: u16 = 0x000C;
pub const TPM_ALG_SHA512: u16 = 0x000D;
pub const TPM_ALG_NULL: u16 = 0x0010;
pub const TPM_ALG_ECC: u16 = 0x0023;

// TPMA_OBJECT bit flags (selected)
pub const TPMA_OBJECT_FIXED_TPM: u32 = 1 << 1;
pub const TPMA_OBJECT_FIXED_PARENT: u32 = 1 << 4;
pub const TPMA_OBJECT_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
pub const TPMA_OBJECT_RESTRICTED: u32 = 1 << 16;
pub const TPMA_OBJECT_DECRYPT: u32 = 1 << 17;
pub const TPMA_OBJECT_SIGN: u32 = 1 << 18;

#[derive(Debug, Clone)]
pub struct TpmtPublic {
    /// Marshalled TPMT_PUBLIC bytes (no leading size).
    pub raw: Vec<u8>,
    pub alg_type: u16,
    pub name_alg: u16,
    pub object_attributes: u32,
    pub auth_policy: Vec<u8>,
    pub parameters: Vec<u8>,
    pub unique: Vec<u8>,
}

/// Parse a TPM2B_PUBLIC (UINT16 size || TPMT_PUBLIC) and return TPMT_PUBLIC.
pub fn parse_tpm2b_public(bytes: &[u8]) -> Result<TpmtPublic, Error> {
    let mut c = Cursor::new(bytes);
    let size = c
        .read_u16::<BigEndian>()
        .map_err(|e| Error::Parse(format!("TPM2B_PUBLIC size: {e}")))? as usize;
    let start = c.position() as usize;
    if start + size > bytes.len() {
        return Err(Error::Parse(format!(
            "TPM2B_PUBLIC size {} exceeds buffer ({} avail)",
            size,
            bytes.len() - start
        )));
    }
    let inner = &bytes[start..start + size];
    parse_tpmt_public(inner)
}

/// Parse a TPMT_PUBLIC structure (no leading size).
pub fn parse_tpmt_public(bytes: &[u8]) -> Result<TpmtPublic, Error> {
    let mut c = Cursor::new(bytes);
    let alg_type = c
        .read_u16::<BigEndian>()
        .map_err(|e| Error::Parse(format!("TPMT_PUBLIC.type: {e}")))?;
    let name_alg = c
        .read_u16::<BigEndian>()
        .map_err(|e| Error::Parse(format!("TPMT_PUBLIC.nameAlg: {e}")))?;
    let object_attributes = c
        .read_u32::<BigEndian>()
        .map_err(|e| Error::Parse(format!("TPMT_PUBLIC.objectAttributes: {e}")))?;

    // TPM2B_DIGEST authPolicy
    let policy_len = c
        .read_u16::<BigEndian>()
        .map_err(|e| Error::Parse(format!("authPolicy size: {e}")))? as usize;
    let mut auth_policy = vec![0u8; policy_len];
    c.read_exact(&mut auth_policy)
        .map_err(|e| Error::Parse(format!("authPolicy read: {e}")))?;

    // parameters: TPMU_PUBLIC_PARMS, type-dependent
    let parm_start = c.position() as usize;
    let parameters_len = match alg_type {
        TPM_ALG_RSA => {
            // TPMS_RSA_PARMS: TPMT_SYM_DEF_OBJECT symmetric, TPMT_RSA_SCHEME scheme,
            //                 UINT16 keyBits, UINT32 exponent
            let mut len = 0usize;
            len += sym_def_object_len(&bytes[parm_start..])?;
            len += rsa_scheme_len(&bytes[parm_start + len..])?;
            len += 2; // keyBits
            len += 4; // exponent
            len
        }
        TPM_ALG_ECC => {
            // TPMS_ECC_PARMS: TPMT_SYM_DEF_OBJECT symmetric, TPMT_ECC_SCHEME scheme,
            //                 TPMI_ECC_CURVE curveID (UINT16), TPMT_KDF_SCHEME kdf
            let mut len = 0usize;
            len += sym_def_object_len(&bytes[parm_start..])?;
            len += ecc_scheme_len(&bytes[parm_start + len..])?;
            len += 2; // curveID
            len += kdf_scheme_len(&bytes[parm_start + len..])?;
            len
        }
        other => {
            return Err(Error::Parse(format!(
                "TPMT_PUBLIC: unsupported type 0x{other:04x}"
            )))
        }
    };
    if parm_start + parameters_len > bytes.len() {
        return Err(Error::Parse("TPMT_PUBLIC parameters overflow".into()));
    }
    let parameters = bytes[parm_start..parm_start + parameters_len].to_vec();
    c.set_position((parm_start + parameters_len) as u64);

    // unique: TPMU_PUBLIC_ID, type-dependent
    let unique_start = c.position() as usize;
    let unique = match alg_type {
        TPM_ALG_RSA => {
            // TPM2B_PUBLIC_KEY_RSA: UINT16 size || bytes
            read_sized2(&bytes[unique_start..])?
        }
        TPM_ALG_ECC => {
            // TPMS_ECC_POINT: TPM2B_ECC_PARAMETER x, TPM2B_ECC_PARAMETER y
            let x = read_sized2(&bytes[unique_start..])?;
            let after_x = unique_start + 2 + x.len();
            let y = read_sized2(&bytes[after_x..])?;
            // store the entire ECC point structure raw
            let total = (after_x + 2 + y.len()) - unique_start;
            bytes[unique_start..unique_start + total].to_vec()
        }
        _ => unreachable!(),
    };

    Ok(TpmtPublic {
        raw: bytes.to_vec(),
        alg_type,
        name_alg,
        object_attributes,
        auth_policy,
        parameters,
        unique,
    })
}

fn read_sized2(b: &[u8]) -> Result<Vec<u8>, Error> {
    if b.len() < 2 {
        return Err(Error::Parse("sized2: short read".into()));
    }
    let len = u16::from_be_bytes([b[0], b[1]]) as usize;
    if 2 + len > b.len() {
        return Err(Error::Parse(format!(
            "sized2: declared {} > avail {}",
            len,
            b.len() - 2
        )));
    }
    Ok(b[2..2 + len].to_vec())
}

/// TPMT_SYM_DEF_OBJECT length (in bytes). algorithm UINT16; if NULL, no more fields.
fn sym_def_object_len(b: &[u8]) -> Result<usize, Error> {
    if b.len() < 2 {
        return Err(Error::Parse("sym_def_object: short".into()));
    }
    let alg = u16::from_be_bytes([b[0], b[1]]);
    if alg == TPM_ALG_NULL {
        return Ok(2);
    }
    // keyBits UINT16 + mode UINT16
    Ok(2 + 2 + 2)
}

/// TPMT_RSA_SCHEME length.
fn rsa_scheme_len(b: &[u8]) -> Result<usize, Error> {
    if b.len() < 2 {
        return Err(Error::Parse("rsa_scheme: short".into()));
    }
    let alg = u16::from_be_bytes([b[0], b[1]]);
    if alg == TPM_ALG_NULL {
        return Ok(2);
    }
    // All defined RSA schemes are TPMS_SCHEME_HASH (single UINT16 hash).
    Ok(2 + 2)
}

/// TPMT_ECC_SCHEME length.
fn ecc_scheme_len(b: &[u8]) -> Result<usize, Error> {
    if b.len() < 2 {
        return Err(Error::Parse("ecc_scheme: short".into()));
    }
    let alg = u16::from_be_bytes([b[0], b[1]]);
    if alg == TPM_ALG_NULL {
        return Ok(2);
    }
    // TPMS_SCHEME_HASH (single UINT16 hash) for ECDSA/ECDAA/SM2/etc.
    // (ECDAA also has count UINT16, but AKs are typically ECDSA. We accept hash-only here.)
    Ok(2 + 2)
}

/// TPMT_KDF_SCHEME length.
fn kdf_scheme_len(b: &[u8]) -> Result<usize, Error> {
    if b.len() < 2 {
        return Err(Error::Parse("kdf_scheme: short".into()));
    }
    let alg = u16::from_be_bytes([b[0], b[1]]);
    if alg == TPM_ALG_NULL {
        return Ok(2);
    }
    Ok(2 + 2)
}

/// Compute Name = nameAlg(UINT16) || H_nameAlg(TPMT_PUBLIC marshalled).
pub fn name(p: &TpmtPublic) -> Result<Vec<u8>, Error> {
    let digest = match p.name_alg {
        TPM_ALG_SHA256 => sha2::Sha256::digest(&p.raw).to_vec(),
        TPM_ALG_SHA384 => sha2::Sha384::digest(&p.raw).to_vec(),
        TPM_ALG_SHA512 => sha2::Sha512::digest(&p.raw).to_vec(),
        TPM_ALG_SHA1 => {
            use sha1::Digest as _;
            sha1::Sha1::digest(&p.raw).to_vec()
        }
        other => {
            return Err(Error::Parse(format!(
                "Name(): unsupported nameAlg 0x{other:04x}"
            )))
        }
    };
    let mut out = Vec::with_capacity(2 + digest.len());
    out.extend_from_slice(&p.name_alg.to_be_bytes());
    out.extend_from_slice(&digest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic TPMT_PUBLIC for an RSA key (modulus = 256 bytes of 0xAB),
    /// SHA-256 nameAlg, NULL sym/scheme. Verify Name() = nameAlg || SHA256(marshalled).
    fn synth_rsa_tpmt_public(modulus: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&TPM_ALG_RSA.to_be_bytes()); // type
        v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // nameAlg
        let attrs: u32 = TPMA_OBJECT_FIXED_TPM
            | TPMA_OBJECT_FIXED_PARENT
            | TPMA_OBJECT_SIGN
            | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN;
        v.extend_from_slice(&attrs.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes()); // authPolicy size = 0
                                                  // parameters: TPMS_RSA_PARMS
        v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric.algorithm = NULL
        v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme = NULL
        v.extend_from_slice(&2048u16.to_be_bytes()); // keyBits
        v.extend_from_slice(&65537u32.to_be_bytes()); // exponent
                                                      // unique: TPM2B_PUBLIC_KEY_RSA
        v.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        v.extend_from_slice(modulus);
        v
    }

    fn wrap_2b(inner: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        v.extend_from_slice(inner);
        v
    }

    #[test]
    fn parses_rsa_tpmt_public_and_computes_name() {
        let modulus = vec![0xAB; 256];
        let inner = synth_rsa_tpmt_public(&modulus);
        let outer = wrap_2b(&inner);

        let p = parse_tpm2b_public(&outer).expect("parse");
        assert_eq!(p.alg_type, TPM_ALG_RSA);
        assert_eq!(p.name_alg, TPM_ALG_SHA256);
        assert!(p.object_attributes & TPMA_OBJECT_FIXED_TPM != 0);
        assert!(p.object_attributes & TPMA_OBJECT_FIXED_PARENT != 0);
        assert_eq!(p.unique, modulus);
        assert_eq!(p.raw, inner);

        let n = name(&p).expect("name");
        assert_eq!(n.len(), 2 + 32);
        assert_eq!(&n[..2], &TPM_ALG_SHA256.to_be_bytes());
        let expected_digest = sha2::Sha256::digest(&inner);
        assert_eq!(&n[2..], &expected_digest[..]);
    }

    #[test]
    fn parses_ecc_p256_tpmt_public() {
        // type=ECC, nameAlg=SHA256, attrs, authPolicy=0,
        // parameters: sym=NULL, scheme=NULL, curveID=0x0003 (P-256), kdf=NULL
        // unique: TPMS_ECC_POINT { x(32), y(32) }
        let mut v = Vec::new();
        v.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
        v.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes()); // authPolicy size
        v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
        v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme
        v.extend_from_slice(&0x0003u16.to_be_bytes()); // P-256 curve
        v.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
        let x = vec![0x11u8; 32];
        let y = vec![0x22u8; 32];
        v.extend_from_slice(&(x.len() as u16).to_be_bytes());
        v.extend_from_slice(&x);
        v.extend_from_slice(&(y.len() as u16).to_be_bytes());
        v.extend_from_slice(&y);

        let outer = wrap_2b(&v);
        let p = parse_tpm2b_public(&outer).expect("parse ecc");
        assert_eq!(p.alg_type, TPM_ALG_ECC);
        assert_eq!(p.unique.len(), 2 + 32 + 2 + 32);

        let n = name(&p).expect("name");
        assert_eq!(n.len(), 2 + 32);
        let expected = sha2::Sha256::digest(&v);
        assert_eq!(&n[2..], &expected[..]);
    }

    #[test]
    fn rejects_short_buffer() {
        let bad = vec![0u8; 1];
        assert!(parse_tpm2b_public(&bad).is_err());
    }

    #[test]
    fn rejects_undersized_outer() {
        // declares 100 bytes but only 4 follow
        let mut bad = Vec::new();
        bad.extend_from_slice(&100u16.to_be_bytes());
        bad.extend_from_slice(&[0u8; 4]);
        assert!(parse_tpm2b_public(&bad).is_err());
    }
}
