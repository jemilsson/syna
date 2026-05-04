//! TPMS_ATTEST parser (TPM 2.0 Library Part 2 §10.12.8).
//!
//! Layout:
//!   UINT32 magic = 0xFF544347 ("TCG")
//!   UINT16 type  (TPMI_ST_ATTEST)
//!   TPM2B_NAME qualifiedSigner   (UINT16 len || bytes)
//!   TPM2B_DATA extraData         (UINT16 len || bytes)
//!   TPMS_CLOCK_INFO clockInfo    (UINT64 clock, UINT32 resetCount, UINT32 restartCount, UINT8 safe)
//!   UINT64 firmwareVersion
//!   TPMU_ATTEST attested         (type-dependent)
//!
//! For TPM_ST_ATTEST_CERTIFY = 0x8017:
//!   TPMS_CERTIFY_INFO { TPM2B_NAME name, TPM2B_NAME qualifiedName }

use crate::Error;
use byteorder::{BigEndian, ReadBytesExt};
use std::io::{Cursor, Read};

pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
pub const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;

#[derive(Debug, Clone)]
pub struct TpmsClockInfo {
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: u8,
}

#[derive(Debug, Clone)]
pub struct TpmsAttest {
    pub raw: Vec<u8>,
    pub magic: u32,
    pub st_type: u16,
    pub qualified_signer: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub clock_info: TpmsClockInfo,
    pub firmware_version: u64,
    /// For ST_ATTEST_CERTIFY: TPM2B_NAME name (without leading size).
    pub attested_name: Vec<u8>,
    /// For ST_ATTEST_CERTIFY: TPM2B_NAME qualifiedName (without leading size).
    pub attested_qualified_name: Vec<u8>,
}

fn read_2b(c: &mut Cursor<&[u8]>, what: &str) -> Result<Vec<u8>, Error> {
    let len = c
        .read_u16::<BigEndian>()
        .map_err(|e| Error::Parse(format!("{what} size: {e}")))? as usize;
    let mut buf = vec![0u8; len];
    c.read_exact(&mut buf)
        .map_err(|e| Error::Parse(format!("{what} body: {e}")))?;
    Ok(buf)
}

pub fn parse(bytes: &[u8]) -> Result<TpmsAttest, Error> {
    let mut c = Cursor::new(bytes);
    let magic = c
        .read_u32::<BigEndian>()
        .map_err(|e| Error::Parse(format!("attest.magic: {e}")))?;
    if magic != TPM_GENERATED_VALUE {
        return Err(Error::Parse(format!(
            "TPMS_ATTEST: bad magic 0x{magic:08x}"
        )));
    }
    let st_type = c
        .read_u16::<BigEndian>()
        .map_err(|e| Error::Parse(format!("attest.type: {e}")))?;
    let qualified_signer = read_2b(&mut c, "qualifiedSigner")?;
    let extra_data = read_2b(&mut c, "extraData")?;
    let clock = c
        .read_u64::<BigEndian>()
        .map_err(|e| Error::Parse(format!("clockInfo.clock: {e}")))?;
    let reset_count = c
        .read_u32::<BigEndian>()
        .map_err(|e| Error::Parse(format!("clockInfo.resetCount: {e}")))?;
    let restart_count = c
        .read_u32::<BigEndian>()
        .map_err(|e| Error::Parse(format!("clockInfo.restartCount: {e}")))?;
    let safe = c
        .read_u8()
        .map_err(|e| Error::Parse(format!("clockInfo.safe: {e}")))?;
    let firmware_version = c
        .read_u64::<BigEndian>()
        .map_err(|e| Error::Parse(format!("firmwareVersion: {e}")))?;

    let (attested_name, attested_qualified_name) = match st_type {
        TPM_ST_ATTEST_CERTIFY => {
            let n = read_2b(&mut c, "attested.name")?;
            let qn = read_2b(&mut c, "attested.qualifiedName")?;
            (n, qn)
        }
        other => {
            return Err(Error::Parse(format!(
                "TPMS_ATTEST: unsupported st_type 0x{other:04x} (only ATTEST_CERTIFY in v1)"
            )));
        }
    };

    Ok(TpmsAttest {
        raw: bytes.to_vec(),
        magic,
        st_type,
        qualified_signer,
        extra_data,
        clock_info: TpmsClockInfo {
            clock,
            reset_count,
            restart_count,
            safe,
        },
        firmware_version,
        attested_name,
        attested_qualified_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_certify(name: &[u8], qname: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        v.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
        // qualifiedSigner
        let qs = vec![0xAAu8; 34];
        v.extend_from_slice(&(qs.len() as u16).to_be_bytes());
        v.extend_from_slice(&qs);
        // extraData
        let ed = b"hello";
        v.extend_from_slice(&(ed.len() as u16).to_be_bytes());
        v.extend_from_slice(ed);
        // clock
        v.extend_from_slice(&12345u64.to_be_bytes());
        v.extend_from_slice(&1u32.to_be_bytes());
        v.extend_from_slice(&2u32.to_be_bytes());
        v.push(1);
        // firmware
        v.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        // attested
        v.extend_from_slice(&(name.len() as u16).to_be_bytes());
        v.extend_from_slice(name);
        v.extend_from_slice(&(qname.len() as u16).to_be_bytes());
        v.extend_from_slice(qname);
        v
    }

    #[test]
    fn parses_attest_certify() {
        let name = vec![0x00, 0x0B]; // SHA256 alg id (truncated for test)
        let mut full_name = name.clone();
        full_name.extend_from_slice(&[0xCC; 32]);
        let qname = vec![0xDD; 34];
        let bytes = build_certify(&full_name, &qname);
        let a = parse(&bytes).expect("parse");
        assert_eq!(a.magic, TPM_GENERATED_VALUE);
        assert_eq!(a.st_type, TPM_ST_ATTEST_CERTIFY);
        assert_eq!(a.attested_name, full_name);
        assert_eq!(a.attested_qualified_name, qname);
        assert_eq!(a.extra_data, b"hello");
        assert_eq!(a.firmware_version, 0x0102_0304_0506_0708);
        assert_eq!(a.clock_info.clock, 12345);
        assert_eq!(a.clock_info.safe, 1);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut v = vec![0u8; 64];
        v[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        assert!(parse(&v).is_err());
    }
}
