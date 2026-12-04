//! Parser for `-----BEGIN TSS2 PRIVATE KEY-----` envelope (ssh-tpm-agent / draft IETF
//! draft-mavrogiannopoulos-pkcs8-tpm2-keyfile).
//!
//! ASN.1:
//!   TSSPrivateKey ::= SEQUENCE {
//!       type            OBJECT IDENTIFIER,
//!       emptyAuth       [0] EXPLICIT BOOLEAN OPTIONAL,
//!       policy          [1] EXPLICIT SEQUENCE OF TPMPolicy OPTIONAL,
//!       secret          [2] EXPLICIT OCTET STRING OPTIONAL,
//!       authPolicy      [3] EXPLICIT SEQUENCE OF TPMAuthPolicy OPTIONAL,
//!       parent          INTEGER,
//!       pubkey          OCTET STRING,    -- TPM2B_PUBLIC
//!       privkey         OCTET STRING     -- TPM2B_PRIVATE
//!   }
//!
//! ssh-tpm-agent strictly emits `parent INTEGER` (the persistent handle). We accept INTEGER
//! and skip optional fields we do not consume.

use crate::Error;

#[derive(Debug, Clone)]
pub struct Tss2PrivateKey {
    pub key_type_oid: String,
    pub empty_auth: bool,
    pub parent_handle: u32,
    /// TPM2B_PUBLIC bytes (with leading UINT16 size).
    pub public_area: Vec<u8>,
    /// TPM2B_PRIVATE bytes (with leading UINT16 size).
    pub private_area: Vec<u8>,
}

const PEM_LABEL: &str = "TSS2 PRIVATE KEY";

pub fn parse_pem(bytes: &[u8]) -> Result<Tss2PrivateKey, Error> {
    let text =
        std::str::from_utf8(bytes).map_err(|e| Error::Parse(format!("TSS2 PEM utf8: {e}")))?;
    let begin = format!("-----BEGIN {PEM_LABEL}-----");
    let end = format!("-----END {PEM_LABEL}-----");
    let start = text
        .find(&begin)
        .ok_or_else(|| Error::Parse("TSS2 PEM: BEGIN marker missing".into()))?;
    let stop = text
        .find(&end)
        .ok_or_else(|| Error::Parse("TSS2 PEM: END marker missing".into()))?;
    if stop < start + begin.len() {
        return Err(Error::Parse("TSS2 PEM: END before BEGIN".into()));
    }
    let body = &text[start + begin.len()..stop];
    let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| Error::Parse(format!("TSS2 PEM base64: {e}")))?;
    parse_der(&der)
}

pub fn parse_der(der_bytes: &[u8]) -> Result<Tss2PrivateKey, Error> {
    use ::der::{Decode, Reader, SliceReader, Tag, TagNumber};

    let mut r = SliceReader::new(der_bytes).map_err(|e| Error::Parse(format!("TSS2 DER: {e}")))?;
    let header = ::der::Header::decode(&mut r).map_err(|e| Error::Parse(e.to_string()))?;
    if header.tag != Tag::Sequence {
        return Err(Error::Parse(format!(
            "TSS2 DER: expected SEQUENCE, got {:?}",
            header.tag
        )));
    }
    let body_len = u32::from(header.length) as usize;
    let mut body = r
        .read_nested(header.length, |inner| {
            let mut tmp = vec![0u8; body_len];
            inner.read_into(&mut tmp)?;
            Ok(tmp)
        })
        .map_err(|e| Error::Parse(format!("TSS2 SEQUENCE body: {e}")))?;

    let mut sr = SliceReader::new(&body[..]).map_err(|e| Error::Parse(e.to_string()))?;

    // OID type
    let key_type_oid = const_oid::ObjectIdentifier::decode(&mut sr)
        .map_err(|e| Error::Parse(format!("TSS2 type OID: {e}")))?;

    let mut empty_auth = false;
    let mut parent_handle: Option<u32> = None;
    let mut public_area: Option<Vec<u8>> = None;
    let mut private_area: Option<Vec<u8>> = None;

    while !sr.is_finished() {
        let pos = sr.position();
        let h = ::der::Header::decode(&mut sr).map_err(|e| Error::Parse(e.to_string()))?;
        let len = u32::from(h.length) as usize;

        match h.tag {
            Tag::ContextSpecific {
                constructed: true,
                number,
            } => {
                // EXPLICIT wrapper, body is one inner TLV.
                let inner_bytes = sr
                    .read_slice(h.length)
                    .map_err(|e| Error::Parse(e.to_string()))?
                    .to_vec();
                if number == TagNumber::N0 {
                    // emptyAuth BOOLEAN
                    if inner_bytes.len() >= 3 && inner_bytes[0] == 0x01 {
                        empty_auth = *inner_bytes.last().unwrap() != 0;
                    }
                }
                // [1] policy and [3] authPolicy are ignored.
                let _ = inner_bytes;
                let _ = pos;
            }
            Tag::Integer => {
                let int_bytes = sr
                    .read_slice(h.length)
                    .map_err(|e| Error::Parse(e.to_string()))?;
                // Big-endian, possibly with a leading 0x00 sign byte.
                let mut v = int_bytes.to_vec();
                if v.first() == Some(&0x00) && v.len() > 1 {
                    v.remove(0);
                }
                if v.len() > 4 {
                    return Err(Error::Parse(format!(
                        "TSS2 parent handle: integer too large ({} bytes)",
                        v.len()
                    )));
                }
                let mut buf = [0u8; 4];
                buf[4 - v.len()..].copy_from_slice(&v);
                parent_handle = Some(u32::from_be_bytes(buf));
            }
            Tag::OctetString => {
                let bytes = sr
                    .read_slice(h.length)
                    .map_err(|e| Error::Parse(e.to_string()))?
                    .to_vec();
                if public_area.is_none() {
                    public_area = Some(bytes);
                } else if private_area.is_none() {
                    private_area = Some(bytes);
                }
            }
            other => {
                // Skip unknown TLVs.
                let _ = sr.read_slice(h.length);
                let _ = other;
                let _ = len;
            }
        }
    }

    // suppress unused
    let _ = body.drain(..);

    Ok(Tss2PrivateKey {
        key_type_oid: key_type_oid.to_string(),
        empty_auth,
        parent_handle: parent_handle
            .ok_or_else(|| Error::Parse("TSS2: missing parent INTEGER".into()))?,
        public_area: public_area
            .ok_or_else(|| Error::Parse("TSS2: missing pubkey OCTET STRING".into()))?,
        private_area: private_area
            .ok_or_else(|| Error::Parse("TSS2: missing privkey OCTET STRING".into()))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::der::{
        asn1::{ContextSpecific, OctetStringRef},
        Encode, Tag, TagMode, TagNumber,
    };

    fn synth_tss2(parent: u32, pubkey: &[u8], privkey: &[u8]) -> Vec<u8> {
        // SEQUENCE { OID 2.23.133.10.1.3 (TPM_LOADABLE_KEY), [0] BOOLEAN TRUE, INTEGER parent,
        //            OCTET STRING pubkey, OCTET STRING privkey }
        let mut body = Vec::new();
        // OID 2.23.133.10.1.3
        let oid = const_oid::ObjectIdentifier::new_unwrap("2.23.133.10.1.3");
        body.extend_from_slice(&oid.to_der().unwrap());
        // [0] EXPLICIT BOOLEAN TRUE
        let cs = ContextSpecific {
            tag_number: TagNumber::N0,
            tag_mode: TagMode::Explicit,
            value: true,
        };
        body.extend_from_slice(&cs.to_der().unwrap());
        // INTEGER parent (4-byte big-endian, with leading 0 for unsigned MSB)
        let mut int_be = parent.to_be_bytes().to_vec();
        while int_be.len() > 1 && int_be[0] == 0 && int_be[1] < 0x80 {
            int_be.remove(0);
        }
        if int_be[0] >= 0x80 {
            int_be.insert(0, 0);
        }
        let mut int_tlv = vec![Tag::Integer.octet(), int_be.len() as u8];
        int_tlv.extend_from_slice(&int_be);
        body.extend_from_slice(&int_tlv);
        // OCTET STRING pubkey
        body.extend_from_slice(&OctetStringRef::new(pubkey).unwrap().to_der().unwrap());
        // OCTET STRING privkey
        body.extend_from_slice(&OctetStringRef::new(privkey).unwrap().to_der().unwrap());

        // Wrap in SEQUENCE
        let mut out = vec![Tag::Sequence.octet()];
        // length encoding (short or long form)
        let l = body.len();
        if l < 0x80 {
            out.push(l as u8);
        } else if l < 0x100 {
            out.push(0x81);
            out.push(l as u8);
        } else {
            out.push(0x82);
            out.push((l >> 8) as u8);
            out.push((l & 0xFF) as u8);
        }
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn parses_synthetic_tss2_der() {
        let pubkey = vec![0x11u8; 90];
        let privkey = vec![0x22u8; 70];
        let der = synth_tss2(0x81000001, &pubkey, &privkey);
        let parsed = parse_der(&der).expect("parse");
        assert_eq!(parsed.parent_handle, 0x81000001);
        assert!(parsed.empty_auth);
        assert_eq!(parsed.public_area, pubkey);
        assert_eq!(parsed.private_area, privkey);
        assert_eq!(parsed.key_type_oid, "2.23.133.10.1.3");
    }

    #[test]
    fn parses_synthetic_tss2_pem() {
        let pubkey = vec![0x11u8; 16];
        let privkey = vec![0x22u8; 16];
        let der = synth_tss2(0x40000001, &pubkey, &privkey);
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem =
            format!("-----BEGIN TSS2 PRIVATE KEY-----\n{b64}\n-----END TSS2 PRIVATE KEY-----\n");
        let parsed = parse_pem(pem.as_bytes()).expect("parse pem");
        assert_eq!(parsed.parent_handle, 0x40000001);
    }

    #[test]
    fn rejects_missing_markers() {
        assert!(parse_pem(b"not pem").is_err());
    }
}
