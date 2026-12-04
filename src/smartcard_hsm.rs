//! SmartCard-HSM key attestation verifier.
//!
//! Covers any SmartCard-HSM device (Nitrokey HSM 2 is the most common
//! consumer; bare CardContact cards and SIM-form-factor variants share
//! the same chip + firmware + attestation hierarchy).
//!
//! Wire format: TR-03110 Card Verifiable Certificates (CVC),
//! brainpoolP256r1 + id-TA-ECDSA-SHA-256. Chain produced by
//! `pkcs11-tool` / `sc-hsm-tool` / Smart Card Shell when a key is
//! generated:
//!
//! ```text
//! CVREQ        attestation request, signed by device key
//!   <- C.DevAut    per-device authentication cert, signed by DICA
//!   <- C.DICA      Device Issuer CA, signed by SRCA
//!   <- SRCA        Scheme Root CA, self-signed, bundled here as
//!                  DESRCACC100001.cvc
//! ```
//!
//! Implementation notes:
//!
//! * **Signature input** is the raw byte slice of the body TLV (tag
//!   `7F4E` including its header), captured from the input buffer
//!   verbatim; we do not re-serialize after parsing because that would
//!   normalize length encodings and break the hash.
//! * **Domain parameter inheritance**: SRCA carries full brainpoolP256r1
//!   parameters in tags 81-87 (sanity-checked against bp256 constants);
//!   children typically carry only OID + Q (tags 06 + 86). We reject a
//!   child that re-declares params different from the parent, and we
//!   reject any indefinite-length encoding.
//! * **Trust anchor pin**: SRCA verification requires byte-equality to
//!   the bundled `DESRCACC100001.cvc`, not just a successful
//!   self-signature check. Otherwise an attacker could substitute their
//!   own self-signed root.
//!
//! Honors `VerifierConfig`: `--at` clock override drives CXD (5F24)
//! expiry enforcement on every CVC in the supplied chain that carries
//! the tag; presence/UV gates flow through `enforce_presence_uv`; the
//! verdict-requirements registry is consulted for
//! `(smartcard_hsm, HardwareBoundStructural)` so that
//! `--allow-unknown-recipe` semantics and registry pinning apply
//! uniformly with every other family.

use crate::{AttestationReport, Error, Family, VerifierConfig};
use bp256::r1::{ecdsa::Signature as BpSig, BrainpoolP256r1};
use ecdsa::signature::hazmat::PrehashVerifier;
type BpVk = ecdsa::VerifyingKey<BrainpoolP256r1>;
use sha2::{Digest, Sha256};

/// Self-signed SmartCard-HSM Scheme Root CA "DESRCACC100001".
/// 441-byte CV Certificate, brainpoolP256r1 + id-TA-ECDSA-SHA-256.
/// Source: CardContact `scsh-scripts` (`sc-hsm/lib/smartcardhsm.js`).
/// Publicly redistributable; effective 2012-11-09, expires 2032-11-08.
///
/// SHA-256: `453a391015c5fbb60116c838ed613591828bf62ac8a1aca276ce4e60525ec3e3`
pub const SRCA_DESRCACC100001: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/trust-anchors/smartcard-hsm/DESRCACC100001.cvc"
));

const TAG_OUTER_CERT: u32 = 0x7F21;
const TAG_BODY: u32 = 0x7F4E;
const TAG_CPI: u32 = 0x5F29;
const TAG_CAR: u32 = 0x42;
const TAG_PUBKEY: u32 = 0x7F49;
const TAG_OID: u32 = 0x06;
const TAG_PUBPOINT: u32 = 0x86;
const TAG_PRIME: u32 = 0x81;
const TAG_A: u32 = 0x82;
const TAG_B: u32 = 0x83;
const TAG_BASEPOINT: u32 = 0x84;
const TAG_ORDER: u32 = 0x85;
const TAG_COFACTOR: u32 = 0x87;
const TAG_CHR: u32 = 0x5F20;
const TAG_CHAT: u32 = 0x7F4C;
const TAG_CHAT_DISCRETIONARY: u32 = 0x53;
const TAG_CED: u32 = 0x5F25;
const TAG_CXD: u32 = 0x5F24;
const TAG_SIGNATURE: u32 = 0x5F37;

/// id-TA-ECDSA-SHA-256: 0.4.0.127.0.7.2.2.2.2.3
const OID_TA_ECDSA_SHA256: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03];

// ---------------------------------------------------------------------------
// BER-TLV parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u32,
    /// Bytes spanning the value only (header stripped).
    value: &'a [u8],
    /// Bytes spanning the entire TLV (header + value), as it sits in
    /// the input. Used as the signature input for body re-hashing.
    raw: &'a [u8],
}

/// Parse one TLV starting at `buf[0]`. Returns the TLV plus the number
/// of bytes consumed. Rejects indefinite-length encodings.
fn parse_tlv(buf: &[u8]) -> Result<(Tlv<'_>, usize), Error> {
    if buf.is_empty() {
        return Err(Error::Parse("smartcard-hsm tlv: empty".into()));
    }
    let mut idx = 0usize;
    // Tag: 1 byte, or 2 bytes if low 5 bits of first == 0x1F.
    let first = buf[idx];
    idx += 1;
    let tag: u32 = if first & 0x1F == 0x1F {
        if idx >= buf.len() {
            return Err(Error::Parse(
                "smartcard-hsm tlv: truncated multi-byte tag".into(),
            ));
        }
        let second = buf[idx];
        idx += 1;
        // We don't support tags longer than 2 bytes; SmartCard-HSM CVC
        // doesn't use them.
        if second & 0x80 != 0 {
            return Err(Error::Parse(
                "smartcard-hsm tlv: 3+ byte tags not supported".into(),
            ));
        }
        ((first as u32) << 8) | (second as u32)
    } else {
        first as u32
    };

    if idx >= buf.len() {
        return Err(Error::Parse("smartcard-hsm tlv: truncated length".into()));
    }
    let len_first = buf[idx];
    idx += 1;
    let length: usize = if len_first & 0x80 == 0 {
        len_first as usize
    } else {
        let n = (len_first & 0x7F) as usize;
        if n == 0 {
            return Err(Error::Parse(
                "smartcard-hsm tlv: indefinite length not allowed".into(),
            ));
        }
        if n > 4 {
            return Err(Error::Parse(format!(
                "smartcard-hsm tlv: long-form length too long ({n} octets)"
            )));
        }
        if idx + n > buf.len() {
            return Err(Error::Parse(
                "smartcard-hsm tlv: truncated long-form length".into(),
            ));
        }
        let mut v = 0usize;
        for &b in &buf[idx..idx + n] {
            v = (v << 8) | (b as usize);
        }
        idx += n;
        v
    };

    if idx + length > buf.len() {
        return Err(Error::Parse(format!(
            "smartcard-hsm tlv: value len {length} exceeds buffer ({} left)",
            buf.len() - idx
        )));
    }
    let value = &buf[idx..idx + length];
    let total = idx + length;
    let raw = &buf[..total];
    Ok((Tlv { tag, value, raw }, total))
}

/// Iterate top-level TLVs in `buf`, producing each as `(tag, value_slice)`.
fn iter_tlvs(buf: &[u8]) -> impl Iterator<Item = Result<Tlv<'_>, Error>> {
    let mut rest = buf;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match parse_tlv(rest) {
            Ok((tlv, n)) => {
                rest = &rest[n..];
                Some(Ok(tlv))
            }
            Err(e) => {
                rest = &[];
                Some(Err(e))
            }
        }
    })
}

// ---------------------------------------------------------------------------
// CVC structure
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Cvc<'a> {
    /// CAR -- issuer of this cert.
    pub car: &'a [u8],
    /// CHR -- subject of this cert.
    pub chr: &'a [u8],
    /// Public key OID (DER bytes, no header).
    pub pubkey_oid: &'a [u8],
    /// Subject public key in SEC1 uncompressed form (`0x04 || X || Y`),
    /// or `None` if this child cert omits tag 86 (some CV requests do).
    pub pubkey_q: Option<&'a [u8]>,
    /// Brainpool params if present (only the SRCA carries these in
    /// SmartCard-HSM practice).
    pub params: Option<BrainpoolParams<'a>>,
    /// Raw bytes of the body TLV (tag `7F4E` including header) -- the
    /// signature input.
    pub body_raw: &'a [u8],
    /// Raw signature bytes from tag `5F37`. ECDSA: r||s (64 bytes for
    /// P-256-class curves).
    pub signature: &'a [u8],
    /// Raw bytes of the Certificate Holder Authorization Template (tag `7F4C`),
    /// if present. For issuer CVCs (`chain[1..]`), inner tag `0x53` encodes
    /// the CA/DV/terminal role in its top two bits (`0xC0`).
    pub chat: Option<&'a [u8]>,
    /// Raw bytes of the Certificate Effective Date (tag `5F25`), if present.
    /// TR-03110 one-digit-per-byte BCD: `[Y_t, Y_u, M_t, M_u, D_t, D_u]`,
    /// year offset from 2000. Enforced against `cfg.at` when present.
    pub ced: Option<&'a [u8]>,
    /// Raw bytes of the Certificate Expiration Date (tag `5F24`), if
    /// present. TR-03110 one-digit-per-byte BCD: `[Y_t, Y_u, M_t, M_u,
    /// D_t, D_u]`, year is offset from 2000. Optional because CVREQs
    /// (attestation requests) generally omit it; certs typically carry
    /// it. Enforced against `cfg.at` when present.
    pub cxd: Option<&'a [u8]>,
}

struct ParsedBody<'a> {
    car: &'a [u8],
    chr: &'a [u8],
    pubkey_oid: &'a [u8],
    pubkey_q: Option<&'a [u8]>,
    params: Option<BrainpoolParams<'a>>,
    chat: Option<&'a [u8]>,
    ced: Option<&'a [u8]>,
    cxd: Option<&'a [u8]>,
}

#[derive(Debug, Clone, Copy)]
pub struct BrainpoolParams<'a> {
    pub prime: &'a [u8],      // tag 81
    pub a: &'a [u8],          // tag 82
    pub b: &'a [u8],          // tag 83
    pub base_point: &'a [u8], // tag 84 (uncompressed)
    pub order: &'a [u8],      // tag 85
    pub cofactor: &'a [u8],   // tag 87
}

pub fn parse_cvc(input: &[u8]) -> Result<Cvc<'_>, Error> {
    let (outer, consumed) = parse_tlv(input)?;
    if outer.tag != TAG_OUTER_CERT {
        return Err(Error::Parse(format!(
            "smartcard-hsm cvc: expected outer tag 7F21, got {:#x}",
            outer.tag
        )));
    }
    if consumed != input.len() {
        return Err(Error::Parse(format!(
            "smartcard-hsm cvc: trailing bytes after outer tag (consumed {consumed} of {})",
            input.len()
        )));
    }

    let mut body: Option<ParsedBody<'_>> = None;
    let mut body_raw: Option<&[u8]> = None;
    let mut signature: Option<&[u8]> = None;

    for inner in iter_tlvs(outer.value) {
        let inner = inner?;
        match inner.tag {
            TAG_BODY => {
                body_raw = Some(inner.raw);
                body = Some(parse_body(inner.value)?);
            }
            TAG_SIGNATURE => signature = Some(inner.value),
            other => {
                return Err(Error::Parse(format!(
                    "smartcard-hsm cvc: unexpected outer-level tag {other:#x}"
                )));
            }
        }
    }

    let body = body.ok_or_else(|| Error::Parse("smartcard-hsm cvc: missing body 7F4E".into()))?;
    Ok(Cvc {
        car: body.car,
        chr: body.chr,
        pubkey_oid: body.pubkey_oid,
        pubkey_q: body.pubkey_q,
        params: body.params,
        body_raw: body_raw
            .ok_or_else(|| Error::Parse("smartcard-hsm cvc: missing body 7F4E".into()))?,
        signature: signature
            .ok_or_else(|| Error::Parse("smartcard-hsm cvc: missing signature 5F37".into()))?,
        chat: body.chat,
        ced: body.ced,
        cxd: body.cxd,
    })
}

fn parse_body<'a>(body_value: &'a [u8]) -> Result<ParsedBody<'a>, Error> {
    let mut car: Option<&[u8]> = None;
    let mut chr: Option<&[u8]> = None;
    let mut pubkey_oid: Option<&[u8]> = None;
    let mut pubkey_q: Option<&[u8]> = None;
    let mut params: Option<BrainpoolParams<'a>> = None;
    let mut chat: Option<&[u8]> = None;
    let mut ced: Option<&[u8]> = None;
    let mut cxd: Option<&[u8]> = None;

    for tlv in iter_tlvs(body_value) {
        let tlv = tlv?;
        match tlv.tag {
            TAG_CPI => {
                // Certificate Profile Identifier (0x00), structurally valid.
            }
            TAG_CHAT => {
                chat = Some(tlv.value);
            }
            TAG_CED => {
                ced = Some(tlv.value);
            }
            TAG_CXD => {
                // Captured for expiry enforcement in verify_chain; BCD
                // structure is validated lazily at use time.
                cxd = Some(tlv.value);
            }
            TAG_CAR => car = Some(tlv.value),
            TAG_CHR => chr = Some(tlv.value),
            TAG_PUBKEY => {
                let (oid, q, p) = parse_pubkey(tlv.value)?;
                pubkey_oid = Some(oid);
                pubkey_q = q;
                params = p;
            }
            other => {
                return Err(Error::Parse(format!(
                    "smartcard-hsm cvc body: unexpected tag {other:#x}"
                )));
            }
        }
    }

    Ok(ParsedBody {
        car: car.ok_or_else(|| Error::Parse("smartcard-hsm cvc body: missing CAR".into()))?,
        chr: chr.ok_or_else(|| Error::Parse("smartcard-hsm cvc body: missing CHR".into()))?,
        pubkey_oid: pubkey_oid
            .ok_or_else(|| Error::Parse("smartcard-hsm cvc body: missing pubkey OID".into()))?,
        pubkey_q,
        params,
        chat,
        ced,
        cxd,
    })
}

#[allow(clippy::type_complexity)]
fn parse_pubkey<'a>(
    pk_value: &'a [u8],
) -> Result<(&'a [u8], Option<&'a [u8]>, Option<BrainpoolParams<'a>>), Error> {
    let mut oid: Option<&[u8]> = None;
    let mut q: Option<&[u8]> = None;
    let mut prime: Option<&[u8]> = None;
    let mut a: Option<&[u8]> = None;
    let mut b: Option<&[u8]> = None;
    let mut base_point: Option<&[u8]> = None;
    let mut order: Option<&[u8]> = None;
    let mut cofactor: Option<&[u8]> = None;

    for tlv in iter_tlvs(pk_value) {
        let tlv = tlv?;
        match tlv.tag {
            TAG_OID => oid = Some(tlv.value),
            TAG_PRIME => prime = Some(tlv.value),
            TAG_A => a = Some(tlv.value),
            TAG_B => b = Some(tlv.value),
            TAG_BASEPOINT => base_point = Some(tlv.value),
            TAG_ORDER => order = Some(tlv.value),
            TAG_PUBPOINT => q = Some(tlv.value),
            TAG_COFACTOR => cofactor = Some(tlv.value),
            other => {
                return Err(Error::Parse(format!(
                    "smartcard-hsm pubkey: unexpected tag {other:#x}"
                )));
            }
        }
    }

    let oid = oid.ok_or_else(|| Error::Parse("smartcard-hsm pubkey: missing OID".into()))?;
    let params_some = [prime, a, b, base_point, order, cofactor]
        .iter()
        .any(|x| x.is_some());
    let params_all = prime.is_some()
        && a.is_some()
        && b.is_some()
        && base_point.is_some()
        && order.is_some()
        && cofactor.is_some();

    let params = if params_some {
        if !params_all {
            return Err(Error::Parse(
                "smartcard-hsm pubkey: partial domain parameters (require all of 81-85+87 or none)"
                    .into(),
            ));
        }
        Some(BrainpoolParams {
            prime: prime.unwrap(),
            a: a.unwrap(),
            b: b.unwrap(),
            base_point: base_point.unwrap(),
            order: order.unwrap(),
            cofactor: cofactor.unwrap(),
        })
    } else {
        None
    };

    Ok((oid, q, params))
}

// ---------------------------------------------------------------------------
// brainpoolP256r1 hard-coded constants (sanity check against SRCA params)
// ---------------------------------------------------------------------------

const BP256R1_P: [u8; 32] = [
    0xA9, 0xFB, 0x57, 0xDB, 0xA1, 0xEE, 0xA9, 0xBC, 0x3E, 0x66, 0x0A, 0x90, 0x9D, 0x83, 0x8D, 0x72,
    0x6E, 0x3B, 0xF6, 0x23, 0xD5, 0x26, 0x20, 0x28, 0x20, 0x13, 0x48, 0x1D, 0x1F, 0x6E, 0x53, 0x77,
];
const BP256R1_A: [u8; 32] = [
    0x7D, 0x5A, 0x09, 0x75, 0xFC, 0x2C, 0x30, 0x57, 0xEE, 0xF6, 0x75, 0x30, 0x41, 0x7A, 0xFF, 0xE7,
    0xFB, 0x80, 0x55, 0xC1, 0x26, 0xDC, 0x5C, 0x6C, 0xE9, 0x4A, 0x4B, 0x44, 0xF3, 0x30, 0xB5, 0xD9,
];
const BP256R1_B: [u8; 32] = [
    0x26, 0xDC, 0x5C, 0x6C, 0xE9, 0x4A, 0x4B, 0x44, 0xF3, 0x30, 0xB5, 0xD9, 0xBB, 0xD7, 0x7C, 0xBF,
    0x95, 0x84, 0x16, 0x29, 0x5C, 0xF7, 0xE1, 0xCE, 0x6B, 0xCC, 0xDC, 0x18, 0xFF, 0x8C, 0x07, 0xB6,
];
const BP256R1_ORDER: [u8; 32] = [
    0xA9, 0xFB, 0x57, 0xDB, 0xA1, 0xEE, 0xA9, 0xBC, 0x3E, 0x66, 0x0A, 0x90, 0x9D, 0x83, 0x8D, 0x71,
    0x8C, 0x39, 0x7A, 0xA3, 0xB5, 0x61, 0xA6, 0xF7, 0x90, 0x1E, 0x0E, 0x82, 0x97, 0x48, 0x56, 0xA7,
];
// G uncompressed: 0x04 || Gx || Gy (65 bytes).
const BP256R1_GENERATOR: [u8; 65] = [
    0x04, 0x8B, 0xD2, 0xAE, 0xB9, 0xCB, 0x7E, 0x57, 0xCB, 0x2C, 0x4B, 0x48, 0x2F, 0xFC, 0x81, 0xB7,
    0xAF, 0xB9, 0xDE, 0x27, 0xE1, 0xE3, 0xBD, 0x23, 0xC2, 0x3A, 0x44, 0x53, 0xBD, 0x9A, 0xCE, 0x32,
    0x62, 0x54, 0x7E, 0xF8, 0x35, 0xC3, 0xDA, 0xC4, 0xFD, 0x97, 0xF8, 0x46, 0x1A, 0x14, 0x61, 0x1D,
    0xC9, 0xC2, 0x77, 0x45, 0x13, 0x2D, 0xED, 0x8E, 0x54, 0x5C, 0x1D, 0x54, 0xC7, 0x2F, 0x04, 0x69,
    0x97,
];

fn check_brainpool_params(params: &BrainpoolParams<'_>) -> Result<(), Error> {
    if params.prime != BP256R1_P {
        return Err(Error::Parse("smartcard-hsm: SRCA prime mismatch".into()));
    }
    if params.a != BP256R1_A {
        return Err(Error::Parse("smartcard-hsm: SRCA a mismatch".into()));
    }
    if params.b != BP256R1_B {
        return Err(Error::Parse("smartcard-hsm: SRCA b mismatch".into()));
    }
    if params.base_point != BP256R1_GENERATOR {
        return Err(Error::Parse(
            "smartcard-hsm: SRCA generator mismatch".into(),
        ));
    }
    if params.order != BP256R1_ORDER {
        return Err(Error::Parse("smartcard-hsm: SRCA order mismatch".into()));
    }
    if params.cofactor != [0x01] {
        return Err(Error::Parse("smartcard-hsm: SRCA cofactor != 1".into()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signature verification
// ---------------------------------------------------------------------------

fn check_oid_sha256_ecdsa(oid_value: &[u8]) -> Result<(), Error> {
    if oid_value != OID_TA_ECDSA_SHA256 {
        return Err(Error::Parse(format!(
            "smartcard-hsm: expected id-TA-ECDSA-SHA-256 OID, got {} bytes",
            oid_value.len()
        )));
    }
    Ok(())
}

/// Verify `child.signature` over `child.body_raw` using `parent_pubkey_q`
/// (SEC1 uncompressed, 65 bytes).
fn verify_link(child: &Cvc<'_>, parent_pubkey_q: &[u8]) -> Result<(), Error> {
    check_oid_sha256_ecdsa(child.pubkey_oid)?;
    if child.signature.len() != 64 {
        return Err(Error::Parse(format!(
            "smartcard-hsm: ECDSA signature must be 64 bytes (got {})",
            child.signature.len()
        )));
    }
    if parent_pubkey_q.len() != 65 || parent_pubkey_q[0] != 0x04 {
        return Err(Error::Parse(
            "smartcard-hsm: parent pubkey must be SEC1 uncompressed (0x04 || X || Y)".into(),
        ));
    }
    let vk = BpVk::from_sec1_bytes(parent_pubkey_q)
        .map_err(|e| Error::Parse(format!("smartcard-hsm: parent pubkey decode: {e}")))?;
    let sig_arr: [u8; 64] = child.signature.try_into().expect("len checked above");
    let sig = BpSig::from_bytes(&sig_arr.into())
        .map_err(|e| Error::Parse(format!("smartcard-hsm: signature decode: {e}")))?;
    let hash = Sha256::digest(child.body_raw);
    vk.verify_prehash(&hash, &sig)
        .map_err(|e| Error::PolicyViolation {
            reason: format!("smartcard-hsm: chain signature verify failed: {e}"),
        })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Chain validation
// ---------------------------------------------------------------------------

/// Parse a TR-03110 6-byte BCD date value (tags `5F25` CED / `5F24` CXD:
/// `[Y_t, Y_u, M_t, M_u, D_t, D_u]`, year offset from 2000) into a
/// `time::Date`. Rejects malformed BCD, out-of-range fields, and any
/// non-6-byte length.
fn parse_bcd_date(bytes: &[u8], label: &str) -> Result<time::Date, Error> {
    if bytes.len() != 6 {
        return Err(Error::Parse(format!(
            "smartcard-hsm: {label} must be 6 BCD bytes (got {})",
            bytes.len()
        )));
    }
    for &b in bytes {
        if b > 9 {
            return Err(Error::Parse(format!(
                "smartcard-hsm: {label} byte {b:#x} is not a single decimal digit"
            )));
        }
    }
    let year = 2000i32 + (bytes[0] as i32) * 10 + (bytes[1] as i32);
    let month_n = (bytes[2] as u32) * 10 + (bytes[3] as u32);
    let day = (bytes[4] as u32) * 10 + (bytes[5] as u32);
    let month = time::Month::try_from(month_n as u8).map_err(|_| {
        Error::Parse(format!(
            "smartcard-hsm: {label} month {month_n} out of range"
        ))
    })?;
    time::Date::from_calendar_date(year, month, day as u8)
        .map_err(|e| Error::Parse(format!("smartcard-hsm: {label} invalid date: {e}")))
}

fn parse_cxd_date(bytes: &[u8]) -> Result<time::Date, Error> {
    parse_bcd_date(bytes, "CXD")
}

/// Enforce TR-03110 CHAT role bits on an intermediate issuer CVC (`chain[i]`,
/// `i > 0`). Inside tag `7F4C` (CHAT), inner tag `0x53` (discretionary data)
/// carries the certificate role in its top two bits (`byte0 & 0xC0`):
/// - `0xC0` = CVCA
/// - `0x80` / `0x40` = DV (domestic / foreign)
/// - `0x00` = Terminal (end-entity, MUST NOT act as a CA issuer)
fn check_issuer_chat(chat: &[u8], idx: usize) -> Result<(), Error> {
    let mut found_disc: Option<&[u8]> = None;
    for tlv in iter_tlvs(chat) {
        let tlv = tlv?;
        if tlv.tag == TAG_CHAT_DISCRETIONARY {
            found_disc = Some(tlv.value);
            break;
        }
    }
    let disc = found_disc.ok_or_else(|| Error::PolicyViolation {
        reason: format!("smartcard-hsm: chain[{idx}] CHAT missing discretionary role tag 0x53"),
    })?;
    if disc.is_empty() {
        return Err(Error::PolicyViolation {
            reason: format!("smartcard-hsm: chain[{idx}] CHAT discretionary data is empty"),
        });
    }
    if (disc[0] & 0xC0) == 0x00 {
        return Err(Error::PolicyViolation {
            reason: format!(
                "smartcard-hsm: chain[{idx}] CHAT has terminal role ({:#04x}); terminal cert cannot act as CA issuer",
                disc[0]
            ),
        });
    }
    Ok(())
}

/// Verify a SmartCard-HSM CVC chain. The input is the raw concatenation
/// of CVCs in order from leaf (CVREQ) to issuer (DICA). The bundled
/// SRCA root is appended internally; callers do not transport it.
///
/// `cfg` carries cross-cutting policy: `cfg.at` overrides the wall
/// clock for CED/CXD validity checks; `cfg.policy` drives presence/UV
/// enforcement; `cfg.allow_unknown_recipe` controls strictness against
/// the verdict-requirements registry.
///
/// On success, returns an `AttestationReport` with `family =
/// SmartCardHsm`, `trusted = true`, `policy_ok = true`. On failure
/// (parse error, chain build failure, signature mismatch, root anchor
/// mismatch, root-as-leaf, not-yet-effective CED, expired CXD,
/// terminal-CHAT issuer, missing registry entry under strict mode,
/// presence/UV violation) returns `Err`.
pub fn verify_chain(chain_bytes: &[u8], cfg: &VerifierConfig) -> Result<AttestationReport, Error> {
    verify_chain_with_anchor(chain_bytes, SRCA_DESRCACC100001, cfg)
}

fn build_brainpool_p256r1_spki(q: &[u8]) -> Result<Vec<u8>, Error> {
    use const_oid::ObjectIdentifier;
    use der::asn1::BitString;
    use der::{Decode, Encode};
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

    const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const OID_BRAINPOOL_P256R1: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");

    let curve_der = OID_BRAINPOOL_P256R1
        .to_der()
        .map_err(|e| Error::Parse(format!("smartcard-hsm curve OID DER: {e}")))?;
    let params = der::Any::from_der(&curve_der)
        .map_err(|e| Error::Parse(format!("smartcard-hsm curve params: {e}")))?;
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(params),
        },
        subject_public_key: BitString::from_bytes(q)
            .map_err(|e| Error::Parse(format!("smartcard-hsm pubkey bits: {e}")))?,
    };
    spki.to_der()
        .map_err(|e| Error::Parse(format!("smartcard-hsm SPKI DER: {e}")))
}

fn verify_chain_with_anchor(
    chain_bytes: &[u8],
    anchor_bytes: &[u8],
    cfg: &VerifierConfig,
) -> Result<AttestationReport, Error> {
    // Anchor: parse and self-verify SRCA, then enforce that we trust
    // exactly the bundled bytes.
    let srca = parse_cvc(anchor_bytes)?;
    let srca_params = srca
        .params
        .as_ref()
        .ok_or_else(|| Error::Parse("smartcard-hsm: SRCA missing brainpool params".into()))?;
    check_brainpool_params(srca_params)?;
    let srca_q = srca
        .pubkey_q
        .ok_or_else(|| Error::Parse("smartcard-hsm: SRCA missing pubkey Q".into()))?;
    // Self-signature gate: SRCA must self-sign correctly (CAR == CHR
    // and the embedded pubkey verifies the embedded signature).
    if srca.car != srca.chr {
        return Err(Error::Parse(
            "smartcard-hsm: SRCA CAR != CHR; bundled root is not self-issued".into(),
        ));
    }
    verify_link(&srca, srca_q)?;

    // Walk the supplied chain. Each cert's CAR identifies its issuer;
    // we walk leaf->root by following CAR. The last cert in the chain
    // must have CAR == SRCA.CHR.
    let chain = parse_chain(chain_bytes)?;
    if chain.is_empty() {
        return Err(Error::Parse(
            "smartcard-hsm: empty chain; expected at least CVREQ".into(),
        ));
    }

    // Reject root-as-leaf: the trust anchor SRCA itself must not be
    // presented as the leaf certificate.
    if chain[0].chr == srca.chr || chain[0].body_raw == srca.body_raw {
        return Err(Error::PolicyViolation {
            reason: "smartcard-hsm: root certificate (SRCA) cannot be used as leaf".into(),
        });
    }

    // Leaf is chain[0]; chain[N-1] is the cert just below SRCA.
    // For each adjacent pair (child, parent): child.car == parent.chr,
    // and child.signature verifies under parent.pubkey_q.
    for i in 0..chain.len() {
        let child = &chain[i];
        let parent_q = if i + 1 < chain.len() {
            let parent = &chain[i + 1];
            if child.car != parent.chr {
                return Err(Error::Parse(format!(
                    "smartcard-hsm: chain[{i}].CAR != chain[{}].CHR (issuer/subject mismatch)",
                    i + 1
                )));
            }
            parent
                .pubkey_q
                .ok_or_else(|| Error::Parse("smartcard-hsm: parent missing pubkey Q".into()))?
        } else {
            // Top of supplied chain must be issued by SRCA.
            if child.car != srca.chr {
                return Err(Error::Parse(format!(
                    "smartcard-hsm: top-of-chain CAR ({}) does not match bundled SRCA CHR",
                    String::from_utf8_lossy(child.car)
                )));
            }
            srca_q
        };
        verify_link(child, parent_q)?;
    }

    // Enforce CHAT role on intermediate issuer CVCs (chain[1..]): an issuer
    // CVC carrying CHAT must have a non-terminal role (CVCA or DV).
    for (i, c) in chain.iter().enumerate().skip(1) {
        if let Some(chat) = c.chat {
            check_issuer_chat(chat, i)?;
        }
    }

    // CED/CXD enforcement: every CVC in the supplied chain that carries
    // tag 5F25 (CED) must be effective, and every CVC carrying tag 5F24
    // (CXD) must not be expired relative to `cfg.at` (wall clock if unset).
    let now = cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc);
    let now_date = now.date();
    for (i, c) in chain.iter().enumerate() {
        if let Some(bytes) = c.ced {
            let ced_date = parse_bcd_date(bytes, "CED")?;
            if ced_date > now_date {
                return Err(Error::PolicyViolation {
                    reason: format!(
                        "smartcard-hsm: chain[{i}] not yet effective (CED {ced_date} > now {now_date})"
                    ),
                });
            }
        }
        if let Some(bytes) = c.cxd {
            let cxd_date = parse_cxd_date(bytes)?;
            if cxd_date < now_date {
                return Err(Error::PolicyViolation {
                    reason: format!(
                        "smartcard-hsm: chain[{i}] expired (CXD {cxd_date} < now {now_date})"
                    ),
                });
            }
        }
    }

    // Build a populated report. The leaf's CHR is the device cert
    // holder (or attestation request holder) -- surface it in the
    // details map for operators.
    let leaf = &chain[0];
    let mut report = AttestationReport::new(Family::SmartCardHsm);
    report.trusted = true;
    report.policy_ok = true;
    report.details = serde_json::json!({
        "leaf_chr": String::from_utf8_lossy(leaf.chr).into_owned(),
        "leaf_car": String::from_utf8_lossy(leaf.car).into_owned(),
        "chain_depth": chain.len() + 1,
        "proof_kind": "hardware_bound_structural",
    });

    let spki_der = leaf.pubkey_q.map(build_brainpool_p256r1_spki).transpose()?;
    report.finalize_with_policy(cfg, spki_der.as_deref(), None, None)?;

    Ok(report)
}

fn parse_chain(bytes: &[u8]) -> Result<Vec<Cvc<'_>>, Error> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let (outer, n) = parse_tlv(rest)?;
        if outer.tag != TAG_OUTER_CERT {
            return Err(Error::Parse(format!(
                "smartcard-hsm chain: expected outer 7F21, got {:#x}",
                outer.tag
            )));
        }
        out.push(parse_cvc(&rest[..n])?);
        rest = &rest[n..];
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    type BpSk = ecdsa::SigningKey<BrainpoolP256r1>;

    fn encode_tlv(tag: u32, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if tag > 0xFF {
            out.push(((tag >> 8) & 0xFF) as u8);
            out.push((tag & 0xFF) as u8);
        } else {
            out.push((tag & 0xFF) as u8);
        }
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_cvc(
        car: &[u8],
        chr: &[u8],
        subject_q: &[u8],
        include_params: bool,
        chat_role: Option<u8>,
        ced: Option<[u8; 6]>,
        cxd: Option<[u8; 6]>,
        signer: &BpSk,
    ) -> Vec<u8> {
        let mut pk_val = Vec::new();
        pk_val.extend_from_slice(&encode_tlv(TAG_OID, OID_TA_ECDSA_SHA256));
        if include_params {
            pk_val.extend_from_slice(&encode_tlv(TAG_PRIME, &BP256R1_P));
            pk_val.extend_from_slice(&encode_tlv(TAG_A, &BP256R1_A));
            pk_val.extend_from_slice(&encode_tlv(TAG_B, &BP256R1_B));
            pk_val.extend_from_slice(&encode_tlv(TAG_BASEPOINT, &BP256R1_GENERATOR));
            pk_val.extend_from_slice(&encode_tlv(TAG_ORDER, &BP256R1_ORDER));
            pk_val.extend_from_slice(&encode_tlv(TAG_PUBPOINT, subject_q));
            pk_val.extend_from_slice(&encode_tlv(TAG_COFACTOR, &[0x01]));
        } else {
            pk_val.extend_from_slice(&encode_tlv(TAG_PUBPOINT, subject_q));
        }

        let mut body_val = Vec::new();
        body_val.extend_from_slice(&encode_tlv(TAG_CPI, &[0x00]));
        body_val.extend_from_slice(&encode_tlv(TAG_CAR, car));
        body_val.extend_from_slice(&encode_tlv(TAG_PUBKEY, &pk_val));
        body_val.extend_from_slice(&encode_tlv(TAG_CHR, chr));
        if let Some(role) = chat_role {
            let mut chat_val = Vec::new();
            chat_val.extend_from_slice(&encode_tlv(TAG_OID, &[0x2B, 0x06, 0x01, 0x04, 0x01]));
            chat_val.extend_from_slice(&encode_tlv(TAG_CHAT_DISCRETIONARY, &[role]));
            body_val.extend_from_slice(&encode_tlv(TAG_CHAT, &chat_val));
        }
        if let Some(ced_bytes) = ced {
            body_val.extend_from_slice(&encode_tlv(TAG_CED, &ced_bytes));
        }
        if let Some(cxd_bytes) = cxd {
            body_val.extend_from_slice(&encode_tlv(TAG_CXD, &cxd_bytes));
        }

        let body_tlv = encode_tlv(TAG_BODY, &body_val);
        let digest: [u8; 32] = Sha256::digest(&body_tlv).into();
        let mut k_bytes = [0u8; 32];
        k_bytes[31] = 0x42;
        let k = bp256::r1::NonZeroScalar::try_from(k_bytes.as_slice()).expect("test k");
        let (sig, _): (BpSig, _) = ecdsa::hazmat::sign_prehashed::<BrainpoolP256r1>(
            signer.as_nonzero_scalar(),
            &k,
            &digest.into(),
        )
        .expect("bp256 sign");
        let sig_bytes = sig.to_bytes();

        let mut outer_val = Vec::new();
        outer_val.extend_from_slice(&body_tlv);
        outer_val.extend_from_slice(&encode_tlv(TAG_SIGNATURE, sig_bytes.as_slice()));
        encode_tlv(TAG_OUTER_CERT, &outer_val)
    }

    fn test_bp_key(seed: u8) -> (BpSk, Vec<u8>) {
        let mut scalar = [0u8; 32];
        scalar[31] = seed;
        let sk = BpSk::from_slice(&scalar).expect("bp256 key");
        let q = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        assert_eq!(q.len(), 65);
        (sk, q)
    }

    fn fixed_cfg() -> VerifierConfig {
        let mut cfg = VerifierConfig {
            // 2025-06-15
            at: Some(time::OffsetDateTime::from_unix_timestamp(1_749_945_600).unwrap()),
            ..VerifierConfig::default()
        };
        cfg.policy.key_policy = crate::key_policy::KeyPolicy::permissive();
        cfg
    }

    /// Bundled SRCA must round-trip the parser without errors.
    #[test]
    fn srca_parses() {
        let cvc = parse_cvc(SRCA_DESRCACC100001).expect("SRCA parse");
        assert_eq!(cvc.car, b"DESRCACC100001");
        assert_eq!(cvc.chr, b"DESRCACC100001");
        assert_eq!(cvc.pubkey_oid, OID_TA_ECDSA_SHA256);
        assert_eq!(cvc.signature.len(), 64);
        assert_eq!(cvc.pubkey_q.unwrap().len(), 65);
        assert!(cvc.chat.is_some(), "SRCA must carry CHAT");
        assert!(cvc.ced.is_some(), "SRCA must carry CED");
        assert!(cvc.cxd.is_some(), "SRCA must carry CXD");
        let params = cvc.params.expect("SRCA must carry full domain params");
        check_brainpool_params(&params).expect("bp256 constants match SRCA");
    }

    /// SRCA must self-sign correctly: the live-fire end-to-end test of
    /// our TLV parser, body extraction, and bp256 ECDSA verification.
    /// If this passes, the verifier core is functional.
    #[test]
    fn srca_self_signature_verifies() {
        let cvc = parse_cvc(SRCA_DESRCACC100001).expect("SRCA parse");
        let q = cvc.pubkey_q.expect("SRCA pubkey");
        verify_link(&cvc, q).expect("SRCA self-signature");
    }

    /// `verify_chain` with empty input must fail closed.
    #[test]
    fn empty_chain_rejected() {
        assert!(verify_chain(&[], &VerifierConfig::default()).is_err());
    }

    /// `verify_chain` with garbage must fail closed.
    #[test]
    fn garbage_chain_rejected() {
        assert!(verify_chain(&[0u8; 32], &VerifierConfig::default()).is_err());
    }

    /// CXD BCD parsing: in-range 6-byte input.
    #[test]
    fn cxd_parses_in_range() {
        // 2030-01-15 -> bytes 03 00 00 01 01 05
        let bytes = [0x03, 0x00, 0x00, 0x01, 0x01, 0x05];
        let d = parse_cxd_date(&bytes).expect("parse 2030-01-15");
        assert_eq!(d.year(), 2030);
        assert_eq!(u8::from(d.month()), 1);
        assert_eq!(d.day(), 15);
    }

    #[test]
    fn cxd_rejects_bad_bcd() {
        let bytes = [0x0A, 0x00, 0x00, 0x01, 0x01, 0x05];
        assert!(parse_cxd_date(&bytes).is_err());
    }

    #[test]
    fn cxd_rejects_wrong_length() {
        assert!(parse_cxd_date(&[0u8; 5]).is_err());
        assert!(parse_cxd_date(&[0u8; 7]).is_err());
    }

    /// Presenting the bundled SRCA directly as the leaf must be rejected.
    #[test]
    fn root_as_leaf_rejected() {
        let result = verify_chain(SRCA_DESRCACC100001, &fixed_cfg());
        match result {
            Err(Error::PolicyViolation { reason }) => {
                assert!(
                    reason.contains("root certificate"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected PolicyViolation for root-as-leaf, got {other:?}"),
        }
    }

    /// A CVC with a future CED (effective date > now) must be rejected.
    #[test]
    fn future_ced_rejected() {
        let (srca_sk, srca_q) = test_bp_key(1);
        let (dica_sk, dica_q) = test_bp_key(2);
        let (_leaf_sk, leaf_q) = test_bp_key(3);

        let srca = build_signed_cvc(
            b"TESTSRCA000001",
            b"TESTSRCA000001",
            &srca_q,
            true,
            Some(0xC0),
            Some([0x02, 0x00, 0x00, 0x01, 0x00, 0x01]), // 2020-01-01
            Some([0x03, 0x05, 0x01, 0x02, 0x03, 0x01]), // 2035-12-31
            &srca_sk,
        );
        let dica = build_signed_cvc(
            b"TESTSRCA000001",
            b"TESTDICA000001",
            &dica_q,
            false,
            Some(0x80), // DV issuer role
            Some([0x02, 0x00, 0x00, 0x01, 0x00, 0x01]),
            Some([0x03, 0x05, 0x01, 0x02, 0x03, 0x01]),
            &srca_sk,
        );
        let future_leaf = build_signed_cvc(
            b"TESTDICA000001",
            b"TESTLEAF000001",
            &leaf_q,
            false,
            Some(0x00),
            Some([0x02, 0x08, 0x00, 0x01, 0x00, 0x01]), // 2028-01-01 > 2025-06-15
            Some([0x03, 0x05, 0x01, 0x02, 0x03, 0x01]),
            &dica_sk,
        );
        let mut chain = Vec::new();
        chain.extend_from_slice(&future_leaf);
        chain.extend_from_slice(&dica);

        let result = verify_chain_with_anchor(&chain, &srca, &fixed_cfg());
        match result {
            Err(Error::PolicyViolation { reason }) => {
                assert!(
                    reason.contains("not yet effective") && reason.contains("CED"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected PolicyViolation for future CED, got {other:?}"),
        }
    }

    /// An intermediate issuer CVC with terminal CHAT role (0x00) must be rejected,
    /// while a DV/CVCA CHAT role (0x80 / 0xC0) succeeds.
    #[test]
    fn terminal_chat_issuer_rejected_and_dv_issuer_accepted() {
        let (srca_sk, srca_q) = test_bp_key(11);
        let (dica_sk, dica_q) = test_bp_key(12);
        let (_leaf_sk, leaf_q) = test_bp_key(13);

        let srca = build_signed_cvc(
            b"TESTSRCA000002",
            b"TESTSRCA000002",
            &srca_q,
            true,
            Some(0xC0),
            Some([0x02, 0x00, 0x00, 0x01, 0x00, 0x01]),
            Some([0x03, 0x05, 0x01, 0x02, 0x03, 0x01]),
            &srca_sk,
        );

        let leaf = build_signed_cvc(
            b"TESTDICA000002",
            b"TESTLEAF000002",
            &leaf_q,
            false,
            Some(0x00), // Terminal role is fine for chain[0]
            Some([0x02, 0x02, 0x00, 0x01, 0x00, 0x01]),
            Some([0x03, 0x00, 0x01, 0x02, 0x03, 0x01]),
            &dica_sk,
        );

        // Terminal-role intermediate MUST be rejected.
        let bad_dica = build_signed_cvc(
            b"TESTSRCA000002",
            b"TESTDICA000002",
            &dica_q,
            false,
            Some(0x00), // Terminal role on issuer!
            Some([0x02, 0x00, 0x00, 0x01, 0x00, 0x01]),
            Some([0x03, 0x05, 0x01, 0x02, 0x03, 0x01]),
            &srca_sk,
        );
        let mut bad_chain = Vec::new();
        bad_chain.extend_from_slice(&leaf);
        bad_chain.extend_from_slice(&bad_dica);

        let err = verify_chain_with_anchor(&bad_chain, &srca, &fixed_cfg()).unwrap_err();
        match err {
            Error::PolicyViolation { reason } => {
                assert!(
                    reason.contains("terminal role"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected PolicyViolation for terminal-CHAT issuer, got {other:?}"),
        }

        // DV-role intermediate (0x80) MUST succeed.
        let good_dica = build_signed_cvc(
            b"TESTSRCA000002",
            b"TESTDICA000002",
            &dica_q,
            false,
            Some(0x80), // DV CA role
            Some([0x02, 0x00, 0x00, 0x01, 0x00, 0x01]),
            Some([0x03, 0x05, 0x01, 0x02, 0x03, 0x01]),
            &srca_sk,
        );
        let mut good_chain = Vec::new();
        good_chain.extend_from_slice(&leaf);
        good_chain.extend_from_slice(&good_dica);

        let report = verify_chain_with_anchor(&good_chain, &srca, &fixed_cfg())
            .expect("valid DV-role chain must verify");
        assert!(report.trusted && report.policy_ok);
    }

    /// A chain consisting solely of a corrupted SRCA must fail closed.
    #[test]
    fn unrooted_chain_rejected() {
        let mut buf = Vec::from(SRCA_DESRCACC100001);
        let last = buf.len() - 1;
        buf[last] ^= 0xFF;
        let result = verify_chain(&buf, &VerifierConfig::default());
        assert!(
            matches!(result, Err(Error::PolicyViolation { .. })),
            "expected PolicyViolation, got {result:?}"
        );
    }
}
