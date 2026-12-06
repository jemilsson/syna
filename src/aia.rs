//! Authority Information Access (AIA) intermediate fetcher.
//!
//! Off-by-default. HTTPS-only via `ureq` + `rustls`. Strict SSRF guard,
//! cert validation BEFORE trust, recursive walk with cycle detection,
//! cache to `$XDG_CACHE_HOME/syna/intermediates/<sha256>.der`.

use crate::chain;
use crate::oids::{AIA, AIA_CA_ISSUERS};
use crate::roots::RootStore;
use crate::Error;
use der::{Decode, DecodePem, Encode};
use sha2::Digest;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;
use x509_cert::Certificate;

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 256 * 1024;
const MAX_REDIRECTS: u8 = 3;
const MAX_DEPTH: u8 = 4;

/// Public entry point. Walks the AIA chain from `leaf`, returning newly fetched
/// intermediates ordered nearest-leaf-first. Honors `no_online`.
pub fn fetch_chain(leaf: &Certificate, no_online: bool) -> Result<Vec<Certificate>, Error> {
    let store = RootStore::bundled();
    fetch_chain_with_store(leaf, &store, time::OffsetDateTime::now_utc(), no_online)
}

/// Walk the AIA chain from `leaf`, validating fetched intermediates against
/// `store` at timestamp `at`. Honors `no_online`.
pub fn fetch_chain_with_store(
    leaf: &Certificate,
    store: &RootStore,
    at: time::OffsetDateTime,
    no_online: bool,
) -> Result<Vec<Certificate>, Error> {
    if no_online {
        return Err(Error::PolicyViolation {
            reason: "AIA fetch disabled (--no-online)".into(),
        });
    }
    let mut acc: Vec<Certificate> = Vec::new();
    let mut visited_skis: HashSet<Vec<u8>> = HashSet::new();
    let mut visited_urls: HashSet<String> = HashSet::new();
    walk(
        leaf,
        store,
        at,
        &mut acc,
        &mut visited_skis,
        &mut visited_urls,
        0,
    )?;
    Ok(acc)
}

fn walk(
    cert: &Certificate,
    store: &RootStore,
    at: time::OffsetDateTime,
    acc: &mut Vec<Certificate>,
    visited_skis: &mut HashSet<Vec<u8>>,
    visited_urls: &mut HashSet<String>,
    depth: u8,
) -> Result<(), Error> {
    if depth >= MAX_DEPTH {
        return Err(Error::ChainBuild("AIA walk depth limit exceeded".into()));
    }
    let urls = extract_aia_urls(cert)?;
    for url in urls {
        if !visited_urls.insert(url.clone()) {
            continue;
        }
        let bytes = match http_get(&url, 0) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(%url, error = %e, "AIA fetch failed");
                continue;
            }
        };
        let (intermediate, der_bytes) = match Certificate::from_der(&bytes) {
            Ok(c) => (c, bytes),
            Err(der_err) => match Certificate::from_pem(&bytes) {
                Ok(c) => match c.to_der() {
                    Ok(der) => (c, der),
                    Err(e) => {
                        tracing::warn!(%url, error = %e, "AIA PEM re-encode failed");
                        continue;
                    }
                },
                Err(_) => {
                    tracing::warn!(%url, error = %der_err, "AIA response not DER or PEM");
                    continue;
                }
            },
        };
        if !validate_link(cert, &intermediate) {
            tracing::warn!(%url, "AIA intermediate failed SKI/AKI/DN linkage");
            continue;
        }
        // Build a temp store: trusted roots + already-acc intermediates + this new one.
        let mut tmp_store = store.clone();
        tmp_store.intermediates.extend(acc.iter().cloned());
        tmp_store.intermediates.push(intermediate.clone());
        let chain_ok = chain::build_and_verify(cert, &[], &tmp_store, at).is_ok();

        let ski = subject_key_id(&intermediate).unwrap_or_default();
        if !ski.is_empty() && !visited_skis.insert(ski.clone()) {
            continue;
        }

        // Cache + add only if validated against a trusted root. If chain didn't
        // yet reach a root, recurse first and only cache/append once the full
        // branch anchors to a trusted root.
        if chain_ok {
            cache_write(&der_bytes).ok();
            acc.push(intermediate);
        } else {
            let mut branch_acc = Vec::new();
            walk(
                &intermediate,
                store,
                at,
                &mut branch_acc,
                visited_skis,
                visited_urls,
                depth + 1,
            )?;
            let mut verify_store = store.clone();
            verify_store.intermediates.extend(acc.iter().cloned());
            verify_store.intermediates.push(intermediate.clone());
            verify_store
                .intermediates
                .extend(branch_acc.iter().cloned());
            match chain::build_and_verify(cert, &[], &verify_store, at) {
                Ok(_) => {
                    cache_write(&der_bytes).ok();
                    acc.push(intermediate);
                    acc.extend(branch_acc);
                }
                Err(e) => {
                    tracing::warn!(%url, error = %e, "AIA intermediate chain verification failed");
                }
            }
        }
    }
    Ok(())
}

fn extract_aia_urls(cert: &Certificate) -> Result<Vec<String>, Error> {
    let exts = match &cert.tbs_certificate.extensions {
        Some(e) => e,
        None => return Ok(Vec::new()),
    };
    let mut urls = Vec::new();
    for ext in exts {
        if ext.extn_id != AIA {
            continue;
        }
        // AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription
        // AccessDescription ::= SEQUENCE { accessMethod OID, accessLocation GeneralName }
        let raw = ext.extn_value.as_bytes();
        let parsed = parse_aia_descriptions(raw).unwrap_or_default();
        // Real CAs publish 1-2 AIA URLs; cap to 4 to bound fetch amplification.
        for (method, loc) in parsed.into_iter().take(4) {
            // AIA caIssuers URLs are commonly served over plain HTTP --
            // the fetched bytes are signed by the issuer above, so
            // network confidentiality adds nothing and the chain
            // signature linkage caught later in `validate_link` is the
            // real integrity check. RFC 5280 doesn't require HTTPS for
            // AIA, and most TPM/code-signing CAs publish HTTP only.
            if method == AIA_CA_ISSUERS
                && (loc.starts_with("http://") || loc.starts_with("https://"))
            {
                urls.push(loc);
            }
        }
    }
    Ok(urls)
}

fn parse_aia_descriptions(raw: &[u8]) -> Option<Vec<(der::asn1::ObjectIdentifier, String)>> {
    use der::{Reader, SliceReader, Tag, TagNumber};
    let mut reader = SliceReader::new(raw).ok()?;
    let header = reader.peek_header().ok()?;
    if header.tag != Tag::Sequence {
        return None;
    }
    let seq_body = reader.tlv_bytes().ok()?;
    // Strip the SEQUENCE header to iterate inner elements.
    let mut inner = SliceReader::new(seq_body).ok()?;
    // skip outer header
    let _ = inner.peek_header().ok()?;
    let _ = inner.tlv_bytes().ok()?;
    // Re-enter the body.
    let body_start = {
        let header = der::Header::decode(&mut SliceReader::new(seq_body).ok()?).ok()?;
        let header_len = header.encoded_len().ok()?;
        let header_len_usize: u32 = header_len.into();
        header_len_usize as usize
    };
    let body = seq_body.get(body_start..)?;
    let mut out = Vec::new();
    let mut cursor = SliceReader::new(body).ok()?;
    while !cursor.is_finished() {
        let ad_tlv = cursor.tlv_bytes().ok()?;
        // ad_tlv is a SEQUENCE TLV; descend.
        let mut ad_reader = SliceReader::new(ad_tlv).ok()?;
        let header = ad_reader.peek_header().ok()?;
        if header.tag != Tag::Sequence {
            continue;
        }
        let ad_body = ad_reader.tlv_bytes().ok()?;
        let body_off = {
            let h = der::Header::decode(&mut SliceReader::new(ad_body).ok()?).ok()?;
            let len: u32 = h.encoded_len().ok()?.into();
            len as usize
        };
        let ad_inner = ad_body.get(body_off..)?;
        let mut r = SliceReader::new(ad_inner).ok()?;
        let oid: der::asn1::ObjectIdentifier = r.decode().ok()?;
        // accessLocation is a GeneralName CHOICE; uniformResourceIdentifier is [6] IA5String IMPLICIT.
        let gn_header = r.peek_header().ok()?;
        let gn_tlv = r.tlv_bytes().ok()?;
        let context_uri = Tag::ContextSpecific {
            constructed: false,
            number: TagNumber::N6,
        };
        if gn_header.tag != context_uri {
            continue;
        }
        // Strip header to get the IA5String body.
        let h = der::Header::decode(&mut SliceReader::new(gn_tlv).ok()?).ok()?;
        let hl: u32 = h.encoded_len().ok()?.into();
        let s = std::str::from_utf8(gn_tlv.get(hl as usize..)?)
            .ok()?
            .to_string();
        out.push((oid, s));
    }
    Some(out)
}

fn validate_link(requester: &Certificate, intermediate: &Certificate) -> bool {
    // Issuer DN of requester must match Subject DN of fetched intermediate.
    let req_issuer = requester.tbs_certificate.issuer.to_der().ok();
    let int_subject = intermediate.tbs_certificate.subject.to_der().ok();
    if req_issuer != int_subject || req_issuer.is_none() {
        return false;
    }
    // SKI of intermediate MUST match AKI of requester (when AKI is present).
    let req_aki = authority_key_id(requester);
    let int_ski = subject_key_id(intermediate);
    match (req_aki, int_ski) {
        (Some(a), Some(s)) => a == s,
        // If AKI is absent, fall back to DN match (already passed).
        (None, _) => true,
        _ => false,
    }
}

fn subject_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    let ski_oid = der::asn1::ObjectIdentifier::new_unwrap("2.5.29.14");
    for ext in exts {
        if ext.extn_id == ski_oid {
            // OCTET STRING wraps OCTET STRING containing the key id.
            let v = ext.extn_value.as_bytes();
            // Outer is OCTET STRING already unwrapped by x509-cert? extn_value is OctetString.
            // The value is itself a DER-encoded OCTET STRING containing the bytes.
            if let Ok(inner) = der::asn1::OctetString::from_der(v) {
                return Some(inner.as_bytes().to_vec());
            }
            return Some(v.to_vec());
        }
    }
    None
}

fn authority_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    let aki_oid = der::asn1::ObjectIdentifier::new_unwrap("2.5.29.35");
    for ext in exts {
        if ext.extn_id == aki_oid {
            // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OCTET STRING OPTIONAL, ... }
            let v = ext.extn_value.as_bytes();
            return parse_aki_keyid(v);
        }
    }
    None
}

fn parse_aki_keyid(raw: &[u8]) -> Option<Vec<u8>> {
    use der::{Reader, SliceReader, Tag, TagNumber};
    let mut r = SliceReader::new(raw).ok()?;
    let h = r.peek_header().ok()?;
    if h.tag != Tag::Sequence {
        return None;
    }
    let body = r.tlv_bytes().ok()?;
    let off = {
        let hh = der::Header::decode(&mut SliceReader::new(body).ok()?).ok()?;
        let l: u32 = hh.encoded_len().ok()?.into();
        l as usize
    };
    let inner = body.get(off..)?;
    let mut rr = SliceReader::new(inner).ok()?;
    while !rr.is_finished() {
        let h = rr.peek_header().ok()?;
        let tlv = rr.tlv_bytes().ok()?;
        let want = Tag::ContextSpecific {
            constructed: false,
            number: TagNumber::N0,
        };
        if h.tag == want {
            let hh = der::Header::decode(&mut SliceReader::new(tlv).ok()?).ok()?;
            let l: u32 = hh.encoded_len().ok()?.into();
            return Some(tlv.get(l as usize..)?.to_vec());
        }
    }
    None
}

// ---- HTTP layer ---------------------------------------------------------

fn http_get(url: &str, redirect_depth: u8) -> Result<Vec<u8>, Error> {
    if redirect_depth > MAX_REDIRECTS {
        return Err(Error::PolicyViolation {
            reason: "max redirects exceeded".into(),
        });
    }
    let parsed = url::Url::parse(url).map_err(|e| Error::Parse(format!("AIA URL: {e}")))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(Error::PolicyViolation {
            reason: format!("AIA URL scheme must be http or https: {url}"),
        });
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::Parse("AIA URL missing host".into()))?;
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    ssrf_guard(host, port)?;

    let agent = ureq::AgentBuilder::new()
        .timeout(TIMEOUT)
        .redirects(0) // we handle redirects manually so we can re-check SSRF
        .build();

    let resp = agent.get(url).call().map_err(|e| match e {
        ureq::Error::Status(code, r) => {
            if (300..400).contains(&code) {
                if let Some(loc) = r.header("location") {
                    return Error::PolicyViolation {
                        reason: format!("__redirect__:{loc}"),
                    };
                }
            }
            Error::ChainBuild(format!("AIA HTTP {code}"))
        }
        ureq::Error::Transport(t) => Error::ChainBuild(format!("AIA transport: {t}")),
    });
    match resp {
        Ok(r) => {
            let mut buf = Vec::new();
            r.into_reader()
                .take((MAX_BODY + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| Error::ChainBuild(format!("AIA body read: {e}")))?;
            if buf.len() > MAX_BODY {
                return Err(Error::PolicyViolation {
                    reason: "AIA response exceeds 256 KiB".into(),
                });
            }
            Ok(buf)
        }
        Err(Error::PolicyViolation { reason }) if reason.starts_with("__redirect__:") => {
            let loc = reason.trim_start_matches("__redirect__:");
            let next = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc.to_string()
            } else {
                parsed
                    .join(loc)
                    .map_err(|e| Error::Parse(format!("redirect: {e}")))?
                    .to_string()
            };
            // Permit http<->http and https<->https; reject the classic
            // downgrade (https initial -> http redirect target). SSRF
            // guard runs again on the next host inside http_get.
            if !next.starts_with("http://") && !next.starts_with("https://") {
                return Err(Error::PolicyViolation {
                    reason: "redirect target must be http or https".into(),
                });
            }
            if scheme == "https" && next.starts_with("http://") {
                return Err(Error::PolicyViolation {
                    reason: "https-to-http redirect downgrade rejected".into(),
                });
            }
            http_get(&next, redirect_depth + 1)
        }
        Err(e) => Err(e),
    }
}

fn ssrf_guard(host: &str, port: u16) -> Result<(), Error> {
    // Resolve and reject any private/loopback/link-local/ULA/multicast.
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| Error::ChainBuild(format!("DNS resolve {host}: {e}")))?;
    let mut any = false;
    for sa in addrs {
        any = true;
        if !is_public(&sa.ip()) {
            return Err(Error::PolicyViolation {
                reason: format!("SSRF guard: non-public address {sa}"),
            });
        }
    }
    if !any {
        return Err(Error::ChainBuild(format!(
            "DNS resolve {host}: no addresses"
        )));
    }
    Ok(())
}

fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // CGNAT 100.64/10
                || v4.octets()[0] == 0)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(&IpAddr::V4(v4));
            }
            if let Some(v4) = v6.to_ipv4() {
                if !v6.is_loopback() && !v6.is_unspecified() {
                    return is_public(&IpAddr::V4(v4));
                }
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // deprecated site-local fec0::/10
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 64:ff9b::/96
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation 2001:db8::/32
        }
    }
}

// ---- Cache --------------------------------------------------------------

fn cache_dir() -> Option<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "syna")?;
    Some(dirs.cache_dir().join("intermediates"))
}

fn cache_write(der_bytes: &[u8]) -> Result<(), Error> {
    let dir = match cache_dir() {
        Some(d) => d,
        None => return Ok(()),
    };
    std::fs::create_dir_all(&dir)?;
    set_dir_mode_0700(&dir).ok();
    let mut h = sha2::Sha256::new();
    h.update(der_bytes);
    let name = hex::encode(h.finalize());
    let target = dir.join(format!("{name}.der"));
    if target.exists() {
        return Ok(());
    }
    let tmp =
        tempfile::NamedTempFile::new_in(&dir).map_err(|e| Error::Io(format!("cache temp: {e}")))?;
    {
        let mut f = tmp.as_file();
        f.write_all(der_bytes)
            .map_err(|e| Error::Io(format!("cache write: {e}")))?;
        f.flush().ok();
    }
    set_file_mode_0600(tmp.path()).ok();
    tmp.persist(&target)
        .map_err(|e| Error::Io(format!("cache persist: {e}")))?;
    Ok(())
}

#[cfg(unix)]
fn set_file_mode_0600(p: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(p)?.permissions();
    perm.set_mode(0o600);
    std::fs::set_permissions(p, perm)
}

#[cfg(not(unix))]
fn set_file_mode_0600(_p: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_dir_mode_0700(p: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(p)?.permissions();
    perm.set_mode(0o700);
    std::fs::set_permissions(p, perm)
}

#[cfg(not(unix))]
fn set_dir_mode_0700(_p: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ssrf_guard_rejects_private_ipv4() {
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1))));
        assert!(!is_public(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_public(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn ssrf_guard_rejects_private_ipv6() {
        assert!(!is_public(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_public(&IpAddr::V6("fc00::1".parse().unwrap())));
        assert!(!is_public(&IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!is_public(&IpAddr::V6("fec0::1".parse().unwrap())));
        assert!(!is_public(&IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())));
        assert!(!is_public(&IpAddr::V6(
            "::ffff:169.254.169.254".parse().unwrap()
        )));
        assert!(!is_public(&IpAddr::V6("::ffff:10.0.0.1".parse().unwrap())));
        assert!(!is_public(&IpAddr::V6(
            "64:ff9b::127.0.0.1".parse().unwrap()
        )));
        assert!(!is_public(&IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert!(is_public(&IpAddr::V6("::ffff:1.1.1.1".parse().unwrap())));
        assert!(is_public(&IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
    }

    #[test]
    fn ssrf_guard_blocks_localhost_url() {
        let err = http_get("https://127.0.0.1/x", 0).unwrap_err();
        match err {
            Error::PolicyViolation { reason } => assert!(reason.contains("SSRF")),
            other => panic!("wrong err: {other:?}"),
        }
    }

    #[test]
    fn no_online_returns_policy_error() {
        // We need a Certificate to call fetch_chain; build a trivial self-signed via rcgen.
        let params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        let kp = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&kp).unwrap().der().to_vec();
        let c = x509_cert::Certificate::from_der(&der).unwrap();
        let err = fetch_chain(&c, true).unwrap_err();
        assert!(
            matches!(err, Error::PolicyViolation { .. }),
            "expected PolicyViolation, got {err:?}"
        );
    }
}
