#!/usr/bin/env python3
"""Verify a FIDO MDS3 JWT and extract per-AAGUID attestation root certificates.

Inputs (argv):
  1. mds_blob_path     -- compact JWS containing the FIDO MDS3 metadata
  2. trust_root_path   -- PEM or DER of the GlobalSign Root CA - R3 used to
                          anchor the MDS3 signing chain
  3. out_dir           -- directory to populate with PEM files + manifest

Output layout (under out_dir):
  <aaguid>-<index>.pem          one file per attestation root cert per entry
  aaguids.tsv                   `<aaguid_hex>\\t<description>\\t<vendor_slug>`
  fido-mds-root.pem             copy of the verified trust root
  manifest.json                 list of generated files with sha256

Security:
  * Verifies the full x5c chain leaf -> intermediate(s) -> trust root.
  * Verifies signatures cryptographically (no trust-on-first-use).
  * Verifies the JWS payload signature against the leaf public key.
  * Skips entries whose status is REVOKED, USER_VERIFICATION_BYPASS,
    ATTESTATION_KEY_COMPROMISE, or USER_KEY_PHYSICAL_COMPROMISE.
  * Fails the build (non-zero exit) on any verification error -- never
    falls back to "extract from unverified blob".
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec


REVOKED_STATUSES = {
    "REVOKED",
    "USER_VERIFICATION_BYPASS",
    "ATTESTATION_KEY_COMPROMISE",
    "USER_KEY_PHYSICAL_COMPROMISE",
}


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def load_trust_root(p: Path) -> x509.Certificate:
    data = p.read_bytes()
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def verify_cert_signed_by(child: x509.Certificate, issuer: x509.Certificate) -> None:
    pk = issuer.public_key()
    sig_alg = child.signature_hash_algorithm
    if isinstance(pk, rsa.RSAPublicKey):
        pk.verify(
            child.signature,
            child.tbs_certificate_bytes,
            padding.PKCS1v15(),
            sig_alg,
        )
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        pk.verify(
            child.signature,
            child.tbs_certificate_bytes,
            ec.ECDSA(sig_alg),
        )
    else:
        raise RuntimeError(f"unsupported issuer key type: {type(pk).__name__}")


def verify_chain(x5c: list[str], trust_root: x509.Certificate) -> x509.Certificate:
    """Return the leaf certificate after verifying the chain."""
    if not x5c:
        raise RuntimeError("JWT header has empty x5c")
    chain = [x509.load_der_x509_certificate(base64.b64decode(c)) for c in x5c]
    # Verify each cert is signed by the next; final cert in chain must be
    # signed by the trust root (or be the trust root itself).
    for i in range(len(chain) - 1):
        verify_cert_signed_by(chain[i], chain[i + 1])
    last = chain[-1]
    if last.fingerprint(hashes.SHA256()) != trust_root.fingerprint(hashes.SHA256()):
        verify_cert_signed_by(last, trust_root)
    # Subject sanity: leaf should be issued for FIDO Alliance metadata.
    leaf = chain[0]
    cn = ""
    for attr in leaf.subject:
        if attr.oid == x509.NameOID.COMMON_NAME:
            cn = attr.value
            break
    if "fidoalliance" not in cn.lower():
        raise RuntimeError(f"leaf CN does not look like FIDO Alliance: {cn!r}")
    return leaf


def verify_jws(blob: str, trust_root: x509.Certificate) -> dict:
    parts = blob.strip().split(".")
    if len(parts) != 3:
        raise RuntimeError("malformed JWS (expected 3 dot-separated parts)")
    header = json.loads(b64url_decode(parts[0]))
    if "x5c" not in header:
        raise RuntimeError("JWS header missing x5c chain")
    leaf = verify_chain(header["x5c"], trust_root)
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    signature = b64url_decode(parts[2])
    alg = header.get("alg", "")
    pk = leaf.public_key()
    if alg == "RS256" and isinstance(pk, rsa.RSAPublicKey):
        pk.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256" and isinstance(pk, ec.EllipticCurvePublicKey):
        pk.verify(signature, signing_input, ec.ECDSA(hashes.SHA256()))
    else:
        raise RuntimeError(f"unsupported JWS alg / key combo: {alg}")
    return json.loads(b64url_decode(parts[1]))


def slugify(s: str) -> str:
    s = s.lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s or "unknown"


def vendor_slug(description: str) -> str:
    d = description.lower()
    for needle, slug in [
        ("yubikey", "yubico"),
        ("yubico", "yubico"),
        ("nitrokey", "nitrokey"),
        ("solo", "solokeys"),
        ("token2", "token2"),
        ("titan", "google-titan"),
        ("google", "google-titan"),
        ("feitian", "feitian"),
        ("ledger", "ledger"),
        ("onlykey", "onlykey"),
        ("apple", "apple"),
        ("microsoft", "microsoft"),
        ("windows hello", "microsoft"),
    ]:
        if needle in d:
            return slug
    return slugify(description)[:32]


def write_pem(der: bytes, dst: Path) -> None:
    cert = x509.load_der_x509_certificate(der)
    dst.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: extract-mds3.py <mds-blob> <trust-root> <out-dir>", file=sys.stderr)
        return 64
    mds_path = Path(sys.argv[1])
    root_path = Path(sys.argv[2])
    out_dir = Path(sys.argv[3])
    out_dir.mkdir(parents=True, exist_ok=True)

    trust_root = load_trust_root(root_path)
    payload = verify_jws(mds_path.read_text(), trust_root)

    # Persist the trust root as PEM for downstream consumers.
    (out_dir / "fido-mds-root.pem").write_bytes(
        trust_root.public_bytes(serialization.Encoding.PEM)
    )

    aaguids_tsv: list[str] = []
    manifest: list[dict] = []
    seen_fp: set[bytes] = set()

    for entry in payload.get("entries", []):
        ms = entry.get("metadataStatement") or {}
        aaguid = ms.get("aaguid") or entry.get("aaguid")
        if not aaguid:
            continue  # FIDO U2F entries lack an AAGUID; skip
        aaguid_hex = aaguid.replace("-", "").lower()
        if len(aaguid_hex) != 32:
            continue

        statuses = {sr.get("status", "") for sr in entry.get("statusReports", [])}
        if statuses & REVOKED_STATUSES:
            continue

        roots = ms.get("attestationRootCertificates") or []
        if not roots:
            continue

        description = ms.get("description") or "unknown"
        vslug = vendor_slug(description)

        kept = 0
        for idx, b64 in enumerate(roots):
            try:
                der = base64.b64decode(b64)
                cert = x509.load_der_x509_certificate(der)
            except Exception:
                continue
            fp = cert.fingerprint(hashes.SHA256())
            if fp in seen_fp:
                continue
            seen_fp.add(fp)
            # Filename embeds a description slug for human PR-diff
            # readability; build.rs parses <aaguid>-[slug-]<idx>.pem so
            # the slug is purely cosmetic.
            desc_slug = slugify(description)[:40].strip("-") or "unknown"
            name = f"{aaguid_hex}-{desc_slug}-{idx}.pem"
            dst = out_dir / name
            dst.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            manifest.append(
                {
                    "path": name,
                    "sha256": hashlib.sha256(der).hexdigest(),
                    "aaguid": aaguid_hex,
                    "vendor": vslug,
                    "description": description,
                }
            )
            kept += 1

        if kept > 0:
            safe_desc = description.replace("\t", " ").replace("\n", " ")
            aaguids_tsv.append(f"{aaguid_hex}\t{safe_desc}\t{vslug}")

    (out_dir / "aaguids.tsv").write_text("\n".join(sorted(aaguids_tsv)) + "\n")
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
    print(f"extracted {len(manifest)} root certs across {len(aaguids_tsv)} AAGUIDs", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
