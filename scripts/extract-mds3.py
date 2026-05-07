#!/usr/bin/env python3
"""Verify a FIDO MDS3 JWT and extract per-AAGUID attestation root certificates.

Inputs (argv):
  1. mds_blob_path     -- compact JWS containing the FIDO MDS3 metadata
  2. trust_root_path   -- PEM or DER of the GlobalSign Root CA - R3 used to
                          anchor the MDS3 signing chain
  3. out_dir           -- directory to populate with PEM files + manifest

Output layout (under out_dir):
  <desc-slug>[-N].pem           one file per attestation root cert per entry,
                                with N enumerating slug collisions (-2, -3, ...)
  aaguids.tsv                   `<aaguid_hex>\\t<description>\\t<vendor_slug>\\t<keyprotection>`
                                where `<keyprotection>` is a comma-joined,
                                alphabetically-sorted list of normalized
                                lowercase keyProtection tokens (e.g.
                                `hardware,secure_element` or `tee`).
                                Tokens are normalized by lowercasing and
                                stripping any `KEY_PROTECTION_` prefix.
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
    if len(sys.argv) not in (4, 5):
        print("usage: extract-mds3.py <mds-blob> <trust-root> <out-dir> [<denylist-tsv>]", file=sys.stderr)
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

    # Phase 1: collect every (aaguid, description, vendor, der) tuple,
    # deduplicating by certificate fingerprint. We write nothing yet so
    # filename allocation can be made fully deterministic downstream.
    pending: list[dict] = []
    aaguid_descs: dict[str, tuple[str, str, str]] = {}
    seen_fp: set[bytes] = set()
    soft_skipped: dict[str, str] = {}
    denied: dict[str, tuple[str, str]] = {}

    # Load operator-curated denylist of AAGUIDs known to ship software
    # while self-declaring hardware. Optional 4th argv; if absent or
    # missing on disk, no denylist filtering applies.
    denylist: dict[str, str] = {}
    denylist_path = (
        Path(sys.argv[4]) if len(sys.argv) > 4 else None
    )
    if denylist_path and denylist_path.exists():
        for line in denylist_path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t", 1)
            if len(parts) != 2:
                continue
            aag = parts[0].strip().lower()
            reason = parts[1].strip()
            if len(aag) == 32 and all(c in "0123456789abcdef" for c in aag):
                denylist[aag] = reason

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

        description = ms.get("description") or "unknown"
        vslug = vendor_slug(description)

        # syna's contract is "key lives on hardware", so we drop entries
        # whose keyProtection is software-only. Pure-software passkey
        # providers (e.g. ToothPic-class white-box implementations) ship
        # WebAuthn attestations but the key is in process memory.
        # Accept HARDWARE, TEE, or SECURE_ELEMENT; reject if none present.
        kp_raw = ms.get("keyProtection") or []
        # Normalize: lowercase, strip optional `key_protection_` prefix.
        # Spec uses lowercase tokens ("hardware", "tee", "secure_element",
        # "software", "remote_handle"); we also accept the upper-case
        # `KEY_PROTECTION_*` enum-style form for robustness against
        # vendor variants.
        def _normalize_kp(tok: str) -> str:
            t = tok.strip().lower()
            if t.startswith("key_protection_"):
                t = t[len("key_protection_"):]
            return t
        kp_norm = sorted({_normalize_kp(t) for t in kp_raw if t})
        hw_kp = {"hardware", "secure_element", "tee"}
        if kp_norm and not (set(kp_norm) & hw_kp):
            soft_skipped[aaguid_hex] = description
            continue

        # Explicit denylist: vendors that ship software passkey providers
        # while declaring keyProtection=hardware in MDS3. Attribute-based
        # filters (matcherProtection=software, attestationTypes lacking
        # basic_full/attca) both over-rejected legitimate hardware:
        # software matcher is a side effect of having no display
        # (NEOWAVE, OneSpan DIGIPASS, Pone OFFPAD, StarSign cards),
        # and self-attestation is a vendor design choice (GoldKey
        # Security Token is real hardware). The denylist is curated by
        # hand from `trust-anchors/fido/denylist.tsv`; review per entry
        # before adding. Manual maintenance is the cost of zero false
        # positives.
        if aaguid_hex in denylist:
            denied[aaguid_hex] = (description, denylist[aaguid_hex])
            continue

        roots = ms.get("attestationRootCertificates") or []
        if not roots:
            continue

        kept = 0
        for b64 in roots:
            try:
                der = base64.b64decode(b64)
                cert = x509.load_der_x509_certificate(der)
            except Exception:
                continue
            fp = cert.fingerprint(hashes.SHA256())
            if fp in seen_fp:
                continue
            seen_fp.add(fp)
            pending.append(
                {
                    "aaguid": aaguid_hex,
                    "description": description,
                    "vendor": vslug,
                    "der": der,
                    "pem": cert.public_bytes(serialization.Encoding.PEM),
                    "sha256": hashlib.sha256(der).hexdigest(),
                }
            )
            kept += 1

        if kept > 0:
            aaguid_descs[aaguid_hex] = (description, vslug, ",".join(kp_norm))

    # Phase 2: deterministic ordering, then per-slug filename allocation.
    # Sort key (aaguid, sha256) is content-addressed so re-running with
    # identical inputs yields identical filenames. The slug counter uses
    # a single global allocated-name set so a description that happens to
    # slugify to "<other>-2" cannot collide with the second cert whose
    # slug is "<other>".
    pending.sort(key=lambda p: (p["aaguid"], p["sha256"]))

    manifest: list[dict] = []
    used_names: set[str] = set()
    for p in pending:
        base = slugify(p["description"]).strip("-")[:40].strip("-") or "unknown"
        n = 1
        while True:
            name = f"{base}.pem" if n == 1 else f"{base}-{n}.pem"
            if name not in used_names:
                used_names.add(name)
                break
            n += 1
        (out_dir / name).write_bytes(p["pem"])
        manifest.append(
            {
                "path": name,
                "sha256": p["sha256"],
                "aaguid": p["aaguid"],
                "vendor": p["vendor"],
                "description": p["description"],
            }
        )

    aaguids_tsv = [
        f"{aag}\t{desc.replace(chr(9), ' ').replace(chr(10), ' ')}\t{vsl}\t{kp}"
        for aag, (desc, vsl, kp) in aaguid_descs.items()
    ]
    (out_dir / "aaguids.tsv").write_text("\n".join(sorted(aaguids_tsv)) + "\n")
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
    print(f"extracted {len(manifest)} root certs across {len(aaguids_tsv)} AAGUIDs", file=sys.stderr)
    if soft_skipped:
        print(f"skipped {len(soft_skipped)} software-only AAGUIDs", file=sys.stderr)
        for aaguid_hex, desc in sorted(soft_skipped.items()):
            print(f"  software-only: {aaguid_hex}  {desc}", file=sys.stderr)
    if denied:
        print(f"denylisted {len(denied)} AAGUIDs", file=sys.stderr)
        for aaguid_hex, (desc, reason) in sorted(denied.items()):
            print(f"  denylisted: {aaguid_hex}  {desc} -- {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
