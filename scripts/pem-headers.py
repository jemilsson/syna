#!/usr/bin/env python3
"""Regenerate flat human-readable headers above every PEM cert in a tree.

Usage: pem-headers.py <root_dir>

Walks all files matching `*.pem` under <root_dir>, splits each into its
constituent BEGIN CERTIFICATE blocks (discarding any prior leading text),
and emits a 5-line header derived from the cert above every block:

    Subject: <RFC 2253>
    Issuer: <RFC 2253>
    Not Before: <ISO-8601 UTC>
    Not After: <ISO-8601 UTC>
    Public Key: <EC curve | RSA bits | Ed25519 | Ed448>

    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----

Multi-cert files get one header block per cert separated by blank lines.

Idempotent: rerunning produces a byte-identical output. Headers are
derived from the cert, not from any prior header text.

Subject/Issuer use openssl's `RFC2253,sep_comma_plus_space,utf8` nameopt
so output is stable across openssl versions. Dates are normalized from
openssl's raw `Mar 18 18:32:55 2020 GMT` form to ISO 8601 UTC.

Public key normalization:
  EC -> "EC <curve>" with NIST and Brainpool aliases canonicalized
        (`prime256v1` -> `P-256`, `secp384r1` -> `P-384`, etc.).
  RSA -> "RSA <bits>" (modulus length).
  Ed25519/Ed448 -> bare algorithm name.
"""

from __future__ import annotations

import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


BEGIN = "-----BEGIN CERTIFICATE-----"
END = "-----END CERTIFICATE-----"

# Map openssl curve names to short canonical labels.
EC_CURVE_ALIASES = {
    "prime256v1": "P-256",
    "secp256r1": "P-256",
    "P-256": "P-256",
    "secp384r1": "P-384",
    "P-384": "P-384",
    "secp521r1": "P-521",
    "P-521": "P-521",
    "secp256k1": "secp256k1",
}


def split_certs(text: str) -> list[str]:
    """Return list of PEM cert blocks (each block including BEGIN/END lines).

    Lines outside any BEGIN/END pair are discarded. This strips prior
    headers, banners, or any other prose surrounding cert blocks.
    """
    out: list[str] = []
    in_block = False
    cur: list[str] = []
    for line in text.splitlines():
        stripped = line.rstrip("\r")
        if not in_block:
            if stripped.startswith(BEGIN):
                in_block = True
                cur = [stripped]
        else:
            cur.append(stripped)
            if stripped.startswith(END):
                out.append("\n".join(cur) + "\n")
                cur = []
                in_block = False
    return out


def openssl_text(pem: str, *args: str) -> str:
    """Run `openssl x509 -noout <args>` on a single PEM block, return stdout."""
    r = subprocess.run(
        ["openssl", "x509", "-noout", *args],
        input=pem.encode(),
        capture_output=True,
        check=True,
    )
    return r.stdout.decode("utf-8", "replace")


def rfc2253_name(pem: str, which: str) -> str:
    """which is `-subject` or `-issuer`."""
    raw = openssl_text(
        pem,
        which,
        "-nameopt",
        "RFC2253,sep_comma_plus_space,utf8",
    ).strip()
    prefix = which.lstrip("-") + "="
    if raw.startswith(prefix):
        raw = raw[len(prefix):]
    return raw


_MONTHS = {
    "Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04",
    "May": "05", "Jun": "06", "Jul": "07", "Aug": "08",
    "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12",
}


def normalize_date(raw: str) -> str:
    """Convert `Mar 18 18:32:55 2020 GMT` -> `2020-03-18T18:32:55Z`.

    Falls back to dateutil-free strptime forms; openssl always emits GMT
    for UTCTime/GeneralizedTime. We do the parsing manually to avoid
    locale dependence.
    """
    raw = raw.strip()
    # Format: "Mon DD HH:MM:SS YYYY GMT"
    m = re.match(
        r"^([A-Z][a-z][a-z])\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT$",
        raw,
    )
    if not m:
        # Fallback: try Python's parser as a last resort.
        try:
            dt = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
            return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError as e:
            raise RuntimeError(f"unparseable openssl date {raw!r}: {e}")
    mon, day, hh, mm, ss, yyyy = m.groups()
    return f"{yyyy}-{_MONTHS[mon]}-{int(day):02d}T{hh}:{mm}:{ss}Z"


def get_dates(pem: str) -> tuple[str, str]:
    raw = openssl_text(pem, "-startdate", "-enddate")
    nb = ""
    na = ""
    for line in raw.splitlines():
        if line.startswith("notBefore="):
            nb = normalize_date(line[len("notBefore="):])
        elif line.startswith("notAfter="):
            na = normalize_date(line[len("notAfter="):])
    if not nb or not na:
        raise RuntimeError(f"missing dates in openssl output: {raw!r}")
    return nb, na


def get_pubkey(pem: str) -> str:
    """Return short normalized public-key descriptor.

    EC -> `EC <curve>`; RSA -> `RSA <bits>`; Ed25519/Ed448 -> bare name.
    """
    text = openssl_text(pem, "-text")
    # Look at the "Subject Public Key Info" block.
    # Patterns we recognize:
    #   "Public Key Algorithm: id-ecPublicKey" + "ASN1 OID: <curve>"
    #     and possibly "NIST CURVE: <curve>"
    #   "Public Key Algorithm: rsaEncryption" + "Public-Key: (NNNN bit)"
    #   "Public Key Algorithm: ED25519" / "ED448"
    # Anchor on the first occurrence after "Subject Public Key Info".
    idx = text.find("Subject Public Key Info")
    block = text[idx:] if idx >= 0 else text

    # ED25519 / ED448
    m = re.search(r"Public Key Algorithm:\s*(ED25519|ED448)", block)
    if m:
        return "Ed25519" if m.group(1) == "ED25519" else "Ed448"

    # RSA
    if "rsaEncryption" in block:
        b = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", block)
        if b:
            return f"RSA {b.group(1)}"
        return "RSA"

    # EC: prefer NIST CURVE label, then ASN1 OID curve name.
    if "id-ecPublicKey" in block:
        nm = re.search(r"NIST CURVE:\s*(\S+)", block)
        if nm:
            curve = EC_CURVE_ALIASES.get(nm.group(1), nm.group(1))
            return f"EC {curve}"
        am = re.search(r"ASN1 OID:\s*(\S+)", block)
        if am:
            curve = EC_CURVE_ALIASES.get(am.group(1), am.group(1))
            return f"EC {curve}"
        return "EC"

    # Fallback to algorithm name as printed.
    am = re.search(r"Public Key Algorithm:\s*(\S+)", block)
    if am:
        return am.group(1)
    return "unknown"


def header_for(pem: str) -> str:
    subject = rfc2253_name(pem, "-subject")
    issuer = rfc2253_name(pem, "-issuer")
    nb, na = get_dates(pem)
    pk = get_pubkey(pem)
    return (
        f"Subject: {subject}\n"
        f"Issuer: {issuer}\n"
        f"Not Before: {nb}\n"
        f"Not After: {na}\n"
        f"Public Key: {pk}\n"
    )


def rewrite_file(path: Path) -> None:
    text = path.read_text()
    blocks = split_certs(text)
    if not blocks:
        # Not a cert PEM (e.g., a DH params or empty file we don't manage).
        return
    out_parts: list[str] = []
    for block in blocks:
        h = header_for(block)
        out_parts.append(h + "\n" + block)
    new_text = "\n".join(out_parts)
    # Ensure trailing newline (each block already ends with one), and a
    # single trailing newline overall. "\n".join inserts one between blocks;
    # the final block already ends in "\n", so the file ends in "\n".
    path.write_text(new_text)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <root_dir>", file=sys.stderr)
        return 2
    root = Path(argv[1])
    if not root.is_dir():
        print(f"{root}: not a directory", file=sys.stderr)
        return 2
    count = 0
    for p in sorted(root.rglob("*.pem")):
        rewrite_file(p)
        count += 1
    print(f"[headers] processed {count} PEM file(s) under {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
