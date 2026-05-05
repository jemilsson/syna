#!/usr/bin/env python3
"""yk-attest-capture: drive ykman, produce a .syna bundle.

Reference implementation of the syna (`.syna`) bundle format for third-party
producers who don't want to ship the Rust binary. The canonical implementation
is `syna bundle pack yubikey-piv` from the syna crate;
this script exists purely as documentation-via-code.

Requires:
    pip install cbor2

Usage:
    yk-attest-capture.py --slot 9a --out alice.syna [--principal alice@host]

The resulting `alice.syna` is verifiable with:
    syna verify alice.syna

NOTE: this script emits a v1-shape bundle (`payload` is a raw CBOR map,
per family). The current verifier still accepts v1 via the legacy
synthesizer path. After syna drops v1 support (see `humming-foraging-balloon.md`
slices 5-8), this script must be updated to emit op-recipe v2 form
(`schema_version=2`, `proof_kind`, `recipe_version`, `objects`, `operations`).
TODO(post-v1-drop): regenerate against the v2 spec in docs/bundle-format.md.
"""
import argparse
import base64
import datetime
import subprocess
import sys

import cbor2  # pip install cbor2


def run(*cmd: str) -> bytes:
    return subprocess.run(cmd, check=True, capture_output=True).stdout


def pem_to_der(pem: bytes) -> bytes:
    body = "".join(
        line for line in pem.decode().splitlines() if not line.startswith("-----")
    )
    return base64.b64decode(body)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--slot", required=True, help="PIV slot, e.g. 9a / 9c / 9d / 9e")
    ap.add_argument("--out", required=True, help="output .syna path")
    ap.add_argument("--principal", default=None, help="optional principal_id string")
    args = ap.parse_args()

    leaf = pem_to_der(run("ykman", "piv", "keys", "attest", args.slot, "-"))
    intermediate = pem_to_der(run("ykman", "piv", "certificates", "export", "f9", "-"))

    payload = cbor2.dumps(
        {"leaf": leaf, "intermediates": [intermediate]}, canonical=True
    )
    bundle = {
        "schema_version": 2,
        "format": "application/vnd.syna.yubikey_piv+cbor",
        "family": "yubikey_piv",
        "principal_id": args.principal,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(
            timespec="seconds"
        ),
        "payload": payload,
    }
    with open(args.out, "wb") as f:
        f.write(cbor2.dumps(bundle, canonical=True))
    print(f"wrote {args.out} (family=yubikey_piv slot={args.slot})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
