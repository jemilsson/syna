# Capturing Attestations for `syna`

This tutorial walks you through producing the on-disk artifacts that
`syna` (`syna`) consumes for each of the supported
hardware key families. The recommended pipeline is **`export` -> `bundle pack`
-> `verify`**, which produces a single self-describing `.syna` file per key
that is easy to share, archive, fingerprint, and feed to `verify` later.
Each family section documents the v2 bundle pipeline first and keeps the
older "manual capture from vendor tool output" flow as a fallback.

The CLI surface referenced here is the one defined in `src/main.rs` of this
repository. Where it diverges from the plan, the CLI is authoritative.
Notably:

- Global flags such as `--json`, `--roots-dir`, `--at`,
  `--fetch-intermediates`, `--no-online`, `--require-pubkey-matches`,
  `--require-touch`, `--require-user-verification`, `--require-capability`,
  and `--allow-unknown-recipe` must be placed **before** the subcommand
  name. Example: `syna --json verify alice.syna`.
- `--require-pubkey-matches` and `--require-capability` are global, not
  per-family.

## v2 bundle pipeline (recommended)

```shell
# 1. Capture once per key. Drives the relevant vendor tool, writes raw
#    artifacts to DIR/.
syna export <family> --slot/--key-ref/--user-handle/... --out DIR/

# 2. Pack the raw artifacts into a single .syna bundle.
syna bundle pack <family> --leaf DIR/leaf.pem [--intermediate DIR/...] \
    --out alice.syna

# 3. Inspect, share, or archive.
syna bundle inspect alice.syna
syna bundle fingerprint alice.syna        # canonical SHA-256
syna bundle to-json alice.syna > alice.json   # diff-friendly form
syna bundle from-json alice.json --out roundtripped.syna

# 4. Verify (any number of times, on any host with the same syna binary).
syna alice.syna \
    --require-pubkey-matches "$(awk '{print $1" "$2}' ~/.ssh/id_yk.pub)" \
    --require-touch \
    --require-user-verification \
    --require-capability sign
```

The `.syna` format is documented in [`bundle-format.md`](bundle-format.md).
Bundles are CBOR (RFC 8949 canonical encoding), self-describing
(`schema_version`, `family`, `proof_kind`, `recipe_version`), and contain
the full evidence the verifier needs (no out-of-band files at verify time).

## The attestation trust model in one page

Hardware attestation answers a simple question: *was this private key
generated inside, and is it bound to, a genuine hardware token of a
particular vendor and model?* The answer takes the shape of a short
certificate chain plus a signed statement.

At the bottom is the **vendor root CA** (Yubico; SoloKeys/Nitrokey; an EK
CA operated by Infineon/STM/Nuvoton/AMD/Intel for TPMs; Apple). `syna`
ships every known vendor root inside the binary; you do not fetch them at
runtime. Above the root sits one or more **batch / intermediate CAs**.
Some intermediates ship inside `syna`; others must be supplied per device
because the vendor distributes them on the device itself (notably YubiKey
PIV slot `f9` and certain YubiKey 5.7+ FIDO batches).

The **leaf** is a per-device attestation certificate whose public key is
the **attested user key**, or whose signature covers a structure (a TPM
`TPMS_ATTEST` or a FIDO `authenticatorData`) that names the attested user
key. Successful verification means: chain builds to a bundled vendor root,
every certificate is in date, the leaf signature over the user key (or
its bound challenge structure) is valid, and the device-policy bits
encoded in the leaf extensions satisfy whatever policy you asked `syna` to
enforce (`--require-touch`, `--require-user-verification`,
`--require-capability`, `--min-firmware`, `--require-fips`,
`--expect-aaguid`).

## Quick reference

| Family | v2 capture | v2 verify |
|---|---|---|
| YubiKey PIV | `syna export yubikey-piv --slot 9a --out DIR/`; `syna bundle pack yubikey-piv --leaf DIR/leaf.pem --intermediate DIR/intermediate.pem --out alice.syna` | `syna alice.syna` |
| YubiKey / Nitrokey OpenPGP | `syna export openpgp --key-ref AUT --out DIR/`; `syna bundle pack openpgp --leaf DIR/leaf.pem --intermediate DIR/openpgp-intermediate.pem --ssh-pubkey ~/.ssh/id_aut.pub --out alice.syna` | `syna alice.syna` |
| YubiKey FIDO2 SK-SSH | `syna export fido-sk --type ed25519-sk --out DIR/`; `syna bundle pack fido-sk --attestation DIR/key.attest --challenge DIR/challenge.bin --out alice.syna` | `syna alice.syna` |
| Nitrokey 3 FIDO2 | same as `fido-sk` but `syna bundle pack nitrokey-fido ...` | `syna alice.syna` |
| TPM2 | `syna export tpm2 --user-handle 0x81010001 --out DIR/`; `syna bundle pack tpm2 --ek DIR/ek.crt --ak-public DIR/ak.pub ... --out alice.syna` | `syna alice.syna` |
| Apple Secure Enclave | `syna export apple-se --keychain-tag mytag --out DIR/`; `syna bundle pack apple-se --chain DIR/chain.pem --out alice.syna` | `syna alice.syna` |
| U2F (CTAP1) | manual `u2f-host -a register` + decode helper; `syna bundle pack u2f --register-response DIR/rr.bin --app-id "ssh:" --challenge DIR/challenge.bin --out alice.syna` | `syna alice.syna` |
| YubiHSM 2 | manual `yubihsm-shell -a sign-attestation-certificate`; `syna bundle pack yubihsm --leaf DIR/leaf.pem --intermediate DIR/intermediate.pem --out alice.syna` | `syna alice.syna` |
| SmartCard-HSM (Nitrokey HSM 2) | manual `pkcs11-tool` / `sc-hsm-tool` extraction of CVREQ + DevAut + DICA; `syna bundle pack smartcard-hsm --cvc-chain DIR/chain.cvc --out alice.syna` | `syna alice.syna` (returns `Unimplemented` today; see section) |
| Android Keystore | `adb` + Android KeyAttestation app; `syna bundle pack android-key --leaf DIR/leaf.pem --intermediate DIR/...pem --out alice.syna` | `syna alice.syna` |

---

## 1. YubiKey PIV slot attestation

Used by `age-plugin-yubikey`, by PIV-backed SSH (`ssh -I /usr/lib/libykcs11.so`
or `pkcs11-tool`-driven setups), and by anything else that consumes a key
from a PIV slot.

### Prerequisites

- `ykman` (Yubico Manager). Suggested Nix packages:
  `pkgs.yubikey-manager`, optionally `pkgs.yubikey-personalization-gui`.
- A YubiKey with PIV firmware (5.x).
- A key already generated **on the device** in the slot you want to
  attest (typically `9a` for SSH/age, `9c` for code-signing, `9d`/`9e`
  for other uses). Imported keys cannot be attested.

### v2 capture and verify

```shell
# 1. Generate a key on the YubiKey if you don't already have one.
ykman piv keys generate 9a slot9a-pubkey.pem \
    --algorithm ECCP256 --pin-policy ONCE --touch-policy CACHED

# 2. Drive ykman, write raw artifacts.
syna export yubikey-piv --slot 9a --out alice/

# 3. Pack into a single .syna.
syna bundle pack yubikey-piv \
    --leaf alice/leaf.pem \
    --intermediate alice/intermediate.pem \
    --principal-id alice@host \
    --out alice.syna

# 4. Verify.
syna alice.syna \
    --require-touch --require-capability sign \
    --require-pubkey-matches "$(awk '{print $1" "$2}' ~/.ssh/id_yk.pub)"
```

For `yubikey-piv`, `--require-capability` substring-matches against
slot-derived capabilities: 9a -> `["sign", "auth"]`, 9c -> `["sign"]`,
9d -> `["decrypt"]`, 9e -> `["auth"]`.

### Manual capture (fallback)

For environments where `syna export` is unavailable or you prefer to drive
the vendor tools directly:

```shell
ykman piv keys attest 9a attest.pem
ykman piv certificates export f9 intermediate.pem

syna yubikey-piv attest.pem \
    --intermediate intermediate.pem \
    --require-touch --min-firmware 5.4.3
```

This bypasses bundling. Prefer the v2 path when you intend to share or
archive the attestation.

### Common errors

- `RootNotTrusted`: missing or wrong-device `intermediate.pem`. Slot `f9`
  is **device-specific**.
- `ChainBuild`: slot `f9` certificate has been overwritten. Re-flash via
  `ykman piv reset` (destructive).
- `PolicyViolation { reason: "presence not asserted" }`: slot's touch
  policy is `NEVER`; re-key with `--touch-policy CACHED` or `ALWAYS`.
- `PolicyViolation { reason: "missing capabilities: [...]" }`:
  `--require-capability` did not match. Drop the flag and inspect
  `--json` output for the surfaced `details.capabilities`.
- `ExpiredCert { which: "intermediate" }`: extremely rare; check the
  system clock first.

---

## 2. YubiKey / Nitrokey OpenPGP card attestation

Used by `gpg-agent --enable-ssh-support` when the AUT (authentication)
subkey is on the card. Supported by YubiKey 5 (firmware ≥ 5.2.3) and
Nitrokey 3 with `opcard-rs` ≥ 1.6 (firmware-gated).

### Prerequisites

- `gnupg` (`pkgs.gnupg`), `pcsc-lite` running, `scdaemon` available.
- For YubiKey: `ykman` (`pkgs.yubikey-manager`).
- For Nitrokey: `nitropy` (`pkgs.pynitrokey`).
- A subkey **generated on the card** (key origin "Generated"). Imported
  subkeys are rejected by default; pass `--allow-imported` to override.

### v2 capture and verify

```shell
# 1. (One-time) generate the AUT subkey on the card if absent.
gpg --card-edit
# admin -> generate -> AUT subkey on-card.

# 2. Drive ykman/gpg, write raw artifacts.
syna export openpgp --key-ref AUT --out alice/

# 3. Pack.
ssh-add -L | grep cardno > alice/id_aut.pub
syna bundle pack openpgp \
    --leaf alice/leaf.pem \
    --intermediate alice/openpgp-intermediate.pem \
    --ssh-pubkey alice/id_aut.pub \
    --principal-id alice@host \
    --out alice.syna

# 4. Verify.
syna alice.syna --require-touch --require-user-verification
```

Default policy rejects imported subkeys. To explicitly allow them (not
recommended for SSH; an imported key offers no hardware-origin guarantee),
pass `--allow-imported` to the legacy `openpgp` subcommand or set the
producer policy hint at `bundle pack` time.

### Manual capture (fallback)

```shell
ykman openpgp keys attest AUT aut.pem
ykman openpgp certificates export ATT openpgp-intermediate.pem

syna openpgp aut.pem \
    --intermediate openpgp-intermediate.pem \
    --ssh-pubkey ~/.ssh/id_aut.pub \
    --key-reference aut \
    --require-touch
```

### Nitrokey 3 / opcard-rs note

The `nitropy nk3` subcommand for OpenPGP attestation export is
firmware-dependent. Check `nitropy nk3 --help` against your firmware. As
a fallback, `gpg --card-edit -> admin -> attest` writes the attestation
certificate into the card; export with `gpg-connect-agent --hex 'scd
apdu 00 ca 7f 21 00' /bye`. Track upstream:
<https://github.com/Nitrokey/opcard-rs>.

### Common errors

- `PolicyViolation { reason: "key origin: imported" }`: the subkey was
  imported. Rotate with on-card generation, or pass `--allow-imported`.
- `RootNotTrusted` on Nitrokey 3: bundled OpenPGP roots may not yet
  cover this firmware. Try `--roots-dir <DIR>` with the SoloKeys/Nitrokey
  root.
- `Parse: SPKI mismatch` from `--ssh-pubkey`: the AUT subkey's pubkey
  does not match the SSH line. Confirm `gpg --card-status` shows the
  correct card and that you exported AUT (not SIG/DEC).

---

## 3. YubiKey FIDO2 SK-SSH (`sk-ed25519` / `sk-ecdsa`)

Used by OpenSSH discoverable / non-discoverable resident keys backed by a
FIDO2 authenticator.

### Prerequisites

- `openssh` ≥ 8.2 (`pkgs.openssh`).
- A YubiKey 5 series with FIDO2 enabled.
- Optionally `pkgs.libfido2` for `fido2-token` diagnostics.

### v2 capture and verify

```shell
# 1. Drive ssh-keygen, write key.attest + challenge.bin + the SSH key pair.
syna export fido-sk --type ed25519-sk --key-name id_ed25519_sk --out alice/

# 2. Pack. The bundle stores attestation + challenge so verify is offline.
syna bundle pack fido-sk \
    --attestation alice/key.attest \
    --challenge alice/challenge.bin \
    --principal-id alice@host \
    --out alice.syna

# 3. Verify. Pin to a known AAGUID for batch enforcement.
syna alice.syna \
    --require-touch \
    --require-pubkey-matches "$(cat alice/id_ed25519_sk.pub)"
```

`bundle pack fido-sk` accepts either an OpenSSH `sk-attest-v01` envelope
or a raw WebAuthn `attestationObject`. Slice E currently rejects
envelopes with a TODO error; pass the raw `attestationObject` until
envelope reconstruction lands. `syna export fido-sk` emits the
attestationObject form by default.

### Manual capture (fallback)

```shell
head -c 32 /dev/urandom > challenge.bin
ssh-keygen -t ed25519-sk \
    -O write-attestation=key.attest \
    -O challenge=challenge.bin \
    -O application=ssh:my-host \
    -f ~/.ssh/id_ed25519_sk

syna fido-sk key.attest \
    --challenge challenge.bin \
    --expect-aaguid c5ef55ff-ad9a-4b9f-b580-adebafe026d0
```

### Common errors

- `Parse: sk-attest-v01: ...`: the file is not the OpenSSH envelope.
  You may have grabbed `~/.ssh/id_ed25519_sk` (the SSH private handle).
- `Signature` on the enrollment sig: synthetic CollectedClientData JSON
  reconstruction failed. Re-capture with OpenSSH ≥ 9.0.
- `RootNotTrusted`: device is from a 5.7+ batch with an unbundled
  intermediate. Provide it via `--intermediate <file>` (legacy) or
  re-run `bundle pack` after `ykman fido2 export-cert`.
- `Aaguid { expected, got }`: drop `--expect-aaguid`, run with `--json`,
  copy the actual AAGUID, re-pin.

---

## 4. Nitrokey 3 FIDO2

Identical capture to YubiKey FIDO; only the trust root differs.

### v2 capture and verify

```shell
syna export fido-sk --type ed25519-sk --key-name id_ed25519_nk --out alice/

syna bundle pack nitrokey-fido \
    --attestation alice/key.attest \
    --challenge alice/challenge.bin \
    --out alice.syna

syna alice.syna --require-touch
```

### Manual capture (fallback)

```shell
head -c 32 /dev/urandom > challenge.bin
ssh-keygen -t ed25519-sk \
    -O write-attestation=key.attest \
    -O challenge=challenge.bin \
    -O application=ssh:my-host \
    -f ~/.ssh/id_ed25519_nk

syna nitrokey-fido key.attest --challenge challenge.bin
```

### Common errors

- `RootNotTrusted` *and* the same envelope verifies under `fido-sk`:
  you captured against a YubiKey, not a Nitrokey. The two paths use
  disjoint root sets.
- `RootNotTrusted` consistently: a firmware whose batch CA is not
  bundled. Drop the batch CA into `--roots-dir` and retry. Track
  upstream at <https://github.com/Nitrokey/trussed-attestation>.

---

## 5. TPM2 (`ssh-tpm-agent` and `age-plugin-tpm`)

The most involved family because TPM attestation is a multi-blob
protocol. `syna`'s strict trust model requires both an EK chain and an
`ActivateCredential` round-trip to bind the AK to the EK in the same TPM.

### Prerequisites

- `tpm2-tools` (`pkgs.tpm2-tools`).
- `ssh-tpm-agent` (`pkgs.ssh-tpm-agent`) for SSH-format keys.
- Optional: `age-plugin-tpm` (`pkgs.age-plugin-tpm`) for age use.
- A TPM 2.0 device exposed at `/dev/tpmrm0`.

### v2 capture and verify

```shell
# 1. Drive tpm2-tools, write all the blobs.
syna export tpm2 --user-handle 0x81010001 --out alice/

# 2. Pack. strict_binding defaults to true.
syna bundle pack tpm2 \
    --ek alice/ek.crt \
    --ak-public alice/ak.pub \
    --makecred alice/makecred.bin \
    --secret alice/secret.bin \
    --certify alice/certify.bin \
    --signature alice/certify.sig \
    --user-key alice/id_ed25519.tpm \
    --hash-alg sha256 \
    --principal-id alice@host \
    --out alice.syna

# 3. Verify.
syna alice.syna --require-pubkey-matches "$(cat alice/id_ed25519.tpm.pub)"
```

### Manual capture (fallback)

```shell
tpm2_nvread -C o 0x1c00002 -o ek.crt
tpm2_createak -C 0x81010001 -G ecc -g sha256 -s ecdsa \
    -c ak.ctx -u ak.pub -n ak.name -p akpub.pem
echo "syna-strict-binding-secret-$(date +%s)" > secret.plain
tpm2_makecredential --tcti none \
    -e <(tpm2_readpublic -c 0x81010001 -o /dev/stdout) \
    -s secret.plain -n "$(xxd -p -c 999 ak.name)" -o makecred.bin
tpm2_activatecredential -c ak.ctx -C 0x81010001 \
    -i makecred.bin -o secret.bin
tpm2_create -C 0x81010001 -G ecc256 -g sha256 -u user.pub -r user.priv
tpm2_load -C 0x81010001 -u user.pub -r user.priv -c user.ctx
tpm2_certify -c user.ctx -C ak.ctx -g sha256 -o certify.bin -s certify.sig
ssh-tpm-keygen -o ~/.ssh/id_ed25519.tpm

syna tpm2 \
    --ek ek.crt --ak-public ak.pub \
    --makecred makecred.bin --secret secret.bin \
    --certify certify.bin --signature certify.sig \
    --user-key ~/.ssh/id_ed25519.tpm \
    --strict-tpm-binding
```

Without `--strict-tpm-binding`, `syna` runs in degraded mode (no proof
that AK lives in the same TPM as the EK). Production deployments should
always pass `--strict-tpm-binding`.

### Common errors

- `Parse: TPMS_ATTEST magic`: `certify.bin` is not a TPMS_ATTEST
  structure.
- `TpmBindingMismatch`: `secret.bin` does not equal the secret you fed
  to `tpm2_makecredential`. Most common cause: AK Name does not match the
  one MakeCredential was bound to.
- `TpmActivateCredential`: EK encryption/HMAC replay failed. Likely EK
  template mismatch (RSA vs ECC), wrong nameAlg, or marshalling issues
  in `ak.pub`.
- `RootNotTrusted` on `ek.crt`: TPM vendor's EK root not bundled. Drop
  it into `--roots-dir`.

---

## 6. Apple Secure Enclave (Secretive)

Used by Secretive on macOS and by anything else that calls
`SecKeyCreateAttestation`.

### Prerequisites

- macOS 10.15+ on Apple Silicon or T2-equipped hardware.
- Secretive (<https://github.com/maxgoedjen/secretive>) for GUI export,
  or a Swift snippet using the Security framework.

### v2 capture and verify

```shell
# 1. Drive `security` (macOS) to extract the attestation chain.
syna export apple-se --keychain-tag mytag --out alice/

# 2. Pack. --chain accepts a concatenated PEM, a single DER, or a directory.
syna bundle pack apple-se \
    --chain alice/chain.pem \
    --principal-id alice@macbook \
    --out alice.syna

# 3. Verify. ACL bits remain structural-only in v1; --require-user-verification
#    against an undecoded ACL fails closed by design.
syna alice.syna
```

### Manual capture (Secretive)

1. Open Secretive.
2. Right-click the SE-backed key.
3. Choose "Export Attestation…" and save the binary blob.

### Manual capture (programmatic, Swift)

```swift
import Security
import Foundation

func exportAttestation(for key: SecKey, to url: URL) throws {
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCreateAttestation(key, .secureEnclave, &error) as Data? else {
        throw error!.takeRetainedValue() as Error
    }
    try data.write(to: url, options: .atomic)
}
```

The output is a CBOR "Apple anonymous attestation" structure containing
a leaf signed by the per-device Apple SE attestation key, an
intermediate, and Apple's SE root.

### Common errors

- "I cannot find an Export option" in Secretive: only shown for keys
  created with attestation enabled. Re-create the key.
- The verifier rejects with `Unimplemented` for ACL bit decoding: ACL
  bits are structural-only in v1 (see
  [`apple-se-acl-research.md`](apple-se-acl-research.md)).

---

## 7. U2F (CTAP1) raw register-response

For older YubiKey 4-series devices and any U2F-only authenticator. The
attestation is a `register-response` blob produced by `u2f-host -a
register`; `syna` parses the leaf cert, the attested public key, and the
signature, and verifies against the bundled Yubico FIDO U2F roots. The
verdict is Structural: U2F has no `authData`, so there is no per-use UP
or UV bit to bind.

There is no `syna export u2f`; capture is manual.

### Prerequisites

- `u2f-host` from `libu2f-host` (Debian/Ubuntu: `libu2f-host0`; Nix: not
  packaged at the time of writing, build from source).
- A small Python helper to decode the wire-format register response into
  the raw bytes `bundle pack u2f` expects (the U2F register-response
  format prepends `0x05`, the public key, key handle length byte, key
  handle, attestation cert, and signature).
- A YubiKey 4 (or any U2F-only authenticator). YubiKey 5+ in U2F mode
  also works but you usually want the FIDO2 path instead.

### Capture

```shell
# 1. Pick an appId and a challenge.
APP_ID='ssh:my-host'
head -c 32 /dev/urandom > challenge.bin

# 2. Drive u2f-host. The exact invocation depends on the libu2f-host
#    version; the Python helper below wraps it and does the SHA-256
#    hashing of appId / challenge for you.
python3 scripts/u2f-capture.py \
    --app-id "$APP_ID" \
    --challenge challenge.bin \
    --out rr.bin
# (Touch the YubiKey when it blinks.)
```

If you do not have a packaged `u2f-host`, drive the device directly via
HID with a small Python script using `python-u2flib-host` or `fido2`'s
CTAP1 layer. The output that matters is the raw register-response bytes
(`rr.bin`) and the challenge bytes (`challenge.bin`).

### `syna bundle pack`

```shell
syna bundle pack u2f \
    --register-response rr.bin \
    --app-id "$APP_ID" \
    --challenge challenge.bin \
    --principal-id alice@host \
    --out alice.syna

syna alice.syna \
    --require-pubkey-matches "spki:$(openssl ec ... | base64 -w0)"
```

`--app-id` and `--challenge` are conveniences that SHA-256 the inputs to
produce the 32-byte `application_param` and `challenge_param`. If you
already have those pre-hashed, pass `--application-param` and
`--challenge-param` instead (mutually exclusive).

### Common errors

- `Parse: u2f register response: ...`: `rr.bin` is not the raw register
  response. You may have grabbed the HID frame headers; strip down to the
  payload.
- `RootNotTrusted`: the device is not a YubiKey 4. Other U2F-only
  authenticators may chain to roots not yet bundled; supply via
  `--roots-dir`.
- `Signature`: the recomputed `application_param` or `challenge_param`
  disagrees with what the device signed over. Re-check the appId string
  and the challenge bytes you fed to `u2f-host`.

---

## 8. YubiHSM 2

Per-key attestation on a YubiHSM 2. The leaf is signed by a YubiHSM
attestation key whose intermediate chains to the Yubico unified
attestation root (the same root that covers YubiKey 5.7+ batches).

There is no `syna export yubihsm`; capture is manual.

### Prerequisites

- `yubihsm-shell` (`pkgs.yubihsm-shell`).
- A YubiHSM 2 connected via `yubihsm-connector` (or directly over USB
  with `--connector usb://`).
- An asymmetric key already generated on the device (`yubihsm-shell -a
  generate-asymmetric-key ...`).

### Capture

```shell
# 1. Sign an attestation cert for key id 0x0100.
yubihsm-shell --connector http://127.0.0.1:12345 \
    -a sign-attestation-certificate \
    -i 0x0100 \
    --out leaf.pem

# 2. Export the attestation intermediate (object id 0; type cert).
yubihsm-shell --connector http://127.0.0.1:12345 \
    -a get-opaque \
    -i 0 \
    --out intermediate.pem
```

If your device shipped with the factory attestation cert at object id 0,
the intermediate above is what `syna` expects. If you replaced the
attestation key, supply the corresponding intermediate.

### `syna bundle pack`

```shell
syna bundle pack yubihsm \
    --leaf leaf.pem \
    --intermediate intermediate.pem \
    --principal-id alice@host \
    --out alice.syna

syna alice.syna
```

Verdict is Structural ("Yubico-attested hardware"). The verifier does
not currently distinguish YubiHSM 2 from YubiKey 5.7+ at the verdict
level, because the attestation root is shared.

### Common errors

- `RootNotTrusted`: missing intermediate, or factory attestation cert
  was wiped. Re-export object id 0 with `yubihsm-shell -a get-opaque -i
  0`. If unrecoverable, you must re-provision the device.
- `Parse: yubihsm leaf: ...`: file is not an X.509 cert; double-check the
  `--out` argument went to the cert, not the public key.

---

## 9. SmartCard-HSM (Nitrokey HSM 2 and other CardContact devices)

The CardContact SmartCard-HSM family (Nitrokey HSM 2, SmartCard-HSM
4K, JCOP-based variants) ships a CVC (Card Verifiable Certificate)
attestation chain rather than X.509: leaf `CVREQ` + intermediate
`C.DevAut` + sub-CA `C.DICA`, terminating at the bundled SRCA
`DESRCACC100001`.

The verifier is a stub today. Bundles pack, inspect, and round-trip,
but `syna <bundle.syna>` returns `Unimplemented` rather than silently
accepting unverified chains. The CVC parser plus brainpoolP256r1 ECDSA
verification is pending.

There is no `syna export smartcard-hsm`; capture is manual.

### Prerequisites

- `opensc` (`pkgs.opensc`) for `pkcs11-tool` and `sc-hsm-tool`.
- A SmartCard-HSM device (Nitrokey HSM 2 or equivalent) initialized with
  `sc-hsm-tool --initialize`.
- A keypair generated on-card with attestation enabled.

### Capture

```shell
# 1. List objects to find your key reference.
pkcs11-tool --module /usr/lib/opensc-pkcs11.so --list-objects

# 2. Extract the device-issued attestation chain. The exact mechanism
#    depends on firmware; the supported path uses sc-hsm-tool to dump
#    the CVC chain stored in EF.C_DevAut + EF.C_DICA, plus the CVREQ
#    produced for the attested key.
sc-hsm-tool --dkek-share devaut.cvc           # C.DevAut
sc-hsm-tool --dkek-share dica.cvc             # C.DICA
sc-hsm-tool --print-public-key 0x01 \
    --output-format cvc > cvreq.cvc           # CVREQ over the user key

# 3. Concatenate, leaf first.
cat cvreq.cvc devaut.cvc dica.cvc > chain.cvc
```

The CardContact `scsh-scripts` repository (the canonical source for the
SRCA) documents the exact APDU sequence if `sc-hsm-tool` does not expose
your firmware's chain layout: see `sc-hsm/lib/smartcardhsm.js`.

### `syna bundle pack`

```shell
syna bundle pack smartcard-hsm \
    --cvc-chain chain.cvc \
    --principal-id alice@host \
    --out alice.syna

syna bundle inspect alice.syna   # confirms chain parses

syna alice.syna                  # returns Unimplemented today
```

Once the CVC verifier lands, `syna alice.syna` will return
`HardwareBoundStructural` after chaining `chain.cvc` to the bundled
`DESRCACC100001` SRCA.

### Common errors

- `Parse: cvc: ...`: bytes are not in CVC ASN.1 format (raw TLV, not
  PEM-armored, not X.509). `sc-hsm-tool` output is already raw CVC.
- `Unimplemented(..)`: expected today; the verifier stub is intentional
  to avoid silently accepting unverified chains.

---

## 10. Android Keystore (StrongBox / TEE-backed)

Android attestation produced by an app calling
`KeyStore.getInstance("AndroidKeyStore")` with
`setAttestationChallenge(...)`. The leaf carries the `KeyDescription`
extension at OID `1.3.6.1.4.1.11129.2.1.17`; chain anchors at one of
Google's published Hardware Attestation roots (bundled in `syna`,
`roots-snapshot/android-key/google-attestation-roots.pem`).

There is no `syna export android-key`; capture is manual via
`adb shell` plus an attestation app.

### Prerequisites

- `adb` (`pkgs.android-tools`) with USB debugging enabled on the device.
- An Android device with hardware-backed Keystore (most devices since
  Android 7); StrongBox-backed (Pixel 3+, Galaxy S20+) gives the
  strongest verdict.
- An attestation app. Reference choices:
  - Google's `KeyAttestation` sample app
    (<https://github.com/google/android-key-attestation>).
  - Any open-source StrongBox demo that calls
    `KeyStore.generateKey` with `setAttestationChallenge` and exports
    the resulting cert chain.

### Capture

```shell
# 1. Build / install the attestation app, generate a key with
#    challenge=<32 random bytes>.
adb install -r android-key-attestation.apk
adb shell am start -n com.example.attest/.MainActivity \
    --ei challenge $(od -An -N4 -tu4 /dev/urandom)

# 2. Pull the chain the app exported. Apps typically write to
#    /sdcard/Download/attestation-chain.pem.
adb pull /sdcard/Download/attestation-chain.pem chain.pem

# 3. Split chain.pem into leaf + intermediates. The first PEM block is
#    the leaf; the rest are intermediates leading toward the Google
#    root (which `syna` already trusts and you must NOT include).
csplit -z -f cert -b "%02d.pem" chain.pem '/-----BEGIN CERTIFICATE-----/' '{*}'
mv cert00.pem leaf.pem
```

### `syna bundle pack`

```shell
syna bundle pack android-key \
    --leaf leaf.pem \
    --intermediate cert01.pem \
    --intermediate cert02.pem \
    --principal-id alice@pixel \
    --out alice.syna

syna alice.syna \
    --require-pubkey-matches "spki:$(openssl x509 -in leaf.pem -pubkey -noout \
        | openssl pkey -pubin -outform DER | base64 -w0)"
```

If the leaf's `KeyDescription` reports `securityLevel=StrongBox` or
`TrustedEnvironment` and the `attestationApplicationId` matches your
app, the verdict is `HardwareBoundStrong`. A leaf without
`KeyDescription` (older devices, software-only keystore) yields
`HardwareBoundStructural` only if the chain still anchors at a Google
root.

### Common errors

- `RootNotTrusted`: the chain anchors at a non-Google root (custom OEM
  attestation, e.g. some Huawei builds), or the bundled Google roots
  are stale. Refresh the snapshot or supply via `--roots-dir`.
- `Parse: android-key leaf: KeyDescription`: the leaf is missing the
  `1.3.6.1.4.1.11129.2.1.17` extension. The device or app did not opt
  into attestation; re-generate the key with `setAttestationChallenge`.
- `RevokedCert`: Google publishes a revocation list at
  <https://android.googleapis.com/attestation/status>. `syna` does not
  fetch this list at runtime; supply current revocation data
  out-of-band if your policy requires it.

---

## When the verifier rejects your bundle

Quick decoder for the error variants in `error.rs`. Exit codes: `0` (ok),
`1` (untrusted), `2` (parse), `3` (policy), `64` (usage).

| Error | Meaning | First thing to check |
|---|---|---|
| `RootNotTrusted` | Chain does not terminate at any bundled root | Did you forget `--intermediate`? Wrong family subcommand? Wrong vendor? |
| `ChainBuild` | A link is missing or AKI/SKI graph broken | Re-export the per-device intermediate; ensure subjects/issuers line up |
| `Signature` | Cert or attestation signature failed | Wrong file order; truncated bytes; (FIDO) wrong CollectedClientData reconstruction |
| `PolicyViolation { reason }` | Chain validates but a `--require-*` flag failed | Read `reason` (e.g. `"presence not asserted"`, `"missing capabilities: [...]"`) |
| `Aaguid { expected, got }` | `--expect-aaguid` mismatch | Drop the flag, inspect `--json`, re-pin |
| `TpmBindingMismatch` | TPM2: AK Name vs user-key Name mismatch | Re-run `tpm2_certify` against the right user-key context |
| `TpmActivateCredential` | TPM2: ActivateCredential replay failed | EK template mismatch, wrong nameAlg, AK created under different EK |
| `ExpiredCert { which }` | Cert past `notAfter` | Check system clock; check fixture freshness |
| `Parse(..)` | Bytes are not the expected structure | Wrong subcommand for the file, or wrong file passed to a flag |
| `Unimplemented(..)` | Family/feature not yet built | See gap notes in the relevant section above |

If the failure mode is none of the above, run with
`RUST_LOG=syna=debug` and re-attempt; the tracing
output identifies which verification step bailed.
