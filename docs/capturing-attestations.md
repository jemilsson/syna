# Capturing Attestations for `key-attestation-verifier`

This tutorial walks you through producing the on-disk artifacts that
`key-attestation-verifier` (`kav`) consumes for each of the supported
hardware key families. The recommended pipeline is **`export` -> `bundle pack`
-> `verify`**, which produces a single self-describing `.kavb` file per key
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
  name. Example: `kav --json verify alice.kavb`.
- `--require-pubkey-matches` and `--require-capability` are global, not
  per-family.

## v2 bundle pipeline (recommended)

```shell
# 1. Capture once per key. Drives the relevant vendor tool, writes raw
#    artifacts to DIR/.
kav export <family> --slot/--key-ref/--user-handle/... --out DIR/

# 2. Pack the raw artifacts into a single .kavb bundle.
kav bundle pack <family> --leaf DIR/leaf.pem [--intermediate DIR/...] \
    --out alice.kavb

# 3. Inspect, share, or archive.
kav bundle inspect alice.kavb
kav bundle fingerprint alice.kavb        # canonical SHA-256
kav bundle to-json alice.kavb > alice.json   # diff-friendly form
kav bundle from-json alice.json --out roundtripped.kavb

# 4. Verify (any number of times, on any host with the same kav binary).
kav verify alice.kavb \
    --require-pubkey-matches "$(awk '{print $1" "$2}' ~/.ssh/id_yk.pub)" \
    --require-touch \
    --require-user-verification \
    --require-capability sign
```

The `.kavb` format is documented in [`bundle-format.md`](bundle-format.md).
Bundles are CBOR (RFC 8949 canonical encoding), self-describing
(`schema_version`, `family`, `proof_kind`, `recipe_version`), and contain
the full evidence the verifier needs (no out-of-band files at verify time).

## The attestation trust model in one page

Hardware attestation answers a simple question: *was this private key
generated inside, and is it bound to, a genuine hardware token of a
particular vendor and model?* The answer takes the shape of a short
certificate chain plus a signed statement.

At the bottom is the **vendor root CA** (Yubico; SoloKeys/Nitrokey; an EK
CA operated by Infineon/STM/Nuvoton/AMD/Intel for TPMs; Apple). `kav`
ships every known vendor root inside the binary; you do not fetch them at
runtime. Above the root sits one or more **batch / intermediate CAs**.
Some intermediates ship inside `kav`; others must be supplied per device
because the vendor distributes them on the device itself (notably YubiKey
PIV slot `f9` and certain YubiKey 5.7+ FIDO batches).

The **leaf** is a per-device attestation certificate whose public key is
the **attested user key**, or whose signature covers a structure (a TPM
`TPMS_ATTEST` or a FIDO `authenticatorData`) that names the attested user
key. Successful verification means: chain builds to a bundled vendor root,
every certificate is in date, the leaf signature over the user key (or
its bound challenge structure) is valid, and the device-policy bits
encoded in the leaf extensions satisfy whatever policy you asked `kav` to
enforce (`--require-touch`, `--require-user-verification`,
`--require-capability`, `--min-firmware`, `--require-fips`,
`--expect-aaguid`).

## Quick reference

| Family | v2 capture | v2 verify |
|---|---|---|
| YubiKey PIV | `kav export yubikey-piv --slot 9a --out DIR/`; `kav bundle pack yubikey-piv --leaf DIR/leaf.pem --intermediate DIR/intermediate.pem --out alice.kavb` | `kav verify alice.kavb` |
| YubiKey / Nitrokey OpenPGP | `kav export openpgp --key-ref AUT --out DIR/`; `kav bundle pack openpgp --leaf DIR/leaf.pem --intermediate DIR/openpgp-intermediate.pem --ssh-pubkey ~/.ssh/id_aut.pub --out alice.kavb` | `kav verify alice.kavb` |
| YubiKey FIDO2 SK-SSH | `kav export fido-sk --type ed25519-sk --out DIR/`; `kav bundle pack fido-sk --attestation DIR/key.attest --challenge DIR/challenge.bin --out alice.kavb` | `kav verify alice.kavb` |
| Nitrokey 3 FIDO2 | same as `fido-sk` but `kav bundle pack nitrokey-fido ...` | `kav verify alice.kavb` |
| TPM2 | `kav export tpm2 --user-handle 0x81010001 --out DIR/`; `kav bundle pack tpm2 --ek DIR/ek.crt --ak-public DIR/ak.pub ... --out alice.kavb` | `kav verify alice.kavb` |
| Apple Secure Enclave | `kav export apple-se --keychain-tag mytag --out DIR/`; `kav bundle pack apple-se --chain DIR/chain.pem --out alice.kavb` | `kav verify alice.kavb` |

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
kav export yubikey-piv --slot 9a --out alice/

# 3. Pack into a single .kavb.
kav bundle pack yubikey-piv \
    --leaf alice/leaf.pem \
    --intermediate alice/intermediate.pem \
    --principal-id alice@host \
    --out alice.kavb

# 4. Verify.
kav verify alice.kavb \
    --require-touch --require-capability sign \
    --require-pubkey-matches "$(awk '{print $1" "$2}' ~/.ssh/id_yk.pub)"
```

For `yubikey-piv`, `--require-capability` substring-matches against
slot-derived capabilities: 9a -> `["sign", "auth"]`, 9c -> `["sign"]`,
9d -> `["decrypt"]`, 9e -> `["auth"]`.

### Manual capture (fallback)

For environments where `kav export` is unavailable or you prefer to drive
the vendor tools directly:

```shell
ykman piv keys attest 9a attest.pem
ykman piv certificates export f9 intermediate.pem

kav yubikey-piv attest.pem \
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
kav export openpgp --key-ref AUT --out alice/

# 3. Pack.
ssh-add -L | grep cardno > alice/id_aut.pub
kav bundle pack openpgp \
    --leaf alice/leaf.pem \
    --intermediate alice/openpgp-intermediate.pem \
    --ssh-pubkey alice/id_aut.pub \
    --principal-id alice@host \
    --out alice.kavb

# 4. Verify.
kav verify alice.kavb --require-touch --require-user-verification
```

Default policy rejects imported subkeys. To explicitly allow them (not
recommended for SSH; an imported key offers no hardware-origin guarantee),
pass `--allow-imported` to the legacy `openpgp` subcommand or set the
producer policy hint at `bundle pack` time.

### Manual capture (fallback)

```shell
ykman openpgp keys attest AUT aut.pem
ykman openpgp certificates export ATT openpgp-intermediate.pem

kav openpgp aut.pem \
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
kav export fido-sk --type ed25519-sk --key-name id_ed25519_sk --out alice/

# 2. Pack. The bundle stores attestation + challenge so verify is offline.
kav bundle pack fido-sk \
    --attestation alice/key.attest \
    --challenge alice/challenge.bin \
    --principal-id alice@host \
    --out alice.kavb

# 3. Verify. Pin to a known AAGUID for batch enforcement.
kav verify alice.kavb \
    --require-touch \
    --require-pubkey-matches "$(cat alice/id_ed25519_sk.pub)"
```

`bundle pack fido-sk` accepts either an OpenSSH `sk-attest-v01` envelope
or a raw WebAuthn `attestationObject`. Slice E currently rejects
envelopes with a TODO error; pass the raw `attestationObject` until
envelope reconstruction lands. `kav export fido-sk` emits the
attestationObject form by default.

### Manual capture (fallback)

```shell
head -c 32 /dev/urandom > challenge.bin
ssh-keygen -t ed25519-sk \
    -O write-attestation=key.attest \
    -O challenge=challenge.bin \
    -O application=ssh:my-host \
    -f ~/.ssh/id_ed25519_sk

kav fido-sk key.attest \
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
kav export fido-sk --type ed25519-sk --key-name id_ed25519_nk --out alice/

kav bundle pack nitrokey-fido \
    --attestation alice/key.attest \
    --challenge alice/challenge.bin \
    --out alice.kavb

kav verify alice.kavb --require-touch
```

### Manual capture (fallback)

```shell
head -c 32 /dev/urandom > challenge.bin
ssh-keygen -t ed25519-sk \
    -O write-attestation=key.attest \
    -O challenge=challenge.bin \
    -O application=ssh:my-host \
    -f ~/.ssh/id_ed25519_nk

kav nitrokey-fido key.attest --challenge challenge.bin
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
protocol. `kav`'s strict trust model requires both an EK chain and an
`ActivateCredential` round-trip to bind the AK to the EK in the same TPM.

### Prerequisites

- `tpm2-tools` (`pkgs.tpm2-tools`).
- `ssh-tpm-agent` (`pkgs.ssh-tpm-agent`) for SSH-format keys.
- Optional: `age-plugin-tpm` (`pkgs.age-plugin-tpm`) for age use.
- A TPM 2.0 device exposed at `/dev/tpmrm0`.

### v2 capture and verify

```shell
# 1. Drive tpm2-tools, write all the blobs.
kav export tpm2 --user-handle 0x81010001 --out alice/

# 2. Pack. strict_binding defaults to true.
kav bundle pack tpm2 \
    --ek alice/ek.crt \
    --ak-public alice/ak.pub \
    --makecred alice/makecred.bin \
    --secret alice/secret.bin \
    --certify alice/certify.bin \
    --signature alice/certify.sig \
    --user-key alice/id_ed25519.tpm \
    --hash-alg sha256 \
    --principal-id alice@host \
    --out alice.kavb

# 3. Verify.
kav verify alice.kavb --require-pubkey-matches "$(cat alice/id_ed25519.tpm.pub)"
```

### Manual capture (fallback)

```shell
tpm2_nvread -C o 0x1c00002 -o ek.crt
tpm2_createak -C 0x81010001 -G ecc -g sha256 -s ecdsa \
    -c ak.ctx -u ak.pub -n ak.name -p akpub.pem
echo "kav-strict-binding-secret-$(date +%s)" > secret.plain
tpm2_makecredential --tcti none \
    -e <(tpm2_readpublic -c 0x81010001 -o /dev/stdout) \
    -s secret.plain -n "$(xxd -p -c 999 ak.name)" -o makecred.bin
tpm2_activatecredential -c ak.ctx -C 0x81010001 \
    -i makecred.bin -o secret.bin
tpm2_create -C 0x81010001 -G ecc256 -g sha256 -u user.pub -r user.priv
tpm2_load -C 0x81010001 -u user.pub -r user.priv -c user.ctx
tpm2_certify -c user.ctx -C ak.ctx -g sha256 -o certify.bin -s certify.sig
ssh-tpm-keygen -o ~/.ssh/id_ed25519.tpm

kav tpm2 \
    --ek ek.crt --ak-public ak.pub \
    --makecred makecred.bin --secret secret.bin \
    --certify certify.bin --signature certify.sig \
    --user-key ~/.ssh/id_ed25519.tpm \
    --strict-tpm-binding
```

Without `--strict-tpm-binding`, `kav` runs in degraded mode (no proof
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
kav export apple-se --keychain-tag mytag --out alice/

# 2. Pack. --chain accepts a concatenated PEM, a single DER, or a directory.
kav bundle pack apple-se \
    --chain alice/chain.pem \
    --principal-id alice@macbook \
    --out alice.kavb

# 3. Verify. ACL bits remain structural-only in v1; --require-user-verification
#    against an undecoded ACL fails closed by design.
kav verify alice.kavb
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
`RUST_LOG=key_attestation_verifier=debug` and re-attempt; the tracing
output identifies which verification step bailed.
