# Capturing Attestations for `key-attestation-verifier`

This tutorial walks you through producing the on-disk artifacts that
`key-attestation-verifier` (KAV) consumes for each of the six supported hardware
key families. Every section is hardware-specific; pick the one that matches
your token and follow the capture, mapping, verify, and troubleshooting
subsections in order.

The CLI surface referenced here is the one defined in `src/main.rs` of this
repository. Where it diverges from the plan
(`~/.claude/plans/humming-foraging-balloon.md`), the CLI is authoritative. Two
notable points:

- Global flags such as `--json`, `--roots-dir`, `--at`, `--fetch-intermediates`,
  `--no-online`, and `--require-pubkey-matches` must be placed **before** the
  subcommand name. Example: `key-attestation-verifier --json verify foo.pem`.
- `--require-pubkey-matches` is a global option that works for every family,
  not only OpenPGP.

## The attestation trust model in one page

Hardware attestation answers a simple question: *was this private key generated
inside, and is it bound to, a genuine hardware token of a particular vendor and
model?* The answer takes the shape of a short certificate chain plus a signed
statement.

At the bottom is the **vendor root CA** (Yubico, SoloKeys/Nitrokey, an EK CA
operated by Infineon/STM/Nuvoton/AMD/Intel for TPMs, or Apple). KAV ships every
known vendor root inside the binary; you do not fetch them at runtime. Above
the root sits one or more **batch / intermediate CAs** that the vendor uses to
sign the per-device certificates. Some intermediates ship inside KAV; others
must be supplied per device because the vendor distributes them on the device
itself (notably YubiKey PIV slot `f9` and certain YubiKey 5.7+ FIDO batches).

The **leaf** is a per-device attestation certificate whose public key is the
**attested user key**, or whose signature covers a structure (a TPM
`TPMS_ATTEST` or a FIDO `authenticatorData`) that names the attested user key.
Successful verification means: chain builds to a bundled vendor root, every
certificate is in date, the leaf signature over the user key (or its bound
challenge structure) is valid, and the device-policy bits encoded in the leaf
extensions satisfy whatever policy you asked KAV to enforce
(`--require-touch`, `--min-firmware`, `--require-fips`, AAGUID, etc).

## Quick reference

| Family | Capture command(s) | Verifier subcommand |
|---|---|---|
| YubiKey PIV | `ykman piv keys attest <slot> attest.pem`; `ykman piv certificates export f9 intermediate.pem` | `yubikey-piv attest.pem --intermediate intermediate.pem` |
| YubiKey / Nitrokey OpenPGP | `gpg --card-edit` -> `admin` -> `generate`/`attest`; or `ykman openpgp keys attest AUT aut.pem` | `openpgp aut.pem --intermediate intermediate.pem [--ssh-pubkey ~/.ssh/id_aut.pub]` |
| YubiKey FIDO2 SK-SSH | `ssh-keygen -t ed25519-sk -O write-attestation=key.attest -O challenge=challenge.bin` | `fido-sk key.attest` (challenge supplied out of band; see Troubleshooting) |
| Nitrokey 3 FIDO2 | same `ssh-keygen` flow | `nitrokey-fido key.attest` |
| TPM2 | `tpm2_nvread`, `tpm2_createak`, `tpm2_makecredential` / `tpm2_activatecredential`, `tpm2_certify`, `tpm2_readpublic`, `ssh-tpm-keygen` | `tpm2 --ek ek.crt --ak-public ak.pub --makecred makecred.bin --secret secret.bin --certify certify.bin --signature certify.sig --user-key id_ed25519.tpm [--strict-tpm-binding]` |
| Apple Secure Enclave | `SecKeyCreateAttestation(.., .secureEnclave, ..)` (Swift) or Secretive export | `apple-se attestation.bin` *(Stage C: not yet wired in `main.rs`; see note)* |

> Note on Apple SE: the `apple-se` subcommand is described in the plan but is
> **not yet present** in `src/main.rs`. The Apple SE section below documents
> the capture procedure and Swift snippet so you can stockpile fixtures, but
> verification will return `Unimplemented` until the family agent lands. ACL
> bit decoding is deliberately structural-only in v1
> (`source: "apple-acl-structural"` in JSON output, per plan §"Cross-cutting").

---

## 1. YubiKey PIV slot attestation

Used by `age-plugin-yubikey`, by PIV-backed SSH (`ssh -I /usr/lib/libykcs11.so`
or `pkcs11-tool`-driven setups), and by anything else that consumes a key from
a PIV slot.

### Prerequisites

- `ykman` (Yubico Manager). Suggested Nix packages:
  `pkgs.yubikey-manager`, optionally `pkgs.yubikey-personalization-gui`.
- A YubiKey with PIV firmware (5.x).
- A key already generated **on the device** in the slot you want to attest
  (typically `9a` for SSH/age, `9c` for code-signing, `9d`/`9e` for other
  uses). Imported keys cannot be attested.

### Capture

```shell
# 1. Generate a key on the YubiKey if you don't already have one.
ykman piv keys generate 9a slot9a-pubkey.pem \
    --algorithm ECCP256 --pin-policy ONCE --touch-policy CACHED

# 2. Produce the per-slot attestation certificate.
ykman piv keys attest 9a attest.pem

# 3. Export the per-device attestation intermediate from slot f9.
#    Every YubiKey ships a unique intermediate here, signed by the Yubico PIV
#    Root CA (which is bundled in KAV).
ykman piv certificates export f9 intermediate.pem
```

Example output:

```text
$ ls -l attest.pem intermediate.pem
-rw-r--r-- 1 jonas users  945 May  4 14:12 attest.pem
-rw-r--r-- 1 jonas users 1029 May  4 14:12 intermediate.pem

$ openssl x509 -in attest.pem -noout -subject -issuer
subject=CN=YubiKey PIV Attestation 9a
issuer=CN=Yubico PIV Attestation
```

### Mapping to the verifier

| File | Flag |
|---|---|
| `attest.pem` (per-slot leaf) | positional `<leaf>` |
| `intermediate.pem` (slot f9 cert) | `--intermediate` |

```shell
key-attestation-verifier yubikey-piv attest.pem \
    --intermediate intermediate.pem \
    --require-touch --min-firmware 5.4.3
```

Add `--require-fips` if you must reject non-FIPS hardware, and prepend
`--json` (before the subcommand) if you want machine-readable output:

```shell
key-attestation-verifier --json yubikey-piv attest.pem \
    --intermediate intermediate.pem | jq .
```

### Verify the capture is correct

```shell
# Chain should be: leaf -> Yubico PIV Attestation (intermediate) -> Yubico PIV Root CA.
openssl verify -CAfile <(cat intermediate.pem \
    <(key-attestation-verifier list-roots --json | jq -r ...)) attest.pem || true

# Easier: trust KAV itself.
key-attestation-verifier yubikey-piv attest.pem --intermediate intermediate.pem
echo "exit: $?"   # 0 means trusted + policy ok
```

### Troubleshooting

- `RootNotTrusted`: you forgot `--intermediate`, or you exported it from a
  different YubiKey than the one that produced `attest.pem`. Slot `f9`'s
  intermediate is **device-specific**.
- `ChainBuild`: the slot `f9` certificate has been overwritten with something
  else. Re-flash via `ykman piv reset` (destructive) or factory-replace.
- `PolicyViolation { reason: "presence not asserted" }`: you passed
  `--require-touch` but the slot's touch policy is `NEVER`. Re-key the slot
  with `--touch-policy CACHED` or `ALWAYS`.
- `ExpiredCert { which: "intermediate" }`: extremely rare; YubiKey PIV
  intermediates are long-lived. Most likely your system clock is wrong.
- `Signature` over the leaf: YubiKey 5.7+ uses RSA-PSS for some slots; KAV
  handles this. If you see this error on a 5.7+ device, file a bug.

---

## 2. YubiKey / Nitrokey OpenPGP card attestation

Used by `gpg-agent --enable-ssh-support` when the AUT (authentication) subkey
is on the card. Supported by YubiKey 5 (firmware ≥ 5.2.3) and Nitrokey 3 with
`opcard-rs` ≥ 1.6 (firmware-gated).

### Prerequisites

- `gnupg` (`pkgs.gnupg`), `pcsc-lite` running, `scdaemon` available.
- For YubiKey: `ykman` (`pkgs.yubikey-manager`).
- For Nitrokey: `nitropy` (`pkgs.pynitrokey`).
- A subkey **generated on the card** (key origin "Generated"). Imported
  subkeys are rejected by default. KAV defaults to
  `--require-generated-on-card` true; pass `--allow-imported` to override.

### Capture (YubiKey)

The cleanest path is `ykman openpgp`:

```shell
# 1. (One-time) generate the AUT subkey on the card if not already present.
gpg --card-edit
gpg/card> admin
gpg/card> generate
# follow prompts; generate AUT (authentication) subkey on-card.

# 2. Produce a per-key attestation certificate.
ykman openpgp keys attest AUT aut.pem

# 3. Export the per-device OpenPGP attestation intermediate.
#    On YubiKey this lives in the OpenPGP attestation slot.
ykman openpgp certificates export ATT openpgp-intermediate.pem
```

Example output:

```text
$ openssl x509 -in aut.pem -noout -subject -issuer
subject=CN=YubiKey OpenPGP Attestation AUT
issuer=CN=Yubico OpenPGP Attestation Intermediate
```

### Capture (Nitrokey 3 / opcard-rs)

The `nitropy` surface for OpenPGP attestation is **firmware-gated** and the
exact subcommand has shifted across releases. As of Stage C the canonical path
is via `gpg --card-edit` directly, which speaks the standardized
`yubikey-attestation` APDU that opcard-rs implements:

```shell
gpg --card-edit
gpg/card> admin
gpg/card> attest
# writes attestation certificate into the card; export with:
gpg --card-status   # confirms presence
# Then extract via scd:
gpg-connect-agent --hex 'scd apdu 00 ca 7f 21 00' /bye   # raw cert TLV
```

> **Gap (TODO):** the precise `nitropy nk3` subcommand for OpenPGP
> attestation export is firmware-dependent. Check
> `nitropy nk3 --help` against your firmware. Track upstream at
> <https://github.com/Nitrokey/nitrokey-3-firmware> and the opcard-rs
> repo at <https://github.com/Nitrokey/opcard-rs>. Per the plan
> §"Open Items to Confirm Before Coding", we have not yet confirmed
> Nitrokey 3 chains to the SoloKeys root for OpenPGP rather than to a
> distinct OpenPGP root.

### Mapping to the verifier

| File | Flag |
|---|---|
| `aut.pem` | positional `<leaf>` |
| `openpgp-intermediate.pem` | `--intermediate` |
| `~/.ssh/id_aut.pub` (from `ssh-add -L`) | `--ssh-pubkey` (SSH-binding mode) |

```shell
# Plain attestation chain check.
key-attestation-verifier openpgp aut.pem --intermediate openpgp-intermediate.pem

# SSH binding: prove the attested AUT key matches the pubkey gpg-agent serves.
ssh-add -L | grep cardno > id_aut.pub
key-attestation-verifier openpgp aut.pem \
    --intermediate openpgp-intermediate.pem \
    --ssh-pubkey id_aut.pub \
    --key-reference aut \
    --require-touch
```

Default policy rejects imported keys. To explicitly allow them (not
recommended for SSH; an imported key offers no hardware-origin guarantee),
pass `--allow-imported`.

### Verify the capture is correct

```shell
key-attestation-verifier --json openpgp aut.pem \
    --intermediate openpgp-intermediate.pem | \
    jq '.policy_ok, .details.key_origin'
# Expected: true, "GeneratedOnCard"
```

### Troubleshooting

- `PolicyViolation { reason: "key origin: imported" }`: the AUT subkey was
  imported, not generated on-card. Either rotate it with on-card generation
  (recommended) or pass `--allow-imported` if you accept the weaker claim.
- `RootNotTrusted` on Nitrokey 3: you may be hitting the unconfirmed-root
  caveat above. Try with `--roots-dir` pointed at a directory containing the
  SoloKeys/Nitrokey FIDO root and re-test.
- `Aaguid` errors do not apply here (this is an X.509-only family).
- `--ssh-pubkey` rejects with "SPKI mismatch": the public key in
  `id_aut.pub` does not match the attested key. Check that you exported the
  AUT subkey and not SIG/DEC, and that `gpg-agent` is talking to the right
  card (`gpg --card-status`).

---

## 3. YubiKey FIDO2 SK-SSH (`sk-ed25519` / `sk-ecdsa`)

Used by OpenSSH discoverable / non-discoverable resident keys backed by a
FIDO2 authenticator.

### Prerequisites

- `openssh` ≥ 8.2 (`pkgs.openssh`).
- A YubiKey 5 series with FIDO2 enabled.
- Optionally `pkgs.libfido2` for `fido2-token` diagnostics.

### Capture

```shell
# Generate a 16-byte challenge ahead of time. The verifier will need it.
head -c 32 /dev/urandom > challenge.bin

ssh-keygen -t ed25519-sk \
    -O write-attestation=key.attest \
    -O challenge=challenge.bin \
    -O application=ssh:my-host \
    -f ~/.ssh/id_ed25519_sk
```

The interaction prompts for touch, then writes:

```text
~/.ssh/id_ed25519_sk          # SSH private-key handle (no actual private bits)
~/.ssh/id_ed25519_sk.pub      # SSH public key
key.attest                    # sk-attest-v01 envelope (the file KAV consumes)
challenge.bin                 # what you fed in; KEEP IT
```

`key.attest` is a binary OpenSSH `sk-attest-v01` envelope. It contains exactly
one certificate (the leaf), the FIDO `authenticatorData`, and the enrollment
signature. **It does not contain the challenge**, only a hash of synthetic
"CollectedClientData" that incorporates the challenge. This is the single
biggest gotcha for this family.

### Mapping to the verifier

| File | Flag |
|---|---|
| `key.attest` | positional `<attestation>` |
| `challenge.bin` | **(out of band)** ‑ used by you to reconstruct the bundle when re-running; KAV reconstructs `clientDataHash` from the envelope's `authenticatorData` and the challenge value baked into the synthetic JSON |

```shell
# Basic verification.
key-attestation-verifier fido-sk key.attest

# Pin to a specific YubiKey AAGUID (here: a 5.7 FIPS device, fictitious value).
key-attestation-verifier fido-sk key.attest \
    --expect-aaguid c5ef55ff-ad9a-4b9f-b580-adebafe026d0
```

> **Important:** the `--challenge` flag mentioned in the plan is **not** in
> `src/main.rs`. KAV recovers the challenge from the
> CollectedClientData JSON inside the envelope (per plan §`fido.rs`). You must
> nevertheless preserve `challenge.bin` if you intend to re-issue the same
> credential or to feed it to a separate re-verification pipeline; some
> integrators (CI gating, NixOS module) prefer to assert a known challenge
> matches the one inside the envelope.

### Verify the capture is correct

```shell
# Confirm the envelope parses and chains.
key-attestation-verifier --json fido-sk key.attest | \
    jq '.trusted, .details.aaguid, .details.presence.asserted'
# Expected: true, "<16-byte hex>", true
```

You can also sanity-check the OpenSSH side:

```shell
ssh-keygen -lf ~/.ssh/id_ed25519_sk.pub
# SHA256:abcd... ssh-ed25519-sk
```

### Troubleshooting

- `Parse: sk-attest-v01: ...`: the file is not the OpenSSH attestation
  envelope. You may have grabbed `~/.ssh/id_ed25519_sk` (the SSH private
  handle) instead.
- `Signature` on the enrollment sig: the synthetic CollectedClientData JSON
  reconstruction failed. The most common cause is a YubiKey firmware that
  uses a different `type` value than `webauthn.create`. Capture with
  `OpenSSH ≥ 9.0` if possible.
- `RootNotTrusted`: the device is from a 5.7+ batch that introduced an
  intermediate the bundled roots do not yet anchor. Provide the intermediate
  via `--intermediate <file>` (KAV passes it through).
- `Aaguid { expected, got }`: your `--expect-aaguid` does not match the
  device's AAGUID. Drop the flag to discover the actual AAGUID via
  `--json` output.

---

## 4. Nitrokey 3 FIDO2

Identical capture flow to YubiKey FIDO; only the trust root differs (SoloKeys /
Nitrokey, baked into KAV).

### Prerequisites

- `openssh` ≥ 8.2.
- A Nitrokey 3, 3 Mini, 3A NFC, or 3C NFC.
- Optionally `pkgs.pynitrokey` for `nitropy` diagnostics.

### Capture

```shell
head -c 32 /dev/urandom > challenge.bin
ssh-keygen -t ed25519-sk \
    -O write-attestation=key.attest \
    -O challenge=challenge.bin \
    -O application=ssh:my-host \
    -f ~/.ssh/id_ed25519_nk
```

### Mapping to the verifier

```shell
key-attestation-verifier nitrokey-fido key.attest
```

(The `nitrokey-fido` subcommand has no `--expect-aaguid` flag in the current
`main.rs`. AAGUIDs vary across Nitrokey 3 model and firmware; the
verifier surfaces the AAGUID in `--json` output. If you need AAGUID pinning,
use `--require-pubkey-matches` to bind to a specific public key instead, or
pass the same envelope through `fido-sk --expect-aaguid` once you know the
SoloKeys/Nitrokey root is trusted.)

### Verify

```shell
key-attestation-verifier --json nitrokey-fido key.attest | \
    jq '.trusted, .details.aaguid'
```

### Troubleshooting

- `RootNotTrusted` *and* the same envelope verifies under `fido-sk`: you
  captured against a YubiKey, not a Nitrokey. The two subcommands use
  disjoint root sets.
- `RootNotTrusted` consistently across all `nitrokey-fido` captures:
  you may be on a firmware whose batch CA isn't bundled. Drop the batch
  CA into `--roots-dir` and retry. Track upstream at
  <https://github.com/Nitrokey/trussed-attestation>.

---

## 5. TPM2 (ssh-tpm-agent and age-plugin-tpm)

This is the most involved family because TPM attestation is a multi-blob
protocol, not a single file. KAV's strict (v1) trust model requires both an
EK chain and an `ActivateCredential` round-trip to bind the AK to the EK in
the same TPM.

### Prerequisites

- `tpm2-tools` (`pkgs.tpm2-tools`).
- `ssh-tpm-agent` (`pkgs.ssh-tpm-agent`) for SSH-format keys.
- Optional: `age-plugin-tpm` (`pkgs.age-plugin-tpm`) for age use.
- A TPM 2.0 device exposed at `/dev/tpmrm0`.

### Capture

```shell
# 1. EK certificate from the TPM NV store.
#    Index varies: 0x1c00002 (RSA EK template) is most common; ECC is 0x1c0000a.
tpm2_nvread -C o 0x1c00002 -o ek.crt

# 2. Create an Attestation Key (AK) under the EK. ECC P-256 + ECDSA-SHA256:
tpm2_createak -C 0x81010001 \
    -G ecc -g sha256 -s ecdsa \
    -c ak.ctx -u ak.pub -n ak.name -p akpub.pem

# 3. Bind AK to EK via MakeCredential / ActivateCredential.
#    The verifier-side MakeCredential blob should be supplied by KAV in
#    "strict" mode; for now the user-side workflow is:
echo "kav-strict-binding-secret-$(date +%s)" > secret.plain
tpm2_makecredential --tcti none \
    -e <(tpm2_readpublic -c 0x81010001 -o /dev/stdout) \
    -s secret.plain -n "$(xxd -p -c 999 ak.name)" \
    -o makecred.bin
tpm2_activatecredential -c ak.ctx -C 0x81010001 \
    -i makecred.bin -o secret.bin

# 4. Generate (or load) a user key under the TPM and certify it with the AK.
tpm2_create -C 0x81010001 -G ecc256 -g sha256 \
    -u user.pub -r user.priv
tpm2_load -C 0x81010001 -u user.pub -r user.priv -c user.ctx
tpm2_certify -c user.ctx -C ak.ctx -g sha256 \
    -o certify.bin -s certify.sig

# 5. For ssh-tpm-agent, instead of tpm2_create+tpm2_load you typically use:
ssh-tpm-keygen -o ~/.ssh/id_ed25519.tpm
# This writes a "-----BEGIN TSS2 PRIVATE KEY-----" PEM that KAV reads
# directly via --user-key.
```

You will end up with:

```text
ek.crt           # EK certificate (DER)
ak.pub           # TPMT_PUBLIC of AK
makecred.bin     # MakeCredential blob you sent to the TPM
secret.bin       # secret recovered by ActivateCredential (proves binding)
certify.bin      # TPMS_ATTEST over the user key, signed by AK
certify.sig      # AK signature over certify.bin
id_ed25519.tpm   # TSS2 PRIVATE KEY PEM (or user.pub from tpm2_readpublic)
```

### Mapping to the verifier

```shell
key-attestation-verifier tpm2 \
    --ek ek.crt \
    --ak-public ak.pub \
    --makecred makecred.bin \
    --secret secret.bin \
    --certify certify.bin \
    --signature certify.sig \
    --user-key ~/.ssh/id_ed25519.tpm \
    --strict-tpm-binding
```

Without `--strict-tpm-binding`, KAV runs in **degraded mode**: it validates
the EK chain and the AK signature over `TPMS_ATTEST`, and equality-replays
the AK->user-key Name binding, but it does **not** prove that the AK lives
in the same TPM as the EK. Per the plan §`activate.rs` v1 trust model, this
is a meaningful weakening; production deployments should always pass
`--strict-tpm-binding`.

> **Stage status:** the `tpm2` subcommand body in `src/main.rs` currently
> returns `Unimplemented("tpm2 subcommand body (Stage C family agent)")`.
> Capture artifacts produced via the workflow above are valid fixtures and
> will be consumed once the family agent lands. Track via plan
> §"Implementation Sequencing" item 5.

### age-plugin-tpm

`age-plugin-tpm` produces an identity file that contains a TSS2 envelope
plus plugin metadata. The on-disk format has shifted over upstream releases.
The verifier's `tpm2` subcommand expects a raw `TSS2 PRIVATE KEY` PEM in
`--user-key`, so:

```shell
age-plugin-tpm --identity > identity.txt
# Extract the TSS2 PEM block; depending on plugin version this may be a
# bech32-encoded blob inside identity.txt rather than a raw PEM.
```

> **Gap (TODO):** confirm `age-plugin-tpm` on-disk format against current
> upstream at <https://github.com/Foxboron/age-plugin-tpm> before locking
> the parser. Per plan §"Open Items".

### Verify the capture is correct

```shell
# Confirm the EK cert chains under a known TPM vendor root.
key-attestation-verifier list-roots | grep -i 'EK\|TCG'

# Confirm the AK signature is well-formed (degraded mode):
key-attestation-verifier tpm2 \
    --ek ek.crt --ak-public ak.pub \
    --makecred makecred.bin --secret secret.bin \
    --certify certify.bin --signature certify.sig \
    --user-key ~/.ssh/id_ed25519.tpm
echo "exit: $?"
```

### Troubleshooting

- `Parse: TPMS_ATTEST magic`: the `certify.bin` file is not a TPMS_ATTEST
  structure (magic must be `0xFF544347` "TCG"). You probably passed the
  wrong file to `--certify`.
- `TpmBindingMismatch`: `secret.bin` does not equal the secret you fed to
  `tpm2_makecredential`. The most common cause is using an AK whose Name
  does not match the one MakeCredential was bound to. Re-derive Name from
  `ak.pub` and rerun MakeCredential.
- `TpmActivateCredential`: the EK encryption/HMAC replay failed. Likely
  causes: EK template mismatch (RSA vs ECC), wrong nameAlg, or
  byte-order/marshalling issues in `ak.pub`.
- `RootNotTrusted` on `ek.crt`: your TPM vendor's EK root is not bundled.
  Drop the vendor root PEM into `--roots-dir`.
- AK Name vs user-key Name mismatch: `attested.name != Name(user_key_TPMT_PUBLIC)`.
  You certified a different key than the one you passed to `--user-key`.

---

## 6. Apple Secure Enclave (Secretive)

Used by Secretive on macOS and by anything else that calls
`SecKeyCreateAttestation`.

### Prerequisites

- macOS 10.15+ on Apple Silicon or T2-equipped hardware.
- Either:
  - **Secretive** (<https://github.com/maxgoedjen/secretive>) for GUI-driven
    attestation export, or
  - A Swift snippet using the Security framework.

### Capture (Secretive)

1. Open Secretive.
2. Right-click the SE-backed key.
3. Choose "Export Attestation…" and save the resulting binary blob (typically
   `attestation.bin`).

### Capture (programmatic)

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

// Usage: pass a SecKey created with kSecAttrTokenIDSecureEnclave and ACL
// flags such as .privateKeyUsage | .userPresence.
```

The output is a CBOR-encoded "Apple anonymous attestation" structure
containing a leaf signed by the per-device Apple SE attestation key, an
intermediate, and Apple's SE root.

### Mapping to the verifier

```shell
key-attestation-verifier apple-se attestation.bin
```

> **Gap (TODO):** the `apple-se` subcommand is **not yet present** in
> `src/main.rs`. The plan lists it under the cross-cutting Stage C
> work but no enum variant exists yet. Capture artifacts now; verification
> ships in a follow-up Stage C agent. ACL bit decoding is structural-only
> in v1 (`source: "apple-acl-structural"`); `--require-user-verification`
> against an undecoded ACL fails closed by design.

### Verify the capture is correct

Until the verifier subcommand lands, the only meaningful local check is to
confirm the file parses as CBOR and contains the expected `fmt`,
`attStmt`, and `authData` fields:

```shell
# Requires `pkgs.cbor-diag` or similar.
cbor2diag attestation.bin | head -40
```

### Troubleshooting

- "I cannot find an Export option": Secretive only shows the option for
  keys created with attestation enabled. Re-create the key.
- The exported file is larger than ~4 KiB: that is normal; Apple's chain
  is verbose.
- The verifier rejects with `Unimplemented`: see the gap note above.

---

## When the verifier rejects your bundle

Quick decoder for the error variants in `error.rs` (per plan §`error.rs`).
The exit codes are `0` (ok), `1` (untrusted), `2` (parse), `3` (policy),
`64` (usage).

| Error | Meaning | First thing to check |
|---|---|---|
| `RootNotTrusted` | Chain does not terminate at any bundled root | Did you forget `--intermediate`? Wrong family subcommand? Wrong vendor? |
| `ChainBuild` | A link in the chain is missing or the AKI/SKI graph is broken | Re-export the per-device intermediate; ensure subjects/issuers line up |
| `Signature` | A certificate or attestation signature failed cryptographic verification | Wrong file order; bytes truncated; (FIDO) wrong CollectedClientData reconstruction |
| `PolicyViolation { reason }` | Chain validates but a `--require-*` flag failed | Read `reason`; e.g. `"presence not asserted"` means touch was not enforced |
| `Aaguid { expected, got }` | `--expect-aaguid` did not match `authData` AAGUID | Drop the flag, run with `--json`, copy the actual AAGUID, re-pin |
| `TpmBindingMismatch` | TPM2: AK Name does not match the user key Name | Re-run `tpm2_certify` against the right user-key context |
| `TpmActivateCredential` | TPM2: ActivateCredential replay failed | EK template mismatch, wrong nameAlg, or AK was created under a different EK |
| `ExpiredCert { which }` | A cert in the chain is past its `notAfter` | Check system clock; check that you didn't grab an old fixture |
| `Parse(..)` | Bytes are not the structure KAV expected | Wrong subcommand for the file you have, or wrong file passed to a flag |
| `Unimplemented(..)` | Family/feature not yet built | See the gap notes in this document; `tpm2` body and `apple-se` are the current ones |

If the failure mode is none of the above, run with
`RUST_LOG=key_attestation_verifier=debug` and re-attempt; the tracing output
identifies which verification step bailed.
