# Syna

**Syna** (**S**ystem for **Y**ielding **N**ormalized **A**ttestations) is a
single, vendor-agnostic verifier for hardware-backed key attestations.
It proves that the private key behind an SSH or age identity lives in a
genuine hardware token, was generated on-device, and satisfies a policy
you specify, before you let that identity unlock anything.

The name also nods to Old Norse `sýna` ("to prove / demonstrate") and the
goddess Syn, gatekeeper of Frigg's hall.

Supported families:

* **YubiKey PIV** (slot attestation, `ykman piv keys attest`).
* **YubiKey / Nitrokey 3 OpenPGP** (per-key attestation, `ykman openpgp keys attest`).
* **FIDO2 / WebAuthn** sk-attestation (`ssh-keygen -t ecdsa-sk` / `-t ed25519-sk`)
  for YubiKey 5+, Nitrokey 3, SoloKey, Token2, Google Titan, Feitian.
* **U2F (CTAP1)** raw register-response attestation, for older YubiKey
  4-series and any U2F-only authenticator. Bundled via `u2f-host` capture.
* **TPM 2.0** with full EK + AK + user-key chain (covers `ssh-tpm-agent`,
  `age-plugin-tpm`, and the `fafnir` daemon over its `tpm-ops.sock` IPC).
  Verifies against bundled vendor EK roots (Microsoft `TrustedTpm.cab`,
  hardware vendors only); produces a Strong verdict with
  `--strict-tpm-binding`, Structural otherwise.
* **Apple Secure Enclave** (`SecKeyCreateAttestation` output). Verifies
  against bundled Apple App Attestation root; produces a Structural
  verdict (ACL bits are not yet decoded; see
  `docs/apple-se-acl-research.md`).
* **YubiHSM 2** per-key attestation cert (`yubihsm-shell -a
  sign-attestation-certificate`). Verifies against the bundled Yubico
  unified attestation root (also covers YubiKey 5.7+ batches); produces a
  Structural verdict ("Yubico-attested hardware", not device-class proof).
* **SmartCard-HSM / Nitrokey HSM 2** CVC attestation chain (CVREQ +
  C.DevAut + C.DICA, with bundled CardContact `DESRCACC100001` SRCA).
  Verifier is a stub today; bundles pack and round-trip but `syna
  <bundle.syna>` returns `Unimplemented` rather than silently accepting
  unverified chains.
* **Android Keystore** (StrongBox / TEE-backed per-key attestation, with
  the KeyDescription extension at OID 1.3.6.1.4.1.11129.2.1.17). Verifies
  against bundled Google Hardware Attestation roots; produces a Strong
  verdict when the leaf carries a hardware-backed KeyDescription,
  Structural otherwise.

Pure Rust, runs offline against bundled vendor trust roots, produces stable
JSON for machine consumers (NixOS module, CI gates).

## Quick start

Capture once with the vendor tool (or with `syna export`, which drives the
vendor tool for you), pack the artifacts into a single self-contained
`.syna` bundle, then verify many times.

```shell
# YubiKey PIV slot 9a.
syna export yubikey-piv --slot 9a --out alice/
syna bundle pack yubikey-piv --leaf alice/leaf.pem \
    --intermediate alice/intermediate.pem --out alice.syna

# Verify, with policy.
syna alice.syna \
    --require-pubkey-matches "$(awk '{print $1" "$2}' ~/.ssh/id_yk.pub)" \
    --require-touch
```

For TPM2 (and `fafnir`), `syna export` also AIA-walks the EK certificate
chain and embeds intermediates into the bundle, so verification needs only
the bundled trust roots. No `--intermediates-dir` required at verify time.

Per-family capture flows live in
[`docs/capturing-attestations.md`](docs/capturing-attestations.md). The
on-disk format spec lives in [`docs/bundle-format.md`](docs/bundle-format.md).

## CLI surface

All subcommands accept the global flags below. Run `syna <cmd> --help` for
the full per-subcommand option list.

| Subcommand | What it does |
|---|---|
| `<PATH>` (no subcommand) | Generic verifier. Auto-detects whether `<PATH>` is a `.syna` bundle (preferred) or a raw per-family blob (legacy), then dispatches accordingly. |
| `yubikey-piv <LEAF>` | Verify a YubiKey PIV slot attestation cert (PEM/DER). Pair with `--intermediate <slot-f9-cert>`. |
| `openpgp <LEAF>` | Verify a YubiKey/Nitrokey OpenPGP card attestation cert. `--require-generated-on-card` defaults true. |
| `fido-sk <ATTESTATION>` | Verify an OpenSSH `sk-attest-v01` envelope or raw WebAuthn attestationObject. |
| `nitrokey-fido <ATTESTATION>` | Same shape as `fido-sk` but against the Nitrokey/SoloKeys root set. |
| `tpm2 --ek ... --ak-public ... --certify ...` | TPM 2.0 EK -> AK -> user-key chain. Pass `--strict-tpm-binding` to require a MakeCredential / ActivateCredential round-trip. |
| `age --recipient <REC> --attestation <PATH>` | Verify an age recipient (`age1yubikey1...`, `age1tpm1...`) by routing to the underlying family. |
| `apple-se <ATTESTATION>` | Verify an Apple Secure Enclave attestation. ACL bits are structural-only in v1; see `docs/apple-se-acl-research.md`. |
| `bundle pack u2f ...` | Pack a U2F (CTAP1) raw register-response into a `.syna`. No top-level `u2f` verify subcommand; verify via `syna <bundle.syna>`. Structural verdict (no authData liveness). |
| `bundle pack yubihsm ...` | Pack a YubiHSM 2 attestation cert + intermediates. Verifies against the bundled Yubico unified attestation root. Structural verdict. |
| `bundle pack smartcard-hsm ...` | Pack a SmartCard-HSM CVC chain (CVREQ + DevAut + DICA). Bundled SRCA `DESRCACC100001`. Verifier is a stub today; returns `Unimplemented`. |
| `bundle pack android-key ...` | Pack an Android Keystore per-key attestation chain. Verifies against bundled Google Hardware Attestation roots. Strong verdict when KeyDescription is hardware-backed; Structural otherwise. |
| `fetch-intermediates --from <CERT>` | Walk AIA URLs from a leaf cert and fetch any missing intermediates. SSRF-guarded; HTTP and HTTPS both accepted (chain integrity is signed). |
| `list-roots` | Print the SHA-256 + subject of every bundled vendor root. |
| `export <FAMILY> ...` | Drive native vendor tooling (`ykman`, `gpg`, `ssh-keygen`, `tpm2-tools`, `security` on macOS, `fafnir` over its `tpm-ops.sock`) and stage the resulting raw artifacts into `--out`. For TPM2 / fafnir, also AIA-walks the EK chain and stages intermediates. Pair with `bundle pack`. |
| `bundle pack <FAMILY> ...` | Pack vendor-tool outputs into a single `.syna` file in the v2 op-recipe format. |
| `bundle inspect <PATH>` | Pretty-print a `.syna` bundle's outer fields and op-recipe summary. |
| `bundle fingerprint <PATH>` | Print the canonical SHA-256 fingerprint as hex. |
| `bundle to-json <PATH>` | Convert a CBOR `.syna` to a JSON debug form (round-trips byte-for-byte at the CBOR level; preserves fingerprint). |
| `bundle from-json <PATH> --out <FILE>` | Inverse of `to-json`. |

The CLI name itself means "to demonstrate / prove" in Old Norse, so a
separate `verify` subcommand would be redundant; `syna <bundle.syna>` is
the canonical verify call.

## Global flags

These work for every subcommand. They MUST appear **before** the
subcommand name (`syna --json verify foo.syna`, not `syna foo.syna
--json`).

| Flag | Purpose |
|---|---|
| `--json` | Emit a structured JSON report on stdout instead of human-readable text. Errors also become JSON. Use this for scripting. |
| `--roots-dir <DIR>` | Add additional trust roots (PEM files, recursively). The bundled roots are still trusted; `--roots-dir` is additive, never replacing. |
| `--intermediates-dir <DIR>` | Add additional intermediate CAs (PEM). Useful for vendor batch CAs that aren't in a bundle and aren't reachable via AIA. |
| `--fido-mds <PATH>` | FIDO Metadata Service (MDS3) JWT. When set, FIDO attestations are cross-checked against the MDS for AAGUID metadata. |
| `--at <RFC3339>` | Override "now" for chain validity checks. Used by tests against expired-fixture chains. |
| `--fetch-intermediates` (alias `--online`) | Allow AIA fetching of missing intermediates at *verify* time. Off by default; never reaches the network unless this flag is set. (Note: `syna export` AIA-walks unconditionally because that is the right capture-time moment.) |
| `--no-online` | Hard-disable any network access, even if `--fetch-intermediates` is set. |
| `--require-pubkey-matches <SPEC>` | Require the attested key to match a specific pubkey. Accepts an SSH pubkey line, an SSH SHA-256 fingerprint (`SHA256:abc...`), or `spki:<b64-DER>`. |
| `--require-touch` | Require the attested key to demand physical presence on use. Mapped per-family: FIDO authData UP bit, YubiKey touch policy, OpenPGP touch byte, TPM no-presence-sensor (always fails), Apple SE ACL `userPresence`. |
| `--require-user-verification` | Require PIN / biometric / UV. Mapped per-family: FIDO authData UV bit, YubiKey PIN policy, OpenPGP PIN-required, TPM `userWithAuth`/`authPolicy`, Apple SE biometry/passcode ACL. |
| `--require-capability <NAME>` | Substring-matched against the report's `details.capabilities[]`. Repeatable. Families that don't surface capabilities default to `[]`, so any non-empty requirement fails closed. Today populated for `yubikey-piv` (slot semantics: 9a -> sign+auth, 9c -> sign, 9d -> decrypt, 9e -> auth). |
| `--allow-unknown-recipe` | Accept v2 bundles whose `(family, proof_kind)` is not in the verdict requirements registry, downgraded to an `Unproven` verdict. Default is strict (reject). |

## Building

Syna ships as a Nix flake. The canonical build is:

```shell
nix build              # builds the default package
nix run . -- list-roots
```

`cargo build` also works without Nix. The trust roots are committed as a
`roots-snapshot/` fallback that `build.rs` picks up when the flake's
vendored cert inputs are not available:

```shell
cargo build --all-features
cargo test  --all-features
cargo run   -- list-roots
```

The default feature set enables every family (`yubikey`, `openpgp`, `fido`,
`tpm2`, `apple_se`, `aia`). Disable individual families to shrink the
binary:

```shell
cargo build --no-default-features --features "yubikey,fido"
```

## NixOS module

A NixOS module ships under `nix/modules/`. In your flake:

```nix
{
  inputs.syna.url = "github:youraccount/syna";
  outputs = { self, nixpkgs, syna, ... }: {
    nixosConfigurations.foo = nixpkgs.lib.nixosSystem {
      modules = [
        syna.nixosModules.default
        ({ ... }: {
          services.syna-ssh-gate = {
            enable = true;
            principals.alice = {
              bundle = ./bundles/alice.syna;
              requireTouch = true;
              requireUserVerification = true;
              requireCapabilities = [ "sign" ];
            };
          };
        })
      ];
    };
  };
}
```

The module evaluates each principal's bundle at SSH login time via the
`syna` binary and gates `AuthorizedKeysCommand` on its exit code.

## Trust model

Syna trusts:

* The vendor root CAs bundled into the binary at build time. Coverage:
  Yubico (PIV, FIDO U2F, FIDO2, OpenPGP, YubiHSM 2 / unified
  attestation), Nitrokey/SoloKeys, Apple App Attestation, Token2, Google
  Titan, Feitian; TPM EK roots from AMD, Atmel, Infineon, Intel, Nationz,
  Nuvoton, Qualcomm, STMicroelectronics (sourced from Microsoft's
  `TrustedTpm.cab`, Microsoft's own vTPM root intentionally excluded);
  Google Hardware Attestation roots for Android Keystore (RSA rotations
  2016/2019/2021/2022 + EC `Key Attestation CA1` 2025); CardContact
  `DESRCACC100001` SRCA for SmartCard-HSM / Nitrokey HSM 2. See
  [`docs/trust-roots.md`](docs/trust-roots.md)
  for full provenance and refresh policy. `scripts/refresh-roots.sh`
  refreshes the snapshot via `nix build .#trustRoots`.
* The FIDO Metadata Service (MDS3) JWT signed by the FIDO Alliance, when
  `--fido-mds` is set. The MDS root is also bundled.
* The host system clock for chain validity. Override with `--at`.

Syna does not trust:

* **Microsoft Hyper-V / Azure vTPMs.** Software TPMs emulated by a
  hypervisor. The Microsoft vTPM root is intentionally excluded from the
  bundled set; supply it via `--roots-dir` if you actually need to accept
  vTPM-backed identities.
* **Cloud HSMs** (AWS KMS, GCP HSM, Azure Key Vault). Their attestation
  surfaces are vendor-specific and out of scope.
* **Ledger devices.** Ledger does not expose hardware attestation suitable
  for this verifier.
* **FIDO-keyed age plugins** routed through ECDH-only flows that bypass
  attestation. Syna will refuse to verify these and report
  `Unimplemented`.
* The producer's identity. `principal_id` in a bundle is a hint, not a
  proof; bind it to a real identity at the consumer side.
* AIA-fetched intermediates beyond the bundled root set. Fetched
  intermediates must still chain to a bundled root.

Scope is SSH and age workflows backed by attestable hardware.
General-purpose X.509 PKI validation (HTTPS, TLS client auth) is out of
scope; use `webpki` / `rustls` for that.

## Bundle format

A `.syna` bundle is a self-describing CBOR (RFC 8949 canonical) blob
containing:

* `schema_version`, `family`, `proof_kind`, `recipe_version`.
* The full evidence the verifier needs (leaf + intermediates + per-family
  proof material).
* A canonical "op recipe" the verifier replays through a small
  interpreter, plus a pinned hash registered per `(family, proof_kind)`
  pair so unknown recipes fail closed.

Verifying a `.syna` requires only the bundle itself plus Syna's built-in
trust roots. No out-of-band intermediates files at verify time, assuming
`syna export` (or your capture tool) embedded the chain.

Spec: [`docs/bundle-format.md`](docs/bundle-format.md). Threat model and
recipe interpreter mitigations: [`docs/recipe-mitigations.md`](docs/recipe-mitigations.md).

## Verdict shapes

Each family lands in one of:

* `HardwareBoundStrong`: chain to vendor root + cryptographic round-trip
  binding the attested key to the hardware (TPM2 ActivateCredential,
  YubiKey PIV slot OID, OpenPGP key reference, FIDO2 AAGUID + authData).
* `HardwareBoundStructural`: chain to vendor root + signature linkage,
  without a per-key liveness round-trip. U2F (no authData), Apple SE in
  the default profile, TPM2 without strict binding.
* `Unproven`: bundle parses but its `(family, proof_kind)` is not in the
  verdict registry. Only accepted with `--allow-unknown-recipe`.

## Documentation pointers

* [`docs/capturing-attestations.md`](docs/capturing-attestations.md):
  per-family capture flows (vendor tool commands, common errors).
* [`docs/bundle-format.md`](docs/bundle-format.md): formal `.syna` spec
  (CDDL-ish), op vocabulary, fingerprint definition.
* [`docs/recipe-mitigations.md`](docs/recipe-mitigations.md): threat
  model for the op-recipe interpreter and the mitigations applied.
* [`docs/trust-roots.md`](docs/trust-roots.md): bundled vendor roots,
  provenance, refresh policy.
* [`docs/apple-se-acl-research.md`](docs/apple-se-acl-research.md):
  research outcome explaining why Apple SE ACL bit decoding is
  structural-only in v1.
* [`scripts/yk-attest-capture.py`](scripts/yk-attest-capture.py):
  reference Python implementation of the v1 bundle format for third-party
  producers who don't want to ship the Rust binary.

## License

See `LICENSE`.
