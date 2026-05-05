# key-attestation-verifier (`kav`)

`kav` is a single, vendor-agnostic verifier for hardware-backed key
attestations from YubiKey (PIV, OpenPGP, FIDO), Nitrokey 3 (FIDO,
OpenPGP), TPM 2.0 devices (with `ssh-tpm-agent` / `age-plugin-tpm`), and
Apple Secure Enclave. It is built for SSH and age workflows: prove that the
private key behind an SSH or age identity lives in a genuine hardware token,
generated on-device, with a particular set of policy bits, before letting
that identity unlock anything.

It is pure Rust, runs offline against bundled vendor trust roots, and
produces stable JSON for machine consumers (NixOS module, CI gates).

## Quick start

Two-step pipeline for every family: capture once with the vendor tool,
verify many times against the produced `.kavb` bundle.

```shell
# 1. Capture.
kav export yubikey-piv --slot 9a --out alice/
kav bundle pack yubikey-piv --leaf alice/leaf.pem \
    --intermediate alice/intermediate.pem --out alice.kavb

# 2. Verify.
kav verify alice.kavb \
    --require-pubkey-matches "$(awk '{print $1" "$2}' ~/.ssh/id_yk.pub)" \
    --require-touch
```

Per-family capture flows live in
[`docs/capturing-attestations.md`](docs/capturing-attestations.md). The
on-disk format spec lives in
[`docs/bundle-format.md`](docs/bundle-format.md).

## CLI surface

All subcommands accept the global flags below. Run `kav <cmd> --help` for
the full per-subcommand option list.

| Subcommand | What it does |
|---|---|
| `verify <PATH>` | Generic verifier. Auto-detects whether `<PATH>` is a `.kavb` bundle (preferred) or a raw per-family blob (legacy), then dispatches accordingly. The single command most callers want. |
| `yubikey-piv <LEAF>` | Verify a YubiKey PIV slot attestation cert (PEM/DER). Pair with `--intermediate <slot-f9-cert>`. |
| `openpgp <LEAF>` | Verify a YubiKey/Nitrokey OpenPGP card attestation cert. `--require-generated-on-card` defaults true. |
| `fido-sk <ATTESTATION>` | Verify an OpenSSH `sk-attest-v01` envelope or raw WebAuthn attestationObject from a YubiKey FIDO authenticator. |
| `nitrokey-fido <ATTESTATION>` | Same shape as `fido-sk` but against the Nitrokey/SoloKeys root set. |
| `tpm2 --ek ... --ak-public ... --certify ...` | TPM 2.0 EK -> AK -> user-key chain. Pass `--strict-tpm-binding` to require a MakeCredential / ActivateCredential round-trip. |
| `age --recipient <REC> --attestation <PATH>` | Verify an age recipient (`age1yubikey1...`, `age1tpm1...`) by routing to the underlying family. |
| `apple-se <ATTESTATION>` | Verify an Apple Secure Enclave attestation (`SecKeyCreateAttestation` output). ACL bits are structural-only in v1; see `docs/apple-se-acl-research.md`. |
| `fetch-intermediates --from <CERT>` | Walk AIA URLs from a leaf cert and fetch any missing intermediates (HTTPS-only, SSRF-guarded). |
| `list-roots` | Print the SHA-256 + subject of every bundled vendor root. |
| `export <FAMILY> ...` | Drive native vendor tooling (`ykman`, `gpg`, `ssh-keygen`, `tpm2-tools`, `security` on macOS) and write the resulting raw artifacts to `--out`. Pair with `bundle pack`. |
| `bundle inspect <PATH>` | Pretty-print a `.kavb` bundle's outer fields and op-recipe summary. |
| `bundle fingerprint <PATH>` | Print the canonical SHA-256 fingerprint as hex. |
| `bundle pack <FAMILY> ...` | Pack vendor-tool outputs into a single `.kavb` file, emitting v2 op-recipe form for migrated families. |
| `bundle to-json <PATH>` | Convert a CBOR `.kavb` to a JSON debug form (round-trips byte-for-byte at the CBOR level; preserves fingerprint). |
| `bundle from-json <PATH> --out <FILE>` | Inverse of `to-json`. |

## Global flags

These work for every subcommand. They MUST appear **before** the
subcommand name (`kav --json verify foo.kavb`, not `kav verify foo.kavb
--json`).

| Flag | Purpose |
|---|---|
| `--json` | Emit a structured JSON report on stdout instead of human-readable text. Errors also become JSON. Use this for scripting. |
| `--roots-dir <DIR>` | Add additional trust roots (PEM files, recursively). The bundled roots are still trusted; `--roots-dir` is additive, never replacing. |
| `--intermediates-dir <DIR>` | Add additional intermediate CAs (PEM). Useful for vendor batch CAs that are not yet in the bundled set. |
| `--fido-mds <PATH>` | FIDO Metadata Service (MDS3) JWT. When set, FIDO attestations are cross-checked against the MDS for AAGUID metadata. |
| `--at <RFC3339>` | Override "now" for chain validity checks. Used by tests against expired-fixture chains. |
| `--fetch-intermediates` (alias `--online`) | Allow AIA fetching of missing intermediates. Off by default; never reaches the network unless this flag is set. |
| `--no-online` | Hard-disable any network access, even if `--fetch-intermediates` is set. |
| `--require-pubkey-matches <SPEC>` | Require the attested key to match a specific pubkey. Accepts an SSH pubkey line (`ssh-ed25519 AAAA...`), an SSH SHA-256 fingerprint (`SHA256:abc...`), or `spki:<b64-DER>`. |
| `--require-touch` | Require the attested key to demand physical presence on use. Family verifiers map this to: FIDO authData UP bit, YubiKey touch policy, OpenPGP touch byte, TPM no-presence-sensor (always fails), Apple SE ACL `userPresence`. |
| `--require-user-verification` | Require PIN / biometric / UV. Maps to: FIDO authData UV bit, YubiKey PIN policy, OpenPGP PIN-required, TPM `userWithAuth`/`authPolicy`, Apple SE biometry/passcode ACL. |
| `--require-capability <NAME>` | Substring-matched against the report's `details.capabilities[]`. Repeatable. Families that don't surface capabilities default to `[]`, so any non-empty requirement fails closed. Today populated for `yubikey-piv` (PIV slot semantics: 9a -> sign+auth, 9c -> sign, 9d -> decrypt, 9e -> auth). |
| `--allow-unknown-recipe` | Accept v2 bundles whose `(family, proof_kind)` is not in the verdict requirements registry, downgraded to an `Unproven` verdict. Default is strict (reject). |

## Building

`kav` is a Nix flake. The canonical build is:

```shell
nix build           # builds the default package
nix build .#checks.x86_64-linux.default
nix run . -- list-roots
```

`cargo build` also works without Nix because the trust roots are committed
as a `roots-snapshot/` fallback that the build script picks up when
the flake's vendored cert inputs are not available:

```shell
cargo build --all-features
cargo test --all-features
cargo run -- list-roots
```

The default feature set enables every family (`yubikey`, `openpgp`, `fido`,
`tpm2`, `apple_se`, `aia`). Disable individual families to shrink the
binary:

```shell
cargo build --no-default-features --features "yubikey,fido"
```

## NixOS module

A NixOS module ships under `nix/modules/`. Quick-start: in your flake:

```nix
{
  inputs.kav.url = "github:youraccount/key-attestation-verifier";
  outputs = { self, nixpkgs, kav, ... }: {
    nixosConfigurations.foo = nixpkgs.lib.nixosSystem {
      modules = [
        kav.nixosModules.default
        ({ ... }: {
          services.kav-ssh-gate = {
            enable = true;
            principals.alice = {
              bundle = ./bundles/alice.kavb;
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
`kav verify` binary and gates `AuthorizedKeysCommand` on its exit code.

## Trust model

`kav` trusts:

* The vendor root CAs bundled into the binary at build time
  (`docs/trust-roots.md` enumerates them with provenance and refresh
  policy). Refreshes are scripted at `scripts/refresh-roots.sh` and
  reproducible via `nix flake update`.
* The FIDO Metadata Service (MDS3) JWT signed by the FIDO Alliance, when
  `--fido-mds` is set. The MDS root is also bundled.
* The host system clock for chain validity. Override with `--at`.

`kav` does not trust:

* Cloud HSMs (AWS KMS, GCP HSM, Azure Key Vault). Their attestation
  surfaces are vendor-specific and out of scope.
* Ledger devices. Ledger does not expose hardware attestation suitable for
  this verifier.
* FIDO-keyed age plugins routed through ECDH-only flows that bypass
  attestation. `kav` will refuse to verify these and report
  `Unimplemented`.
* The producer's identity. `principal_id` in a bundle is a hint, not a
  proof; bind it to a real identity at the consumer side.
* AIA-fetched intermediates beyond the bundled root set. Fetched
  intermediates must still chain to a bundled root.

Scope is SSH and age workflows backed by attestable hardware.
General-purpose X.509 PKI validation (HTTPS, TLS client auth) is out of
scope; use `webpki` / `rustls` for that.

## Documentation pointers

* [`docs/capturing-attestations.md`](docs/capturing-attestations.md) -- per-family
  capture flows (vendor tool commands, common errors).
* [`docs/bundle-format.md`](docs/bundle-format.md) -- formal `.kavb` spec
  (CDDL-ish), op vocabulary, fingerprint definition.
* [`docs/recipe-mitigations.md`](docs/recipe-mitigations.md) -- threat
  model for the op-recipe interpreter and the mitigations applied.
* [`docs/trust-roots.md`](docs/trust-roots.md) -- bundled vendor roots,
  provenance, refresh policy.
* [`docs/apple-se-acl-research.md`](docs/apple-se-acl-research.md) --
  research outcome explaining why Apple SE ACL bit decoding is
  structural-only in v1.
* [`scripts/yk-attest-capture.py`](scripts/yk-attest-capture.py) --
  reference Python implementation of the v1 bundle format for third-party
  producers who don't want to ship the Rust binary.

## License

See `LICENSE`.
