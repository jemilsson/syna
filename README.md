<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.svg">
    <img alt="Syna — System for Yielding Normalized Attestations" src="assets/logo.svg" width="476">
  </picture>
</p>

**Syna** (**S**ystem for **Y**ielding **N**ormalized **A**ttestations) is a
single, vendor-agnostic verifier for hardware-backed key attestations.
It proves that the private key behind an SSH or age identity lives in a
genuine hardware token, was generated on-device, and satisfies a policy
you specify, before you let that identity unlock anything.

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
  hardware vendors only). Offline `ActivateCredential` without an
  interactive verifier challenge or Privacy CA AIK certificate yields a
  structural verdict (`HardwareBoundStructural`).
* **Apple Secure Enclave** (`SecKeyCreateAttestation` output). Verifies
  against bundled Apple App Attestation root; produces a Structural
  verdict (ACL bits are not yet decoded; see
  [`docs/apple-se-acl-research.md`](docs/apple-se-acl-research.md)).
* **YubiHSM 2** per-key attestation cert (`yubihsm-shell -a
  sign-attestation-certificate`). Verifies against the bundled Yubico
  unified attestation root (also covers YubiKey 5.7+ batches); produces a
  Structural verdict ("Yubico-attested hardware", not device-class proof).
* **SmartCard-HSM / Nitrokey HSM 2** CVC attestation chain (CVREQ +
  C.DevAut + C.DICA, anchored to the bundled CardContact `DESRCACC100001`
  SRCA). Verifies via the TR-03110 CVC parser, BrainpoolP256r1 ECDSA
  signature verification, CHAT non-terminal issuer checks, and CED/CXD
  validity window checks; produces a `HardwareBoundStructural` verdict.
* **Android Keystore** (StrongBox / TEE-backed per-key attestation, with
  the KeyDescription extension at OID 1.3.6.1.4.1.11129.2.1.17). Verifies
  against bundled Google Hardware Attestation roots; produces a Strong
  verdict when the leaf carries a hardware-backed KeyDescription,
  Structural otherwise.

Pure Rust, runs offline against bundled vendor trust roots, produces stable
JSON for machine consumers (NixOS modules, CI gates).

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

All subcommands accept the global flags below. They MUST appear **before**
the subcommand name (`syna --json check-key ...`, not `syna check-key ... --json`).
Run `syna <cmd> --help` for the full per-subcommand option list.

| Subcommand | What it does |
|---|---|
| `<PATH>` (no subcommand) | Generic verifier. Auto-detects whether `<PATH>` is a `.syna` bundle (preferred) or a raw per-family blob (legacy), then dispatches accordingly. |
| `check-key <KEY_OR_RECIPIENT>` | Check an SSH public key line or age recipient against `keyPolicy` (classical/hybrid/pure-PQC thresholds and `enforce-after` grace date) without an attestation bundle. |
| `check-recipients (--file <PATH> \| --sops <PATH>)` | Evaluate every SSH/age recipient in a newline-delimited file or `.sops.yaml` config against `keyPolicy`. |
| `enforce --config <POLICY.json> [--dry-run]` | Enforce SSH key attestations, host keys, waivers, and recipient policies from a JSON config; writes `/run/syna/authorized_keys.d/%u` and `*.warnings` unless `--dry-run` is set. |
| `check-github --config <POLICY.json> [--base-url URL] [--write-warnings]` | Fetch each mapped user's GitHub-published keys (`<base-url>/<login>.keys`, default `https://github.com`) and warn about keys untracked in, or unproven by, the config's `userKeys` (compared by algorithm + blob). One line per warning (user, login, kind, key type, SHA256 fingerprint); fetch failures are warning lines, not crashes. `--write-warnings` writes the lines to the config's SSH `warningsFile`. Exits 0 unless the config is unreadable. |
| `yubikey-piv <LEAF>` | Verify a YubiKey PIV slot attestation cert (PEM/DER). Pair with `--intermediate <slot-f9-cert>`. |
| `openpgp <LEAF>` | Verify a YubiKey/Nitrokey OpenPGP card attestation cert. `--require-generated-on-card` defaults true. |
| `fido-sk <ATTESTATION>` | Verify an OpenSSH `sk-attest-v01` envelope or raw WebAuthn attestationObject. |
| `nitrokey-fido <ATTESTATION>` | Same shape as `fido-sk` but against the Nitrokey/SoloKeys root pool. |
| `tpm2 --ek ... --ak-public ... --certify ...` | TPM 2.0 EK -> AK -> user-key chain. |
| `age --recipient <REC> --attestation <PATH>` | Verify an age recipient (`age1yubikey1...`, `age1tpm1...`) by routing to the underlying family and checking `keyPolicy`. |
| `apple-se <ATTESTATION>` | Verify an Apple Secure Enclave attestation. ACL bits are structural-only in v1; see `docs/apple-se-acl-research.md`. |
| `bundle pack u2f ...` | Pack a U2F (CTAP1) raw register-response into a `.syna`. No top-level `u2f` verify subcommand; verify via `syna <bundle.syna>`. Structural verdict (no authData liveness). |
| `bundle pack yubihsm ...` | Pack a YubiHSM 2 attestation cert + intermediates. Verifies against the bundled Yubico unified attestation root. Structural verdict. |
| `bundle pack smartcard-hsm ...` | Pack a SmartCard-HSM CVC chain (CVREQ + DevAut + DICA). Verifies against the bundled CardContact `DESRCACC100001` SRCA (`HardwareBoundStructural`). |
| `bundle pack android-key ...` | Pack an Android Keystore per-key attestation chain. Verifies against bundled Google Hardware Attestation roots. Strong verdict when KeyDescription is hardware-backed; Structural otherwise. |
| `fetch-intermediates --from <CERT>` | Walk AIA URLs from a leaf cert and fetch any missing intermediates. SSRF-guarded; HTTP and HTTPS both accepted (chain integrity is signed). |
| `list-roots` | Print the SHA-256 + subject of every bundled vendor root. |
| `export <FAMILY> ...` | Drive native vendor tooling (`ykman`, `gpg`, `ssh-keygen`, `tpm2-tools`, `security` on macOS, `fafnir` over its `tpm-ops.sock`) and stage the resulting raw artifacts into `--out`. For TPM2 / fafnir, also AIA-walks the EK chain and stages intermediates. Pair with `bundle pack`. |
| `bundle pack <FAMILY> ...` | Pack vendor-tool outputs into a single self-contained `.syna` CBOR evidence bundle. |
| `bundle inspect <PATH>` | Pretty-print a `.syna` bundle's outer fields and evidence summary. |
| `bundle fingerprint <PATH>` | Print the canonical SHA-256 fingerprint as hex. |
| `bundle to-json <PATH>` | Convert a CBOR `.syna` to a JSON debug form (round-trips byte-for-byte at the CBOR level; preserves fingerprint). |
| `bundle from-json <PATH> --out <FILE>` | Inverse of `to-json`. |

`syna <bundle.syna>` is the canonical verify call; no separate
`verify` subcommand is needed.

## Global flags

These work for every subcommand and MUST appear **before** the subcommand
name (`syna --json check-key ...`).

| Flag | Purpose |
|---|---|
| `--json` | Emit a structured JSON report on stdout instead of human-readable text. Errors also become JSON. Alias for `--format json`. Use this for scripting. |
| `--format <FMT>` | Output format: `text` (default), `json`, `mermaid`, `markdown` (alias `md`), `svg`, `diagram` / `unicode` (box-drawing terminal chart), or `ascii`. Supported on single-bundle verification, `syna age`, and `syna enforce`. |
| `--roots-dir <DIR>` | Add additional trust roots (PEM files, recursively). The bundled roots are still trusted; `--roots-dir` is additive, never replacing. |
| `--intermediates-dir <DIR>` | Add additional intermediate CAs (PEM). Useful for vendor batch CAs that aren't in a bundle and aren't reachable via AIA. |
| `--fido-mds <PATH>` | FIDO Metadata Service (MDS3) JWT. When set, FIDO attestations are cross-checked against the MDS for AAGUID metadata. |
| `--at <RFC3339>` | Override "now" for chain/CVC validity and `--key-policy-enforce-after` date checks. |
| `--fetch-intermediates` (alias `--online`) | Allow AIA fetching of missing intermediates at *verify* time. Off by default; never reaches the network unless this flag is set. (`syna export` AIA-walks unconditionally at capture time.) |
| `--no-online` | Hard-disable any network access, even if `--fetch-intermediates` is set. |
| `--require-pubkey-matches <SPEC>` | Require the attested key to match a specific pubkey. Accepts an SSH pubkey line, an SSH SHA-256 fingerprint (`SHA256:abc...`), or `spki:<b64-DER>`. |
| `--require-touch` (alias `--require-user-presence`) | Require the attested key to demand physical presence on use. Mapped per-family: FIDO authData UP bit, YubiKey touch policy, OpenPGP touch byte, TPM no-presence-sensor (always fails), Apple SE ACL `userPresence`. |
| `--require-user-verification` | Require PIN / biometric / UV. Mapped per-family: FIDO authData UV bit, YubiKey PIN policy, OpenPGP PIN-required, TPM `authPolicy`, Apple SE biometry/passcode ACL. |
| `--min-firmware <X.Y.Z>` | Require hardware firmware version `>= X.Y.Z` (where surfaced, e.g. YubiKey PIV / OpenPGP). |
| `--profile <NAME>` | Apply a named compliance profile (`default`, `pq-hybrid-only`, `cnsa-2.0`, `fips-140-3`, `bsi-tr-02102`). Explicit flags override individual profile fields. |
| `--require-fips` | Require cryptographically attested FIPS 140 hardware certification. Fails closed on families that cannot prove FIPS 140 certification (currently only YubiKey PIV with Yubico FIPS OID `1.3.6.1.4.1.41482.3.10` satisfies this). |
| `--require-generated-on-card <BOOL>` | Require on-device key generation (default `true`). |
| `--allow-imported` | Permit keys imported onto the hardware token rather than generated on-device. |
| `--allowed-aaguid <HEX>` | Permit an additional FIDO AAGUID (32 hex chars; repeatable). |
| `--require-capability <NAME>` | Substring-matched against `details.capabilities[]`. Repeatable. Families that don't surface capabilities default to `[]`, so any non-empty requirement fails closed. Populated for `yubikey-piv` (9a -> sign+auth, 9c -> sign, 9d -> decrypt, 9e -> auth). |
| `--classical-allow <BOOL>` | Allow purely classical keys (default: profile value, `true` in `default`). |
| `--classical-min-rsa-bits <N>` | Minimum RSA modulus size in bits for classical keys (default: profile value, `4096` in `default`). |
| `--classical-min-ecc-bits <N>` | Minimum ECC curve size in bits (`256` = P-256/Ed25519/X25519, `384` = P-384, `521` = P-521) for classical keys (default: profile value, `384` in `default`, 192-bit classical security strength per NIST SP 800-57). |
| `--hybrid-allow <BOOL>` | Allow PQ/classical hybrid keys (default: profile value, `true` in `default`). |
| `--hybrid-min-rsa-bits <N>` | Minimum RSA modulus size in bits for hybrid keys (default: profile value, `4096` in `default`). |
| `--hybrid-min-ecc-bits <N>` | Minimum ECC curve size in bits (`256` = P-256/Ed25519/X25519, `384` = P-384, `521` = P-521) for hybrid keys (default: profile value, `256` in `default`, 128-bit classical security strength per NIST SP 800-57). |
| `--pure-pqc-allow <BOOL>` | Allow pure post-quantum keys without a classical fallback (default: profile value, `false` in `default`). |
| `--min-pqc-category <N>` | Minimum NIST post-quantum security category (`1`, `2`, `3`, or `5`) for hybrid and pure-PQ keys (overrides profile default). |
| `--allowed-curve <CURVE>` | Restrict classical and hybrid ECC keys to an explicit case-insensitive curve allowlist (repeatable; overrides profile default). |
| `--key-policy-enforce-after <YYYY-MM-DD>` | Optional UTC grace-period cutoff date. Violations on or before this date warn; violations after this date fail. When unset, violations fail immediately. |
| `--allow-unknown-recipe` | Accept bundles whose `(family, proof_kind)` is not in the verdict requirements registry, downgraded to an `Unproven` verdict. Default is strict (reject). |

## Policy profiles & `keyPolicy`

Syna enforces an algorithm-strength and post-quantum transition policy
(`keyPolicy`) on attested keys, `syna check-key`, `syna check-recipients`,
`syna enforce`, and NixOS module entries. Select a named profile via
`--profile <NAME>` on the CLI, `policy.profile = "<NAME>";` in NixOS
(`services.syna.ssh` / `services.syna.agenix`), or `"profile": "<NAME>"`
inside `policy.json`, and override individual fields (such as
`enforceAfter` or `minRsaBits`) as needed:

| Profile | `require_fips` | Classical (RSA / ECC) | Hybrid (RSA / ECC) | `pure_pqc` | `min_pqc_category` | `curve_allowlist` |
|---|---|---|---|---|---|---|
| `default` | `false` | allow, `>= 4096` / `>= 384` | allow, `>= 4096` / `>= 256` | disallow | none | none |
| `pq-hybrid-only` | `false` | disallow | allow, `>= 4096` / `>= 256` | disallow | none | none |
| `cnsa-2.0` | `false` | allow, `>= 4096` / `>= 384` | allow, `>= 4096` / `>= 384` | allow | `5` (ML-DSA-87 / ML-KEM-1024) | `P-384`, `P-521` |
| `fips-140-3` | `true` | allow, `>= 3072` / `>= 256` | allow, `>= 3072` / `>= 256` | disallow | none | `P-256`, `P-384`, `P-521`, `Ed25519`, `Ed448` |
| `bsi-tr-02102` | `false` | allow, `>= 3072` / `>= 256` | allow, `>= 3072` / `>= 256` | disallow | `3` (ML-DSA-65/87, ML-KEM-768/1024) | `P-256`, `P-384`, `P-521`, `brainpoolP256r1`, `brainpoolP384r1` |

All profiles default to `require_generated_on_card = true`, `allow_imported = false`,
and `enforce_after = null` (fail immediately; set `enforce_after` to a `YYYY-MM-DD`
UTC cutoff to warn through that date and fail afterwards).

> **Scope note:** `syna` checks key algorithms and hardware attestation evidence
> only—it does not configure or audit OS FIPS mode, kernel crypto modules, or
> TLS/SSH transport ciphers. `--require-fips` (enabled by `fips-140-3`) fails
> closed on every attestation family that cannot cryptographically prove FIPS 140
> certification (currently only YubiKey PIV attestations carrying Yubico FIPS OID
> `1.3.6.1.4.1.41482.3.10` satisfy it).

## Building

Syna ships as a Nix flake. The canonical build and check commands are:

```shell
nix build              # builds the default package
nix flake check        # runs clippy, rustfmt, unit/integration tests, and NixOS VM tests
nix run . -- list-roots
```

`cargo build` and `cargo test` also work without Nix using default features.
The trust roots are committed under `trust-anchors/` so `build.rs` embeds them
when `SYNA_TRUST_ROOTS_DIR` is not set:

```shell
cargo build
cargo test
cargo run -- list-roots
```

The default feature set enables every family plus SVG/terminal diagram rendering (`yubikey`, `fido`, `tpm2`,
`openpgp`, `aia`, `apple_se`, `android_key`, `diagrams`). Disable `diagrams` (or individual families) to
shrink the binary (`--format mermaid` and `--format markdown` still work without `diagrams`):

```shell
cargo build --no-default-features --features "yubikey,fido"
```

> **Warning:** Never enable the `test-stubs` Cargo feature (or pass
> `--all-features`, which enables `test-stubs`) in production builds.
> `test-stubs` exists solely for NixOS VM integration tests and bypasses all
> cryptographic verification when `--test-mode` is passed with
> `SYNA_TEST_FORCE_OK=1`.

## NixOS modules

Flake outputs provide `syna.nixosModules.default` (which imports both
`syna.nixosModules.ssh` and `syna.nixosModules.agenix`) for configuring
`services.syna.ssh` and `services.syna.agenix`:

```nix
{
  inputs.syna.url = "github:jemilsson/syna";
  outputs = { self, nixpkgs, syna, ... }: {
    nixosConfigurations.foo = nixpkgs.lib.nixosSystem {
      modules = [
        syna.nixosModules.default
        ({ ... }: {
          # services.syna.package defaults to syna's flake package; override if needed.

          services.syna.ssh = {
            enable = true;
            level = "fail"; # "off" | "warn" | "fail"
            # "filter-keys" (default) strips non-compliant keys from /run/syna/authorized_keys.d/%u;
            # "fail-unit" blocks sshd.service on failure.
            enforcementMode = "filter-keys";
            warnOnLogin = true; # print the logging-in user's /run/syna/ssh*.warnings on interactive SSH login

            userKeys.alice = [
              {
                key = "ssh-mldsa44-ed25519 AAAA... alice-yubi";
                attestation = ./bundles/alice.syna;
              }
              {
                # Per-key relaxation below services.syna.ssh.policy requires a non-empty comment.
                key = "ecdsa-sha2-nistp384 AAAA... alice-fafnir";
                attestation = ./bundles/alice-tpm.syna;
                requireUserVerification = false;
                requireTouch = false;
                comment = "user verification is done through fafnir, but cannot be attested";
              }
              {
                key = "ssh-ed25519 AAAA... recovery";
                waiver = {
                  justification = "offline recovery key";
                  expires = "2026-12-31";
                };
              }
            ];

            # Opt-in SSH host key policy & attestation verification.
            # hostKeys.policy is independent of ssh.policy (requireTouch/UV default false
            # for TPM/HSM host keys, while keyPolicy inherits ssh.policy.keyPolicy).
            hostKeys = {
              enable = true;
              checkKeyPolicy = true;
              requireAttestation = true; # require every services.openssh.hostKeys path in entries
              entries = [
                {
                  path = "/etc/ssh/ssh_host_mldsa44_ed25519_key";
                  attestation = ./bundles/host-tpm.syna;
                }
              ];
            };

            # Opt-in: warn about keys each user publishes on GitHub
            # (https://github.com/<login>.keys) that userKeys does not
            # track, or tracks only via waiver. Daily timer; warnOnLogin
            # shows the results from /run/syna/ssh.github.warnings.
            githubUsers.alice = "alice-gh";
            githubCheck.enable = true;

            policy = {
              requireTouch = true;
              requireUserVerification = true; # defaults to true for SSH user keys
              keyPolicy = {
                classical = { allow = true; minRsaBits = 4096; minEccBits = 384; };
                hybrid = { allow = true; minRsaBits = 4096; minEccBits = 256; };
                purePqc = { allow = false; };
                enforceAfter = null; # or "YYYY-MM-DD" grace period
              };
            };
          };

          services.syna.agenix = {
            enable = true;
            level = "fail";
            secretsFile = ./secrets.nix;
            userRecipients = [
              {
                recipient = "age1pq1...";
                attestation = ./bundles/alice-age.syna;
              }
            ];
            hostRecipients = [
              {
                name = "foo";
                recipient = "age1tpm1...";
                attestation = ./bundles/foo-tpm.syna;
              }
            ];
            policy.keyPolicy = {
              classical = { allow = true; minRsaBits = 4096; minEccBits = 384; };
              hybrid = { allow = true; minRsaBits = 4096; minEccBits = 256; };
              purePqc = { allow = false; };
              enforceAfter = null;
            };
          };
        })
      ];
    };
  };
}
```

Both modules verify attested entries and run `syna check-key` on waived keys
at build time (`system.checks`) and at runtime via `syna-ssh-verify.service` /
`syna-agenix-verify.service` plus daily systemd timers (enforcing waiver
`expires` dates at runtime). `requireUserVerification` defaults to `true` for
SSH user keys (both in `services.syna.ssh.policy` and in `syna enforce`'s
`ssh.policy`), while `hostKeys.policy`, `services.syna.agenix` / `recipients`,
and the raw `syna` CLI default to `false`. Individual `userKeys` entries may
override `requireUserVerification` or `requireTouch`; relaxing either flag from
`true` to `false` requires a non-empty `comment` and emits an audit `NOTE:`.
`services.syna.ssh` locks `authorizedKeysFiles`
to `/run/syna/authorized_keys.d/%u` (`filter-keys`) or
`/etc/ssh/authorized_keys.d/%u` (`fail-unit`) and rejects dynamic key
sources when `forbidDynamicKeys = true` (default). `services.syna.agenix`
cross-checks `secretsFile` so every recipient in `secrets.nix` maps 1:1 to
`userRecipients` or `hostRecipients`.

## Non-NixOS & CI usage

Deployments on Debian, Ubuntu, RHEL, Fedora, Arch, macOS, and CI pipelines use
`syna enforce` and `syna check-recipients` with the templates in
[`contrib/`](contrib/README.md):

```shell
# Enforce SSH authorized_keys filtering, host keys, waivers, and recipients:
syna enforce --config /etc/syna/policy.json

# Validate policy and bundles in CI without modifying /run/syna:
syna enforce --config /etc/syna/policy.json --dry-run

# Check recipients in a SOPS config or plain recipient list against keyPolicy:
syna check-recipients --sops .sops.yaml
```

See [`contrib/README.md`](contrib/README.md) for systemd units, the OpenSSH
drop-in, login warning hooks, and macOS/BSD setup.

## Diagrams & CI Markdown reports

Syna generates Mermaid flowcharts, GitHub-ready Markdown reports, pure-Rust SVGs, and terminal box-drawing charts for single-bundle verification (`syna <bundle.syna>`), `syna age`, and `syna enforce`:

```shell
# Pretty Unicode box-drawing diagram in the terminal:
syna --format diagram alice.syna --require-pubkey-matches "$(cat ~/.ssh/id_hybrid.pub)"

# Standalone SVG (pure Rust, no headless browser / Node.js):
syna --format svg enforce --config /etc/syna/policy.json --dry-run > policy.svg

# Ready-to-paste GitHub Markdown (PR comments / $GITHUB_STEP_SUMMARY):
syna --format markdown enforce --config /etc/syna/policy.json --dry-run >> "$GITHUB_STEP_SUMMARY"

# Raw Mermaid source or plain ASCII:
syna --format mermaid alice.syna
syna --format ascii alice.syna
```

When verification or enforcement fails, `--format mermaid`, `--format markdown` (`md`), `--format svg`, `--format diagram` (`unicode`), and `--format ascii` still write the failure diagram/report (including exact failure reasons, warnings, and policy override notes) to `stdout` while exiting non-zero.

For hybrid PQ/classical keys (`ssh-mldsa*-*`, `age1tagpq1...`, `age1pq1...`) where hardware only attests the classical component (`attestation_scope = "classical_component_of_hybrid"`), the diagram splits the key into two explicit branches: a solid `hardware-attested` edge from the hardware leaf to the classical component (`ATTESTED`), and a separate dashed edge from `Software / Composite Layer` to the post-quantum component (`NOT hardware-attested`).

## Trust model

Syna trusts:

* The vendor root CAs bundled into the binary at build time, isolated in
  typed per-family `RootPool`s (`src/roots/mod.rs`, zero DN-substring
  matching) and matched by byte-for-byte DER identity (`chain::is_trusted_root`).
  Coverage: Yubico (PIV, FIDO U2F, FIDO2, OpenPGP, YubiHSM 2 / unified
  attestation), Nitrokey/SoloKeys, Apple App Attestation, Token2, Google
  Titan, Feitian; TPM EK roots from AMD, Atmel, Infineon, Intel, Nationz,
  Nuvoton, Qualcomm, STMicroelectronics (sourced from Microsoft's
  `TrustedTpm.cab`, Microsoft's own vTPM root intentionally excluded);
  Google Hardware Attestation roots for Android Keystore (RSA rotations
  2016/2019/2021/2022 + EC `Key Attestation CA1` 2025); CardContact
  `DESRCACC100001` SRCA for SmartCard-HSM / Nitrokey HSM 2. See
  [`docs/trust-roots.md`](docs/trust-roots.md)
  for full provenance and refresh policy. `scripts/refresh-roots.sh`
  refreshes `trust-anchors/`.
* The FIDO MDS3 denylist (`trust-anchors/fido/denylist.tsv`), enforced both at
  extraction time and at runtime (`roots::is_fido_aaguid_denied`).
* The FIDO Metadata Service (MDS3) JWT signed by the FIDO Alliance, when
  `--fido-mds` is set. The MDS root is also bundled.
* The host system clock for chain validity and `enforceAfter` checks.
  Override with `--at`.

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

A `.syna` bundle is a self-contained CBOR (RFC 8949 canonical) evidence
envelope shaped after RFC 9787 CMW:

* `schema_version`, `format`, `family` (plus optional `principal_id`, `created_at`).
* The full evidence the verifier needs (leaf + intermediates + per-family
  proof material).

Typed per-family Rust verifiers validate `.syna` bundles directly using RFC
5280 X.509 chain validation (or TR-03110 CVC validation for SmartCard-HSM)
against typed per-family trust-root pools (`RootPool`), followed by unified
policy and `keyPolicy` checks. Untrusted `operations[]` inside a bundle are
NOT executed for trust decisions.

Verifying a `.syna` requires only the bundle itself plus Syna's built-in
trust roots. No out-of-band intermediates files at verify time, assuming
`syna export` (or your capture tool) embedded the chain.

Spec: [`docs/bundle-format.md`](docs/bundle-format.md). Verification
guarantees and mitigation harness:
[`docs/recipe-mitigations.md`](docs/recipe-mitigations.md).

## Verdict shapes

Each family lands in one of:

* `HardwareBoundStrong`: chain to vendor root + cryptographic round-trip
  binding the attested key to the hardware (YubiKey PIV slot OID, OpenPGP
  key reference, FIDO2 AAGUID + authData, Android Keystore hardware-backed
  KeyDescription).
* `HardwareBoundStructural`: chain to vendor root + signature linkage,
  without a per-key liveness or interactive challenge round-trip. Covers U2F
  (no authData), Apple SE in the default profile, YubiHSM 2, SmartCard-HSM,
  and TPM2 offline `ActivateCredential` without an interactive verifier
  challenge or Privacy CA AIK certificate.
* `Unproven`: bundle parses but its `(family, proof_kind)` is not in the
  verdict registry. Only accepted with `--allow-unknown-recipe`.

## Terminology & standards mapping

| Syna term | Standard / RFC | Standard term and meaning |
|---|---|---|
| `.syna` bundle / attestation | IETF RATS (RFC 9334) | Evidence (claims produced by an Attester and evaluated by a Verifier). |
| `syna` verifier / JSON report | IETF RATS (RFC 9334) | Verifier / Attestation Result (`HardwareBoundStrong`, `HardwareBoundStructural`, `Unproven`). |
| `services.syna.ssh` / `syna enforce` | IETF RATS (RFC 9334) | Relying Party policy enforcement consuming the Attestation Result. |
| `classical` | IETF PQUIP | Traditional algorithm (single non-post-quantum algorithm such as Ed25519, P-384, RSA-4096). |
| `hybrid` | IETF PQUIP | PQ/T hybrid (Post-Quantum / Traditional composite combining a PQ algorithm with a classical one). |
| `purePqc` | IETF PQUIP | PQ-only algorithm (post-quantum primitive with no classical fallback). |
| `--require-touch` (`--require-user-presence`) | WebAuthn / CTAP2 | User Presence (`UP`) flag (`authData` bit `0x01`) or family-equivalent touch policy. |
| `--require-user-verification` | WebAuthn / CTAP2 | User Verification (`UV`) flag (`authData` bit `0x04`, PIN/biometric) or family-equivalent PIN policy. |
| `minEccBits` / `--*-min-ecc-bits` | NIST SP 800-57 | ECC curve field size in bits (`256` = 128-bit classical security strength; `384` = 192-bit; `521` = ~256-bit), not security strength. |

## Documentation pointers

* [`docs/capturing-attestations.md`](docs/capturing-attestations.md):
  per-family capture flows (vendor tool commands, common errors).
* [`docs/bundle-format.md`](docs/bundle-format.md): formal `.syna` spec
  (CDDL-ish), per-family payload schemas, fingerprint definition.
* [`docs/recipe-mitigations.md`](docs/recipe-mitigations.md): threat
  model and verification mitigation harness.
* [`docs/trust-roots.md`](docs/trust-roots.md): bundled vendor roots,
  `RootPool` isolation, FIDO denylist enforcement, refresh policy.
* [`docs/apple-se-acl-research.md`](docs/apple-se-acl-research.md):
  research outcome explaining why Apple SE ACL bit decoding is
  structural-only in v1.
* [`scripts/yk-attest-capture.py`](scripts/yk-attest-capture.py):
  minimal Python reference producer for YubiKey PIV `.syna` bundles.

## License

Licensed under the **Mozilla Public License 2.0 (MPL-2.0)**. See
[`LICENSE`](LICENSE).
