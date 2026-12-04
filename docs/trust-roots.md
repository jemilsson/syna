# Trust Roots

This crate verifies hardware-attestation chains offline. Trust anchors are
sourced from upstream vendors into `trust-anchors/`, validated by the Nix
`trustRoots` derivation, and embedded into the binary at build time by
`build.rs` as static byte slices.

## Sources

| Anchor                                | Source URL                                                                                       | Where it lands                                                |
|---------------------------------------|--------------------------------------------------------------------------------------------------|---------------------------------------------------------------|
| Yubico PIV root                       | https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem                            | `<roots>/piv/yubico-piv-ca-1.pem`                             |
| Yubico FIDO U2F bundle                | https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt                                        | `<roots>/fido/yubico-fido-u2f-ca-1.pem`                       |
| Apple App Attestation root            | https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem                     | `<roots>/apple/app-attestation-root.pem`                      |
| FIDO Alliance Metadata Service v3 JWT | https://mds3.fidoalliance.org/                                                                   | exploded into `<roots>/fido/<desc-slug>.pem` + `aaguids.tsv`  |
| GlobalSign Root CA - R3 (DER)         | https://secure.globalsign.com/cacert/root-r3.crt                                                 | `<roots>/fido/fido-mds-root.pem`                              |
| Microsoft TrustedTpm.cab              | https://download.microsoft.com/download/D/6/5/D65270B2-EAFD-43FD-B9BA-F65CA00B153E/TrustedTpm.cab | `<roots>/tpm-ek/roots.pem` (per-vendor RootCA, concatenated) |
| CardContact SmartCard-HSM SRCA        | CardContact `scsh-scripts` (`sc-hsm/lib/smartcardhsm.js`)                                        | `<roots>/smartcard-hsm/DESRCACC100001.cvc`                    |
| Google Android Hardware Attestation   | https://developer.android.com/privacy-and-security/security-key-attestation                      | `<roots>/android-key/google-attestation-roots.pem`            |

When `scripts/refresh-roots.sh` fetches the MDS3 JWT, `scripts/extract-mds3.py`
verifies the entire certificate chain (`mds.fidoalliance.org` ->
`GlobalSign EV CA G3` -> `GlobalSign Root CA - R3`) and the JWT signature
before extracting any per-AAGUID attestation root certificates. If
verification fails, extraction fails with no unverified fallback.

## Provenance flow

```text
upstream URLs --(scripts/refresh-roots.sh)--> trust-anchors/ (committed snapshot)
                                                    |
  Nix build:  flake.nix `trustRoots` (validates PEMs + count tripwires)
                --(SYNA_TRUST_ROOTS_DIR)--> build.rs --> generated Rust statics
  Cargo build: trust-anchors/ (fallback) --> build.rs --> generated Rust statics
```

`flake.nix` builds hermetically against the committed `trust-anchors/`
snapshot instead of fetching mutable upstream URLs inside `flake.lock`.

## Typed `RootPool` isolation and root identity

`src/roots/mod.rs` isolates bundled trust anchors into typed per-family
`RootPool`s:

* `RootPool::YubicoPiv`
* `RootPool::YubicoOpenPgp`
* `RootPool::YubicoAttestation`
* `RootPool::YubicoFidoU2f`
* `RootPool::YubicoFido2`
* `RootPool::NitrokeyFido`
* `RootPool::Token2Fido`
* `RootPool::GoogleTitanFido`
* `RootPool::FeitianFido`
* `RootPool::FidoMds3All`
* `RootPool::TpmEk`
* `RootPool::AppleSe`
* `RootPool::AndroidKey`

Verifiers restrict trust to a single family via `RootStore::scoped(RootPool::...)`
or `RootStore::named_set(...)`. Lookups use explicit typed pools with **zero
DN-substring matching**, guaranteeing no cross-family root contamination (for
example, a Google Titan FIDO root can never anchor an Android Keystore chain).
Operator-supplied `--roots-dir` roots (`custom_roots`) remain additive when
explicitly configured.

Chain anchoring in `src/chain.rs` (`is_trusted_root`) requires byte-for-byte
DER certificate equality against a root in the scoped `RootStore`, never
subject-DN equality, preventing trust-anchor substitution attacks.

## Refreshing

```shell
scripts/refresh-roots.sh
nix build .#trustRoots
```

`scripts/refresh-roots.sh` re-fetches upstream bundles, re-verifies the
MDS3 JWT signature and chain, re-applies filters and `denylist.tsv`, and
writes the updated `trust-anchors/` snapshot for reviewable git diffs.

## Adding a new vendor

1. Extend `scripts/refresh-roots.sh` (or document manual extraction) and
   populate `trust-anchors/<vendor>/`.
2. Update `build.rs` `generate()` to emit the new static slice.
3. Add a typed `RootPool` variant and loader under `src/roots/<vendor>.rs`,
   and wire it into `RootStore::bundled()` and `RootStore::pool_for_name()`
   in `src/roots/mod.rs`.
4. Run `nix build .#trustRoots` and `nix flake check`, and commit the
   `trust-anchors/` diff separately for review.

## FIDO MDS3 software-only filter and `denylist.tsv`

`syna`'s threat model requires keys to live in dedicated hardware. Two
mechanisms enforce this for FIDO authenticators:

1. **Extraction-time filtering (`scripts/extract-mds3.py`).**
   * Drops any MDS3 entry whose normalized `keyProtection` token set fails
     to intersect `{hardware, secure_element, tee}`.
   * Drops any AAGUID listed in `trust-anchors/fido/denylist.tsv` (curated
     entries for software passkey providers, mobile-app wrappers, or
     conformance fixtures that declare `keyProtection=hardware` in MDS3).
2. **Build-time embedding and runtime enforcement (`build.rs`,
   `src/roots/mod.rs`, `src/fido.rs`).**
   * `build.rs` compiles `fido/aaguids.tsv` into `FIDO_AAGUID_METADATA` and
     `fido/denylist.tsv` into `FIDO_DENYLIST` (failing the build on malformed
     rows).
   * At runtime, `roots::is_fido_aaguid_denied` checks AAGUIDs against
     `FIDO_DENYLIST`, and `src/fido.rs` (`check_aaguid_keyprotection`) rejects
     any AAGUID whose MDS3 `keyProtection` metadata lacks hardware backing.
     This catches both bundled roots and external MDS3 blobs passed via
     `--fido-mds <PATH>`.

Vendors publishing hardware-backed entries via FIDO MDS3 are picked up
automatically. Adding a vendor pool requires matching the vendor slug in
`fido_roots_for_vendor(&[...])` and adding a `RootPool` variant in
`src/roots/mod.rs`.

## TPM EK roots

Bundled from Microsoft's `TrustedTpm.cab` into `<roots>/tpm-ek/roots.pem`
(~46 roots, ~57 KB).

| Vendor | Bundled? | Notes |
|---|---|---|
| AMD | yes | fTPM and Pluton roots. |
| Atmel (Microchip) | yes | Older TPM 1.2 / 2.0 chips. |
| Infineon | yes | OptigaTPM roots. |
| Intel | yes | PTT / fTPM roots. |
| Nationz | yes | Chinese TPM vendor. |
| Nuvoton | yes | Common in laptops/desktops. |
| Qualcomm | yes | QSEE-backed mobile TPMs. |
| STMicroelectronics | yes | Discrete TPMs (ST33 series). Chains via GlobalSign TPM Root. |
| Microsoft vTPM | **no** | Hyper-V/Azure software TPMs. Excluded by default since syna's threat model is hardware attestation; supply via `--roots-dir` if needed. |

**Intermediates are not bundled.** TPM EK chains run leaf -> per-batch
intermediate -> root. `.syna` bundles embed the intermediate chain at export
time (`syna export tpm2` / `syna export fafnir`); ad-hoc raw EK verification
accepts `--intermediates-dir` or `--fetch-intermediates`.

## YubiHSM 2

Chains to the **Yubico unified attestation root** ("Yubico Attestation
Root 1") in `RootPool::YubicoAttestation`, shared with newer YubiKey 5.7+
batches. `src/yubihsm.rs` scopes verification to `RootPool::YubicoAttestation`.

## SmartCard-HSM (Nitrokey HSM 2 + CardContact)

Bundled SRCA: `trust-anchors/smartcard-hsm/DESRCACC100001.cvc`.

| Property | Value |
|---|---|
| Format | CVC (Card Verifiable Certificate, TR-03110), not X.509 |
| Size | 441 bytes |
| SHA-256 | `453a391015c5fbb60116c838ed613591828bf62ac8a1aca276ce4e60525ec3e3` |
| CAR / CHR | `DESRCACC100001` (self-signed) |
| Effective | 2012-11-09 |
| Expires | 2032-11-08 |

Source: CardContact `scsh-scripts` repository (`sc-hsm/lib/smartcardhsm.js`).
Refreshed manually if CardContact rotates the SRCA.

`src/smartcard_hsm.rs` implements full verification for this chain: BER-TLV
CVC parsing (rejecting indefinite-length encodings), BrainpoolP256r1 ECDSA
signature verification over raw body TLVs (`0x7F4E`), domain-parameter
inheritance checks, CHAT non-terminal issuer role checks (`0x7F4C`/`0x53`),
CED/CXD BCD validity checks against `--at` or system UTC date, and
byte-for-byte anchoring to the bundled `DESRCACC100001` SRCA.

## Android Keystore (Google Hardware Attestation)

Bundled root file: `trust-anchors/android-key/google-attestation-roots.pem`
(isolated in `RootPool::AndroidKey`).

Six certificates:

| # | Type | Subject | Notes |
|---|---|---|---|
| 1 | RSA 4096 | Google Hardware Attestation Root (2016) | serialNumber `f92009e853b6b045` |
| 2 | RSA 4096 | Google Hardware Attestation Root (2019 rotation) | same serialNumber `f92009e853b6b045` |
| 3 | RSA 4096 | Google Hardware Attestation Root (2021 rotation) | same serialNumber `f92009e853b6b045` |
| 4 | RSA 4096 | Google Hardware Attestation Root (2022 rotation) | same serialNumber `f92009e853b6b045` |
| 5 | EC P-256 | `CN=Key Attestation CA1, O=Google LLC` (2025) | new EC root family |
| 6 | EC P-256 | `CN=Key Attestation CA1, O=Google LLC` (2025, rotation) | same family |

Source: <https://developer.android.com/privacy-and-security/security-key-attestation>.
Refreshed manually from the published PEM blocks when Google adds rotations.

## Audit trail

`trustRoots` includes `<out>/fido/manifest.json` (per-cert AAGUID, vendor
slug, sha256, description) and `trust-anchors/manifest.json`.
