# Trust Roots

This crate verifies hardware-attestation chains. The trust anchors at the
top of those chains are sourced from upstream vendors and assembled into
a single tree that the Rust build (`build.rs`) compiles into the binary
as static byte slices.

## Sources

| Anchor                                | Source URL                                                                              | Where it lands                                  |
|---------------------------------------|------------------------------------------------------------------------------------------|-------------------------------------------------|
| Yubico PIV root                       | https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem                    | `<roots>/piv/yubico-piv-ca-1.pem`               |
| Yubico FIDO U2F bundle                | https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt                                | `<roots>/fido/yubico-fido-u2f-ca-1.pem`         |
| Apple App Attestation root            | https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem             | `<roots>/apple/app-attestation-root.pem`        |
| FIDO Alliance Metadata Service v3 JWT | https://mds3.fidoalliance.org/                                                           | exploded into `<roots>/fido/<aaguid>-<idx>.pem` |
| GlobalSign Root CA - R3 (DER)         | https://secure.globalsign.com/cacert/root-r3.crt                                         | `<roots>/fido/fido-mds-root.pem`                |
| Microsoft TrustedTpm.cab              | https://download.microsoft.com/download/D/6/5/D65270B2-EAFD-43FD-B9BA-F65CA00B153E/TrustedTpm.cab | `<roots>/tpm-ek/roots.pem` (per-vendor RootCA, concatenated) |

The MDS3 JWT is signed by `mds.fidoalliance.org` -> `GlobalSign EV CA G3`
-> `GlobalSign Root CA - R3`. The Nix derivation verifies the entire
chain plus the JWT signature before extracting any per-AAGUID
attestation root certs. If verification fails, the build fails. There is
no unverified-blob fallback.

## Provenance flow

```
flake.nix `inputs`        --(content-addressed via flake.lock)-->
nix derivation `trustRoots` --(SYNA_TRUST_ROOTS_DIR)--> build.rs --> generated Rust statics
                                                                  
       (or, outside Nix)
       trust-anchors/      --(filesystem fallback)----> build.rs --> generated Rust statics
```

## Refreshing

### Nix users

```
nix flake update fido-mds3
nix build .#trustRoots
```

This refetches the MDS3 blob, re-verifies its JWT signature, and
re-extracts the per-AAGUID roots. Hash pins live in `flake.lock`.

### Non-Nix users

`cargo build` falls back to a committed `trust-anchors/` directory.
Refresh it via:

```
scripts/refresh-roots.sh
```

That script invokes `nix build .#trustRoots` once, copies the result,
and chmods it writable. Commit the resulting snapshot in a separate
commit; reviewers can audit the diff against the upstream MDS3 blob.

## Adding a new vendor

1. Add the vendor's root URL as a `flake = false` input in `flake.nix`.
2. Extend the `trustRoots` derivation to copy / convert / verify the
   downloaded artifact into the appropriate subtree under `$out`.
3. Extend `build.rs` `generate()` to emit a new static slice.
4. Add a thin loader in `src/roots/<vendor>.rs` that returns the parsed
   certificates via `super::parse_pem_bundle(...)`.
5. Wire the loader into `RootStore::bundled()` in `src/roots/mod.rs`.
6. Refresh `trust-anchors/` (`scripts/refresh-roots.sh`) and commit.

### FIDO MDS3 software-only filter (two layers)

`syna`'s threat model is "the key lives on hardware". The MDS3 catalogue
includes software-only authenticators (passkey providers whose key sits
in process memory) that we must never anchor against. Two independent
filters enforce this:

1. **Extraction-time drop.** `scripts/extract-mds3.py` discards any
   entry whose normalized `keyProtection` token set fails to intersect
   `{hardware, secure_element, tee}`. Such AAGUIDs never make it into
   `trust-anchors/fido/`.
2. **Verify-time reject.** The verifier (`src/fido.rs`) consults the
   `keyProtection` column of `aaguids.tsv` (surfaced via the build-time
   `FIDO_AAGUID_METADATA` table) and rejects any leaf whose AAGUID
   matches an entry whose token list is non-empty and lacks any of
   `{hardware, secure_element, tee}`. The error is a
   `PolicyViolation` with reason
   `"FIDO authenticator <hex> (<desc>) declares software-only
   keyProtection in MDS3; rejected per syna's hardware-attestation
   policy"`.

Layer 2 catches both (a) a future regression where someone forgets to
re-run the extractor's filter, and (b) an unfiltered MDS3 blob supplied
via `--fido-mds <PATH>`.

Vendors that publish via FIDO MDS3 do **not** need their own input;
the AAGUID-keyed extraction picks them up automatically. Adding a new
vendor slug only requires extending `vendor_slug()` in
`nix/extract-mds3.py` if its description does not match an existing
heuristic, plus `fido_roots_for_vendor(&[...])` calls in the matching
`src/roots/<vendor>.rs`.

## TPM EK roots

Bundled from Microsoft's `TrustedTpm.cab` (the de-facto unified bundle
Windows uses for TPM EK verification). The cab is pinned in `flake.lock`
by `narHash`; the `trustRoots` derivation runs `cabextract`, walks each
`<vendor>/RootCA/` directory, converts DER to PEM, and concatenates the
result into `<roots>/tpm-ek/roots.pem` (~46 roots, ~57KB).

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
| Microsoft vTPM | **no** | Hyper-V/Azure software TPMs. Excluded by default since syna's threat model is hardware attestation; supply via `--roots-dir` if you actually want to trust vTPMs. |

**Intermediates are not bundled.** TPM EK chains run leaf -> per-batch
intermediate -> root. The `.syna` bundle format embeds the intermediate
chain in the bundle itself (the proof creator's responsibility); a verifier
needs only the bundled roots. For ad-hoc verification of a raw EK leaf
without a packed bundle, supply intermediates via `--intermediates-dir` or
use `--fetch-intermediates` to AIA-walk them.

To refresh: re-run `scripts/refresh-roots.sh`. The flake lock will pick up
any cab updates Microsoft has published; the snapshot diff makes vendor
additions/removals reviewable.

## YubiHSM 2

Chains to the **Yubico unified attestation root** ("Yubico Attestation
Root 1"), already bundled via the same path that covers YubiKey 5.7+
batches. No new flake input or `trust-anchors/` subtree is required:
the existing `<roots>/piv/` + Yubico unified root coverage anchors the
YubiHSM 2 chain.

Pattern: when a vendor ships a single attestation root that already
covers an existing supported family, reuse it. The verifier
(`src/yubihsm.rs`) loads the same `RootStore` slice the YubiKey paths
use; the `(family, proof_kind)` registry entry differentiates verdict
text without splitting the trust anchor.

Refresh: same as the Yubico inputs already covered above; no
YubiHSM-specific step.

## SmartCard-HSM (Nitrokey HSM 2 + CardContact)

Bundled SRCA: `trust-anchors/smartcard-hsm/DESRCACC100001.cvc`.

| Property | Value |
|---|---|
| Format | CVC (Card Verifiable Certificate), not X.509 |
| Size | 441 bytes |
| SHA-256 | `453a391015c5fbb60116c838ed613591828bf62ac8a1aca276ce4e60525ec3e3` |
| CAR / CHR | `DESRCACC100001` (self-signed) |
| Effective | 2012-11-09 |
| Expires | 2032-11-08 |

Source: CardContact `scsh-scripts` repository, file
`sc-hsm/lib/smartcardhsm.js`. The SRCA bytes are a JS string literal
inside that file (hex-encoded). Publicly redistributable.

Refresh: **manual extraction** from `scsh-scripts`. There is no flake
input for it because the upstream is a Subversion / Git mirror of a JS
literal, not a stable single-file URL. `scripts/refresh-roots.sh` does
**not** touch this anchor; bump it manually if CardContact ever rotates
(unlikely before 2032).

The CVC verifier itself is pending (see
`src/smartcard_hsm.rs`); the bundled SRCA already validates as a
parseable self-signed CVC, but the chain-validation step is not yet
wired.

## Android Keystore (Google Hardware Attestation)

Bundled root file: `trust-anchors/android-key/google-attestation-roots.pem`.

Six certificates:

| # | Type | Subject | Notes |
|---|---|---|---|
| 1 | RSA 4096 | Google Hardware Attestation Root (2016) | serialNumber `f92009e853b6b045` |
| 2 | RSA 4096 | Google Hardware Attestation Root (2019 rotation) | same serialNumber `f92009e853b6b045` |
| 3 | RSA 4096 | Google Hardware Attestation Root (2021 rotation) | same serialNumber `f92009e853b6b045` |
| 4 | RSA 4096 | Google Hardware Attestation Root (2022 rotation) | same serialNumber `f92009e853b6b045` |
| 5 | EC P-256 | `CN=Key Attestation CA1, O=Google LLC` (2025) | new EC root family |
| 6 | EC P-256 | `CN=Key Attestation CA1, O=Google LLC` (2025, rotation) | same family |

Source:
<https://developer.android.com/privacy-and-security/security-key-attestation>.
The PEMs are embedded in HTML on that page; there is **no stable
single-file URL**. Google rotates the published set without a versioned
endpoint.

Refresh: **manual re-extraction** from the developer.android.com HTML
page. Steps:

1. Save the rendered page (`curl -L
   https://developer.android.com/privacy-and-security/security-key-attestation
   > page.html`).
2. Extract the `<pre>` blocks containing `-----BEGIN
   CERTIFICATE-----` ... `-----END CERTIFICATE-----`.
3. Concatenate, leaf first, into
   `trust-anchors/android-key/google-attestation-roots.pem`.
4. Verify each cert parses (`openssl x509 -in <(awk '...') -noout
   -subject -serial -dates`) and that the new set is a superset of the
   old (Google adds rotations but does not remove anchors mid-stream).
5. Commit with a note linking the source page snapshot.

`scripts/refresh-roots.sh` does **not** touch this anchor; there is no
flake input. A future improvement would be to add a `flake = false`
input pointing at a vendored copy of the page, but the lack of a
stable URL makes this brittle.

## Audit trail

The `trustRoots` derivation writes:

* `<out>/manifest.json` — top-level: source URLs for each fetched input.
* `<out>/fido/manifest.json` — per-cert: AAGUID, vendor slug, sha256,
  description.

These artifacts are reproducible byte-for-byte from the inputs pinned
in `flake.lock`.
