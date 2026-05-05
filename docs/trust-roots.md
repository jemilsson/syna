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
       roots-snapshot/      --(filesystem fallback)----> build.rs --> generated Rust statics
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

`cargo build` falls back to a committed `roots-snapshot/` directory.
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
6. Refresh `roots-snapshot/` (`scripts/refresh-roots.sh`) and commit.

Vendors that publish via FIDO MDS3 do **not** need their own input;
the AAGUID-keyed extraction picks them up automatically. Adding a new
vendor slug only requires extending `vendor_slug()` in
`nix/extract-mds3.py` if its description does not match an existing
heuristic, plus `fido_roots_for_vendor(&[...])` calls in the matching
`src/roots/<vendor>.rs`.

## TPM EK roots

TPM endorsement-key roots are intentionally **not** bundled. Each TPM
vendor (Infineon, AMD, Intel, STM, Nuvoton) publishes per-batch
manufacturer CAs without a single unified root, and the canonical AMD
and Intel root URLs return 4xx as of the branch date:

* AMD: https://ftpm.amd.com/pki/aia/AMD_RSA_RootCA.crt -> 400
* Intel: https://pki.intel.com/EkRootPubKey/EkRootPubKey.cer -> 404
* Infineon: dozens of per-product `OptigaRsaMfrCAxxx` CAs at https://pki.infineon.com/, no single root
* STM/Nuvoton: vendor portal, no public root URL

Until a reliable trust anchor surfaces, TPM EK chains MUST be supplied
via `--roots-dir` at the verifier CLI. `RootStore::add_dir` handles that
path.

## Audit trail

The `trustRoots` derivation writes:

* `<out>/manifest.json` — top-level: source URLs for each fetched input.
* `<out>/fido/manifest.json` — per-cert: AAGUID, vendor slug, sha256,
  description.

These artifacts are reproducible byte-for-byte from the inputs pinned
in `flake.lock`.
