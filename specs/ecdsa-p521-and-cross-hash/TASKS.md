# TASKS: NIST P-521 + Decoupled ECDSA Verification and TPM2 AIA Wiring

- [x] Add `p521 = { version = "0.13", features = ["ecdsa", "pem"] }` to `Cargo.toml`, update `Cargo.lock`, and regenerate `Cargo.nix` via `nix develop` (R1)
- [x] Add `p521_public_key_from_spki` and expose `OID_P256`/`OID_P384`/`OID_P521` in `src/key_policy.rs` (R1)
- [x] Decouple ECDSA curve from hash in `src/chain.rs::verify_signature` using `PrehashVerifier::verify_prehash` across all 9 `(P-256 | P-384 | P-521)` x `(SHA-256 | SHA-384 | SHA-512)` pairs (R2)
- [x] Add `aia::fetch_chain_with_store` + PEM fallback + diagnostic warning, wire `cfg` into `export::aia_walk_ek_to_files`, and wire `cfg.fetch_intermediates` fallback into `tpm2::verify_bundle` (R3)
- [x] Add hermetic unit tests in `src/chain.rs` (all 9 pairs + negative tests, synthetic P-521->P-384 cross-hash chain, bundled Nuvoton P-521 root self-sig, OpenSSL P-521 SHA-256/384/512 vectors, `p521_public_key_from_spki` standard/direct/mismatch) (R4)
- [x] Format with `rustfmt` (via `nix develop`), build and run all 7 Nix checks on `ssh-ng://nl1-builder` + `nix flake check --no-build` (AC4)
- [x] Squash-merge `feat/ecdsa-p521-and-cross-hash` into local `master`, delete branch, and re-verify `nix flake check --no-build` on `master` (AC4)
