# SPEC: NIST P-521 + Decoupled ECDSA Verification and TPM2 AIA Wiring

## Goal
Verify ECDSA signatures across any combination of NIST curve (`P-256`, `P-384`, `P-521`) and SHA-2 digest (`SHA-256`, `SHA-384`, `SHA-512`), and ensure AIA intermediate fetching works cleanly in both `export fafnir`/`export tpm2` and `tpm2::verify_bundle` when `--fetch-intermediates` is enabled.

## Requirements
- **R1 (P-521 dependency & SPKI parsing)**: Add `p521 = { version = "0.13", features = ["ecdsa", "pem"] }` to `Cargo.toml` (with regenerated `Cargo.lock` and `Cargo.nix`). Add `key_policy::p521_public_key_from_spki` accepting both RFC 5480 (`id-ecPublicKey` + `1.3.132.0.35`) and direct curve OID (`1.3.132.0.35` with absent, `NULL`, or matching curve-OID parameters), rejecting mismatched curve OIDs. Confirm `classify_spki` reports `P-521` (521 bits).
- **R2 (Decoupled ECDSA curve & hash verification)**: In `src/chain.rs::verify_signature`, support all 9 combinations of `(P-256 | P-384 | P-521)` x `(ECDSA_SHA256 | ECDSA_SHA384 | ECDSA_SHA512)` by dispatching on the SPKI curve OID (`ec_curve_oid_from_spki`) independently of the signature algorithm OID's hash (`Sha256`, `Sha384`, `Sha512`) and verifying via `PrehashVerifier::verify_prehash`.
- **R3 (AIA intermediate fetching for TPM2 / `export fafnir`)**:
  - Expose `aia::fetch_chain_with_store(leaf, store, at, no_online)` so callers can validate fetched intermediates against a caller-supplied scoped `RootStore` and timestamp `at` (and fall back to PEM decoding if an AIA endpoint serves PEM).
  - Pass `cfg` into `export::aia_walk_ek_to_files` so `export fafnir` and `export tpm2` validate fetched EK intermediates against `cfg.roots.scoped(RootPool::TpmEk)` at `cfg.at` (honoring `cfg.no_online`), staging `ek-int-<N>.crt` and passing them to round-trip verification.
  - Wire `cfg.fetch_intermediates && !cfg.no_online` AIA fallback into `tpm2::verify_bundle`, matching `yubikey_piv` and `openpgp`.
- **R4 (Hermetic tests)**: Add unit tests covering:
  - All 9 `(P-256 | P-384 | P-521)` x `(SHA-256 | SHA-384 | SHA-512)` positive verifications plus negative wrong-signature rejections per curve.
  - A synthetic Nuvoton-style chain: P-521 root CA (self-signed with `ecdsa-with-SHA512`) signing a P-384 intermediate CA with `ecdsa-with-SHA384`, signing a P-384 leaf with `ecdsa-with-SHA384`, verified end-to-end via `build_and_verify`.
  - Self-signature verification of the bundled `trust-anchors/tpm-ek/certs/nuvoton-npctxxx-ecc521-rootca.pem` (`P-521` + `ecdsa-with-SHA512`).
  - `p521_public_key_from_spki` accepting both standard and direct `1.3.132.0.35` SPKIs and rejecting mismatched curve parameters.

## Non-Goals
- Adding Brainpool or secp256k1 X.509 signature verification in `chain::verify_signature`.
- Changing `syna`'s offline-by-default verification semantics (`--fetch-intermediates` remains opt-in for `verify`).
- Making live network calls inside hermetic Nix unit tests.

## Acceptance Criteria
- **AC1 (R1)**: `Cargo.toml`, `Cargo.lock`, and `Cargo.nix` include `p521 0.13`; `p521_public_key_from_spki` passes standard, direct, and mismatch tests; `classify_spki` classifies P-521 as 521-bit `P-521`.
- **AC2 (R2, R4)**: All 9 curve/hash ECDSA combinations verify valid signatures and reject tampered signatures; synthetic P-521->P-384 cross-hash chain and bundled Nuvoton P-521 root self-signature pass `build_and_verify` / `verify_signature_for_cert`.
- **AC3 (R3)**: `aia::fetch_chain_with_store` validates against the provided store/time and parses DER or PEM; `export_fafnir` and `export_tpm2` pass `cfg` to `aia_walk_ek_to_files`; `tpm2::verify_bundle` attempts AIA fetch when `cfg.fetch_intermediates && !cfg.no_online`.
- **AC4 (Build & Checks)**: All 7 Nix flake checks (`syna`, `syna-clippy`, `syna-fmt`, `syna-test`, `syna-fingerprint-test`, `syna-ssh-test`, `syna-agenix-test`) pass on `ssh-ng://nl1-builder` and `nix flake check --no-build` succeeds.
