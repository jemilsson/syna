# DESIGN: NIST P-521 + Decoupled ECDSA Verification and TPM2 AIA Wiring

## Architecture & Data Flow
1. **`Cargo.toml` / `Cargo.lock` / `Cargo.nix`**:
   - Add `p521 = { version = "0.13", features = ["ecdsa", "pem"] }` alongside `p256` and `p384` (all share `ecdsa 0.16.9`, `elliptic-curve 0.13.8`, `signature 2.2.0`).
   - Update `Cargo.lock` via `nix develop -c cargo generate-lockfile` / `cargo metadata` and regenerate `Cargo.nix` via `nix develop -c crate2nix generate`.

2. **`src/key_policy.rs`**:
   - Promote `OID_P256`, `OID_P384`, `OID_P521` to `pub(crate)`.
   - Add `pub(crate) fn p521_public_key_from_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<p521::PublicKey, Error>` delegating to `ec_raw_sec1_bytes(spki, OID_P521, "P-521")` + `p521::PublicKey::from_sec1_bytes(raw)`.
   - Use `p521_public_key_from_spki` in `spki_to_ssh_wire_blobs` and `hybrid_ssh_classical_matches_spki` so P-521 keys get full on-curve validation and compressed-point normalization matching P-256/P-384.

3. **`src/chain.rs`**:
   - Replace the coupled `ECDSA_SHA256 -> verify_ecdsa_p256` / `ECDSA_SHA384 -> verify_ecdsa_p384` / `ECDSA_SHA512 -> Err` dispatch in `verify_signature` with a unified `verify_ecdsa(spki, signed, sig, alg_oid)`.
   - `verify_ecdsa`:
     1. Compute the message digest from `alg_oid`:
        - `ECDSA_SHA256` -> `sha2::Sha256::digest(signed).to_vec()` (32 bytes)
        - `ECDSA_SHA384` -> `sha2::Sha384::digest(signed).to_vec()` (48 bytes)
        - `ECDSA_SHA512` -> `sha2::Sha512::digest(signed).to_vec()` (64 bytes)
     2. Determine the key's curve via `crate::key_policy::ec_curve_oid_from_spki(spki)?`.
     3. Dispatch on curve OID:
        - `OID_P256`: parse key with `p256_public_key_from_spki`, parse `p256::ecdsa::DerSignature::from_bytes(sig)`, verify with `p256::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&digest, &s)`.
        - `OID_P384`: parse key with `p384_public_key_from_spki`, parse `p384::ecdsa::DerSignature::from_bytes(sig)`, verify with `p384::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&digest, &s)`.
        - `OID_P521`: parse key with `p521_public_key_from_spki`, construct `p521::ecdsa::VerifyingKey::from_sec1_bytes(pk.to_encoded_point(false).as_bytes())`, parse `p521::ecdsa::Signature::from_der(sig)`, left-pad digests shorter than 33 bytes (i.e. 32-byte SHA-256) with leading zero bytes to satisfy `ecdsa 0.16.9`'s `bits2field` `FieldBytesSize / 2` (`33`-byte) minimum while preserving the exact FIPS 186-4 / SEC 1 §4.1.4 integer value, and verify with `PrehashVerifier::verify_prehash(&prehash, &s)`.
        - Non-EC or unsupported curve OID: return `Error::Parse(...)`.

4. **`src/aia.rs`, `src/export.rs`, `src/tpm2/mod.rs`**:
   - `src/aia.rs`:
     - Add `pub fn fetch_chain_with_store(leaf: &Certificate, store: &RootStore, at: time::OffsetDateTime, no_online: bool) -> Result<Vec<Certificate>, Error>`.
     - Have `fetch_chain(leaf, no_online)` delegate to `fetch_chain_with_store(leaf, &RootStore::bundled(), time::OffsetDateTime::now_utc(), no_online)`.
     - Thread `at` into `walk(...)` so `chain::build_and_verify` uses the caller's timestamp.
     - In `walk(...)`: accept either DER (`Certificate::from_der`) or PEM (`Certificate::from_pem` -> `to_der`) responses; log `tracing::warn!` with the chain error when a fetched intermediate fails verification instead of dropping it silently.
   - `src/export.rs`:
     - Update `aia_walk_ek_to_files(ek_cert_der: &[u8], staging: &Path, cfg: &VerifierConfig) -> Vec<Vec<u8>>` to pass `&cfg.roots.scoped(crate::roots::RootPool::TpmEk)`, `cfg.at.unwrap_or_else(time::OffsetDateTime::now_utc)`, and `cfg.no_online` to `crate::aia::fetch_chain_with_store` (gated behind `#[cfg(feature = "aia")]`).
     - Pass `cfg` from both `export_tpm2` and `export_fafnir`.
   - `src/tpm2/mod.rs`:
     - In `verify_bundle`, if `ek::verify_chain(&ek_cert, &extras, &scoped, now)` fails and `cfg.fetch_intermediates && !cfg.no_online` (under `#[cfg(feature = "aia")]`), call `crate::aia::fetch_chain_with_store(&ek_cert, &scoped, now, cfg.no_online)` and retry `ek::verify_chain` with the combined intermediates.

## Invariants & Edge Cases
- **FIPS 186-4 / SEC 1 prehash conversion**: `ecdsa 0.16.9`'s `PrehashVerifier::verify_prehash` applies `bits2field`, which left-pads shorter digests (e.g., SHA-384 48 B or SHA-256 32 B into P-521 66 B) and takes leftmost bits for longer digests (e.g., SHA-512 64 B into P-256 32 B). All 9 curve/hash pairs match OpenSSL / RFC 5480 / FIPS 186-4 behavior.
- **Invalid/malformed SPKI**: Non-EC algorithm OIDs, unsupported curve OIDs, or direct curve OIDs with mismatched parameter OIDs return `Error::Parse`.
- **PEM AIA responses**: Re-encoding PEM to canonical DER before caching ensures the cache directory always stores DER `.der` files.
- **`--no-online`**: `export_fafnir`, `export_tpm2`, and `tpm2::verify_bundle` never hit the network when `cfg.no_online` is `true`.

## Verification
- Hermetic unit tests in `src/chain.rs` covering all 9 curve/hash pairs, negative wrong-signature checks, synthetic P-521->P-384 cross-hash X.509 chain, bundled Nuvoton P-521 root self-signature, and `p521_public_key_from_spki` standard/direct/mismatch cases.
- Nix remote build of all 7 flake checks (`syna`, `syna-clippy`, `syna-fmt`, `syna-test`, `syna-fingerprint-test`, `syna-ssh-test`, `syna-agenix-test`) on `ssh-ng://nl1-builder` plus `nix flake check --no-build`.
