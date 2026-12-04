# Bundle Verification Model and Mitigation Harness

## Verification architecture

`.syna` bundles are typed CMW (RFC 9787) evidence envelopes. Syna verifies
them directly with compiled-in, typed per-family Rust verifiers rather than
interpreting untrusted `operations[]` supplied inside the bundle:

1. **Envelope decode & consistency check (`src/bundle.rs`).** Decodes the
   CBOR envelope, validates `schema_version` / `family` / `format`
   consistency, and extracts the typed per-family `Payload`. Optional
   legacy `objects` / `operations` fields remain accepted on the wire for
   CBOR/JSON round-trip compatibility and are **ignored** for trust
   decisions.
2. **Typed per-family verification.** Each family routes through its typed
   verifier (`yubikey_piv`, `openpgp`, `fido`, `nitrokey`, `u2f`, `tpm2`,
   `apple_se`, `yubihsm`, `android_key`, `smartcard_hsm`):
   * X.509-backed families verify chains via RFC 5280 validation
     (`src/chain.rs`: signatures, BasicConstraints/KeyUsage CA rules, pathLen,
     validity windows, cycle detection, and byte-for-byte DER root identity
     via `chain::is_trusted_root`) against an isolated per-family `RootPool`
     (`src/roots/mod.rs`).
   * `smartcard_hsm` verifies directly via `src/smartcard_hsm.rs::verify_chain`
     (TR-03110 BER-TLV CVC parser, BrainpoolP256r1 ECDSA, CHAT non-terminal
     issuer checks, CED/CXD validity windows, and byte-pinned `DESRCACC100001`
     SRCA anchoring).
   * Family-specific proofs (FIDO2 COSE/authData + rpIdHash + AAGUID/denylist,
     U2F appId + challenge signature, TPM2 EK + AK + Certify name binding,
     YubiKey/OpenPGP policy extensions, Android KeyDescription) execute in
     compiled Rust.
3. **Unified policy & `keyPolicy` gate.** Cross-cutting policy
   (`--require-touch`, `--require-user-verification`, `--min-firmware`,
   `--require-fips`, `--require-generated-on-card`, `--allow-imported`,
   `--allowed-aaguid`, `--require-pubkey-matches`, `--require-capability`,
   and `KeyPolicy` classical/hybrid/pure-PQC thresholds) applies uniformly
   before a report returns `trusted = true` and `policy_ok = true`.

## Mitigation harness (regression & integrity guards)

To prevent silent weakening across refactors and family updates, the
repository maintains six M-numbered mitigation test suites under `tests/`
paired with code-defined truth in `src/recipe/registry/`:

### M1 -- Equivalence corpus

* **Test:** `tests/recipe_equivalence.rs` (`recipe_equivalence_against_v1`)
* **Truth:** `FIXTURES: &[Fixture]` inside the test and per-family legacy
  comparators (`yubikey_piv_legacy.rs`, `openpgp_legacy.rs`,
  `fido_legacy.rs`, `tpm2_legacy.rs`).
* **Guarantee:** Verifies that current verification paths and reference
  implementations agree on `trusted` / `policy_ok` verdicts and failure
  modes across positive and negative scenarios.

### M2 -- Canonical hash lint

* **Test:** `tests/recipe_hashes.rs` (`recipe_hashes_match_pinned`)
* **Truth:** `EXPECTED_HASHES` in `src/recipe/registry/integrity.rs`.
* **Guarantee:** Every registered `(family, proof_kind)` entry's canonical
  SHA-256 (`compute_recipe_hash`) matches its pinned hash in
  `EXPECTED_HASHES`. Any change to a registered verdict requirement without
  updating its pinned hash in the same commit fails CI.

### M3 -- Strong-template constraint

* **Test:** `tests/recipe_template_constraint.rs`
  (`strong_recipes_meet_template`)
* **Truth:** `STRONG_TEMPLATE_PER_FAMILY` in
  `src/recipe/registry/integrity.rs`.
* **Guarantee:** Any registry entry asserting `BindingStrength::Strong`
  contains every required verification step in its family's template.

### M4 -- Random-mutation property test

* **Test:** `tests/recipe_property.rs` (`random_mutation_rejected`)
* **Guarantee:** Mutating bytes of a valid CBOR-encoded `.syna` bundle
  causes the verifier to reject the bundle rather than silently verifying
  tampered evidence.

### M5 -- Per-op error contracts

* **Test:** `tests/op_errors.rs` (`op_errors_are_specific`)
* **Guarantee:** Structured error reporting preserves specific index, step
  kind, and failure reason fragments for diagnostics.

### M6 -- Strict-mode default refuses unregistered verdict claims

* **Test:** `tests/strict_mode.rs`
* **Truth:** `registry::lookup` / `registry::lookup_requirements` return
  `None` for unregistered `(family, proof_kind)` pairs.
* **Guarantee:** Strict mode (the default) rejects unknown or unregistered
  `(family, proof_kind)` pairs; `--allow-unknown-recipe` is required to
  downgrade them to `Unproven`.

## Adding or modifying a family

1. Implement or update the typed family verifier (`src/<family>.rs`) using
   an explicit `RootPool` (`src/roots/mod.rs`) and RFC 5280 / TR-03110
   validation.
2. Register the `(family, proof_kind)` contract in
   `src/recipe/registry/mod.rs`, update `STRONG_TEMPLATE_PER_FAMILY` if
   `Strong` (M3), and update `EXPECTED_HASHES` in
   `src/recipe/registry/integrity.rs` (M2).
3. Add positive and negative fixtures (expired cert, tampered signature,
   wrong root/DN collision, missing attributes, pubkey mismatch) to `tests/`.
4. Run the test suite with default features (never enable `test-stubs`):

```shell
nix flake check
# or without Nix:
cargo test
```
