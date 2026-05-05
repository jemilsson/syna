# Op-recipe v2 mitigation harness

The op-recipe v2 architecture makes attestation verification a small set of
declarative recipes (op sequences + asserts) interpreted at runtime. Its
biggest failure mode is **silent weakening**: a registry typo, a missing op,
or an accidentally-relaxed predicate makes a previously-failing bundle pass
while the verdict string still says "Strong". Stage E.5 ships the harness
that catches each of those failure modes BEFORE any family migration lands.

This document is the contract between Stage E.5 and the slices that follow
(slice 1 interpreter, slices 4-8 family migrations, slice 9 CLI, slice 10
integration). Every M-numbered mitigation has one test file in `tests/` plus
one piece of code-defined truth in `src/recipe/registry/`. **No slice may
merge unless its associated mitigation tests stay green.**

## M1 -- Equivalence corpus

* **Test:** `tests/recipe_equivalence.rs` (`recipe_equivalence_against_v1`)
* **Truth:** `FIXTURES: &[Fixture]` inside the test.
* **Guarantee:** for every (family, scenario) the v1 verifier and the v2
  interpreter produce the same `trusted` / `policy_ok` / verdict bits and
  the same error variant on negative cases.
* **Status today:** framework only. The interpreter is unimplemented, so
  the test logs each fixture as skipped.
* **Slice that adds it:** slices 4-8 add one fixture per family in their
  own slice. Required scenarios: positive, expired-cert, tampered-sig,
  missing-required-attribute.

## M2 -- Recipe canonical-hash lint

* **Test:** `tests/recipe_hashes.rs` (`recipe_hashes_match_pinned`)
* **Truth:** `EXPECTED_HASHES` in `src/recipe/registry/integrity.rs`.
* **Guarantee:** every registered recipe's canonical hash (SHA-256 over
  `compute_recipe_hash`) is present in `EXPECTED_HASHES` and matches.
  Modifying a recipe without bumping the pinned hash in the same commit
  fails CI.
* **Status today:** registry empty -> table empty -> trivially passes.
* **Add workflow** (when registering a new recipe `R` with key
  `"<family>:<proof_kind>"`):
    1. Add `R` to the registry in `src/recipe/registry/mod.rs`.
    2. Run `cargo test recipe_hashes_match_pinned` -- it fails and prints
       the computed hash.
    3. Paste the hash into `EXPECTED_HASHES` in `integrity.rs`.
    4. Commit both files together. Reviewers see the hash diff.
    5. If you ever need to **change** a pinned hash, the commit message
       must explain why (strengthening / weakening / refactor).

## M3 -- Strong-recipe template constraint

* **Test:** `tests/recipe_template_constraint.rs`
  (`strong_recipes_meet_template`)
* **Truth:** `STRONG_TEMPLATE_PER_FAMILY` in
  `src/recipe/registry/integrity.rs`.
* **Guarantee:** any recipe whose `RecipeAsserts.hardware_bound == Strong`
  contains every op kind enumerated in its family's template. Forgetting,
  e.g., the `tpm_object_attribute` check on a TPM2 Strong recipe fails.
* **Status today:** empty registry -> trivially passes.
* **Slice that adds it:** slice 3 lands the per-family templates as part
  of the interpreter; slices 4-8 add the per-family Strong recipes that
  must satisfy them.

## M4 -- Random-mutation property test

* **Test:** `tests/recipe_property.rs` (`random_mutation_rejected`)
* **Truth:** `FIXTURES` slice inside the test.
* **Guarantee:** for each fixture, mutating any single byte of the
  CBOR-encoded bundle causes the verifier to reject with a
  non-`Unimplemented` error. Catches "tampered bundle silently verifies"
  bugs.
* **Status today:** `#[ignore]`d (interpreter not wired).
* **Slice that adds it:** slice 9 / 10 enables it after the interpreter
  lands.

## M5 -- Per-op error contracts

* **Test:** `tests/op_errors.rs` (`op_errors_are_specific`)
* **Truth:** `OP_ERROR_CASES` slice inside the test.
* **Guarantee:** every op's failure error includes the op index, the op
  kind, and a specific reason fragment, matched against a regex.
* **Status today:** empty list -> trivially passes.
* **Slice that adds it:** slice 1, alongside the executable `Op` enum.

## M6 -- Strict-mode default refuses unregistered recipes

* **Test:** `tests/strict_mode.rs` (`strict_mode_refuses_custom_recipe`
  plus two `#[ignore]`d sub-tests for slice 9).
* **Truth:** `registry::lookup` returns `None` for unregistered
  (family, proof_kind) combinations.
* **Guarantee today:** `lookup` is fail-closed: any combo not registered
  in `REGISTRY` returns `None`, which slice 9 will translate to a CLI
  hard refusal in strict mode (the default).
* **Slice that completes it:** slice 9 wires `--allow-custom-recipe` and
  populates the `#[ignore]`d sub-tests with assert_cmd against a
  synthetic .syna bundle.

## Adding a new family

1. Define the recipe(s) in `src/recipe/registry/mod.rs` (one Recipe per
   `(family, proof_kind)`).
2. If any recipe asserts `Strong`, add a row to
   `STRONG_TEMPLATE_PER_FAMILY` listing the required op kinds (M3).
3. Add the recipe's pinned hash to `EXPECTED_HASHES` (M2).
4. Add at least four fixtures to `tests/recipe_equivalence.rs` (positive,
   expired, tampered-sig, missing-attribute) (M1).
5. Add a property fixture to `tests/recipe_property.rs` (M4).
6. Run `nix-shell -p gcc --run "cargo test --all-features"`.

If any step is skipped, the matching mitigation test fails and the slice
cannot merge.

## Stability of the canonical hash

`compute_recipe_hash` uses a hand-rolled, field-name-prefixed SHA-256 over
the recipe's family, proof_kind discriminant, op-name sequence, and asserts
fields. The encoding is dependency-free so it stays stable across `serde` /
`ciborium` / compiler upgrades. If the encoding ever has to change,
`EXPECTED_HASHES` must be re-pinned in the same commit; that is the entire
point of M2.

## Slice 4: first migrated family (YubiKey PIV)

Slice 4 introduces the first migrated family. The v1 legacy code path is
removed from `src/`; equivalence is enforced via
`tests/recipe_equivalence/yubikey_piv_legacy.rs` which the M1 harness compares
to the v2 interpreter on every test run.

## Slice 5: OpenPGP migrated

Slice 5 migrated openpgp; equivalence enforced via
`tests/recipe_equivalence/openpgp_legacy.rs`.

## Slice 6: FIDO families migrated (fido_sk + nitrokey_fido)

Slice 6 migrated `fido_sk` and `nitrokey_fido` from the v1 hand-rolled chain
build + signature replay + AAGUID/UP enforcement to the v2 op-recipe
interpreter. `src/fido.rs::synthesize_recipe` produces the canonical
six-op sequence (X509Chain, WebauthnParseAuthData, SignatureVerify,
X509ExtensionValue, AaguidMatchesCertExt, WebauthnFlagBit{UP}) and the
shipping `verify` shim dispatches through `recipe::interp::execute_bundle`.
The Nitrokey shim (`src/nitrokey.rs`) reuses the same synthesizer with
`force_root = SoloKeysNitrokey` and routes through `Payload::NitrokeyFido`
so the interpreter dispatches against the new
`REQ_NITROKEY_FIDO_STRONG` registry entry (predicates restrict the chain
to the SoloKeys / Nitrokey roots only).

Hash drift on `fido_sk:hardware_bound_strong` is unchanged from Stage E;
`nitrokey_fido:hardware_bound_strong` is pinned in
`EXPECTED_REQUIREMENTS_HASHES`.

The legacy v1 path lives at `tests/recipe_equivalence/fido_legacy.rs` and
the M1 harness compares both paths on the `fido_sk_strong_synthetic` and
`nitrokey_fido_strong_synthetic` fixtures every CI run.
## Slice 7: TPM2 migration

Slice 7 migrated tpm2 to v2 op-recipe; M1 equivalence is hardware-gated
until a synthetic TPM2 bundle is constructed.
