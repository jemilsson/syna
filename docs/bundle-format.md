# `.kavb` Bundle Format Specification

This document specifies the on-disk format consumed and produced by
`key-attestation-verifier` (`kav`). It is the authoritative reference; if it
disagrees with code, the code wins for current behavior and this doc is buggy.

The format is a single CBOR map ([RFC 8949]) per file, conventionally with the
extension `.kavb`. It is shaped after the [CMW (Conceptual Messaging Wrapper)]
pattern from [RFC 9787]: a small generic envelope that names the inner
evidence type and carries it as opaque bytes (or, in v2, as an op-recipe over
opaque object references).

[RFC 8949]: https://www.rfc-editor.org/rfc/rfc8949
[RFC 9787]: https://www.rfc-editor.org/rfc/rfc9787
[CMW (Conceptual Messaging Wrapper)]: https://www.rfc-editor.org/rfc/rfc9787

## 1. Overview

A `.kavb` file is one CBOR map. There is no outer framing, no length prefix,
no magic bytes. Detection is by attempting CBOR decoding and matching the
`schema_version` and `format` keys.

Two shapes coexist during the v1 -> v2 migration window:

* **v1 (legacy, accepted on read, no longer produced for migrated families).**
  Carries per-family evidence inside an opaque `payload` byte string whose
  inner CBOR layout is family-specific. The verifier dispatches on `family`
  and runs a per-family verifier directly.

* **v2 (current).** Carries the evidence as a flat object table (`objects`)
  plus an ordered list of operations (`operations`) that the bundle
  interpreter executes against the trust roots and policy. The
  `(family, proof_kind)` pair is registered in
  `src/recipe/registry.rs`; an unregistered pair is rejected unless
  `--allow-unknown-recipe` is set. `proof_kind` and `recipe_version` are
  required for v2.

## 2. Outer Envelope (CDDL-ish)

```cddl
kavb-bundle = {
    schema_version: uint,                ; 2 in v2; 1 still accepted on read.
    format:         tstr,                ; e.g. "application/vnd.kav.yubikey_piv+cbor"
    family:         family-name,
    ? principal_id: tstr,                ; opaque label, not interpreted
    ? created_at:   tstr,                ; RFC 3339, second precision
    ? proof_kind:   proof-kind,          ; v2 only; required for v2
    ? recipe_version: uint,              ; v2 only; required for v2
    ? objects:      [* bstr],            ; v2 only; flat object table
    ? operations:   [* op],              ; v2 only; ordered op recipe
    ? payload:      bstr,                ; v1 only; per-family CBOR payload
    ? policy_hint:  policy-hint,         ; producer-side policy hint, advisory
    ? pubkey_hint:  pubkey-hint,         ; producer-side pubkey pin, advisory
}

family-name = "yubikey_piv" / "openpgp" / "fido_sk" / "nitrokey_fido"
            / "tpm2"        / "apple_secure_enclave"

proof-kind  = "AttestationChain"        ; chain-only, no UV/presence proof
            / "HardwareBoundStrong"     ; chain + presence + UV evidence
            / "ChainSelfBindStrong"     ; chain + signed self-binding to user key
            / "PrivacyCa"               ; TPM-style EK -> AK MakeCredential
            / "Unproven"                ; only valid in --allow-unknown-recipe mode
```

The CBOR encoding MUST follow the deterministic encoding rules of
[RFC 8949 §4.2.1] (definite-length, smallest type, sorted map keys by length
then bytewise). The fingerprint helper (`bundle.fingerprint()`) assumes this.

[RFC 8949 §4.2.1]: https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1

### 2.1 `principal_id`

Free-form. The verifier never enforces it; it is a hint for downstream
identity systems (e.g. NixOS module mapping bundles to user accounts). If
present it appears verbatim in `kav bundle inspect` output.

### 2.2 `created_at`

RFC 3339 timestamp with second precision and a timezone offset (`Z` or
`+HH:MM`). Producer-supplied; the verifier does not consult it for chain
validity (which uses the leaf's notBefore/notAfter and `--at`).

## 3. v2 Object Table and Operation Recipe

`objects` is a flat indexed table of opaque byte strings. An `ObjectRef(n)`
in an operation refers to `objects[n]`. Operations may also reference the
output of prior operations via `OpRef(m)` where `m < self_index`.

### 3.1 Op vocabulary

The full enum lives in `src/recipe/ops.rs`. Authoritative semantics live in
`src/recipe/interp.rs`. Summary:

| Op | Inputs | Output | Purpose |
|---|---|---|---|
| `X509Chain { leaf, intermediates, to_root_set }` | `ObjectRef`s for leaf+ints; root-set name | A validated chain handle | Builds and verifies a leaf-first X.509 chain to a named bundled root set. Fails `RootNotTrusted` / `ChainBuild` / `ExpiredCert`. |
| `X509ExtensionPresent { chain_from, oid, expect }` | OpRef to chain, OID dotted-string, bool | Unit / fail | Asserts presence (or absence) of an extension OID on the chain's leaf. |
| `X509ExtensionValue { chain_from, oid }` | OpRef to chain, OID | Bytes (the extension value) | Surfaces a raw extension value into details for cross-cutting checks. |
| `WebAuthnAttestation { att_obj, challenge, root_set }` | ObjectRefs for attestationObject and challenge | A FIDO verdict | Parses a packed/none/etc WebAuthn attestation, replays clientDataHash, validates the leaf chain. |
| `Tpm2ActivateCredential { ek_chain, ak_public, makecred, secret }` | OpRefs/ObjectRefs | TPM binding ok / fail | Replays the MakeCredential round-trip; proves AK lives under the EK. |
| `Tpm2Certify { ak_public, certify, signature, user_key }` | ObjectRefs | TPM certify ok / fail | Verifies AK signed `TPMS_ATTEST` over user key Name. |
| `BindToSshPubkey { chain_from, ssh_pubkey }` | OpRef + ObjectRef | Unit / fail | Asserts the leaf SPKI matches a supplied SSH pubkey line. |
| `EmitDetails { key, value }` | static k/v | Unit | Adds k/v to the report's `details` JSON. |

Operations are evaluated in order. Any failure short-circuits and is mapped
to an `Error` variant per the table in `error.rs`.

### 3.2 Per-family op-recipe shapes

Each `(family, proof_kind)` pair has a registered shape in
`src/recipe/registry.rs`. The synthesizer
(`<family>::synthesize_recipe`) produces the canonical instance from raw
inputs; recipe-equivalence tests (`tests/recipe_equivalence/`) guarantee
that the synthesized recipe is byte-equal to the round-tripped one.

* `yubikey_piv` / `HardwareBoundStrong`: `X509Chain` -> `X509ExtensionPresent`
  (Yubico serial OID) -> `X509ExtensionPresent` (firmware OID) -> optional
  `X509ExtensionValue` (PIN/touch policy).
* `openpgp` / `AttestationChain`: `X509Chain` only (PIN/touch policy bytes
  surfaced via family verifier post-processing; not yet a registered op
  recipe pair).
* `fido_sk` / `HardwareBoundStrong`: `WebAuthnAttestation` ->
  `X509ExtensionPresent` (AAGUID extension) -> `EmitDetails`.
* `nitrokey_fido` / `HardwareBoundStrong`: same as `fido_sk` against the
  Nitrokey root set.
* `tpm2` / `PrivacyCa`: `X509Chain` (EK chain) ->
  `Tpm2ActivateCredential` -> `Tpm2Certify` -> `BindToSshPubkey`.
* `apple_secure_enclave` / `AttestationChain`: `X509Chain` (Apple SE root
  set) only. ACL bits remain structural-only in v1; see
  `docs/apple-se-acl-research.md`.

### 3.3 Per-family v1 payload shapes (read-only)

Retained for backward compatibility with bundles produced before the v2
op-recipe interpreter landed. Each family decodes `payload` as one of:

```cddl
yubikey-piv-payload = {
    leaf:          bstr,                 ; DER X.509
    intermediates: [* bstr],
}

openpgp-payload = {
    leaf:          bstr,
    intermediates: [* bstr],
    ? ssh_pubkey:  tstr,                 ; OpenSSH single-line pubkey
}

fido-sk-payload = {
    attestation_object: bstr,            ; raw WebAuthn attObj CBOR
    challenge:          bstr,
}

nitrokey-fido-payload = ; identical to fido-sk-payload

tpm2-payload = {
    ek_cert:          bstr,
    ek_intermediates: [* bstr],
    ak_public:        bstr,
    makecred:         bstr,
    secret:           bstr,
    certify:          bstr,
    signature:        bstr,
    user_key:         bstr,
    hash_alg:         tstr,
    strict_binding:   bool,
}

apple-se-payload = {
    chain: [+ bstr],                     ; leaf-first DER chain
}
```

## 4. Canonical Encoding and Fingerprint

The bundle's `fingerprint_sha256` is `SHA256(canonical_cbor(bundle))` where
canonical encoding is RFC 8949 §4.2.1. Producers MUST emit canonical CBOR;
the verifier validates this by re-encoding and comparing on bundles loaded
via `bundle::AttestationBundle::read_from`.

Because `from_json` -> `to_json` round-trips at the CBOR level, a bundle's
fingerprint is preserved across the JSON debug form.

## 5. Compression, Signature, and Versioning

* **No compression.** Bundles are small (<8 KiB typical, <64 KiB worst case
  for full TPM2 evidence). Compression complicates fingerprinting and
  yields negligible bytes saved. See the slice-3 advisor decision in
  the project plan.
* **No outer signature.** The inner evidence is already cryptographically
  signed by the vendor (X.509 chain, WebAuthn attestation, TPM AK
  signature). An outer signature would only attest to the producer
  identity, which is out of scope; principal binding is a downstream
  concern handled via `principal_id` plus the consumer's identity model.
* **Versioning.** `schema_version=2` is current. v1 is still accepted on
  read but no migrated family produces it. v3 will bump only on a
  wire-incompatible change; additive changes (new ops, new family
  payloads) keep `schema_version=2`. Verifiers MUST reject unknown
  schema_versions with `Parse(..)`.

## 6. Conformance Notes for Third-Party Producers

* CBOR encoding MUST be canonical (RFC 8949 §4.2.1).
* `format` SHOULD use the `application/vnd.kav.<family>+cbor` IANA-style
  media type, even though no IANA registration exists. This is for
  human/log readability, not protocol behavior.
* For v2, `proof_kind` MUST appear in the registry. Producers that need a
  shape not in the registry should open an issue; do not invent
  `proof_kind` strings.
* Unknown top-level keys are ignored on read but not preserved on
  round-trip; producers MUST NOT rely on extension fields surviving
  `to-json` / `from-json`.
* See `scripts/yk-attest-capture.py` for a minimal v1-shape Python
  reference producer.
