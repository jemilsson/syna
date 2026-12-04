# `.syna` Bundle Format Specification

This document specifies the on-disk format consumed and produced by
`syna`. It is the authoritative reference; if it disagrees with code, the
code wins for current behavior.

The format is a single CBOR map ([RFC 8949]) per file, conventionally with the
extension `.syna`. It is shaped after the [CMW (Conceptual Messaging Wrapper)]
pattern from [RFC 9787]: a self-contained evidence envelope that identifies the
attestation family and carries all evidence bytes required for offline
verification.

[RFC 8949]: https://www.rfc-editor.org/rfc/rfc8949
[RFC 9787]: https://www.rfc-editor.org/rfc/rfc9787
[CMW (Conceptual Messaging Wrapper)]: https://www.rfc-editor.org/rfc/rfc9787

## 1. Overview

A `.syna` file is one CBOR map. There is no outer framing, no length prefix,
and no magic bytes. Detection attempts CBOR decoding and checks the
`schema_version` and `format` keys.

`.syna` bundles act as typed CMW evidence envelopes verified directly by
typed per-family Rust verifiers (`src/<family>.rs`) using:

1. **RFC 5280 X.509 chain validation** (`src/chain.rs`, or **TR-03110 CVC
   validation** in `src/smartcard_hsm.rs` for `smartcard_hsm`) against
   typed per-family trust-root pools (`RootPool` in `src/roots/mod.rs`) and
   byte-for-byte DER root identity matching.
2. **Per-family cryptographic proof verification** (e.g. FIDO2 COSE/authData
   signature and AAGUID/denylist checks, TPM2 EK + AK + Certify validation,
   YubiKey PIV/OpenPGP extensions, Android KeyDescription).
3. **Unified policy and `keyPolicy` enforcement** (touch/UP, user
   verification, pubkey binding, capabilities, and classical/hybrid/pure-PQC
   algorithm thresholds).

Untrusted `operations[]` inside a bundle are **NOT** executed for trust
decisions. Optional `objects`, `operations`, `proof_kind`, and
`recipe_version` fields remain supported on the wire for backward CBOR/JSON
round-trip compatibility and inspection, and are ignored during verification.

## 2. Outer Envelope (CDDL-ish)

```cddl
syna-bundle = {
    schema_version: uint,                ; 2 current; 1 still accepted on read
    format:         tstr,                ; media type, e.g. "application/vnd.syna.yubikey_piv+cbor"
    family:         family-name,
    ? principal_id: tstr,                ; opaque label, not interpreted
    ? created_at:   tstr,                ; RFC 3339, second precision
    ? policy_hint:  policy-hint,         ; producer-side policy hint, advisory
    ? binding:      binding-hint,        ; producer-side pubkey pin, advisory
    ? fido_challenge: bstr,              ; out-of-band challenge for FIDO2 families
    payload:        bstr,                ; family-specific CBOR payload (or raw attObj for FIDO)
    ? proof_kind:   proof-kind,          ; optional wire/compat metadata
    ? recipe_version: uint,              ; optional wire/compat metadata
    ? objects:      [* bstr],            ; optional legacy/wire-compat field (ignored on verify)
    ? operations:   [* any],             ; optional legacy/wire-compat field (ignored on verify)
}

family-name = "yubikey_piv" / "openpgp" / "fido_sk" / "nitrokey_fido"
            / "tpm2"        / "fafnir"  / "apple_se" / "u2f"
            / "yubihsm"     / "smartcard_hsm" / "android_key"

proof-kind  = "attestation_chain"
            / "derivation_evidence"
            / "ssh_binding"
            / "hardware_bound_structural"
            / "hardware_bound_strong"
```

The canonical fingerprint encoder computes SHA-256 over deterministic CBOR
([RFC 8949 §4.2.1]: definite-length, smallest integer encoding, map keys
sorted by length then bytewise).

[RFC 8949 §4.2.1]: https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1

### 2.1 `principal_id`

Free-form. The verifier never enforces it; it is a hint for downstream
identity systems. If present, it appears verbatim in `syna bundle inspect`.

### 2.2 `created_at`

RFC 3339 timestamp with second precision and a timezone offset (`Z` or
`+HH:MM`). Producer-supplied; the verifier does not consult it for chain
validity (which checks certificate/CVC validity against system time or `--at`).

### 2.3 Advisory hints (`policy_hint`, `binding`)

Optional producer metadata. Never trusted over the verifier's CLI flags or
policy configuration.

## 3. Per-Family `payload` Schemas

For `fido_sk` and `nitrokey_fido`, `format` is
`application/webauthn-attestation+cbor`, `payload` carries the raw WebAuthn
`attestationObject` CBOR bytes verbatim, and `fido_challenge` carries the
out-of-band enrollment challenge.

For all other families, `format` is `application/vnd.syna.<family>+cbor`
and `payload` is a CBOR-encoded map with text keys:

```cddl
yubikey-piv-payload = {
    leaf:          bstr,                 ; DER X.509
    intermediates: [* bstr],             ; DER X.509
}

openpgp-payload = {
    leaf:          bstr,                 ; DER X.509
    intermediates: [* bstr],             ; DER X.509
    ? ssh_pubkey:  tstr,                 ; OpenSSH single-line pubkey
}

tpm2-payload = {                         ; shared by "tpm2" and "fafnir"
    ek_cert:          bstr,              ; DER X.509
    ek_intermediates: [* bstr],          ; DER X.509
    ak_public:        bstr,              ; TPM2B_PUBLIC
    makecred:         bstr,
    secret:           bstr,
    certify:          bstr,              ; TPMS_ATTEST
    signature:        bstr,
    user_key:         bstr,              ; TPM2B_PUBLIC
    hash_alg:         tstr,              ; "sha256" | "sha384" | "sha512"
    strict_binding:   bool,
}

apple-se-payload = {
    chain: [+ bstr],                     ; leaf-first DER X.509 chain
}

u2f-payload = {
    register_response: bstr,             ; raw CTAP1 register response
    application_param: bstr,             ; 32-byte SHA-256(appId)
    challenge_param:   bstr,             ; 32-byte SHA-256(clientData)
}

yubihsm-payload = {
    leaf:          bstr,                 ; DER X.509
    intermediates: [* bstr],             ; DER X.509
}

smartcard-hsm-payload = {
    cvc_chain:     bstr,                 ; concatenated TR-03110 CVCs (CVREQ + DevAut + DICA, leaf-first)
}

android-key-payload = {
    leaf:          bstr,                 ; DER X.509 with KeyDescription OID 1.3.6.1.4.1.11129.2.1.17
    intermediates: [* bstr],             ; DER X.509
}
```

### 3.1 Legacy `objects` and `operations` fields

Earlier revisions included a declarative `objects` table and `operations`
sequence alongside `payload`. Those fields remain optional in `WireBundle` so
existing `.syna` and JSON files continue to parse, round-trip via
`bundle to-json` / `bundle from-json`, and preserve their canonical
fingerprint. Verification never trusts or executes untrusted `operations[]`
from the bundle; it validates the typed `payload` through the compiled-in
per-family verifier and unified policy gate.

## 4. Canonical Encoding and Fingerprint

The bundle's `fingerprint_sha256` is `SHA256(canonical_cbor(bundle))`, where
canonical encoding follows RFC 8949 §4.2.1 (`src/bundle.rs`). Because
`from-json` -> `to-json` round-trips the bundle fields identically, a bundle's
fingerprint is preserved across the JSON debug form.

## 5. Compression, Signature, and Versioning

* **No compression.** Bundles are small (<8 KiB typical, <64 KiB worst case
  for full TPM2 evidence). Compression complicates fingerprinting and
  yields negligible bytes saved.
* **No outer signature.** The inner evidence is already cryptographically
  signed by the vendor (X.509 chain, TR-03110 CVC chain, WebAuthn
  attestation, or TPM AK signature). An outer signature would attest only to
  the producer identity, which is out of scope; principal binding is handled
  downstream via `principal_id` and `--require-pubkey-matches`.
* **Versioning.** `schema_version=2` is current; `schema_version=1` is still
  accepted on read. Unknown `schema_version` values are rejected with
  `Error::Parse`.

## 6. Conformance Notes for Third-Party Producers

* CBOR encoding SHOULD be canonical (RFC 8949 §4.2.1).
* `format` SHOULD use `application/vnd.syna.<family>+cbor` (or
  `application/webauthn-attestation+cbor` for FIDO2 families).
* Unknown top-level keys are ignored on read and not preserved across
  `to-json` / `from-json`.
* See [`scripts/yk-attest-capture.py`](../scripts/yk-attest-capture.py) for
  a minimal Python reference producer for YubiKey PIV bundles.
