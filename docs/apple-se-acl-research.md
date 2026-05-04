# Apple Secure Enclave attestation: ACL bit-layout research

Stage F research slice on branch `research/apple-se-acl`. Goal: recover the
byte layout of the Apple-private X.509 extensions that `SecKeyCreateAttestation`
emits on the leaf certificate of an SE-attested key, in particular the bits
that encode `SecAccessControlCreateFlags` (user presence, biometry-any,
biometry-current-set, device passcode, etc). If recovered, decode them in
`src/apple_se.rs` and promote the Apple SE recipe verdict from `Structural`
to `Strong`. If not recoverable from current open-source drops, document
why and leave the decoder as a typed `Unknown` placeholder.

**Outcome: (3) — the SEP ACL bit layout is not publicly recoverable from
current Apple open-source drops; the verdict for Apple SE remains
`Structural` until either a real hardware capture is decoded against
ground truth or Apple publishes the on-wire format.** See "Conclusion" at
the bottom for the full reasoning trail.

## Research trail

All artifacts saved under `research/apple-se-acl/` in the worktree.

### Repos consulted

1. `Apple-FOSS-Mirror/Security` (legacy, last sync circa macOS 10.13)
2. `apple-oss-distributions/Security` (current, branch `main`, fetched
    via the GitHub raw API and the recursive Git tree API at
    `api.github.com/repos/apple-oss-distributions/Security/git/trees/main?recursive=1`,
    saved as `research/apple-se-acl/tree.json`, ~6 MB)
3. `apple-oss-distributions/CryptoTokenKit` — confirmed not published
    (`GET /repos/apple-oss-distributions/CryptoTokenKit/git/trees/main`
    returns 404). CryptoTokenKit (CTK) is the daemon that proxies SEP
    attestation calls; without its source we cannot see how the cert
    extensions are constructed.

### Files fetched and grepped

| File | Reason | Hits for `113635.100.10.x` |
| --- | --- | --- |
| `Apple-FOSS-Mirror/Security/trust/SecPolicyPriv.h` | Known to mention `100.10.1` | 1 line (1506): "marker extension with OID matching 1.2.840.113635.100.10.1" |
| `Apple-FOSS-Mirror/Security/OSX/sec/Security/SecPolicy.c` | Add policy for SE attestation | 1 line (3659): `kSecPolicyCheckLeafMarkerOidWithoutValueCheck, CFSTR("1.2.840.113635.100.10.1")` |
| `Apple-FOSS-Mirror/Security/OSX/sec/Security/SecKey.c` | SecKey API surface | 0 |
| `Apple-FOSS-Mirror/Security/sectask/SecTaskPriv.h` | (negative search) | 0 |
| `apple-oss-distributions/Security/OSX/sec/Security/SecAccessControl.m` | Client-side ACL constraint dictionary builder | 0 |
| `apple-oss-distributions/Security/OSX/sec/Security/SecAccessControlPriv.h` | Internal API for ACL | 0 |
| `apple-oss-distributions/Security/header_symlinks/Security/SecAccessControl.h` | Public `SecAccessControlCreateFlags` enum | 0 |
| `apple-oss-distributions/Security/keychain/SecurityUnitTests/SecAccessControlTests.m` | Round-trip test for the dictionary form | 0 |
| `apple-oss-distributions/Security/OSX/sec/Security/SecKey.m` | SecKeyCreateRandomKey / Attestation entry points | only mentions `kSecAttrKeyTypeSecureEnclaveAttestation` numeric tags, no extension construction |
| `apple-oss-distributions/Security/header_symlinks/Security/SecKeyPriv.h` | Forward declarations for `SecKeyCopyAttestationKey`, `SecKeyCreateAttestation` | confirms attestation key types (SIK=0, GID=1, UIKCommitted=2, UIKProposed=3, SecureElement=4, OIKCommitted=5, OIKProposed=6, DAKCommitted=7, DAKProposed=8) but the implementation calls into CTK |
| `apple-oss-distributions/Security/keychain/headers/SecKeyPriv.h` | (mirror) | same |
| `apple-oss-distributions/Security/OSX/sec/Security/SecPolicy.c` | Trust policies | 1 line (4225): same `100.10.1` marker, no `100.10.x` for x>1 |
| `apple-oss-distributions/Security/trust/trustd/SecPolicyServer.c` | Server-side policy enforcement | 0 lines for `100.10.x` |
| `apple-oss-distributions/Security/trust/headers/SecPolicyPriv.h` | Comprehensive doc of every Apple PEN OID under `100.6.x`, `100.4.x`, `100.5.x`, `100.27.x` etc. | Only `100.10.1` documented under `100.10`; nothing for `100.10.2` and up; nothing labeled "Acl" or "AccessControl" |

A sweep of the entire `trees/main?recursive=1` index of
`apple-oss-distributions/Security` for path components matching
`attest|sik|uik|sep|secure.?enclave` (case-insensitive) returns only
`SecInternalReleasePriv.h` and the static cert fixtures
`OSX/shared_regressions/si-20-sectrust-policies-data/DCAttestationRootG1.cer`
and `dc_attestation_leaf.cer`. There is no source file in the open-source
Security drop named anything like `SecKeyAttest*`, `SepAttest*`, `SikAttest*`,
or `Attestation*`.

The `dc_attestation_leaf.cer` fixture is for the *Data Center* attestation
chain (DCAttestation, root `DCAttestationRootG1`), not the on-device SEP
chain. Decoded with `openssl x509 -text`, its leaf carries Apple OIDs under
`1.2.840.113635.100.6.88.1`, `.6.88.2`, `.6.88.3`, `.6.88.4` containing
opaque DER-tagged binary blobs (model identifier `ComputeModule14,1`, build
`j236c`, `iphoneos`, etc). This confirms Apple's pattern of stuffing
key-attestation-style fields into custom extensions, but the `100.6.88.x`
arc is a different family (data-center M2 attestation) and tells us nothing
about the on-device `100.10.x` arc the SEP firmware emits.

### What we DO know from open source

- `1.2.840.113635.100.10.1` is the **leaf marker** for "Apple Unique Device
   Certificate", asserted by `SecPolicyCreateAppleUniqueDeviceCertificate`
   via `kSecPolicyCheckLeafMarkerOidWithoutValueCheck` (note the
   `WithoutValueCheck` suffix — Apple's own trust evaluator does not look
   inside this extension's OCTET STRING at all; presence is sufficient).
- The client-side `SecAccessControlCreateFlags` enum (saved verbatim in
   `research/apple-se-acl/oss_header_symlinks_Security_SecAccessControl.h`,
   lines 92–106):

   | Flag | Bit position |
   | --- | --- |
   | `kSecAccessControlUserPresence` | `1u << 0` |
   | `kSecAccessControlBiometryAny` (and the deprecated alias `TouchIDAny`) | `1u << 1` |
   | `kSecAccessControlBiometryCurrentSet` (and `TouchIDCurrentSet`) | `1u << 3` |
   | `kSecAccessControlDevicePasscode` | `1u << 4` |
   | `kSecAccessControlCompanion` (and the deprecated `Watch`) | `1u << 5` |
   | `kSecAccessControlOr` | `1u << 14` |
   | `kSecAccessControlAnd` | `1u << 15` |
   | `kSecAccessControlPrivateKeyUsage` | `1u << 30` |
   | `kSecAccessControlApplicationPassword` | `1u << 31` |

- `SecAccessControl.m` immediately translates these flag bits into a CF
   dictionary keyed by per-operation AKS constants (`kAKSKeyOpSign`,
   `kAKSKeyOpDecrypt`, `kAKSKeyOpAttest`, …) whose values are constraint
   dictionaries (`kACMKeyAclConstraintPolicy`, `kACMKeyAclConstraintBio`,
   `kACMKeyAclConstraintUserPasscode`, `kACMKeyAclConstraintWatch`,
   `kACMKeyAclConstraintKofN`). The CF dictionary, *not* the original
   bitmask, is what is forwarded to AppleKeyStore (AKS). Whatever the SEP
   eventually serializes into the attestation cert is encoded from this
   dictionary inside the closed-source AKS / SEP firmware path.

### What we DO NOT know

The mapping function from {AKS constraint dictionary} → {bytes inside the
`100.10.x` extension on a SEP attestation leaf} is not present in
`apple-oss-distributions/Security`. We have searched:

1. Every `*.c`, `*.m`, `*.h` path in the recursive tree for `113635.100.10`
    (occurs twice, both for the marker `.10.1`).
2. Every path matching `[Aa]ttest`, `[Ss]ep`, `[Uu]ik`, `[Ss]ik`,
    `[Ss]ecure[Ee]nclave` (only fixtures and a release-info header turn up).
3. The `CryptoTokenKit` repo (404; not published).

The construction therefore lives in one of: AppleKeyStore daemon (not
open-sourced), the SEP firmware itself (never open-sourced), the iBoot/SEPOS
toolchain (not open-sourced), or the closed `coreauthd`/`ctkd` daemons.

### Cannot pivot to fixture-based reverse engineering in this slice

Reversing the layout against real hardware-produced attestation chains
would require a Mac with a `kSecAttrTokenIDSecureEnclave` key and the
ability to vary `SecAccessControlCreateFlags` across captures. None is
available to this agent. The hooks for accepting such captures later have
been added: `tests/fixtures/apple_se/README.md` documents the capture
script and naming convention, and `tests/fixtures/apple_se/.gitkeep`
reserves the directory.

## Decision and code impact

Outcome (3) per the task contract. Concrete changes on this branch:

1. **`docs/apple-se-acl-research.md`** (this file): full audit trail.
2. **`tests/fixtures/apple_se/`**: `.gitkeep` + `README.md` describing
    the fixture format and capture script so a follow-up slice with
    hardware access can drop in real chains and re-run the analysis.
3. **`src/apple_se.rs`**:
    - Introduce a typed `SepAclFlags` struct whose every flag field is
      `Option<bool>` with `None` meaning "this bit is in the cert but its
      meaning is not yet decoded" and `Some(false)` reserved for once
      decoding is implemented and the bit was observed clear. Today every
      field is constructed as `None`.
    - Add a `decode_sep_acl(cert) -> Option<SepAclFlags>` function that
      returns `Some(SepAclFlags::default())` when either of the
      `100.10.1` / `100.8.3` extensions is present (so callers can tell
      "ACL extension present, contents undecoded" from "no ACL extension
      at all") and `None` otherwise.
    - Surface the result under `report.details.apple_acl` so downstream
      tooling can see which OIDs were present without us claiming we know
      what they meant.
    - Keep the verdict at `Structural`. Specifically: do NOT modify
      `src/recipe/registry/` (the slice contract forbids touching it),
      and the `verify_with_policy` path continues to refuse
      `--require-touch` / `--require-biometric` enforcement with a
      clear error citing this research doc.

The promotion path to `Strong` is documented but not taken: when fixtures
arrive in `tests/fixtures/apple_se/`, the dump test in that README will
let a future iteration map bit positions to ACL meanings, the
`SepAclFlags` fields can be filled in, and the recipe registry entry's
`hardware_bound: BindingStrength::Structural` (currently set in
`src/recipe/registry/mod.rs` line ~216) can be flipped to `Strong` in a
follow-up slice that is allowed to touch the registry.

## Conclusion

The SEP ACL bit layout for Apple `SecKeyCreateAttestation` leaf
certificates is not publicly recoverable from current Apple open-source
drops (`Apple-FOSS-Mirror/Security` and `apple-oss-distributions/Security`
as of 2026-05-04). The only documented attestation OID, `1.2.840.113635.100.10.1`,
is treated by Apple's own trust evaluator as a presence-only marker
(`kSecPolicyCheckLeafMarkerOidWithoutValueCheck`); no source file in
either drop describes what bytes go inside it, and the construction code
lives in the closed-source AppleKeyStore / SEP firmware path. The Apple
SE recipe's `hardware_bound` verdict therefore stays at `Structural`
until hardware fixtures land in `tests/fixtures/apple_se/` and a future
slice maps the bits empirically.

## Stage E.6 hypothesis: SPKI binding upgrades Structural to Strong

The Stage B verdict ceiling (`Structural`) was set by the unrecoverable
SEP ACL bit layout. Stage E.6 introduces an orthogonal axis that does
upgrade to `Strong` without needing to decode any SEP property byte:
**bind the leaf cert SPKI to a caller-supplied pubkey**.

### Hypothesis
`SecKeyCreateAttestation`'s leaf certificate carries the
**SE-attested key's public key** in its `subjectPublicKeyInfo`. So if the
caller already knows the pubkey of the SE-bound key (e.g. via Secretive's
`ssh-ed25519 ...` line, or an `spki:<b64>` fingerprint of the user's
SSH/agent key) and that pubkey matches the leaf SPKI, then a successfully
chained attestation proves: "the SE produced a key whose public half is
exactly this pubkey". That is hardware-backing for a named pubkey, which
is the Strong claim we want.

### Wire-up
A new predicate `RequiredPredicate::LeafSpkiBindsToCallerPubkey` is
satisfied iff:
1. `cfg.require_pubkey_matches` is `Some(_)` (else fail closed; granting
   Strong without a binding target is meaningless).
2. The most recent successful `X509Chain` op output has a leaf cert
   whose DER-encoded `SubjectPublicKeyInfo` matches the caller's
   `RequiredPubkey` (`Spki` / `SshLine` / `SshFingerprintSha256`).

The (`apple_se`, `HardwareBoundStrong`) verdict registry entry chains
this predicate after the `apple-app-attestation-root`-anchored chain,
so chain-validation precedes binding. Verifier picks `Strong` iff the
caller passed `--require-pubkey-matches` AND the bundle was packed
`--claim-strong`; otherwise it falls back to the existing Structural
recipe.

### Failure modes (all close the gate)
- Caller forgets `--require-pubkey-matches` and bundle claims Strong:
  predicate fails with explicit `not supplied` error.
- Caller passes the wrong pubkey: predicate fails with `does not match`.
- Real-hardware fixture: if Apple ever changed the leaf SPKI semantics,
  the predicate would simply fail and the user would fall back to
  Structural via the default proof_kind selection. No path produces a
  false-positive Strong.

### Defence-in-depth note
This claim is independent of the SEP ACL bit layout: it does not assert
"presence required" or any UV/UP, only "this pubkey is on SE hardware".
Future ACL decoding will layer additional Strong-conditional predicates
(presence, biometry) on top of the SPKI binding without invalidating it.
