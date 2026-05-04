# Apple SE attestation fixtures

This directory accepts real Apple Secure Enclave attestation captures so the
verifier can be exercised against actual hardware-produced chains rather than
only synthetic rcgen certificates.

## Format

A fixture is a PEM bundle file (`*.pem`) containing the leaf cert first,
followed by any intermediates produced by `SecKeyCreateAttestation`. A real
Secretive export is the canonical source. Place files here as e.g.:

    tests/fixtures/apple_se/secretive-userpresence.pem
    tests/fixtures/apple_se/secretive-biometryany.pem
    tests/fixtures/apple_se/secretive-biometrycurrentset.pem
    tests/fixtures/apple_se/secretive-devicepasscode.pem
    tests/fixtures/apple_se/secretive-none.pem

The filename suffix encodes the `SecAccessControlCreateFlags` set on the key
when it was created, so we can later round-trip-verify decoded ACL bits
against the ground truth.

## Capture script

On a Mac with Xcode tools installed, the following Swift snippet creates an
SE-backed key with the requested ACL and exports its attestation chain:

```swift
import Security
import Foundation
let flags: SecAccessControlCreateFlags = [.privateKeyUsage, .userPresence]
var err: Unmanaged<CFError>?
let access = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &err)!
let attrs: [String: Any] = [
    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    kSecAttrKeySizeInBits as String: 256,
    kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: false,
        kSecAttrAccessControl as String: access,
    ],
]
let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err)!
let sik = SecKeyCopyAttestationKey(.secureEnclave, &err)!
let leaf = SecKeyCreateAttestation(sik, key, &err)! as Data
print(leaf.base64EncodedString())
```

Convert the DER blob output to PEM with `openssl x509 -in leaf.der -inform DER`
and concatenate the SIK certificate and Apple App Attestation Root CA.

## Ground truth for ACL bit decoding

When fixtures arrive, run `cargo test --features apple_se,acl_research -- \
    --ignored apple_se_acl_capture_dump` to print every Apple OID extension
and its raw octet-string contents in hex. Comparing across the matrix above
should reveal which extension and which byte/bit positions encode each
`SecAccessControlCreateFlags` value, at which point the `SepAclFlags`
decoder in `src/apple_se.rs` can be promoted from `Unknown` to typed bits
and the verdict bumped from `Structural` to `Strong`.
