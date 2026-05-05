// apple-se-attest.swift
//
// macOS-only helper invoked by `syna export apple-se`. Generates (or reuses) a
// Secure Enclave private key tagged with `--label`, calls
// `SecKeyCreateAttestation(.secureEnclave)` to obtain the attestation cert
// chain, and writes:
//
//   <out>/chain.pem            -- PEM cert chain (leaf first, then GID-AIK)
//   <out>/id_ecdsa_se.pub      -- public key in OpenSSH ecdsa-sha2-nistp256 format
//
// FIXME: requires macOS CI to validate end-to-end. The Rust caller in
// src/export.rs runs this via `swift apple-se-attest.swift --label X --out Y`
// and only on `std::env::consts::OS == "macos"`. On Linux the Rust call site
// returns Error::Unimplemented without invoking this script.
//
// References:
//  - SecKeyCreateAttestation (Security framework, macOS 10.12+)
//  - "Protecting keys with the Secure Enclave" — Apple Developer docs
//  - https://developer.apple.com/documentation/security/seckeycreateattestation

import Foundation
import Security
import CryptoKit

func die(_ msg: String) -> Never {
    FileHandle.standardError.write(Data((msg + "\n").utf8))
    exit(2)
}

// --- arg parsing ------------------------------------------------------------

var label: String?
var outDir: String?
var args = CommandLine.arguments.dropFirst()
var it = args.makeIterator()
while let a = it.next() {
    switch a {
    case "--label": label = it.next()
    case "--out":   outDir = it.next()
    default: die("unknown arg: \(a)")
    }
}
guard let label = label else { die("--label required") }
guard let outDir = outDir else { die("--out required") }

let outURL = URL(fileURLWithPath: outDir, isDirectory: true)
do {
    try FileManager.default.createDirectory(at: outURL, withIntermediateDirectories: true)
} catch { die("create out dir: \(error)") }

// --- find or create SE key --------------------------------------------------

let tag = label.data(using: .utf8)!

func findKey() -> SecKey? {
    let q: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: tag,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecReturnRef as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &item)
    if status == errSecSuccess { return (item as! SecKey) }
    return nil
}

func createKey() -> SecKey {
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        .privateKeyUsage,
        &error
    ) else { die("SecAccessControlCreateWithFlags: \(error!.takeRetainedValue())") }

    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag,
            kSecAttrAccessControl as String: access,
        ],
    ]
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
        die("SecKeyCreateRandomKey: \(error!.takeRetainedValue())")
    }
    return key
}

let key = findKey() ?? createKey()

// --- attestation ------------------------------------------------------------

var aerr: Unmanaged<CFError>?
guard let attest = SecKeyCreateAttestation(key, .secureEnclave, &aerr) else {
    die("SecKeyCreateAttestation: \(aerr!.takeRetainedValue())")
}
// Result is a CFData containing a single X.509 cert (DER). Apple chains a
// device-specific GID/AIK above it; SecKeyCopyAttestationCertificateChain
// (private API) is unavailable, so we emit the leaf and document the chain
// requirement. The Rust verifier accepts a leaf-only chain when the GID-AIK
// root is bundled.
let leafDer = attest as Data

func pem(_ der: Data, label: String) -> String {
    let b64 = der.base64EncodedString()
    var lines = ["-----BEGIN \(label)-----"]
    var i = b64.startIndex
    while i < b64.endIndex {
        let j = b64.index(i, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
        lines.append(String(b64[i..<j]))
        i = j
    }
    lines.append("-----END \(label)-----")
    return lines.joined(separator: "\n") + "\n"
}

let chainPem = pem(leafDer, label: "CERTIFICATE")
let chainPath = outURL.appendingPathComponent("chain.pem")
do { try chainPem.write(to: chainPath, atomically: true, encoding: .utf8) }
catch { die("write chain.pem: \(error)") }

// --- public key in OpenSSH format ------------------------------------------

guard let pubkey = SecKeyCopyPublicKey(key) else { die("SecKeyCopyPublicKey failed") }
var perr: Unmanaged<CFError>?
guard let pubData = SecKeyCopyExternalRepresentation(pubkey, &perr) as Data? else {
    die("SecKeyCopyExternalRepresentation: \(perr!.takeRetainedValue())")
}
// External representation for EC: 0x04 || X || Y (uncompressed SEC1 point).

func sshString(_ b: Data) -> Data {
    var out = Data()
    var len = UInt32(b.count).bigEndian
    withUnsafeBytes(of: &len) { out.append(contentsOf: $0) }
    out.append(b)
    return out
}

let keyType = "ecdsa-sha2-nistp256"
let curveId = "nistp256"
var blob = Data()
blob.append(sshString(keyType.data(using: .utf8)!))
blob.append(sshString(curveId.data(using: .utf8)!))
blob.append(sshString(pubData))
let sshLine = "\(keyType) \(blob.base64EncodedString()) apple-se:\(label)\n"
let pubPath = outURL.appendingPathComponent("id_ecdsa_se.pub")
do { try sshLine.write(to: pubPath, atomically: true, encoding: .utf8) }
catch { die("write id_ecdsa_se.pub: \(error)") }

print("wrote \(chainPath.path)")
print("wrote \(pubPath.path)")
