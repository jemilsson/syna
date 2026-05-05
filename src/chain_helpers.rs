//! Shared X.509 chain helpers used by family verifiers.
//!
//! Two helpers live here:
//!
//! * [`decode_cert_to_der`] -- accept either PEM or raw DER cert bytes and
//!   return canonical DER. Used by family verifiers that accept either
//!   wire form on the leaf input.
//! * [`build_x509_chain_recipe`] -- construct the canonical
//!   `(objects, ops)` pair for a leaf-and-intermediates X.509 chain
//!   recipe, with `Op::X509Chain` at op index 0 and the leaf DER at
//!   object index 0 followed by intermediates at 1..N.
//!
//! Both helpers preserve the exact behavior previously inlined in
//! `yubihsm.rs` and `android_key.rs`. The `label` argument to
//! `decode_cert_to_der` is used verbatim in error messages so callers
//! pass family-qualified labels (e.g. `"yubihsm leaf"`,
//! `"android-key leaf"`) to keep error strings stable.
//!
//! Recipe-hash stability: object indices, op order, and `to_root_set`
//! string contents are the inputs to `compute_recipe_hash`. This module
//! preserves all three.

use crate::recipe::ops::{ObjectRef, Op};
use crate::Error;
use der::{Decode, DecodePem, Encode};
use x509_cert::Certificate;

/// Accept either PEM or raw DER cert input; return DER bytes.
///
/// `label` is embedded verbatim in error messages, e.g. passing
/// `"yubihsm leaf"` produces `"yubihsm leaf PEM: ..."` on PEM parse
/// failure. Callers should pass family-qualified labels to keep error
/// text stable across refactors.
pub fn decode_cert_to_der(bytes: &[u8], label: &str) -> Result<Vec<u8>, Error> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if s.contains("BEGIN CERTIFICATE") {
            let cert = Certificate::from_pem(bytes)
                .map_err(|e| Error::Parse(format!("{label} PEM: {e}")))?;
            return cert
                .to_der()
                .map_err(|e| Error::Parse(format!("{label} re-encode DER: {e}")));
        }
    }
    // Validate it parses as DER.
    let _ = Certificate::from_der(bytes)
        .map_err(|e| Error::Parse(format!("{label} DER: {e}")))?;
    Ok(bytes.to_vec())
}

/// Build the canonical `(objects, ops)` pair for an X.509 chain recipe.
///
/// Layout:
///   * `objects[0]` = leaf DER
///   * `objects[1..=N]` = intermediates in input order
///   * `ops[0]` = `Op::X509Chain { leaf: ObjectRef(0), intermediates:
///     [ObjectRef(1)..ObjectRef(N)], to_root_set }`
///
/// Each cert is parsed via `Certificate::from_der` to fail fast on junk.
/// `label_prefix` is used for error messages on parse failure (e.g.
/// `"yubihsm"` -> `"yubihsm leaf DER: ..."`).
///
/// Callers that need additional ops (e.g. `Op::X509ExtensionPresent`)
/// should append to the returned `Vec<Op>` after this returns.
pub fn build_x509_chain_recipe(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    to_root_set: &str,
    label_prefix: &str,
) -> Result<(Vec<Vec<u8>>, Vec<Op>), Error> {
    let _ = Certificate::from_der(leaf_der)
        .map_err(|e| Error::Parse(format!("{label_prefix} leaf DER: {e}")))?;
    for (i, der) in intermediates_der.iter().enumerate() {
        let _ = Certificate::from_der(der)
            .map_err(|e| Error::Parse(format!("{label_prefix} intermediates[{i}] DER: {e}")))?;
    }

    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(1 + intermediates_der.len());
    objects.push(leaf_der.to_vec());
    let mut intermediate_refs = Vec::with_capacity(intermediates_der.len());
    for (i, der) in intermediates_der.iter().enumerate() {
        let idx: u32 = (1 + i).try_into().expect("intermediate index fits u32");
        intermediate_refs.push(ObjectRef(idx));
        objects.push(der.clone());
    }
    let ops = vec![Op::X509Chain {
        leaf: ObjectRef(0),
        intermediates: intermediate_refs,
        to_root_set: to_root_set.into(),
    }];
    Ok((objects, ops))
}
