# Syna security review — 2026-06

Multi-agent review of the attestation verifier (15 subsystems, adversarial
verification). This file records what was fixed and what remains open. The
**open** items are behavior-changing and were deliberately left for a
maintainer decision rather than applied automatically.

## Threat model

The attacker fully controls the `.syna` bundle bytes and every key/cert/op
inside it. They do **not** control the compiled-in trust roots or the policy
flags (`--require-*`, `--allow-unknown-recipe`). The cardinal sin is any path
that yields `trusted=true` for an attestation that is forged, not anchored,
signature-invalid, expired, denylisted, algorithm-downgraded, or where the
attested key is not the key being authorized.

## Fixed in this pass

| Severity | Issue | Location | Fix |
|----------|-------|----------|-----|
| Critical | Trust-anchor confusion: a self-signed leaf whose subject **DN** collides with a bundled root's DN was accepted as that root (`same_subject` compared DN bytes, not the key), then self-verified with the attacker's own key. Yields a forged Strong attestation for any software key. | `chain.rs:49-56` (`build_and_verify`); duplicated in `tpm2/ek.rs:150-179` (`aki_walk`) | Anchor by full-certificate DER identity (`chain::is_trusted_root`); deleted the DN-only `same_subject` helpers; 3 regression tests in `chain.rs`. |
| Critical | SmartCard-HSM empty-predicate bypass: any `.syna` bundle with `family=smartcard_hsm` reaches `execute_bundle`, hits `REQ_SMARTCARD_HSM_STRUCTURAL { required: &[] }`, and returns `trusted=true` with **zero** CVC verification. The real verifier (`smartcard_hsm::verify_chain`) was never on the bundle path. | `recipe/registry/mod.rs:480`; `recipe/interp.rs`; `main.rs:701` | Route `smartcard_hsm` bundles to `verify_chain` at the top of `execute_bundle` (fail-closed on payload mismatch); regression test. Registry entry kept (verify_chain depends on it). |
| Low | EK leaf certificate validity window not checked on the AKI-walk fallback (only the primary `build_and_verify` path checked it). | `tpm2/ek.rs` `aki_walk` | Added `check_validity(leaf, at)?` before the walk loop. |
| Low | `validate_der_cert` panics on short buffers with multi-byte DER length tags (`0x83`/`0x84`). | `export.rs:210-242` | Length guards + boundary tests. |
| Low | Unchecked ASN.1 slice indexing on attacker-fetched intermediates; no cap on AIA URL count; an inert `matches!` test statement. | `aia.rs` | `.get(..)?` bounds; `.take(4)` URL cap; `assert!`-wrapped test. |
| Low | `to_der().unwrap_or_default()` silently substitutes empty bytes on encode failure. | `apple_se.rs:207-210` | `?`-propagate. |
| Low | Dead `if let Value::Object` details branch (details is `Null`) silently drops `leaf_chr`/`leaf_car`/`chain_depth`; dead `pub fn verify`; dead `which()` helper. | `smartcard_hsm.rs`, `export.rs` | `json!` direct build; removed dead code. |

All of the above pass `nix flake check` (clippy `-D warnings`, fmt, nextest, NixOS VM tests).

## Open — needs a maintainer decision (behavior-changing)

Root cause for C1/C2/H1/H2: `main.rs:701` routes **every** `.syna` bundle
straight to `recipe::interp::execute_bundle` (predicate-only). Cross-cutting
checks that live in the native v1 verifiers are therefore silently absent on the
bundle path — which is the README's headline path
(`syna alice.syna --require-pubkey-matches …`).

### Critical

- **C-pubkey (H1): `--require-pubkey-matches` is silently ignored on the bundle
  path** for `yubikey_piv`, `openpgp`, `fido_sk`, `nitrokey_fido`, `tpm2`,
  `yubihsm`, `u2f`, `android_key`. The `LeafSpkiBindsToCallerPubkey` predicate
  is present in exactly one registry entry (`REQ_APPLE_SE_STRONG`,
  `registry/mod.rs:451`). Native verifiers enforce it as a post-step
  (`yubikey_piv.rs:265`, `openpgp.rs:325`, `fido.rs:754`, `tpm2.rs:232`,
  `apple_se.rs:199`) but those run only for raw inputs via `dispatch()`. Effect:
  an attacker presents any genuine attestation and it is accepted as proof for
  an unrelated key. Defeats the core promise with no forgery.
  - Fix options: (a) route `.syna` bundles through the per-family verifiers
    (which already enforce the binding) instead of `execute_bundle` directly;
    or (b) enforce `require_pubkey_matches` cross-cuttingly in `execute_bundle`
    with per-family attested-key extraction (leaf SPKI for X.509 families,
    authData COSE key for FIDO, certified user key for TPM). Consult the advisor
    on (a) vs (b) before implementing.

- **C-rpid (C1): FIDO2 `rpIdHash` not enforced on the bundle path.** The check
  exists only in `fido.rs:669-677` (native path). `REQ_FIDO_SK_STRONG` /
  `REQ_NITROKEY_FIDO_STRONG` lack any rpIdHash predicate, and no op compares it.
  A credential enrolled for an attacker origin verifies as trusted. Fix: add a
  `WebauthnRpIdHashEquals { expected: SHA256("ssh:") }` predicate + op, or
  enforce in `execute_bundle` for FIDO families.

- **C-appid (C2): U2F `application_param` (appId) not enforced.** U2F is
  bundle-only. `REQ_U2F_STRUCTURAL` has only `ChainTerminatesIn` +
  `HasOp(signature_verify)`; bytes `1..33` of `objects[1]` (the appId hash) are
  never compared to `SHA256("ssh:")`. A device enrolled for `evil.com` yields
  trusted.

### High

- **H2: `smartcard_hsm::verify_chain` never reads `cfg.require_pubkey_matches`.**
  Note the C-pubkey cross-cutting fix would *not* cover smartcard (it is rerouted
  to `verify_chain`); fix inside `verify_chain` by comparing `chain[0].pubkey_q`
  (brainpoolP256r1 SPKI) to the caller key.
- **H3: `syna tpm2` subcommand always exits 0** (`main.rs:987-997`) even when
  untrusted / pubkey mismatch — route through `emit()`.

### Medium

- **M1: `syna fido-sk` / `nitrokey-fido` skip the capability gate and `policy_ok`
  exit check** (`main.rs:939,964` call `emit_report`, not `emit`). `--require-capability` is ignored.
- **M2: `LeafSpkiBindsToCallerPubkey` always fails for `ssh-…` line and
  `SHA256:` fingerprint formats** (`interp.rs:194` passes `None` for the SSH
  line). Only raw-SPKI `--require-pubkey-matches` can match, so even Apple SE
  Strong is unusable with the common formats. Derive an SSH line from the leaf
  SPKI and pass `Some(line)`.

### Low / robustness / verdict tightening

- FIDO bundle silently accepts an empty challenge when `fido_challenge` is
  omitted (`bundle.rs:841-847` `unwrap_or_default`) — replay risk; make it an error.
- `--at` flag declared but never wired into `cfg.at` (`main.rs:20`).
- AIA: DNS-rebinding TOCTOU between `ssrf_guard` and `ureq` (`aia.rs:293-313`);
  `export.rs` hardcodes `no_online=false`, bypassing `--no-online`.
- Android: Strong uses `attestation_security_level` rather than
  `keymaster_security_level` (`android_key.rs:106`); `attestationChallenge`
  parsed but never bound to a caller nonce.
- Apple SE: `require_touch`/`require_biometric` gate on OID presence only (ACL
  bits undecoded) — should force `policy_ok=false`; named-set matches any subject
  containing `apple` (`roots/mod.rs:122`).
- TPM2: `verify_bundle` never enforces ActivateCredential (AK-to-EK binding
  unproven; verdict is Structural so labeling is honest, but consider a
  `binding_proven` note + wiring the Strong path under `--strict-tpm-binding`);
  `TpmActivateCredential` op discards the EK SPKI (`ops.rs:508`); SHA-1 `nameAlg`
  accepted in `public::name()` (gate behind a default-off flag).
- `allow_unknown_recipe` sets `trusted=true` with no predicate enforcement
  (opt-in, default off) — consider `trusted=false` informational mode.
- `family_from_str` wildcard maps unknown families to `Tpm2` (`interp.rs:50`),
  mislabeling future families; make it a hard error.

### Test gaps

The recipe-equivalence corpus is all `Trusted` outcomes; there are no negative
fixtures proving a forged root, missing `signature_verify`, AAGUID mismatch,
tampered `TPMS_ATTEST`, wrong rpIdHash, or `require_pubkey_matches` mismatch is
rejected. Adding these would have caught C1/H1 and is the highest-leverage
follow-up.

## Coverage note

`roots-build`, `support` (`age`/`ssh`/`json`/`oids`/`error`), and `openpgp-yubi`
review units could not be re-run due to transient server-side rate limits;
`roots/mod.rs` was reviewed manually (no new criticals). These remain the only
incompletely-reviewed subsystems.
