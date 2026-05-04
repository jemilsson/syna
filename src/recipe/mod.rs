//! Op-recipe v2: declarative attestation verification recipes.
//!
//! Stage E.5 (this slice) lands ONLY the registry + integrity scaffolding
//! (mitigation harness M2/M3 plus framework for M1/M4/M5/M6). The op
//! interpreter and per-family recipes themselves arrive in subsequent
//! slices and are gated by the harness in `tests/`.
//!
//! See `docs/recipe-mitigations.md` for the full mitigation contract and
//! the M-numbered tests under `tests/`.

pub mod ops;
pub mod registry;
