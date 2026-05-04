//! Op-recipe v2 architecture: small typed verification primitives ("ops") that
//! family-specific recipes compose into a single execution sequence.
//!
//! Slice 1 (`ops`) ships the op vocabulary + per-op unit tests.
//! Stage E.5 (`registry` + tests/recipe_*.rs) ships the mitigation harness
//! (M1-M6 per the plan). The interpreter, the per-family recipes, and the
//! v1->v2 family migrations arrive in later slices.
//!
//! See `docs/recipe-mitigations.md` for the full mitigation contract.

pub mod interp;
pub mod ops;
pub mod registry;
