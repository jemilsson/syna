//! Op-recipe v2 architecture: small typed verification primitives ("ops") that
//! family-specific recipes compose into a single execution sequence.
//!
//! Slice 1 (this commit) ships only the op vocabulary + per-op unit tests; the
//! interpreter, registry, bundle integration, and family migrations land in
//! later slices.

pub mod ops;
