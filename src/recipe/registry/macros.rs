//! Reserved for the proc-macro / build.rs that will compute recipe
//! canonical hashes at compile time once the registry has real entries.
//!
//! Stage E.5 ships nothing here: `super::compute_recipe_hash` runs at
//! test time and is sufficient for the empty registry. A later slice
//! (likely the same one that lands the first non-trivial recipe) will
//! either grow this module into a `proc_macro` crate or add a
//! workspace-level `build.rs` step. Consumers must continue to call
//! `super::compute_recipe_hash` so the hash function remains a single
//! source of truth.
