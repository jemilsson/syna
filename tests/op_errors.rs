//! M5 -- per-op error contracts (framework only this slice).
//!
//! Every Op variant's `execute()` failure must produce an Error whose
//! Display includes (a) the op index, (b) the op kind name, and
//! (c) a specific failure reason. Each `OpErrorCase` declares a
//! malformed input for one op kind plus a regex the resulting error
//! message must match.
//!
//! Slice 1 lands the actual ops AND populates `OP_ERROR_CASES`. Until
//! then the case list is empty and the test passes trivially.

#[allow(dead_code)]
pub struct OpErrorCase {
    pub op_kind: &'static str,
    pub malformed_input: &'static [u8],
    /// Regex (anchored implicitly via `Regex::is_match`) the op's
    /// resulting error string must match. MUST mention op index, op
    /// kind, and a reason fragment.
    pub expect_message_regex: &'static str,
}

pub static OP_ERROR_CASES: &[OpErrorCase] = &[];

#[test]
fn op_errors_are_specific() {
    if OP_ERROR_CASES.is_empty() {
        eprintln!(
            "op_errors_are_specific: no cases registered yet (slice 1 wires the Op enum + cases)."
        );
        return;
    }
    // Slice 1 will replace this loop body with: parse a recipe-of-one
    // containing this op, run the interpreter against the malformed
    // input, capture the Error, assert its Display matches the regex.
    panic!(
        "OP_ERROR_CASES is non-empty but the executor is not wired yet; \
         slice 1 must add the execution code path here."
    );
}
