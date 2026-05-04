use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct JsonReport<'a> {
    pub schema_version: u32,
    pub family: &'a str,
    pub trusted: bool,
    pub policy_ok: bool,
    pub details: &'a serde_json::Value,
    pub errors: &'a [String],
}

pub const SCHEMA_VERSION: u32 = 1;
