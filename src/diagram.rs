//! Mermaid diagram generation, GitHub Markdown summaries, and pure-Rust
//! SVG / Unicode / ASCII terminal rendering (via `mmdflux`).

use crate::enforce::{EnforceItemReport, EnforceReport};
use crate::key_policy::{ClassicalAlg, KeyClass, KeyInfo};
use crate::{AttestationReport, Error, Family};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Output rendering format for generated Mermaid diagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagramFormat {
    /// Raw Mermaid flowchart source (`flowchart TD ...`).
    Mermaid,
    /// Standalone SVG vector image rendered in pure Rust.
    Svg,
    /// Pretty Unicode box-drawing terminal diagram.
    Unicode,
    /// Plain ASCII terminal diagram.
    Ascii,
}

/// Render Mermaid source into the requested [`DiagramFormat`].
///
/// [`DiagramFormat::Mermaid`] always succeeds, even when the `diagrams` Cargo
/// feature is disabled.
pub fn render_mermaid(mermaid: &str, format: DiagramFormat) -> Result<String, Error> {
    match format {
        DiagramFormat::Mermaid => Ok(mermaid.to_string()),
        #[cfg(feature = "diagrams")]
        DiagramFormat::Svg => mmdflux::render_diagram(
            mermaid,
            mmdflux::OutputFormat::Svg,
            &mmdflux::RenderConfig::default(),
        )
        .map_err(|e| Error::Parse(format!("diagram render (svg): {e}"))),
        #[cfg(feature = "diagrams")]
        DiagramFormat::Unicode => mmdflux::render_diagram(
            mermaid,
            mmdflux::OutputFormat::Text,
            &mmdflux::RenderConfig::default(),
        )
        .map_err(|e| Error::Parse(format!("diagram render (unicode): {e}"))),
        #[cfg(feature = "diagrams")]
        DiagramFormat::Ascii => mmdflux::render_diagram(
            mermaid,
            mmdflux::OutputFormat::Ascii,
            &mmdflux::RenderConfig::default(),
        )
        .map_err(|e| Error::Parse(format!("diagram render (ascii): {e}"))),
        #[cfg(not(feature = "diagrams"))]
        DiagramFormat::Svg | DiagramFormat::Unicode | DiagramFormat::Ascii => {
            Err(Error::Unimplemented(
                "SVG/terminal rendering requires the `diagrams` Cargo feature; use `--format mermaid`",
            ))
        }
    }
}

const MAX_LABEL_LINE_LEN: usize = 64;

fn sanitize_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        let mapped = match ch {
            '"' => '\'',
            '[' | '{' => '(',
            ']' | '}' => ')',
            '|' => '/',
            '<' | '>' => ' ',
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        };
        if mapped == ' ' {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    let trimmed = out.trim();
    if trimmed.chars().count() > MAX_LABEL_LINE_LEN {
        let prefix: String = trimmed.chars().take(MAX_LABEL_LINE_LEN - 3).collect();
        format!("{prefix}...")
    } else {
        trimmed.to_string()
    }
}

fn format_node_label(lines: &[String]) -> String {
    lines
        .iter()
        .map(|l| sanitize_label(l))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("<br/>")
}

fn family_display(family: Family) -> &'static str {
    match family {
        Family::YubikeyPiv => "YubiKey PIV",
        Family::OpenPgp => "OpenPGP Card",
        Family::FidoSk => "FIDO2-SK",
        Family::NitrokeyFido => "Nitrokey FIDO",
        Family::Tpm2 => "TPM 2.0",
        Family::U2f => "FIDO U2F",
        Family::YubiHsm => "YubiHSM 2",
        Family::SmartCardHsm => "SmartCard-HSM",
        #[cfg(feature = "apple_se")]
        Family::AppleSecureEnclave => "Apple Secure Enclave",
        #[cfg(feature = "android_key")]
        Family::AndroidKey => "Android Keystore",
    }
}

fn default_vendor_root_label(family: Family) -> &'static str {
    match family {
        Family::YubikeyPiv => "Yubico PIV Root CA",
        Family::OpenPgp => "Yubico / Nitrokey OpenPGP Root",
        Family::FidoSk => "FIDO2 Vendor Attestation Root",
        Family::NitrokeyFido => "Nitrokey / SoloKeys FIDO Root",
        Family::Tpm2 => "TPM 2.0 Vendor EK Root",
        Family::U2f => "FIDO U2F Attestation Root",
        Family::YubiHsm => "Yubico Unified Attestation Root",
        Family::SmartCardHsm => "CardContact SRCA Root",
        #[cfg(feature = "apple_se")]
        Family::AppleSecureEnclave => "Apple App Attestation Root",
        #[cfg(feature = "android_key")]
        Family::AndroidKey => "Google Hardware Attestation Root",
    }
}

fn extract_root_label(report: &AttestationReport) -> String {
    let details = &report.details;
    if let Some(root_used) = details.get("root_used").and_then(|v| v.as_str()) {
        if !root_used.trim().is_empty() {
            return format!("Vendor Root ({root_used})");
        }
    }
    if let Some(ek_info) = details.get("ek_info") {
        let mfg = ek_info
            .get("manufacturer")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty());
        if let Some(mfg) = mfg {
            return format!("TPM EK Root ({mfg})");
        }
    }
    if let Some(issuer) = details.get("issuer").and_then(|v| v.as_str()) {
        if !issuer.trim().is_empty() {
            return issuer.to_string();
        }
    }
    if let Some(car) = details.get("leaf_car").and_then(|v| v.as_str()) {
        if !car.trim().is_empty() {
            return format!("SRCA / Issuer ({car})");
        }
    }
    default_vendor_root_label(report.family).to_string()
}

fn format_firmware_value(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(arr) = val.as_array() {
        let nums: Vec<String> = arr
            .iter()
            .filter_map(|n| n.as_u64().map(|v| v.to_string()))
            .collect();
        if !nums.is_empty() {
            return Some(nums.join("."));
        }
    }
    None
}

fn extract_hardware_meta(report: &AttestationReport) -> Vec<String> {
    let mut lines = Vec::new();
    let d = &report.details;

    if let Some(fw) = d
        .get("policy")
        .and_then(|p| p.get("firmware"))
        .and_then(format_firmware_value)
        .or_else(|| d.get("firmware").and_then(format_firmware_value))
    {
        lines.push(format!("FW {fw}"));
    }

    if let Some(serial) = d
        .get("policy")
        .and_then(|p| p.get("serial"))
        .or_else(|| d.get("serial"))
    {
        if let Some(n) = serial.as_u64() {
            lines.push(format!("SN {n}"));
        } else if let Some(s) = serial.as_str().filter(|s| !s.trim().is_empty()) {
            lines.push(format!("SN {s}"));
        }
    }

    if let Some(slot) = d
        .get("policy")
        .and_then(|p| p.get("slot"))
        .and_then(|v| v.as_u64())
    {
        lines.push(format!("Slot 0x{slot:02x}"));
    }

    if let Some(aaguid) = d
        .get("aaguid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        let short = if aaguid.len() > 16 {
            format!("{}...", &aaguid[..16])
        } else {
            aaguid.to_string()
        };
        lines.push(format!("AAGUID {short}"));
    }

    if let Some(ek_info) = d.get("ek_info") {
        let model = ek_info
            .get("model")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty());
        let ver = ek_info
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty());
        match (model, ver) {
            (Some(m), Some(v)) => lines.push(format!("Model {m} ({v})")),
            (Some(m), None) => lines.push(format!("Model {m}")),
            (None, Some(v)) => lines.push(format!("Version {v}")),
            (None, None) => {}
        }
    }

    if let Some(sec_lvl) = d
        .get("attestation_security_level_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        lines.push(format!("Level: {sec_lvl}"));
    }

    if report.fips_attested {
        lines.push("FIPS: attested".to_string());
    }

    lines
}

fn classical_alg_label(alg: &ClassicalAlg) -> String {
    match alg {
        ClassicalAlg::Rsa { bits } => format!("RSA-{bits} ({bits}b)"),
        ClassicalAlg::Ecc { bits, curve } => format!("{curve} ({bits}b)"),
    }
}

fn classical_alg_short(alg: &ClassicalAlg) -> String {
    match alg {
        ClassicalAlg::Rsa { bits } => format!("RSA-{bits}"),
        ClassicalAlg::Ecc { curve, .. } => curve.clone(),
    }
}

fn key_info_label(info: &KeyInfo) -> String {
    match &info.class {
        KeyClass::Classical(alg) => format!("Classical: {}", classical_alg_label(alg)),
        KeyClass::Hybrid { pq, classical } => {
            format!("Hybrid: {pq} + {}", classical_alg_label(classical))
        }
        KeyClass::PurePqc { alg } => format!("Pure PQ: {alg}"),
    }
}

fn append_class_defs(out: &mut String) {
    out.push_str(
        "    classDef verified fill:#dcfce7,stroke:#15803d,color:#14532d,stroke-width:2px\n",
    );
    out.push_str(
        "    classDef warn fill:#fef3c7,stroke:#b45309,color:#78350f,stroke-width:2px,stroke-dasharray:5 5\n",
    );
    out.push_str("    classDef fail fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d,stroke-width:2px\n");
    out.push_str("    classDef neutral fill:#f1f5f9,stroke:#475569,color:#0f172a\n");
}

fn report_status(report: &AttestationReport) -> &'static str {
    if !report.trusted || !report.policy_ok || !report.errors.is_empty() {
        "FAIL"
    } else if !report.key_policy_warnings.is_empty() {
        "WARN"
    } else {
        "PASS"
    }
}

/// Build a Mermaid `flowchart TD` visualizing an [`AttestationReport`],
/// including trust chain, hardware metadata, hybrid PQ/classical trust
/// boundary, and policy verdicts.
pub fn attestation_to_mermaid(report: &AttestationReport) -> String {
    let mut out = String::from("flowchart TD\n");

    let root_lines = vec!["Trust Root".to_string(), extract_root_label(report)];
    let _ = writeln!(out, "    Root[\"{}\"]", format_node_label(&root_lines));

    let mut leaf_lines = vec![family_display(report.family).to_string()];
    leaf_lines.extend(extract_hardware_meta(report));
    let _ = writeln!(out, "    Leaf[\"{}\"]", format_node_label(&leaf_lines));

    if report.trusted {
        out.push_str("    Root -->|\"verified chain\"| Leaf\n");
    } else {
        out.push_str("    Root -.->|\"untrusted\"| Leaf\n");
    }

    let key_info: Option<KeyInfo> = report
        .details
        .get("key_info")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let attestation_scope = report
        .details
        .get("attestation_scope")
        .and_then(|v| v.as_str());
    let is_hybrid_classical_only = attestation_scope == Some("classical_component_of_hybrid");

    let mut hybrid_split_emitted = false;
    let verdict_parent = if is_hybrid_classical_only {
        hybrid_split_emitted = true;
        let (pq_name, classical_full, classical_short) = match &key_info {
            Some(KeyInfo {
                class: KeyClass::Hybrid { pq, classical },
                ..
            }) => (
                pq.clone(),
                classical_alg_label(classical),
                classical_alg_short(classical),
            ),
            Some(other) => (
                "PQ Component".to_string(),
                other.description.clone(),
                "Classical".to_string(),
            ),
            None => (
                "PQ Component".to_string(),
                "Classical Component".to_string(),
                "Classical".to_string(),
            ),
        };

        let classical_lines = vec![
            format!("Classical: {classical_full}"),
            "ATTESTED".to_string(),
        ];
        let unattested_lines = vec!["Software / Composite Layer".to_string()];
        let pq_lines = vec![
            format!("PQ: {pq_name}"),
            "NOT hardware-attested".to_string(),
        ];
        let key_lines = vec![
            "Hybrid Key".to_string(),
            format!("{pq_name} + {classical_short}"),
        ];

        let _ = writeln!(
            out,
            "    Classical[\"{}\"]",
            format_node_label(&classical_lines)
        );
        let _ = writeln!(
            out,
            "    Unattested[\"{}\"]",
            format_node_label(&unattested_lines)
        );
        let _ = writeln!(out, "    Pq[\"{}\"]", format_node_label(&pq_lines));
        let _ = writeln!(out, "    Key[\"{}\"]", format_node_label(&key_lines));

        if report.trusted {
            out.push_str("    Leaf -->|\"hardware-attested\"| Classical\n");
        } else {
            out.push_str("    Leaf -.->|\"untrusted\"| Classical\n");
        }
        out.push_str("    Unattested -.->|\"NOT hardware-attested\"| Pq\n");
        out.push_str("    Classical -->|\"attested half\"| Key\n");
        out.push_str("    Pq -.->|\"unattested PQ\"| Key\n");
        "Key"
    } else if let Some(info) = &key_info {
        let key_lines = vec![key_info_label(info)];
        let _ = writeln!(out, "    Key[\"{}\"]", format_node_label(&key_lines));
        if report.trusted {
            out.push_str("    Leaf -->|\"hardware-attested\"| Key\n");
        } else {
            out.push_str("    Leaf -.->|\"untrusted\"| Key\n");
        }
        "Key"
    } else {
        "Leaf"
    };

    let status = report_status(report);
    let touch_str = format!(
        "Touch/UP: {}{}",
        if report.verdicts.presence.asserted {
            "ok"
        } else {
            "no"
        },
        if report.verdicts.presence.required {
            " (req)"
        } else {
            ""
        }
    );
    let uv_str = format!(
        "UV: {}{}",
        if report.verdicts.user_verification.asserted {
            "ok"
        } else {
            "no"
        },
        if report.verdicts.user_verification.required {
            " (req)"
        } else {
            ""
        }
    );
    let mut verdict_lines = vec![format!("Verdict: {status}"), touch_str, uv_str];
    if report.fips_attested {
        verdict_lines.push("FIPS: attested".to_string());
    }
    for w in report.key_policy_warnings.iter().take(2) {
        verdict_lines.push(format!("WARN: {w}"));
    }
    if report.key_policy_warnings.len() > 2 {
        verdict_lines.push(format!(
            "(+{} more warnings)",
            report.key_policy_warnings.len() - 2
        ));
    }
    for e in report.errors.iter().take(2) {
        verdict_lines.push(format!("ERR: {e}"));
    }
    if report.errors.len() > 2 {
        verdict_lines.push(format!("(+{} more errors)", report.errors.len() - 2));
    }

    let _ = writeln!(
        out,
        "    Verdict[\"{}\"]",
        format_node_label(&verdict_lines)
    );
    let _ = writeln!(out, "    {verdict_parent} --> Verdict");

    append_class_defs(&mut out);
    let root_leaf_class = if report.trusted { "verified" } else { "fail" };
    let _ = writeln!(out, "    class Root,Leaf {root_leaf_class}");
    if hybrid_split_emitted {
        let _ = writeln!(out, "    class Classical {root_leaf_class}");
        out.push_str("    class Unattested,Pq warn\n");
        out.push_str("    class Key neutral\n");
    } else if key_info.is_some() {
        let _ = writeln!(out, "    class Key {root_leaf_class}");
    }
    let verdict_class = match status {
        "PASS" => "verified",
        "WARN" => "warn",
        _ => "fail",
    };
    let _ = writeln!(out, "    class Verdict {verdict_class}");

    out
}

/// Render an [`AttestationReport`] as ready-to-paste GitHub Markdown with a
/// fenced Mermaid block and structured findings.
pub fn attestation_to_markdown(report: &AttestationReport) -> String {
    let status = report_status(report);
    let mut out = String::new();
    let _ = writeln!(out, "### Syna Attestation Report — {status}\n");
    let _ = writeln!(
        out,
        "- **Family:** `{}` | **Trusted:** `{}` | **Policy OK:** `{}` | **Touch/UP:** `{}` | **UV:** `{}`{}",
        family_display(report.family),
        report.trusted,
        report.policy_ok,
        if report.verdicts.presence.asserted {
            "ok"
        } else {
            "no"
        },
        if report.verdicts.user_verification.asserted {
            "ok"
        } else {
            "no"
        },
        if report.fips_attested {
            " | **FIPS:** `attested`"
        } else {
            ""
        }
    );
    out.push('\n');
    out.push_str("```mermaid\n");
    out.push_str(&attestation_to_mermaid(report));
    out.push_str("```\n");

    if report
        .details
        .get("attestation_scope")
        .and_then(|v| v.as_str())
        == Some("classical_component_of_hybrid")
    {
        out.push_str("\n#### Hybrid Post-Quantum Trust Boundary\n\n");
        out.push_str(
            "- Only the **classical** component is hardware-attested; the **post-quantum** component is **NOT hardware-attested** (software / composite layer).\n",
        );
    }

    let mut failures = Vec::new();
    if !report.trusted {
        failures.push("Attestation chain did not verify to a trusted vendor root.".to_string());
    }
    for e in &report.errors {
        failures.push(e.clone());
    }
    if !report.policy_ok && report.errors.is_empty() {
        failures.push("Policy checks failed.".to_string());
    }
    if !failures.is_empty() {
        out.push_str("\n#### Failure Reasons\n\n");
        for f in &failures {
            let _ = writeln!(out, "- {f}");
        }
    }

    if !report.key_policy_warnings.is_empty() {
        out.push_str("\n#### Warnings\n\n");
        for w in &report.key_policy_warnings {
            let _ = writeln!(out, "- {w}");
        }
    }

    out
}

/// Build a Mermaid `flowchart TD` visualizing a verification error so failed
/// single-key verifications still produce a diagnostic chart.
pub fn error_to_mermaid(target: &str, err: &Error) -> String {
    let mut out = String::from("flowchart TD\n");
    let target_lines = vec!["Target".to_string(), target.to_string()];
    let err_lines = vec!["Verdict: FAIL".to_string(), err.to_string()];
    let _ = writeln!(out, "    Target[\"{}\"]", format_node_label(&target_lines));
    let _ = writeln!(out, "    Verdict[\"{}\"]", format_node_label(&err_lines));
    out.push_str("    Target -.->|\"verification failed\"| Verdict\n");
    append_class_defs(&mut out);
    out.push_str("    class Target neutral\n");
    out.push_str("    class Verdict fail\n");
    out
}

/// Render a verification failure as ready-to-paste GitHub Markdown with a
/// fenced Mermaid diagram and the exact error reason.
pub fn error_to_markdown(target: &str, err: &Error) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### Syna Verification Report — FAIL\n");
    let _ = writeln!(out, "- **Target:** `{target}`");
    out.push('\n');
    out.push_str("```mermaid\n");
    out.push_str(&error_to_mermaid(target, err));
    out.push_str("```\n");
    out.push_str("\n#### Failure Reasons\n\n");
    let _ = writeln!(out, "- {err}");
    out
}

fn scope_owner_label(scope: &str, owner: &str) -> String {
    match scope {
        "ssh_user" => format!("SSH User: {owner}"),
        "ssh_host" => {
            let short = std::path::Path::new(owner)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| owner.to_string());
            format!("SSH Host: {short}")
        }
        "recipient" => format!("Recipient: {owner}"),
        other => format!("{other}: {owner}"),
    }
}

fn item_status_upper(status: &str) -> &'static str {
    match status {
        "allowed" => "ALLOWED",
        "warn" => "WARN",
        "revoked" => "REVOKED",
        "failed" => "FAILED",
        _ => "UNKNOWN",
    }
}

fn item_status_class(status: &str) -> &'static str {
    match status {
        "allowed" => "verified",
        "warn" => "warn",
        "revoked" | "failed" => "fail",
        _ => "neutral",
    }
}

fn format_item_evidence_meta(item: &EnforceItemReport) -> Vec<String> {
    let mut lines = Vec::new();
    let mut flags = Vec::new();
    if let Some(t) = item.touch_asserted {
        flags.push(if t { "Touch: ok" } else { "Touch: no" });
    }
    if let Some(uv) = item.uv_asserted {
        flags.push(if uv { "UV: ok" } else { "UV: no" });
    }
    if !flags.is_empty() {
        lines.push(flags.join(" / "));
    }
    if item.fips_attested {
        lines.push("FIPS: attested".to_string());
    }
    if let Some(comment) = &item.policy_override_comment {
        lines.push(format!("Override: {comment}"));
    }
    lines
}

/// Build a Mermaid `flowchart TD` visualizing an [`EnforceReport`].
pub fn enforce_to_mermaid(report: &EnforceReport) -> String {
    let mut out = String::from("flowchart TD\n");

    if report.items.is_empty() {
        let status = if report.ok { "PASS" } else { "FAIL" };
        let lines = vec![
            format!("Enforce Summary: {status}"),
            format!("users_written: {}", report.users_written),
            format!(
                "warnings: {}, revoked: {}, errors: {}",
                report.warnings.len(),
                report.revoked_keys.len(),
                report.errors.len()
            ),
        ];
        let _ = writeln!(out, "    Summary[\"{}\"]", format_node_label(&lines));
        append_class_defs(&mut out);
        let cls = if report.ok { "verified" } else { "fail" };
        let _ = writeln!(out, "    class Summary {cls}");
        return out;
    }

    let mut owners: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut verified_nodes: Vec<String> = Vec::new();
    let mut warn_nodes: Vec<String> = Vec::new();
    let mut fail_nodes: Vec<String> = Vec::new();
    let mut neutral_nodes: Vec<String> = Vec::new();

    for (idx, item) in report.items.iter().enumerate() {
        let owner_key = (item.scope.clone(), item.owner.clone());
        let owner_id = if let Some(&existing) = owners.get(&owner_key) {
            existing
        } else {
            let next = owners.len();
            owners.insert(owner_key, next);
            let owner_node = format!("O{next}");
            let owner_label = vec![scope_owner_label(&item.scope, &item.owner)];
            let _ = writeln!(
                out,
                "    {owner_node}[\"{}\"]",
                format_node_label(&owner_label)
            );
            neutral_nodes.push(owner_node);
            next
        };

        let owner_node = format!("O{owner_id}");
        let key_node = format!("K{idx}");
        let mut key_lines = vec![item.label.clone()];
        if let Some(ki) = &item.key_info {
            key_lines.push(key_info_label(ki));
        }
        let _ = writeln!(out, "    {key_node}[\"{}\"]", format_node_label(&key_lines));
        let _ = writeln!(out, "    {owner_node} --> {key_node}");
        neutral_nodes.push(key_node.clone());

        let status_node = format!("S{idx}");
        let mut status_lines = vec![item_status_upper(&item.status).to_string()];
        if let Some(detail) = &item.detail {
            status_lines.push(detail.clone());
        }
        let _ = writeln!(
            out,
            "    {status_node}[\"{}\"]",
            format_node_label(&status_lines)
        );
        match item_status_class(&item.status) {
            "verified" => verified_nodes.push(status_node.clone()),
            "warn" => warn_nodes.push(status_node.clone()),
            "fail" => fail_nodes.push(status_node.clone()),
            _ => neutral_nodes.push(status_node.clone()),
        }

        let is_hybrid_split = item.source == "attested"
            && item.attestation_scope.as_deref() == Some("classical_component_of_hybrid");

        if is_hybrid_split {
            let (pq_name, classical_str) = match &item.key_info {
                Some(KeyInfo {
                    class: KeyClass::Hybrid { pq, classical },
                    ..
                }) => (pq.clone(), classical_alg_label(classical)),
                _ => ("PQ".to_string(), "Classical".to_string()),
            };
            let fam = item
                .family
                .map(family_display)
                .unwrap_or("Hardware Attestation");
            let mut cl_lines = vec![
                fam.to_string(),
                format!("Classical {classical_str} ATTESTED"),
            ];
            cl_lines.extend(format_item_evidence_meta(item));
            let pq_lines = vec![
                "Software / Composite".to_string(),
                format!("PQ {pq_name} NOT hardware-attested"),
            ];

            let ec_node = format!("EC{idx}");
            let ep_node = format!("EP{idx}");
            let _ = writeln!(out, "    {ec_node}[\"{}\"]", format_node_label(&cl_lines));
            let _ = writeln!(out, "    {ep_node}[\"{}\"]", format_node_label(&pq_lines));
            let _ = writeln!(out, "    {key_node} -->|\"attested half\"| {ec_node}");
            let _ = writeln!(out, "    {key_node} -.->|\"unattested PQ\"| {ep_node}");
            let _ = writeln!(out, "    {ec_node} --> {status_node}");
            let _ = writeln!(out, "    {ep_node} -.-> {status_node}");
            verified_nodes.push(ec_node);
            warn_nodes.push(ep_node);
        } else {
            let ev_node = format!("E{idx}");
            match item.source.as_str() {
                "attested" => {
                    let mut ev_lines = vec![match item.family {
                        Some(f) => format!("Attested: {}", family_display(f)),
                        None => "Attestation Check".to_string(),
                    }];
                    ev_lines.extend(format_item_evidence_meta(item));
                    let _ = writeln!(out, "    {ev_node}[\"{}\"]", format_node_label(&ev_lines));
                    if item.family.is_some() {
                        let _ = writeln!(out, "    {key_node} -->|\"attested\"| {ev_node}");
                        let _ = writeln!(out, "    {ev_node} --> {status_node}");
                        if item.policy_override_comment.is_some() {
                            warn_nodes.push(ev_node);
                        } else {
                            verified_nodes.push(ev_node);
                        }
                    } else {
                        let _ = writeln!(out, "    {key_node} -.->|\"failed\"| {ev_node}");
                        let _ = writeln!(out, "    {ev_node} -.-> {status_node}");
                        fail_nodes.push(ev_node);
                    }
                }
                "waiver" => {
                    let mut ev_lines = vec!["Waiver (unattested)".to_string()];
                    if let Some(exp) = &item.waiver_expires {
                        ev_lines.push(format!("expires: {exp}"));
                    }
                    let _ = writeln!(out, "    {ev_node}[\"{}\"]", format_node_label(&ev_lines));
                    let _ = writeln!(out, "    {key_node} -.->|\"waiver\"| {ev_node}");
                    let _ = writeln!(out, "    {ev_node} -.-> {status_node}");
                    if matches!(item.status.as_str(), "revoked" | "failed") {
                        fail_nodes.push(ev_node);
                    } else {
                        warn_nodes.push(ev_node);
                    }
                }
                "key_policy_only" => {
                    let ev_lines = vec!["Key Policy Check".to_string()];
                    let _ = writeln!(out, "    {ev_node}[\"{}\"]", format_node_label(&ev_lines));
                    let _ = writeln!(out, "    {key_node} --> {ev_node}");
                    let _ = writeln!(out, "    {ev_node} --> {status_node}");
                    neutral_nodes.push(ev_node);
                }
                _ => {
                    let ev_lines = vec!["Coverage Check".to_string()];
                    let _ = writeln!(out, "    {ev_node}[\"{}\"]", format_node_label(&ev_lines));
                    let _ = writeln!(out, "    {key_node} -.-> {ev_node}");
                    let _ = writeln!(out, "    {ev_node} -.-> {status_node}");
                    fail_nodes.push(ev_node);
                }
            }
        }
    }

    append_class_defs(&mut out);
    if !verified_nodes.is_empty() {
        let _ = writeln!(out, "    class {} verified", verified_nodes.join(","));
    }
    if !warn_nodes.is_empty() {
        let _ = writeln!(out, "    class {} warn", warn_nodes.join(","));
    }
    if !fail_nodes.is_empty() {
        let _ = writeln!(out, "    class {} fail", fail_nodes.join(","));
    }
    if !neutral_nodes.is_empty() {
        let _ = writeln!(out, "    class {} neutral", neutral_nodes.join(","));
    }

    out
}

/// Render an [`EnforceReport`] as ready-to-paste GitHub Markdown with a fenced
/// Mermaid chart and structured failure reasons, warnings, and override notes.
pub fn enforce_to_markdown(report: &EnforceReport) -> String {
    let status = if report.ok { "PASS" } else { "FAIL" };
    let mut out = String::new();
    let _ = writeln!(out, "### Syna Enforcement Report — {status}\n");
    let _ = writeln!(
        out,
        "- **Status:** `{status}` | **Dry run:** `{}` | **Users written:** `{}` | **Warnings:** `{}` | **Revoked:** `{}` | **Errors:** `{}`",
        report.dry_run,
        report.users_written,
        report.warnings.len(),
        report.revoked_keys.len(),
        report.errors.len(),
    );
    out.push('\n');
    out.push_str("```mermaid\n");
    out.push_str(&enforce_to_mermaid(report));
    out.push_str("```\n");

    let mut failures: Vec<String> = Vec::new();
    for e in &report.errors {
        failures.push(e.clone());
    }
    for r in &report.revoked_keys {
        failures.push(format!("REVOKED: {r}"));
    }
    if failures.is_empty() {
        for item in &report.items {
            if matches!(item.status.as_str(), "failed" | "revoked") {
                let reason = item.detail.as_deref().unwrap_or("policy check failed");
                failures.push(format!(
                    "[{}] {} ({}): {reason}",
                    item_status_upper(&item.status),
                    item.owner,
                    item.label
                ));
            }
        }
    }
    if !failures.is_empty() {
        out.push_str("\n#### Failure Reasons\n\n");
        for f in &failures {
            let _ = writeln!(out, "- {f}");
        }
    }

    if !report.warnings.is_empty() {
        out.push_str("\n#### Warnings\n\n");
        for w in &report.warnings {
            let _ = writeln!(out, "- {w}");
        }
    }

    let mut override_notes: Vec<String> = report.notes.clone();
    if override_notes.is_empty() {
        for item in &report.items {
            if let Some(comment) = &item.policy_override_comment {
                override_notes.push(format!("{} ({}): {comment}", item.owner, item.label));
            }
        }
    }
    if !override_notes.is_empty() {
        out.push_str("\n#### Policy Override Notes\n\n");
        for n in &override_notes {
            let _ = writeln!(out, "- {n}");
        }
    }

    let hybrid_items: Vec<&EnforceItemReport> = report
        .items
        .iter()
        .filter(|i| i.attestation_scope.as_deref() == Some("classical_component_of_hybrid"))
        .collect();
    if !hybrid_items.is_empty() {
        out.push_str("\n#### Hybrid Post-Quantum Trust Boundary\n\n");
        for item in hybrid_items {
            let _ = writeln!(
                out,
                "- `{}` (`{}`): only the **classical** component is hardware-attested; the **post-quantum** component is **NOT hardware-attested**.",
                item.owner, item.label
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttestationVerdicts, PresenceVerdict};

    fn sample_classical_report() -> AttestationReport {
        let mut r = AttestationReport::new(Family::YubikeyPiv);
        r.trusted = true;
        r.policy_ok = true;
        r.fips_attested = true;
        r.verdicts = AttestationVerdicts {
            presence: PresenceVerdict {
                required: true,
                asserted: true,
                source: "yubico-touch-policy=2".into(),
            },
            user_verification: PresenceVerdict {
                required: true,
                asserted: true,
                source: "yubico-pin-policy=2".into(),
            },
        };
        r.details = serde_json::json!({
            "issuer": "CN=Yubico PIV Root CA Serial 263751",
            "policy": {
                "firmware": [5, 7, 1],
                "serial": 12345678,
                "slot": 0x9a
            },
            "key_info": {
                "class": { "Classical": { "Ecc": { "bits": 384, "curve": "P-384" } } },
                "description": "SSH ECDSA P-384"
            }
        });
        r
    }

    fn sample_hybrid_ssh_report() -> AttestationReport {
        let mut r = AttestationReport::new(Family::YubikeyPiv);
        r.trusted = true;
        r.policy_ok = true;
        r.verdicts = AttestationVerdicts {
            presence: PresenceVerdict {
                required: true,
                asserted: true,
                source: "yubico-touch-policy=2".into(),
            },
            user_verification: PresenceVerdict {
                required: true,
                asserted: true,
                source: "yubico-pin-policy=2".into(),
            },
        };
        r.details = serde_json::json!({
            "issuer": "CN=Yubico PIV Root CA",
            "policy": {
                "firmware": [5, 7, 0],
                "serial": 23456789,
                "slot": 0x9a
            },
            "attestation_scope": "classical_component_of_hybrid",
            "key_info": {
                "class": {
                    "Hybrid": {
                        "pq": "ML-DSA-44",
                        "classical": { "Ecc": { "bits": 256, "curve": "Ed25519" } }
                    }
                },
                "description": "SSH hybrid ML-DSA-44 + Ed25519 (ssh-mldsa44-ed25519)"
            }
        });
        r
    }

    fn sample_hybrid_age_report() -> AttestationReport {
        let mut r = AttestationReport::new(Family::YubikeyPiv);
        r.trusted = true;
        r.policy_ok = true;
        r.verdicts = AttestationVerdicts {
            presence: PresenceVerdict {
                required: false,
                asserted: true,
                source: "yubico-touch-policy=2".into(),
            },
            user_verification: PresenceVerdict {
                required: false,
                asserted: true,
                source: "yubico-pin-policy=2".into(),
            },
        };
        r.details = serde_json::json!({
            "issuer": "CN=Yubico PIV Root CA",
            "attestation_scope": "classical_component_of_hybrid",
            "key_info": {
                "class": {
                    "Hybrid": {
                        "pq": "ML-KEM-768",
                        "classical": { "Ecc": { "bits": 256, "curve": "P-256" } }
                    }
                },
                "description": "age hybrid ML-KEM-768 + P-256 (age1tagpq1)"
            }
        });
        r
    }

    #[test]
    fn classical_attestation_renders_all_formats() {
        let report = sample_classical_report();
        let mmd = attestation_to_mermaid(&report);
        assert!(mmd.starts_with("flowchart TD\n"));
        assert!(mmd.contains("P-384"));
        assert!(mmd.contains("FIPS: attested"));
        assert!(mmd.contains("Verdict: PASS"));

        let same = render_mermaid(&mmd, DiagramFormat::Mermaid).unwrap();
        assert_eq!(same, mmd);

        #[cfg(feature = "diagrams")]
        {
            let svg = render_mermaid(&mmd, DiagramFormat::Svg).unwrap();
            assert!(svg.contains("<svg"));
            assert!(svg.contains("P-384"));
            assert!(svg.contains("Verdict: PASS"));

            let unicode = render_mermaid(&mmd, DiagramFormat::Unicode).unwrap();
            assert!(unicode.contains("P-384"));
            assert!(unicode.contains("Verdict: PASS"));

            let ascii = render_mermaid(&mmd, DiagramFormat::Ascii).unwrap();
            assert!(ascii.contains("P-384"));
            assert!(ascii.contains("Verdict: PASS"));
        }
    }

    #[test]
    fn hybrid_ssh_attestation_highlights_unattested_pq_half() {
        let report = sample_hybrid_ssh_report();
        let mmd = attestation_to_mermaid(&report);

        assert!(mmd.contains("Ed25519"));
        assert!(mmd.contains("ATTESTED"));
        assert!(mmd.contains("ML-DSA-44"));
        assert!(mmd.contains("NOT hardware-attested"));
        assert!(mmd.contains("Unattested -.->|\"NOT hardware-attested\"| Pq"));
        // PQ half must NOT be linked directly from Leaf
        assert!(!mmd.contains("Leaf --> Pq"));
        assert!(!mmd.contains("Leaf -->|\"hardware-attested\"| Pq"));

        let md = attestation_to_markdown(&report);
        assert!(md.contains("```mermaid"));
        assert!(md.contains("NOT hardware-attested"));

        #[cfg(feature = "diagrams")]
        {
            let svg = render_mermaid(&mmd, DiagramFormat::Svg).unwrap();
            assert!(svg.contains("<svg"));
            assert!(svg.contains("Ed25519"));
            assert!(svg.contains("ML-DSA-44"));
            assert!(svg.contains("NOT hardware-attested"));

            let unicode = render_mermaid(&mmd, DiagramFormat::Unicode).unwrap();
            println!("\n=== SAMPLE HYBRID SSH UNICODE DIAGRAM ===\n{unicode}\n=== END ===");
            assert!(unicode.contains("Ed25519"));
            assert!(unicode.contains("ATTESTED"));
            assert!(unicode.contains("ML-DSA-44"));
            assert!(unicode.contains("NOT hardware-attested"));

            let ascii = render_mermaid(&mmd, DiagramFormat::Ascii).unwrap();
            assert!(ascii.contains("Ed25519"));
            assert!(ascii.contains("ML-DSA-44"));
            assert!(ascii.contains("NOT hardware-attested"));
        }
    }

    #[test]
    fn hybrid_age_attestation_highlights_unattested_pq_half() {
        let report = sample_hybrid_age_report();
        let mmd = attestation_to_mermaid(&report);

        assert!(mmd.contains("P-256"));
        assert!(mmd.contains("ATTESTED"));
        assert!(mmd.contains("ML-KEM-768"));
        assert!(mmd.contains("NOT hardware-attested"));

        #[cfg(feature = "diagrams")]
        {
            let svg = render_mermaid(&mmd, DiagramFormat::Svg).unwrap();
            assert!(svg.contains("<svg"));
            assert!(svg.contains("P-256"));
            assert!(svg.contains("ML-KEM-768"));
            assert!(svg.contains("NOT hardware-attested"));

            let unicode = render_mermaid(&mmd, DiagramFormat::Unicode).unwrap();
            assert!(unicode.contains("P-256"));
            assert!(unicode.contains("ML-KEM-768"));
            assert!(unicode.contains("NOT hardware-attested"));
        }
    }

    #[test]
    fn enforce_report_renders_hybrid_override_waiver_and_revoked() {
        let report = EnforceReport {
            ok: false,
            dry_run: true,
            warnings: vec![
                "WARN: unattestable_user_key_exempt user=alice reason=offline break-glass expires=2027-06-01".into(),
            ],
            errors: vec![],
            revoked_keys: vec![
                "user=alice waiver expired (expires=2026-01-01; reason=old temp key)".into(),
            ],
            users_written: 0,
            notes: vec![
                "policy_override user=alice entry=1 require_user_verification=false require_touch=false comment=user verification is done through fafnir, but cannot be attested".into(),
            ],
            items: vec![
                EnforceItemReport {
                    scope: "ssh_user".into(),
                    owner: "alice".into(),
                    label: "alice-yubi (ssh-mldsa44-ed25519)".into(),
                    source: "attested".into(),
                    family: Some(Family::YubikeyPiv),
                    fips_attested: false,
                    uv_asserted: Some(true),
                    touch_asserted: Some(true),
                    attestation_scope: Some("classical_component_of_hybrid".into()),
                    key_info: Some(KeyInfo {
                        class: KeyClass::Hybrid {
                            pq: "ML-DSA-44".into(),
                            classical: ClassicalAlg::Ecc {
                                bits: 256,
                                curve: "Ed25519".into(),
                            },
                        },
                        description: "SSH hybrid ML-DSA-44 + Ed25519".into(),
                    }),
                    waiver_expires: None,
                    policy_override_comment: None,
                    status: "allowed".into(),
                    detail: None,
                },
                EnforceItemReport {
                    scope: "ssh_user".into(),
                    owner: "alice".into(),
                    label: "alice-fafnir (ecdsa-sha2-nistp384)".into(),
                    source: "attested".into(),
                    family: Some(Family::Tpm2),
                    fips_attested: false,
                    uv_asserted: Some(false),
                    touch_asserted: Some(false),
                    attestation_scope: None,
                    key_info: Some(KeyInfo {
                        class: KeyClass::Classical(ClassicalAlg::Ecc {
                            bits: 384,
                            curve: "P-384".into(),
                        }),
                        description: "SSH ECDSA P-384".into(),
                    }),
                    waiver_expires: None,
                    policy_override_comment: Some(
                        "user verification is done through fafnir, but cannot be attested".into(),
                    ),
                    status: "allowed".into(),
                    detail: None,
                },
                EnforceItemReport {
                    scope: "ssh_user".into(),
                    owner: "alice".into(),
                    label: "recovery (ssh-rsa)".into(),
                    source: "waiver".into(),
                    family: None,
                    fips_attested: false,
                    uv_asserted: None,
                    touch_asserted: None,
                    attestation_scope: None,
                    key_info: Some(KeyInfo {
                        class: KeyClass::Classical(ClassicalAlg::Rsa { bits: 4096 }),
                        description: "SSH RSA-4096".into(),
                    }),
                    waiver_expires: Some("2027-06-01".into()),
                    policy_override_comment: None,
                    status: "warn".into(),
                    detail: Some("offline break-glass".into()),
                },
                EnforceItemReport {
                    scope: "ssh_user".into(),
                    owner: "alice".into(),
                    label: "expired (ssh-rsa)".into(),
                    source: "waiver".into(),
                    family: None,
                    fips_attested: false,
                    uv_asserted: None,
                    touch_asserted: None,
                    attestation_scope: None,
                    key_info: Some(KeyInfo {
                        class: KeyClass::Classical(ClassicalAlg::Rsa { bits: 4096 }),
                        description: "SSH RSA-4096".into(),
                    }),
                    waiver_expires: Some("2026-01-01".into()),
                    policy_override_comment: None,
                    status: "revoked".into(),
                    detail: Some("waiver expired (2026-01-01; old temp key)".into()),
                },
            ],
        };

        let mmd = enforce_to_mermaid(&report);
        assert!(mmd.contains("ML-DSA-44"));
        assert!(mmd.contains("NOT hardware-attested"));
        assert!(mmd.contains("user verification is done through fafnir"));
        assert!(mmd.contains("2027-06-01"));
        assert!(mmd.contains("REVOKED"));
        assert!(mmd.contains("waiver expired"));

        let md = enforce_to_markdown(&report);
        assert!(md.contains("### Syna Enforcement Report — FAIL"));
        assert!(md.contains("```mermaid"));
        assert!(md.contains("#### Failure Reasons"));
        assert!(md.contains("waiver expired"));
        assert!(md.contains("#### Policy Override Notes"));
        assert!(md.contains("fafnir"));
        assert!(md.contains("#### Hybrid Post-Quantum Trust Boundary"));

        #[cfg(feature = "diagrams")]
        {
            let svg = render_mermaid(&mmd, DiagramFormat::Svg).unwrap();
            assert!(svg.contains("<svg"));
            assert!(svg.contains("ML-DSA-44"));
            assert!(svg.contains("REVOKED"));

            let unicode = render_mermaid(&mmd, DiagramFormat::Unicode).unwrap();
            assert!(unicode.contains("ML-DSA-44"));
            assert!(unicode.contains("REVOKED"));

            let ascii = render_mermaid(&mmd, DiagramFormat::Ascii).unwrap();
            assert!(ascii.contains("ML-DSA-44"));
            assert!(ascii.contains("REVOKED"));
        }
    }

    #[test]
    fn empty_enforce_report_renders_summary() {
        let report = EnforceReport {
            ok: true,
            dry_run: false,
            warnings: vec![],
            errors: vec![],
            revoked_keys: vec![],
            users_written: 0,
            notes: vec![],
            items: vec![],
        };
        let mmd = enforce_to_mermaid(&report);
        assert!(mmd.contains("Enforce Summary: PASS"));

        #[cfg(feature = "diagrams")]
        {
            let svg = render_mermaid(&mmd, DiagramFormat::Svg).unwrap();
            assert!(svg.contains("<svg"));
            let unicode = render_mermaid(&mmd, DiagramFormat::Unicode).unwrap();
            assert!(unicode.contains("Enforce Summary: PASS"));
        }
    }

    #[test]
    fn error_renders_mermaid_and_markdown_with_failure_reason() {
        let err = Error::PolicyViolation {
            reason: "presence not asserted (source: yubico-touch-policy=1)".into(),
        };
        let mmd = error_to_mermaid("alice.syna", &err);
        assert!(mmd.contains("alice.syna"));
        assert!(mmd.contains("Verdict: FAIL"));
        assert!(mmd.contains("presence not asserted"));

        let md = error_to_markdown("alice.syna", &err);
        assert!(md.contains("### Syna Verification Report — FAIL"));
        assert!(md.contains("```mermaid"));
        assert!(md.contains("#### Failure Reasons"));
        assert!(md.contains("presence not asserted"));

        #[cfg(feature = "diagrams")]
        {
            let svg = render_mermaid(&mmd, DiagramFormat::Svg).unwrap();
            assert!(svg.contains("<svg"));
            assert!(svg.contains("Verdict: FAIL"));
            let unicode = render_mermaid(&mmd, DiagramFormat::Unicode).unwrap();
            assert!(unicode.contains("Verdict: FAIL"));
        }

        #[cfg(not(feature = "diagrams"))]
        {
            assert_eq!(render_mermaid(&mmd, DiagramFormat::Mermaid).unwrap(), mmd);
            for fmt in [
                DiagramFormat::Svg,
                DiagramFormat::Unicode,
                DiagramFormat::Ascii,
            ] {
                let err = render_mermaid(&mmd, fmt).unwrap_err();
                assert!(matches!(err, Error::Unimplemented(_)));
            }
        }
    }
}
