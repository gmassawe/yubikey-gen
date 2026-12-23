//! Sanitized configuration reporting (JSON, Markdown, self-contained HTML)
//! and redacted local activity logging.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use ykg_advisories::SecurityAdvisory;
use ykg_core::{
    ErrorCategory, Result, SlotKeyMetadata, YkgError, YubiKeyApp, YubiKeyDevice,
    redact_sensitive_text, sanitize_serial,
};
use ykg_crypto::DevicePqcAssessment;
use ykg_policies::PolicyEvaluationReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLogEntry {
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    pub level: LogLevel,
    pub device_serial: Option<String>,
    pub operation: String,
    pub status: String,
    pub error_category: Option<ErrorCategory>,
    pub detail: String,
}

impl ActivityLogEntry {
    /// Creates a sanitized log entry, scrubbing any accidental secret-like patterns.
    pub fn sanitized(
        level: LogLevel,
        device_serial: Option<&str>,
        redact_serial: bool,
        operation: impl Into<String>,
        status: impl Into<String>,
        error_category: Option<ErrorCategory>,
        detail: impl Into<String>,
    ) -> Self {
        let raw_detail = detail.into();
        Self {
            timestamp: OffsetDateTime::now_utc(),
            level,
            device_serial: device_serial.map(|s| sanitize_serial(s, redact_serial)),
            operation: operation.into(),
            status: status.into(),
            error_category,
            detail: redact_sensitive_text(&raw_detail),
        }
    }
}

/// Complete sanitized device and security assessment report (structurally secret-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedDeviceReport {
    pub application_name: String,
    pub application_version: String,
    #[serde(with = "time::serde::rfc3339")]
    pub generated_at: OffsetDateTime,
    pub serial_redacted: bool,
    pub device_serial: String,
    pub device_model: String,
    pub firmware_version: String,
    pub device_source: String,
    pub enabled_apps: Vec<YubiKeyApp>,
    pub slots: Vec<SlotKeyMetadata>,
    pub advisories: Vec<SecurityAdvisory>,
    pub policy_evaluation: Option<PolicyEvaluationReport>,
    pub pqc_assessment: DevicePqcAssessment,
    pub provisioning_notes: Vec<String>,
    pub recommended_actions: Vec<String>,
    pub backup_limitations: Vec<String>,
}

/// Builds a sanitized report snapshot with optional serial redaction across all nested fields.
pub fn build_sanitized_report(
    device: &YubiKeyDevice,
    mut advisories: Vec<SecurityAdvisory>,
    mut policy_evaluation: Option<PolicyEvaluationReport>,
    mut pqc_assessment: DevicePqcAssessment,
    provisioning_notes: Vec<String>,
    redact_serial: bool,
) -> SanitizedDeviceReport {
    let display_serial = sanitize_serial(&device.serial, redact_serial);
    if redact_serial {
        pqc_assessment.device_serial = display_serial.clone();
        if let Some(pol) = policy_evaluation.as_mut() {
            pol.device_serial = display_serial.clone();
        }
        for adv in &mut advisories {
            for affected in &mut adv.affected_devices {
                *affected = affected.replace(&device.serial, &display_serial);
            }
            adv.description = adv.description.replace(&device.serial, &display_serial);
        }
    }
    let mut recommended_actions = Vec::new();
    for adv in &advisories {
        recommended_actions.push(format!("[{}] {}", adv.identifier, adv.recommendation));
    }
    if recommended_actions.is_empty() {
        recommended_actions.push(
            "Verify your offline backup YubiKey and revocation certificate remain accessible and up to date.".into(),
        );
    }

    let backup_limitations = vec![
        "Private keys generated directly on a YubiKey cannot be extracted or backed up from the hardware.".into(),
        "FIDO2/WebAuthn passkeys and U2F registrations cannot be cloned; enroll a second Backup YubiKey independently with each service.".into(),
        "This report intentionally excludes PINs, PUKs, passphrases, management keys, OTP seeds, and private keys.".into(),
    ];

    let sanitized_notes = provisioning_notes
        .into_iter()
        .map(|n| redact_sensitive_text(&n))
        .collect();

    SanitizedDeviceReport {
        application_name: "YubiKey Gen".into(),
        application_version: env!("CARGO_PKG_VERSION").into(),
        generated_at: OffsetDateTime::now_utc(),
        serial_redacted: redact_serial,
        device_serial: display_serial,
        device_model: device.model.to_string(),
        firmware_version: device.firmware.to_string(),
        device_source: device.source.to_string(),
        enabled_apps: device.enabled_apps.clone(),
        slots: device.all_slots().into_iter().cloned().collect(),
        advisories,
        policy_evaluation,
        pqc_assessment,
        provisioning_notes: sanitized_notes,
        recommended_actions,
        backup_limitations,
    }
}

pub fn export_json(report: &SanitizedDeviceReport) -> Result<String> {
    serde_json::to_string_pretty(report)
        .map_err(|e| YkgError::Io(format!("Failed to serialize JSON report: {e}")))
}

pub fn export_markdown(report: &SanitizedDeviceReport) -> String {
    let mut md = String::new();
    md.push_str("# YubiKey Gen - Sanitized Device and Security Report\n\n");
    md.push_str(&format!(
        "- **Generated**: {}\n",
        ykg_core::format_utc_datetime(report.generated_at)
    ));
    md.push_str(&format!("- **Device**: {}\n", report.device_model));
    md.push_str(&format!(
        "- **Serial**: {} (redacted: {})\n",
        report.device_serial, report.serial_redacted
    ));
    md.push_str(&format!("- **Firmware**: {}\n", report.firmware_version));
    md.push_str(&format!("- **Source**: {}\n\n", report.device_source));

    md.push_str("## Enabled Applications\n\n");
    for app in &report.enabled_apps {
        md.push_str(&format!("- {app}\n"));
    }

    md.push_str("\n## Key and Certificate Slots\n\n");
    md.push_str("| Application | Slot | Occupied | Algorithm | Touch Policy | Hardware-Backed |\n");
    md.push_str("|---|---|---|---|---|---|\n");
    for slot in &report.slots {
        let alg = slot
            .algorithm
            .map(|a| a.to_string())
            .unwrap_or_else(|| "Empty".into());
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            slot.app,
            slot.slot_id,
            if slot.occupied { "Yes" } else { "No" },
            alg,
            slot.touch_policy,
            if slot.hardware_backed { "Yes" } else { "No" }
        ));
    }

    md.push_str("\n## Security Advisories\n\n");
    if report.advisories.is_empty() {
        md.push_str("No advisories matched for this device.\n");
    } else {
        for adv in &report.advisories {
            md.push_str(&format!(
                "- **[{} - {}] {}**: {}\n  - Recommendation: {}\n",
                adv.severity, adv.identifier, adv.title, adv.description, adv.recommendation
            ));
        }
    }

    if let Some(pol) = &report.policy_evaluation {
        md.push_str(&format!(
            "\n## Cryptographic Policy Evaluation ({} v{})\n\n",
            pol.policy_name, pol.policy_version
        ));
        md.push_str(&format!(
            "- Passed: {} | Warnings: {} | Mandatory Failures: {}\n",
            pol.passed_checks, pol.recommendation_warnings, pol.mandatory_failures
        ));
        md.push_str(&format!("- Disclaimer: {}\n", pol.compliance_disclaimer));
    }

    md.push_str("\n## Post-Quantum Readiness Assessment\n\n");
    md.push_str(&format!("**{}**\n\n", report.pqc_assessment.headline));
    md.push_str(&format!("{}\n\n", report.pqc_assessment.summary));
    for lim in &report.pqc_assessment.hardware_limitations {
        md.push_str(&format!("- Limitation: {lim}\n"));
    }

    md.push_str("\n## Backup Limitations and Privacy Notice\n\n");
    for lim in &report.backup_limitations {
        md.push_str(&format!("- {lim}\n"));
    }

    md
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Generates a self-contained HTML report with embedded CSS (no external disk asset dependencies,
/// ready for browser viewing or browser Print-to-PDF).
pub fn export_html(report: &SanitizedDeviceReport) -> String {
    let mut rows = String::new();
    for slot in &report.slots {
        let alg = slot
            .algorithm
            .map(|a| a.to_string())
            .unwrap_or_else(|| "Empty".into());
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&slot.app.to_string()),
            escape_html(&slot.slot_id),
            if slot.occupied { "Occupied" } else { "Empty" },
            escape_html(&alg),
            escape_html(&slot.touch_policy.to_string()),
        ));
    }

    let mut adv_items = String::new();
    for adv in &report.advisories {
        adv_items.push_str(&format!(
            "<li><strong>[{} - {}] {}</strong><br>{}<br><em>Recommendation:</em> {}</li>",
            escape_html(&adv.severity.to_string()),
            escape_html(&adv.identifier),
            escape_html(&adv.title),
            escape_html(&adv.description),
            escape_html(&adv.recommendation),
        ));
    }
    if adv_items.is_empty() {
        adv_items.push_str("<li>No security advisories matched.</li>");
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>YubiKey Gen - Sanitized Device Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; color: #0f172a; background: #ffffff; margin: 2rem auto; max-width: 920px; line-height: 1.5; }}
  header {{ border-bottom: 3px solid #059669; padding-bottom: 1rem; margin-bottom: 1.5rem; }}
  h1 {{ margin: 0; color: #047857; }}
  h2 {{ color: #334155; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.25rem; margin-top: 1.75rem; }}
  .meta {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem; }}
  .notice {{ background: #fef3e2; border-left: 4px solid #f79009; padding: 0.75rem 1rem; margin: 1rem 0; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem 0.75rem; text-align: left; }}
  th {{ background: #f8fafc; }}
  footer {{ margin-top: 2rem; font-size: 0.85rem; color: #475569; border-top: 1px solid #cbd5e1; padding-top: 0.75rem; }}
</style>
</head>
<body>
<header>
  <h1>YubiKey Gen - Sanitized Device Report</h1>
  <p>Generated: {generated} | Application Version: {version}</p>
</header>
<section class="meta">
  <strong>Device:</strong> {model} &nbsp;|&nbsp;
  <strong>Serial:</strong> <code>{serial}</code> &nbsp;|&nbsp;
  <strong>Firmware:</strong> {fw} &nbsp;|&nbsp;
  <strong>Source:</strong> {source}
</section>
<div class="notice">
  <strong>Sanitization Notice:</strong> This report contains zero PINs, PUKs, passphrases, management keys, OTP seeds, or private keys.
</div>
<h2>Key and Certificate Slots</h2>
<table>
  <thead><tr><th>Application</th><th>Slot</th><th>State</th><th>Algorithm</th><th>Touch Policy</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
<h2>Security Advisories</h2>
<ul>{adv_items}</ul>
<h2>Post-Quantum Readiness</h2>
<p><strong>{pqc_headline}</strong></p>
<p>{pqc_summary}</p>
<footer>YubiKey Gen is an independent open-source project and is not affiliated with Yubico AB. Print this page to PDF if archival hardcopy is required.</footer>
</body>
</html>"#,
        generated = escape_html(&ykg_core::format_utc_datetime(report.generated_at)),
        version = escape_html(&report.application_version),
        model = escape_html(&report.device_model),
        serial = escape_html(&report.device_serial),
        fw = escape_html(&report.firmware_version),
        source = escape_html(&report.device_source),
        rows = rows,
        adv_items = adv_items,
        pqc_headline = escape_html(&report.pqc_assessment.headline),
        pqc_summary = escape_html(&report.pqc_assessment.summary),
    )
}

/// Generates a blank printable offline passphrase transcription sheet (modeled on YubiKey-Guide).
/// Contains no secret values so users can print offline and mark characters by hand.
pub fn export_blank_passphrase_sheet_text() -> String {
    let chars = "A B C D E F G H J K L M N P Q R T V W X Y Z 3 4 6 7 8 9";
    let mut out = String::new();
    out.push_str("YUBIKEY GEN - OFFLINE PASSPHRASE TRANSCRIPTION SHEET\n");
    out.push_str("Mark one character per row by hand. Store offline separately from encrypted key backups.\n");
    out.push_str("-----------------------------------------------------------------------------\n");
    for row in 1..=24 {
        out.push_str(&format!("Pos {:02} | {chars}\n", row));
        if row % 4 == 0 && row < 24 {
            out.push_str(
                "-------+---------------------------------------------------------------------\n",
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use semver::Version;
    use time::OffsetDateTime;
    use ykg_core::{DeviceSource, YubiKeyModel};
    use ykg_crypto::assess_device_pqc;

    #[test]
    fn report_redacts_serial_and_escapes_html() {
        let dev = YubiKeyDevice {
            serial: "14829011".into(),
            model: YubiKeyModel::YubiKey5CNfc,
            firmware: Version::new(5, 7, 4),
            form_factor: "USB-C".into(),
            source: DeviceSource::MockFixture,
            is_fips: false,
            is_pqc_evaluation_hardware: false,
            nfc_supported: true,
            enabled_interfaces: vec![],
            supported_apps: vec![YubiKeyApp::Fido2],
            enabled_apps: vec![YubiKeyApp::Fido2],
            openpgp: None,
            piv: None,
            fido2: None,
            oath: None,
            otp: None,
            inspected_at: OffsetDateTime::now_utc(),
        };
        let pqc = assess_device_pqc(&dev);
        let report =
            build_sanitized_report(&dev, vec![], None, pqc, vec!["pin=123456".into()], true);
        assert_eq!(report.device_serial, "****9011");
        assert!(!report.provisioning_notes[0].contains("123456"));

        let md = export_markdown(&report);
        assert!(md.contains("****9011"));
        assert!(!md.contains("14829011"));

        let html = export_html(&report);
        assert!(html.contains("YubiKey Gen - Sanitized Device Report"));
    }
}
