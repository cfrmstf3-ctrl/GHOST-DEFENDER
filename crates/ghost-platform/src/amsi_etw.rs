//! Windows AMSI (Antimalware Scan Interface) Script Scanner & ETW Kernel Provider Registry.
//! - AMSI: Inspects PowerShell, JScript, VBScript, and VBA macro buffers for fileless threats.
//! - ETW: Defines Microsoft-Windows-Kernel-Process / Thread / ImageLoad / PowerShell providers.

use chrono::Utc;
use ghost_common::{Severity, ThreatAlert, Verdict};
use uuid::Uuid;

/// Key Windows ETW Kernel & Script Providers monitored by Ghost Defender.
pub const ETW_KERNEL_PROCESS_GUID: &str = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}";
pub const ETW_KERNEL_THREAT_INTEL_GUID: &str = "{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}";
pub const ETW_POWERSHELL_GUID: &str = "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}";
pub const ETW_AMSI_PROVIDER_GUID: &str = "{2A576B87-09A7-520E-C21A-4942F0271D67}";

/// High-confidence fileless PowerShell / JS / VBA / AMSI bypass indicators.
const FILELESS_SCRIPT_INDICATORS: &[(&str, &str, Severity)] = &[
    (
        "amsiutils",
        "AMSI Bypass Attempt (AmsiUtils reflection)",
        Severity::Critical,
    ),
    (
        "amsiinitfailed",
        "AMSI Bypass Attempt (amsiInitFailed patch)",
        Severity::Critical,
    ),
    (
        "frombase64string",
        "Obfuscated Base64 Payload Decoding in Script",
        Severity::Medium,
    ),
    (
        "invoke-reflectivepeinjection",
        "Reflective PE Memory Injection Script",
        Severity::Critical,
    ),
    (
        "invoke-mimikatz",
        "In-Memory Credential Dumper (Mimikatz)",
        Severity::Critical,
    ),
    (
        "wscript.shell",
        "Suspicious WScript.Shell Execution Primitive",
        Severity::Medium,
    ),
    (
        "downloadstring(",
        "Fileless Remote Script Cradle (DownloadString)",
        Severity::High,
    ),
];

/// Inspects an AMSI script buffer (PowerShell / JS / VBA) for fileless attacks and AMSI bypasses.
pub fn scan_amsi_script_buffer(
    pid: u32,
    content_name: &str,
    script_text: &str,
) -> Vec<ThreatAlert> {
    let lower = script_text.to_ascii_lowercase();
    let mut alerts = Vec::new();

    for &(indicator, title, severity) in FILELESS_SCRIPT_INDICATORS {
        if lower.contains(indicator) {
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity,
                rule_id: "GHOST-AMSI-FILELESS".to_string(),
                title: title.to_string(),
                description: format!(
                    "AMSI intercepted suspicious script '{}' (PID {}) containing '{}'",
                    content_name, pid, indicator
                ),
                verdict: if severity >= Severity::High {
                    Verdict::KillProcess
                } else {
                    Verdict::AlertOnly
                },
                pid: Some(pid),
                target_path: Some(content_name.to_string()),
                remote_addr: None,
                mitre_tactic: Some("TA0002 - Execution / TA0005 - Defense Evasion".to_string()),
            });
        }
    }

    alerts
}
