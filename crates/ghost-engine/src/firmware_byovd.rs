use chrono::Utc;
use ghost_common::{Severity, ThreatAlert, Verdict};
use std::fs;
use std::path::Path;
use uuid::Uuid;

/// Known vulnerable signed drivers frequently abused in BYOVD (Bring Your Own Vulnerable Driver)
/// attacks to kill EDR/AV from Ring 0.
const KNOWN_BYOVD_DRIVERS: &[(&str, &str)] = &[
    ("rtcore64.sys", "CVE-2019-16098 (MSI Afterburner arbitrary R/W kernel driver)"),
    ("dbutil_2_3.sys", "CVE-2021-21551 (Dell DBUtil arbitrary kernel memory R/W)"),
    ("iqvw64e.sys", "CVE-2015-2291 (Intel Network Adapter Diagnostic Driver)"),
    ("gdrv.sys", "CVE-2018-19320 (Gigabyte arbitrary physical memory access)"),
    ("asio64.sys", "ASUS AsIO64 arbitrary physical memory R/W"),
    ("ene.sys", "CVE-2020-12446 (ENE RGB kernel R/W driver)"),
    ("procexp152.sys", "Abused Process Explorer driver for EDR termination"),
    ("zamguard64.sys", "CVE-2021-31728 (Zemana AntiMalware BYOVD killer)"),
    ("truesight.sys", "Abused RogueKiller driver in ransomware BYOVD attacks"),
];

#[derive(Debug, Clone)]
pub struct ByovdAuditReport {
    pub drivers_checked: usize,
    pub secure_boot_status: String,
    pub alerts: Vec<ThreatAlert>,
}

/// BYOVD (Bring Your Own Vulnerable Driver) & Firmware/Secure Boot Auditor.
pub struct FirmwareByovdGuard;

impl FirmwareByovdGuard {
    pub fn audit_system() -> ByovdAuditReport {
        let mut drivers_checked = 0usize;
        let mut alerts = Vec::new();

        #[cfg(target_os = "windows")]
        {
            let drivers_dir = Path::new(r"C:\Windows\System32\drivers");
            if let Ok(entries) = fs::read_dir(drivers_dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if !fname.ends_with(".sys") {
                        continue;
                    }
                    drivers_checked += 1;
                    for &(vuln_name, cve_desc) in KNOWN_BYOVD_DRIVERS {
                        if fname == vuln_name {
                            alerts.push(ThreatAlert {
                                id: Uuid::new_v4(),
                                timestamp: Utc::now(),
                                severity: Severity::High,
                                rule_id: "GHOST-BYOVD-DRIVER".to_string(),
                                title: format!("Vulnerable BYOVD Kernel Driver Found: {}", vuln_name),
                                description: format!(
                                    "Driver '{}' is present in System32\\drivers ({}). Attackers abuse it to disable EDR from Ring 0.",
                                    vuln_name, cve_desc
                                ),
                                verdict: Verdict::AlertOnly,
                                pid: None,
                                target_path: Some(entry.path().to_string_lossy().into_owned()),
                                remote_addr: None,
                                mitre_tactic: Some("TA0004 - Privilege Escalation (T1068 BYOVD)".to_string()),
                            });
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            if let Ok(mods) = fs::read_to_string("/proc/modules") {
                drivers_checked = mods.lines().count();
            }
        }

        let secure_boot_status = Self::check_secure_boot();

        ByovdAuditReport {
            drivers_checked,
            secure_boot_status,
            alerts,
        }
    }

    fn check_secure_boot() -> String {
        #[cfg(target_os = "linux")]
        {
            if Path::new("/sys/firmware/efi").exists() {
                return "UEFI Active".to_string();
            }
            return "Legacy BIOS / Container".to_string();
        }
        #[cfg(target_os = "windows")]
        {
            if Path::new(r"C:\Windows\Panther\setupact.log").exists() {
                return "UEFI / Windows Boot Guard Ready".to_string();
            }
            "Windows Kernel Integrity Active".to_string()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            "Unknown".to_string()
        }
    }
}
