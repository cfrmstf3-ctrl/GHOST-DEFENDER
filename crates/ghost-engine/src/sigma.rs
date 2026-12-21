use chrono::Utc;
use ghost_common::{EventPayload, SecurityEvent, Severity, ThreatAlert, Verdict};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Lightweight Sigma-compatible Detection Rule.
/// Allows importing community Sigma process/file/network detection logic directly into Ghost Defender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaRule {
    pub id: String,
    pub title: String,
    pub level: String,
    pub description: String,
    pub mitre_tags: Vec<String>,
    /// All listed field conditions must match (case-insensitive substring).
    pub selection: Vec<(String, Vec<String>)>,
}

pub struct SigmaEngine {
    rules: Vec<SigmaRule>,
}

impl Default for SigmaEngine {
    fn default() -> Self {
        Self {
            rules: Self::builtin_sigma_rules(),
        }
    }
}

impl SigmaEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn builtin_sigma_rules() -> Vec<SigmaRule> {
        vec![
            SigmaRule {
                id: "SIGMA-WIN-CERTUTIL-DL".to_string(),
                title: "Certutil LOLBin File Download".to_string(),
                level: "high".to_string(),
                description: "Windows certutil.exe abused to download remote payload (LOLBin).".to_string(),
                mitre_tags: vec!["attack.command_and_control".to_string(), "attack.t1105".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["certutil.exe".to_string()]),
                    ("cmdline".to_string(), vec!["-urlcache".to_string(), "/urlcache".to_string()]),
                    ("cmdline".to_string(), vec!["http".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-MSHTA-EXEC".to_string(),
                title: "Suspicious MSHTA Remote Script Execution".to_string(),
                level: "critical".to_string(),
                description: "mshta.exe executed remote HTA or inline VBScript/JavaScript payload.".to_string(),
                mitre_tags: vec!["attack.defense_evasion".to_string(), "attack.t1218.005".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["mshta.exe".to_string()]),
                    ("cmdline".to_string(), vec!["http://".to_string(), "https://".to_string(), "vbscript:".to_string(), "javascript:".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-LSASS-COMSVCS".to_string(),
                title: "LSASS Memory Dump via comsvcs.dll MiniDump".to_string(),
                level: "critical".to_string(),
                description: "rundll32.exe invoked comsvcs.dll MiniDump to dump LSASS credentials.".to_string(),
                mitre_tags: vec!["attack.credential_access".to_string(), "attack.t1003.001".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["rundll32.exe".to_string()]),
                    ("cmdline".to_string(), vec!["comsvcs".to_string()]),
                    ("cmdline".to_string(), vec!["minidump".to_string(), "#24".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-LINUX-CURL-PIPE-SH".to_string(),
                title: "Linux Remote Script Pipe to Shell (curl|sh)".to_string(),
                level: "high".to_string(),
                description: "Remote payload fetched via curl/wget and piped directly into bash/sh.".to_string(),
                mitre_tags: vec!["attack.execution".to_string(), "attack.t1059.004".to_string()],
                selection: vec![
                    ("cmdline".to_string(), vec!["| sh".to_string(), "| bash".to_string(), "|bash".to_string()]),
                    ("cmdline".to_string(), vec!["curl ".to_string(), "wget ".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-DEFENDER-DISABLE".to_string(),
                title: "Attempt to Tamper with Endpoint Security via PowerShell".to_string(),
                level: "critical".to_string(),
                description: "PowerShell attempted to disable real-time monitoring or add broad exclusions.".to_string(),
                mitre_tags: vec!["attack.defense_evasion".to_string(), "attack.t1562.001".to_string()],
                selection: vec![
                    ("cmdline".to_string(), vec!["set-mppreference".to_string(), "add-mppreference".to_string()]),
                    ("cmdline".to_string(), vec!["disablerealtimemonitoring".to_string(), "exclusionpath".to_string(), "exclusionprocess".to_string(), "exclusionextension".to_string()]),
                    ("image".to_string(), vec!["powershell".to_string(), "pwsh".to_string(), "cmd.exe".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-BITSADMIN-DL".to_string(),
                title: "BITSAdmin Remote Payload Transfer (LOLBin)".to_string(),
                level: "high".to_string(),
                description: "bitsadmin.exe abused to download remote executable or script.".to_string(),
                mitre_tags: vec!["attack.command_and_control".to_string(), "attack.t1197".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["bitsadmin".to_string()]),
                    ("cmdline".to_string(), vec!["/transfer".to_string(), "/addfile".to_string()]),
                    ("cmdline".to_string(), vec!["http://".to_string(), "https://".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-REGSVR32-SQUIBLYDOO".to_string(),
                title: "Regsvr32 Remote Scriptlet Execution (T1218.010)".to_string(),
                level: "critical".to_string(),
                description: "regsvr32.exe invoked scrobj.dll with remote URL to execute untrusted code.".to_string(),
                mitre_tags: vec!["attack.defense_evasion".to_string(), "attack.t1218.010".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["regsvr32".to_string()]),
                    ("cmdline".to_string(), vec!["scrobj.dll".to_string()]),
                    ("cmdline".to_string(), vec!["/i:http".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-MSIEXEC-REMOTE".to_string(),
                title: "MSIExec Silent Remote Package Execution".to_string(),
                level: "high".to_string(),
                description: "msiexec.exe silently installed a remote MSI payload over HTTP/HTTPS.".to_string(),
                mitre_tags: vec!["attack.defense_evasion".to_string(), "attack.t1218.007".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["msiexec".to_string()]),
                    ("cmdline".to_string(), vec!["http://".to_string(), "https://".to_string()]),
                    ("cmdline".to_string(), vec!["/q".to_string(), "/quiet".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-WMIC-SHADOW".to_string(),
                title: "Ransomware Shadow Copy / Recovery Wipe".to_string(),
                level: "critical".to_string(),
                description: "Attempt to wipe Windows Volume Shadow Copies or disable recovery mode.".to_string(),
                mitre_tags: vec!["attack.impact".to_string(), "attack.t1490".to_string()],
                selection: vec![
                    ("cmdline".to_string(), vec!["delete shadows".to_string(), "shadowcopy delete".to_string(), "recoveryenabled no".to_string(), "wbadmin delete catalog".to_string()]),
                    ("image".to_string(), vec!["vssadmin".to_string(), "wmic".to_string(), "wbadmin".to_string(), "bcdedit".to_string(), "powershell".to_string(), "pwsh".to_string(), "cmd.exe".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-PROCDUMP-LSASS".to_string(),
                title: "LSASS Memory Credential Dump via ProcDump".to_string(),
                level: "critical".to_string(),
                description: "ProcDump invoked to dump LSASS memory containing plaintext/NTLM credentials.".to_string(),
                mitre_tags: vec!["attack.credential_access".to_string(), "attack.t1003.001".to_string()],
                selection: vec![
                    ("cmdline".to_string(), vec!["lsass".to_string()]),
                    ("cmdline".to_string(), vec!["procdump".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-REG-SAM-SAVE".to_string(),
                title: "Windows SAM/SYSTEM Registry Hive Export".to_string(),
                level: "critical".to_string(),
                description: "reg.exe saved local SAM/SYSTEM/SECURITY hive for credential extraction.".to_string(),
                mitre_tags: vec!["attack.credential_access".to_string(), "attack.t1003.002".to_string()],
                selection: vec![
                    ("cmdline".to_string(), vec!["save hklm\\sam".to_string(), "save hklm\\system".to_string(), "save hklocal_machine\\sam".to_string()]),
                    ("image".to_string(), vec!["reg.exe".to_string(), "cmd.exe".to_string(), "powershell".to_string(), "pwsh".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-SCHTASKS-TEMP".to_string(),
                title: "Scheduled Task Persistence Pointing to Temp/AppData".to_string(),
                level: "high".to_string(),
                description: "schtasks.exe created a scheduled task launching a payload from Temp/AppData/Public.".to_string(),
                mitre_tags: vec!["attack.persistence".to_string(), "attack.t1053.005".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["schtasks".to_string()]),
                    ("cmdline".to_string(), vec!["/create".to_string()]),
                    ("cmdline".to_string(), vec!["\\temp\\".to_string(), "\\appdata\\".to_string(), "\\users\\public\\".to_string(), "powershell".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-PS-HIDDEN-ENC".to_string(),
                title: "Hidden Encoded PowerShell Execution".to_string(),
                level: "critical".to_string(),
                description: "PowerShell launched hidden window with Base64 encoded payload.".to_string(),
                mitre_tags: vec!["attack.execution".to_string(), "attack.t1059.001".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["powershell".to_string(), "pwsh".to_string()]),
                    ("cmdline".to_string(), vec!["-w hidden".to_string(), "-windowstyle hidden".to_string()]),
                    ("cmdline".to_string(), vec!["-enc ".to_string(), "-encodedcommand ".to_string(), "frombase64string".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-WEVTUTIL-CLEAR".to_string(),
                title: "Windows Forensic Event Log Wiped".to_string(),
                level: "high".to_string(),
                description: "wevtutil.exe cleared Security/System event logs to hide intrusion tracks.".to_string(),
                mitre_tags: vec!["attack.defense_evasion".to_string(), "attack.t1070.001".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["wevtutil".to_string()]),
                    ("cmdline".to_string(), vec!["cl ".to_string(), "clear-log".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-WIN-FIREWALL-DISABLE".to_string(),
                title: "Host Firewall Disabled via Netsh".to_string(),
                level: "critical".to_string(),
                description: "netsh.exe disabled Windows Firewall profiles to allow C2 or lateral movement.".to_string(),
                mitre_tags: vec!["attack.defense_evasion".to_string(), "attack.t1562.004".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["netsh".to_string()]),
                    ("cmdline".to_string(), vec!["advfirewall".to_string()]),
                    ("cmdline".to_string(), vec!["state off".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-LINUX-LD-PRELOAD".to_string(),
                title: "Linux LD_PRELOAD Userland Rootkit Injection".to_string(),
                level: "critical".to_string(),
                description: "Command modifies /etc/ld.so.preload or injects shared library via LD_PRELOAD.".to_string(),
                mitre_tags: vec!["attack.persistence".to_string(), "attack.t1574.006".to_string()],
                selection: vec![
                    ("cmdline".to_string(), vec!["/etc/ld.so.preload".to_string(), "ld_preload=".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-LINUX-SUID-ABUSE".to_string(),
                title: "Suspicious SUID Privilege Escalation Bit Set".to_string(),
                level: "high".to_string(),
                description: "chmod +s applied to shell or interpreter for persistent root escalation.".to_string(),
                mitre_tags: vec!["attack.privilege_escalation".to_string(), "attack.t1548.001".to_string()],
                selection: vec![
                    ("image".to_string(), vec!["chmod".to_string()]),
                    ("cmdline".to_string(), vec!["+s".to_string(), "4755".to_string(), "u+s".to_string()]),
                    ("cmdline".to_string(), vec!["/bin/bash".to_string(), "/bin/sh".to_string(), "python".to_string(), "/tmp/".to_string()]),
                ],
            },
            SigmaRule {
                id: "SIGMA-CROSS-CRYPTOMINER".to_string(),
                title: "Cryptominer Stratum Pool Connection".to_string(),
                level: "high".to_string(),
                description: "Process launched with cryptocurrency mining stratum pool arguments.".to_string(),
                mitre_tags: vec!["attack.impact".to_string(), "attack.t1496".to_string()],
                selection: vec![
                    ("cmdline".to_string(), vec!["stratum+tcp://".to_string(), "stratum+ssl://".to_string()]),
                ],
            },
        ]
    }

    pub fn evaluate(&self, event: &SecurityEvent) -> Vec<ThreatAlert> {
        let mut alerts = Vec::new();
        let EventPayload::Process(proc_ev) = &event.payload else {
            return alerts;
        };

        let image_l = proc_ev.image_path.to_ascii_lowercase();
        let cmd_l = proc_ev.command_line.to_ascii_lowercase();
        let parent_l = proc_ev
            .parent_image
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();

        for rule in &self.rules {
            let mut all_ok = true;
            for (field, needles) in &rule.selection {
                let hay = match field.as_str() {
                    "image" => &image_l,
                    "cmdline" => &cmd_l,
                    "parent" => &parent_l,
                    _ => &cmd_l,
                };
                if !needles.iter().any(|n| hay.contains(n)) {
                    all_ok = false;
                    break;
                }
            }

            if all_ok {
                let severity = match rule.level.as_str() {
                    "critical" => Severity::Critical,
                    "high" => Severity::High,
                    "medium" => Severity::Medium,
                    _ => Severity::Low,
                };
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity,
                    rule_id: rule.id.clone(),
                    title: format!("[Sigma] {}", rule.title),
                    description: format!(
                        "{} | PID={} Image='{}' Cmd='{}'",
                        rule.description, proc_ev.pid, proc_ev.image_path, proc_ev.command_line
                    ),
                    // Administrators use some of these tools too, so only critical rules act.
                    verdict: if severity >= Severity::Critical {
                        Verdict::KillProcess
                    } else {
                        Verdict::AlertOnly
                    },
                    pid: Some(proc_ev.pid),
                    target_path: Some(proc_ev.image_path.clone()),
                    remote_addr: None,
                    mitre_tactic: rule.mitre_tags.first().cloned(),
                });
            }
        }

        alerts
    }
}
