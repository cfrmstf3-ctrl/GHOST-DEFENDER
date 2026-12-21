use chrono::Utc;
use ghost_common::{
    EventPayload, NetworkEvent, ProcessEvent, RegistryEvent, RuleSet, SecurityEvent, Severity,
    ThreatAlert, Verdict,
};
use std::collections::HashSet;
use uuid::Uuid;

/// Cross-platform Behavioral EDR Engine that inspects process trees,
/// network connections, registry persistence, and anti-tamper telemetry.
pub struct BehavioralEngine {
    rules: RuleSet,
    blocked_ips: HashSet<String>,
    blocked_ports: HashSet<u16>,
}

impl BehavioralEngine {
    pub fn new(rules: RuleSet) -> Self {
        let intel = crate::threat_intel::embedded_intel();
        let mut blocked_ips: HashSet<String> = rules.blocked_ips.iter().cloned().collect();
        // Merge ALL 1,791+ embedded Abuse.ch Feodo + Emerging Threats C2 IPs into live EDR!
        for ip in &intel.blocked_ips {
            blocked_ips.insert(ip.clone());
        }
        let blocked_ports = rules.blocked_ports.iter().copied().collect();
        Self {
            rules,
            blocked_ips,
            blocked_ports,
        }
    }

    pub fn blocked_ip_count(&self) -> usize {
        self.blocked_ips.len()
    }

    pub fn evaluate(&self, event: &SecurityEvent) -> Vec<ThreatAlert> {
        match &event.payload {
            EventPayload::Process(proc_ev) => self.evaluate_process(proc_ev),
            EventPayload::Network(net_ev) => self.evaluate_network(net_ev),
            EventPayload::Registry(reg_ev) => self.evaluate_registry(reg_ev),
            EventPayload::TamperAttempt {
                attacker_pid,
                target_pid,
                requested_access,
            } => vec![ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                rule_id: "GHOST-SELF-PROTECT-001".to_string(),
                title: "Kernel Anti-Tamper Violation Blocked".to_string(),
                description: format!(
                    "PID {} attempted unauthorized access (0x{:08X}) against protected PID {}.",
                    attacker_pid, requested_access, target_pid
                ),
                verdict: Verdict::KillProcess,
                pid: Some(*attacker_pid),
                target_path: None,
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1562)".to_string()),
            }],
            EventPayload::File(_) => Vec::new(),
        }
    }

    fn evaluate_process(&self, ev: &ProcessEvent) -> Vec<ThreatAlert> {
        let mut alerts = Vec::new();
        let image_l = ev.image_path.to_ascii_lowercase();
        // Normalize caret/backtick obfuscation (e.g., p^o^w^e^r^s^h^e^l^l or i`e`x) before matching
        let raw_cmd_l = ev.command_line.to_ascii_lowercase();
        let deobf_cmd_l: String = raw_cmd_l
            .chars()
            .filter(|&c| c != '^' && c != '`')
            .collect();
        let cmd_l = if deobf_cmd_l != raw_cmd_l {
            format!("{} {}", raw_cmd_l, deobf_cmd_l)
        } else {
            raw_cmd_l
        };
        let parent_l = ev
            .parent_image
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();

        // Detect heavy command-line obfuscation (caret/backtick evasion used by cmd/PowerShell droppers)
        let obf_chars = ev.command_line.chars().filter(|&c| c == '^' || c == '`').count();
        if obf_chars >= 6
            && (image_l.contains("cmd") || image_l.contains("powershell") || image_l.contains("pwsh"))
        {
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::High,
                rule_id: "GHOST-EDR-OBFUSCATED-CMD".to_string(),
                title: "Heavy Shell Command-Line Obfuscation Detected".to_string(),
                description: format!(
                    "Process {} (PID {}) used {} caret/backtick obfuscation tokens in command line.",
                    ev.image_path, ev.pid, obf_chars
                ),
                // Ordinary scripts use these characters too.
                verdict: Verdict::AlertOnly,
                pid: Some(ev.pid),
                target_path: Some(ev.image_path.clone()),
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1027 Obfuscated Files or Info)".to_string()),
            });
        }

        for rule in &self.rules.behavioral_rules {
            let parent_ok = rule.parent_contains.is_empty()
                || rule.parent_contains.iter().any(|p| parent_l.contains(p));
            let image_ok = rule.image_contains.is_empty()
                || rule.image_contains.iter().any(|i| image_l.contains(i));
            let cmd_ok = rule.cmdline_contains.is_empty()
                || rule.cmdline_contains.iter().any(|c| cmd_l.contains(c));

            if parent_ok && image_ok && cmd_ok {
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: rule.severity,
                    rule_id: rule.id.clone(),
                    title: rule.name.clone(),
                    description: format!(
                        "{} | PID={} Image='{}' Cmd='{}'",
                        rule.description, ev.pid, ev.image_path, ev.command_line
                    ),
                    verdict: rule.verdict,
                    pid: Some(ev.pid),
                    target_path: Some(ev.image_path.clone()),
                    remote_addr: None,
                    mitre_tactic: rule.mitre_tactic.clone(),
                });
            }
        }

        alerts
    }

    fn evaluate_network(&self, ev: &NetworkEvent) -> Vec<ThreatAlert> {
        let mut alerts = Vec::new();
        if self.blocked_ips.contains(&ev.remote_addr) {
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                rule_id: "GHOST-NET-C2-IP".to_string(),
                title: "Blocked C2 / Malicious IP Connection".to_string(),
                description: format!(
                    "Process {} (PID {}) attempted connection to blocklisted IP {}:{}",
                    ev.process_name, ev.pid, ev.remote_addr, ev.remote_port
                ),
                verdict: Verdict::Block,
                pid: Some(ev.pid),
                target_path: None,
                remote_addr: Some(format!("{}:{}", ev.remote_addr, ev.remote_port)),
                mitre_tactic: Some("TA0011 - Command and Control".to_string()),
            });
        }

        if self.blocked_ports.contains(&ev.remote_port) {
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::High,
                rule_id: "GHOST-NET-PORT".to_string(),
                title: "Suspicious Outbound Port Activity".to_string(),
                description: format!(
                    "Process {} (PID {}) connected to restricted port {} ({})",
                    ev.process_name, ev.pid, ev.remote_port, ev.remote_addr
                ),
                verdict: Verdict::Block,
                pid: Some(ev.pid),
                target_path: None,
                remote_addr: Some(format!("{}:{}", ev.remote_addr, ev.remote_port)),
                mitre_tactic: Some("TA0011 - Command and Control (T1571)".to_string()),
            });
        }

        alerts
    }

    fn evaluate_registry(&self, ev: &RegistryEvent) -> Vec<ThreatAlert> {
        let key_l = ev.key_path.to_ascii_lowercase();
        let persistence_keys = [
            "\\currentversion\\run",
            "\\currentversion\\runonce",
            "\\image file execution options",
            "\\winlogon",
            "\\currentcontrolset\\services",
        ];

        if persistence_keys.iter().any(|k| key_l.contains(k)) {
            return vec![ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::High,
                rule_id: "GHOST-REG-PERSIST".to_string(),
                title: "Registry Persistence Modification Detected".to_string(),
                description: format!(
                    "Process {} (PID {}) modified sensitive registry key '{}'",
                    ev.process_name, ev.pid, ev.key_path
                ),
                verdict: Verdict::Block,
                pid: Some(ev.pid),
                target_path: Some(ev.key_path.clone()),
                remote_addr: None,
                mitre_tactic: Some("TA0003 - Persistence (T1547.001)".to_string()),
            }];
        }
        Vec::new()
    }
}
