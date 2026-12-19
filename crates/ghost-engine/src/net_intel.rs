use crate::scanner::shannon_entropy;
use chrono::Utc;
use ghost_common::{Severity, ThreatAlert, Verdict};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct DgaAssessment {
    pub domain: String,
    pub label: String,
    pub entropy: f64,
    pub digit_ratio: f64,
    pub consonant_ratio: f64,
    pub dga_score: f64,
    pub is_dga: bool,
}

/// Network Threat Intelligence Engine:
/// 1. DNS Sinkholing & DGA (Domain Generation Algorithm) Detector
/// 2. JA3 / JA4 TLS Handshake Fingerprint Matcher (Cobalt Strike, Metasploit, Sliver, etc.)
/// 3. Process-to-Network Anomaly Guard (blocks unexpected network use by local-only apps)
pub struct NetworkIntelEngine {
    malicious_ja3: HashMap<String, String>,
    malicious_ja4: HashMap<String, &'static str>,
    non_network_processes: Vec<&'static str>,
}

impl Default for NetworkIntelEngine {
    fn default() -> Self {
        let mut malicious_ja3: HashMap<String, String> = HashMap::new();
        // Load all live Abuse.ch SSLBL JA3 fingerprints from embedded Threat Intel
        for (hash, family) in &crate::threat_intel::embedded_intel().malicious_ja3 {
            malicious_ja3.insert(hash.clone(), format!("Abuse.ch SSLBL ({})", family));
        }
        // Well-known offensive C2 & malware TLS JA3 fingerprints
        malicious_ja3.insert(
            "72a589da586844d7f0818ce684948eea".to_string(),
            "Cobalt Strike Beacon (Default Java/WinINet TLS)".to_string(),
        );
        malicious_ja3.insert(
            "a0e9f5d64349fb13191bc781f81f42e1".to_string(),
            "Metasploit Meterpreter Reverse HTTPS".to_string(),
        );
        malicious_ja3.insert(
            "e7d705a3286e19ea42f587b344ee6865".to_string(),
            "Tor / Hidden Service C2 Client".to_string(),
        );
        malicious_ja3.insert(
            "6734f37431670b3ab4292b8f60f29984".to_string(),
            "TrickBot / Emotet Malware TLS Stack".to_string(),
        );
        malicious_ja3.insert(
            "4d7a28d6f2263ed61de88ca66eb011e3".to_string(),
            "Sliver C2 Go TLS Implant".to_string(),
        );

        let mut malicious_ja4 = HashMap::new();
        malicious_ja4.insert(
            "t13d1516h2_8daaf6152771_e5627efa2ab1".to_string(),
            "Sliver / Go C2 Implant (JA4)",
        );
        malicious_ja4.insert(
            "t12d190800_d83cc789557e_7af1cd913f42".to_string(),
            "Cobalt Strike Malleable HTTPS (JA4)",
        );

        let non_network_processes = vec![
            "notepad.exe",
            "calc.exe",
            "calculatorapp.exe",
            "mspaint.exe",
            "wordpad.exe",
            "cat",
            "ls",
            "cp",
            "mv",
        ];

        Self {
            malicious_ja3,
            malicious_ja4,
            non_network_processes,
        }
    }
}

impl NetworkIntelEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates a domain name for DGA (Domain Generation Algorithm) characteristics.
    pub fn analyze_domain_dga(&self, domain: &str) -> DgaAssessment {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let parts: Vec<&str> = clean.split('.').collect();
        let label = if parts.len() >= 2 {
            parts[parts.len() - 2].to_string()
        } else {
            clean.clone()
        };

        let entropy = shannon_entropy(label.as_bytes());
        let len = label.len().max(1) as f64;
        let digits = label.chars().filter(|c| c.is_ascii_digit()).count() as f64;
        let vowels = label
            .chars()
            .filter(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'))
            .count() as f64;
        let alpha = label.chars().filter(|c| c.is_ascii_alphabetic()).count() as f64;
        let consonants = (alpha - vowels).max(0.0);

        let digit_ratio = digits / len;
        let consonant_ratio = if alpha > 0.0 { consonants / alpha } else { 0.0 };

        // Composite DGA score (0.0 ..= 1.0)
        let mut score = 0.0;
        if label.len() >= 10 {
            score += 0.20;
        }
        if entropy >= 3.35 {
            score += ((entropy - 3.1) * 0.45).min(0.45);
        }
        if digit_ratio >= 0.20 {
            score += 0.25;
        }
        if consonant_ratio >= 0.78 && label.len() >= 8 {
            score += 0.25;
        }
        let dga_score = score.min(1.0);
        let is_dga = dga_score >= 0.65;

        DgaAssessment {
            domain: clean,
            label,
            entropy,
            digit_ratio,
            consonant_ratio,
            dga_score,
            is_dga,
        }
    }

    pub fn inspect_dns_query(&self, pid: u32, domain: &str) -> Option<ThreatAlert> {
        let res = self.analyze_domain_dga(domain);
        if !res.is_dga {
            return None;
        }
        Some(ThreatAlert {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            severity: Severity::High,
            rule_id: "GHOST-NET-DGA".to_string(),
            title: "Suspicious DGA C2 Domain Sinkholed".to_string(),
            description: format!(
                "Domain '{}' scored {:.0}% DGA probability (entropy={:.2}, digits={:.0}%, consonants={:.0}%).",
                res.domain,
                res.dga_score * 100.0,
                res.entropy,
                res.digit_ratio * 100.0,
                res.consonant_ratio * 100.0
            ),
            verdict: Verdict::Block,
            pid: if pid > 0 { Some(pid) } else { None },
            target_path: None,
            remote_addr: Some(res.domain),
            mitre_tactic: Some("TA0011 - Command and Control (T1568.002 DGA)".to_string()),
        })
    }

    /// Inspects a TLS ClientHello JA3 or JA4 fingerprint without decrypting traffic.
    pub fn inspect_tls_fingerprint(
        &self,
        pid: u32,
        ja3_opt: Option<&str>,
        ja4_opt: Option<&str>,
        remote_addr: &str,
    ) -> Option<ThreatAlert> {
        if let Some(ja3) = ja3_opt {
            let norm = ja3.trim().to_ascii_lowercase();
            if let Some(family) = self.malicious_ja3.get(&norm) {
                return Some(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-TLS-JA3".to_string(),
                    title: format!("Malicious TLS JA3 Fingerprint: {}", family),
                    description: format!(
                        "Encrypted TLS handshake from PID {} to {} matched known C2 JA3 '{}'",
                        pid, remote_addr, norm
                    ),
                    verdict: Verdict::Block,
                    pid: if pid > 0 { Some(pid) } else { None },
                    target_path: None,
                    remote_addr: Some(remote_addr.to_string()),
                    mitre_tactic: Some("TA0011 - Command and Control (T1573)".to_string()),
                });
            }
        }

        if let Some(ja4) = ja4_opt {
            let norm = ja4.trim().to_ascii_lowercase();
            if let Some(family) = self.malicious_ja4.get(&norm) {
                return Some(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-TLS-JA4".to_string(),
                    title: format!("Malicious TLS JA4 Fingerprint: {}", family),
                    description: format!(
                        "Encrypted TLS handshake from PID {} to {} matched known C2 JA4 '{}'",
                        pid, remote_addr, norm
                    ),
                    verdict: Verdict::Block,
                    pid: if pid > 0 { Some(pid) } else { None },
                    target_path: None,
                    remote_addr: Some(remote_addr.to_string()),
                    mitre_tactic: Some("TA0011 - Command and Control (T1573)".to_string()),
                });
            }
        }

        None
    }

    /// Detects unexpected outbound connections from local-only binaries (process injection / exfiltration).
    pub fn inspect_process_network(
        &self,
        pid: u32,
        process_name: &str,
        remote_addr: &str,
        remote_port: u16,
    ) -> Option<ThreatAlert> {
        let lower = process_name.to_ascii_lowercase();
        if self.non_network_processes.iter().any(|p| lower.ends_with(p)) {
            return Some(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::High,
                rule_id: "GHOST-NET-PROC-ANOMALY".to_string(),
                title: "Unexpected Outbound Connection from Local-Only Process".to_string(),
                description: format!(
                    "Process '{}' (PID {}) opened outbound connection to {}:{} (possible process hollowing/injection).",
                    process_name, pid, remote_addr, remote_port
                ),
                verdict: Verdict::Block,
                pid: Some(pid),
                target_path: Some(process_name.to_string()),
                remote_addr: Some(format!("{}:{}", remote_addr, remote_port)),
                mitre_tactic: Some("TA0010 - Exfiltration / TA0005 - T1055".to_string()),
            });
        }
        None
    }
}
