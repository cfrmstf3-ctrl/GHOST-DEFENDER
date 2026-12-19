use chrono::{DateTime, Utc};
use ghost_common::{Severity, ThreatAlert, Verdict};
use std::collections::HashMap;
use uuid::Uuid;

/// Correlated multi-stage attack Kill-Chain linked by PID.
/// Connects individual alerts (e.g. Initial Execution -> Credential Access -> C2 Exfiltration)
/// into a single high-confidence incident card.
#[derive(Debug, Clone)]
pub struct KillChainIncident {
    pub pid: u32,
    pub stages: Vec<String>,
    pub highest_severity: Severity,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub alert_count: usize,
    pub summary: String,
}

pub struct KillChainCorrelator {
    chains: HashMap<u32, KillChainIncident>,
}

impl Default for KillChainCorrelator {
    fn default() -> Self {
        Self::new()
    }
}

impl KillChainCorrelator {
    pub fn new() -> Self {
        Self {
            chains: HashMap::new(),
        }
    }

    pub fn ingest(&mut self, alert: &ThreatAlert) -> Option<KillChainIncident> {
        let pid = alert.pid?;
        if pid == 0 {
            return None;
        }
        let stage = format!("{} ({})", alert.title, alert.rule_id);
        let entry = self.chains.entry(pid).or_insert_with(|| KillChainIncident {
            pid,
            stages: Vec::new(),
            highest_severity: alert.severity,
            first_seen: alert.timestamp,
            last_seen: alert.timestamp,
            alert_count: 0,
            summary: String::new(),
        });

        entry.alert_count += 1;
        entry.last_seen = alert.timestamp;
        if alert.severity > entry.highest_severity {
            entry.highest_severity = alert.severity;
        }
        if !entry.stages.contains(&stage) {
            entry.stages.push(stage);
        }
        entry.summary = entry.stages.join(" -> ");

        if entry.stages.len() >= 2 {
            Some(entry.clone())
        } else {
            None
        }
    }

    pub fn active_incidents(&self) -> Vec<KillChainIncident> {
        let mut out: Vec<_> = self.chains.values().cloned().collect();
        out.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        out
    }

    /// Builds a high-confidence KillProcess escalation alert when a PID triggers >=2 attack stages.
    pub fn escalate_alert(incident: &KillChainIncident) -> ThreatAlert {
        ThreatAlert {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            severity: Severity::Critical,
            rule_id: "GHOST-KILLCHAIN-ESCALATE".to_string(),
            title: format!("Multi-Stage Attack Kill-Chain Confirmed (PID {})", incident.pid),
            description: format!(
                "PID {} triggered {} distinct attack stages ({} alerts): {}",
                incident.pid,
                incident.stages.len(),
                incident.alert_count,
                incident.summary
            ),
            verdict: Verdict::KillProcess,
            pid: Some(incident.pid),
            target_path: None,
            remote_addr: None,
            mitre_tactic: Some("TA0002/TA0006/TA0040 - Correlated Multi-Stage Intrusion".to_string()),
        }
    }
}
