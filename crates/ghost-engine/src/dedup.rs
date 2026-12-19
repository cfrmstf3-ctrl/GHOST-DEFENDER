use chrono::{DateTime, Utc};
use ghost_common::{Severity, ThreatAlert, Verdict};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ActionableAlertCard {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub count: u32,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub what_happened: String,
    pub source_process: String,
    pub why_suspicious: String,
    pub recommended_action: Verdict,
    pub pid: Option<u32>,
    pub target_path: Option<String>,
}

/// Deduplicates storming alerts within a sliding window (default 10s) so 50 repeated hits
/// become 1 clean, actionable UX card ("50x engellendi") instead of alert fatigue.
pub struct AlertDeduplicator {
    window: Duration,
    active: HashMap<String, (Instant, ActionableAlertCard)>,
}

impl AlertDeduplicator {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window: Duration::from_secs(window_secs.max(2)),
            active: HashMap::new(),
        }
    }

    pub fn ingest(&mut self, alert: &ThreatAlert) -> ActionableAlertCard {
        let key = format!(
            "{}|{}|{}",
            alert.rule_id,
            alert.pid.unwrap_or(0),
            alert.target_path.as_deref().unwrap_or("")
        );
        let now = Instant::now();

        if let Some((last_inst, card)) = self.active.get_mut(&key) {
            if now.duration_since(*last_inst) <= self.window {
                *last_inst = now;
                card.count += 1;
                card.last_seen = alert.timestamp;
                return card.clone();
            }
        }

        let card = ActionableAlertCard {
            rule_id: alert.rule_id.clone(),
            title: alert.title.clone(),
            severity: alert.severity,
            count: 1,
            first_seen: alert.timestamp,
            last_seen: alert.timestamp,
            what_happened: alert.title.clone(),
            source_process: alert
                .pid
                .map(|p| format!("PID {}", p))
                .unwrap_or_else(|| "Dosya Tarayici".to_string()),
            why_suspicious: alert.description.clone(),
            recommended_action: alert.verdict,
            pid: alert.pid,
            target_path: alert.target_path.clone(),
        };

        self.active.insert(key, (now, card.clone()));
        card
    }

    pub fn active_cards(&self) -> Vec<ActionableAlertCard> {
        let mut list: Vec<_> = self.active.values().map(|(_, c)| c.clone()).collect();
        list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        list
    }
}
