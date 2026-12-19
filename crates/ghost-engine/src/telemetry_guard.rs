use chrono::Utc;
use ghost_common::{EventPayload, SecurityEvent, Severity, ThreatAlert, Verdict};
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

/// Blind-Spot & Event Drop Guard:
/// - Tracks every dropped ring-buffer / ETW / channel event.
/// - Prioritizes high-value Process/Tamper/Network events over noisy File I/O bursts.
/// - Emits a Blind-Spot alert if an attacker floods the sensor to blind telemetry.
pub struct TelemetryHealthGuard {
    total_events: AtomicU64,
    dropped_events: AtomicU64,
    high_priority_events: AtomicU64,
    drop_alert_threshold: u64,
}

impl TelemetryHealthGuard {
    pub fn new(drop_alert_threshold: u64) -> Self {
        Self {
            total_events: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
            high_priority_events: AtomicU64::new(0),
            drop_alert_threshold: drop_alert_threshold.max(1),
        }
    }

    pub fn is_high_priority(event: &SecurityEvent) -> bool {
        matches!(
            event.payload,
            EventPayload::Process(_)
                | EventPayload::TamperAttempt { .. }
                | EventPayload::Network(_)
                | EventPayload::Registry(_)
        )
    }

    pub fn record_event(&self, event: &SecurityEvent) {
        self.total_events.fetch_add(1, Ordering::Relaxed);
        if Self::is_high_priority(event) {
            self.high_priority_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a dropped event and returns a Blind-Spot alert when threshold is crossed.
    pub fn record_drop(&self) -> Option<ThreatAlert> {
        let drops = self.dropped_events.fetch_add(1, Ordering::Relaxed) + 1;
        if drops == self.drop_alert_threshold || drops % 500 == 0 {
            return Some(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::High,
                rule_id: "GHOST-SENSOR-BLINDSPOT".to_string(),
                title: "Telemetry Event Drop / Sensor Flood Detected".to_string(),
                description: format!(
                    "{} telemetry event(s) dropped due to backpressure. Possible sensor-blinding flood or heavy build I/O.",
                    drops
                ),
                verdict: Verdict::AlertOnly,
                pid: None,
                target_path: None,
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1562 Impair Defenses)".to_string()),
            });
        }
        None
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.total_events.load(Ordering::Relaxed),
            self.dropped_events.load(Ordering::Relaxed),
            self.high_priority_events.load(Ordering::Relaxed),
        )
    }
}
