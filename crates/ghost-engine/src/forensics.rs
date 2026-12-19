use crate::privacy::PrivacySanitizer;
use anyhow::Result;
use chrono::{Duration, Utc};
use ghost_common::{EventPayload, SecurityEvent, ThreatAlert};
use rusqlite::{params, Connection};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct ForensicRecord {
    pub id: String,
    pub timestamp: String,
    pub severity: String,
    pub rule_id: String,
    pub title: String,
    pub verdict: String,
    pub pid: Option<u32>,
    pub target_path: Option<String>,
    pub remote_addr: Option<String>,
    pub action_taken: String,
}

/// Crash-safe SQLite (WAL mode) Forensic Audit Store.
/// Records before/after telemetry, threat alerts, and remediation actions for incident response.
pub struct ForensicsStore {
    conn: Mutex<Connection>,
}

impl ForensicsStore {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;

             CREATE TABLE IF NOT EXISTS alerts (
                 id           TEXT PRIMARY KEY,
                 timestamp    TEXT NOT NULL,
                 severity     TEXT NOT NULL,
                 rule_id      TEXT NOT NULL,
                 title        TEXT NOT NULL,
                 description  TEXT NOT NULL,
                 verdict      TEXT NOT NULL,
                 pid          INTEGER,
                 target_path  TEXT,
                 remote_addr  TEXT,
                 mitre_tactic TEXT,
                 action_taken TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS telemetry (
                 id           TEXT PRIMARY KEY,
                 timestamp    TEXT NOT NULL,
                 source       TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC);
             CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry(timestamp DESC);",
        )?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn record_telemetry(&self, event: &SecurityEvent) -> Result<()> {
        // Redact PII / passwords / API tokens before persisting to SQLite
        let mut sanitized = event.clone();
        if let EventPayload::Process(ref mut p) = sanitized.payload {
            p.command_line = PrivacySanitizer::mask_command_line(&p.command_line);
        }
        let payload_json = serde_json::to_string(&sanitized.payload)?;
        let source = format!("{:?}", sanitized.source);
        let conn = self.conn.lock().expect("forensics mutex poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO telemetry (id, timestamp, source, payload_json) VALUES (?1, ?2, ?3, ?4)",
            params![
                sanitized.id.to_string(),
                sanitized.timestamp.to_rfc3339(),
                source,
                payload_json
            ],
        )?;
        Ok(())
    }

    /// Automatic data minimization: deletes forensic records older than `retention_days` (default 30).
    pub fn purge_older_than_days(&self, retention_days: i64) -> Result<usize> {
        let cutoff = (Utc::now() - Duration::days(retention_days.max(1))).to_rfc3339();
        let conn = self.conn.lock().expect("forensics mutex poisoned");
        let n1 = conn.execute("DELETE FROM telemetry WHERE timestamp < ?1", params![cutoff])?;
        let n2 = conn.execute("DELETE FROM alerts WHERE timestamp < ?1", params![cutoff])?;
        Ok(n1 + n2)
    }

    pub fn record_alert(&self, alert: &ThreatAlert, action_taken: &str) -> Result<()> {
        let conn = self.conn.lock().expect("forensics mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO alerts
             (id, timestamp, severity, rule_id, title, description, verdict, pid, target_path, remote_addr, mitre_tactic, action_taken)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                alert.id.to_string(),
                alert.timestamp.to_rfc3339(),
                format!("{:?}", alert.severity),
                alert.rule_id,
                alert.title,
                alert.description,
                format!("{:?}", alert.verdict),
                alert.pid.map(|p| p as i64),
                alert.target_path,
                alert.remote_addr,
                alert.mitre_tactic,
                action_taken
            ],
        )?;
        Ok(())
    }

    pub fn recent_alerts(&self, limit: usize) -> Result<Vec<ForensicRecord>> {
        let conn = self.conn.lock().expect("forensics mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, severity, rule_id, title, verdict, pid, target_path, remote_addr, action_taken
             FROM alerts ORDER BY timestamp DESC LIMIT ?1",
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let pid_opt: Option<i64> = row.get(6)?;
            Ok(ForensicRecord {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                severity: row.get(2)?,
                rule_id: row.get(3)?,
                title: row.get(4)?,
                verdict: row.get(5)?,
                pid: pid_opt.map(|p| p as u32),
                target_path: row.get(7)?,
                remote_addr: row.get(8)?,
                action_taken: row.get(9)?,
            })
        })?;

        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }
}
