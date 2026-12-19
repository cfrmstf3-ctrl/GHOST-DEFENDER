use anyhow::Result;
use chrono::Utc;
use ghost_common::{AntiRansomwareConfig, FileEvent, FileOperation, Severity, ThreatAlert, Verdict};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;
use walkdir::WalkDir;

/// Known active ransomware encrypted file extensions (instant trigger on File #1).
const KNOWN_RANSOM_EXTENSIONS: &[&str] = &[
    "lockbit", "blackcat", "akira", "play", "conti", "ryuk", "wannacry", "wnry", "wcry",
    "locked", "encrypted", "crypt", "crypted", "cerber", "revil", "medusa", "rhysida",
    "bianlian", "royal", "clop", "hive", "maze", "phobos", "djvu", "darkside", "babuk",
    "avoslocker", "alphv", "8base", "zepto", "locky", "odin", "enc", "ransom",
];

/// Classic ransom-note filename stems dropped alongside encrypted files.
const RANSOM_NOTE_MARKERS: &[&str] = &[
    "readme_decrypt", "how_to_decrypt", "how_to_recover", "restore_files",
    "restore-my-files", "decrypt_instructions", "your_files_are_encrypted",
    "recover_files", "akira_readme", "readme-for-decrypt", "lockbit_readme",
    "how_to_restore", "decrypt_your_files",
];

/// Common legitimate extensions excluded from zero-day mass-extension-change alerts.
const BENIGN_EXTENSIONS: &[&str] = &[
    "tmp", "temp", "bak", "log", "crdownload", "part", "download", "txt", "json", "csv",
    "xml", "yaml", "yml", "toml", "pdf", "jpg", "jpeg", "png", "gif", "webp", "mp4", "mp3",
    "zip", "7z", "rar", "tar", "gz", "docx", "xlsx", "pptx", "rs", "py", "js", "ts", "html",
    "css", "c", "cpp", "h", "o", "obj", "pdb", "dll", "exe", "cache", "db", "sqlite", "wal",
    "shm", "lock",
];

#[derive(Debug, Clone)]
pub struct RollbackReport {
    pub restored_files: Vec<PathBuf>,
    pub failed_files: Vec<PathBuf>,
}

/// Real-time Anti-Ransomware Shield with Pre-Modification Rollback Cache:
/// 1. Canary / Honeypot tripwire files in watched directories.
/// 2. Known ransomware extension & ransom-note instant trap (stops attack on File #1).
/// 3. Zero-day unknown mass-extension-change detector (>=5 renames/creates to same unknown ext in 10s).
/// 4. Sliding-window mass file modification / high-entropy burst detector.
/// 5. Shadow Snapshot Rollback Cache to automatically restore files tampered by ransomware.
pub struct AntiRansomwareShield {
    config: AntiRansomwareConfig,
    rollback_dir: PathBuf,
    honeypots: HashSet<PathBuf>,
    write_activity: HashMap<u32, VecDeque<Instant>>,
    /// Tracks `(pid, ext)` timestamps to catch zero-day ransomware inventing novel extensions
    ext_activity: HashMap<(u32, String), VecDeque<Instant>>,
    /// Maps original file path -> cached shadow backup path
    shadow_backups: HashMap<PathBuf, PathBuf>,
}

impl AntiRansomwareShield {
    pub fn new(config: AntiRansomwareConfig, rollback_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&rollback_dir);
        Self {
            config,
            rollback_dir,
            honeypots: HashSet::new(),
            write_activity: HashMap::new(),
            ext_activity: HashMap::new(),
            shadow_backups: HashMap::new(),
        }
    }

    /// Deploys hidden canary files AND takes an initial lightweight shadow snapshot
    /// of user documents (up to `max_rollback_file_mb`) for instant rollback.
    pub fn arm_directories(&mut self, directories: &[PathBuf]) -> Result<(Vec<PathBuf>, usize)> {
        let mut deployed = Vec::new();
        let mut snapshotted = 0usize;

        if !self.config.enabled {
            return Ok((deployed, snapshotted));
        }

        let canary_content = b"GHOST DEFENDER ANTI-RANSOMWARE CANARY FILE - DO NOT MODIFY OR DELETE\n\
                               This decoy document detects unauthorized encryption behavior.\n";

        let max_bytes = self.config.max_rollback_file_mb * 1024 * 1024;

        for dir in directories {
            if !dir.exists() || !dir.is_dir() {
                continue;
            }

            if self.config.deploy_honeypots {
                // Deploy top-down, configured, and bottom-up canary decoys so ransomware
                // traversing alphabetically in either direction hits a trap immediately.
                let decoy_names = [
                    "!00_ghost_canary_backup.docx",
                    self.config.honeypot_filename.as_str(),
                    "zzz_ghost_canary_ledger.xlsx",
                ];
                for name in decoy_names {
                    let canary_path = dir.join(name);
                    if !canary_path.exists() {
                        let _ = fs::write(&canary_path, canary_content);
                    }
                    self.honeypots.insert(canary_path.clone());
                    deployed.push(canary_path);
                }
            }

            if self.config.rollback_enabled {
                for entry in WalkDir::new(dir).max_depth(3).into_iter().filter_map(|e| e.ok()) {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let p = entry.path();
                    if self.is_honeypot(p) {
                        continue;
                    }
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() > 0 && meta.len() <= max_bytes {
                            if self.snapshot_file(p).is_ok() {
                                snapshotted += 1;
                            }
                        }
                    }
                }
            }
        }

        Ok((deployed, snapshotted))
    }

    pub fn snapshot_file(&mut self, original: &Path) -> Result<()> {
        if !self.config.rollback_enabled || !original.exists() {
            return Ok(());
        }
        let key = hex::encode(Sha256::digest(original.to_string_lossy().as_bytes()));
        let backup_path = self.rollback_dir.join(format!("{}.bak", key));
        fs::copy(original, &backup_path)?;
        self.shadow_backups
            .insert(original.to_path_buf(), backup_path);
        Ok(())
    }

    /// Rolls back all snapshotted files that were modified or deleted during a ransomware attack.
    pub fn execute_rollback(&self) -> RollbackReport {
        let mut restored = Vec::new();
        let mut failed = Vec::new();

        for (original, backup) in &self.shadow_backups {
            if !backup.exists() {
                continue;
            }
            if let Some(parent) = original.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match fs::copy(backup, original) {
                Ok(_) => restored.push(original.clone()),
                Err(_) => failed.push(original.clone()),
            }
        }

        RollbackReport {
            restored_files: restored,
            failed_files: failed,
        }
    }

    pub fn is_honeypot(&self, path: &Path) -> bool {
        if self.honeypots.contains(path) {
            return true;
        }
        path.file_name()
            .and_then(|n| n.to_str())
            .map(|name| {
                name == self.config.honeypot_filename
                    || name == "!00_ghost_canary_backup.docx"
                    || name == "zzz_ghost_canary_ledger.xlsx"
            })
            .unwrap_or(false)
    }

    pub fn inspect_file_event(&mut self, ev: &FileEvent) -> Option<ThreatAlert> {
        if !self.config.enabled {
            return None;
        }

        let path = Path::new(&ev.path);

        // 1. Instant kill + rollback trigger if a honeypot canary is touched
        if self.is_honeypot(path)
            && matches!(
                ev.operation,
                FileOperation::Write | FileOperation::Rename | FileOperation::Delete
            )
        {
            return Some(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                rule_id: "GHOST-RANSOM-HONEYPOT".to_string(),
                title: "Ransomware Honeypot Canary Triggered".to_string(),
                description: format!(
                    "Process {} (PID {}) attempted {:?} on decoy canary '{}'. Triggering immediate kill + rollback.",
                    ev.process_name, ev.pid, ev.operation, ev.path
                ),
                verdict: Verdict::KillProcess,
                pid: Some(ev.pid),
                target_path: Some(ev.path.clone()),
                remote_addr: None,
                mitre_tactic: Some("TA0040 - Impact (T1486)".to_string()),
            });
        }

        // 1B. Instant trigger on known ransomware encrypted extension OR ransom-note creation
        if matches!(
            ev.operation,
            FileOperation::Create | FileOperation::Write | FileOperation::Rename
        ) {
            let effective_path_str = ev.new_path.as_deref().unwrap_or(&ev.path);
            let effective_path = Path::new(effective_path_str);
            if let Some(fname) = effective_path.file_name().and_then(|n| n.to_str()) {
                let fname_l = fname.to_ascii_lowercase();
                if RANSOM_NOTE_MARKERS.iter().any(|m| fname_l.contains(m)) {
                    return Some(ThreatAlert {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        severity: Severity::Critical,
                        rule_id: "GHOST-RANSOM-NOTE".to_string(),
                        title: "Ransomware Ransom-Note Creation Blocked".to_string(),
                        description: format!(
                            "Process {} (PID {}) dropped suspected ransom note '{}'. Triggering immediate kill + rollback.",
                            ev.process_name, ev.pid, effective_path_str
                        ),
                        verdict: Verdict::KillProcess,
                        pid: Some(ev.pid),
                        target_path: Some(effective_path_str.to_string()),
                        remote_addr: None,
                        mitre_tactic: Some("TA0040 - Impact (T1486 Data Encrypted for Impact)".to_string()),
                    });
                }
            }

            if let Some(ext) = effective_path.extension().and_then(|e| e.to_str()) {
                let ext_l = ext.to_ascii_lowercase();
                if KNOWN_RANSOM_EXTENSIONS.contains(&ext_l.as_str()) {
                    return Some(ThreatAlert {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        severity: Severity::Critical,
                        rule_id: "GHOST-RANSOM-EXT".to_string(),
                        title: format!("Known Ransomware Extension (.{}) Detected", ext_l),
                        description: format!(
                            "Process {} (PID {}) wrote/renamed file with known ransomware extension '{}'. Triggering immediate kill + rollback.",
                            ev.process_name, ev.pid, effective_path_str
                        ),
                        verdict: Verdict::KillProcess,
                        pid: Some(ev.pid),
                        target_path: Some(effective_path_str.to_string()),
                        remote_addr: None,
                        mitre_tactic: Some("TA0040 - Impact (T1486 Data Encrypted for Impact)".to_string()),
                    });
                }

                // 1C. Zero-day unknown extension rapid rename/create burst (>= 5 files in 10s)
                if matches!(ev.operation, FileOperation::Rename | FileOperation::Create)
                    && !ext_l.is_empty()
                    && ext_l.len() <= 16
                    && !BENIGN_EXTENSIONS.contains(&ext_l.as_str())
                {
                    let now = Instant::now();
                    let ext_win = Duration::from_secs(10);
                    let eq = self.ext_activity.entry((ev.pid, ext_l.clone())).or_default();
                    eq.push_back(now);
                    while let Some(&front) = eq.front() {
                        if now.duration_since(front) > ext_win {
                            eq.pop_front();
                        } else {
                            break;
                        }
                    }
                    if eq.len() >= 5 {
                        return Some(ThreatAlert {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            severity: Severity::Critical,
                            rule_id: "GHOST-RANSOM-ZERODAY-EXT".to_string(),
                            title: format!("Zero-Day Ransomware Mass Extension Burst (.{})", ext_l),
                            description: format!(
                                "Process {} (PID {}) created/renamed {} files with unknown extension '.{}' within 10s. Latest: {}",
                                ev.process_name, ev.pid, eq.len(), ext_l, effective_path_str
                            ),
                            verdict: Verdict::KillProcess,
                            pid: Some(ev.pid),
                            target_path: Some(effective_path_str.to_string()),
                            remote_addr: None,
                            mitre_tactic: Some("TA0040 - Impact (T1486 Zero-Day Encryption)".to_string()),
                        });
                    }
                }
            }
        }

        // 2. Sliding-window mass modification / high-entropy burst detection
        if matches!(
            ev.operation,
            FileOperation::Write | FileOperation::Rename | FileOperation::Delete
        ) {
            let now = Instant::now();
            let window = Duration::from_secs(self.config.mass_modify_window_secs);
            let queue = self.write_activity.entry(ev.pid).or_default();
            queue.push_back(now);

            while let Some(&front) = queue.front() {
                if now.duration_since(front) > window {
                    queue.pop_front();
                } else {
                    break;
                }
            }

            let high_entropy = ev
                .entropy
                .map(|e| e >= self.config.entropy_threshold)
                .unwrap_or(false);

            if queue.len() >= self.config.mass_modify_threshold {
                let reason = if high_entropy {
                    "rapid high-entropy encryption burst"
                } else {
                    "abnormal mass file modification burst"
                };

                return Some(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-RANSOM-BURST".to_string(),
                    title: "Suspected Ransomware Encryption Burst".to_string(),
                    description: format!(
                        "Process {} (PID {}) performed {} modifications in {}s ({}). Latest target: {}",
                        ev.process_name,
                        ev.pid,
                        queue.len(),
                        self.config.mass_modify_window_secs,
                        reason,
                        ev.path
                    ),
                    verdict: Verdict::KillProcess,
                    pid: Some(ev.pid),
                    target_path: Some(ev.path.clone()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0040 - Impact (T1486)".to_string()),
                });
            }
        }

        None
    }
}
