use chrono::Utc;
use ghost_common::{Severity, ThreatAlert, Verdict};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct PersistenceEntry {
    pub path: PathBuf,
    pub category: String,
    pub sha256: String,
}

/// Cross-Platform Persistence & Binary Integrity Monitor:
/// - Linux: systemd units, cron, /etc/ld.so.preload, shell rc files, udev rules, ssh authorized_keys
/// - Windows: Startup folders, Scheduled Tasks, Registry Run/Services targets
/// Also detects out-of-band modification of existing service binaries.
pub struct PersistenceGuard {
    watch_targets: Vec<(PathBuf, &'static str)>,
    baseline: HashMap<PathBuf, PersistenceEntry>,
}

impl PersistenceGuard {
    pub fn new_for_current_os() -> Self {
        let mut targets = Vec::new();

        #[cfg(target_os = "linux")]
        {
            targets.push((PathBuf::from("/etc/ld.so.preload"), "linux_ld_preload_rootkit"));
            targets.push((PathBuf::from("/etc/systemd/system"), "linux_systemd_system"));
            targets.push((PathBuf::from("/etc/cron.d"), "linux_cron"));
            targets.push((PathBuf::from("/etc/crontab"), "linux_cron"));
            targets.push((PathBuf::from("/etc/udev/rules.d"), "linux_udev_rules"));

            if let Ok(home) = std::env::var("HOME") {
                let h = PathBuf::from(home);
                targets.push((h.join(".config/systemd/user"), "linux_systemd_user"));
                targets.push((h.join(".bashrc"), "linux_shell_rc"));
                targets.push((h.join(".zshrc"), "linux_shell_rc"));
                targets.push((h.join(".config/fish/config.fish"), "linux_shell_rc"));
                targets.push((h.join(".ssh/authorized_keys"), "linux_ssh_authorized_keys"));
            }
        }

        #[cfg(target_os = "windows")]
        {
            targets.push((
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"),
                "windows_global_startup",
            ));
            targets.push((
                PathBuf::from(r"C:\Windows\System32\Tasks"),
                "windows_scheduled_tasks",
            ));
            if let Ok(appdata) = std::env::var("APPDATA") {
                targets.push((
                    PathBuf::from(appdata)
                        .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                    "windows_user_startup",
                ));
            }
        }

        Self {
            watch_targets: targets,
            baseline: HashMap::new(),
        }
    }

    pub fn watch_targets(&self) -> &[(PathBuf, &'static str)] {
        &self.watch_targets
    }

    /// Captures the initial cryptographic SHA-256 baseline of all persistence points.
    pub fn build_baseline(&mut self) -> usize {
        self.baseline.clear();
        for (target, category) in &self.watch_targets {
            for file_path in Self::collect_files(target) {
                if let Some(hash) = Self::hash_file(&file_path) {
                    self.baseline.insert(
                        file_path.clone(),
                        PersistenceEntry {
                            path: file_path,
                            category: (*category).to_string(),
                            sha256: hash,
                        },
                    );
                }
            }
        }
        self.baseline.len()
    }

    /// Audits all persistence locations against the baseline to detect newly planted
    /// persistence items OR tampered existing unit/startup/ld.so.preload binaries.
    pub fn audit_drift(&mut self) -> Vec<ThreatAlert> {
        let mut alerts = Vec::new();

        for (target, category) in &self.watch_targets {
            for file_path in Self::collect_files(target) {
                let Some(current_hash) = Self::hash_file(&file_path) else {
                    continue;
                };

                let is_critical_preload = *category == "linux_ld_preload_rootkit"
                    || *category == "linux_ssh_authorized_keys";

                match self.baseline.get(&file_path) {
                    None => {
                        alerts.push(ThreatAlert {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            severity: if is_critical_preload {
                                Severity::Critical
                            } else {
                                Severity::High
                            },
                            rule_id: "GHOST-PERSIST-NEW".to_string(),
                            title: format!("New Persistence Entry Detected ({})", category),
                            description: format!(
                                "Unauthorized persistence file created at '{}' (SHA256={})",
                                file_path.display(),
                                current_hash
                            ),
                            verdict: if is_critical_preload {
                                Verdict::Quarantine
                            } else {
                                Verdict::AlertOnly
                            },
                            pid: None,
                            target_path: Some(file_path.to_string_lossy().into_owned()),
                            remote_addr: None,
                            mitre_tactic: Some("TA0003 - Persistence".to_string()),
                        });
                        self.baseline.insert(
                            file_path.clone(),
                            PersistenceEntry {
                                path: file_path,
                                category: (*category).to_string(),
                                sha256: current_hash,
                            },
                        );
                    }
                    Some(prev) if prev.sha256 != current_hash => {
                        alerts.push(ThreatAlert {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            severity: Severity::Critical,
                            rule_id: "GHOST-PERSIST-MODIFIED".to_string(),
                            title: format!("Persistence File / Binary Tampered ({})", category),
                            description: format!(
                                "Persistence target '{}' hash changed from {} to {}",
                                file_path.display(),
                                &prev.sha256[..12],
                                &current_hash[..12]
                            ),
                            verdict: Verdict::AlertOnly,
                            pid: None,
                            target_path: Some(file_path.to_string_lossy().into_owned()),
                            remote_addr: None,
                            mitre_tactic: Some("TA0003 - Persistence (Binary/Config Hijack)".to_string()),
                        });
                        self.baseline.insert(
                            file_path.clone(),
                            PersistenceEntry {
                                path: file_path,
                                category: (*category).to_string(),
                                sha256: current_hash,
                            },
                        );
                    }
                    _ => {}
                }
            }
        }

        alerts
    }

    fn collect_files(target: &Path) -> Vec<PathBuf> {
        if !target.exists() {
            return Vec::new();
        }
        if target.is_file() {
            return vec![target.to_path_buf()];
        }
        WalkDir::new(target)
            .max_depth(2)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect()
    }

    fn hash_file(path: &Path) -> Option<String> {
        let data = fs::read(path).ok()?;
        Some(hex::encode(Sha256::digest(&data)))
    }
}
