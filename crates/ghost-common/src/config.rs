use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostConfig {
    pub node_name: String,
    pub enforce_mode: bool,
    pub kernel_bridge_enabled: bool,
    pub max_scanner_threads: usize,
    pub composite_block_score: u32,
    pub composite_quarantine_score: u32,
    pub anti_ransomware: AntiRansomwareConfig,
    pub quarantine_dir: PathBuf,
    pub rollback_cache_dir: PathBuf,
    pub forensics_db_path: PathBuf,
    pub rules_path: PathBuf,
    pub update_public_key_hex: Option<String>,
    pub trusted_paths: Vec<String>,
    pub watched_directories: Vec<PathBuf>,
    pub process_poll_interval_ms: u64,
    /// Directory of `.yar` pattern rules compiled by the YARA-lite engine.
    #[serde(default = "default_yara_rules_dir")]
    pub yara_rules_dir: PathBuf,
}

fn default_yara_rules_dir() -> PathBuf {
    PathBuf::from("config/yara")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiRansomwareConfig {
    pub enabled: bool,
    pub entropy_threshold: f64,
    pub mass_modify_threshold: usize,
    pub mass_modify_window_secs: u64,
    pub deploy_honeypots: bool,
    pub honeypot_filename: String,
    pub rollback_enabled: bool,
    pub max_rollback_file_mb: u64,
}

impl Default for GhostConfig {
    fn default() -> Self {
        let default_watch = if cfg!(target_os = "windows") {
            vec![PathBuf::from("C:\\Users")]
        } else {
            vec![PathBuf::from("/home"), PathBuf::from("/tmp")]
        };

        Self {
            node_name: "ghost-node-01".to_string(),
            enforce_mode: true,
            kernel_bridge_enabled: true,
            max_scanner_threads: 4,
            composite_block_score: 70,
            composite_quarantine_score: 85,
            anti_ransomware: AntiRansomwareConfig::default(),
            quarantine_dir: PathBuf::from("quarantine_vault"),
            rollback_cache_dir: PathBuf::from("rollback_cache"),
            forensics_db_path: PathBuf::from("forensics/ghost_forensics.db"),
            rules_path: PathBuf::from("config/rules.json"),
            update_public_key_hex: None,
            trusted_paths: vec![
                "C:\\Windows\\System32\\".to_string(),
                "/usr/bin/".to_string(),
                "/usr/sbin/".to_string(),
            ],
            watched_directories: default_watch,
            process_poll_interval_ms: 1000,
            yara_rules_dir: default_yara_rules_dir(),
        }
    }
}

impl Default for AntiRansomwareConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            entropy_threshold: 7.45,
            mass_modify_threshold: 25,
            mass_modify_window_secs: 5,
            deploy_honeypots: true,
            honeypot_filename: ".ghost_canary_do_not_modify.docx".to_string(),
            rollback_enabled: true,
            max_rollback_file_mb: 32,
        }
    }
}
