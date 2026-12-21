mod api;

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use ghost_common::{EventPayload, GhostConfig, RuleSet, SecurityEvent, ThreatAlert, Verdict};
use ghost_engine::{
    detect_live_c2_alerts, threat_intel_stats, AntiRansomwareShield, BehavioralEngine,
    CredentialShield, FirmwareByovdGuard, ForensicsStore, KillChainCorrelator, NetworkIntelEngine,
    PatternRuleSet, PersistenceGuard, QuarantineVault, RamPatrolSquad, SafetyGuard, SigmaEngine,
    SignedUpdater, StaticScanner,
};
use ghost_platform::{create_backend, ipc, monitor, PlatformBackend};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use uuid::Uuid;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "ghost-defender",
    version,
    about = "GHOST DEFENDER — Cross-Platform (Windows & Linux) 4-Layer Kernel-Assisted Cybersecurity Shield"
)]
struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, default_value = "config/ghost-defender.toml")]
    config: PathBuf,

    /// Audit / Dry-Run mode: evaluate and log all detections without killing or quarantining
    #[arg(long, global = true)]
    dry_run: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Display platform, kernel shield, IPC, and 4-layer detection engine status
    Status,
    /// Parallel zero-copy (mmap) 4-layer scan (Bloom+Hash, YARA-style, goblin PE/ELF, Local ML)
    Scan {
        /// File or directory path to scan
        path: PathBuf,
        /// Automatically quarantine malicious files (AES-256-GCM)
        #[arg(long)]
        quarantine: bool,
    },
    /// Start the real-time Ghost Defender protection daemon with rollback & forensics
    Protect,
    /// Manage the AES-256-GCM encrypted quarantine vault
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Emergency host network isolation (C2 containment)
    Isolate {
        /// Enable full host outbound isolation (false = restore network)
        #[arg(long)]
        enable: bool,
    },
    /// Query the SQLite forensic audit log
    Forensics {
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
    /// Ed25519 signed atomic updates for rules/models
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    /// Inspect DNS DGA entropy or TLS JA3/JA4 C2 fingerprint
    NetCheck {
        /// Domain name to test for DGA (e.g. xk9q2m1z8a4p.com)
        #[arg(long)]
        domain: Option<String>,
        /// TLS JA3 MD5 hash to check against C2 threat intel
        #[arg(long)]
        ja3: Option<String>,
    },
    /// Run an immediate Persistence & binary integrity audit
    Persistence,
    /// Run an immediate RAM & Rootkit Patrol sweep (unbacked RWX shellcode & hidden PIDs)
    Patrol,
    /// Compile & validate YARA-lite rule packs (built-in + `yara_rules_dir`), optionally test a file
    Rules {
        /// Extra .yar file to compile alongside the configured packs
        #[arg(long)]
        file: Option<PathBuf>,
        /// Run the compiled rules against this file and print every match with evidence
        #[arg(long)]
        test: Option<PathBuf>,
    },
}

/// Compiles the embedded YARA-lite packs plus any `.yar` files in the configured directory,
/// logging (not failing on) broken rules.
fn load_pattern_rules(config: &GhostConfig) -> Arc<PatternRuleSet> {
    let (set, errors) = PatternRuleSet::builtin_with_dir(Some(&config.yara_rules_dir));
    for e in &errors {
        warn!("YARA-lite rule skipped: {}", e);
    }
    Arc::new(set)
}

#[derive(Subcommand)]
enum QuarantineAction {
    List,
    Restore {
        id: Uuid,
        #[arg(short, long)]
        dest: Option<PathBuf>,
    },
    Purge { id: Uuid },
}

#[derive(Subcommand)]
enum UpdateAction {
    /// Generate a new Ed25519 signing keypair
    Keygen,
    /// Verify Ed25519 signature and atomically apply a new rules bundle
    Apply {
        bundle_path: PathBuf,
        signature_hex: String,
    },
}

fn load_config(path: &Path) -> GhostConfig {
    if path.exists() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(cfg) = toml::from_str::<GhostConfig>(&raw) {
                return cfg;
            }
        }
    }
    GhostConfig::default()
}

fn load_rules(path: &Path) -> RuleSet {
    if path.exists() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(rules) = serde_json::from_str::<RuleSet>(&raw) {
                return rules;
            }
        }
    }
    RuleSet::default()
}

fn enforce_alert(
    alert: &ThreatAlert,
    enforce: bool,
    safety: &SafetyGuard,
    backend: &dyn PlatformBackend,
    vault: &QuarantineVault,
    forensics: &ForensicsStore,
) {
    let (effective_verdict, safety_note) = safety.evaluate_safe_verdict(alert);

    if effective_verdict == Verdict::Allow {
        info!(
            "[EXCLUDED] Skipping alert {} for {:?} ({:?})",
            alert.rule_id, alert.target_path, safety_note
        );
        return;
    }

    warn!(
        "[ALERT][{:?}] {} ({}) — {} | Verdict={:?} (safety={:?})",
        alert.severity, alert.title, alert.rule_id, alert.description, effective_verdict, safety_note
    );

    let mut action_taken = safety_note
        .map(|n| format!("downgraded:{}", n))
        .unwrap_or_else(|| "logged_only".to_string());

    if enforce {
        match effective_verdict {
            Verdict::KillProcess => {
                if let Some(pid) = alert.pid {
                    if pid > 0 {
                        match backend.kill_process(pid) {
                            Ok(_) => {
                                info!("Terminated malicious PID {}", pid);
                                action_taken = format!("killed_pid:{}", pid);
                            }
                            Err(e) => error!("Failed to terminate PID {}: {}", pid, e),
                        }
                    }
                }
            }
            Verdict::SuspendProcess => {
                if let Some(pid) = alert.pid {
                    if pid > 0 {
                        match backend.suspend_process(pid) {
                            Ok(_) => {
                                info!("Suspended/contained PID {}", pid);
                                action_taken = format!("suspended_pid:{}", pid);
                            }
                            Err(e) => error!("Failed to suspend PID {}: {}", pid, e),
                        }
                    }
                }
            }
            Verdict::Quarantine => {
                if let Some(target) = &alert.target_path {
                    let path = Path::new(target);
                    if path.exists() && path.is_file() {
                        match vault.quarantine_file(path, &alert.title) {
                            Ok(entry) => {
                                info!("AES-256-GCM Quarantined '{}' as {}", target, entry.id);
                                action_taken = format!("quarantined:{}", entry.id);
                            }
                            Err(e) => error!("Failed to quarantine '{}': {}", target, e),
                        }
                    }
                }
            }
            Verdict::Block => {
                if let Some(remote) = &alert.remote_addr {
                    let ip = remote.split(':').next().unwrap_or(remote);
                    match backend.block_remote_ip(ip) {
                        Ok(_) => {
                            info!("Blocked C2 IP {}", ip);
                            action_taken = format!("blocked_ip:{}", ip);
                        }
                        Err(e) => error!("Failed to block IP {}: {}", ip, e),
                    }
                }
            }
            Verdict::AlertOnly | Verdict::Allow => {}
        }
    }

    let _ = forensics.record_alert(alert, &action_taken);
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let config = load_config(&cli.config);
    let rules = load_rules(&config.rules_path);
    let backend = create_backend();
    let vault = QuarantineVault::open(&config.quarantine_dir)?;
    let forensics = ForensicsStore::open(&config.forensics_db_path)?;
    let safety = Arc::new(SafetyGuard::new(cli.dry_run, Vec::new()));

    match cli.command {
        Commands::Status => {
            let ks = backend.kernel_status();
            let ti = threat_intel_stats();
            let sigma = SigmaEngine::new();
            println!("=== GHOST DEFENDER v{} STATUS ===", env!("CARGO_PKG_VERSION"));
            println!("OS Platform     : {}", ks.os);
            println!("Kernel Backend  : {}", ks.backend_name);
            println!("Ring-0 Active   : {}", ks.kernel_connected);
            println!("Kernel Detail   : {}", ks.detail);
            println!("Auth IPC Pipe   : {}", ipc::default_ipc_endpoint());
            println!("Enforce Mode    : {}", config.enforce_mode);
            println!("Scanner Threads : {} (Zero-Copy mmap + Script De-obfuscator + Smart Cache)", config.max_scanner_threads);
            println!("Detection Layers: Bloom+SHA256 | YARA+Base64/UTF16 | goblin PE/ELF+Overlay | Local ML | Sigma | KillChain");
            println!("Signature Rules : {}", rules.signature_rules.len());
            println!("EDR Rules       : {}", rules.behavioral_rules.len());
            println!("Sigma Rules     : {}", sigma.rule_count());
            println!(
                "YARA-lite Rules : {} (embedded packs + {})",
                load_pattern_rules(&config).rule_count(),
                config.yara_rules_dir.display()
            );
            println!(
                "Threat Intel DB : {} C2 IPs | {} JA3 C2 Hashes | {} BYOVD Driver Hashes",
                ti.c2_ips + rules.blocked_ips.len(),
                ti.ja3_fingerprints,
                ti.loldrivers_hashes
            );
            println!("Quarantine Vault: {} (AES-256-GCM)", config.quarantine_dir.display());
            println!("Rollback Cache  : {}", config.rollback_cache_dir.display());
            println!("Forensics DB    : {}", config.forensics_db_path.display());
        }

        Commands::Scan { path, quarantine } => {
            let scanner = StaticScanner::new(
                rules,
                config.anti_ransomware.entropy_threshold,
                config.trusted_paths.clone(),
                config.composite_quarantine_score,
            )
            .with_pattern_rules(load_pattern_rules(&config));

            let files: Vec<PathBuf> = WalkDir::new(&path)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path())
                .collect();

            info!(
                "Scanning {} file(s) with {} bounded worker thread(s)...",
                files.len(),
                config.max_scanner_threads
            );

            let reports = scanner.scan_paths_parallel(&files, config.max_scanner_threads);
            let mut threats = 0usize;
            let mut cache_hits = 0usize;

            for report in &reports {
                if report.cached_hit {
                    cache_hits += 1;
                }
                for alert in &report.alerts {
                    threats += 1;
                    enforce_alert(alert, quarantine, &safety, backend.as_ref(), &vault, &forensics);
                }
            }

            info!(
                "Scan complete. Files: {}, Cache hits: {}, Threat alerts: {}",
                reports.len(),
                cache_hits,
                threats
            );
        }

        Commands::Protect => {
            let ks = backend.kernel_status();
            info!(
                "Starting GHOST DEFENDER on {} | Kernel: {} (connected={})",
                ks.os, ks.backend_name, ks.kernel_connected
            );

            let scanner = StaticScanner::new(
                rules.clone(),
                config.anti_ransomware.entropy_threshold,
                config.trusted_paths.clone(),
                config.composite_quarantine_score,
            )
            .with_pattern_rules(load_pattern_rules(&config));
            let edr = BehavioralEngine::new(rules.clone());
            let sigma = SigmaEngine::new();
            let mut killchain = KillChainCorrelator::new();
            let mut ransom_shield = AntiRansomwareShield::new(
                config.anti_ransomware.clone(),
                config.rollback_cache_dir.clone(),
            );

            // Auto-augment watched directories with real user drop zones (Downloads/Desktop/Documents)
            let mut watch_dirs = config.watched_directories.clone();
            if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
                let hpath = PathBuf::from(home);
                for sub in ["Downloads", "Desktop", "Documents"] {
                    let cand = hpath.join(sub);
                    if cand.is_dir() && !watch_dirs.contains(&cand) {
                        watch_dirs.push(cand);
                    }
                }
            }

            let (honeypots, snapshotted) = ransom_shield.arm_directories(&watch_dirs)?;
            info!(
                "Anti-Ransomware armed across {} dir(s): {} honeypot(s), {} file(s) snapshotted | Sigma={} | C2 IPs={}",
                watch_dirs.len(),
                honeypots.len(),
                snapshotted,
                sigma.rule_count(),
                edr.blocked_ip_count()
            );

            // Startup BYOVD vulnerable kernel driver audit
            let byovd_init = FirmwareByovdGuard::audit_system();
            info!(
                "BYOVD & Firmware Audit: {} driver(s) checked | SecureBoot={}",
                byovd_init.drivers_checked, byovd_init.secure_boot_status
            );
            for alert in &byovd_init.alerts {
                enforce_alert(alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
            }

            let (tx, mut rx) = mpsc::channel::<SecurityEvent>(4096);
            let _proc_handle =
                monitor::spawn_process_monitor(config.process_poll_interval_ms, tx.clone());
            let _fs_watcher = monitor::start_filesystem_monitor(&watch_dirs, tx.clone())?;

            // Start authenticated local IPC server (Windows Named Pipe / Linux Unix Socket)
            let ipc_backend = create_backend();
            let _ipc_handle = ipc::spawn_ipc_server(std::sync::Arc::new(move |req| match req {
                ipc::IpcRequest::Ping => ipc::IpcResponse {
                    ok: true,
                    message: "pong".to_string(),
                    peer_authenticated: true,
                },
                ipc::IpcRequest::Status => {
                    let s = ipc_backend.kernel_status();
                    ipc::IpcResponse {
                        ok: true,
                        message: format!("{} | {} | ring0={}", s.os, s.backend_name, s.kernel_connected),
                        peer_authenticated: true,
                    }
                }
                ipc::IpcRequest::IsolateHost { enable } => match ipc_backend.set_host_isolation(enable) {
                    Ok(_) => ipc::IpcResponse {
                        ok: true,
                        message: format!("host isolation set to {}", enable),
                        peer_authenticated: true,
                    },
                    Err(e) => ipc::IpcResponse {
                        ok: false,
                        message: e.to_string(),
                        peer_authenticated: true,
                    },
                },
                ipc::IpcRequest::BlockIp { ip } => match ipc_backend.block_remote_ip(&ip) {
                    Ok(_) => ipc::IpcResponse {
                        ok: true,
                        message: format!("blocked {}", ip),
                        peer_authenticated: true,
                    },
                    Err(e) => ipc::IpcResponse {
                        ok: false,
                        message: e.to_string(),
                        peer_authenticated: true,
                    },
                },
                ipc::IpcRequest::TriggerRollback => ipc::IpcResponse {
                    ok: true,
                    message: "rollback trigger acknowledged".to_string(),
                    peer_authenticated: true,
                },
            }));

            // Start Desktop GUI local HTTP/JSON Telemetry API on 127.0.0.1:7878
            let mut pguard = PersistenceGuard::new_for_current_os();
            let baseline_count = pguard.build_baseline();
            info!("Persistence Guard baseline armed: {} target files monitored", baseline_count);

            let gui_state = Arc::new(api::GuiApiState {
                backend: create_backend(),
                vault: QuarantineVault::open(&config.quarantine_dir)?,
                forensics: ForensicsStore::open(&config.forensics_db_path)?,
                net_intel: NetworkIntelEngine::new(),
                persistence: Mutex::new(pguard),
                isolated: Mutex::new(false),
                patrol_sweeps: Mutex::new(0),
            });
            let _api_handle = api::spawn_gui_api(gui_state.clone());

            // Continuous RAM & Rootkit Patrol Squad ("RAM Polisleri" — sweeps every 5s)
            let ram_state = gui_state.clone();
            let ram_safety = safety.clone();
            let ram_enforce = config.enforce_mode;
            tokio::spawn(async move {
                let mut patrol = RamPatrolSquad::new();
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                loop {
                    tick.tick().await;
                    let report = patrol.run_sweep();
                    *ram_state.patrol_sweeps.lock().unwrap() = patrol.total_sweeps();
                    for alert in report.alerts {
                        enforce_alert(
                            &alert,
                            ram_enforce,
                            &ram_safety,
                            ram_state.backend.as_ref(),
                            &ram_state.vault,
                            &ram_state.forensics,
                        );
                    }
                }
            });

            // Periodic Live C2 Network Socket Sweeper (every 5s against 1,791+ Abuse.ch/Feodo/ET C2 IPs & RAT ports)
            let net_state = gui_state.clone();
            let net_safety = safety.clone();
            let net_enforce = config.enforce_mode;
            let net_blocked_ips = rules.blocked_ips.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                loop {
                    tick.tick().await;
                    let c2_alerts = detect_live_c2_alerts(&net_blocked_ips);
                    for alert in c2_alerts {
                        enforce_alert(
                            &alert,
                            net_enforce,
                            &net_safety,
                            net_state.backend.as_ref(),
                            &net_state.vault,
                            &net_state.forensics,
                        );
                    }
                }
            });

            // Periodic Persistence + BYOVD drift audit task (every 30s)
            let p_state = gui_state.clone();
            let p_safety = safety.clone();
            let enforce_flag = config.enforce_mode;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                let mut sweeps: u64 = 0;
                loop {
                    tick.tick().await;
                    sweeps += 1;
                    let drift_alerts = p_state.persistence.lock().unwrap().audit_drift();
                    for alert in drift_alerts {
                        enforce_alert(
                            &alert,
                            enforce_flag,
                            &p_safety,
                            p_state.backend.as_ref(),
                            &p_state.vault,
                            &p_state.forensics,
                        );
                    }
                    if sweeps % 10 == 0 {
                        let byovd = FirmwareByovdGuard::audit_system();
                        for alert in byovd.alerts {
                            enforce_alert(
                                &alert,
                                enforce_flag,
                                &p_safety,
                                p_state.backend.as_ref(),
                                &p_state.vault,
                                &p_state.forensics,
                            );
                        }
                    }
                }
            });

            info!("All 6 live detection engines (4-Layer Static, Behavioral EDR, Sigma, KillChain, Live C2 Blocker, RAM/BYOVD Patrol) ACTIVE. Press Ctrl+C to stop.");

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        info!("Shutdown signal received. Stopping Ghost Defender...");
                        break;
                    }
                    Some(event) = rx.recv() => {
                        let _ = forensics.record_telemetry(&event);

                        // 1. Behavioral EDR + Sigma MITRE ATT&CK evaluation + KillChain auto-escalation
                        let mut live_alerts = edr.evaluate(&event);
                        live_alerts.extend(sigma.evaluate(&event));
                        for alert in &live_alerts {
                            enforce_alert(alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                            if let Some(incident) = killchain.ingest(alert) {
                                let esc = KillChainCorrelator::escalate_alert(&incident);
                                enforce_alert(&esc, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                            }
                        }

                        // 2. File events -> InfoStealer Credential Shield + Anti-Ransomware Rollback + 4-Layer Scanner
                        if let EventPayload::File(ref fev) = event.payload {
                            if let Some(cred_alert) = CredentialShield::inspect_credential_access(
                                fev.pid,
                                &fev.process_name,
                                &fev.path,
                            ) {
                                enforce_alert(&cred_alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                                if let Some(incident) = killchain.ingest(&cred_alert) {
                                    let esc = KillChainCorrelator::escalate_alert(&incident);
                                    enforce_alert(&esc, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                                }
                            }

                            if let Some(alert) = ransom_shield.inspect_file_event(fev) {
                                enforce_alert(&alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                                if config.anti_ransomware.rollback_enabled && !safety.is_dry_run() {
                                    let rb = ransom_shield.execute_rollback();
                                    warn!(
                                        "Ransomware Rollback executed: {} file(s) restored, {} failed.",
                                        rb.restored_files.len(),
                                        rb.failed_files.len()
                                    );
                                }
                            }
                            let p = Path::new(&fev.path);
                            if p.exists() && p.is_file() && !ransom_shield.is_honeypot(p) {
                                if let Ok(report) = scanner.scan_file(p) {
                                    for alert in &report.alerts {
                                        enforce_alert(alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Commands::Quarantine { action } => match action {
            QuarantineAction::List => {
                let entries = vault.list()?;
                if entries.is_empty() {
                    println!("AES-256-GCM Quarantine vault is empty.");
                } else {
                    for e in entries {
                        println!(
                            "{} | {} | SHA256={} | Reason: {} | At: {}",
                            e.id, e.original_path, e.sha256, e.reason, e.quarantined_at
                        );
                    }
                }
            }
            QuarantineAction::Restore { id, dest } => {
                let restored = vault.restore(id, dest.as_deref())?;
                safety.add_exclusion(&restored.to_string_lossy());
                println!(
                    "Verified AES-256-GCM tag and restored {} -> {} (added to temp allowlist)",
                    id,
                    restored.display()
                );
            }
            QuarantineAction::Purge { id } => {
                vault.purge(id)?;
                println!("Permanently purged quarantine entry {}", id);
            }
        },

        Commands::Isolate { enable } => {
            backend.set_host_isolation(enable)?;
            if enable {
                warn!("HOST NETWORK ISOLATION ENABLED — outbound traffic blocked.");
            } else {
                info!("Host network isolation DISABLED — normal connectivity restored.");
            }
        }

        Commands::Forensics { limit } => {
            let records = forensics.recent_alerts(limit)?;
            if records.is_empty() {
                println!("No forensic alerts recorded yet.");
            } else {
                for r in records {
                    println!(
                        "[{}] [{}] {} ({}) | PID={:?} | Path={:?} | Action={}",
                        r.timestamp, r.severity, r.title, r.rule_id, r.pid, r.target_path, r.action_taken
                    );
                }
            }
        }

        Commands::Update { action } => match action {
            UpdateAction::Keygen => {
                let (priv_hex, pub_hex) = SignedUpdater::generate_keypair_hex();
                println!("Ed25519 Private Key (KEEP SECRET): {}", priv_hex);
                println!("Ed25519 Public Key  (put in config): {}", pub_hex);
            }
            UpdateAction::Apply {
                bundle_path,
                signature_hex,
            } => {
                let pubkey = config
                    .update_public_key_hex
                    .as_deref()
                    .ok_or_else(|| anyhow!("update_public_key_hex is not configured in ghost-defender.toml"))?;
                let updater = SignedUpdater::from_public_key_hex(pubkey)?;
                let payload = fs::read(&bundle_path)?;
                updater.verify_and_apply_atomic(&payload, &signature_hex, &config.rules_path)?;
                println!(
                    "Ed25519 signature verified! Atomically updated {}",
                    config.rules_path.display()
                );
            }
        },

        Commands::NetCheck { domain, ja3 } => {
            let net_intel = NetworkIntelEngine::new();
            if let Some(d) = domain {
                let a = net_intel.analyze_domain_dga(&d);
                println!("=== DNS DGA ANALYSIS ===");
                println!("Domain          : {}", a.domain);
                println!("Label Entropy   : {:.2}", a.entropy);
                println!("Digit Ratio     : {:.0}%", a.digit_ratio * 100.0);
                println!("Consonant Ratio : {:.0}%", a.consonant_ratio * 100.0);
                println!("DGA Probability : {:.0}%", a.dga_score * 100.0);
                println!("Verdict         : {}", if a.is_dga { "BLOCK (DGA C2)" } else { "ALLOW" });
            }
            if let Some(j) = ja3 {
                match net_intel.inspect_tls_fingerprint(0, Some(&j), None, "cli-check") {
                    Some(alert) => println!("[MALICIOUS JA3] {} — {}", alert.title, alert.description),
                    None => println!("[CLEAN JA3] {} not found in C2 JA3 database.", j),
                }
            }
        }

        Commands::Persistence => {
            let mut guard = PersistenceGuard::new_for_current_os();
            let count = guard.build_baseline();
            println!("=== PERSISTENCE GUARD AUDIT ===");
            println!("Monitored Persistence Files Indexed: {}", count);
            for (path, cat) in guard.watch_targets() {
                println!("  - [{}] {} (exists={})", cat, path.display(), path.exists());
            }
        }

        Commands::Patrol => {
            let mut squad = RamPatrolSquad::new();
            let report = squad.run_sweep();
            println!("=== RAM & ROOTKIT PATROL SWEEP ===");
            println!("Processes Inspected : {}", report.processes_inspected);
            println!("RWX Regions Flagged : {}", report.rwx_regions_found);
            println!("Hidden PIDs Flagged : {}", report.hidden_pids_found);
            for alert in &report.alerts {
                enforce_alert(alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
            }
        }

        Commands::Rules { file, test } => {
            let extra: Vec<PathBuf> = file.into_iter().collect();
            let (set, errors) = PatternRuleSet::load(Some(&config.yara_rules_dir), &extra);
            println!("=== YARA-LITE RULES ===");
            println!("Compiled rules : {}", set.rule_count());
            println!("Rule directory : {}", config.yara_rules_dir.display());
            if errors.is_empty() {
                println!("Errors         : none");
            } else {
                println!("Errors         : {}", errors.len());
                for e in &errors {
                    println!("  ✗ {}", e);
                }
            }
            if let Some(target) = test {
                let data = fs::read(&target)?;
                let matches = set.scan(&data);
                println!("\nTest target    : {} ({} bytes)", target.display(), data.len());
                if matches.is_empty() {
                    println!("No rule matched.");
                }
                for m in &matches {
                    println!(
                        "  ✓ {} [{}] — {}",
                        m.rule,
                        m.meta_str("severity").unwrap_or("high"),
                        m.meta_str("description").unwrap_or("")
                    );
                    for h in &m.strings {
                        println!("      {} @ 0x{:x}: {}", h.id, h.offset, h.preview);
                    }
                }
            }
            if !errors.is_empty() {
                return Err(anyhow!("{} rule(s) failed to compile", errors.len()));
            }
        }
    }

    Ok(())
}
