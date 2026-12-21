mod api;

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use ghost_common::{EventPayload, GhostConfig, RuleSet, SecurityEvent, Severity, ThreatAlert, Verdict};
use ghost_engine::{
    detect_live_c2_alerts, threat_intel_stats, AntiRansomwareShield, BehavioralEngine,
    analyze_script, os_security, read_pending_plan, submit_decision, CredentialShield, FirmwareByovdGuard, ForensicsStore, KillChainCorrelator, NetworkIntelEngine,
    PatternRuleSet, PersistenceGuard, QuarantineVault, RamPatrolSquad, RollbackDecision, SafetyGuard, ScriptLang, SigmaEngine,
    SignedUpdater, StaticScanner, WriterTracker,
};
use ghost_platform::{create_backend, ipc, monitor, PlatformBackend};
use std::fs;
use std::path::{Path, PathBuf};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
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
    /// Show, approve or dismiss a file restore that is waiting for a decision
    Rollback {
        #[command(subcommand)]
        action: RollbackAction,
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

#[derive(Subcommand, Clone, Copy)]
enum RollbackAction {
    /// List the damaged files
    Show,
    /// Restore the listed files and end the suspected program
    Restore,
    /// Keep the current files and let the program continue
    Dismiss,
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

/// True when the same finding was already handled in the last ten minutes, so repeated
/// sweeps do not flood the log.
fn is_repeat(alert: &ThreatAlert) -> bool {
    static SEEN: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let key = format!("{}|{:?}|{:?}|{:?}", alert.rule_id, alert.pid, alert.target_path, alert.remote_addr);
    let mut seen = SEEN.get_or_init(Default::default).lock().unwrap();
    seen.retain(|_, t| t.elapsed() < Duration::from_secs(600));
    seen.insert(key, Instant::now()).is_some()
}

/// Scans files once they have been quiet for a moment, off the event loop so that a large
/// download cannot delay ransomware detection.
fn spawn_scan_worker(
    scanner: StaticScanner,
    alerts: mpsc::Sender<ThreatAlert>,
) -> std::sync::mpsc::Sender<(PathBuf, Option<u32>)> {
    let (tx, rx) = std::sync::mpsc::channel::<(PathBuf, Option<u32>)>();
    std::thread::spawn(move || {
        let mut waiting: HashMap<PathBuf, (Instant, Option<u32>)> = HashMap::new();
        loop {
            match rx.recv_timeout(Duration::from_millis(300)) {
                Ok((path, pid)) => {
                    let e = waiting.entry(path).or_insert((Instant::now(), None));
                    *e = (Instant::now(), pid.or(e.1));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
            let ready: Vec<PathBuf> = waiting
                .iter()
                .filter(|(_, (t, pid))| pid.is_some() || t.elapsed() > Duration::from_millis(1200))
                .map(|(p, _)| p.clone())
                .collect();
            for path in ready {
                let pid = waiting.remove(&path).and_then(|(_, pid)| pid);
                if !path.is_file() {
                    continue;
                }
                if let Ok(report) = scanner.scan_file(&path) {
                    for mut alert in report.alerts {
                        alert.pid = pid;
                        if alerts.blocking_send(alert).is_err() {
                            return;
                        }
                    }
                }
            }
        }
    });
    tx
}

/// Watches password stores and PowerShell script blocks.
fn spawn_watchers(alerts: mpsc::Sender<ThreatAlert>) {
    let cred_alerts = alerts.clone();
    std::thread::spawn(move || {
        let mut files = CredentialShield::protected_files();
        let mut listed = Instant::now();
        loop {
            if listed.elapsed() > Duration::from_secs(300) {
                files = CredentialShield::protected_files();
                listed = Instant::now();
            }
            for a in CredentialShield::sweep(&files) {
                if cred_alerts.blocking_send(a).is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
    std::thread::spawn(move || {
        let mut last = os_security::powershell_script_blocks(None).first().map_or(0, |b| b.record_id);
        loop {
            std::thread::sleep(Duration::from_secs(2));
            for block in os_security::powershell_script_blocks(Some(last)) {
                last = last.max(block.record_id);
                let analysis = analyze_script(ScriptLang::PowerShell, &block.text.to_ascii_lowercase(), block.text.as_bytes());
                let detected = os_security::antivirus_scan("powershell-script-block", block.text.as_bytes())
                    == os_security::AvVerdict::Malware;
                if !detected && analysis.score < 80 {
                    continue;
                }
                let reasons: Vec<String> = analysis.indicators.iter().map(|i| i.description.to_string()).collect();
                let alert = ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: chrono::Utc::now(),
                    severity: if detected { Severity::Critical } else { Severity::High },
                    rule_id: "GHOST-PS-SCRIPTBLOCK".to_string(),
                    title: "Suspicious PowerShell Code Ran".to_string(),
                    description: format!(
                        "PID {} ran PowerShell code scored {}/100{}: {}",
                        block.pid,
                        analysis.score,
                        if detected { " (malware according to the antivirus)" } else { "" },
                        reasons.join("; ")
                    ),
                    // The code has already run and the antivirus blocks what it recognises.
                    verdict: Verdict::AlertOnly,
                    pid: Some(block.pid),
                    target_path: Some(format!("PowerShell script block {}", block.record_id)),
                    remote_addr: None,
                    mitre_tactic: Some("TA0002 - Execution (T1059.001)".to_string()),
                };
                if alerts.blocking_send(alert).is_err() {
                    return;
                }
            }
        }
    });
}

/// Programs installed by Windows or an administrator are not scanned on every start.
fn is_user_writable_program(image: &str) -> bool {
    let l = image.to_ascii_lowercase();
    image.contains(['\\', '/'])
        && ![r"c:\windows\", r"c:\program files\", r"c:\program files (x86)\", "/usr/", "/bin/", "/sbin/", "/lib"]
            .iter()
            .any(|p| l.starts_with(p))
}

fn enforce_alert(
    alert: &ThreatAlert,
    enforce: bool,
    safety: &SafetyGuard,
    backend: &dyn PlatformBackend,
    vault: &QuarantineVault,
    forensics: &ForensicsStore,
) {
    if is_repeat(alert) {
        return;
    }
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
                        // A running program cannot be moved, so end it first.
                        if let Some(pid) = alert.pid.filter(|p| *p > 0) {
                            if !SafetyGuard::is_never_kill_process(Some(pid), Some(target)) {
                                let _ = backend.kill_process(pid);
                                std::thread::sleep(Duration::from_millis(200));
                            }
                        }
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
                    let ip = remote.rsplit_once(':').map_or(remote.as_str(), |(ip, _)| ip).trim_matches(['[', ']']);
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
            println!("Detection Layers: Installed antivirus (AMSI) | SHA256 | YARA-lite | Script/document analysis | PE heuristics | Sigma");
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
            // Two instances would each back up and restore the same files.
            if let Err(e) = std::net::TcpListener::bind("127.0.0.1:7878") {
                return Err(anyhow!("Ghost Defender protection is already running ({})", e));
            }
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
                std::path::absolute(&config.rollback_cache_dir)?,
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
                    ok: false,
                    message: "restoring needs the user's approval in the app or with `ghost-defender rollback restore`".to_string(),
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

            let (alert_tx, mut alert_rx) = mpsc::channel::<ThreatAlert>(1024);
            let scan_queue = spawn_scan_worker(scanner, alert_tx.clone());
            spawn_watchers(alert_tx);
            let mut writers = WriterTracker::new();
            let mut second = tokio::time::interval(Duration::from_secs(1));
            let mut plan_stale = false;
            let mut ticks = 0u64;

            loop {
                tokio::select! {
                    Some(alert) = alert_rx.recv() => {
                        enforce_alert(&alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                    }
                    _ = second.tick() => {
                        ticks += 1;
                        writers.sample();
                        if let Some((plan, decision)) = ransom_shield.take_decision() {
                            let suspect = plan.suspect_pid.zip(plan.suspect_name.clone())
                                .filter(|(pid, name)| plan.suspect_suspended && writers.is_running_as(*pid, name));
                            match decision {
                                RollbackDecision::Restore => {
                                    if let Some((pid, name)) = suspect {
                                        match backend.kill_process(pid) {
                                            Ok(()) => warn!("Ended {} (PID {})", name, pid),
                                            Err(e) => error!("Could not end PID {}: {}", pid, e),
                                        }
                                    }
                                    let r = ransom_shield.restore_files(&plan.files);
                                    warn!("User approved restore: {} restored, {} failed. Replaced versions: {:?}",
                                        r.restored_files.len(), r.failed_files.len(), r.previous_versions);
                                }
                                RollbackDecision::Dismiss => {
                                    if let Some((pid, _)) = suspect {
                                        if let Err(e) = backend.resume_process(pid) {
                                            error!("Could not resume PID {}: {}", pid, e);
                                        }
                                    }
                                    ransom_shield.accept_changes(&plan.files);
                                    info!("User dismissed the ransomware alarm. Files were left as they are.");
                                }
                            }
                            plan_stale = false;
                        } else if plan_stale && ticks % 2 == 0 {
                            plan_stale = false;
                            let _ = ransom_shield.request_rollback("", None, false);
                        }
                        if ticks % 30 == 0 {
                            ransom_shield.refresh_backups();
                        }
                    }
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
                        if let EventPayload::Process(ref pev) = event.payload {
                            if is_user_writable_program(&pev.image_path) {
                                let _ = scan_queue.send((PathBuf::from(&pev.image_path), Some(pev.pid)));
                            }
                        }
                        if let EventPayload::File(ref fev) = event.payload {
                            if let Some(mut alert) = ransom_shield.inspect_file_event(fev) {
                                let is_attack = alert.verdict == Verdict::KillProcess;
                                alert.verdict = Verdict::AlertOnly;
                                let first = read_pending_plan(ransom_shield.rollback_dir()).is_none();
                                if is_attack && !first {
                                    // Already reported: just add the newly damaged files.
                                    plan_stale = true;
                                    continue;
                                } else if is_attack && !safety.is_dry_run() {
                                    let mut evidence = ransom_shield.recent_evidence();
                                    if evidence.is_empty() {
                                        evidence.push(PathBuf::from(&fev.path));
                                    }
                                    let confirmed = matches!(alert.rule_id.as_str(), "GHOST-RANSOM-ENCRYPTED" | "GHOST-RANSOM-ZERODAY-EXT");
                                    let suspect = writers.suspect(&evidence);
                                    let mut suspended = false;
                                    if let Some((pid, name)) = &suspect {
                                        alert.pid = Some(*pid);
                                        alert.description.push_str(&format!(" Suspected program: '{}' (PID {}).", name, pid));
                                        if confirmed && config.enforce_mode && !SafetyGuard::is_never_kill_process(Some(*pid), Some(name)) {
                                            match backend.suspend_process(*pid) {
                                                Ok(()) => {
                                                    suspended = true;
                                                    warn!("Paused '{}' (PID {}) until the user decides", name, pid);
                                                }
                                                Err(e) => error!("Could not pause PID {}: {}", pid, e),
                                            }
                                        }
                                    }
                                    // A single odd file name without any damage is only an alert.
                                    if confirmed || !ransom_shield.damaged_files().is_empty() {
                                        match ransom_shield.request_rollback(&alert.description, suspect, suspended) {
                                            Ok(p) => warn!("{} damaged file(s) can be restored. Waiting for the user's decision.", p.files.len()),
                                            Err(e) => error!("Could not publish the restore request: {}", e),
                                        }
                                        plan_stale = true;
                                    }
                                }
                                enforce_alert(&alert, config.enforce_mode, &safety, backend.as_ref(), &vault, &forensics);
                            }
                            let p = Path::new(&fev.path);
                            if !ransom_shield.is_honeypot(p) {
                                let _ = scan_queue.send((p.to_path_buf(), None));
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

        Commands::Rollback { action } => {
            let dir = &config.rollback_cache_dir;
            let Some(plan) = read_pending_plan(dir) else {
                println!("No restore is waiting for a decision.");
                return Ok(());
            };
            match action {
                RollbackAction::Show => {
                    println!("{}", plan.reason);
                    if let (Some(pid), Some(name)) = (plan.suspect_pid, &plan.suspect_name) {
                        println!("Suspected program: {} (PID {}, paused={})", name, pid, plan.suspect_suspended);
                    }
                    println!("Damaged files with a backup: {}", plan.files.len());
                    for f in &plan.files {
                        println!("  {}", f.display());
                    }
                }
                RollbackAction::Restore => submit_decision(dir, RollbackDecision::Restore)?,
                RollbackAction::Dismiss => submit_decision(dir, RollbackDecision::Dismiss)?,
            }
        }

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
