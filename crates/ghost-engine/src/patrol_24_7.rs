use crate::{
    ActionableAlertCard, AlertDeduplicator, BehavioralEngine, FirmwareByovdGuard,
    KillChainCorrelator, KillChainIncident, PersistenceGuard, PrivacySanitizer, RamPatrolSquad,
    SigmaEngine,
};
use chrono::Local;
use ghost_common::{EventPayload, EventSource, ProcessEvent, RuleSet, SecurityEvent, ThreatAlert};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use sysinfo::{ProcessesToUpdate, System};

#[derive(Debug, Clone)]
pub struct PatrolTelemetrySnapshot {
    pub active: bool,
    pub total_sweeps: u64,
    pub processes_scanned_total: u64,
    pub active_process_count: usize,
    pub drivers_audited: usize,
    pub persistence_files_indexed: usize,
    pub rwx_anomalies_found: u64,
    pub threats_detected: u64,
    pub cpu_usage_pct: f32,
    pub ram_used_pct: f32,
    pub cpu_history: VecDeque<f32>,
    pub ram_history: VecDeque<f32>,
    pub current_unit: String,
    pub live_feed: VecDeque<String>,
    pub alert_cards: Vec<ActionableAlertCard>,
    pub kill_chains: Vec<KillChainIncident>,
}

impl Default for PatrolTelemetrySnapshot {
    fn default() -> Self {
        Self {
            active: false,
            total_sweeps: 0,
            processes_scanned_total: 0,
            active_process_count: 0,
            drivers_audited: 0,
            persistence_files_indexed: 0,
            rwx_anomalies_found: 0,
            threats_detected: 0,
            cpu_usage_pct: 0.0,
            ram_used_pct: 0.0,
            cpu_history: VecDeque::with_capacity(60),
            ram_history: VecDeque::with_capacity(60),
            current_unit: "Beklemede".to_string(),
            live_feed: VecDeque::with_capacity(120),
            alert_cards: Vec::new(),
            kill_chains: Vec::new(),
        }
    }
}

/// 24/7 Autonomous 5-Unit Patrol Controller ("7/24 Polis Devriye Merkezi"):
/// Continuously roams RAM, Processes (Sigma + Behavioral EDR), Persistence, BYOVD Drivers,
/// and System Telemetry in a dedicated low-overhead background thread.
pub struct AutonomousPatrol24x7 {
    running: Arc<AtomicBool>,
    snapshot: Arc<Mutex<PatrolTelemetrySnapshot>>,
}

impl AutonomousPatrol24x7 {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            snapshot: Arc::new(Mutex::new(PatrolTelemetrySnapshot::default())),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> PatrolTelemetrySnapshot {
        self.snapshot.lock().unwrap().clone()
    }

    pub fn push_manual_alert(&self, alert: &ThreatAlert) {
        let mut snap = self.snapshot.lock().unwrap();
        snap.threats_detected += 1;
        let now = Local::now().format("%H:%M:%S");
        push_feed(
            &mut snap.live_feed,
            format!("[{}] [ALARM][{:?}] {} ({})", now, alert.severity, alert.title, alert.rule_id),
        );
    }

    pub fn start(&self, rules: RuleSet) {
        if self.running.swap(true, Ordering::SeqCst) {
            return; // Already patrolling 24/7
        }

        let running = self.running.clone();
        let snapshot = self.snapshot.clone();

        {
            let mut snap = snapshot.lock().unwrap();
            snap.active = true;
            let now = Local::now().format("%H:%M:%S");
            push_feed(
                &mut snap.live_feed,
                format!("[{}] [MERKEZ] 7/24 Polis Devriye Birimleri goreve basladi (5 Birim Aktif).", now),
            );
        }

        thread::spawn(move || {
            let mut ram_patrol = RamPatrolSquad::new();
            let mut persistence = PersistenceGuard::new_for_current_os();
            let edr = BehavioralEngine::new(rules);
            let sigma = SigmaEngine::new();
            let mut dedup = AlertDeduplicator::new(10);
            let mut killchain = KillChainCorrelator::new();
            let mut sys = System::new_all();
            let mut seen_pids: HashSet<u32> = HashSet::new();

            // Initial baselines
            let p_count = persistence.build_baseline();
            let byovd = FirmwareByovdGuard::audit_system();
            {
                let mut snap = snapshot.lock().unwrap();
                snap.persistence_files_indexed = p_count;
                snap.drivers_audited = byovd.drivers_checked;
                let now = Local::now().format("%H:%M:%S");
                push_feed(
                    &mut snap.live_feed,
                    format!(
                        "[{}] [BYOVD] {} cekirdek surucusu denetlendi | Secure Boot: {}",
                        now, byovd.drivers_checked, byovd.secure_boot_status
                    ),
                );
                for a in &byovd.alerts {
                    dedup.ingest(a);
                    snap.threats_detected += 1;
                    push_feed(
                        &mut snap.live_feed,
                        format!("[{}] [BYOVD ALARM] {}", now, a.title),
                    );
                }
                snap.alert_cards = dedup.active_cards();
            }

            let mut cycle: u64 = 0;

            while running.load(Ordering::Relaxed) {
                cycle += 1;
                let now = Local::now().format("%H:%M:%S").to_string();

                // --- UNIT 1: System Telemetry & New Process Sigma/EDR Patrol ---
                {
                    let mut snap = snapshot.lock().unwrap();
                    snap.current_unit = "Birim 1: Surec & Sigma LOLBins Devriyesi".to_string();
                }

                sys.refresh_cpu_usage();
                sys.refresh_memory();
                sys.refresh_processes(ProcessesToUpdate::All);

                let cpu = sys.global_cpu_usage();
                let total_mem = sys.total_memory().max(1) as f32;
                let used_mem_pct = (sys.used_memory() as f32 / total_mem) * 100.0;
                let proc_count = sys.processes().len();

                let mut new_alerts: Vec<ThreatAlert> = Vec::new();
                let mut current_pids = HashSet::with_capacity(proc_count);

                for (spid, pinfo) in sys.processes() {
                    let pid = spid.as_u32();
                    current_pids.insert(pid);
                    if !seen_pids.contains(&pid) {
                        let ppid = pinfo.parent().map(|p| p.as_u32()).unwrap_or(0);
                        let parent_image = pinfo
                            .parent()
                            .and_then(|pp| sys.process(pp))
                            .map(|p| p.name().to_string_lossy().into_owned());
                        let image_path = pinfo
                            .exe()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|| pinfo.name().to_string_lossy().into_owned());
                        let raw_cmd = pinfo
                            .cmd()
                            .iter()
                            .map(|s| s.to_string_lossy())
                            .collect::<Vec<_>>()
                            .join(" ");
                        let safe_cmd = PrivacySanitizer::mask_command_line(&raw_cmd);

                        let ev = SecurityEvent::new(
                            EventSource::UserModeMonitor,
                            EventPayload::Process(ProcessEvent {
                                pid,
                                ppid,
                                uid: None,
                                image_path,
                                command_line: safe_cmd,
                                parent_image,
                                sha256: None,
                            }),
                        );
                        new_alerts.extend(edr.evaluate(&ev));
                        new_alerts.extend(sigma.evaluate(&ev));
                    }
                }
                seen_pids = current_pids;

                // --- UNIT 2: RAM & Shellcode Hunter (Every 2 cycles ~5s) ---
                let mut rwx_found = 0usize;
                let mut ram_procs = 0usize;
                if cycle % 2 == 1 {
                    {
                        let mut snap = snapshot.lock().unwrap();
                        snap.current_unit = "Birim 2: RAM & RWX Shellcode Avcisi".to_string();
                    }
                    let ram_rep = ram_patrol.run_sweep();
                    ram_procs = ram_rep.processes_inspected;
                    rwx_found = ram_rep.rwx_regions_found;
                    new_alerts.extend(ram_rep.alerts);
                }

                // --- UNIT 3: Persistence Drift Patrol (Every 6 cycles ~15s) ---
                if cycle % 6 == 0 {
                    {
                        let mut snap = snapshot.lock().unwrap();
                        snap.current_unit = "Birim 3: Kalicilik (Persistence) Denetimi".to_string();
                    }
                    new_alerts.extend(persistence.audit_drift());
                }

                // Update live telemetry snapshot
                {
                    let mut snap = snapshot.lock().unwrap();
                    snap.total_sweeps = cycle;
                    snap.active_process_count = proc_count;
                    snap.processes_scanned_total += ram_procs as u64;
                    snap.rwx_anomalies_found += rwx_found as u64;
                    snap.cpu_usage_pct = cpu;
                    snap.ram_used_pct = used_mem_pct;

                    if snap.cpu_history.len() >= 50 {
                        snap.cpu_history.pop_front();
                    }
                    snap.cpu_history.push_back(cpu);

                    if snap.ram_history.len() >= 50 {
                        snap.ram_history.pop_front();
                    }
                    snap.ram_history.push_back(used_mem_pct);

                    for alert in &new_alerts {
                        dedup.ingest(alert);
                        killchain.ingest(alert);
                        snap.threats_detected += 1;
                        push_feed(
                            &mut snap.live_feed,
                            format!(
                                "[{}] [TEHDIT][{:?}] {} ({})",
                                now, alert.severity, alert.title, alert.rule_id
                            ),
                        );
                    }

                    if new_alerts.is_empty() && (cycle % 2 == 1) {
                        push_feed(
                            &mut snap.live_feed,
                            format!(
                                "[{}] [DEVRIYE #{}] {} surec RAM tarandi | CPU {:.1}% | RAM {:.1}% — Temiz",
                                now, cycle, ram_procs, cpu, used_mem_pct
                            ),
                        );
                    }

                    snap.alert_cards = dedup.active_cards();
                    snap.kill_chains = killchain.active_incidents();
                    snap.current_unit = "7/24 Aktif Devriye (Tum Birimler Nobette)".to_string();
                }

                // Sleep in small slices so Stop responds immediately
                for _ in 0..25 {
                    if !running.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }

            let mut snap = snapshot.lock().unwrap();
            snap.active = false;
            snap.current_unit = "Durduruldu".to_string();
            let now = Local::now().format("%H:%M:%S");
            push_feed(
                &mut snap.live_feed,
                format!("[{}] [MERKEZ] 7/24 Polis Devriyesi kullanici tarafindan durduruldu.", now),
            );
        });
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

fn push_feed(feed: &mut VecDeque<String>, line: String) {
    if feed.len() >= 100 {
        feed.pop_front();
    }
    feed.push_back(line);
}
