use crate::StaticScanner;
use ghost_common::{RuleSet, ThreatAlert};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone, Default)]
pub struct ScanProgressSnapshot {
    pub running: bool,
    pub completed: bool,
    pub cancelled: bool,
    pub label: String,
    pub total_discovered: usize,
    pub scanned_files: usize,
    pub cache_hits: usize,
    pub current_file: String,
    pub elapsed_secs: f32,
    pub findings: Vec<(PathBuf, ThreatAlert)>,
}

/// Non-blocking, cancellable background scanner with real-time progress reporting
/// so the Desktop GUI stays 60 FPS responsive even during large system scans.
pub struct BackgroundScanManager {
    cancel_flag: Arc<AtomicBool>,
    state: Arc<Mutex<ScanProgressSnapshot>>,
}

impl Default for BackgroundScanManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BackgroundScanManager {
    pub fn new() -> Self {
        Self {
            cancel_flag: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(ScanProgressSnapshot::default())),
        }
    }

    pub fn snapshot(&self) -> ScanProgressSnapshot {
        self.state.lock().unwrap().clone()
    }

    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    pub fn start_scan(
        &self,
        label: String,
        roots: Vec<PathBuf>,
        max_depth: usize,
        rules: RuleSet,
        entropy_threshold: f64,
        trusted_paths: Vec<String>,
        quarantine_threshold: u32,
    ) {
        if self.state.lock().unwrap().running {
            return;
        }
        self.cancel_flag.store(false, Ordering::SeqCst);

        {
            let mut st = self.state.lock().unwrap();
            *st = ScanProgressSnapshot {
                running: true,
                completed: false,
                cancelled: false,
                label,
                total_discovered: 0,
                scanned_files: 0,
                cache_hits: 0,
                current_file: "Dosyalar taranmaya hazirlaniyor...".to_string(),
                elapsed_secs: 0.0,
                findings: Vec::new(),
            };
        }

        let cancel = self.cancel_flag.clone();
        let state = self.state.clone();

        thread::spawn(move || {
            let started = Instant::now();
            let scanner = StaticScanner::new(
                rules,
                entropy_threshold,
                trusted_paths,
                quarantine_threshold,
            );

            // Phase 1: Discover files cleanly (capped for responsive quick scans)
            let mut files = Vec::new();
            for root in roots {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                if !root.exists() {
                    continue;
                }
                for entry in WalkDir::new(root)
                    .max_depth(max_depth)
                    .into_iter()
                    .filter_map(|e| e.ok())
                {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    if entry.file_type().is_file() {
                        files.push(entry.into_path());
                        if files.len() % 200 == 0 {
                            let mut st = state.lock().unwrap();
                            st.total_discovered = files.len();
                            st.elapsed_secs = started.elapsed().as_secs_f32();
                        }
                    }
                }
            }

            {
                let mut st = state.lock().unwrap();
                st.total_discovered = files.len();
            }

            // Phase 2: Scan files with live progress updates & instant cancellation
            for path in files {
                if cancel.load(Ordering::Relaxed) {
                    let mut st = state.lock().unwrap();
                    st.running = false;
                    st.cancelled = true;
                    st.elapsed_secs = started.elapsed().as_secs_f32();
                    st.current_file = "Tarama kullanici tarafindan durduruldu.".to_string();
                    return;
                }

                let display_path = path.to_string_lossy().into_owned();
                if let Ok(report) = scanner.scan_file(&path) {
                    let mut st = state.lock().unwrap();
                    st.scanned_files += 1;
                    if report.cached_hit {
                        st.cache_hits += 1;
                    }
                    st.current_file = display_path;
                    st.elapsed_secs = started.elapsed().as_secs_f32();
                    for alert in report.alerts {
                        st.findings.push((path.clone(), alert));
                    }
                } else {
                    let mut st = state.lock().unwrap();
                    st.scanned_files += 1;
                    st.elapsed_secs = started.elapsed().as_secs_f32();
                }
            }

            let mut st = state.lock().unwrap();
            st.running = false;
            st.completed = true;
            st.elapsed_secs = started.elapsed().as_secs_f32();
            st.current_file = "Tarama tamamlandi.".to_string();
        });
    }
}
