//! Anti-ransomware shield.
//!
//! Detection looks at evidence that files were actually encrypted, not at how many files
//! changed: builds, archive extraction and sync tools change many files too.
//!
//! Restoring is never automatic. A confirmed attack produces a [`RollbackPlan`] listing only
//! the damaged files. The user approves or dismisses it, and the current version of every file
//! is kept before it is replaced.

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Local, Utc};
use ghost_common::{AntiRansomwareConfig, FileEvent, FileOperation, Severity, ThreatAlert, Verdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use sysinfo::{ProcessesToUpdate, System};
use uuid::Uuid;
use walkdir::WalkDir;

/// Extensions used only by ransomware families: one file is enough.
const KNOWN_RANSOM_EXTENSIONS: &[&str] = &[
    "lockbit", "blackcat", "akira", "ryuk", "wannacry", "wnry", "wcry", "cerber", "revil",
    "rhysida", "bianlian", "phobos", "djvu", "darkside", "babuk", "avoslocker", "alphv", "8base",
    "zepto", "locky",
];

const RANSOM_NOTE_MARKERS: &[&str] = &[
    "readme_decrypt", "how_to_decrypt", "how_to_recover", "restore-my-files",
    "decrypt_instructions", "your_files_are_encrypted", "akira_readme", "readme-for-decrypt",
    "lockbit_readme", "decrypt_your_files",
];

/// User documents. `report.docx.xyz` is suspicious, `archive.tar.xyz` is not.
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "jpg", "jpeg", "png", "mp4", "mov", "psd",
    "txt", "csv", "odt", "ods", "rtf", "dwg", "zip", "rar", "7z", "db", "sqlite",
];

/// Suffixes that ordinary programs append to documents.
const HARMLESS_SUFFIXES: &[&str] = &[
    "tmp", "temp", "bak", "old", "orig", "part", "crdownload", "download", "partial", "lnk",
    "lock", "log", "gz", "zip", "7z", "xz", "bz2", "zst", "sha256", "md5", "sig", "asc", "json",
    "xml", "txt", "meta", "wal", "shm", "swp", "crc",
];

const CANARY_CONTENT: &[u8] = b"GHOST DEFENDER ANTI-RANSOMWARE CANARY FILE - DO NOT MODIFY OR DELETE\n\
This decoy document detects unauthorized encryption behavior.\n";

const SAMPLE_BYTES: usize = 64 * 1024;
const EVIDENCE_WINDOW: Duration = Duration::from_secs(30);
/// Documents that must be encrypted within the window before the alarm fires.
const ENCRYPTED_FILES_TO_ALARM: usize = 3;
const APPENDED_EXTENSIONS_TO_ALARM: usize = 5;
const SNAPSHOT_DEPTH: usize = 3;

const PENDING_FILE: &str = "pending_rollback.json";
const DECISION_FILE: &str = "rollback_decision.json";
const MANIFEST_FILE: &str = "snapshot_manifest.json";

#[derive(Debug, Clone, Default)]
pub struct RollbackReport {
    pub restored_files: Vec<PathBuf>,
    pub failed_files: Vec<PathBuf>,
    /// Folder holding the versions that were replaced.
    pub previous_versions: Option<PathBuf>,
}

/// A suspected attack waiting for the user's decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackPlan {
    pub created: DateTime<Utc>,
    pub reason: String,
    /// Damaged or missing files that have a clean backup.
    pub files: Vec<PathBuf>,
    pub suspect_pid: Option<u32>,
    pub suspect_name: Option<String>,
    pub suspect_suspended: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackDecision {
    /// Restore the damaged files and end the suspended process.
    Restore,
    /// The user made these changes: keep the files and let the process continue.
    Dismiss,
}

/// Reads the plan awaiting a decision, if there is one. Used by the GUI and the CLI.
pub fn read_pending_plan(rollback_dir: &Path) -> Option<RollbackPlan> {
    serde_json::from_slice(&fs::read(rollback_dir.join(PENDING_FILE)).ok()?).ok()
}

/// Records the user's decision for the protection process to act on.
pub fn submit_decision(rollback_dir: &Path, decision: RollbackDecision) -> Result<()> {
    if read_pending_plan(rollback_dir).is_none() {
        return Err(anyhow!("there is no rollback waiting for a decision"));
    }
    write_json(&rollback_dir.join(DECISION_FILE), &decision)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

pub struct AntiRansomwareShield {
    config: AntiRansomwareConfig,
    rollback_dir: PathBuf,
    watched: Vec<PathBuf>,
    honeypots: HashSet<PathBuf>,
    encrypted_seen: HashMap<PathBuf, Instant>,
    appended_seen: HashMap<String, HashMap<PathBuf, Instant>>,
    write_activity: HashMap<u32, VecDeque<(Instant, PathBuf)>>,
    /// Original path -> backup copy.
    backups: HashMap<PathBuf, PathBuf>,
    /// Files changed since their backup was taken.
    dirty: HashMap<PathBuf, Instant>,
}

impl AntiRansomwareShield {
    pub fn new(config: AntiRansomwareConfig, rollback_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&rollback_dir);
        Self {
            config,
            rollback_dir,
            watched: Vec::new(),
            honeypots: HashSet::new(),
            encrypted_seen: HashMap::new(),
            appended_seen: HashMap::new(),
            write_activity: HashMap::new(),
            backups: HashMap::new(),
            dirty: HashMap::new(),
        }
    }

    /// Places decoy files and backs up the user's documents. A backup is never overwritten
    /// while a decision is pending, or when the current file looks like an encrypted version.
    pub fn arm_directories(&mut self, directories: &[PathBuf]) -> Result<(Vec<PathBuf>, usize)> {
        let mut deployed = Vec::new();
        if !self.config.enabled {
            return Ok((deployed, 0));
        }
        if let Some(saved) = fs::read(self.rollback_dir.join(MANIFEST_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<(PathBuf, PathBuf)>>(&b).ok())
        {
            self.backups = saved.into_iter().filter(|(_, b)| b.exists()).collect();
        }
        let decision_pending = read_pending_plan(&self.rollback_dir).is_some();
        let mut current = HashSet::new();

        for dir in directories.iter().filter(|d| d.is_dir()) {
            self.watched.push(dir.clone());
            if self.config.deploy_honeypots {
                for name in self.decoy_names() {
                    let path = dir.join(name);
                    if !path.exists() {
                        let _ = fs::write(&path, CANARY_CONTENT);
                    }
                    self.honeypots.insert(path.clone());
                    deployed.push(path);
                }
            }
            if self.config.rollback_enabled && !decision_pending {
                for entry in WalkDir::new(dir).max_depth(SNAPSHOT_DEPTH).into_iter().filter_map(|e| e.ok()) {
                    if entry.file_type().is_file() && self.snapshot_file(entry.path()).unwrap_or(false) {
                        current.insert(entry.path().to_path_buf());
                    }
                }
            }
        }
        if self.config.rollback_enabled && !decision_pending {
            self.backups.retain(|original, _| current.contains(original));
            self.remove_unused_backups();
            self.save_manifest();
        }
        Ok((deployed, self.backups.len()))
    }

    pub fn rollback_dir(&self) -> &Path {
        &self.rollback_dir
    }

    fn decoy_names(&self) -> [String; 3] {
        [
            "!00_ghost_canary_backup.docx".to_string(),
            self.config.honeypot_filename.clone(),
            "zzz_ghost_canary_ledger.xlsx".to_string(),
        ]
    }

    fn remove_unused_backups(&self) {
        let used: HashSet<&PathBuf> = self.backups.values().collect();
        for entry in fs::read_dir(&self.rollback_dir).into_iter().flatten().flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "bak") && !used.contains(&p) {
                let _ = fs::remove_file(p);
            }
        }
    }

    fn save_manifest(&self) {
        let list: Vec<_> = self.backups.iter().collect();
        let _ = write_json(&self.rollback_dir.join(MANIFEST_FILE), &list);
    }

    /// Backs up one file. Returns whether a usable backup exists afterwards.
    pub fn snapshot_file(&mut self, original: &Path) -> Result<bool> {
        if !self.config.rollback_enabled || self.is_honeypot(original) {
            return Ok(false);
        }
        let meta = fs::metadata(original)?;
        if meta.len() == 0 || meta.len() > self.config.max_rollback_file_mb * 1024 * 1024 {
            return Ok(false);
        }
        let key = hex::encode(Sha256::digest(original.to_string_lossy().as_bytes()));
        let backup = self.rollback_dir.join(format!("{}.bak", key));
        let unchanged = fs::metadata(&backup)
            .is_ok_and(|b| b.len() == meta.len() && b.modified().ok() == meta.modified().ok());
        if !unchanged && !(backup.exists() && looks_encrypted(&backup, original)) {
            fs::copy(original, &backup)?;
        }
        self.backups.insert(original.to_path_buf(), backup);
        Ok(true)
    }

    /// Refreshes the backups of files the user edited normally. Call periodically.
    pub fn refresh_backups(&mut self) {
        if !self.config.enabled || !self.config.rollback_enabled || read_pending_plan(&self.rollback_dir).is_some() {
            return;
        }
        // Wait until the evidence window has passed, so files from an ongoing attack are not saved.
        let settled: Vec<PathBuf> = self
            .dirty
            .iter()
            .filter(|(_, t)| t.elapsed() > EVIDENCE_WINDOW)
            .map(|(p, _)| p.clone())
            .collect();
        if settled.is_empty() {
            return;
        }
        for p in settled {
            self.dirty.remove(&p);
            if p.exists() {
                let _ = self.snapshot_file(&p);
            } else if let Some(backup) = self.backups.remove(&p) {
                // Deleted without any sign of an attack: the user no longer wants it.
                let _ = fs::remove_file(backup);
            }
        }
        self.save_manifest();
    }

    pub fn is_honeypot(&self, path: &Path) -> bool {
        self.honeypots.contains(path)
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| self.decoy_names().iter().any(|d| d == n))
    }

    /// Backed-up files that are now missing or look encrypted.
    pub fn damaged_files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self
            .backups
            .iter()
            .filter(|(original, backup)| backup.exists() && (!original.exists() || looks_encrypted(backup, original)))
            .map(|(original, _)| original.clone())
            .collect();
        v.sort();
        v
    }

    /// Files with encryption evidence from the last few seconds.
    pub fn recent_evidence(&self) -> Vec<PathBuf> {
        self.encrypted_seen.keys().cloned().collect()
    }

    /// Publishes a plan for the user to approve. An existing plan is extended, not replaced.
    pub fn request_rollback(&self, reason: &str, suspect: Option<(u32, String)>, suspended: bool) -> Result<RollbackPlan> {
        let mut files = self.damaged_files();
        let previous = read_pending_plan(&self.rollback_dir);
        if let Some(p) = &previous {
            files.extend(p.files.iter().cloned());
            files.sort();
            files.dedup();
        }
        let (pid, name) = suspect.map_or((None, None), |(p, n)| (Some(p), Some(n)));
        let plan = RollbackPlan {
            created: previous.as_ref().map_or_else(Utc::now, |p| p.created),
            reason: previous.as_ref().map_or_else(|| reason.to_string(), |p| p.reason.clone()),
            files,
            suspect_pid: previous.as_ref().and_then(|p| p.suspect_pid).or(pid),
            suspect_name: previous.as_ref().and_then(|p| p.suspect_name.clone()).or(name),
            suspect_suspended: suspended || previous.as_ref().is_some_and(|p| p.suspect_suspended),
        };
        if previous.is_none() {
            let _ = fs::remove_file(self.rollback_dir.join(DECISION_FILE));
        }
        write_json(&self.rollback_dir.join(PENDING_FILE), &plan)?;
        Ok(plan)
    }

    /// Returns the user's decision once and clears it.
    pub fn take_decision(&mut self) -> Option<(RollbackPlan, RollbackDecision)> {
        let decision_path = self.rollback_dir.join(DECISION_FILE);
        let decision = serde_json::from_slice(&fs::read(&decision_path).ok()?).ok()?;
        let plan = read_pending_plan(&self.rollback_dir);
        let _ = fs::remove_file(&decision_path);
        let _ = fs::remove_file(self.rollback_dir.join(PENDING_FILE));
        self.encrypted_seen.clear();
        self.appended_seen.clear();
        Some((plan?, decision))
    }

    /// Accepts the current state of `files` as the user's own changes.
    pub fn accept_changes(&mut self, files: &[PathBuf]) {
        for f in files {
            if let Some(backup) = self.backups.remove(f) {
                let _ = fs::remove_file(backup);
            }
            let _ = self.snapshot_file(f);
        }
        self.save_manifest();
    }

    /// Restores exactly `files`. Each current version is saved first; if it cannot be saved,
    /// that file is left alone.
    pub fn restore_files(&self, files: &[PathBuf]) -> RollbackReport {
        let keep = self
            .rollback_dir
            .join("previous_versions")
            .join(Local::now().format("%Y-%m-%d_%H-%M-%S").to_string());
        let mut report = RollbackReport::default();
        for (i, original) in files.iter().enumerate() {
            let result = (|| -> Result<()> {
                let backup = self.backups.get(original).ok_or_else(|| anyhow!("no backup"))?;
                if original.exists() {
                    fs::create_dir_all(&keep)?;
                    let name = original.file_name().unwrap_or_default().to_string_lossy();
                    fs::copy(original, keep.join(format!("{:04}_{}", i, name)))?;
                    report.previous_versions = Some(keep.clone());
                } else if let Some(parent) = original.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(backup, original)?;
                Ok(())
            })();
            match result {
                Ok(()) => report.restored_files.push(original.clone()),
                Err(_) => report.failed_files.push(original.clone()),
            }
        }
        report
    }

    fn in_snapshot_scope(&self, path: &Path) -> bool {
        self.watched.iter().any(|w| {
            path.strip_prefix(w)
                .is_ok_and(|rest| rest.components().count() <= SNAPSHOT_DEPTH)
        })
    }

    pub fn inspect_file_event(&mut self, ev: &FileEvent) -> Option<ThreatAlert> {
        if !self.config.enabled {
            return None;
        }
        let path = Path::new(&ev.path);
        // Our own backups are not user files.
        if path.starts_with(&self.rollback_dir) {
            return None;
        }

        if self.is_honeypot(path) {
            // Opening or re-saving identical content is harmless.
            let changed = match ev.operation {
                FileOperation::Write => fs::read(path).is_ok_and(|c| c != CANARY_CONTENT),
                FileOperation::Rename | FileOperation::Delete => !path.exists(),
                _ => false,
            };
            return changed.then(|| {
                ransom_alert(ev, "GHOST-RANSOM-HONEYPOT", "Ransomware Decoy File Changed",
                    format!("Decoy file '{}' was changed or removed.", ev.path), Severity::High, Verdict::AlertOnly)
            });
        }

        let created = matches!(ev.operation, FileOperation::Create | FileOperation::Write | FileOperation::Rename);
        let target = ev.new_path.as_deref().unwrap_or(&ev.path);
        let target_path = Path::new(target);
        let name = target_path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
        let ext = target_path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        let now = Instant::now();

        if created {
            if RANSOM_NOTE_MARKERS.iter().any(|m| name.contains(m)) {
                return Some(ransom_alert(ev, "GHOST-RANSOM-NOTE", "Possible Ransom Note",
                    format!("File '{}' is named like a ransom note.", target), Severity::Critical, Verdict::KillProcess));
            }
            if KNOWN_RANSOM_EXTENSIONS.contains(&ext.as_str()) {
                return Some(ransom_alert(ev, "GHOST-RANSOM-EXT", "Known Ransomware Extension",
                    format!("File '{}' has the ransomware extension '.{}'.", target, ext), Severity::Critical, Verdict::KillProcess));
            }
            if self.has_appended_extension(ev, target_path, &ext) {
                let seen = self.appended_seen.entry(ext.clone()).or_default();
                seen.insert(target_path.to_path_buf(), now);
                seen.retain(|_, t| now.duration_since(*t) <= EVIDENCE_WINDOW);
                if seen.len() >= APPENDED_EXTENSIONS_TO_ALARM {
                    let n = seen.len();
                    seen.clear();
                    return Some(ransom_alert(ev, "GHOST-RANSOM-ZERODAY-EXT", "Documents Renamed With an Unknown Extension",
                        format!("{} documents received the unknown extension '.{}'. Latest: '{}'.", n, ext, target),
                        Severity::Critical, Verdict::KillProcess));
                }
            }
        }

        if matches!(ev.operation, FileOperation::Write | FileOperation::Create | FileOperation::Rename) && path.is_file() {
            let encrypted = self.backups.get(path).is_some_and(|b| looks_encrypted(b, path));
            if encrypted {
                self.encrypted_seen.insert(path.to_path_buf(), now);
                self.encrypted_seen.retain(|_, t| now.duration_since(*t) <= EVIDENCE_WINDOW);
                if self.encrypted_seen.len() >= ENCRYPTED_FILES_TO_ALARM {
                    return Some(ransom_alert(ev, "GHOST-RANSOM-ENCRYPTED", "Documents Are Being Encrypted",
                        format!("{} documents turned into unreadable data within {} seconds. Latest: '{}'.",
                            self.encrypted_seen.len(), EVIDENCE_WINDOW.as_secs(), ev.path),
                        Severity::Critical, Verdict::KillProcess));
                }
            } else if self.in_snapshot_scope(path) {
                self.dirty.insert(path.to_path_buf(), now);
            }
        } else if self.backups.contains_key(path) {
            self.dirty.insert(path.to_path_buf(), now);
        }

        // Many files changing at once is worth a note, never a reason to act.
        if matches!(ev.operation, FileOperation::Write | FileOperation::Rename | FileOperation::Delete) {
            let window = Duration::from_secs(self.config.mass_modify_window_secs);
            let queue = self.write_activity.entry(ev.pid).or_default();
            if !queue.iter().any(|(_, p)| p == path) {
                queue.push_back((now, path.to_path_buf()));
            }
            while queue.front().is_some_and(|(t, _)| now.duration_since(*t) > window) {
                queue.pop_front();
            }
            if queue.len() >= self.config.mass_modify_threshold {
                let n = queue.len();
                queue.clear();
                return Some(ransom_alert(ev, "GHOST-MASS-CHANGE", "Many Files Changed Quickly",
                    format!("{} files changed within {} seconds. No sign of encryption.", n, self.config.mass_modify_window_secs),
                    Severity::Low, Verdict::AlertOnly));
            }
        }
        None
    }

    /// `report.docx.xyz`, or a document renamed from `report.docx` to `report.xyz`.
    fn has_appended_extension(&self, ev: &FileEvent, target: &Path, ext: &str) -> bool {
        if ext.is_empty() || ext.len() > 16 || HARMLESS_SUFFIXES.contains(&ext) || DOCUMENT_EXTENSIONS.contains(&ext) {
            return false;
        }
        let is_document = |p: &Path| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| DOCUMENT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        };
        is_document(Path::new(target.file_stem().unwrap_or_default()))
            || (ev.operation == FileOperation::Rename && ev.new_path.is_some() && is_document(Path::new(&ev.path)))
    }
}

fn ransom_alert(ev: &FileEvent, rule: &str, title: &str, description: String, severity: Severity, verdict: Verdict) -> ThreatAlert {
    ThreatAlert {
        id: Uuid::new_v4(),
        timestamp: Utc::now(),
        severity,
        rule_id: rule.to_string(),
        title: title.to_string(),
        description,
        verdict,
        pid: (ev.pid > 0).then_some(ev.pid),
        target_path: Some(ev.new_path.clone().unwrap_or_else(|| ev.path.clone())),
        remote_addr: None,
        mitre_tactic: Some("TA0040 - Impact (T1486)".to_string()),
    }
}

fn read_sample(path: &Path) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(SAMPLE_BYTES);
    fs::File::open(path).ok()?.take(SAMPLE_BYTES as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn has_known_header(d: &[u8]) -> bool {
    const HEADERS: &[&[u8]] = &[
        b"PK\x03\x04", b"PK\x05\x06", b"%PDF", b"\xFF\xD8\xFF", b"\x89PNG", b"GIF8", b"RIFF", b"ID3",
        b"OggS", b"fLaC", b"MZ", b"\x7fELF", b"Rar!", b"7z\xBC\xAF", b"\xD0\xCF\x11\xE0",
        b"SQLite format 3", b"\x1F\x8B", b"\xFD7zXZ", b"\x28\xB5\x2F\xFD", b"BM", b"{\\rtf",
        b"\x1A\x45\xDF\xA3", b"8BPS", b"II*\0", b"MM\0*",
    ];
    HEADERS.iter().any(|h| d.starts_with(h)) || (d.len() > 12 && &d[4..8] == b"ftyp")
}

/// True when `current` looks like an encrypted version of `backup`: near-random content that
/// replaced a recognisable file header or clearly less random data.
pub fn looks_encrypted(backup: &Path, current: &Path) -> bool {
    let (Some(old), Some(new)) = (read_sample(backup), read_sample(current)) else {
        return false;
    };
    if new.len() < 512 || old == new || has_known_header(&new) {
        return false;
    }
    let new_entropy = crate::scanner::shannon_entropy(&new);
    // Random data of n bytes cannot reach 8.0 when n is small.
    let near_random = match new.len() {
        0..=1023 => 7.4,
        1024..=4095 => 7.6,
        _ => 7.85,
    };
    if new_entropy < near_random {
        return false;
    }
    has_known_header(&old) || crate::scanner::shannon_entropy(&old) < new_entropy - 1.0
}

/// Finds the process that wrote the most data recently. Windows file notifications do not say
/// who changed a file, so this combines per-process write counters with open file handles.
pub struct WriterTracker {
    sys: System,
    history: VecDeque<HashMap<u32, u64>>,
}

impl Default for WriterTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WriterTracker {
    pub fn new() -> Self {
        let mut t = Self { sys: System::new(), history: VecDeque::new() };
        t.sample();
        t
    }

    /// Call about once per second.
    pub fn sample(&mut self) {
        self.sys.refresh_processes(ProcessesToUpdate::All);
        let counters = self
            .sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.disk_usage().total_written_bytes))
            .collect();
        self.history.push_back(counters);
        while self.history.len() > 15 {
            self.history.pop_front();
        }
    }

    /// Guards against acting on a different process that reused `pid`.
    pub fn is_running_as(&mut self, pid: u32, name: &str) -> bool {
        self.sys.refresh_processes(ProcessesToUpdate::All);
        self.sys.process(sysinfo::Pid::from_u32(pid)).is_some_and(|p| {
            p.exe().is_some_and(|e| e.to_string_lossy() == name) || p.name().to_string_lossy() == name
        })
    }

    /// Most likely process behind changes to `files`: one that has them open, otherwise the
    /// process that wrote the most, if it wrote at least half as much as the files hold and
    /// clearly more than any other process.
    pub fn suspect(&mut self, files: &[PathBuf]) -> Option<(u32, String)> {
        self.sample();
        let me = std::process::id();
        let describe = |sys: &System, pid: u32| {
            let p = sys.process(sysinfo::Pid::from_u32(pid))?;
            Some(p.exe().map_or_else(|| p.name().to_string_lossy().into_owned(), |e| e.to_string_lossy().into_owned()))
        };
        let refs: Vec<&Path> = files.iter().map(|p| p.as_path()).collect();
        for user in crate::os_security::processes_using(&refs) {
            if user.pid != me {
                return Some((user.pid, describe(&self.sys, user.pid).unwrap_or(user.name)));
            }
        }
        let first = self.history.front()?;
        let last = self.history.back()?;
        let mut written: Vec<(u32, u64)> = last
            .iter()
            .filter(|(pid, _)| **pid != me && **pid > 4)
            .map(|(pid, total)| (*pid, total.saturating_sub(first.get(pid).copied().unwrap_or(0))))
            .collect();
        written.sort_by_key(|(_, w)| std::cmp::Reverse(*w));
        let changed: u64 = files.iter().filter_map(|f| fs::metadata(f).ok()).map(|m| m.len()).sum();
        let (pid, most) = *written.first()?;
        let second = written.get(1).map_or(0, |(_, w)| *w);
        if changed == 0 || most < changed / 2 || most < second.saturating_mul(2) {
            return None;
        }
        Some((pid, describe(&self.sys, pid)?))
    }
}
