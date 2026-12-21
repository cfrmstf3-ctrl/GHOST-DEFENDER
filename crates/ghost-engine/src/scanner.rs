use crate::bloom::BloomFilter;
use crate::cache::ScanCache;
use crate::doc_analyzer::{analyze_document, DocSeverity};
use crate::ml::{BinaryFeatures, LocalMlScorer};
use crate::script_analyzer::{analyze_script, ScriptLang};
use crate::yara_lite::{PatternMatch, PatternRuleSet};
use anyhow::Result;
use chrono::Utc;
use ghost_common::{RuleSet, Severity, ThreatAlert, Verdict};
use goblin::Object;
use memmap2::Mmap;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

const MAX_ARCHIVE_DEPTH: usize = 3;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB total extraction cap
const MAX_ARCHIVE_COMPRESSION_RATIO: f64 = 100.0;

/// Harmless document/media extensions that must NEVER contain MZ (PE) or ELF magic headers.
const NON_EXEC_EXTENSIONS: &[&str] = &[
    "txt", "pdf", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "docx", "xlsx", "pptx", "csv",
];

/// Double-extension masquerading patterns (e.g. invoice.pdf.exe).
const EXEC_EXTENSIONS: &[&str] = &["exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "com", "pif", "sh"];

/// Suspicious Windows & Linux APIs associated with injection, evasion, keylogging, and credential theft.
const SUSPICIOUS_APIS: &[&str] = &[
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "ntallocatevirtualmemory",
    "ntwritevirtualmemory",
    "ntcreatethreadex",
    "rtlmovememory",
    "setthreadcontext",
    "resumethread",
    "setwindowshookex",
    "getasynckeystate",
    "getkeystate",
    "queueuserapc",
    "openprocess",
    "adjusttokenprivileges",
    "minidumpwritedump",
    "credenumerate",
    "cryptunprotectdata",
    "lsaretrieveprivatedata",
    "amsiscanbuffer",
    "etweventwrite",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ntqueryinformationprocess",
    "urldownloadtofile",
    "internetopenurl",
    "regsetvalueex",
    "createservice",
    "shellexecute",
    "winexec",
    "ptrace",
    "process_vm_writev",
    "memfd_create",
    "mprotect",
    "dlopen",
];

/// Known packer / protector / crypter PE section names.
const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".mpress1", ".mpress2", ".enigma1", ".enigma2", "pec2", ".petite", ".nsp0", ".nsp1",
    ".packed", ".boom", "mew", ".rlpack",
];

/// Script extensions eligible for deep de-obfuscation & embedded Base64 payload extraction.
const SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "wsf", "sh", "bash", "py", "php",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    WindowsPe,
    LinuxElf,
    MacOsMachO,
    ScriptOrText,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub entropy: f64,
    pub binary_format: BinaryFormat,
    pub ml_probability: f64,
    pub composite_risk_score: u32,
    pub cached_hit: bool,
    pub alerts: Vec<ThreatAlert>,
}

/// 4-Layer Static + Signature + Heuristic + Local ML Scanner
/// with Zero-Copy mmap, Bloom Filter hash pre-check, Smart Cache, and Trusted Path Fast-Path.
pub struct StaticScanner {
    rules: RuleSet,
    bloom: BloomFilter,
    hash_set: HashSet<String>,
    ml_scorer: LocalMlScorer,
    cache: Arc<ScanCache>,
    trusted_paths: Vec<String>,
    entropy_threshold: f64,
    quarantine_score_threshold: u32,
    pattern_rules: Arc<PatternRuleSet>,
    /// Canonical paths of GHOST DEFENDER's own binaries. They legitimately embed every
    /// detection indicator, so scanning them would always self-flag.
    self_binaries: Arc<HashSet<PathBuf>>,
    /// Ask the installed antivirus as well. Disabled only in tests.
    use_antivirus: bool,
}

/// Canonical path of the running executable plus sibling `ghost-defender*` binaries in its directory.
fn own_binaries() -> Arc<HashSet<PathBuf>> {
    static OWN: std::sync::OnceLock<Arc<HashSet<PathBuf>>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| {
        let mut set = HashSet::new();
        if let Some(exe) = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()) {
            if let Some(dir) = exe.parent() {
                if let Ok(rd) = std::fs::read_dir(dir) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                        if name.starts_with("ghost-defender") || name.starts_with("ghostdefender") || name.starts_with("uninstall-ghost") {
                            if let Ok(p) = e.path().canonicalize() {
                                set.insert(p);
                            }
                        }
                    }
                }
            }
            set.insert(exe);
        }
        Arc::new(set)
    })
    .clone()
}

/// SHA-256 of our own installed binaries, so an identical copy elsewhere (such as the setup
/// file on the Desktop) is recognised by content and not by name.
fn own_hashes() -> &'static HashSet<String> {
    static HASHES: std::sync::OnceLock<HashSet<String>> = std::sync::OnceLock::new();
    HASHES.get_or_init(|| {
        own_binaries()
            .iter()
            .filter_map(|p| std::fs::read(p).ok())
            .map(|d| hex::encode(Sha256::digest(d)))
            .collect()
    })
}

/// What a file is, for deciding how much a text match inside it means.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileClass {
    Executable,
    Script,
    Other,
}

/// Findings that justify quarantine on their own.
fn is_conclusive(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "GHOST-HASH-001" | "GHOST-AV-DETECTED" | "GHOST-SPOOF-RLO" | "GHOST-SPOOF-DOUBLE-EXT" | "GHOST-SPOOF-MAGIC"
    )
}

impl StaticScanner {
    pub fn without_antivirus(mut self) -> Self {
        self.use_antivirus = false;
        self
    }

    pub fn new(
        rules: RuleSet,
        entropy_threshold: f64,
        trusted_paths: Vec<String>,
        quarantine_score_threshold: u32,
    ) -> Self {
        let intel = crate::threat_intel::embedded_intel();
        let total_hashes = rules.malicious_hashes.len() + intel.loldrivers_sha256.len();
        let mut bloom = BloomFilter::with_capacity(total_hashes.max(2048), 16);
        let mut hash_set = HashSet::with_capacity(total_hashes);
        for h in &rules.malicious_hashes {
            let norm = h.trim().to_ascii_lowercase();
            bloom.insert(&norm);
            hash_set.insert(norm);
        }
        for h in &intel.loldrivers_sha256 {
            bloom.insert(h);
            hash_set.insert(h.clone());
        }

        Self {
            rules,
            bloom,
            hash_set,
            ml_scorer: LocalMlScorer::new(),
            cache: Arc::new(ScanCache::new(50_000)),
            trusted_paths: trusted_paths
                .into_iter()
                .map(|p| p.to_ascii_lowercase())
                .collect(),
            entropy_threshold,
            quarantine_score_threshold,
            pattern_rules: PatternRuleSet::shared_builtin(),
            self_binaries: own_binaries(),
            use_antivirus: true,
        }
    }

    /// Replaces the YARA-lite rule set (defaults to the embedded GHOST DEFENDER packs).
    pub fn with_pattern_rules(mut self, rules: Arc<PatternRuleSet>) -> Self {
        self.pattern_rules = rules;
        self
    }

    pub fn pattern_rule_count(&self) -> usize {
        self.pattern_rules.rule_count()
    }

    fn is_trusted_fast_path(&self, path_str: &str) -> bool {
        let lower = path_str.to_ascii_lowercase();
        self.trusted_paths.iter().any(|tp| lower.starts_with(tp))
    }

    /// Scans a batch of files in parallel using a bounded Rayon thread pool to respect CPU budgets.
    pub fn scan_paths_parallel(&self, paths: &[PathBuf], max_threads: usize) -> Vec<ScanReport> {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(max_threads.max(1))
            .build();

        match pool {
            Ok(p) => p.install(|| {
                paths
                    .par_iter()
                    .filter_map(|path| self.scan_file(path).ok())
                    .collect()
            }),
            Err(_) => paths
                .iter()
                .filter_map(|path| self.scan_file(path).ok())
                .collect(),
        }
    }

    pub fn scan_file(&self, path: &Path) -> Result<ScanReport> {
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        let size_bytes = metadata.len();
        let path_str = path.to_string_lossy().into_owned();

        // 0. Smart Scan Cache check (skip unchanged clean files)
        if let Some((true, cached_score)) = self.cache.check_unchanged(path, &metadata) {
            return Ok(ScanReport {
                path: path_str,
                sha256: String::new(),
                size_bytes,
                entropy: 0.0,
                binary_format: BinaryFormat::Unknown,
                ml_probability: 0.0,
                composite_risk_score: cached_score,
                cached_hit: true,
                alerts: Vec::new(),
            });
        }

        let is_self = path
            .canonicalize()
            .map(|c| self.self_binaries.contains(&c))
            .unwrap_or(false);
        if size_bytes == 0 || is_self {
            self.cache.record(path, &metadata, true, 0);
            return Ok(ScanReport {
                path: path_str,
                sha256: if is_self { String::new() } else { hex::encode(Sha256::digest([])) },
                size_bytes,
                entropy: 0.0,
                binary_format: BinaryFormat::Unknown,
                ml_probability: 0.0,
                composite_risk_score: 0,
                cached_hit: false,
                alerts: Vec::new(),
            });
        }

        // Zero-Copy memory-mapped view of the file
        let mmap = unsafe { Mmap::map(&file)? };
        let data: &[u8] = &mmap;

        // Compute SHA-256
        let sha256 = hex::encode(Sha256::digest(data));
        if own_hashes().contains(&sha256) {
            self.cache.record(path, &metadata, true, 0);
            return Ok(ScanReport {
                path: path_str,
                sha256,
                size_bytes,
                entropy: 0.0,
                binary_format: BinaryFormat::Unknown,
                ml_probability: 0.0,
                composite_risk_score: 0,
                cached_hit: false,
                alerts: Vec::new(),
            });
        }
        let is_executable = data.starts_with(b"MZ") || data.starts_with(b"\x7fELF");
        let mut alerts = Vec::new();
        let mut risk_score: u32 = 0;

        // LAYER 0: Unicode RLO (Right-to-Left Override) & Double-Extension Spoofing
        if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
            if has_unicode_rlo_spoof(fname) {
                risk_score = risk_score.saturating_add(90);
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-SPOOF-RLO".to_string(),
                    title: "Unicode RLO Filename Masquerading Detected".to_string(),
                    description: format!(
                        "File '{}' contains hidden Right-to-Left Override bidirectional control characters.",
                        path_str
                    ),
                    verdict: Verdict::Quarantine,
                    pid: None,
                    target_path: Some(path_str.clone()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0005 - Defense Evasion (T1036.002 Right-to-Left Override)".to_string()),
                });
            }

            if has_double_extension_spoof(fname) {
                risk_score = risk_score.saturating_add(65);
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::High,
                    rule_id: "GHOST-SPOOF-DOUBLE-EXT".to_string(),
                    title: "Double-Extension Executable Masquerading".to_string(),
                    description: format!(
                        "File '{}' masquerades as a document/image with a hidden executable extension.",
                        fname
                    ),
                    verdict: Verdict::Quarantine,
                    pid: None,
                    target_path: Some(path_str.clone()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0005 - Defense Evasion (T1036.007)".to_string()),
                });
            }
        }

        // LAYER 0B: Magic Bytes Spoofing (e.g. .jpg / .pdf / .txt containing MZ PE or ELF header)
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_l = ext.to_ascii_lowercase();
            let is_pe_magic = data.len() >= 2 && data[0] == b'M' && data[1] == b'Z';
            let is_elf_magic = data.len() >= 4 && &data[0..4] == b"\x7fELF";
            if NON_EXEC_EXTENSIONS.contains(&ext_l.as_str()) && (is_pe_magic || is_elf_magic) {
                risk_score = risk_score.saturating_add(90);
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-SPOOF-MAGIC".to_string(),
                    title: "Magic Bytes Executable Spoofing Detected".to_string(),
                    description: format!(
                        "File '{}' has harmless extension '.{}' but contains an executable {} header!",
                        path_str,
                        ext_l,
                        if is_pe_magic { "Windows PE (MZ)" } else { "Linux ELF" }
                    ),
                    verdict: Verdict::Quarantine,
                    pid: None,
                    target_path: Some(path_str.clone()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0005 - Defense Evasion (T1036 Masquerading)".to_string()),
                });
            }
        }

        // LAYER 0C: Zip Bomb Safe In-Memory Archive Inspection (PK\x03\x04)
        if data.len() >= 4 && &data[0..4] == b"PK\x03\x04" {
            let mut total_unpacked: u64 = 0;
            self.inspect_zip_safe(data, &path_str, 0, &mut total_unpacked, &mut alerts, &mut risk_score);
        }

        // LAYER 1A: Bloom Filter + Exact SHA-256 Hash Blocklist
        if self.bloom.might_contain(&sha256) && self.hash_set.contains(&sha256) {
            risk_score = risk_score.saturating_add(100);
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                rule_id: "GHOST-HASH-001".to_string(),
                title: "Known Malicious File Hash Detected".to_string(),
                description: format!("SHA-256 {} matched threat intelligence database.", sha256),
                verdict: Verdict::Quarantine,
                pid: None,
                target_path: Some(path_str.clone()),
                remote_addr: None,
                mitre_tactic: Some("TA0002 - Execution".to_string()),
            });
        }

        // LAYER 1A+: verdict of the installed antivirus (full signature database, offline)
        use crate::os_security::{antivirus_scan, defender_scan_file, has_trusted_signature, AvVerdict};
        let mut av = AvVerdict::Unavailable;
        if self.use_antivirus {
            av = antivirus_scan(&path_str, data);
            let worth_a_file_scan = is_executable
                || data.starts_with(b"PK\x03\x04")
                || path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| SCRIPT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()));
            if av == AvVerdict::Unavailable
                && worth_a_file_scan
                && !self.is_trusted_fast_path(&path_str)
                && !(is_executable && has_trusted_signature(path))
            {
                av = defender_scan_file(path);
            }
        }
        if av == AvVerdict::Malware {
            risk_score = 100;
            alerts.push(file_alert(
                Severity::Critical,
                "GHOST-AV-DETECTED",
                "Malware Confirmed by Installed Antivirus".to_string(),
                format!("The antivirus on this computer identified '{}' as malware.", path_str),
                Verdict::Quarantine,
                &path_str,
                Some("TA0002 - Execution".to_string()),
            ));
        }

        // Inspect slice capped at 16 MiB for text/pattern scanning
        let inspect_slice = &data[..data.len().min(16 * 1024 * 1024)];
        let entropy = shannon_entropy(inspect_slice);

        // LAYER 1B: YARA-style multi-pattern signature rules (with automatic script de-obfuscation & Base64 decode!)
        let raw_lower = String::from_utf8_lossy(inspect_slice).to_ascii_lowercase();
        let is_script_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| SCRIPT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
            .unwrap_or(false);
        let raw_lower_len = raw_lower.len();
        let extension = path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase());
        let script_lang = ScriptLang::detect(extension.as_deref(), &raw_lower);
        let (mut lower_text, embedded_b64_pe, deobf_triggered) = if is_executable {
            // A program is not a script: text that merely looks like Base64 inside it means nothing.
            (raw_lower, false, false)
        } else if is_script_ext || raw_lower.contains("frombase64string") || raw_lower.contains("-enc") {
            let (expanded, has_pe, was_obf) = deobfuscate_and_expand_script(&raw_lower, inspect_slice);
            (expanded, has_pe, was_obf)
        } else {
            (raw_lower, false, false)
        };

        if embedded_b64_pe {
            risk_score = risk_score.saturating_add(90);
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                rule_id: "GHOST-SCRIPT-B64-PE".to_string(),
                title: "Embedded Base64 Windows Executable Inside Script".to_string(),
                description: format!(
                    "Script '{}' embeds a Base64-encoded Windows PE executable (MZ header) for fileless/dropper execution.",
                    path_str
                ),
                verdict: Verdict::Quarantine,
                pid: None,
                target_path: Some(path_str.clone()),
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1027.009 Embedded Payloads)".to_string()),
            });
        }

        if deobf_triggered && is_script_ext {
            risk_score = risk_score.saturating_add(25);
        }

        // LAYER 1C: Script behaviour heuristics + char-code / reversed / hex-escape de-obfuscation
        if !is_executable && (is_script_ext || script_lang != ScriptLang::Unknown) {
            let analysis = analyze_script(script_lang, &lower_text, inspect_slice);
            if !analysis.decoded_layers.is_empty() {
                lower_text.push('\n');
                lower_text.push_str(&analysis.decoded_layers.to_ascii_lowercase());
            }
            if analysis.is_suspicious() {
                let malicious = analysis.is_malicious();
                risk_score = risk_score.saturating_add(if malicious { analysis.score.min(85) } else { analysis.score / 2 });
                let reasons: Vec<String> = analysis
                    .indicators
                    .iter()
                    .map(|i| format!("{} (+{})", i.description, i.weight))
                    .collect();
                alerts.push(file_alert(
                    if malicious { Severity::High } else { Severity::Medium },
                    "GHOST-SCRIPT-HEUR",
                    format!("{} Script Behaviour Heuristics ({:?})", if malicious { "Malicious" } else { "Suspicious" }, analysis.lang),
                    format!("Script '{}' scored {}/100: {}", path_str, analysis.score, reasons.join("; ")),
                    if analysis.score >= 80 { Verdict::Quarantine } else { Verdict::AlertOnly },
                    &path_str,
                    analysis.indicators.iter().max_by_key(|i| i.weight).map(|i| i.mitre.to_string()),
                ));
            }
        }

        for rule in &self.rules.signature_rules {
            let required = if rule.min_matches == 0 {
                rule.patterns.len()
            } else {
                rule.min_matches
            };
            if required == 0 {
                continue;
            }
            let matched = rule
                .patterns
                .iter()
                .filter(|pat| lower_text.contains(&pat.to_ascii_lowercase()))
                .count();

            if matched >= required {
                let pts = match rule.severity {
                    Severity::Critical => 85,
                    Severity::High => 60,
                    Severity::Medium => 35,
                    _ => 15,
                };
                risk_score = risk_score.saturating_add(pts);
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: rule.severity,
                    rule_id: rule.id.clone(),
                    title: rule.name.clone(),
                    description: format!(
                        "{} (matched {}/{} indicators)",
                        rule.description,
                        matched,
                        rule.patterns.len()
                    ),
                    verdict: rule.verdict,
                    pid: None,
                    target_path: Some(path_str.clone()),
                    remote_addr: None,
                    mitre_tactic: rule.mitre_tactic.clone(),
                });
            }
        }

        // LAYER 1D: YARA-lite pattern rules over raw bytes and every de-obfuscated layer.
        // Rule source files themselves are skipped (they legitimately contain every indicator).
        if !matches!(extension.as_deref(), Some("yar") | Some("yara")) {
            let mut matches = self.pattern_rules.scan_with_filesize(inspect_slice, size_bytes);
            if lower_text.len() > raw_lower_len {
                for m in self.pattern_rules.scan(lower_text[raw_lower_len..].as_bytes()) {
                    if !matches.iter().any(|x| x.rule == m.rule) {
                        matches.push(m);
                    }
                }
            }
            for m in &matches {
                let (alert, pts) = pattern_match_alert(m, &path_str, None);
                risk_score = risk_score.saturating_add(pts);
                alerts.push(alert);
            }
        }

        // LAYER 1E: Weaponized document analysis (OOXML / OLE2 / RTF / PDF)
        let (_doc_kind, doc_findings) = analyze_document(data);
        let doc_rule_ids: HashSet<String> = doc_findings.iter().map(|f| f.rule_id.to_string()).collect();
        for f in doc_findings {
            risk_score = risk_score.saturating_add(f.weight);
            let severity = match f.severity {
                DocSeverity::Critical => Severity::Critical,
                DocSeverity::High => Severity::High,
                DocSeverity::Medium => Severity::Medium,
                DocSeverity::Low => Severity::Low,
            };
            alerts.push(file_alert(
                severity,
                f.rule_id,
                f.title.to_string(),
                format!("'{}': {}", path_str, f.detail),
                if severity >= Severity::High { Verdict::Quarantine } else { Verdict::AlertOnly },
                &path_str,
                Some(f.mitre.to_string()),
            ));
        }

        // LAYER 2 & 4: Static PE/ELF/Mach-O Analysis (goblin) + Offline Local ML Scorer
        let (binary_format, features) = analyze_binary_structure(data, entropy);
        let ml_verdict = if matches!(
            binary_format,
            BinaryFormat::WindowsPe | BinaryFormat::LinuxElf | BinaryFormat::MacOsMachO
        ) {
            self.ml_scorer.score(&features)
        } else {
            crate::ml::MlVerdict {
                probability: 0.0,
                risk_points: 0,
                top_reasons: Vec::new(),
            }
        };

        // Apply trusted path discount to reduce false positives on OS system binaries
        let trusted = self.is_trusted_fast_path(&path_str);
        if !trusted {
            risk_score = risk_score.saturating_add(ml_verdict.risk_points);
        }

        if !trusted && ml_verdict.probability >= 0.72 {
            let verdict = if risk_score >= self.quarantine_score_threshold {
                Verdict::Quarantine
            } else {
                Verdict::AlertOnly
            };
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: if ml_verdict.probability >= 0.88 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                rule_id: "GHOST-ML-STATIC".to_string(),
                title: "Suspicious Program Structure (heuristic)".to_string(),
                description: format!(
                    "Heuristic score {:.1}% (composite risk {}/100): {}",
                    ml_verdict.probability * 100.0,
                    risk_score.min(100),
                    ml_verdict.top_reasons.join("; ")
                ),
                verdict,
                pid: None,
                target_path: Some(path_str.clone()),
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1027)".to_string()),
            });
        } else if !trusted
            && matches!(
                binary_format,
                BinaryFormat::WindowsPe | BinaryFormat::LinuxElf
            )
            && entropy >= self.entropy_threshold
            && size_bytes >= 4096
        {
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Low,
                rule_id: "GHOST-HEUR-ENTROPY".to_string(),
                title: "High-Entropy Packed Executable".to_string(),
                description: format!(
                    "{:?} has Shannon entropy {:.2} (threshold {:.2}).",
                    binary_format, entropy, self.entropy_threshold
                ),
                verdict: Verdict::AlertOnly,
                pid: None,
                target_path: Some(path_str.clone()),
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1027)".to_string()),
            });
        }

        // Text found inside a program shows what it mentions, not what it does. Signed programs
        // are only reported on conclusive findings, unsigned ones are reported but not touched.
        let class = if is_executable {
            FileClass::Executable
        } else if is_script_ext {
            FileClass::Script
        } else {
            FileClass::Other
        };
        if class == FileClass::Executable
            && alerts.iter().any(|a| !is_conclusive(&a.rule_id))
            && crate::os_security::has_trusted_signature(path)
        {
            alerts.retain(|a| is_conclusive(&a.rule_id));
            if alerts.is_empty() {
                risk_score = 0;
            }
        }
        for a in alerts.iter_mut().filter(|a| a.verdict == Verdict::Quarantine) {
            let keep = is_conclusive(&a.rule_id)
                || doc_rule_ids.contains(&a.rule_id)
                // The EICAR standard limits a real test file to 128 bytes.
                || (a.rule_id == "GHOST-SIG-EICAR" && size_bytes <= 128)
                || (class == FileClass::Script && risk_score >= self.quarantine_score_threshold);
            if !keep {
                a.verdict = Verdict::AlertOnly;
            }
        }

        let final_score = risk_score.min(100);
        self.cache
            .record(path, &metadata, alerts.is_empty(), final_score);

        Ok(ScanReport {
            path: path_str,
            sha256,
            size_bytes,
            entropy,
            binary_format,
            ml_probability: ml_verdict.probability,
            composite_risk_score: final_score,
            cached_hit: false,
            alerts,
        })
    }

    /// Recursively inspects ZIP archives in memory with strict Zip Bomb defenses:
    /// - Max nesting depth (`MAX_ARCHIVE_DEPTH = 3`)
    /// - Max total uncompressed bytes (`MAX_ARCHIVE_TOTAL_BYTES = 100 MiB`)
    /// - Max compression ratio (`MAX_ARCHIVE_COMPRESSION_RATIO = 100x`)
    fn inspect_zip_safe(
        &self,
        zip_bytes: &[u8],
        outer_path: &str,
        depth: usize,
        total_unpacked: &mut u64,
        alerts: &mut Vec<ThreatAlert>,
        risk_score: &mut u32,
    ) {
        if depth > MAX_ARCHIVE_DEPTH {
            *risk_score = risk_score.saturating_add(75);
            alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::High,
                rule_id: "GHOST-ZIP-DEPTH".to_string(),
                title: "Deeply Nested Archive (Potential Zip Bomb / Evasion)".to_string(),
                description: format!(
                    "Archive '{}' exceeded maximum recursion depth ({}).",
                    outer_path, MAX_ARCHIVE_DEPTH
                ),
                verdict: Verdict::AlertOnly,
                pid: None,
                target_path: Some(outer_path.to_string()),
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1027)".to_string()),
            });
            return;
        }

        let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(zip_bytes)) else {
            return;
        };

        for idx in 0..archive.len() {
            let Ok(mut entry) = archive.by_index(idx) else {
                continue;
            };
            if entry.is_dir() {
                continue;
            }

            let uncompressed = entry.size();
            let compressed = entry.compressed_size().max(1);
            let ratio = uncompressed as f64 / compressed as f64;

            if ratio > MAX_ARCHIVE_COMPRESSION_RATIO
                || total_unpacked.saturating_add(uncompressed) > MAX_ARCHIVE_TOTAL_BYTES
            {
                *risk_score = risk_score.saturating_add(95);
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-ZIP-BOMB".to_string(),
                    title: "Zip Bomb / Archive Decompression DoS Blocked".to_string(),
                    description: format!(
                        "Archive '{}' entry '{}' triggered Zip Bomb guard (ratio={:.1}x, size={} bytes).",
                        outer_path,
                        entry.name(),
                        ratio,
                        uncompressed
                    ),
                    verdict: Verdict::Quarantine,
                    pid: None,
                    target_path: Some(outer_path.to_string()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0040 - Impact (T1499 Endpoint DoS)".to_string()),
                });
                return;
            }

            *total_unpacked = total_unpacked.saturating_add(uncompressed);

            // Read capped slice (max 8 MiB per inner entry) for signature & nested zip check
            let cap = uncompressed.min(8 * 1024 * 1024) as usize;
            let mut inner_buf = Vec::with_capacity(cap);
            let mut handle = entry.by_ref().take(cap as u64);
            if handle.read_to_end(&mut inner_buf).is_err() {
                continue;
            }

            let inner_name = entry.name().to_string();
            if has_unicode_rlo_spoof(&inner_name) || has_double_extension_spoof(&inner_name) {
                *risk_score = risk_score.saturating_add(80);
                alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::High,
                    rule_id: "GHOST-ZIP-SPOOF".to_string(),
                    title: "Masqueraded Executable Inside Archive".to_string(),
                    description: format!(
                        "Archive '{}' contains spoofed inner file '{}'.",
                        outer_path, inner_name
                    ),
                    verdict: Verdict::Quarantine,
                    pid: None,
                    target_path: Some(outer_path.to_string()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0005 - Defense Evasion (T1036)".to_string()),
                });
            }

            // Check inner payload against signature rules (e.g. EICAR inside ZIP)
            let inner_text = String::from_utf8_lossy(&inner_buf).to_ascii_lowercase();
            for rule in &self.rules.signature_rules {
                let req = if rule.min_matches == 0 {
                    rule.patterns.len()
                } else {
                    rule.min_matches
                };
                if req == 0 {
                    continue;
                }
                let matched = rule
                    .patterns
                    .iter()
                    .filter(|p| inner_text.contains(&p.to_ascii_lowercase()))
                    .count();
                if matched >= req {
                    *risk_score = risk_score.saturating_add(85);
                    alerts.push(ThreatAlert {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        severity: rule.severity,
                        rule_id: rule.id.clone(),
                        title: format!("{} (Inside Archive: {})", rule.name, inner_name),
                        description: format!(
                            "Archive '{}' inner entry '{}' matched signature rule {}.",
                            outer_path, inner_name, rule.id
                        ),
                        verdict: rule.verdict,
                        pid: None,
                        target_path: Some(outer_path.to_string()),
                        remote_addr: None,
                        mitre_tactic: rule.mitre_tactic.clone(),
                    });
                }
            }

            for m in self.pattern_rules.scan(&inner_buf) {
                let (alert, pts) = pattern_match_alert(&m, outer_path, Some(&inner_name));
                *risk_score = risk_score.saturating_add(pts);
                alerts.push(alert);
            }

            // Recurse if inner entry is itself a ZIP archive
            if inner_buf.len() >= 4 && &inner_buf[0..4] == b"PK\x03\x04" {
                self.inspect_zip_safe(
                    &inner_buf,
                    outer_path,
                    depth + 1,
                    total_unpacked,
                    alerts,
                    risk_score,
                );
            }
        }
    }
}

fn file_alert(
    severity: Severity,
    rule_id: impl Into<String>,
    title: String,
    description: String,
    verdict: Verdict,
    path: &str,
    mitre_tactic: Option<String>,
) -> ThreatAlert {
    ThreatAlert {
        id: Uuid::new_v4(),
        timestamp: Utc::now(),
        severity,
        rule_id: rule_id.into(),
        title,
        description,
        verdict,
        pid: None,
        target_path: Some(path.to_string()),
        remote_addr: None,
        mitre_tactic,
    }
}

/// Converts a YARA-lite match into an alert, honouring the rule's `severity`, `verdict`,
/// `description` and `mitre` meta fields. Returns the alert and its risk-score contribution.
fn pattern_match_alert(m: &PatternMatch, path: &str, inner_entry: Option<&str>) -> (ThreatAlert, u32) {
    let severity = match m.meta_str("severity").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("critical") => Severity::Critical,
        Some("medium") => Severity::Medium,
        Some("low") => Severity::Low,
        Some("info") => Severity::Info,
        _ => Severity::High,
    };
    let verdict = match m.meta_str("verdict").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("alert_only") | Some("alert") => Verdict::AlertOnly,
        Some("quarantine") => Verdict::Quarantine,
        Some("block") => Verdict::Block,
        _ if severity >= Severity::High => Verdict::Quarantine,
        _ => Verdict::AlertOnly,
    };
    let points = match severity {
        Severity::Critical => 85,
        Severity::High => 60,
        Severity::Medium => 35,
        _ => 15,
    };
    let evidence: Vec<String> = m
        .strings
        .iter()
        .take(4)
        .map(|h| format!("{}@0x{:x} \"{}\"", h.id, h.offset, h.preview))
        .collect();
    let mut title = m.meta_str("description").unwrap_or(&m.rule).to_string();
    if let Some(inner) = inner_entry {
        title = format!("{} (Inside Archive: {})", title, inner);
    }
    let alert = file_alert(
        severity,
        format!("YARA-{}", m.rule),
        title,
        format!(
            "'{}' matched pattern rule {}{}{}",
            path,
            m.rule,
            if m.tags.is_empty() { String::new() } else { format!(" [{}]", m.tags.join(", ")) },
            if evidence.is_empty() { String::new() } else { format!(": {}", evidence.join(", ")) }
        ),
        verdict,
        path,
        m.meta_str("mitre").map(|s| s.to_string()),
    );
    (alert, points)
}

/// Detects Unicode Right-to-Left Override (U+202E) and bidirectional spoofing controls.
pub fn has_unicode_rlo_spoof(filename: &str) -> bool {
    filename.chars().any(|c| {
        matches!(
            c,
            '\u{202A}' | '\u{202B}' | '\u{202D}' | '\u{202E}' | '\u{2066}' | '\u{2067}' | '\u{2068}'
        )
    })
}

/// Detects double-extension masquerading like `invoice.pdf.exe` or `photo.jpg.scr`.
pub fn has_double_extension_spoof(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts[parts.len() - 1];
    let second_last = parts[parts.len() - 2];
    EXEC_EXTENSIONS.contains(&last) && NON_EXEC_EXTENSIONS.contains(&second_last)
}

fn analyze_binary_structure(data: &[u8], overall_entropy: f64) -> (BinaryFormat, BinaryFeatures) {
    let mut f = BinaryFeatures {
        file_entropy: overall_entropy,
        file_size_kb: data.len() as f64 / 1024.0,
        ..Default::default()
    };

    match Object::parse(data) {
        Ok(Object::PE(pe)) => {
            f.section_count = pe.sections.len();
            f.total_import_count = pe.imports.len();
            f.has_debug_info = pe.debug_data.is_some();
            f.has_tls_callbacks = pe
                .header
                .optional_header
                .and_then(|opt| opt.data_directories.get_tls_table().copied())
                .map(|tls| tls.virtual_address != 0 && tls.size != 0)
                .unwrap_or(false);

            let ep_rva = pe
                .header
                .optional_header
                .map(|opt| opt.standard_fields.address_of_entry_point as u32)
                .unwrap_or(0);
            let mut max_raw_end: usize = 0;

            for sec in &pe.sections {
                // IMAGE_SCN_MEM_EXECUTE (0x20000000) | IMAGE_SCN_MEM_WRITE (0x80000000)
                if (sec.characteristics & 0xA000_0000) == 0xA000_0000 {
                    f.rwx_section_count += 1;
                }
                if let Ok(sec_name) = sec.name() {
                    let sname_l = sec_name.trim_matches('\0').to_ascii_lowercase();
                    if PACKER_SECTION_NAMES.iter().any(|p| sname_l == *p) {
                        f.packer_section_hits += 1;
                    }
                }
                // Check if Entry Point sits inside a writable section (IMAGE_SCN_MEM_WRITE = 0x80000000)
                let vstart = sec.virtual_address;
                let vend = vstart.saturating_add(sec.virtual_size.max(sec.size_of_raw_data));
                if ep_rva >= vstart && ep_rva < vend && (sec.characteristics & 0x8000_0000) != 0 {
                    f.ep_in_writable_section = true;
                }

                let start = sec.pointer_to_raw_data as usize;
                let end = start.saturating_add(sec.size_of_raw_data as usize).min(data.len());
                if end > max_raw_end {
                    max_raw_end = end;
                }
                if start < end {
                    let sec_ent = shannon_entropy(&data[start..end]);
                    if sec_ent > f.max_section_entropy {
                        f.max_section_entropy = sec_ent;
                    }
                }
            }

            // Detect trailing unmapped overlay (dropper / appended encrypted payload)
            if max_raw_end > 0 && data.len() > max_raw_end + 4096 {
                let overlay = &data[max_raw_end..data.len().min(max_raw_end + 4 * 1024 * 1024)];
                f.overlay_ratio = (data.len() - max_raw_end) as f64 / (data.len().max(1) as f64);
                f.overlay_entropy = shannon_entropy(overlay);
            }

            let mut has_alloc = false;
            let mut has_write = false;
            let mut has_exec_thread = false;
            for imp in &pe.imports {
                let name_l = imp.name.to_ascii_lowercase();
                if SUSPICIOUS_APIS.iter().any(|api| name_l.contains(api)) {
                    f.suspicious_import_count += 1;
                }
                if name_l.contains("virtualallocex") || name_l.contains("ntallocatevirtualmemory") {
                    has_alloc = true;
                }
                if name_l.contains("writeprocessmemory") || name_l.contains("ntwritevirtualmemory") {
                    has_write = true;
                }
                if name_l.contains("createremotethread")
                    || name_l.contains("ntcreatethreadex")
                    || name_l.contains("ntunmapviewofsection")
                    || name_l.contains("queueuserapc")
                    || name_l.contains("setthreadcontext")
                {
                    has_exec_thread = true;
                }
            }
            f.has_injection_combo = (has_alloc && has_write && has_exec_thread) || (has_write && has_exec_thread);

            (BinaryFormat::WindowsPe, f)
        }
        Ok(Object::Elf(elf)) => {
            f.section_count = elf.section_headers.len();
            f.is_stripped = elf.syms.is_empty();
            f.total_import_count = elf.dynsyms.len();

            for sh in &elf.section_headers {
                // SHF_WRITE (0x1) | SHF_EXECINSTR (0x4)
                if (sh.sh_flags & 0x5) == 0x5 {
                    f.rwx_section_count += 1;
                }
                let start = sh.sh_offset as usize;
                let end = start.saturating_add(sh.sh_size as usize).min(data.len());
                if start < end {
                    let sec_ent = shannon_entropy(&data[start..end]);
                    if sec_ent > f.max_section_entropy {
                        f.max_section_entropy = sec_ent;
                    }
                }
            }

            for sym in elf.dynsyms.iter() {
                if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                    let name_l = name.to_ascii_lowercase();
                    if SUSPICIOUS_APIS.iter().any(|api| name_l.contains(api)) {
                        f.suspicious_import_count += 1;
                    }
                }
            }

            (BinaryFormat::LinuxElf, f)
        }
        Ok(Object::Mach(_)) => (BinaryFormat::MacOsMachO, f),
        _ => {
            if !data.is_empty()
                && data
                    .iter()
                    .take(512)
                    .all(|&b| b == 9 || b == 10 || b == 13 || (32..=126).contains(&b))
            {
                (BinaryFormat::ScriptOrText, f)
            } else {
                (BinaryFormat::Unknown, f)
            }
        }
    }
}

/// Calculates Shannon entropy in bits per byte (`0.0..=8.0`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Pure-Rust zero-dependency Base64 decoder for de-obfuscating PowerShell `-enc` and script droppers.
fn decode_base64_loose(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() < 16 || clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// De-obfuscates PowerShell/Batch/VBS/JS scripts:
/// 1. Strips caret (`^`), backtick (`` ` ``), and simple quote-concat (`'+'` / `"+"`).
/// 2. Extracts & decodes Base64 blobs (both UTF-8 and PowerShell UTF-16LE!) for signature matching.
/// 3. Detects embedded Base64 PE executables (`TVqQAAMAAAA` or decoded `MZ` header).
pub fn deobfuscate_and_expand_script(raw_lower: &str, raw_bytes: &[u8]) -> (String, bool, bool) {
    let obf_count = raw_lower.chars().filter(|&c| c == '^' || c == '`').count();
    let stripped: String = raw_lower
        .chars()
        .filter(|&c| c != '^' && c != '`')
        .collect::<String>()
        .replace("'+'", "")
        .replace("\"+\"", "")
        .replace("' + '", "")
        .replace("\" + \"", "");

    let mut combined = String::with_capacity(raw_lower.len() + stripped.len().min(65_536) + 256);
    combined.push_str(raw_lower);
    if stripped != raw_lower {
        combined.push('\n');
        combined.push_str(&stripped);
    }

    let raw_str = String::from_utf8_lossy(raw_bytes);
    // Classic Base64-encoded Windows PE header ("MZ\x90\x00\x03\x00\x00\x00" -> "TVqQAAMAAAA")
    let mut has_embedded_pe = raw_str.contains("TVqQAAMAAAA") || raw_str.contains("TVpQAAIAAAA");

    // Scan long Base64-like tokens (up to 16 blobs per file to stay fast)
    let mut decoded_blobs = 0usize;
    for token in raw_str.split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=') {
        if decoded_blobs >= 16 {
            break;
        }
        if token.len() < 24 || token.len() > 262_144 {
            continue;
        }
        if let Some(decoded) = decode_base64_loose(token) {
            decoded_blobs += 1;
            if decoded.len() >= 64 && decoded[0] == b'M' && decoded[1] == b'Z' {
                has_embedded_pe = true;
            }
            // Check UTF-16LE (PowerShell -EncodedCommand standard encoding)
            let is_utf16le = decoded.len() >= 12
                && decoded.len() % 2 == 0
                && decoded.iter().skip(1).step_by(2).take(16).filter(|&&b| b == 0).count() >= 10;
            if is_utf16le {
                let u16s: Vec<u16> = decoded
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let text = String::from_utf16_lossy(&u16s).to_ascii_lowercase();
                combined.push('\n');
                combined.push_str(&text);
            } else {
                let text = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
                combined.push('\n');
                combined.push_str(&text);
            }
        }
    }

    (combined, has_embedded_pe, obf_count >= 6 || decoded_blobs > 0)
}
