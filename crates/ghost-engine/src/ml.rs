/// Feature vector extracted from PE / ELF / Mach-O binaries for offline ML scoring.
#[derive(Debug, Clone, Default)]
pub struct BinaryFeatures {
    pub file_entropy: f64,
    pub max_section_entropy: f64,
    pub section_count: usize,
    pub rwx_section_count: usize,
    pub suspicious_import_count: usize,
    pub total_import_count: usize,
    pub has_debug_info: bool,
    pub is_stripped: bool,
    pub file_size_kb: f64,
    /// Number of known malware packer section names (UPX0, .themida, .vmp0, .aspack, etc.)
    pub packer_section_hits: usize,
    /// True if binary imports classic remote code injection API combo (e.g. VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)
    pub has_injection_combo: bool,
    /// Ratio of trailing unmapped PE overlay bytes to total file size (0.0..=1.0)
    pub overlay_ratio: f64,
    /// Shannon entropy of the PE overlay (classic binder/dropper indicator when > 7.2)
    pub overlay_entropy: f64,
    /// True if PE entry point resides in a writable or final section (common packer/crypter sign)
    pub ep_in_writable_section: bool,
    /// True if binary defines TLS callbacks (pre-entrypoint anti-debug / stealth execution)
    pub has_tls_callbacks: bool,
}

#[derive(Debug, Clone)]
pub struct MlVerdict {
    /// Malware probability in `[0.0, 1.0]`.
    pub probability: f64,
    /// Composite risk contribution `0..=55`.
    pub risk_points: u32,
    pub top_reasons: Vec<String>,
}

/// Offline Local ML Scorer (zero cloud dependency).
/// Calibrated logistic classifier over deep static PE/ELF structural features:
/// entropy, packer sections, RWX segments, injection API combos, overlay anomalies,
/// writable entry points, and TLS callback stealth.
pub struct LocalMlScorer {
    bias: f64,
}

impl Default for LocalMlScorer {
    fn default() -> Self {
        Self { bias: -4.35 }
    }
}

impl LocalMlScorer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn score(&self, f: &BinaryFeatures) -> MlVerdict {
        let mut z = self.bias;
        let mut reasons = Vec::new();

        // High overall entropy (packed/encrypted binary)
        if f.file_entropy > 7.2 {
            let w = (f.file_entropy - 7.0) * 2.1;
            z += w;
            reasons.push(format!("High binary entropy ({:.2})", f.file_entropy));
        }

        // Section-level entropy anomaly
        if f.max_section_entropy > 7.4 {
            z += 1.35;
            reasons.push(format!(
                "Packed section entropy ({:.2})",
                f.max_section_entropy
            ));
        }

        // Known packer/crypter section names (UPX, Themida, VMProtect, ASPack, MPRESS, Enigma)
        if f.packer_section_hits > 0 {
            z += (f.packer_section_hits as f64).min(3.0) * 1.15;
            reasons.push(format!(
                "{} known packer/crypter section(s)",
                f.packer_section_hits
            ));
        }

        // Writable + Executable (RWX) sections are strong shellcode/packer indicators
        if f.rwx_section_count > 0 {
            z += (f.rwx_section_count as f64).min(3.0) * 1.6;
            reasons.push(format!("{} RWX executable section(s)", f.rwx_section_count));
        }

        // Entry point inside writable section (classic self-modifying stub/packer)
        if f.ep_in_writable_section {
            z += 1.35;
            reasons.push("PE entry point resides in writable section".to_string());
        }

        // Suspicious API imports (injection, hooking, evasion, credential theft)
        if f.suspicious_import_count > 0 {
            z += (f.suspicious_import_count as f64).min(8.0) * 0.78;
            reasons.push(format!(
                "{} high-risk OS API import(s)",
                f.suspicious_import_count
            ));
        }

        // Exact multi-API remote injection combo (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread/NtUnmap)
        if f.has_injection_combo {
            z += 2.35;
            reasons.push("Remote process injection / hollowing API combo".to_string());
        }

        // Large high-entropy unmapped overlay (payload binder / encrypted dropper)
        if f.overlay_ratio > 0.35 && f.overlay_entropy > 7.15 {
            z += 1.75;
            reasons.push(format!(
                "High-entropy unmapped overlay ({:.0}% of file, ent {:.2})",
                f.overlay_ratio * 100.0,
                f.overlay_entropy
            ));
        }

        // Pre-entrypoint TLS callbacks combined with packing/high entropy
        if f.has_tls_callbacks && (f.file_entropy > 6.9 || f.suspicious_import_count >= 2) {
            z += 0.95;
            reasons.push("TLS pre-entrypoint callback with suspicious profile".to_string());
        }

        // Abnormally few imports combined with high entropy (classic crypter/stub)
        if f.total_import_count > 0 && f.total_import_count < 8 && f.file_entropy > 6.8 {
            z += 1.1;
            reasons.push("Minimal import table with elevated entropy (packer stub)".to_string());
        }

        // Debug info present slightly lowers suspicion
        if f.has_debug_info {
            z -= 0.45;
        }

        let probability = 1.0 / (1.0 + (-z).exp());
        let risk_points = (probability * 55.0).round() as u32;

        MlVerdict {
            probability,
            risk_points,
            top_reasons: reasons,
        }
    }
}
