use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const COMPILED_INTEL_JSON: &str =
    include_str!("../../../config/threat_intel/compiled_intel.json");

#[derive(Debug, Deserialize)]
struct RawCompiledIntel {
    blocked_ips: Vec<String>,
    malicious_ja3: HashMap<String, String>,
    loldrivers_sha256: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ThreatIntelStats {
    pub c2_ips: usize,
    pub ja3_fingerprints: usize,
    pub loldrivers_hashes: usize,
}

pub struct EmbeddedThreatIntel {
    pub blocked_ips: HashSet<String>,
    pub malicious_ja3: HashMap<String, String>,
    pub loldrivers_sha256: Vec<String>,
}

static GLOBAL_INTEL: OnceLock<EmbeddedThreatIntel> = OnceLock::new();

/// Returns the embedded offline Threat Intelligence database compiled from:
/// - Abuse.ch Feodo Tracker + Emerging Threats (C2 / Compromised IPs)
/// - Abuse.ch SSLBL (Malicious JA3 TLS Handshake Fingerprints)
/// - GitHub magicsword-io/LOLDrivers (Vulnerable BYOVD Kernel Driver SHA-256 Hashes)
pub fn embedded_intel() -> &'static EmbeddedThreatIntel {
    GLOBAL_INTEL.get_or_init(|| {
        match serde_json::from_str::<RawCompiledIntel>(COMPILED_INTEL_JSON) {
            Ok(raw) => EmbeddedThreatIntel {
                blocked_ips: raw.blocked_ips.into_iter().collect(),
                malicious_ja3: raw.malicious_ja3,
                loldrivers_sha256: raw.loldrivers_sha256,
            },
            Err(_) => EmbeddedThreatIntel {
                blocked_ips: HashSet::new(),
                malicious_ja3: HashMap::new(),
                loldrivers_sha256: Vec::new(),
            },
        }
    })
}

pub fn threat_intel_stats() -> ThreatIntelStats {
    let db = embedded_intel();
    ThreatIntelStats {
        c2_ips: db.blocked_ips.len(),
        ja3_fingerprints: db.malicious_ja3.len(),
        loldrivers_hashes: db.loldrivers_sha256.len(),
    }
}
