use crate::events::{Severity, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub verdict: Verdict,
    pub mitre_tactic: Option<String>,
    /// Case-insensitive substring or ASCII/UTF-8 byte patterns to match.
    pub patterns: Vec<String>,
    /// Minimum number of patterns that must match (default: all if 0).
    #[serde(default)]
    pub min_matches: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub verdict: Verdict,
    pub mitre_tactic: Option<String>,
    /// Optional parent process name substrings (lowercase).
    #[serde(default)]
    pub parent_contains: Vec<String>,
    /// Process image name substrings (lowercase).
    #[serde(default)]
    pub image_contains: Vec<String>,
    /// Command line indicators (lowercase).
    #[serde(default)]
    pub cmdline_contains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleSet {
    #[serde(default)]
    pub malicious_hashes: Vec<String>,
    #[serde(default)]
    pub blocked_ips: Vec<String>,
    #[serde(default)]
    pub blocked_ports: Vec<u16>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub signature_rules: Vec<SignatureRule>,
    #[serde(default)]
    pub behavioral_rules: Vec<BehavioralRule>,
}
