use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Severity level assigned to a security alert or telemetry event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Automated response verdict returned to the kernel driver or user-mode enforcer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    AlertOnly,
    Block,
    Quarantine,
    SuspendProcess,
    KillProcess,
}

/// Source layer that generated the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    WindowsKernelMinifilter,
    WindowsKernelCallback,
    WindowsWfpNetwork,
    LinuxEbpfLsm,
    LinuxEbpfTracepoint,
    UserModeMonitor,
    ManualScan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: Option<u32>,
    pub image_path: String,
    pub command_line: String,
    pub parent_image: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOperation {
    Create,
    Write,
    Rename,
    Delete,
    OpenSensitive,
    Execute,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEvent {
    pub pid: u32,
    pub process_name: String,
    pub path: String,
    pub new_path: Option<String>,
    pub operation: FileOperation,
    pub entropy: Option<f64>,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub pid: u32,
    pub process_name: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
    pub outbound: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryEvent {
    pub pid: u32,
    pub process_name: String,
    pub key_path: String,
    pub value_name: Option<String>,
    pub operation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum EventPayload {
    Process(ProcessEvent),
    File(FileEvent),
    Network(NetworkEvent),
    Registry(RegistryEvent),
    TamperAttempt {
        attacker_pid: u32,
        target_pid: u32,
        requested_access: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub source: EventSource,
    pub payload: EventPayload,
}

impl SecurityEvent {
    pub fn new(source: EventSource, payload: EventPayload) -> Self {
        Self {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            source,
            payload,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatAlert {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub verdict: Verdict,
    pub pid: Option<u32>,
    pub target_path: Option<String>,
    pub remote_addr: Option<String>,
    pub mitre_tactic: Option<String>,
}
