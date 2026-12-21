//! Live Active Network Connection & Process-Socket Inspector (Windows & Linux).
//! Parses live TCP connections and correlates them with process names, real PIDs & 1,791+ C2 IPs.

use chrono::Utc;
use ghost_common::{Severity, ThreatAlert, Verdict};
use std::collections::HashMap;
use std::process::Command;
use sysinfo::{ProcessesToUpdate, System};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct LiveConnection {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
    pub suspicious: bool,
    pub reason: Option<String>,
}

const SUSPICIOUS_PORTS: &[u16] = &[4444, 1337, 31337, 6667, 5555, 9001];

/// Extracts `(process_name, pid)` from Linux `ss -tunp` trailing column:
/// e.g. `users:(("python3",pid=4812,fd=3))`
#[cfg(target_os = "linux")]
fn parse_ss_users_field(field: &str) -> (String, u32) {
    let proc_name = field
        .split('"')
        .nth(1)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "linux-proc".to_string());
    let pid = field
        .split("pid=")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse::<u32>().ok())
        .unwrap_or(0);
    (proc_name, pid)
}

fn evaluate_endpoint_threat(
    blocked_ips: &[String],
    remote_ip: &str,
    remote_port: u16,
) -> (bool, Option<String>) {
    let intel = crate::threat_intel::embedded_intel();
    if blocked_ips.iter().any(|b| b == remote_ip) {
        return (true, Some(format!("Blocklisted C2 IP ({})", remote_ip)));
    }
    if intel.blocked_ips.contains(remote_ip) {
        return (
            true,
            Some(format!("Abuse.ch / Feodo / ET C2 IP ({})", remote_ip)),
        );
    }
    if SUSPICIOUS_PORTS.contains(&remote_port) && !is_local_address(remote_ip) {
        return (
            true,
            Some(format!("Known RAT / Reverse-Shell Port ({})", remote_port)),
        );
    }
    (false, None)
}

fn is_local_address(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => v.is_loopback() || v.is_private() || v.is_link_local() || v.is_unspecified(),
        Ok(std::net::IpAddr::V6(v)) => v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => true,
    }
}

/// Enumerates live TCP connections on Windows (`netstat -ano -p TCP`) or Linux (`ss -tunp`)
/// and correlates each socket with its owning PID, process name, and C2 threat intelligence.
pub fn snapshot_live_connections(blocked_ips: &[String]) -> Vec<LiveConnection> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All);
    let pid_map: HashMap<u32, String> = sys
        .processes()
        .iter()
        .map(|(p, info)| (p.as_u32(), info.name().to_string_lossy().into_owned()))
        .collect();

    let mut conns = Vec::new();

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(output) = Command::new("netstat.exe")
            .args(["-ano", "-p", "TCP"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 && parts[0].eq_ignore_ascii_case("TCP") {
                    let local = parts[1].to_string();
                    let remote = parts[2].to_string();
                    let state = parts[3].to_string();
                    let pid: u32 = parts[4].parse().unwrap_or(0);
                    let proc_name = pid_map
                        .get(&pid)
                        .cloned()
                        .unwrap_or_else(|| "System".to_string());

                    let remote_ip = remote
                        .rsplit_once(':')
                        .map(|(ip, _)| ip.trim_matches(|c| c == '[' || c == ']'))
                        .unwrap_or("");
                    let remote_port: u16 = remote
                        .rsplit_once(':')
                        .and_then(|(_, p)| p.parse().ok())
                        .unwrap_or(0);

                    let (suspicious, reason) =
                        evaluate_endpoint_threat(blocked_ips, remote_ip, remote_port);

                    conns.push(LiveConnection {
                        protocol: "TCP".to_string(),
                        local_addr: local,
                        remote_addr: remote,
                        state,
                        pid,
                        process_name: proc_name,
                        suspicious,
                        reason,
                    });
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ss").args(["-tunp"]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 6 {
                    let proto = parts[0].to_uppercase();
                    let state = parts[1].to_string();
                    let local = parts[4].to_string();
                    let remote = parts[5].to_string();
                    let remote_ip = remote
                        .rsplit_once(':')
                        .map(|(ip, _)| ip.trim_matches(|c| c == '[' || c == ']'))
                        .unwrap_or("");
                    let remote_port: u16 = remote
                        .rsplit_once(':')
                        .and_then(|(_, p)| p.parse().ok())
                        .unwrap_or(0);

                    let (suspicious, reason) =
                        evaluate_endpoint_threat(blocked_ips, remote_ip, remote_port);
                    let users_raw = parts.get(6).copied().unwrap_or("");
                    let (mut proc_name, pid) = parse_ss_users_field(users_raw);
                    if pid > 0 {
                        if let Some(sys_name) = pid_map.get(&pid) {
                            proc_name = sys_name.clone();
                        }
                    }

                    conns.push(LiveConnection {
                        protocol: proto,
                        local_addr: local,
                        remote_addr: remote,
                        state,
                        pid,
                        process_name: proc_name,
                        suspicious,
                        reason,
                    });
                }
            }
        }
    }

    // Put suspicious & ESTABLISHED connections first
    conns.sort_by(|a, b| {
        b.suspicious
            .cmp(&a.suspicious)
            .then_with(|| (b.state == "ESTABLISHED").cmp(&(a.state == "ESTABLISHED")))
    });
    conns.truncate(150);
    conns
}

/// Scans active OS TCP sockets against 1,791+ Abuse.ch/Feodo/ET C2 IPs and RAT ports,
/// returning actionable block/kill alerts for the live Protect daemon.
pub fn detect_live_c2_alerts(blocked_ips: &[String]) -> Vec<ThreatAlert> {
    let mut alerts = Vec::new();
    for conn in snapshot_live_connections(blocked_ips) {
        if !conn.suspicious {
            continue;
        }
        let reason = conn
            .reason
            .unwrap_or_else(|| "Matched threat intelligence blocklist".to_string());
        // A port number alone proves nothing, only a listed address is blocked.
        let listed = !reason.contains("Port (");
        alerts.push(ThreatAlert {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            severity: if listed { Severity::Critical } else { Severity::Medium },
            rule_id: "GHOST-LIVENET-C2".to_string(),
            title: format!("Active C2 / Malicious Socket Detected ({})", conn.process_name),
            description: format!(
                "Process '{}' (PID {}) holds {} socket to {} [{}] — {}.",
                conn.process_name, conn.pid, conn.protocol, conn.remote_addr, conn.state, reason
            ),
            verdict: if listed { Verdict::Block } else { Verdict::AlertOnly },
            pid: if conn.pid > 0 { Some(conn.pid) } else { None },
            target_path: None,
            remote_addr: Some(conn.remote_addr),
            mitre_tactic: Some("TA0011 - Command and Control (T1071)".to_string()),
        });
    }
    alerts
}
