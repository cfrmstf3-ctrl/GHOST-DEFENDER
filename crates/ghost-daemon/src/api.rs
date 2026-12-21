//! Lightweight local-only (127.0.0.1:7878) HTTP/JSON API for the Ghost Defender Desktop GUI.
//! Built directly on `tokio::net::TcpListener` with zero external web-framework dependencies.

use ghost_common::evaluate_bundle_discount;
use ghost_engine::{ForensicsStore, NetworkIntelEngine, PersistenceGuard, QuarantineVault};
use ghost_platform::PlatformBackend;
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

pub struct GuiApiState {
    pub backend: Box<dyn PlatformBackend>,
    pub vault: QuarantineVault,
    pub forensics: ForensicsStore,
    pub net_intel: NetworkIntelEngine,
    pub persistence: Mutex<PersistenceGuard>,
    pub isolated: Mutex<bool>,
    pub patrol_sweeps: Mutex<u64>,
}

pub fn spawn_gui_api(state: Arc<GuiApiState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let addr = "127.0.0.1:7878";
        let listener = match TcpListener::bind(addr).await {
            Ok(l) => {
                info!("Desktop GUI Telemetry API listening on http://{}", addr);
                l
            }
            Err(e) => {
                warn!("Could not bind Desktop GUI API on {}: {}", addr, e);
                return;
            }
        };

        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                continue;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                // Read-only API for local programs. Refusing foreign Host headers stops web
                // pages from reaching it through DNS rebinding.
                let host_ok = req.lines().any(|l| {
                    l.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case("host") && matches!(v.trim(), "127.0.0.1:7878" | "localhost:7878")
                    })
                });
                if !host_ok || method != "GET" {
                    let _ = socket
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }
                let body = handle_route(path, &st);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    })
}

fn handle_route(path: &str, st: &GuiApiState) -> String {
    if path == "/api/status" {
        let ks = st.backend.kernel_status();
        let isolated = *st.isolated.lock().unwrap();
        let q_count = st.vault.list().map(|v| v.len()).unwrap_or(0);
        let a_count = st.forensics.recent_alerts(100).map(|v| v.len()).unwrap_or(0);
        let p_targets: Vec<String> = st
            .persistence
            .lock()
            .unwrap()
            .watch_targets()
            .iter()
            .map(|(p, cat)| format!("{} ({})", p.display(), cat))
            .collect();

        return json!({
            "version": env!("CARGO_PKG_VERSION"),
            "os": ks.os,
            "backend": ks.backend_name,
            "kernel_connected": ks.kernel_connected,
            "kernel_detail": ks.detail,
            "host_isolated": isolated,
            "quarantine_count": q_count,
            "alert_count": a_count,
            "patrol_sweeps": *st.patrol_sweeps.lock().unwrap(),
            "persistence_targets": p_targets,
            "ghost_detection_bundle": evaluate_bundle_discount(None),
        })
        .to_string();
    }

    if path == "/api/bundle" || path.starts_with("/api/bundle?") {
        let code = path
            .strip_prefix("/api/bundle?code=")
            .map(|v| v.split('&').next().unwrap_or(""));
        return json!({
            "ok": true,
            "bundle": evaluate_bundle_discount(code),
        })
        .to_string();
    }

    if path == "/api/alerts" {
        let records = st.forensics.recent_alerts(50).unwrap_or_default();
        let list: Vec<_> = records
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "timestamp": r.timestamp,
                    "severity": r.severity,
                    "rule_id": r.rule_id,
                    "title": r.title,
                    "verdict": r.verdict,
                    "pid": r.pid,
                    "target_path": r.target_path,
                    "remote_addr": r.remote_addr,
                    "action_taken": r.action_taken,
                })
            })
            .collect();
        return json!({ "alerts": list }).to_string();
    }

    if path == "/api/quarantine" {
        let items = st.vault.list().unwrap_or_default();
        return json!({ "items": items }).to_string();
    }

    if let Some(domain) = path.strip_prefix("/api/dga?domain=") {
        let assessment = st.net_intel.analyze_domain_dga(domain);
        return json!({
            "domain": assessment.domain,
            "entropy": assessment.entropy,
            "digit_ratio": assessment.digit_ratio,
            "consonant_ratio": assessment.consonant_ratio,
            "dga_score": assessment.dga_score,
            "is_dga": assessment.is_dga,
        })
        .to_string();
    }

    if let Some(ja3) = path.strip_prefix("/api/ja3?hash=") {
        let alert = st
            .net_intel
            .inspect_tls_fingerprint(0, Some(ja3), None, "gui-inspector");
        return json!({
            "ja3": ja3,
            "malicious": alert.is_some(),
            "match_title": alert.map(|a| a.title),
        })
        .to_string();
    }

    json!({ "ok": true, "service": "ghost-defender-api" }).to_string()
}
