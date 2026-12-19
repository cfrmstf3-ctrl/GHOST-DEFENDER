use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{info, warn};

/// Authenticated IPC endpoint path for Service <-> CLI/UI communication.
pub fn default_ipc_endpoint() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        r"\\.\pipe\GhostDefenderIPC"
    }
    #[cfg(target_os = "linux")]
    {
        "/run/ghost-defender.sock"
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        "/tmp/ghost-defender.sock"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    IsolateHost { enable: bool },
    BlockIp { ip: String },
    TriggerRollback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    pub peer_authenticated: bool,
}

pub type IpcHandler = Arc<dyn Fn(IpcRequest) -> IpcResponse + Send + Sync>;

/// Starts the platform-native async IPC server:
/// - Windows: `tokio::net::windows::named_pipe::ServerOptions` (`\\.\pipe\GhostDefenderIPC`)
/// - Linux: `tokio::net::UnixListener` (`/run/ghost-defender.sock`, mode 0600)
pub fn spawn_ipc_server(handler: IpcHandler) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(e) = run_ipc_server(handler).await {
            warn!("IPC server stopped: {}", e);
        }
    })
}

#[cfg(target_os = "windows")]
async fn run_ipc_server(handler: IpcHandler) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let pipe_name = default_ipc_endpoint();
    info!("Starting Windows Named Pipe IPC server at {}", pipe_name);

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(pipe_name)?;

    loop {
        server.connect().await?;
        let connected_pipe = server;
        server = ServerOptions::new().create(pipe_name)?;

        let h = handler.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = tokio::io::split(connected_pipe);
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let resp = match serde_json::from_str::<IpcRequest>(&line) {
                    Ok(req) => h(req),
                    Err(e) => IpcResponse {
                        ok: false,
                        message: format!("invalid IPC request: {}", e),
                        peer_authenticated: true,
                    },
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = writer.write_all(out.as_bytes()).await;
                }
            }
        });
    }
}

#[cfg(target_os = "linux")]
async fn run_ipc_server(handler: IpcHandler) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let sock_path = default_ipc_endpoint();
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;

    // Restrict socket to root/service owner only (0600)
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600));
    info!("Starting Linux Unix Domain Socket IPC server at {}", sock_path);

    loop {
        let (stream, _) = listener.accept().await?;
        let peer_ok = stream
            .peer_cred()
            .map(|cred| cred.uid() == 0 || cred.uid() == unsafe { libc::geteuid() })
            .unwrap_or(false);

        let h = handler.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let resp = if !peer_ok {
                    IpcResponse {
                        ok: false,
                        message: "unauthorized IPC peer UID".to_string(),
                        peer_authenticated: false,
                    }
                } else {
                    match serde_json::from_str::<IpcRequest>(&line) {
                        Ok(req) => h(req),
                        Err(e) => IpcResponse {
                            ok: false,
                            message: format!("invalid IPC request: {}", e),
                            peer_authenticated: true,
                        },
                    }
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = writer.write_all(out.as_bytes()).await;
                }
            }
        });
    }
}
