use anyhow::Result;
use ghost_common::{
    EventPayload, EventSource, FileEvent, FileOperation, ProcessEvent, SecurityEvent,
};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;
use sysinfo::{ProcessesToUpdate, System};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Spawns a cross-platform real-time process monitor that emits `ProcessEvent`
/// whenever a new process appears on Windows or Linux.
pub fn spawn_process_monitor(
    poll_interval_ms: u64,
    tx: mpsc::Sender<SecurityEvent>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sys = System::new_all();
        let mut known_pids: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
        let mut interval = tokio::time::interval(Duration::from_millis(poll_interval_ms.max(200)));

        loop {
            interval.tick().await;
            sys.refresh_processes(ProcessesToUpdate::All);

            let current_pids: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
            for &pid_u32 in current_pids.difference(&known_pids) {
                let sys_pid = sysinfo::Pid::from_u32(pid_u32);
                if let Some(proc_info) = sys.process(sys_pid) {
                    let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
                    let parent_image = proc_info
                        .parent()
                        .and_then(|parent_pid| sys.process(parent_pid))
                        .map(|p| p.name().to_string_lossy().into_owned());

                    let image_path = proc_info
                        .exe()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|| proc_info.name().to_string_lossy().into_owned());

                    let command_line = proc_info
                        .cmd()
                        .iter()
                        .map(|s| s.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join(" ");

                    let ev = SecurityEvent::new(
                        EventSource::UserModeMonitor,
                        EventPayload::Process(ProcessEvent {
                            pid: pid_u32,
                            ppid,
                            uid: None,
                            image_path,
                            command_line,
                            parent_image,
                            sha256: None,
                        }),
                    );

                    if tx.send(ev).await.is_err() {
                        return;
                    }
                }
            }
            known_pids = current_pids;
        }
    })
}

/// Starts a cross-platform filesystem monitor (ReadDirectoryChangesW on Windows, inotify on Linux)
/// feeding file creation/modification/rename/delete events to the engine.
pub fn start_filesystem_monitor(
    directories: &[PathBuf],
    tx: mpsc::Sender<SecurityEvent>,
) -> Result<RecommendedWatcher> {
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        match res {
            Ok(event) => {
                let op = match event.kind {
                    EventKind::Create(_) => FileOperation::Create,
                    EventKind::Modify(notify::event::ModifyKind::Name(_)) => FileOperation::Rename,
                    EventKind::Modify(_) => FileOperation::Write,
                    EventKind::Remove(_) => FileOperation::Delete,
                    _ => return,
                };

                for path in event.paths {
                    let fev = FileEvent {
                        pid: 0, // Populated with exact PID when Ring-0 driver / eBPF is attached
                        process_name: "fs-watcher".to_string(),
                        path: path.to_string_lossy().into_owned(),
                        new_path: None,
                        operation: op,
                        entropy: None,
                        size_bytes: std::fs::metadata(&path).ok().map(|m| m.len()),
                    };
                    let _ = tx.blocking_send(SecurityEvent::new(
                        EventSource::UserModeMonitor,
                        EventPayload::File(fev),
                    ));
                }
            }
            Err(err) => {
                warn!("Filesystem watcher error: {}", err);
            }
        }
    })?;

    for dir in directories {
        if dir.exists() && dir.is_dir() {
            debug!("Watching directory: {}", dir.display());
            let _ = watcher.watch(dir, RecursiveMode::Recursive);
        }
    }

    Ok(watcher)
}
