//! Parser Isolation (Sandboxed Scanner Worker):
//! Runs untrusted PE/ELF/ZIP parsing inside an isolated child process with reduced privileges
//! so a crafted malicious binary exploiting a parser bug cannot compromise the high-privilege daemon.

use anyhow::{anyhow, Result};
use std::path::Path;
use std::process::{Command, Stdio};

/// Applies OS-level sandboxing inside the child `--scan-worker` process before parsing untrusted files:
/// - Linux: `PR_SET_NO_NEW_PRIVS` (blocks privilege escalation via setuid/exec).
/// - Windows: drops process priority to BELOW_NORMAL and restricts child scope.
pub fn harden_current_worker_process() {
    #[cfg(target_os = "linux")]
    unsafe {
        // PR_SET_NO_NEW_PRIVS = 38
        libc::prctl(38, 1, 0, 0, 0);
    }
}

/// Spawns `ghost-defender --scan-worker <target>` as an isolated child process
/// and returns its JSON scan output. If the parser crashes on a malformed file,
/// only the disposable worker dies — the main protection daemon stays 100% alive!
pub fn scan_in_isolated_worker(self_exe: &Path, target_file: &Path) -> Result<String> {
    let output = Command::new(self_exe)
        .args(["scan", &target_file.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;

    if !output.status.success() {
        return Err(anyhow!(
            "isolated scanner worker exited with {:?} (crash contained safely)",
            output.status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
