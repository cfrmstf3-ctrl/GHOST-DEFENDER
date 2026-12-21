use crate::{KernelStatus, PlatformBackend};
use anyhow::{anyhow, Result};
use std::path::Path;
use std::process::Command;

const EBPF_PIN_PATH: &str = "/sys/fs/bpf/ghost_defender";

pub struct LinuxBackend;

impl LinuxBackend {
    pub fn new() -> Self {
        Self
    }

    fn probe_ebpf_shield() -> bool {
        Path::new(EBPF_PIN_PATH).exists()
    }

    fn ensure_nft_table() -> bool {
        let ok1 = Command::new("nft")
            .args(["add", "table", "inet", "ghost_defender"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let ok2 = Command::new("nft")
            .args([
                "add",
                "chain",
                "inet",
                "ghost_defender",
                "output",
                "{ type filter hook output priority 0; policy accept; }",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        ok1 && ok2
    }
}

impl PlatformBackend for LinuxBackend {
    fn kernel_status(&self) -> KernelStatus {
        let connected = Self::probe_ebpf_shield();
        KernelStatus {
            os: "Linux",
            backend_name: "eBPF LSM (execve/ptrace/memfd/connect4) + fanotify + nftables",
            kernel_connected: connected,
            detail: if connected {
                format!("Connected to eBPF kernel shield at {}", EBPF_PIN_PATH)
            } else {
                format!(
                    "eBPF LSM program not pinned at {} — running User-Mode EDR + fanotify/nftables",
                    EBPF_PIN_PATH
                )
            },
        }
    }

    fn kill_process(&self, pid: u32) -> Result<()> {
        let ret = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if ret != 0 {
            return Err(anyhow!(
                "SIGKILL failed for PID {} (errno {})",
                pid,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn resume_process(&self, pid: u32) -> Result<()> {
        if unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) } != 0 {
            return Err(anyhow!("SIGCONT failed for PID {} ({})", pid, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn suspend_process(&self, pid: u32) -> Result<()> {
        let ret = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
        if ret != 0 {
            return Err(anyhow!(
                "SIGSTOP failed for PID {} (errno {})",
                pid,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn block_remote_ip(&self, ip: &str) -> Result<()> {
        // Prefer modern nftables; fall back to iptables if nft is unavailable.
        if Self::ensure_nft_table() {
            let status = Command::new("nft")
                .args([
                    "add",
                    "rule",
                    "inet",
                    "ghost_defender",
                    "output",
                    "ip",
                    "daddr",
                    ip,
                    "drop",
                ])
                .status()?;
            if status.success() {
                return Ok(());
            }
        }

        let status = Command::new("iptables")
            .args(["-A", "OUTPUT", "-d", ip, "-j", "DROP"])
            .status()?;
        if !status.success() {
            return Err(anyhow!("nftables/iptables block failed for IP {}", ip));
        }
        Ok(())
    }

    fn set_host_isolation(&self, isolated: bool) -> Result<()> {
        if Self::ensure_nft_table() {
            let policy = if isolated {
                "{ type filter hook output priority 0; policy drop; }"
            } else {
                "{ type filter hook output priority 0; policy accept; }"
            };
            let status = Command::new("nft")
                .args(["add", "chain", "inet", "ghost_defender", "output", policy])
                .status()?;
            if status.success() {
                return Ok(());
            }
        }

        let policy = if isolated { "DROP" } else { "ACCEPT" };
        let status = Command::new("iptables")
            .args(["-P", "OUTPUT", policy])
            .status()?;
        if !status.success() {
            return Err(anyhow!(
                "failed to set Linux host network isolation={}",
                isolated
            ));
        }
        Ok(())
    }
}
