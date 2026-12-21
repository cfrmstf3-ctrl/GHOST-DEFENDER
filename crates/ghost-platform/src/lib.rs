pub mod ipc;
pub mod monitor;

#[cfg(target_os = "windows")]
pub mod amsi_etw;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod fanotify;
#[cfg(target_os = "linux")]
pub mod linux;

use anyhow::Result;

#[derive(Debug, Clone)]
pub struct KernelStatus {
    pub os: &'static str,
    pub backend_name: &'static str,
    pub kernel_connected: bool,
    pub detail: String,
}

/// Cross-platform OS control, kernel bridge, and network isolation interface.
pub trait PlatformBackend: Send + Sync {
    fn kernel_status(&self) -> KernelStatus;
    fn kill_process(&self, pid: u32) -> Result<()>;
    fn suspend_process(&self, pid: u32) -> Result<()>;
    /// Continues a process stopped by `suspend_process`.
    fn resume_process(&self, pid: u32) -> Result<()>;
    /// Blocks an active C2 IP address at firewall/WFP/eBPF layer.
    fn block_remote_ip(&self, ip: &str) -> Result<()>;
    /// Enables or disables full host network isolation (emergency containment).
    fn set_host_isolation(&self, isolated: bool) -> Result<()>;
}

/// Returns the active OS-specific backend for Windows or Linux.
pub fn create_backend() -> Box<dyn PlatformBackend> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsBackend::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxBackend::new())
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        compile_error!("Ghost Defender supports Windows and Linux targets.");
    }
}
