use crate::{KernelStatus, PlatformBackend};
use anyhow::{anyhow, Result};
use std::fs::OpenOptions;
use std::process::Command;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

const DRIVER_DEVICE_PATH: &str = r"\\.\GhostDefender";

pub struct WindowsBackend;

impl WindowsBackend {
    pub fn new() -> Self {
        Self
    }

    fn probe_kernel_driver() -> bool {
        OpenOptions::new().read(true).open(DRIVER_DEVICE_PATH).is_ok()
    }
}

/// Calls an ntdll function of the form `NTSTATUS f(HANDLE process)`.
fn call_ntdll_on_process(function: &[u8], pid: u32) -> Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    type ProcessFn = unsafe extern "system" fn(isize) -> i32;
    assert_eq!(function.last(), Some(&0), "name must be NUL-terminated");
    let label = String::from_utf8_lossy(&function[..function.len() - 1]).into_owned();
    unsafe {
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if ntdll.is_null() {
            return Err(anyhow!("ntdll.dll is not loaded"));
        }
        let Some(address) = GetProcAddress(ntdll, function.as_ptr()) else {
            return Err(anyhow!("{} not found", label));
        };
        let call: ProcessFn = std::mem::transmute(address);
        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if handle.is_null() {
            return Err(anyhow!("cannot open PID {} for {}", pid, label));
        }
        let status = call(handle as isize);
        CloseHandle(handle);
        if status != 0 {
            return Err(anyhow!("{} returned 0x{:08X} for PID {}", label, status, pid));
        }
    }
    Ok(())
}

impl PlatformBackend for WindowsBackend {
    fn kernel_status(&self) -> KernelStatus {
        let connected = Self::probe_kernel_driver();
        KernelStatus {
            os: "Windows",
            backend_name: "User mode (AMSI, Authenticode, Restart Manager, Event Log)",
            kernel_connected: connected,
            detail: if connected {
                format!("Connected to kernel device {}", DRIVER_DEVICE_PATH)
            } else {
                format!(
                    "Kernel driver {} is not installed. Protection runs in user mode.",
                    DRIVER_DEVICE_PATH
                )
            },
        }
    }

    fn kill_process(&self, pid: u32) -> Result<()> {
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return Err(anyhow!(
                    "OpenProcess(PROCESS_TERMINATE) failed for PID {}",
                    pid
                ));
            }
            let ok = TerminateProcess(handle, 1);
            CloseHandle(handle);
            if ok == 0 {
                return Err(anyhow!("TerminateProcess failed for PID {}", pid));
            }
        }
        Ok(())
    }

    fn suspend_process(&self, pid: u32) -> Result<()> {
        call_ntdll_on_process(b"NtSuspendProcess\0", pid)
    }

    fn resume_process(&self, pid: u32) -> Result<()> {
        call_ntdll_on_process(b"NtResumeProcess\0", pid)
    }

    fn block_remote_ip(&self, ip: &str) -> Result<()> {
        let rule_name = format!("GhostDefender_Block_{}", ip);
        let status = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=out",
                "action=block",
                &format!("remoteip={}", ip),
            ])
            .status()?;
        if !status.success() {
            return Err(anyhow!("netsh firewall block failed for IP {} (administrator rights are required)", ip));
        }
        Ok(())
    }

    fn set_host_isolation(&self, isolated: bool) -> Result<()> {
        let policy = if isolated {
            "blockinbound,blockoutbound"
        } else {
            "blockinbound,allowoutbound"
        };
        let status = Command::new("netsh")
            .args(["advfirewall", "set", "allprofiles", "firewallpolicy", policy])
            .status()?;
        if !status.success() {
            return Err(anyhow!("failed to set Windows host network isolation={}", isolated));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_process_can_be_paused_and_resumed() {
        // ping runs for about two seconds.
        let mut child = Command::new("ping")
            .args(["-n", "3", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let b = WindowsBackend::new();
        b.suspend_process(child.id()).unwrap();
        std::thread::sleep(Duration::from_secs(4));
        let paused = child.try_wait().unwrap().is_none();
        b.resume_process(child.id()).unwrap();
        std::thread::sleep(Duration::from_secs(4));
        let finished = child.try_wait().unwrap().is_some();
        let _ = child.kill();
        assert!(paused && finished);
    }
}