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

impl PlatformBackend for WindowsBackend {
    fn kernel_status(&self) -> KernelStatus {
        let connected = Self::probe_kernel_driver();
        KernelStatus {
            os: "Windows",
            backend_name: "GhostDefender.sys (Minifilter + ObCallbacks + WFP)",
            kernel_connected: connected,
            detail: if connected {
                format!("Connected to kernel device {}", DRIVER_DEVICE_PATH)
            } else {
                format!(
                    "Kernel driver {} not loaded — running in User-Mode EDR fallback",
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
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

        type NtSuspendProcessFn = unsafe extern "system" fn(isize) -> i32;

        unsafe {
            let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            if ntdll.is_null() {
                return Err(anyhow!("could not resolve ntdll.dll for NtSuspendProcess"));
            }
            let proc_addr = GetProcAddress(ntdll, b"NtSuspendProcess\0".as_ptr());
            let Some(func_ptr) = proc_addr else {
                return Err(anyhow!("NtSuspendProcess export not found"));
            };
            let nt_suspend: NtSuspendProcessFn = std::mem::transmute(func_ptr);

            let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if handle.is_null() {
                return Err(anyhow!(
                    "OpenProcess(PROCESS_SUSPEND_RESUME) failed for PID {}",
                    pid
                ));
            }
            let status = nt_suspend(handle as isize);
            CloseHandle(handle);
            if status != 0 {
                return Err(anyhow!(
                    "NtSuspendProcess returned NTSTATUS 0x{:08X} for PID {}",
                    status,
                    pid
                ));
            }
        }
        Ok(())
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
            return Err(anyhow!("netsh firewall block failed for IP {}", ip));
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
