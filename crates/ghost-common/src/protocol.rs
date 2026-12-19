//! Binary-compatible C ABI structures shared between:
//! - Windows Kernel Minifilter Driver (`kernel/windows-driver/SharedProtocol.h`)
//! - Linux eBPF/LSM Kernel Shield (`kernel/linux-ebpf/ghost_shared.h`)
//! - Rust User-Mode Engine (`ghost-platform` & `ghost-daemon`)

pub const GHOST_PROTOCOL_VERSION: u32 = 1;
pub const GHOST_MAX_PATH: usize = 260;

/// Event kinds matching `GHOST_EVENT_TYPE` in C headers.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelEventType {
    ProcessCreate = 1,
    ProcessExit = 2,
    FileWrite = 3,
    FileRename = 4,
    FileDelete = 5,
    FileOpenSensitive = 6,
    NetworkConnect = 7,
    RegistryPersistence = 8,
    SelfProtectTamper = 9,
}

/// Verdict codes returned synchronously to kernel hooks.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelVerdict {
    Allow = 0,
    Block = 1,
    KillProcess = 2,
}

/// Fixed-size event packet transmitted from Ring 0 (Windows WDK / Linux eBPF) to Ring 3.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KernelEventPacket {
    pub version: u32,
    pub event_type: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub remote_ipv4: u32,
    pub remote_port: u16,
    pub flags: u16,
    pub timestamp_ns: u64,
    pub path: [u8; GHOST_MAX_PATH],
}

impl KernelEventPacket {
    /// Extract a UTF-8 lossy string from the null-terminated `path` buffer.
    pub fn path_str(&self) -> String {
        let len = self
            .path
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.path.len());
        String::from_utf8_lossy(&self.path[..len]).into_owned()
    }
}

/// Synchronous reply sent back to the kernel driver for blocking decisions.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KernelVerdictReply {
    pub version: u32,
    pub pid: u32,
    pub verdict: u32,
    pub reserved: u32,
}
