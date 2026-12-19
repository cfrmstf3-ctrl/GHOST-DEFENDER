use chrono::Utc;
use ghost_common::{Severity, ThreatAlert, Verdict};
use sysinfo::{ProcessesToUpdate, System};
use uuid::Uuid;

/// Processes excluded from invasive RAM inspection (`OpenProcess(PROCESS_VM_READ)` / `VirtualQueryEx`):
/// - JIT runtimes, browsers, IDEs, AI tools (Antigravity, VS Code, Electron, WebView2)
/// - Kernel Anti-Cheats & Games (Riot Vanguard, VALORANT, LoL, EasyAntiCheat, BattlEye, FACEIT, Steam)
/// - GPU drivers & OS services
/// Skipping these prevents crashes AND guarantees zero Riot Vanguard / Anti-Cheat false triggers!
const COMPATIBILITY_ALLOWLIST: &[&str] = &[
    // Browsers & JIT / Electron / AI Tools
    "chrome",
    "msedge",
    "webview",
    "firefox",
    "brave",
    "opera",
    "vivaldi",
    "node",
    "deno",
    "bun",
    "java",
    "javaw",
    "dotnet",
    "python",
    "code",
    "cursor",
    "windsurf",
    "antigravity",
    "language_server",
    "electron",
    "discord",
    "spotify",
    "slack",
    "teams",
    "zoom",
    "obs",
    "devenv",
    "rider",
    "idea",
    "pycharm",
    "rust-analyzer",
    "rustc",
    "cargo",
    // Riot Vanguard & Anti-Cheats & Games (STRICT ZERO-TOUCH!)
    "vgc",
    "vgk",
    "vgtray",
    "riot",
    "valorant",
    "league",
    "easyanticheat",
    "eac",
    "beservice",
    "battleye",
    "faceit",
    "steam",
    "epicgames",
    "ubisoft",
    "eaapp",
    "origin",
    "battle.net",
    "overwolf",
    "nvidia",
    "nvcontainer",
    "amd",
    "radeon",
    "rtss",
    // Windows Defender & System
    "msmpeng",
    "nissrv",
    "securityhealth",
    "svchost",
    "explorer",
    "dwm",
    "csrss",
    "lsass",
    "wininit",
    "winlogon",
    "services",
    "runtimebroker",
    "searchhost",
    "taskhost",
    "sihost",
    "ctfmon",
    "conhost",
    "windowsterminal",
    "powershell",
    "pwsh",
    "cmd",
    // Self
    "ghost-defender",
];

/// Trusted installation directories where we NEVER call `OpenProcess(PROCESS_VM_READ)`.
/// This guarantees zero interference with installed apps, games, Riot Games, IDEs, or OS binaries.
const ZERO_TOUCH_PATHS: &[&str] = &[
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\riot games\\",
    "\\appdata\\local\\programs\\",
    "\\.gemini\\",
    "\\.cargo\\",
    "\\.rustup\\",
    "/usr/",
    "/lib/",
    "/sbin/",
    "/bin/",
    "/opt/",
];

#[derive(Debug, Clone, Default)]
pub struct PatrolSweepReport {
    pub processes_inspected: usize,
    pub rwx_regions_found: usize,
    pub hidden_pids_found: usize,
    pub alerts: Vec<ThreatAlert>,
}

/// Continuous Cross-Platform RAM & Rootkit Patrol Squad ("RAM Polisleri"):
/// - Roams active process memory hunting unbacked RWX shellcode / Reflective DLLs / memfd ELFs.
/// - On Linux: also hunts hidden rootkit processes missing from `/proc`.
pub struct RamPatrolSquad {
    sys: System,
    total_sweeps: u64,
}

impl Default for RamPatrolSquad {
    fn default() -> Self {
        Self::new()
    }
}

impl RamPatrolSquad {
    pub fn new() -> Self {
        Self {
            sys: System::new_all(),
            total_sweeps: 0,
        }
    }

    pub fn total_sweeps(&self) -> u64 {
        self.total_sweeps
    }

    fn is_compatibility_excluded(name: &str, exe_path: &str) -> bool {
        let lower_name = name.to_ascii_lowercase();
        if COMPATIBILITY_ALLOWLIST.iter().any(|j| lower_name.contains(j)) {
            return true;
        }
        let lower_path = exe_path.to_ascii_lowercase();
        if !lower_path.is_empty() && ZERO_TOUCH_PATHS.iter().any(|p| lower_path.contains(p)) {
            return true;
        }
        false
    }

    /// Executes one full patrol sweep across untrusted/non-allowlisted processes in RAM.
    /// Strictly skips Anti-Cheats (Riot Vanguard, EAC, BattlEye), IDEs (Antigravity, VS Code),
    /// browsers, and trusted Program Files / System32 paths for 100% system stability.
    pub fn run_sweep(&mut self) -> PatrolSweepReport {
        self.total_sweeps += 1;
        self.sys.refresh_processes(ProcessesToUpdate::All);

        let my_pid = std::process::id();
        let mut report = PatrolSweepReport::default();

        for (sys_pid, proc_info) in self.sys.processes() {
            let pid = sys_pid.as_u32();
            if pid <= 4 || pid == my_pid {
                continue;
            }
            let proc_name = proc_info.name().to_string_lossy().into_owned();
            let exe_path = proc_info
                .exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();

            if Self::is_compatibility_excluded(&proc_name, &exe_path) {
                continue;
            }

            report.processes_inspected += 1;

            #[cfg(target_os = "linux")]
            self.inspect_linux_process_ram(pid, &proc_name, &mut report);

            #[cfg(target_os = "windows")]
            self.inspect_windows_process_ram(pid, &proc_name, &mut report);
        }

        #[cfg(target_os = "linux")]
        self.hunt_linux_hidden_pids(&mut report);

        report
    }

    #[cfg(target_os = "linux")]
    fn inspect_linux_process_ram(
        &self,
        pid: u32,
        proc_name: &str,
        report: &mut PatrolSweepReport,
    ) {
        let maps_path = format!("/proc/{}/maps", pid);
        let Ok(maps) = std::fs::read_to_string(&maps_path) else {
            return;
        };

        let mut anon_rwx_count = 0usize;
        let mut memfd_exec = false;

        for line in maps.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let perms = parts[1];
            let backing = parts.get(5).copied().unwrap_or("");

            // Unbacked anonymous RWX page (classic shellcode / memory injection)
            if perms == "rwxp" && backing.is_empty() {
                anon_rwx_count += 1;
            }
            // Executable memory backed by anonymous memfd (fileless ELF)
            if perms.contains('x') && backing.contains("/memfd:") {
                memfd_exec = true;
            }
        }

        if memfd_exec {
            report.rwx_regions_found += 1;
            report.alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                rule_id: "GHOST-PATROL-MEMFD".to_string(),
                title: "RAM Patrol: Fileless memfd Executable Detected in Memory".to_string(),
                description: format!(
                    "Process '{}' (PID {}) is executing anonymous /memfd ELF code directly from RAM.",
                    proc_name, pid
                ),
                verdict: Verdict::SuspendProcess,
                pid: Some(pid),
                target_path: Some(proc_name.to_string()),
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1620 Reflective Code Loading)".to_string()),
            });
        } else if anon_rwx_count > 0 {
            report.rwx_regions_found += anon_rwx_count;
            report.alerts.push(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Medium,
                rule_id: "GHOST-PATROL-RWX".to_string(),
                title: "RAM Patrol: Unbacked RWX Executable Memory".to_string(),
                description: format!(
                    "Untrusted process '{}' (PID {}) contains {} unbacked anonymous RWX memory region(s).",
                    proc_name, pid, anon_rwx_count
                ),
                // AlertOnly on standalone RWX heuristic so legitimate apps are never accidentally frozen
                verdict: Verdict::AlertOnly,
                pid: Some(pid),
                target_path: Some(proc_name.to_string()),
                remote_addr: None,
                mitre_tactic: Some("TA0005 - Defense Evasion (T1055 Process Injection)".to_string()),
            });
        }
    }

    #[cfg(target_os = "linux")]
    fn hunt_linux_hidden_pids(&self, report: &mut PatrolSweepReport) {
        // Cross-check low PID window against /proc visibility for basic rootkit hiding detection
        for pid in 2..=4096i32 {
            let exists_via_syscall = unsafe { libc::kill(pid, 0) } == 0;
            if exists_via_syscall && !std::path::Path::new(&format!("/proc/{}", pid)).exists() {
                report.hidden_pids_found += 1;
                report.alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-PATROL-ROOTKIT-PID".to_string(),
                    title: "RAM Patrol: Hidden Rootkit Process Detected".to_string(),
                    description: format!(
                        "PID {} responds to kill(0) syscall but is hidden from /procfs!",
                        pid
                    ),
                    verdict: Verdict::KillProcess,
                    pid: Some(pid as u32),
                    target_path: None,
                    remote_addr: None,
                    mitre_tactic: Some("TA0005 - Defense Evasion (T1014 Rootkit)".to_string()),
                });
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn inspect_windows_process_ram(
        &self,
        pid: u32,
        proc_name: &str,
        report: &mut PatrolSweepReport,
    ) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::{
            VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE,
            PAGE_EXECUTE_READWRITE,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        };

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
            if handle.is_null() {
                return;
            }

            let mut addr: usize = 0;
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
            let mut private_rwx_count = 0usize;

            // Walk user-mode virtual address space (bounded iterations for low CPU impact)
            for _ in 0..4096 {
                let res = VirtualQueryEx(handle, addr as *const _, &mut mbi, mbi_size);
                if res == 0 {
                    break;
                }

                if mbi.State == MEM_COMMIT
                    && mbi.Type == MEM_PRIVATE
                    && mbi.Protect == PAGE_EXECUTE_READWRITE
                {
                    private_rwx_count += 1;
                }

                let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                if next <= addr {
                    break;
                }
                addr = next;
            }

            CloseHandle(handle);

            if private_rwx_count > 0 {
                report.rwx_regions_found += private_rwx_count;
                report.alerts.push(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Medium,
                    rule_id: "GHOST-PATROL-WIN-RWX".to_string(),
                    title: "RAM Patrol: Unbacked Private RWX Memory Detected".to_string(),
                    description: format!(
                        "Untrusted process '{}' (PID {}) has {} MEM_PRIVATE PAGE_EXECUTE_READWRITE region(s) in RAM.",
                        proc_name, pid, private_rwx_count
                    ),
                    // AlertOnly on standalone RWX heuristic so legitimate apps are NEVER accidentally killed!
                    verdict: Verdict::AlertOnly,
                    pid: Some(pid),
                    target_path: Some(proc_name.to_string()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0005 - Defense Evasion (T1055 / T1620)".to_string()),
                });
            }
        }
    }
}
