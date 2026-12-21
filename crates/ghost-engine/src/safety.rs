use ghost_common::{ThreatAlert, Verdict};
use std::collections::HashSet;
use std::sync::RwLock;

/// Critical OS, Anti-Cheat, IDE, and AI-assistant processes that MUST NEVER be
/// automatically terminated, suspended, or probed with invasive VM_READ handles.
const NEVER_KILL_PROCESSES: &[&str] = &[
    // Windows Core & Defender
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "sihost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "ctfmon.exe",
    // Riot Vanguard & Anti-Cheat / Game Launchers (NEVER touch!)
    "vgc.exe",
    "vgtray.exe",
    "riotclientservices.exe",
    "riotclientux.exe",
    "valorant.exe",
    "valorant-win64-shipping.exe",
    "league of legends.exe",
    "leagueclient.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "beservice.exe",
    "faceitclient.exe",
    "faceitservice.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    // IDEs, Browsers, AI Tools (Antigravity, VS Code, etc.)
    "antigravity.exe",
    "language_server_windows_x64.exe",
    "language_server",
    "code.exe",
    "cursor.exe",
    "windsurf.exe",
    "devenv.exe",
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "discord.exe",
    // Linux Core
    "systemd",
    "init",
    "sshd",
    "dbus-daemon",
    "journald",
    "systemd-journald",
    // Self & Sibling Ghost Detection Pro AI Engine (Zero-Touch ecosystem whitelist)
    "ghost-defender",
    "ghost-defender.exe",
    "ghost-defender-gui",
    "ghost-defender-gui.exe",
    "ghostdetection.exe",
    "core_engine.exe",
    "updater_service.exe",
    "cloudflared.exe",
];

/// Critical OS binaries/paths that MUST NEVER be automatically quarantined or deleted.
const NEVER_QUARANTINE_PATTERNS: &[&str] = &[
    "ntoskrnl.exe",
    "kernel32.dll",
    "ntdll.dll",
    "hal.dll",
    "csrss.exe",
    "wininit.exe",
    "lsass.exe",
    "explorer.exe",
    "libc.so",
    "ld-linux",
    "/sbin/init",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/boot/",
];

/// Fail-Safe System Protection Guard:
/// 1. Enforces Never-Kill / Never-Quarantine rules so Ghost Defender can never brick the OS.
/// 2. Supports Dry-Run (Audit) mode where rules log without enforcing destructive actions.
/// 3. Maintains a runtime Temporary Allowlist for files restored from Quarantine or user exclusions.
pub struct SafetyGuard {
    dry_run: bool,
    exclusions: RwLock<HashSet<String>>,
}

impl SafetyGuard {
    pub fn new(dry_run: bool, initial_exclusions: Vec<String>) -> Self {
        let set = initial_exclusions
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        Self {
            dry_run,
            exclusions: RwLock::new(set),
        }
    }

    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    /// Adds a restored file or developer project folder to the runtime exclusion list
    /// so it won't be immediately re-quarantined.
    pub fn add_exclusion(&self, path: &str) {
        if let Ok(mut guard) = self.exclusions.write() {
            guard.insert(path.to_ascii_lowercase());
        }
    }

    pub fn is_excluded(&self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        if let Ok(guard) = self.exclusions.read() {
            return guard.iter().any(|ex| lower == *ex || lower.starts_with(ex));
        }
        false
    }

    pub fn is_never_kill_process(pid: Option<u32>, target_path: Option<&str>) -> bool {
        if let Some(p) = pid {
            if p <= 4 || p == std::process::id() {
                return true;
            }
        }
        if let Some(path) = target_path {
            let lower = path.to_ascii_lowercase();
            let file = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
            if NEVER_KILL_PROCESSES.contains(&file)
            {
                return true;
            }
        }
        false
    }

    pub fn is_never_quarantine_path(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        NEVER_QUARANTINE_PATTERNS
            .iter()
            .any(|pat| lower.contains(pat))
    }

    /// Evaluates an alert's proposed verdict through Dry-Run, Exclusions, and Never-Kill/Quarantine.
    /// Returns `(effective_verdict, downgrade_reason)`.
    pub fn evaluate_safe_verdict(&self, alert: &ThreatAlert) -> (Verdict, Option<&'static str>) {
        if self.dry_run {
            return (Verdict::AlertOnly, Some("dry_run_audit_mode"));
        }

        if let Some(ref p) = alert.target_path {
            if self.is_excluded(p) {
                return (Verdict::Allow, Some("user_or_restore_exclusion"));
            }
        }

        match alert.verdict {
            Verdict::KillProcess | Verdict::SuspendProcess => {
                if Self::is_never_kill_process(alert.pid, alert.target_path.as_deref()) {
                    return (Verdict::AlertOnly, Some("never_kill_os_protection"));
                }
            }
            Verdict::Quarantine => {
                if let Some(ref p) = alert.target_path {
                    if Self::is_never_quarantine_path(p) {
                        return (Verdict::AlertOnly, Some("never_quarantine_os_protection"));
                    }
                }
            }
            _ => {}
        }

        (alert.verdict, None)
    }
}
