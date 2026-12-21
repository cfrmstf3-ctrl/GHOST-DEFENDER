use chrono::Utc;
use ghost_common::{Severity, ThreatAlert, Verdict};
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct ProtectedCredRule {
    path_indicator: &'static str,
    category: &'static str,
    allowed_owners: &'static [&'static str],
}

/// InfoStealer & Credential Protection Rules (Windows & Linux)
const CREDENTIAL_RULES: &[ProtectedCredRule] = &[
    ProtectedCredRule {
        path_indicator: "google\\chrome\\user data",
        category: "Chrome Credentials/Cookies",
        allowed_owners: &["chrome.exe", "googleupdate.exe"],
    },
    ProtectedCredRule {
        path_indicator: ".config/google-chrome",
        category: "Chrome Credentials/Cookies (Linux)",
        allowed_owners: &["chrome", "google-chrome"],
    },
    ProtectedCredRule {
        path_indicator: "microsoft\\edge\\user data",
        category: "Edge Credentials/Cookies",
        allowed_owners: &["msedge.exe"],
    },
    ProtectedCredRule {
        path_indicator: "bravesoftware\\brave-browser\\user data",
        category: "Brave Credentials/Cookies",
        allowed_owners: &["brave.exe"],
    },
    ProtectedCredRule {
        path_indicator: "logins.json",
        category: "Firefox Password Store",
        allowed_owners: &["firefox.exe", "firefox"],
    },
    ProtectedCredRule {
        path_indicator: "key4.db",
        category: "Firefox Master Key DB",
        allowed_owners: &["firefox.exe", "firefox"],
    },
    ProtectedCredRule {
        path_indicator: "\\.ssh\\",
        category: "SSH Private Keys (Windows)",
        allowed_owners: &["ssh.exe", "ssh-agent.exe", "git.exe", "scp.exe", "sftp.exe"],
    },
    ProtectedCredRule {
        path_indicator: "/.ssh/",
        category: "SSH Private Keys (Linux)",
        allowed_owners: &["ssh", "ssh-agent", "sshd", "git", "scp", "sftp"],
    },
    ProtectedCredRule {
        path_indicator: ".aws/credentials",
        category: "AWS Cloud Credentials",
        allowed_owners: &["aws", "aws.exe", "terraform", "kubectl"],
    },
    ProtectedCredRule {
        path_indicator: ".aws\\credentials",
        category: "AWS Cloud Credentials",
        allowed_owners: &["aws.exe", "terraform.exe", "kubectl.exe"],
    },
    ProtectedCredRule {
        path_indicator: ".gnupg",
        category: "GPG Private Keyring",
        allowed_owners: &["gpg", "gpg.exe", "gpg-agent", "gpg-agent.exe"],
    },
    ProtectedCredRule {
        path_indicator: "wallet.dat",
        category: "Crypto Wallet Vault",
        allowed_owners: &["bitcoin-qt", "bitcoin-qt.exe", "bitcoind", "electrum", "exodus"],
    },
];

/// Credential, Browser, SSH/AWS/GPG, and Clipboard Clipper Shield.
pub struct CredentialShield;

impl CredentialShield {
    /// Password and cookie stores that exist for the current user.
    pub fn protected_files() -> Vec<PathBuf> {
        let mut out = Vec::new();
        let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
        let children = |p: PathBuf| std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path());
        if let Some(local) = env("LOCALAPPDATA") {
            for browser in [r"Google\Chrome", r"Microsoft\Edge", r"BraveSoftware\Brave-Browser"] {
                for profile in children(local.join(browser).join("User Data")) {
                    out.push(profile.join("Login Data"));
                    out.push(profile.join("Network").join("Cookies"));
                }
            }
        }
        if let Some(roaming) = env("APPDATA") {
            for profile in children(roaming.join(r"Mozilla\Firefox\Profiles")) {
                out.push(profile.join("logins.json"));
                out.push(profile.join("key4.db"));
            }
        }
        if let Some(home) = env("USERPROFILE").or_else(|| env("HOME")) {
            out.extend(children(home.join(".ssh")).filter(|p| {
                p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("id_")) && p.extension().is_none()
            }));
        }
        out.retain(|p| p.is_file());
        out
    }

    /// Reports programs that hold a password store open but do not own it. This sees files that
    /// are open at the moment of the check; a very short read can go unnoticed.
    pub fn sweep(files: &[PathBuf]) -> Vec<ThreatAlert> {
        let all: Vec<&Path> = files.iter().map(|p| p.as_path()).collect();
        if crate::os_security::processes_using(&all).is_empty() {
            return Vec::new();
        }
        let mut sys = sysinfo::System::new();
        let mut alerts = Vec::new();
        for file in files {
            for user in crate::os_security::processes_using(&[file.as_path()]) {
                if user.pid == std::process::id() {
                    continue;
                }
                let pid = sysinfo::Pid::from_u32(user.pid);
                if sys.process(pid).is_none() {
                    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
                }
                let Some(exe) = sys.process(pid).and_then(|p| p.exe()).map(|e| e.to_path_buf()) else {
                    continue;
                };
                let exe_text = exe.to_string_lossy().into_owned();
                // Windows itself indexes and backs up these folders, but script hosts have no
                // reason to read them.
                let exe_lower = exe_text.to_ascii_lowercase();
                let in_windows = exe_lower.starts_with(r"c:\windows\");
                let script_host = ["powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe", "rundll32.exe"]
                    .iter()
                    .any(|h| exe_lower.ends_with(h));
                if in_windows && !script_host {
                    continue;
                }
                if let Some(mut a) = Self::inspect_credential_access(user.pid, &exe_text, &file.to_string_lossy()) {
                    if in_windows || crate::os_security::has_trusted_signature(&exe) {
                        a.severity = Severity::Medium;
                        a.verdict = Verdict::AlertOnly;
                    }
                    a.target_path = Some(exe_text);
                    alerts.push(a);
                }
            }
        }
        alerts
    }

    /// Checks if `process_name` (PID `pid`) is authorized to access `file_path`.
    /// Returns a `Critical` InfoStealer alert if an unauthorized process touches browser/SSH/wallet data.
    pub fn inspect_credential_access(
        pid: u32,
        process_name: &str,
        file_path: &str,
    ) -> Option<ThreatAlert> {
        let path_l = file_path.to_ascii_lowercase();
        let proc_l = process_name.to_ascii_lowercase();

        // Ignore Ghost Defender itself
        // By file name: a folder of that name must not exempt the programs inside it.
        let proc_file = proc_l.rsplit(['\\', '/']).next().unwrap_or(&proc_l);
        if proc_file.starts_with("ghost-defender") {
            return None;
        }

        // Only inspect sensitive sub-files for browser user data directories
        let is_browser_secret = path_l.contains("login data")
            || path_l.contains("cookies")
            || path_l.contains("web data")
            || path_l.contains("local state");

        for rule in CREDENTIAL_RULES {
            if !path_l.contains(rule.path_indicator) {
                continue;
            }
            if rule.category.contains("Chrome")
                || rule.category.contains("Edge")
                || rule.category.contains("Brave")
            {
                if !is_browser_secret {
                    continue;
                }
            }

            let authorized = rule
                .allowed_owners
                .iter()
                .any(|owner| proc_file == *owner);

            if !authorized {
                return Some(ThreatAlert {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    severity: Severity::Critical,
                    rule_id: "GHOST-INFOSTEALER-CRED".to_string(),
                    title: format!("Unknown Program Opened {}", rule.category),
                    description: format!(
                        "Untrusted process '{}' (PID {}) attempted to read protected credential store '{}'.",
                        process_name, pid, file_path
                    ),
                    verdict: Verdict::KillProcess,
                    pid: if pid > 0 { Some(pid) } else { None },
                    target_path: Some(file_path.to_string()),
                    remote_addr: None,
                    mitre_tactic: Some("TA0006 - Credential Access (T1555 / T1552)".to_string()),
                });
            }
        }

        None
    }

    /// Detects Crypto Clipboard Clipper hijacking: when clipboard text is rapidly replaced
    /// from one crypto wallet address (BTC/ETH/TRX) to a different wallet address by a background process.
    pub fn inspect_clipboard_swap(
        pid: u32,
        process_name: &str,
        previous_text: &str,
        current_text: &str,
    ) -> Option<ThreatAlert> {
        let prev = previous_text.trim();
        let curr = current_text.trim();
        if prev == curr {
            return None;
        }
        if Self::looks_like_crypto_address(prev) && Self::looks_like_crypto_address(curr) {
            return Some(ThreatAlert {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                rule_id: "GHOST-CLIPPER-CRYPTO".to_string(),
                title: "Crypto Clipboard Clipper Malware Detected".to_string(),
                description: format!(
                    "Process '{}' (PID {}) silently swapped a copied crypto wallet address in clipboard!",
                    process_name, pid
                ),
                verdict: Verdict::KillProcess,
                pid: if pid > 0 { Some(pid) } else { None },
                target_path: Some(process_name.to_string()),
                remote_addr: None,
                mitre_tactic: Some("TA0009 - Collection (T1115 Clipboard Data)".to_string()),
            });
        }
        None
    }

    fn looks_like_crypto_address(s: &str) -> bool {
        // Ethereum (0x + 40 hex)
        if s.len() == 42 && s.starts_with("0x") && s[2..].chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
        // Bitcoin Bech32 (bc1...) or Base58 (1.../3...)
        if (s.starts_with("bc1") && s.len() >= 42 && s.len() <= 62)
            || ((s.starts_with('1') || s.starts_with('3'))
                && s.len() >= 26
                && s.len() <= 35
                && s.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            return true;
        }
        // Tron (T + 33 Base58)
        if s.len() == 34 && s.starts_with('T') && s.chars().all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
        false
    }
}
