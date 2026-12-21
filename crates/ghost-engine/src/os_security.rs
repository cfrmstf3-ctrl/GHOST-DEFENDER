//! User-mode bridges to security facilities the operating system already provides:
//! - AMSI: asks the installed antivirus (normally Microsoft Defender) for a verdict on a buffer.
//! - Authenticode: checks whether a file carries a valid, trusted signature.
//! - Restart Manager: lists the processes that currently have a file open.
//! - Event Log: reads PowerShell script blocks (event 4104).
//!
//! None of these need a kernel driver or administrator rights. On other platforms every
//! function returns "unknown" so callers fall back to their own heuristics.

use std::path::Path;

/// Buffers above this size are not sent to the antivirus.
pub const MAX_AV_SCAN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvVerdict {
    Clean,
    Malware,
    /// No AMSI provider is available, or the scan failed.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUser {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct ScriptBlock {
    pub record_id: u64,
    pub pid: u32,
    pub text: String,
}

#[cfg(target_os = "windows")]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn wide_path(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Asks the installed antivirus for a verdict on `data`.
#[cfg(target_os = "windows")]
pub fn antivirus_scan(content_name: &str, data: &[u8]) -> AvVerdict {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Antimalware::{AmsiInitialize, AmsiScanBuffer};

    // The context is created once and kept for the process lifetime. AMSI contexts may be
    // shared between threads.
    static CONTEXT: OnceLock<Option<usize>> = OnceLock::new();
    let ctx = CONTEXT.get_or_init(|| unsafe {
        let app = wide("GhostDefender");
        let mut ctx = std::mem::zeroed();
        if AmsiInitialize(app.as_ptr(), &mut ctx) == 0 {
            Some(ctx as usize)
        } else {
            None
        }
    });
    let Some(ctx) = *ctx else {
        return AvVerdict::Unavailable;
    };
    if data.is_empty() {
        return AvVerdict::Clean;
    }
    if data.len() > MAX_AV_SCAN_BYTES {
        return AvVerdict::Unavailable;
    }
    let name = wide(content_name);
    let mut result = 0;
    let hr = unsafe {
        AmsiScanBuffer(
            ctx as _,
            data.as_ptr() as *const _,
            data.len() as u32,
            name.as_ptr(),
            std::mem::zeroed(),
            &mut result,
        )
    };
    if hr != 0 {
        AvVerdict::Unavailable
    } else if result >= 32768 {
        // AMSI_RESULT_DETECTED
        AvVerdict::Malware
    } else {
        AvVerdict::Clean
    }
}

/// Scans a file with Microsoft Defender's command line scanner, report only. Works while
/// real-time protection is off (AMSI does not), but takes a moment per file.
#[cfg(target_os = "windows")]
pub fn defender_scan_file(path: &Path) -> AvVerdict {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let tool = Path::new(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
    let Ok(full) = std::path::absolute(path) else {
        return AvVerdict::Unavailable;
    };
    let Ok(out) = std::process::Command::new(tool)
        .args(["-Scan", "-ScanType", "3", "-DisableRemediation", "-File"])
        .arg(full)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return AvVerdict::Unavailable;
    };
    // Exit code 2 means either "threat found" or "scan failed", so the text decides.
    let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    match out.status.code() {
        Some(0) => AvVerdict::Clean,
        Some(2) if text.contains("threat information") || text.contains("list of detected threats") => AvVerdict::Malware,
        _ => AvVerdict::Unavailable,
    }
}

/// True when `path` has an embedded Authenticode signature that chains to a trusted root.
/// Never shows UI and never goes to the network.
#[cfg(target_os = "windows")]
pub fn has_trusted_signature(path: &Path) -> bool {
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    let file = wide_path(path);
    unsafe {
        let mut info: WINTRUST_FILE_INFO = std::mem::zeroed();
        info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        info.pcwszFilePath = file.as_ptr();

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let no_window = -1isize as _;
        let status = WinVerifyTrust(no_window, &mut action, &mut data as *mut _ as *mut _);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(no_window, &mut action, &mut data as *mut _ as *mut _);
        status == 0
    }
}

/// Lists the processes that currently have any of `paths` open.
#[cfg(target_os = "windows")]
pub fn processes_using(paths: &[&Path]) -> Vec<FileUser> {
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, RM_PROCESS_INFO,
    };
    if paths.is_empty() {
        return Vec::new();
    }
    let wides: Vec<Vec<u16>> = paths.iter().map(|p| wide_path(p)).collect();
    let ptrs: Vec<*const u16> = wides.iter().map(|w| w.as_ptr()).collect();
    let mut out = Vec::new();
    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; 64];
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != 0 {
            return out;
        }
        if RmRegisterResources(
            session,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        ) == 0
        {
            let mut needed = 0u32;
            let mut count = 64u32;
            let mut infos: Vec<RM_PROCESS_INFO> = vec![std::mem::zeroed(); count as usize];
            let mut reasons = 0u32;
            if RmGetList(session, &mut needed, &mut count, infos.as_mut_ptr(), &mut reasons as *mut _ as *mut _) == 0 {
                for i in infos.iter().take(count as usize) {
                    let end = i.strAppName.iter().position(|&c| c == 0).unwrap_or(i.strAppName.len());
                    out.push(FileUser {
                        pid: i.Process.dwProcessId,
                        name: String::from_utf16_lossy(&i.strAppName[..end]),
                    });
                }
            }
        }
        RmEndSession(session);
    }
    out
}

/// Reads PowerShell script blocks newer than `after_record`. With `after_record == None`
/// only the newest record is returned, so callers can use it as a starting point.
#[cfg(target_os = "windows")]
pub fn powershell_script_blocks(after_record: Option<u64>) -> Vec<ScriptBlock> {
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
        EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
    };
    let channel = wide("Microsoft-Windows-PowerShell/Operational");
    let (query, direction, limit) = match after_record {
        Some(id) => (
            format!("*[System[(EventID=4104) and (EventRecordID > {})]]", id),
            EvtQueryForwardDirection,
            200usize,
        ),
        None => ("*[System[(EventID=4104)]]".to_string(), EvtQueryReverseDirection, 1usize),
    };
    let query = wide(&query);
    let mut out = Vec::new();
    unsafe {
        let results = EvtQuery(
            std::mem::zeroed(),
            channel.as_ptr(),
            query.as_ptr(),
            (EvtQueryChannelPath | direction) as u32,
        );
        if results as usize == 0 {
            return out;
        }
        while out.len() < limit {
            let mut event = std::mem::zeroed();
            let mut returned = 0u32;
            if EvtNext(results, 1, &mut event, 500, 0, &mut returned) == 0 || returned == 0 {
                break;
            }
            let (mut used, mut props) = (0u32, 0u32);
            EvtRender(std::mem::zeroed(), event, EvtRenderEventXml as u32, 0, std::ptr::null_mut(), &mut used, &mut props);
            let mut buf = vec![0u16; used as usize / 2 + 1];
            let ok = EvtRender(
                std::mem::zeroed(),
                event,
                EvtRenderEventXml as u32,
                (buf.len() * 2) as u32,
                buf.as_mut_ptr() as *mut _,
                &mut used,
                &mut props,
            );
            EvtClose(event);
            if ok != 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                if let Some(b) = parse_script_block(&String::from_utf16_lossy(&buf[..end])) {
                    out.push(b);
                }
            }
        }
        EvtClose(results);
    }
    out
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_script_block(xml: &str) -> Option<ScriptBlock> {
    let between = |start: &str, end: &str| -> Option<&str> {
        let from = xml.find(start)? + start.len();
        let len = xml[from..].find(end)?;
        Some(&xml[from..from + len])
    };
    let record_id = between("<EventRecordID>", "</EventRecordID>")?.parse().ok()?;
    let after_pid = between("ProcessID=", "/>")?;
    let pid = after_pid
        .trim_start_matches(['\'', '"'])
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    let raw = between("Name='ScriptBlockText'>", "</Data>")
        .or_else(|| between("Name=\"ScriptBlockText\">", "</Data>"))
        .unwrap_or("");
    let text = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#13;", "\r")
        .replace("&#10;", "\n")
        .replace("&amp;", "&");
    Some(ScriptBlock { record_id, pid, text })
}

#[cfg(not(target_os = "windows"))]
pub fn antivirus_scan(_content_name: &str, _data: &[u8]) -> AvVerdict {
    AvVerdict::Unavailable
}
#[cfg(not(target_os = "windows"))]
pub fn defender_scan_file(_path: &Path) -> AvVerdict {
    AvVerdict::Unavailable
}
#[cfg(not(target_os = "windows"))]
pub fn has_trusted_signature(_path: &Path) -> bool {
    false
}
#[cfg(not(target_os = "windows"))]
pub fn processes_using(_paths: &[&Path]) -> Vec<FileUser> {
    Vec::new()
}
#[cfg(not(target_os = "windows"))]
pub fn powershell_script_blocks(_after_record: Option<u64>) -> Vec<ScriptBlock> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_script_block_xml() {
        let xml = "<Event><System><EventRecordID>42</EventRecordID><Execution ProcessID='77' ThreadID='1'/></System>\
                   <EventData><Data Name='ScriptBlockText'>if (1 -lt 2) { &quot;a&quot; &amp;&amp; &lt;b&gt; }</Data></EventData></Event>";
        let b = parse_script_block(xml).unwrap();
        assert_eq!((b.record_id, b.pid), (42, 77));
        assert_eq!(b.text, "if (1 -lt 2) { \"a\" && <b> }");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn restart_manager_finds_the_process_holding_a_file() {
        let p = std::env::temp_dir().join(format!("ghost_rm_{}.txt", uuid::Uuid::new_v4()));
        let held = std::fs::File::create(&p).unwrap();
        assert!(processes_using(&[&p]).iter().any(|u| u.pid == std::process::id()));
        drop(held);
        assert!(processes_using(&[&p]).is_empty());
        let _ = std::fs::remove_file(&p);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn unsigned_file_is_not_trusted() {
        assert!(!has_trusted_signature(&std::env::current_exe().unwrap()));
    }
}
