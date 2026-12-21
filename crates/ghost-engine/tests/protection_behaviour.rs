//! End-to-end behaviour of the parts that act on user files. Everything happens in temp folders.

use ghost_common::{AntiRansomwareConfig, FileEvent, FileOperation, RuleSet, ThreatAlert, Verdict};
use ghost_engine::{
    os_security::{self, AvVerdict},
    read_pending_plan, submit_decision, AntiRansomwareShield, RollbackDecision, StaticScanner, WriterTracker,
};
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ghost_pb_{}_{}", name, Uuid::new_v4()));
    fs::create_dir_all(&d).unwrap();
    d
}

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

/// What the Windows file watcher reports: no process id.
fn event(path: &Path, operation: FileOperation) -> FileEvent {
    FileEvent {
        pid: 0,
        process_name: "fs-watcher".into(),
        path: path.to_string_lossy().into_owned(),
        new_path: None,
        operation,
        entropy: None,
        size_bytes: None,
    }
}

fn armed(dir: &Path, documents: usize) -> (AntiRansomwareShield, Vec<PathBuf>) {
    let user = dir.join("Documents");
    fs::create_dir_all(&user).unwrap();
    let files: Vec<PathBuf> = (0..documents).map(|i| user.join(format!("report{}.txt", i))).collect();
    for (i, f) in files.iter().enumerate() {
        fs::write(f, format!("Quarterly report {} with ordinary text. ", i).repeat(400)).unwrap();
    }
    let mut shield = AntiRansomwareShield::new(AntiRansomwareConfig::default(), dir.join("rollback"));
    let (_, backed_up) = shield.arm_directories(&[user]).unwrap();
    assert_eq!(backed_up, documents);
    (shield, files)
}

fn is_attack(a: &Option<ThreatAlert>) -> bool {
    a.as_ref().is_some_and(|a| a.verdict == Verdict::KillProcess)
}

#[test]
fn mass_edits_and_builds_never_touch_user_files() {
    let dir = temp("edits");
    let (mut shield, files) = armed(&dir, 60);
    for f in &files {
        fs::write(f, "my new work, saved after protection started").unwrap();
        assert!(!is_attack(&shield.inspect_file_event(&event(f, FileOperation::Write))));
    }
    for i in 0..200 {
        let f = dir.join("Documents").join(format!("obj{}.rlib", i));
        fs::write(&f, random(4096)).unwrap();
        assert!(!is_attack(&shield.inspect_file_event(&event(&f, FileOperation::Create))));
    }
    assert!(shield.damaged_files().is_empty());
    assert!(read_pending_plan(&dir.join("rollback")).is_none());
    for f in &files {
        assert_eq!(fs::read_to_string(f).unwrap(), "my new work, saved after protection started");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn encryption_is_detected_and_only_damaged_files_are_restored_after_approval() {
    let dir = temp("attack");
    let rollback = dir.join("rollback");
    let (mut shield, files) = armed(&dir, 10);
    let original = fs::read(&files[0]).unwrap();
    fs::write(&files[9], "edited by the user").unwrap();
    shield.inspect_file_event(&event(&files[9], FileOperation::Write));

    let mut fired_at = None;
    for (i, f) in files[..5].iter().enumerate() {
        fs::write(f, random(16_000)).unwrap();
        if is_attack(&shield.inspect_file_event(&event(f, FileOperation::Write))) && fired_at.is_none() {
            fired_at = Some(i + 1);
        }
    }
    assert_eq!(fired_at, Some(3), "must fire on the third encrypted document");

    let plan = shield.request_rollback("test", None, false).unwrap();
    assert_eq!(plan.files, files[..5].to_vec());
    // Nothing happens until the user answers.
    assert!(shield.take_decision().is_none());
    assert_ne!(fs::read(&files[0]).unwrap(), original);

    submit_decision(&rollback, RollbackDecision::Restore).unwrap();
    let (plan, decision) = shield.take_decision().unwrap();
    assert_eq!(decision, RollbackDecision::Restore);
    let report = shield.restore_files(&plan.files);
    assert_eq!((report.restored_files.len(), report.failed_files.len()), (5, 0));
    assert_eq!(fs::read(&files[0]).unwrap(), original);
    assert_eq!(fs::read_to_string(&files[9]).unwrap(), "edited by the user");
    assert_eq!(fs::read_dir(report.previous_versions.unwrap()).unwrap().count(), 5);

    // Restoring must not look like a new attack: this was the endless loop.
    for f in &files[..5] {
        assert!(shield.inspect_file_event(&event(f, FileOperation::Write)).is_none());
    }
    assert!(read_pending_plan(&rollback).is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dismissing_keeps_the_users_version() {
    let dir = temp("dismiss");
    let (mut shield, files) = armed(&dir, 4);
    let mine = random(9000);
    for f in &files {
        fs::write(f, &mine).unwrap();
        shield.inspect_file_event(&event(f, FileOperation::Write));
    }
    shield.request_rollback("test", None, false).unwrap();
    submit_decision(&dir.join("rollback"), RollbackDecision::Dismiss).unwrap();
    let (plan, _) = shield.take_decision().unwrap();
    shield.accept_changes(&plan.files);
    assert_eq!(fs::read(&files[0]).unwrap(), mine);
    assert!(shield.damaged_files().is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restarting_during_an_attack_keeps_the_clean_backups() {
    let dir = temp("restart");
    let (shield, files) = armed(&dir, 4);
    let original = fs::read(&files[0]).unwrap();
    drop(shield);
    for f in &files {
        fs::write(f, random(12_000)).unwrap();
    }
    let mut shield = AntiRansomwareShield::new(AntiRansomwareConfig::default(), dir.join("rollback"));
    shield.arm_directories(&[dir.join("Documents")]).unwrap();
    let damaged = shield.damaged_files();
    assert_eq!(damaged.len(), 4);
    shield.restore_files(&damaged);
    assert_eq!(fs::read(&files[0]).unwrap(), original);
    let _ = fs::remove_dir_all(&dir);
}

/// Not a test of its own: the child process of the next test.
#[test]
#[ignore]
fn helper_writes_random_data() {
    let Ok(dir) = std::env::var("GHOST_HELPER_DIR") else { return };
    for i in 0..5 {
        fs::write(Path::new(&dir).join(format!("f{}.bin", i)), random(3_000_000)).unwrap();
    }
    fs::write(Path::new(&dir).join("done"), "").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(30));
}

#[test]
fn the_writing_process_is_identified() {
    let dir = temp("writer");
    let mut tracker = WriterTracker::new();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "helper_writes_random_data"])
        .env("GHOST_HELPER_DIR", &dir)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if dir.join("done").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let files: Vec<PathBuf> = (0..5).map(|i| dir.join(format!("f{}.bin", i))).collect();
    let suspect = tracker.suspect(&files);
    let pid = child.id();
    let running = suspect.as_ref().is_some_and(|(p, n)| tracker.is_running_as(*p, n));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(suspect.map(|(p, _)| p), Some(pid));
    assert!(running);
    let _ = fs::remove_dir_all(&dir);
}

/// Child process of the next test.
#[test]
#[ignore]
fn helper_holds_a_file() {
    let Ok(p) = std::env::var("GHOST_HELPER_FILE") else { return };
    let _held = fs::File::open(p).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(20));
}

#[cfg(target_os = "windows")]
#[test]
fn a_foreign_program_reading_browser_passwords_is_reported() {
    let dir = temp("cred");
    let profile = dir.join(r"Google\Chrome\User Data\Default");
    fs::create_dir_all(&profile).unwrap();
    let db = profile.join("Login Data");
    fs::write(&db, "x").unwrap();
    assert!(ghost_engine::CredentialShield::sweep(&[db.clone()]).is_empty());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "helper_holds_a_file"])
        .env("GHOST_HELPER_FILE", &db)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut alerts = Vec::new();
    for _ in 0..50 {
        alerts = ghost_engine::CredentialShield::sweep(&[db.clone()]);
        if !alerts.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let pid = child.id();
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(alerts.first().and_then(|a| a.pid), Some(pid));
    let _ = fs::remove_dir_all(&dir);
}

fn full_rules() -> RuleSet {
    serde_json::from_str(include_str!("../../../config/rules.json")).unwrap()
}

#[test]
fn programs_and_notes_that_mention_malware_terms_are_not_quarantined() {
    let dir = temp("fp");
    let scanner = StaticScanner::new(full_rules(), 7.45, Vec::new(), 85).without_antivirus();
    let terms = "VirtualAllocEx WriteProcessMemory CreateRemoteThread AmsiScanBuffer frombase64string -enc \
                 TVqQAAMAAAA vssadmin delete shadows DownloadString Invoke-Expression";
    let mut exe = b"MZ\x90\x00".to_vec();
    exe.extend(terms.as_bytes());
    for (name, body) in [
        ("tool.exe", exe),
        ("notes.md", terms.replace("TVqQAAMAAAA", "").into_bytes()),
        ("rules.json", include_bytes!("../../../config/rules.json").to_vec()),
    ] {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        let rep = scanner.scan_file(&p).unwrap();
        assert!(rep.alerts.iter().all(|a| a.verdict != Verdict::Quarantine), "{}: {:?}", name,
            rep.alerts.iter().map(|a| (&a.rule_id, a.verdict)).collect::<Vec<_>>());
    }
    // The same content as a script is still treated as an attack.
    let ps = dir.join("a.ps1");
    fs::write(&ps, "$b=[Convert]::FromBase64String('TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAA'); iex $b").unwrap();
    assert!(scanner.scan_file(&ps).unwrap().alerts.iter().any(|a| a.verdict == Verdict::Quarantine));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_identical_copy_of_our_own_program_is_clean() {
    let dir = temp("own");
    let copy = dir.join("renamed.exe");
    fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    let scanner = StaticScanner::new(full_rules(), 7.45, Vec::new(), 85).without_antivirus();
    assert!(scanner.scan_file(&copy).unwrap().alerts.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn installed_antivirus_is_consulted() {
    // Microsoft's harmless AMSI test string, split so this source file does not contain it.
    let sample = ["AMSI Test Sample: ", "7e72c3ce-861b-4339-", "8740-0ac1484c1386"].concat();
    match os_security::antivirus_scan("ghost-test", sample.as_bytes()) {
        AvVerdict::Malware => {
            assert_eq!(os_security::antivirus_scan("ghost-test", b"hello world"), AvVerdict::Clean)
        }
        other => println!("NOTE: no antivirus answered through AMSI ({:?})", other),
    }
}
