//! GHOST DEFENDER — Android Native Core (`libghost_android.so`)
//! Exposes C-ABI / JNI-compatible entrypoints for Android (Kotlin/Java):
//! - 4-Layer File & APK/ZIP Scanner (Bloom + Signatures + ELF/Magic + Zip Bomb + Offline ML)
//! - DNS DGA & JA3/JA4 TLS C2 Threat Inspector (pairs with Android VpnService)
//! - PII/Secret Redaction Engine

use ghost_common::RuleSet;
use ghost_engine::{NetworkIntelEngine, PrivacySanitizer, StaticScanner};
use serde_json::json;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

/// Frees a string allocated by any `ghost_android_*` function.
#[no_mangle]
pub unsafe extern "C" fn ghost_android_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

/// Evaluates a domain name from Android VpnService DNS packets for DGA C2 behavior.
#[no_mangle]
pub unsafe extern "C" fn ghost_android_check_dga(domain_ptr: *const c_char) -> *mut c_char {
    if domain_ptr.is_null() {
        return to_c_string(json!({"error": "null domain"}).to_string());
    }
    let domain = CStr::from_ptr(domain_ptr).to_string_lossy();
    let net = NetworkIntelEngine::new();
    let a = net.analyze_domain_dga(&domain);
    to_c_string(
        json!({
            "domain": a.domain,
            "entropy": a.entropy,
            "digit_ratio": a.digit_ratio,
            "consonant_ratio": a.consonant_ratio,
            "dga_score": a.dga_score,
            "is_dga": a.is_dga
        })
        .to_string(),
    )
}

/// Checks a TLS JA3 fingerprint against known C2 frameworks (Cobalt Strike, Metasploit, Sliver).
#[no_mangle]
pub unsafe extern "C" fn ghost_android_check_ja3(ja3_ptr: *const c_char) -> *mut c_char {
    if ja3_ptr.is_null() {
        return to_c_string(json!({"error": "null ja3"}).to_string());
    }
    let ja3 = CStr::from_ptr(ja3_ptr).to_string_lossy();
    let net = NetworkIntelEngine::new();
    let alert = net.inspect_tls_fingerprint(0, Some(&ja3), None, "android-vpn");
    to_c_string(
        json!({
            "ja3": ja3,
            "malicious": alert.is_some(),
            "title": alert.map(|a| a.title)
        })
        .to_string(),
    )
}

/// Scans an Android file / downloaded APK with the 4-layer Zip-Bomb-safe static scanner.
#[no_mangle]
pub unsafe extern "C" fn ghost_android_scan_file(path_ptr: *const c_char) -> *mut c_char {
    if path_ptr.is_null() {
        return to_c_string(json!({"error": "null path"}).to_string());
    }
    let path_str = CStr::from_ptr(path_ptr).to_string_lossy();
    let scanner = StaticScanner::new(RuleSet::default(), 7.45, Vec::new(), 85);
    match scanner.scan_file(Path::new(path_str.as_ref())) {
        Ok(r) => to_c_string(
            json!({
                "path": r.path,
                "sha256": r.sha256,
                "entropy": r.entropy,
                "risk_score": r.composite_risk_score,
                "alert_count": r.alerts.len()
            })
            .to_string(),
        ),
        Err(e) => to_c_string(json!({"error": e.to_string()}).to_string()),
    }
}

/// Masks passwords/tokens in logs on Android.
#[no_mangle]
pub unsafe extern "C" fn ghost_android_mask_secrets(text_ptr: *const c_char) -> *mut c_char {
    if text_ptr.is_null() {
        return to_c_string(String::new());
    }
    let text = CStr::from_ptr(text_ptr).to_string_lossy();
    to_c_string(PrivacySanitizer::mask_command_line(&text))
}
