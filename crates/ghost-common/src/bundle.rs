//! Ghost Detection Pro <-> Ghost Defender Ecosystem Bundle (%50 Discount Bridge).
//!
//! When Ghost Detection Pro is purchased (either detected locally on this PC via
//! Ghost Detection's `settings.json`, or verified via a `GDEF50-...` / `GP2-...` key),
//! Ghost Defender automatically unlocks a 50% bundle discount.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const GHOST_DETECTION_WEB_URL: &str = "https://cfrmstf3-ctrl.github.io/GHOST-DETECTION/";
pub const GHOST_DEFENDER_WEB_URL: &str = "https://docs-chi-ashen-50.vercel.app";
pub const GHOST_BILLING_PORTAL_URL: &str = "https://ghost-detection-pro.vercel.app";

pub const BASE_MONTHLY_TRY: u32 = 990;
pub const BASE_YEARLY_TRY: u32 = 9500;
pub const BASE_MONTHLY_USD: u32 = 29;
pub const BASE_YEARLY_USD: u32 = 279;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostDetectionBundleStatus {
    pub ghost_detection_installed: bool,
    pub ghost_detection_licensed: bool,
    pub ghost_detection_tier: String,
    pub discount_pct: u8,
    pub original_monthly_try: u32,
    pub monthly_price_try: u32,
    pub original_yearly_try: u32,
    pub yearly_price_try: u32,
    pub original_monthly_usd: u32,
    pub monthly_price_usd: u32,
    pub original_yearly_usd: u32,
    pub yearly_price_usd: u32,
    pub coupon_code: String,
    pub checkout_url: String,
    pub headline: String,
}

/// Validate a Ghost Defender %50 coupon (`GDEF50-XXXX-XXXXXXXX`) or Ghost Detection license (`GP-` / `GP2-`).
pub fn validate_bundle_code(raw: &str) -> bool {
    let cleaned = raw.trim().to_ascii_uppercase();
    if cleaned.starts_with("GDEF50-") {
        let parts: Vec<&str> = cleaned.split('-').collect();
        return parts.len() == 3
            && parts[1].len() == 4
            && parts[1].chars().all(|c| c.is_ascii_alphanumeric())
            && parts[2].len() == 8
            && parts[2].chars().all(|c| c.is_ascii_hexdigit());
    }
    if (cleaned.starts_with("GP2-") || cleaned.starts_with("GP-")) && cleaned.len() >= 15 {
        return cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    }
    false
}

fn candidate_ghost_detection_settings() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(pd) = std::env::var("PROGRAMDATA") {
        out.push(PathBuf::from(pd).join("GhostDetection").join("config").join("settings.json"));
    }
    if let Ok(la) = std::env::var("LOCALAPPDATA") {
        out.push(PathBuf::from(la).join("GhostDetection").join("config").join("settings.json"));
    }
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        out.push(h.join(".local").join("share").join("GhostDetection").join("config").join("settings.json"));
        out.push(h.join(".config").join("GhostDetection").join("config").join("settings.json"));
    }
    out
}

fn extract_json_str(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = raw.find(&needle)?;
    let rest = &raw[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    if !val.starts_with('"') {
        return None;
    }
    let inner = &val[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn is_revoked_in_json(raw: &str) -> bool {
    if let Some(idx) = raw.find("\"license_revoked\"") {
        let rest = &raw[idx + "\"license_revoked\"".len()..];
        if let Some(colon) = rest.find(':') {
            return rest[colon + 1..].trim_start().starts_with("true");
        }
    }
    false
}

/// Inspect local Ghost Detection Pro installation (if present on this PC) to auto-detect a paid license.
pub fn detect_local_ghost_detection() -> (bool, bool, String) {
    for path in candidate_ghost_detection_settings() {
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                let tier = extract_json_str(&raw, "license_tier")
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_uppercase();
                let paid = matches!(tier.as_str(), "STD" | "PRO" | "ENT" | "LFT")
                    && !is_revoked_in_json(&raw);
                return (true, paid, if tier.is_empty() { "TRL".to_string() } else { tier });
            }
            return (true, false, "TRL".to_string());
        }
    }
    (false, false, String::new())
}

/// Evaluate current %50 Ghost Defender bundle eligibility (local Ghost Detection license OR manual coupon/key).
pub fn evaluate_bundle_discount(manual_code: Option<&str>) -> GhostDetectionBundleStatus {
    let (installed, local_paid, tier) = detect_local_ghost_detection();
    let code_clean = manual_code.unwrap_or("").trim().to_ascii_uppercase();
    let code_ok = !code_clean.is_empty() && validate_bundle_code(&code_clean);
    let eligible = local_paid || code_ok;
    let discount_pct: u8 = if eligible { 50 } else { 0 };

    let monthly_try = if eligible { (BASE_MONTHLY_TRY + 1) / 2 } else { BASE_MONTHLY_TRY };
    let yearly_try = if eligible { BASE_YEARLY_TRY / 2 } else { BASE_YEARLY_TRY };
    let monthly_usd = if eligible { (BASE_MONTHLY_USD + 1) / 2 } else { BASE_MONTHLY_USD };
    let yearly_usd = if eligible { (BASE_YEARLY_USD + 1) / 2 } else { BASE_YEARLY_USD };

    let effective_code = if code_ok {
        code_clean
    } else if local_paid {
        "GDEF50-AUTO-LOCAL001".to_string()
    } else {
        String::new()
    };

    let checkout_url = if eligible && !effective_code.is_empty() {
        format!(
            "{}/?plan=DEF&coupon={}#fiyatlandirma",
            GHOST_DEFENDER_WEB_URL, effective_code
        )
    } else {
        format!("{}/#fiyatlandirma", GHOST_DEFENDER_WEB_URL)
    };

    let headline = if eligible {
        format!(
            "Ghost Detection aktif — Ghost Defender %50 indirimli! (₺{}/ay yerine ₺{}/ay)",
            BASE_MONTHLY_TRY, monthly_try
        )
    } else {
        "Ghost Detection Pro alan tüm işletmelere Ghost Defender otomatik %50 indirimli!".to_string()
    };

    GhostDetectionBundleStatus {
        ghost_detection_installed: installed,
        ghost_detection_licensed: local_paid,
        ghost_detection_tier: tier,
        discount_pct,
        original_monthly_try: BASE_MONTHLY_TRY,
        monthly_price_try: monthly_try,
        original_yearly_try: BASE_YEARLY_TRY,
        yearly_price_try: yearly_try,
        original_monthly_usd: BASE_MONTHLY_USD,
        monthly_price_usd: monthly_usd,
        original_yearly_usd: BASE_YEARLY_USD,
        yearly_price_usd: yearly_usd,
        coupon_code: effective_code,
        checkout_url,
        headline,
    }
}
