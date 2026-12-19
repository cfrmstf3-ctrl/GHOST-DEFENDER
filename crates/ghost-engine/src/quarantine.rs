use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: Uuid,
    pub original_path: String,
    pub sha256: String,
    pub reason: String,
    pub quarantined_at: DateTime<Utc>,
    pub vault_file: String,
    /// AES-256-GCM 32-byte key (hex)
    pub key_hex: String,
    /// AES-256-GCM 12-byte nonce (hex)
    pub nonce_hex: String,
    /// Preserved POSIX mode bits (on Linux) for lossless restore
    pub unix_mode: Option<u32>,
}

/// Authenticated AES-256-GCM Quarantine Vault.
/// Neutralizes threats so they cannot be executed while preserving
/// original path, permissions, and cryptographic integrity for false-positive recovery.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    manifest_path: PathBuf,
}

impl QuarantineVault {
    pub fn open(vault_dir: impl Into<PathBuf>) -> Result<Self> {
        let vault_dir = vault_dir.into();
        fs::create_dir_all(&vault_dir)?;
        let manifest_path = vault_dir.join("manifest.json");
        if !manifest_path.exists() {
            fs::write(&manifest_path, "[]")?;
        }
        Ok(Self {
            vault_dir,
            manifest_path,
        })
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>> {
        let raw = fs::read_to_string(&self.manifest_path)?;
        let entries: Vec<QuarantineEntry> = serde_json::from_str(&raw)?;
        Ok(entries)
    }

    fn save_manifest(&self, entries: &[QuarantineEntry]) -> Result<()> {
        let json = serde_json::to_string_pretty(entries)?;
        // Atomic write via temp file + rename
        let tmp = self.vault_dir.join("manifest.json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &self.manifest_path)?;
        Ok(())
    }

    /// Encrypts target with AES-256-GCM, stores it in the vault, and removes the original.
    pub fn quarantine_file(&self, target: &Path, reason: &str) -> Result<QuarantineEntry> {
        let plaintext = fs::read(target).with_context(|| {
            format!("failed to read target for quarantine: {}", target.display())
        })?;

        #[cfg(unix)]
        let unix_mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(target).ok().map(|m| m.permissions().mode())
        };
        #[cfg(not(unix))]
        let unix_mode = None;

        let sha256 = hex::encode(Sha256::digest(&plaintext));
        let id = Uuid::new_v4();

        let mut key_bytes = [0u8; 32];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut key_bytes);
        OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(&key_bytes)
            .map_err(|_| anyhow!("invalid AES-256-GCM key length"))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

        let vault_filename = format!("{}.gqv", id);
        let vault_file_path = self.vault_dir.join(&vault_filename);
        fs::write(&vault_file_path, &ciphertext)?;

        fs::remove_file(target).with_context(|| {
            format!("failed to remove original threat file: {}", target.display())
        })?;

        let entry = QuarantineEntry {
            id,
            original_path: target.to_string_lossy().into_owned(),
            sha256,
            reason: reason.to_string(),
            quarantined_at: Utc::now(),
            vault_file: vault_filename,
            key_hex: hex::encode(key_bytes),
            nonce_hex: hex::encode(nonce_bytes),
            unix_mode,
        };

        let mut entries = self.list()?;
        entries.push(entry.clone());
        self.save_manifest(&entries)?;

        Ok(entry)
    }

    /// Decrypts (verifying AES-256-GCM tag) and restores a quarantined file + permissions.
    pub fn restore(&self, id: Uuid, destination: Option<&Path>) -> Result<PathBuf> {
        let mut entries = self.list()?;
        let pos = entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| anyhow!("quarantine entry {} not found", id))?;
        let entry = entries.remove(pos);

        let key_bytes = hex::decode(&entry.key_hex)?;
        let nonce_bytes = hex::decode(&entry.nonce_hex)?;
        let cipher = Aes256Gcm::new_from_slice(&key_bytes)
            .map_err(|_| anyhow!("corrupted AES-256 key in manifest"))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let vault_file_path = self.vault_dir.join(&entry.vault_file);
        let ciphertext = fs::read(&vault_file_path)?;
        let plaintext = cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| anyhow!("AES-256-GCM authentication failed (vault tampered!)"))?;

        let dest = destination
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(&entry.original_path));
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, &plaintext)?;

        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(mode));
        }

        let _ = fs::remove_file(&vault_file_path);
        self.save_manifest(&entries)?;
        Ok(dest)
    }

    /// Permanently deletes a quarantined file from the vault.
    pub fn purge(&self, id: Uuid) -> Result<()> {
        let mut entries = self.list()?;
        let pos = entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| anyhow!("quarantine entry {} not found", id))?;
        let entry = entries.remove(pos);

        let vault_file_path = self.vault_dir.join(&entry.vault_file);
        if vault_file_path.exists() {
            fs::remove_file(&vault_file_path)?;
        }
        self.save_manifest(&entries)?;
        Ok(())
    }
}
