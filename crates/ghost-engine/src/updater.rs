use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

/// TUF-style signed delta/bundle metadata preventing downgrade & replay attacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedUpdateEnvelope {
    pub version: u64,
    pub expires_at: DateTime<Utc>,
    pub is_delta: bool,
    pub payload_json: String,
}

/// Cryptographically signed (Ed25519) Atomic Update Manager for rules, hashes, and ML models.
/// Ensures updates cannot be tampered with in transit and never corrupt live files on power loss.
pub struct SignedUpdater {
    verifying_key: VerifyingKey,
}

impl SignedUpdater {
    pub fn from_public_key_hex(pubkey_hex: &str) -> Result<Self> {
        let bytes = hex::decode(pubkey_hex.trim())
            .context("invalid hex for Ed25519 update public key")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("Ed25519 public key must be 32 bytes"))?;
        let verifying_key = VerifyingKey::from_bytes(&arr)
            .map_err(|e| anyhow!("invalid Ed25519 public key: {}", e))?;
        Ok(Self { verifying_key })
    }

    /// Generates a new Ed25519 keypair (private_hex, public_hex) for signing rule bundles.
    pub fn generate_keypair_hex() -> (String, String) {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        (
            hex::encode(signing_key.to_bytes()),
            hex::encode(verifying_key.to_bytes()),
        )
    }

    /// Signs a payload with a hex-encoded Ed25519 private key and returns the hex signature.
    pub fn sign_payload_hex(private_key_hex: &str, payload: &[u8]) -> Result<String> {
        let bytes = hex::decode(private_key_hex.trim())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("Ed25519 private key must be 32 bytes"))?;
        let signing_key = SigningKey::from_bytes(&arr);
        let sig = signing_key.sign(payload);
        Ok(hex::encode(sig.to_bytes()))
    }

    /// Verifies the Ed25519 signature over `payload` and atomically replaces `destination`.
    pub fn verify_and_apply_atomic(
        &self,
        payload: &[u8],
        signature_hex: &str,
        destination: &Path,
    ) -> Result<()> {
        let sig_bytes = hex::decode(signature_hex.trim())
            .context("invalid hex for Ed25519 signature")?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| anyhow!("Ed25519 signature must be 64 bytes"))?;
        let signature = Signature::from_bytes(&sig_arr);

        self.verifying_key
            .verify(payload, &signature)
            .map_err(|_| anyhow!("Ed25519 signature verification FAILED — update rejected!"))?;

        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }

        // Write to sibling temp file, fsync to disk, then atomic rename
        let tmp_path = destination.with_extension("ghost_atomic_tmp");
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(payload)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, destination)?;
        Ok(())
    }

    /// TUF-style verified update with anti-downgrade (monotonic version) and expiration check,
    /// keeping a `.prev` backup for automatic rollback if the new bundle fails to load.
    pub fn verify_and_apply_tuf_envelope(
        &self,
        envelope_bytes: &[u8],
        signature_hex: &str,
        current_version: u64,
        destination: &Path,
    ) -> Result<u64> {
        let env: SignedUpdateEnvelope = serde_json::from_slice(envelope_bytes)
            .context("invalid SignedUpdateEnvelope JSON")?;

        if env.version <= current_version {
            return Err(anyhow!(
                "DOWNGRADE BLOCKED: incoming version {} <= current version {}",
                env.version,
                current_version
            ));
        }
        if Utc::now() > env.expires_at {
            return Err(anyhow!(
                "EXPIRED UPDATE REJECTED: envelope expired at {}",
                env.expires_at
            ));
        }

        // Preserve previous known-good file for instant rollback
        if destination.exists() {
            let backup = destination.with_extension("prev");
            let _ = fs::copy(destination, backup);
        }

        self.verify_and_apply_atomic(envelope_bytes, signature_hex, destination)?;
        Ok(env.version)
    }
}
