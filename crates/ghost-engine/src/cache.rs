use std::collections::HashMap;
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheStamp {
    size: u64,
    mtime_secs: u64,
    clean: bool,
    risk_score: u32,
}

/// Smart Scan Cache: skips re-scanning files whose (size, mtime) have not changed.
/// Prevents CPU spikes during repeated directory walks or background scans.
pub struct ScanCache {
    entries: RwLock<HashMap<PathBuf, CacheStamp>>,
    max_entries: usize,
}

impl ScanCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: RwLock::new(HashMap::with_capacity(max_entries.min(4096))),
            max_entries: max_entries.max(256),
        }
    }

    fn extract_mtime(meta: &Metadata) -> u64 {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Returns `Some((is_clean, risk_score))` if the file is unchanged in cache.
    pub fn check_unchanged(&self, path: &Path, meta: &Metadata) -> Option<(bool, u32)> {
        let mtime_secs = Self::extract_mtime(meta);
        let size = meta.len();
        let map = self.entries.read().ok()?;
        let stamp = map.get(path)?;
        if stamp.size == size && stamp.mtime_secs == mtime_secs {
            Some((stamp.clean, stamp.risk_score))
        } else {
            None
        }
    }

    pub fn record(&self, path: &Path, meta: &Metadata, clean: bool, risk_score: u32) {
        let mtime_secs = Self::extract_mtime(meta);
        let size = meta.len();
        if let Ok(mut map) = self.entries.write() {
            if map.len() >= self.max_entries {
                map.clear();
            }
            map.insert(
                path.to_path_buf(),
                CacheStamp {
                    size,
                    mtime_secs,
                    clean,
                    risk_score,
                },
            );
        }
    }
}
