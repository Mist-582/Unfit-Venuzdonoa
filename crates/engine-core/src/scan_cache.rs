//! Incremental Clean-File Scan Cache (bounded, keyed by path hash + size + mtime + DB/YARA generation).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;
use threat_db::app_data_dir;

const MAX_CACHE_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct CleanEntry {
    size: u64,
    mtime_secs: u64,
    db_gen: u64,
    rules_count: usize,
}

#[inline]
pub fn file_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
fn path_hash_u64(path: &Path) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in path.to_string_lossy().to_ascii_lowercase().bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x00000100000001B3);
    }
    h
}

pub struct CleanScanCache {
    path: PathBuf,
    entries: Mutex<HashMap<u64, CleanEntry>>,
    dirty: AtomicBool,
}

impl Default for CleanScanCache {
    fn default() -> Self {
        Self::load()
    }
}

impl CleanScanCache {
    pub fn cache_file_path() -> PathBuf {
        app_data_dir().join("db").join("clean_scan_cache.json")
    }

    pub fn load() -> Self {
        let path = Self::cache_file_path();
        Self::load_at(path)
    }

    pub fn load_at(path: PathBuf) -> Self {
        let entries = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<HashMap<u64, CleanEntry>>(&raw).ok())
            .unwrap_or_default();
        Self {
            path,
            entries: Mutex::new(entries),
            dirty: AtomicBool::new(false),
        }
    }

    pub fn is_clean(
        &self,
        path: &Path,
        size: u64,
        mtime_secs: u64,
        db_gen: u64,
        rules_count: usize,
    ) -> bool {
        let key = path_hash_u64(path);
        if let Ok(guard) = self.entries.lock() {
            if let Some(entry) = guard.get(&key) {
                return entry.size == size
                    && entry.mtime_secs == mtime_secs
                    && entry.db_gen == db_gen
                    && entry.rules_count == rules_count;
            }
        }
        false
    }

    pub fn mark_clean(
        &self,
        path: &Path,
        size: u64,
        mtime_secs: u64,
        db_gen: u64,
        rules_count: usize,
    ) {
        let key = path_hash_u64(path);
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&key) {
                let to_remove: Vec<u64> = guard.keys().take(MAX_CACHE_ENTRIES / 4).copied().collect();
                for k in to_remove {
                    guard.remove(&k);
                }
            }
            guard.insert(
                key,
                CleanEntry {
                    size,
                    mtime_secs,
                    db_gen,
                    rules_count,
                },
            );
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
            self.dirty.store(true, Ordering::Relaxed);
        }
        let _ = fs::remove_file(&self.path);
    }

    pub fn save_if_dirty(&self) -> anyhow::Result<()> {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let snapshot = if let Ok(guard) = self.entries.lock() {
            guard.clone()
        } else {
            return Ok(());
        };
        let json = serde_json::to_string(&snapshot)?;
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_scan_cache_lifecycle() {
        let tmp = std::env::temp_dir().join(format!("unfit_scan_cache_{}.json", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let cache = CleanScanCache::load_at(tmp.clone());
        let p = Path::new(r"C:\test\app.exe");
        assert!(!cache.is_clean(p, 1024, 100, 1, 5));
        cache.mark_clean(p, 1024, 100, 1, 5);
        assert!(cache.is_clean(p, 1024, 100, 1, 5));
        // Invalidates when db_gen or size changes
        assert!(!cache.is_clean(p, 1024, 100, 2, 5));
        assert!(!cache.is_clean(p, 2048, 100, 1, 5));
        cache.save_if_dirty().unwrap();

        let reloaded = CleanScanCache::load_at(tmp.clone());
        assert!(reloaded.is_clean(p, 1024, 100, 1, 5));
        reloaded.clear();
        assert!(!reloaded.is_clean(p, 1024, 100, 1, 5));
        let _ = fs::remove_file(&tmp);
    }
}
