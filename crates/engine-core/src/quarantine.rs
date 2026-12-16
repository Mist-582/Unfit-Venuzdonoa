//! AES-256-GCM Encrypted Quarantine Vault (`.uvq`) with restore & shred support.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use threat_db::app_data_dir;
use uuid::Uuid;

static INDEX_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn lock_index() -> MutexGuard<'static, ()> {
    INDEX_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn validate_vault_file_name(vault_file: &str) -> Result<()> {
    let mut comps = Path::new(vault_file).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) if vault_file.ends_with(".uvq") => Ok(()),
        _ => Err(anyhow!("Invalid quarantine vault filename: {vault_file}")),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub sha256: String,
    pub threat_name: String,
    pub ai_score: f32,
    pub size_bytes: u64,
    pub quarantined_at: String,
    pub vault_file: String,
}

pub fn quarantine_dir() -> PathBuf {
    app_data_dir().join("quarantine")
}

pub fn fallback_quarantine_dir() -> PathBuf {
    app_data_dir().join("quarantine_vault")
}

fn quarantine_dirs() -> [PathBuf; 2] {
    [quarantine_dir(), fallback_quarantine_dir()]
}

fn is_permission_denied(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .map(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
            .unwrap_or(false)
    })
}

fn machine_vault_salt() -> String {
    let mut parts = String::new();
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(crypto) =
            hklm.open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ | 0x0100)
        {
            if let Ok(guid) = crypto.get_value::<String, _>("MachineGuid") {
                parts.push_str(&guid);
            }
        }
        if let Ok(comp) = std::env::var("COMPUTERNAME") {
            parts.push_str(&comp);
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(mid) = fs::read_to_string("/etc/machine-id") {
            parts.push_str(mid.trim());
        }
    }
    parts
}

fn derive_vault_key() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"UnfitVenuzdonoa-AES256GCM-Vault-v1:");
    hasher.update(machine_vault_salt().as_bytes());
    hasher.finalize().into()
}

pub fn list_quarantine() -> Result<Vec<QuarantineEntry>> {
    let mut combined = Vec::new();
    for dir in quarantine_dirs() {
        if let Ok(mut entries) = list_quarantine_in(&dir) {
            combined.append(&mut entries);
        }
    }
    Ok(combined)
}

fn list_quarantine_in(dir: &Path) -> Result<Vec<QuarantineEntry>> {
    let idx = dir.join("index.json");
    if !idx.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(idx)?;
    let entries: Vec<QuarantineEntry> = serde_json::from_str(&raw).unwrap_or_default();
    Ok(entries)
}

fn save_index_in(dir: &Path, entries: &[QuarantineEntry]) -> Result<()> {
    fs::create_dir_all(dir)?;
    let idx = dir.join("index.json");
    let tmp = dir.join("index.json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(entries)?)?;
    fs::rename(&tmp, &idx)?;
    Ok(())
}

/// Encrypt a file into AES-256-GCM `.uvq` vault and remove the original.
pub fn quarantine_file(
    path: &Path,
    threat_name: &str,
    ai_score: f32,
) -> Result<QuarantineEntry> {
    match quarantine_file_in(&quarantine_dir(), path, threat_name, ai_score) {
        Ok(entry) => Ok(entry),
        Err(err) if is_permission_denied(&err) => {
            quarantine_file_in(&fallback_quarantine_dir(), path, threat_name, ai_score)
        }
        Err(err) => Err(err),
    }
}

fn quarantine_file_in(
    dir: &Path,
    path: &Path,
    threat_name: &str,
    ai_score: f32,
) -> Result<QuarantineEntry> {
    if !path.exists() {
        return Err(anyhow!("File does not exist: {}", path.display()));
    }
    let bytes = fs::read(path).with_context(|| format!("Failed reading {}", path.display()))?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let id = Uuid::new_v4().simple().to_string()[..12].to_uppercase();

    let key = derive_vault_key();
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, bytes.as_ref())
        .map_err(|e| anyhow!("AES-256-GCM encryption failed: {e}"))?;

    fs::create_dir_all(dir)?;
    let vault_file = format!("{id}.uvq");
    let vault_path = dir.join(&vault_file);

    let mut out = Vec::with_capacity(4 + 12 + ciphertext.len());
    out.extend_from_slice(b"UVQ1");
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    fs::write(&vault_path, out)?;

    // Remove original threat file
    fs::remove_file(path).with_context(|| format!("Quarantined copy saved, but failed removing {}", path.display()))?;

    let entry = QuarantineEntry {
        id,
        original_path: path.to_string_lossy().to_string(),
        file_name: path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string(),
        sha256,
        threat_name: threat_name.to_string(),
        ai_score,
        size_bytes: bytes.len() as u64,
        quarantined_at: Utc::now().to_rfc3339(),
        vault_file,
    };

    let _guard = lock_index();
    let mut entries = list_quarantine_in(dir).unwrap_or_default();
    entries.insert(0, entry.clone());
    save_index_in(dir, &entries)?;
    Ok(entry)
}

/// Decrypt a `.uvq` file back to its original path (or custom path if parent missing).
pub fn restore_entry(id: &str) -> Result<String> {
    let _guard = lock_index();
    for dir in quarantine_dirs() {
        let Ok(mut entries) = list_quarantine_in(&dir) else {
            continue;
        };
        if let Some(pos) = entries.iter().position(|e| e.id == id) {
            return restore_entry_in_dir_unlocked(&dir, &mut entries, pos);
        }
    }
    Err(anyhow!("Quarantine entry {id} not found"))
}

#[cfg(test)]
fn restore_entry_in(dir: &Path, id: &str) -> Result<String> {
    let _guard = lock_index();
    let mut entries = list_quarantine_in(dir)?;
    let pos = entries
        .iter()
        .position(|e| e.id == id)
        .ok_or_else(|| anyhow!("Quarantine entry {id} not found"))?;
    restore_entry_in_dir_unlocked(dir, &mut entries, pos)
}

fn restore_entry_in_dir_unlocked(
    dir: &Path,
    entries: &mut Vec<QuarantineEntry>,
    pos: usize,
) -> Result<String> {
    let entry = entries.remove(pos);

    validate_vault_file_name(&entry.vault_file)?;
    let vault_path = dir.join(&entry.vault_file);
    let blob = fs::read(&vault_path)?;
    if blob.len() < 16 || &blob[0..4] != b"UVQ1" {
        return Err(anyhow!("Corrupted .uvq container header"));
    }

    let key = derive_vault_key();
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))?;
    let nonce = Nonce::from_slice(&blob[4..16]);
    let plaintext = cipher
        .decrypt(nonce, &blob[16..])
        .map_err(|e| anyhow!("AES-256-GCM decryption failed: {e}"))?;

    let orig = PathBuf::from(&entry.original_path);
    if let Some(parent) = orig.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&orig, plaintext)?;
    let _ = fs::remove_file(&vault_path);
    save_index_in(dir, entries)?;
    Ok(entry.original_path)
}

/// Permanently overwrite and delete a quarantined `.uvq` entry.
pub fn delete_entry(id: &str) -> Result<()> {
    let _guard = lock_index();
    for dir in quarantine_dirs() {
        let Ok(mut entries) = list_quarantine_in(&dir) else {
            continue;
        };
        if let Some(pos) = entries.iter().position(|e| e.id == id) {
            let entry = entries.remove(pos);
            validate_vault_file_name(&entry.vault_file)?;
            let vault_path = dir.join(&entry.vault_file);
            if vault_path.exists() {
                shred_small_file(&vault_path)?;
            }
            save_index_in(&dir, &entries)?;
            return Ok(());
        }
    }
    Err(anyhow!("Quarantine entry {id} not found"))
}

pub fn purge_all() -> Result<usize> {
    let _guard = lock_index();
    let mut count = 0;
    for dir in quarantine_dirs() {
        let Ok(entries) = list_quarantine_in(&dir) else {
            continue;
        };
        if entries.is_empty() {
            continue;
        }
        let mut remaining = Vec::new();
        for e in entries {
            let mut removed = false;
            if validate_vault_file_name(&e.vault_file).is_ok() {
                let p = dir.join(&e.vault_file);
                if p.exists() {
                    if shred_small_file(&p).is_ok() {
                        removed = true;
                    }
                } else {
                    removed = true;
                }
            }
            if removed {
                count += 1;
            } else {
                remaining.push(e);
            }
        }
        let _ = save_index_in(&dir, &remaining);
    }
    Ok(count)
}

fn shred_small_file(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len() as usize;
        if len > 0 {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; len.min(1_048_576)];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
    }
    fs::remove_file(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quarantine_roundtrip() {
        let vault_dir = std::env::temp_dir().join(format!("uv_qvault_{}", Uuid::new_v4()));
        let tmp = std::env::temp_dir().join(format!("uv_qtest_{}.txt", Uuid::new_v4()));
        let content = b"UNFIT-VENUZDONOA-QUARANTINE-ROUNDTRIP-TEST-PAYLOAD-12345";
        fs::write(&tmp, content).unwrap();

        let entry = quarantine_file_in(&vault_dir, &tmp, "EICAR.Test", 99.0).unwrap();
        assert!(!tmp.exists());

        let restored = restore_entry_in(&vault_dir, &entry.id).unwrap();
        assert_eq!(PathBuf::from(&restored), tmp);
        assert_eq!(fs::read(&tmp).unwrap(), content);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_dir_all(&vault_dir);
    }
}
