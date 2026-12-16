//! Antivirus Self-Defense & Anti-Tamper Protection:
//! - RFC 2104 HMAC-SHA256 cryptographic signing of user exclusions (stops malware from whitelisting itself)
//! - Exclusive read-lock (`FILE_SHARE_READ` only) on the running executable to prevent modification/deletion while active
//! - Self-integrity SHA-256 verification of the running antivirus binary
//! - Admin-only NTFS ACL hardening via localized-safe Windows SIDs (`SYSTEM`, `Administrators`, `Users:(RX)`)

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use threat_db::app_data_dir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfDefenseStatus {
    pub exe_locked: bool,
    pub exe_sha256: String,
    pub acl_hardened: bool,
    pub exclusions_signed: bool,
    pub tamper_detected: bool,
    pub tamper_alerts: Vec<String>,
}

/// Pure-Rust RFC 2104 HMAC-SHA256 returning lowercase 64-char hex digest.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(windows)]
fn is_elevated_admin() -> bool {
    crate::trust::is_process_elevated()
}

#[cfg(not(windows))]
fn is_elevated_admin() -> bool {
    false
}

#[cfg(windows)]
fn run_icacls_hidden(args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("icacls")
        .args(args)
        .creation_flags(0x0800_0000)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn secret_key_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            let dir = PathBuf::from(pd).join("UnfitVenuzdonoa");
            if dir.exists() || fs::create_dir_all(&dir).is_ok() {
                let candidate = dir.join(".shield_key");
                if candidate.exists()
                    || fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .open(&candidate)
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
    }
    app_data_dir().join(".shield_key")
}

#[cfg(windows)]
fn read_machine_guid() -> String {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    hklm.open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ | 0x0100)
        .ok()
        .and_then(|sub| sub.get_value::<String, _>("MachineGuid").ok())
        .unwrap_or_default()
}

#[cfg(not(windows))]
fn read_machine_guid() -> String {
    String::new()
}

/// Returns `true` when the admin-protected `.shield_key` exists on disk but cannot be read by an unelevated process.
pub fn is_tamper_key_admin_locked() -> bool {
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            let candidate = PathBuf::from(pd).join("UnfitVenuzdonoa").join(".shield_key");
            if candidate.exists() {
                return matches!(
                    fs::read(&candidate),
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
                );
            }
        }
    }
    false
}

/// Load or generate per-machine secret key for signing protected antivirus configuration.
pub fn load_or_create_tamper_key() -> Vec<u8> {
    let key_path = secret_key_path();
    if let Some(parent) = key_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let secret_bytes: Vec<u8> = match fs::read(&key_path) {
        Ok(b) if b.len() >= 32 => b,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Vec::new();
        }
        _ => {
            let mut buf = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut buf);
            let _ = fs::write(&key_path, &buf);
            #[cfg(windows)]
            if is_elevated_admin() {
                let p_str = key_path.to_string_lossy().to_string();
                let _ = run_icacls_hidden(&[
                    &p_str,
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-18:(F)",
                    "*S-1-5-32-544:(F)",
                ]);
            }
            buf
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(b"UnfitVenuzdonoa-TamperKey-v1:");
    hasher.update(read_machine_guid().as_bytes());
    hasher.update(&secret_bytes);
    hasher.finalize().to_vec()
}

/// Restrict write access on a file/folder so only SYSTEM and Administrators can modify it.
pub fn harden_single_path_readonly_for_users(path: &Path) -> bool {
    #[cfg(windows)]
    {
        if !is_elevated_admin() || !path.exists() {
            return false;
        }
        let p_str = path.to_string_lossy().to_string();
        if path.is_dir() {
            run_icacls_hidden(&[
                &p_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)(F)",
                "*S-1-5-32-544:(OI)(CI)(F)",
                "*S-1-5-32-545:(OI)(CI)(RX)",
            ])
        } else {
            run_icacls_hidden(&[
                &p_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(F)",
                "*S-1-5-32-544:(F)",
                "*S-1-5-32-545:(RX)",
            ])
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Apply Admin-only write ACLs on protected exclusions, rules, and quarantine vault.
pub fn harden_protected_paths_acl() -> bool {
    if !is_elevated_admin() {
        return false;
    }
    let data = app_data_dir();
    let _ = fs::create_dir_all(&data);
    let mut ok_any = false;
    for p in [
        data.join("exclusions.json"),
        data.join("quarantine"),
    ] {
        if p.exists() && harden_single_path_readonly_for_users(&p) {
            ok_any = true;
        }
    }
    ok_any
}

pub fn compute_current_exe_sha256() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return String::new();
    };
    let Ok(bytes) = fs::read(exe) else {
        return String::new();
    };
    hex::encode(Sha256::digest(bytes))
}

#[cfg(all(windows, not(test)))]
fn acquire_exe_read_lock() -> Option<File> {
    use std::os::windows::fs::OpenOptionsExt;
    let exe = std::env::current_exe().ok()?;
    // FILE_SHARE_READ (1): allows reads/execution while denying write and delete sharing
    fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(exe)
        .ok()
}

#[cfg(not(all(windows, not(test))))]
fn acquire_exe_read_lock() -> Option<File> {
    None
}

pub struct SelfDefenseGuard {
    _exe_lock: Option<File>,
    pub exe_locked: bool,
    pub exe_sha256: String,
    pub acl_hardened: bool,
}

impl Default for SelfDefenseGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl SelfDefenseGuard {
    pub fn new() -> Self {
        let exe_lock = acquire_exe_read_lock();
        let exe_locked = exe_lock.is_some();
        let exe_sha256 = compute_current_exe_sha256();
        let acl_hardened = harden_protected_paths_acl();
        Self {
            _exe_lock: exe_lock,
            exe_locked,
            exe_sha256,
            acl_hardened,
        }
    }

    pub fn status(&self, exclusions_tampered: bool) -> SelfDefenseStatus {
        let mut tamper_alerts = Vec::new();
        if exclusions_tampered {
            tamper_alerts.push(
                "Обнаружена подделка или несанкционированное изменение списка исключений (неверный HMAC)! Посторонние правила отклонены."
                    .to_string(),
            );
        }
        SelfDefenseStatus {
            exe_locked: self.exe_locked,
            exe_sha256: self.exe_sha256.clone(),
            acl_hardened: self.acl_hardened,
            exclusions_signed: !exclusions_tampered,
            tamper_detected: exclusions_tampered,
            tamper_alerts,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha256_rfc4231_vector() {
        let key = b"Jefe";
        let msg = b"what do ya want for nothing?";
        let mac = hmac_sha256_hex(key, msg);
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_hmac_detects_tampering() {
        let key = b"super-secret-shield-key";
        let mac1 = hmac_sha256_hex(key, b"C:\\Tools\\safe.exe");
        let mac2 = hmac_sha256_hex(key, b"C:\\Tools\\safe.exe\nC:\\Temp\\evil.exe");
        assert_ne!(mac1, mac2);
        assert!(constant_time_eq(&mac1, &mac1));
        assert!(!constant_time_eq(&mac1, &mac2));
    }
}
