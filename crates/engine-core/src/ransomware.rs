//! Ransomware Canary Shield: deploys lightweight decoy canary files and detects
//! unauthorized modification, deletion, or renaming, flagging active high-IO processes.

use anyhow::{anyhow, Result};
use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use threat_db::app_data_dir;

const CANARY_NAMES: &[&str] = &[
    "~000_venuzdonoa_canary_guard.txt",
    "~zzz_venuzdonoa_canary_vault.docx",
];
const CANARY_CONTENT: &[u8] =
    b"UNFIT VENUZDONOA RANSOMWARE CANARY DECOY - DO NOT MODIFY OR DELETE THIS FILE.\n";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RansomwareConfig {
    pub enabled: bool,
}

impl Default for RansomwareConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

fn config_path() -> PathBuf {
    app_data_dir().join("ransomware_config.json")
}

impl RansomwareConfig {
    pub fn load() -> Self {
        let p = config_path();
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(cfg) = serde_json::from_str::<RansomwareConfig>(&raw) {
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<()> {
        let p = config_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RansomwareAlert {
    pub timestamp: String,
    pub canary_path: String,
    pub event_kind: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RansomwareStatus {
    pub enabled: bool,
    pub canary_paths: Vec<String>,
    pub alerts: Vec<RansomwareAlert>,
}

pub struct RansomwareShield {
    running: Arc<AtomicBool>,
    canary_paths: Arc<RwLock<Vec<PathBuf>>>,
    alerts: Arc<RwLock<VecDeque<RansomwareAlert>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Default for RansomwareShield {
    fn default() -> Self {
        Self::new()
    }
}

impl RansomwareShield {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            canary_paths: Arc::new(RwLock::new(Vec::new())),
            alerts: Arc::new(RwLock::new(VecDeque::with_capacity(50))),
            handle: None,
        }
    }

    pub fn status(&self) -> RansomwareStatus {
        let paths = self
            .canary_paths
            .read()
            .map(|v| v.iter().map(|p| p.to_string_lossy().to_string()).collect())
            .unwrap_or_default();
        let alerts = self
            .alerts
            .read()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        RansomwareStatus {
            enabled: self.running.load(Ordering::SeqCst),
            canary_paths: paths,
            alerts,
        }
    }

    pub fn enable<F>(&mut self, on_alert: F) -> Result<()>
    where
        F: Fn(RansomwareAlert) + Send + Sync + 'static,
    {
        let dirs = default_canary_dirs();
        self.enable_in_dirs(&dirs, on_alert)
    }

    pub fn enable_in_dirs<F>(&mut self, target_dirs: &[PathBuf], on_alert: F) -> Result<()>
    where
        F: Fn(RansomwareAlert) + Send + Sync + 'static,
    {
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }

        if let Some(old) = self.handle.take() {
            let _ = old.join();
        }

        let deployed = deploy_canaries_in_dirs(target_dirs)?;

        // Build and register the filesystem watcher synchronously so any OS watch error
        // is reported to the caller instead of silently turning the shield off later.
        let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();
        let mut watcher: RecommendedWatcher = match notify::recommended_watcher(tx) {
            Ok(w) => w,
            Err(e) => {
                remove_canaries(&deployed);
                return Err(anyhow!("Не удалось инициализировать наблюдатель файлов: {e}"));
            }
        };

        let mut watched_dirs = Vec::new();
        for p in &deployed {
            if let Some(parent) = p.parent() {
                let parent_buf = parent.to_path_buf();
                if !watched_dirs.contains(&parent_buf) {
                    if watcher.watch(parent, RecursiveMode::NonRecursive).is_ok() {
                        watched_dirs.push(parent_buf);
                    }
                }
            }
        }

        if watched_dirs.is_empty() {
            remove_canaries(&deployed);
            return Err(anyhow!("Не удалось запустить мониторинг каталогов приманок"));
        }

        if let Ok(mut guard) = self.canary_paths.write() {
            *guard = deployed;
        }

        self.running.store(true, Ordering::SeqCst);
        let running = Arc::clone(&self.running);
        let alerts = Arc::clone(&self.alerts);
        let on_alert = Arc::new(on_alert);

        let handle = std::thread::spawn(move || {
            // Keep watcher alive inside the monitor thread for the lifetime of the shield
            let _watcher_guard = watcher;

            while running.load(Ordering::SeqCst) {
                match rx.recv_timeout(Duration::from_millis(400)) {
                    Ok(Ok(ev)) => {
                        let is_danger = matches!(
                            ev.kind,
                            EventKind::Modify(_) | EventKind::Remove(_)
                        );
                        if !is_danger {
                            continue;
                        }
                        for p in ev.paths {
                            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                            if CANARY_NAMES.iter().any(|&c| c.eq_ignore_ascii_case(fname)) {
                                // Check if content was actually changed or removed; retry briefly on transient OS/AV lock
                                let read_res = match fs::read(&p) {
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::PermissionDenied
                                            || e.raw_os_error() == Some(32) =>
                                    {
                                        std::thread::sleep(Duration::from_millis(25));
                                        fs::read(&p)
                                    }
                                    other => other,
                                };
                                let tampered = match read_res {
                                    Ok(bytes) => bytes != CANARY_CONTENT,
                                    Err(_) => true,
                                };
                                if tampered {
                                    let alert = RansomwareAlert {
                                        timestamp: Utc::now().to_rfc3339(),
                                        canary_path: p.to_string_lossy().to_string(),
                                        event_kind: format!("{:?}", ev.kind),
                                        severity: "CRITICAL".into(),
                                        message: format!(
                                            "Ransomware Canary triggered on {}! Check Process Guard immediately.",
                                            fname
                                        ),
                                    };
                                    on_alert(alert.clone());
                                    if let Ok(mut q) = alerts.write() {
                                        q.push_front(alert);
                                        while q.len() > 50 {
                                            q.pop_back();
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(Err(_)) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        running.store(false, Ordering::SeqCst);
                        break;
                    }
                }
            }
        });

        self.handle = Some(handle);
        Ok(())
    }

    pub fn disable(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Ok(mut guard) = self.canary_paths.write() {
            let paths: Vec<PathBuf> = guard.drain(..).collect();
            remove_canaries(&paths);
        }
    }
}

impl Drop for RansomwareShield {
    fn drop(&mut self) {
        self.disable();
    }
}

#[cfg(windows)]
fn clear_file_attributes(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(
            wide.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
        );
    }
}

#[cfg(not(windows))]
fn clear_file_attributes(_path: &Path) {}

#[cfg(windows)]
fn set_hidden_attribute(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(
            wide.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN,
        );
    }
}

#[cfg(not(windows))]
fn set_hidden_attribute(_path: &Path) {}

fn remove_canaries(paths: &[PathBuf]) {
    for p in paths {
        clear_file_attributes(p);
        let _ = fs::remove_file(p);
    }
}

fn default_canary_dirs() -> Vec<PathBuf> {
    let mut target_dirs = Vec::new();
    let push_if_dir = |list: &mut Vec<PathBuf>, d: PathBuf| {
        if d.is_dir() && !list.contains(&d) {
            list.push(d);
        }
    };

    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(&profile);
        for sub in ["Documents", "Desktop", "Pictures"] {
            push_if_dir(&mut target_dirs, base.join(sub));
        }
        for od in ["OneDrive", "OneDrive - Personal"] {
            let od_base = base.join(od);
            if od_base.is_dir() {
                for sub in ["Documents", "Desktop", "Pictures"] {
                    push_if_dir(&mut target_dirs, od_base.join(sub));
                }
            }
        }
    }

    let fallback = app_data_dir().join("canary");
    if target_dirs.is_empty() {
        let _ = fs::create_dir_all(&fallback);
        push_if_dir(&mut target_dirs, fallback);
    }
    if target_dirs.is_empty() {
        target_dirs.push(std::env::temp_dir());
    }
    target_dirs
}

fn deploy_canaries_in_dirs(target_dirs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut created = Vec::new();

    for dir in target_dirs {
        if !dir.is_dir() {
            continue;
        }
        for name in CANARY_NAMES {
            let p = dir.join(name);
            // Clear hidden/readonly attributes before overwriting so Windows does not fail with Access Denied
            if p.exists() {
                clear_file_attributes(&p);
            }
            if fs::write(&p, CANARY_CONTENT).is_ok() {
                set_hidden_attribute(&p);
                created.push(p);
            }
        }
    }

    // Fallback to %LOCALAPPDATA%\UnfitVenuzdonoa\canary if user folders were read-only/unavailable
    if created.is_empty() {
        let fallback = app_data_dir().join("canary");
        if fs::create_dir_all(&fallback).is_ok() {
            for name in CANARY_NAMES {
                let p = fallback.join(name);
                if p.exists() {
                    clear_file_attributes(&p);
                }
                if fs::write(&p, CANARY_CONTENT).is_ok() {
                    set_hidden_attribute(&p);
                    created.push(p);
                }
            }
        }
    }

    if created.is_empty() {
        return Err(anyhow!(
            "Не удалось создать файлы-приманки ни в одном из защищаемых каталогов"
        ));
    }

    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ransomware_config_roundtrip() {
        let def = RansomwareConfig::default();
        assert!(def.enabled);
        let json = serde_json::to_string(&RansomwareConfig { enabled: false }).unwrap();
        let decoded: RansomwareConfig = serde_json::from_str(&json).unwrap();
        assert!(!decoded.enabled);
    }

    #[test]
    fn test_ransomware_enable_overwrites_hidden_and_stays_active() {
        let test_dir = std::env::temp_dir().join(format!(
            "uvn_ransomware_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_dir);
        fs::create_dir_all(&test_dir).unwrap();

        let mut shield = RansomwareShield::new();
        shield
            .enable_in_dirs(std::slice::from_ref(&test_dir), |_| {})
            .expect("first enable should succeed");
        let st1 = shield.status();
        assert!(st1.enabled);
        assert_eq!(st1.canary_paths.len(), CANARY_NAMES.len());

        // Ensure background watcher remains alive briefly after spawn
        std::thread::sleep(Duration::from_millis(150));
        assert!(shield.status().enabled);

        shield.disable();
        assert!(!shield.status().enabled);

        // Simulate leftover pre-existing hidden canary files on disk before enabling again
        for name in CANARY_NAMES {
            let p = test_dir.join(name);
            fs::write(&p, b"old-stale-content").unwrap();
            set_hidden_attribute(&p);
        }

        shield
            .enable_in_dirs(std::slice::from_ref(&test_dir), |_| {})
            .expect("re-enable over pre-existing hidden canaries must succeed");
        let st2 = shield.status();
        assert!(st2.enabled);
        assert_eq!(st2.canary_paths.len(), CANARY_NAMES.len());
        for p in &st2.canary_paths {
            let bytes = fs::read(p).unwrap();
            assert_eq!(bytes, CANARY_CONTENT);
        }

        shield.disable();
        let _ = fs::remove_dir_all(&test_dir);
    }
}
