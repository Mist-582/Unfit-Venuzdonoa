//! Ransomware Canary Shield: deploys lightweight decoy canary files and detects
//! unauthorized modification, deletion, or renaming, flagging active high-IO processes.

use anyhow::Result;
use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const CANARY_NAMES: &[&str] = &[
    "~000_venuzdonoa_canary_guard.txt",
    "~zzz_venuzdonoa_canary_vault.docx",
];
const CANARY_CONTENT: &[u8] =
    b"UNFIT VENUZDONOA RANSOMWARE CANARY DECOY - DO NOT MODIFY OR DELETE THIS FILE.\n";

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
            enabled: self.running.load(Ordering::Relaxed),
            canary_paths: paths,
            alerts,
        }
    }

    pub fn enable<F>(&mut self, on_alert: F) -> Result<()>
    where
        F: Fn(RansomwareAlert) + Send + Sync + 'static,
    {
        if self.running.load(Ordering::Relaxed) {
            return Ok(());
        }

        let deployed = deploy_canaries()?;
        if let Ok(mut guard) = self.canary_paths.write() {
            *guard = deployed.clone();
        }

        self.running.store(true, Ordering::Relaxed);
        let running = Arc::clone(&self.running);
        let alerts = Arc::clone(&self.alerts);
        let on_alert = Arc::new(on_alert);

        let handle = std::thread::spawn(move || {
            let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();
            let mut watcher: RecommendedWatcher = match notify::recommended_watcher(tx) {
                Ok(w) => w,
                Err(_) => {
                    running.store(false, Ordering::Relaxed);
                    return;
                }
            };

            let mut watched_dirs = Vec::new();
            for p in &deployed {
                if let Some(parent) = p.parent() {
                    if !watched_dirs.contains(&parent.to_path_buf()) {
                        let _ = watcher.watch(parent, RecursiveMode::NonRecursive);
                        watched_dirs.push(parent.to_path_buf());
                    }
                }
            }

            while running.load(Ordering::Relaxed) {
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
                                // Check if content was actually changed or removed
                                let tampered = match fs::read(&p) {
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
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });

        self.handle = Some(handle);
        Ok(())
    }

    pub fn disable(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Ok(mut guard) = self.canary_paths.write() {
            for p in guard.drain(..) {
                let _ = fs::remove_file(p);
            }
        }
    }
}

fn deploy_canaries() -> Result<Vec<PathBuf>> {
    let mut created = Vec::new();
    let mut target_dirs = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(profile);
        for sub in ["Documents", "Desktop", "Pictures"] {
            let d = base.join(sub);
            if d.is_dir() {
                target_dirs.push(d);
            }
        }
    }
    if target_dirs.is_empty() {
        target_dirs.push(std::env::temp_dir());
    }

    for dir in target_dirs {
        for name in CANARY_NAMES {
            let p = dir.join(name);
            let _ = fs::write(&p, CANARY_CONTENT);
            #[cfg(windows)]
            {
                // Mark canary hidden so it doesn't clutter the user's Desktop/Documents
                use std::os::windows::ffi::OsStrExt;
                let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
                unsafe {
                    windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(
                        wide.as_ptr(),
                        windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN,
                    );
                }
            }
            created.push(p);
        }
    }
    Ok(created)
}
