//! Real-Time File Shield powered by Windows ReadDirectoryChangesW (`notify`).

use crate::exclusions::ExclusionsConfig;
use crate::scan_cache::CleanScanCache;
use crate::scanner::{scan_single_file_cached, ThreatFinding};
use boreal::Scanner as YaraScanner;
use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use threat_db::ThreatDatabase;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealtimeEvent {
    pub timestamp: String,
    pub path: String,
    pub action: String,
    pub finding: Option<ThreatFinding>,
}

pub struct RealtimeShield {
    running: Arc<AtomicBool>,
    auto_quarantine: Arc<AtomicBool>,
    watched_paths: Arc<RwLock<Vec<PathBuf>>>,
    events: Arc<RwLock<VecDeque<RealtimeEvent>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Default for RealtimeShield {
    fn default() -> Self {
        Self::new()
    }
}

impl RealtimeShield {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            auto_quarantine: Arc::new(AtomicBool::new(true)),
            watched_paths: Arc::new(RwLock::new(default_watch_dirs())),
            events: Arc::new(RwLock::new(VecDeque::with_capacity(200))),
            handle: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn set_auto_quarantine(&self, enabled: bool) {
        self.auto_quarantine.store(enabled, Ordering::Relaxed);
    }

    pub fn auto_quarantine_enabled(&self) -> bool {
        self.auto_quarantine.load(Ordering::Relaxed)
    }

    pub fn watched_dirs(&self) -> Vec<String> {
        self.watched_paths
            .read()
            .map(|v| v.iter().map(|p| p.to_string_lossy().to_string()).collect())
            .unwrap_or_default()
    }

    pub fn set_watched_dirs(&self, dirs: Vec<PathBuf>) {
        if let Ok(mut guard) = self.watched_paths.write() {
            *guard = dirs;
        }
    }

    pub fn recent_events(&self) -> Vec<RealtimeEvent> {
        self.events
            .read()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn start<F>(
        &mut self,
        db: Arc<RwLock<Arc<ThreatDatabase>>>,
        yara: Arc<RwLock<Arc<YaraScanner>>>,
        exclusions: Arc<RwLock<ExclusionsConfig>>,
        scan_cache: Arc<CleanScanCache>,
        rules_count: Arc<RwLock<usize>>,
        on_threat: F,
    ) where
        F: Fn(ThreatFinding) + Send + Sync + 'static,
    {
        if self.running.load(Ordering::Relaxed) {
            return;
        }
        self.running.store(true, Ordering::Relaxed);

        let running = Arc::clone(&self.running);
        let auto_q = Arc::clone(&self.auto_quarantine);
        let watched = Arc::clone(&self.watched_paths);
        let events = Arc::clone(&self.events);
        let on_threat = Arc::new(on_threat);

        let handle = std::thread::spawn(move || {
            let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();
            let mut watcher: RecommendedWatcher = match notify::recommended_watcher(tx) {
                Ok(w) => w,
                Err(_) => {
                    running.store(false, Ordering::Relaxed);
                    return;
                }
            };

            if let Ok(dirs) = watched.read() {
                for dir in dirs.iter() {
                    if dir.exists() {
                        let _ = watcher.watch(dir, RecursiveMode::Recursive);
                    }
                }
            }

            let mut last_seen: std::collections::HashMap<PathBuf, Instant> =
                std::collections::HashMap::new();

            while running.load(Ordering::Relaxed) {
                match rx.recv_timeout(Duration::from_millis(350)) {
                    Ok(Ok(event)) => {
                        let relevant = matches!(
                            event.kind,
                            EventKind::Create(_) | EventKind::Modify(_)
                        );
                        if !relevant {
                            continue;
                        }
                        let excl_snap = exclusions.read().map(|e| e.clone()).unwrap_or_default();
                        for path in event.paths {
                            let Ok(meta) = std::fs::metadata(&path) else {
                                continue;
                            };
                            if !meta.is_file() || meta.len() == 0 {
                                continue;
                            }
                            let norm = path.to_string_lossy().to_ascii_lowercase();
                            if norm.contains("\\unfitvenuzdonoa\\")
                                || norm.contains("venuzdonoa_canary_")
                                || norm.ends_with(".tmp")
                                || excl_snap.is_path_excluded(&path)
                            {
                                continue;
                            }
                            if let Some(prev) = last_seen.get(&path) {
                                if prev.elapsed() < Duration::from_millis(800) {
                                    continue;
                                }
                            }
                            last_seen.insert(path.clone(), Instant::now());
                            if last_seen.len() > 2048 {
                                last_seen.clear();
                            }

                            let db_snap = db.read().ok().map(|d| Arc::clone(&*d));
                            let yara_snap = yara.read().ok().map(|y| Arc::clone(&*y));
                            let r_cnt = rules_count.read().map(|c| *c).unwrap_or(0);
                            let finding = match (db_snap, yara_snap) {
                                (Some(d), Some(y)) => scan_single_file_cached(
                                    &path,
                                    &d,
                                    &y,
                                    &excl_snap,
                                    Some(&scan_cache),
                                    r_cnt,
                                    64 * 1024 * 1024,
                                    auto_q.load(Ordering::Relaxed),
                                ),
                                _ => None,
                            };

                            let action = if let Some(ref f) = finding {
                                on_threat(f.clone());
                                if f.auto_quarantined {
                                    "BLOCKED & QUARANTINED".to_string()
                                } else {
                                    format!("THREAT: {}", f.threat_name)
                                }
                            } else {
                                "Scanned Clean".to_string()
                            };

                            if let Ok(mut q) = events.write() {
                                q.push_front(RealtimeEvent {
                                    timestamp: Utc::now().to_rfc3339(),
                                    path: path.to_string_lossy().to_string(),
                                    action,
                                    finding,
                                });
                                while q.len() > 150 {
                                    q.pop_back();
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
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RealtimeShield {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn default_watch_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(profile);
        for sub in ["Downloads", "Desktop", "Documents"] {
            let p = base.join(sub);
            if p.exists() {
                dirs.push(p);
            }
        }
    }
    let tmp = std::env::temp_dir();
    if tmp.exists() {
        dirs.push(tmp);
    }
    dirs
}
