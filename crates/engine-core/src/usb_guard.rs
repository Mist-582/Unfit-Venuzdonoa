//! Automatic USB / Removable Media Shield:
//! - Monitors drive mount events via `GetLogicalDrives` + `GetDriveTypeW`
//! - Automatically scans newly plugged USB flash drives, SD cards, external HDDs, and optical media
//! - Losslessly restores user files hidden by USB shortcut/worm malware (`unhide_usb_worm_files`)

use crate::ai_engine::ThreatVerdict;
use crate::scanner::{self, EcoConfig, ScanMode, ThreatFinding};
use anyhow::{anyhow, Result};
use boreal::Scanner as YaraScanner;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use threat_db::{app_data_dir, ThreatDatabase};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbGuardConfig {
    pub enabled: bool,
    pub auto_quarantine: bool,
    pub auto_unhide_on_worm: bool,
}

impl Default for UsbGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_quarantine: true,
            auto_unhide_on_worm: true,
        }
    }
}

fn config_path() -> PathBuf {
    app_data_dir().join("usb_guard_config.json")
}

impl UsbGuardConfig {
    pub fn load() -> Self {
        let p = config_path();
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(cfg) = serde_json::from_str::<UsbGuardConfig>(&raw) {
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
pub struct UsbScanRecord {
    pub timestamp: String,
    pub root: String,
    pub label: String,
    pub scanned_files: usize,
    pub threats_found: usize,
    pub auto_quarantined: usize,
    pub unhidden_files: usize,
    pub duration_ms: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbScanProgress {
    pub root: String,
    pub label: String,
    pub scanned_files: usize,
    pub total_files: usize,
    pub percent: f32,
    pub threats_found: usize,
    pub speed_mb_s: f64,
    pub current_file: String,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbGuardStatus {
    pub enabled: bool,
    pub auto_quarantine: bool,
    pub auto_unhide_on_worm: bool,
    pub scanning_drive: Option<String>,
    pub active_progress: Option<UsbScanProgress>,
    pub history: Vec<UsbScanRecord>,
}

/// Returns true for system / worm-specific filenames that must NEVER be unhidden.
pub fn should_skip_unhide_entry(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    low == "system volume information"
        || low == "$recycle.bin"
        || low == "autorun.inf"
        || low == "desktop.ini"
        || low == "_"
        || low == "\u{00a0}"
        || low.ends_with(".lnk")
}

/// Query Windows volume label (e.g. "KINGSTON"), falling back to "Съемный носитель".
pub fn get_volume_label(root: &str) -> String {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

        let wide_root: Vec<u16> = Path::new(root)
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut vol_name = [0u16; 261];
        let ok = unsafe {
            GetVolumeInformationW(
                wide_root.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        if ok != 0 {
            let end = vol_name.iter().position(|&c| c == 0).unwrap_or(vol_name.len());
            let label = String::from_utf16_lossy(&vol_name[..end]).trim().to_string();
            if !label.is_empty() {
                return label;
            }
        }
    }
    #[cfg(not(windows))]
    let _ = root;

    "Съемный носитель".to_string()
}

/// Losslessly unhide user files/folders that a USB worm marked with Hidden + System attributes.
/// Never deletes or modifies file contents.
pub fn unhide_usb_worm_files(root: &str) -> Result<usize> {
    let root_path = Path::new(root);
    if !root_path.exists() {
        return Err(anyhow!("Носитель не найден: {root}"));
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN,
            FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
        };

        let mut restored = 0usize;
        let rd = fs::read_dir(root_path)?;
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if should_skip_unhide_entry(&fname) {
                continue;
            }
            let wide: Vec<u16> = entry
                .path()
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
            if attrs == INVALID_FILE_ATTRIBUTES {
                continue;
            }
            if (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0 {
                let mut clean_attrs = attrs & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
                if clean_attrs == 0 {
                    clean_attrs = FILE_ATTRIBUTE_NORMAL;
                }
                let ok = unsafe { SetFileAttributesW(wide.as_ptr(), clean_attrs) };
                if ok != 0 {
                    restored += 1;
                }
            }
        }
        Ok(restored)
    }
    #[cfg(not(windows))]
    {
        Ok(0)
    }
}

pub struct UsbAutoGuard {
    config: Arc<RwLock<UsbGuardConfig>>,
    running: Arc<AtomicBool>,
    wake_cv: Arc<(std::sync::Mutex<()>, std::sync::Condvar)>,
    active_cancel: Arc<std::sync::Mutex<Option<Arc<AtomicBool>>>>,
    scanning_drive: Arc<RwLock<Option<String>>>,
    active_progress: Arc<RwLock<Option<UsbScanProgress>>>,
    history: Arc<RwLock<VecDeque<UsbScanRecord>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Default for UsbAutoGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl UsbAutoGuard {
    pub fn new() -> Self {
        Self {
            config: Arc::new(RwLock::new(UsbGuardConfig::load())),
            running: Arc::new(AtomicBool::new(false)),
            wake_cv: Arc::new((std::sync::Mutex::new(()), std::sync::Condvar::new())),
            active_cancel: Arc::new(std::sync::Mutex::new(None)),
            scanning_drive: Arc::new(RwLock::new(None)),
            active_progress: Arc::new(RwLock::new(None)),
            history: Arc::new(RwLock::new(VecDeque::with_capacity(50))),
            handle: None,
        }
    }

    pub fn cancel_active_scan(&self) {
        if let Ok(guard) = self.active_cancel.lock() {
            if let Some(ref flag) = *guard {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }

    pub fn config(&self) -> UsbGuardConfig {
        self.config.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn set_config(&self, cfg: UsbGuardConfig) -> Result<UsbGuardConfig> {
        cfg.save()?;
        if let Ok(mut guard) = self.config.write() {
            *guard = cfg.clone();
        }
        Ok(cfg)
    }

    pub fn status(&self) -> UsbGuardStatus {
        let cfg = self.config();
        let scanning_drive = self
            .scanning_drive
            .read()
            .ok()
            .and_then(|s| s.clone());
        let active_progress = self
            .active_progress
            .read()
            .ok()
            .and_then(|p| p.clone());
        let history = self
            .history
            .read()
            .map(|h| h.iter().cloned().collect())
            .unwrap_or_default();
        UsbGuardStatus {
            enabled: cfg.enabled,
            auto_quarantine: cfg.auto_quarantine,
            auto_unhide_on_worm: cfg.auto_unhide_on_worm,
            scanning_drive,
            active_progress,
            history,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start<FStart, FProgress, FDone, FThreat>(
        &mut self,
        db: Arc<RwLock<Arc<ThreatDatabase>>>,
        yara: Arc<RwLock<Arc<YaraScanner>>>,
        eco: Arc<RwLock<EcoConfig>>,
        scan_cache: Arc<crate::scan_cache::CleanScanCache>,
        rules_count: Arc<RwLock<usize>>,
        on_start: FStart,
        on_progress: FProgress,
        on_done: FDone,
        on_threat: FThreat,
    ) where
        FStart: Fn(String, String) + Send + Sync + 'static,
        FProgress: Fn(UsbScanProgress) + Send + Sync + 'static,
        FDone: Fn(UsbScanRecord) + Send + Sync + 'static,
        FThreat: Fn(ThreatFinding) + Send + Sync + 'static,
    {
        if self.running.load(Ordering::Relaxed) {
            return;
        }
        self.running.store(true, Ordering::Relaxed);

        let config = Arc::clone(&self.config);
        let running = Arc::clone(&self.running);
        let wake_cv = Arc::clone(&self.wake_cv);
        let active_cancel = Arc::clone(&self.active_cancel);
        let scanning_drive = Arc::clone(&self.scanning_drive);
        let active_progress = Arc::clone(&self.active_progress);
        let history = Arc::clone(&self.history);
        let on_progress = Arc::new(on_progress);

        let handle = std::thread::spawn(move || {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

                const DRIVE_REMOVABLE: u32 = 2;
                const DRIVE_FIXED: u32 = 3;
                const DRIVE_CDROM: u32 = 5;

                let initial_mask = unsafe { GetLogicalDrives() };
                let mut prev_mask = initial_mask;

                while running.load(Ordering::Relaxed) {
                    if let Ok(lock) = wake_cv.0.lock() {
                        let _ = wake_cv.1.wait_timeout(lock, Duration::from_millis(1500));
                    }
                    if !running.load(Ordering::Relaxed) {
                        break;
                    }

                    let current_mask = unsafe { GetLogicalDrives() };
                    let newly_mounted = current_mask & !prev_mask;
                    prev_mask = current_mask;

                    if newly_mounted == 0 {
                        continue;
                    }

                    let cfg = config.read().map(|c| c.clone()).unwrap_or_default();
                    if !cfg.enabled {
                        continue;
                    }

                    // Check drive letters D..=Z (bits 3..=25)
                    for idx in 3u32..=25u32 {
                        if (newly_mounted & (1u32 << idx)) == 0 {
                            continue;
                        }
                        if !running.load(Ordering::Relaxed) {
                            break;
                        }

                        let letter = (b'A' + idx as u8) as char;
                        let root = format!("{letter}:\\");
                        let wide: Vec<u16> = Path::new(&root)
                            .as_os_str()
                            .encode_wide()
                            .chain(Some(0))
                            .collect();
                        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };

                        // Scan Removable USB / SD, Optical Media, or newly attached external Fixed USB HDD/SSD
                        let eligible = dtype == DRIVE_REMOVABLE
                            || dtype == DRIVE_CDROM
                            || (dtype == DRIVE_FIXED && (initial_mask & (1u32 << idx)) == 0);

                        if !eligible {
                            continue;
                        }

                        // Wait briefly so Windows finishes mounting volume & filesystem
                        std::thread::sleep(Duration::from_millis(1000));
                        if !Path::new(&root).exists() {
                            continue;
                        }

                        let label = get_volume_label(&root);
                        if let Ok(mut g) = scanning_drive.write() {
                            *g = Some(root.clone());
                        }
                        on_start(root.clone(), label.clone());

                        let db_snap = db.read().ok().map(|d| Arc::clone(&*d));
                        let yara_snap = yara.read().ok().map(|y| Arc::clone(&*y));
                        let r_cnt = rules_count.read().map(|c| *c).unwrap_or(0);
                        let eco_snap = eco.read().map(|e| e.clone()).unwrap_or_default();

                        let record = if let (Some(db_val), Some(yara_val)) = (db_snap, yara_snap) {
                            let auto_q = cfg.auto_quarantine && dtype != DRIVE_CDROM;
                            let root_c = root.clone();
                            let label_c = label.clone();
                            let ap_c = Arc::clone(&active_progress);
                            let on_prog_c = Arc::clone(&on_progress);
                            let cancel_flag = Arc::new(AtomicBool::new(false));
                            if let Ok(mut cg) = active_cancel.lock() {
                                *cg = Some(Arc::clone(&cancel_flag));
                            }
                            let scan_res = scanner::run_scan_with_cache(
                                ScanMode::Custom,
                                vec![PathBuf::from(&root)],
                                &db_val,
                                &yara_val,
                                &eco_snap,
                                Some(&scan_cache),
                                r_cnt,
                                auto_q,
                                Arc::clone(&cancel_flag),
                                move |p| {
                                    let usb_p = UsbScanProgress {
                                        root: root_c.clone(),
                                        label: label_c.clone(),
                                        scanned_files: p.scanned_files,
                                        total_files: p.total_files,
                                        percent: p.percent,
                                        threats_found: p.threats_found,
                                        speed_mb_s: p.speed_mb_s,
                                        current_file: p.current_file,
                                        phase: p.phase,
                                    };
                                    if let Ok(mut g) = ap_c.write() {
                                        *g = Some(usb_p.clone());
                                    }
                                    on_prog_c(usb_p);
                                },
                            );
                            if let Ok(mut cg) = active_cancel.lock() {
                                *cg = None;
                            }
                            match scan_res {
                                Ok(mut summary) => {
                                    // Explicitly scan root autorun.inf if hidden (unless cancelled)
                                    let autorun_path = Path::new(&root).join("autorun.inf");
                                    if !summary.cancelled
                                        && autorun_path.is_file()
                                        && !summary
                                            .threats
                                            .iter()
                                            .any(|t| t.file_path.eq_ignore_ascii_case(&autorun_path.to_string_lossy()))
                                    {
                                        let max_autorun = eco_snap
                                            .skip_files_over_mb
                                            .saturating_mul(1024 * 1024)
                                            .clamp(1024 * 1024, 16 * 1024 * 1024);
                                        if let Some(f) = scanner::scan_single_file(
                                            &autorun_path,
                                            &db_val,
                                            &yara_val,
                                            max_autorun,
                                            auto_q,
                                        ) {
                                            summary.threats.push(f);
                                        }
                                    }

                                    let mut malicious_found = false;
                                    let mut quarantined_cnt = 0usize;
                                    for finding in &summary.threats {
                                        if finding.verdict == ThreatVerdict::Malicious {
                                            malicious_found = true;
                                        }
                                        if finding.auto_quarantined {
                                            quarantined_cnt += 1;
                                        }
                                        on_threat(finding.clone());
                                    }

                                    let unhidden = if malicious_found
                                        && cfg.auto_unhide_on_worm
                                        && dtype != DRIVE_CDROM
                                    {
                                        unhide_usb_worm_files(&root).unwrap_or(0)
                                    } else {
                                        0
                                    };

                                    UsbScanRecord {
                                        timestamp: Utc::now().to_rfc3339(),
                                        root: root.clone(),
                                        label: label.clone(),
                                        scanned_files: summary.scanned_files,
                                        threats_found: summary.threats.len(),
                                        auto_quarantined: quarantined_cnt,
                                        unhidden_files: unhidden,
                                        duration_ms: summary.duration_ms as u64,
                                        status: if summary.cancelled {
                                            "Остановлено пользователем".into()
                                        } else if summary.threats.is_empty() {
                                            "Чисто".into()
                                        } else {
                                            format!("Обезврежено угроз: {}", summary.threats.len())
                                        },
                                    }
                                }
                                Err(err) => UsbScanRecord {
                                    timestamp: Utc::now().to_rfc3339(),
                                    root: root.clone(),
                                    label: label.clone(),
                                    scanned_files: 0,
                                    threats_found: 0,
                                    auto_quarantined: 0,
                                    unhidden_files: 0,
                                    duration_ms: 0,
                                    status: format!("Ошибка проверки: {err}"),
                                },
                            }
                        } else {
                            UsbScanRecord {
                                timestamp: Utc::now().to_rfc3339(),
                                root: root.clone(),
                                label: label.clone(),
                                scanned_files: 0,
                                threats_found: 0,
                                auto_quarantined: 0,
                                unhidden_files: 0,
                                duration_ms: 0,
                                status: "Движок не готов".into(),
                            }
                        };

                        if let Ok(mut g) = scanning_drive.write() {
                            *g = None;
                        }
                        if let Ok(mut g) = active_progress.write() {
                            *g = None;
                        }
                        if let Ok(mut hist) = history.write() {
                            hist.push_front(record.clone());
                            if hist.len() > 50 {
                                hist.pop_back();
                            }
                        }
                        on_done(record);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (db, yara, eco, scan_cache, rules_count, active_cancel, on_start, on_progress, on_done, on_threat, config, scanning_drive, active_progress, history);
                while running.load(Ordering::Relaxed) {
                    if let Ok(lock) = wake_cv.0.lock() {
                        let _ = wake_cv.1.wait_timeout(lock, Duration::from_millis(1000));
                    }
                }
            }
        });

        self.handle = Some(handle);
    }

    pub fn stop(&mut self) {
        self.cancel_active_scan();
        self.running.store(false, Ordering::SeqCst);
        self.wake_cv.1.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for UsbAutoGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_usb_guard_default_config_is_enabled() {
        let cfg = UsbGuardConfig::default();
        assert!(cfg.enabled);
        assert!(cfg.auto_quarantine);
        assert!(cfg.auto_unhide_on_worm);
    }

    #[test]
    fn test_should_skip_unhide_entry_preserves_system_and_skips_malware_shortcuts() {
        assert!(should_skip_unhide_entry("System Volume Information"));
        assert!(should_skip_unhide_entry("$RECYCLE.BIN"));
        assert!(should_skip_unhide_entry("AUTORUN.INF"));
        assert!(should_skip_unhide_entry("desktop.ini"));
        assert!(should_skip_unhide_entry("My Docs.lnk"));
        assert!(!should_skip_unhide_entry("Дипломная работа.docx"));
        assert!(!should_skip_unhide_entry("Photos"));
    }
}
