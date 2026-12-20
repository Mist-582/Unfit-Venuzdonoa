use engine_core::ai_engine::ThreatVerdict;
use engine_core::exclusions::ExclusionItem;
use engine_core::hardening::{
    self, AutorunEntry, CleanerReport, LogicalDriveInfo, ShredReport, SystemHealth, UsbDriveInfo,
    WindowsSecurityStatus,
};
use engine_core::network_shield::{self, NetworkConnectionEntry, WebShieldStatus};
use engine_core::process_guard::{self, ProcessEntry};
use engine_core::quarantine::{self, QuarantineEntry};
use engine_core::ransomware::RansomwareStatus;
use engine_core::realtime::RealtimeEvent;
use engine_core::scanner::{EcoConfig, ScanMode, ScanProgress, ScanSummary, ThreatFinding};
use engine_core::self_defense::SelfDefenseStatus;
use engine_core::usb_guard::{self, UsbGuardConfig, UsbGuardStatus};
use engine_core::windows_repair::{
    AutoRepairConfig, DeepRepairMode, WindowsHealthReport, WindowsRepairStatus,
};
use engine_core::{AntivirusEngine, APP_VERSION};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State,
};
use threat_db::cloud::{
    query_kaspersky_opentip, query_malwarebazaar, query_virustotal, CloudApiKeys,
    CloudLookupResult,
};
use threat_db::feeds::{default_verified_feeds, FeedDescriptor, FeedUpdateReport};
use threat_db::updater::{
    check_app_update, cleanup_stale_update_artifacts, download_and_apply_windows_update,
    AutoUpdateConfig, UpdateCheckResult,
};
use threat_db::{DbStats, UrlReputation};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppOverview {
    pub version: String,
    pub author_name: String,
    pub author_github: String,
    pub repo_url: String,
    pub health: SystemHealth,
    pub db_stats: DbStats,
    pub yara_rule_files: usize,
    pub realtime_active: bool,
    pub auto_quarantine: bool,
    pub ransomware_active: bool,
    pub usb_auto_scan: bool,
    pub windows_auto_repair: bool,
    pub web_shield: WebShieldStatus,
    pub eco: EcoConfig,
    pub quarantine_count: usize,
    pub recent_threats: Vec<ThreatFinding>,
}

pub struct AppState {
    pub engine: Arc<AntivirusEngine>,
    pub cloud_keys: Arc<RwLock<CloudApiKeys>>,
    pub update_config: Arc<RwLock<AutoUpdateConfig>>,
}

#[tauri::command]
fn get_overview(state: State<'_, AppState>) -> Result<AppOverview, String> {
    let health = hardening::get_system_health();
    let db_stats = state
        .engine
        .db
        .read()
        .map_err(|_| "DB lock poisoned".to_string())?
        .stats();
    let yara_rule_files = *state
        .engine
        .yara_loaded_files
        .read()
        .map_err(|_| "YARA count lock poisoned".to_string())?;
    let eco = state
        .engine
        .eco
        .read()
        .map_err(|_| "Eco lock poisoned".to_string())?
        .clone();
    let (realtime_active, auto_quarantine) = state
        .engine
        .realtime
        .lock()
        .map(|rt| (rt.is_running(), rt.auto_quarantine_enabled()))
        .unwrap_or((false, false));
    let ransomware_active = state
        .engine
        .ransomware
        .lock()
        .map(|rw| rw.status().enabled)
        .unwrap_or(false);
    let usb_auto_scan = state
        .engine
        .usb_guard
        .lock()
        .map(|u| u.config().enabled)
        .unwrap_or(false);
    let windows_auto_repair = state
        .engine
        .repair_config
        .read()
        .map(|r| r.enabled)
        .unwrap_or(false);
    let web_shield = network_shield::web_shield_status();
    let quarantine_count = quarantine::list_quarantine().map(|v| v.len()).unwrap_or(0);
    let recent_threats = state
        .engine
        .recent_threats
        .read()
        .map(|v| v.clone())
        .unwrap_or_default();

    Ok(AppOverview {
        version: APP_VERSION.to_string(),
        author_name: "The Lord of Darkness (Mist-582)".to_string(),
        author_github: "https://github.com/Mist-582".to_string(),
        repo_url: "https://github.com/Mist-582/Unfit-Venuzdonoa".to_string(),
        health,
        db_stats,
        yara_rule_files,
        realtime_active,
        auto_quarantine,
        ransomware_active,
        usb_auto_scan,
        windows_auto_repair,
        web_shield,
        eco,
        quarantine_count,
        recent_threats,
    })
}

fn spawn_threat_triggered_heal(app: AppHandle, engine: Arc<AntivirusEngine>) {
    let cfg = engine
        .repair_config
        .read()
        .map(|c| c.clone())
        .unwrap_or_default();
    if !cfg.enabled {
        return;
    }
    let deep_mode = if cfg.auto_fix_system_files {
        DeepRepairMode::CheckAndRepairIfCorrupt
    } else {
        DeepRepairMode::None
    };
    let auto_fix = cfg.auto_fix_registry_and_shell;
    tauri::async_runtime::spawn_blocking(move || {
        let rep = engine.run_windows_repair_pass(auto_fix, deep_mode);
        if rep.issues_repaired > 0 {
            let _ = app.emit("windows-repaired", &rep);
        }
    });
}

fn start_realtime_shield_with(app: &AppHandle, engine: &Arc<AntivirusEngine>) {
    if let Ok(mut rt) = engine.realtime.lock() {
        if !rt.is_running() {
            let eng_ref = Arc::clone(engine);
            let app_rt = app.clone();
            rt.start(
                Arc::clone(&engine.db),
                Arc::clone(&engine.yara),
                Arc::clone(&engine.exclusions),
                Arc::clone(&engine.scan_cache),
                Arc::clone(&engine.yara_loaded_files),
                move |finding| {
                    let is_mal = finding.verdict == ThreatVerdict::Malicious;
                    eng_ref.record_threat(finding.clone());
                    let _ = app_rt.emit("threat-detected", &finding);
                    if is_mal {
                        spawn_threat_triggered_heal(app_rt.clone(), Arc::clone(&eng_ref));
                    }
                },
            );
        }
    }
}

fn start_ransomware_shield_with(app: &AppHandle, engine: &Arc<AntivirusEngine>) {
    let cfg = engine_core::ransomware::RansomwareConfig::load();
    if !cfg.enabled {
        return;
    }
    if let Ok(mut rw) = engine.ransomware.lock() {
        if !rw.status().enabled {
            let app_rw = app.clone();
            let _ = rw.enable(move |alert| {
                let _ = app_rw.emit("ransomware-alert", &alert);
            });
        }
    }
}

fn start_usb_guard_with(app: &AppHandle, engine: &Arc<AntivirusEngine>) {
    if let Ok(mut ug) = engine.usb_guard.lock() {
        let eng_start_app = app.clone();
        let eng_prog_app = app.clone();
        let eng_done_app = app.clone();
        let eng_threat_app = app.clone();
        let eng_ref = Arc::clone(engine);
        ug.start(
            Arc::clone(&engine.db),
            Arc::clone(&engine.yara),
            Arc::clone(&engine.eco),
            Arc::clone(&engine.scan_cache),
            Arc::clone(&engine.yara_loaded_files),
            move |root, label| {
                let _ = eng_start_app.emit(
                    "usb-scan-started",
                    serde_json::json!({ "root": root, "label": label }),
                );
            },
            move |progress| {
                let _ = eng_prog_app.emit("usb-scan-progress", &progress);
            },
            move |record| {
                let _ = eng_done_app.emit("usb-scan-completed", &record);
            },
            move |finding| {
                let is_mal = finding.verdict == ThreatVerdict::Malicious;
                eng_ref.record_threat(finding.clone());
                let _ = eng_threat_app.emit("threat-detected", &finding);
                if is_mal {
                    spawn_threat_triggered_heal(eng_threat_app.clone(), Arc::clone(&eng_ref));
                }
            },
        );
    }
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: ScanMode,
    paths: Vec<String>,
    auto_quarantine: bool,
) -> Result<ScanSummary, String> {
    let engine = Arc::clone(&state.engine);
    let target_paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    let app_handle = app.clone();

    let summary = tokio::task::spawn_blocking(move || {
        engine.run_scan(mode, target_paths, auto_quarantine, |progress: ScanProgress| {
            let _ = app_handle.emit("scan-progress", &progress);
        })
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;

    if summary.threats.iter().any(|t| t.verdict == ThreatVerdict::Malicious) {
        spawn_threat_triggered_heal(app, Arc::clone(&state.engine));
    }
    Ok(summary)
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.engine.cancel_active_scan();
}

#[tauri::command]
fn cancel_usb_scan(state: State<'_, AppState>) -> Result<(), String> {
    let ug = state
        .engine
        .usb_guard
        .lock()
        .map_err(|_| "USB guard lock poisoned".to_string())?;
    ug.cancel_active_scan();
    Ok(())
}

#[tauri::command]
fn run_eicar_self_test(state: State<'_, AppState>) -> Result<ScanSummary, String> {
    let eicar = engine_core::scanner::eicar_test_bytes();

    let db = state
        .engine
        .db
        .read()
        .map_err(|_| "DB lock poisoned".to_string())?;
    let yara = state
        .engine
        .yara
        .read()
        .map_err(|_| "YARA lock poisoned".to_string())?;

    let finding = engine_core::scanner::scan_bytes(
        PathBuf::from("eicar_self_test.com").as_path(),
        &eicar,
        db.as_ref(),
        &yara,
        false,
    );
    let mut threats = Vec::new();
    if let Some(f) = finding {
        state.engine.record_threat(f.clone());
        threats.push(f);
    }

    Ok(ScanSummary {
        mode: ScanMode::SingleFile,
        scanned_files: 1,
        bytes_scanned: eicar.len() as u64,
        duration_ms: 1,
        throughput_mb_s: 68.0,
        threats,
        cancelled: false,
    })
}

#[tauri::command]
fn set_realtime_shield(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
    auto_quarantine: bool,
) -> Result<bool, String> {
    {
        let mut rt = state
            .engine
            .realtime
            .lock()
            .map_err(|_| "Realtime lock poisoned".to_string())?;
        rt.set_auto_quarantine(auto_quarantine);
        if !enabled {
            rt.stop();
            return Ok(rt.is_running());
        }
    }
    start_realtime_shield_with(&app, &state.engine);
    let running = state
        .engine
        .realtime
        .lock()
        .map(|rt| rt.is_running())
        .unwrap_or(false);
    Ok(running)
}

#[tauri::command]
fn get_realtime_events(state: State<'_, AppState>) -> Result<(Vec<String>, Vec<RealtimeEvent>), String> {
    let rt = state
        .engine
        .realtime
        .lock()
        .map_err(|_| "Realtime lock poisoned".to_string())?;
    Ok((rt.watched_dirs(), rt.recent_events()))
}

#[tauri::command]
fn set_ransomware_shield(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<RansomwareStatus, String> {
    let mut rw = state
        .engine
        .ransomware
        .lock()
        .map_err(|_| "Ransomware lock poisoned".to_string())?;
    if enabled {
        let app_ref = app.clone();
        rw.enable(move |alert| {
            let _ = app_ref.emit("ransomware-alert", &alert);
        })
        .map_err(|e| e.to_string())?;
        let _ = engine_core::ransomware::RansomwareConfig { enabled: true }.save();
    } else {
        rw.disable();
        let _ = engine_core::ransomware::RansomwareConfig { enabled: false }.save();
    }
    Ok(rw.status())
}

#[tauri::command]
fn get_ransomware_status(state: State<'_, AppState>) -> Result<RansomwareStatus, String> {
    let rw = state
        .engine
        .ransomware
        .lock()
        .map_err(|_| "Ransomware lock poisoned".to_string())?;
    Ok(rw.status())
}

#[tauri::command]
fn list_processes() -> Vec<ProcessEntry> {
    process_guard::list_processes_with_risk()
}

#[tauri::command]
fn terminate_process(pid: u32) -> Result<(), String> {
    process_guard::terminate_process_by_pid(pid).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_connections(state: State<'_, AppState>) -> Result<Vec<NetworkConnectionEntry>, String> {
    let db = state
        .engine
        .db
        .read()
        .map_err(|_| "DB lock poisoned".to_string())?;
    Ok(network_shield::list_active_connections(db.as_ref()))
}

#[tauri::command]
fn block_ip(ip: String) -> Result<String, String> {
    network_shield::block_ip_in_firewall(&ip).map_err(|e| e.to_string())
}

#[tauri::command]
fn toggle_web_shield(state: State<'_, AppState>, enabled: bool) -> Result<WebShieldStatus, String> {
    let db = state
        .engine
        .db
        .read()
        .map_err(|_| "DB lock poisoned".to_string())?;
    network_shield::set_web_shield(enabled, db.as_ref()).map_err(|e| e.to_string())
}

#[tauri::command]
fn check_url_reputation(state: State<'_, AppState>, url: String) -> Result<UrlReputation, String> {
    let db = state
        .engine
        .db
        .read()
        .map_err(|_| "DB lock poisoned".to_string())?;
    Ok(db.check_url(&url))
}

#[tauri::command]
fn list_quarantine_items() -> Result<Vec<QuarantineEntry>, String> {
    quarantine::list_quarantine().map_err(|e| e.to_string())
}

#[tauri::command]
fn quarantine_target(path: String, threat_name: String, ai_score: f32) -> Result<QuarantineEntry, String> {
    quarantine::quarantine_file(PathBuf::from(&path).as_path(), &threat_name, ai_score)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_quarantine_item(id: String) -> Result<String, String> {
    quarantine::restore_entry(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_quarantine_item(id: String) -> Result<(), String> {
    quarantine::delete_entry(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn purge_quarantine() -> Result<usize, String> {
    quarantine::purge_all().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_autoruns() -> Vec<AutorunEntry> {
    hardening::list_autoruns()
}

#[tauri::command]
fn disable_autorun(name: String) -> Result<(), String> {
    hardening::disable_hkcu_autorun(&name).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_usb_drives() -> Vec<UsbDriveInfo> {
    hardening::list_removable_usb_drives()
}

#[tauri::command]
fn shred_target_file(path: String, passes: u8) -> Result<ShredReport, String> {
    hardening::shred_file(PathBuf::from(&path).as_path(), passes).map_err(|e| e.to_string())
}

#[tauri::command]
fn run_privacy_cleaner(dry_run: bool) -> CleanerReport {
    hardening::clean_temp_and_privacy(dry_run)
}

#[tauri::command]
fn set_eco_config(state: State<'_, AppState>, config: EcoConfig) -> Result<EcoConfig, String> {
    let mut guard = state
        .engine
        .eco
        .write()
        .map_err(|_| "Eco lock poisoned".to_string())?;
    *guard = config.clone();
    Ok(config)
}

#[tauri::command]
fn get_feeds_catalog() -> Vec<FeedDescriptor> {
    default_verified_feeds()
}

#[tauri::command]
async fn update_threat_db(state: State<'_, AppState>) -> Result<FeedUpdateReport, String> {
    use std::sync::atomic::Ordering;
    if state
        .engine
        .db_updating
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Синхронизация баз угроз уже выполняется".to_string());
    }
    struct DbUpdatingReset(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DbUpdatingReset {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let _reset = DbUpdatingReset(Arc::clone(&state.engine.db_updating));

    let mut db_clone = {
        let guard = state
            .engine
            .db
            .read()
            .map_err(|_| "DB lock poisoned".to_string())?;
        (**guard).clone()
    };
    let report = db_clone.update_from_feeds().await.map_err(|e| e.to_string())?;
    if network_shield::web_shield_status().enabled {
        let _ = network_shield::set_web_shield(true, &db_clone);
    }
    if let Ok(mut guard) = state.engine.db.write() {
        *guard = Arc::new(db_clone);
    }
    state.engine.reload_yara();
    Ok(report)
}

#[tauri::command]
fn set_cloud_keys(state: State<'_, AppState>, keys: CloudApiKeys) -> Result<(), String> {
    let mut guard = state
        .cloud_keys
        .write()
        .map_err(|_| "Cloud key lock poisoned".to_string())?;
    *guard = keys;
    Ok(())
}

#[tauri::command]
fn get_cloud_keys_status(state: State<'_, AppState>) -> CloudApiKeys {
    state
        .cloud_keys
        .read()
        .map(|k| CloudApiKeys {
            kaspersky_opentip: k.kaspersky_opentip.as_ref().map(|_| "configured".into()),
            virustotal: k.virustotal.as_ref().map(|_| "configured".into()),
            malwarebazaar: k.malwarebazaar.as_ref().map(|_| "configured".into()),
        })
        .unwrap_or_default()
}

#[tauri::command]
async fn cloud_hash_lookup(
    state: State<'_, AppState>,
    provider: String,
    sha256: String,
) -> Result<CloudLookupResult, String> {
    let keys = state
        .cloud_keys
        .read()
        .map_err(|_| "Cloud key lock poisoned".to_string())?
        .clone();
    match provider.as_str() {
        "kaspersky" => {
            let key = keys
                .kaspersky_opentip
                .ok_or_else(|| "Set Kaspersky OpenTIP API key in Settings first".to_string())?;
            query_kaspersky_opentip(&sha256, &key)
                .await
                .map_err(|e| e.to_string())
        }
        "virustotal" => {
            let key = keys
                .virustotal
                .ok_or_else(|| "Set VirusTotal API key in Settings first".to_string())?;
            query_virustotal(&sha256, &key)
                .await
                .map_err(|e| e.to_string())
        }
        "malwarebazaar" => {
            let key = keys
                .malwarebazaar
                .ok_or_else(|| "Set MalwareBazaar Auth-Key in Settings first".to_string())?;
            query_malwarebazaar(&sha256, &key)
                .await
                .map_err(|e| e.to_string())
        }
        _ => Err("Unknown cloud provider".into()),
    }
}

#[tauri::command]
async fn check_updates(custom_server_url: Option<String>) -> Result<UpdateCheckResult, String> {
    check_app_update(APP_VERSION, custom_server_url.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn dismiss_recent_threat(state: State<'_, AppState>, file_path: String) {
    state.engine.dismiss_threat(&file_path);
}

#[tauri::command]
async fn get_windows_security() -> Result<WindowsSecurityStatus, String> {
    tokio::task::spawn_blocking(hardening::get_windows_security_status)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn configure_defender_exclusions() -> Result<String, String> {
    tokio::task::spawn_blocking(hardening::add_defender_exclusions)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_elevated_autostart(enabled: bool) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || hardening::set_elevated_autostart(enabled))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_desktop_shortcut() -> Result<String, String> {
    tokio::task::spawn_blocking(hardening::create_desktop_shortcut)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_exclusions(state: State<'_, AppState>) -> Result<Vec<ExclusionItem>, String> {
    let guard = state
        .engine
        .exclusions
        .read()
        .map_err(|_| "Exclusions lock poisoned".to_string())?;
    Ok(guard.list_all())
}

#[tauri::command]
fn add_exclusion(
    state: State<'_, AppState>,
    value: String,
) -> Result<Vec<ExclusionItem>, String> {
    let mut guard = state
        .engine
        .exclusions
        .write()
        .map_err(|_| "Exclusions lock poisoned".to_string())?;
    guard.add_user_exclusion(&value).map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_exclusion(
    state: State<'_, AppState>,
    value: String,
) -> Result<Vec<ExclusionItem>, String> {
    let mut guard = state
        .engine
        .exclusions
        .write()
        .map_err(|_| "Exclusions lock poisoned".to_string())?;
    guard.remove_user_exclusion(&value).map_err(|e| e.to_string())
}

#[tauri::command]
fn open_windows_security() -> Result<(), String> {
    hardening::open_windows_security_settings().map_err(|e| e.to_string())
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    hardening::open_external_url(&url).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_auto_update_config(state: State<'_, AppState>) -> AutoUpdateConfig {
    state
        .update_config
        .read()
        .map(|c| c.clone())
        .unwrap_or_default()
}

#[tauri::command]
fn set_auto_update_config(
    state: State<'_, AppState>,
    config: AutoUpdateConfig,
) -> Result<AutoUpdateConfig, String> {
    config.save().map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.update_config.write() {
        *guard = config.clone();
    }
    Ok(config)
}

#[tauri::command]
async fn download_and_install_update(
    app: AppHandle,
    state: State<'_, AppState>,
    download_url: String,
    expected_sha256: Option<String>,
) -> Result<String, String> {
    let msg = download_and_apply_windows_update(&download_url, expected_sha256.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(mut rt) = state.engine.realtime.lock() {
        rt.stop();
    }
    if let Ok(mut rw) = state.engine.ransomware.lock() {
        rw.disable();
    }
    if let Ok(mut ug) = state.engine.usb_guard.lock() {
        ug.stop();
    }
    let app_ref = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        app_ref.exit(0);
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        std::process::exit(0);
    });
    Ok(msg)
}

#[tauri::command]
fn get_usb_guard_status(state: State<'_, AppState>) -> Result<UsbGuardStatus, String> {
    let ug = state
        .engine
        .usb_guard
        .lock()
        .map_err(|_| "USB guard lock poisoned".to_string())?;
    Ok(ug.status())
}

#[tauri::command]
fn set_usb_guard_config(
    state: State<'_, AppState>,
    config: UsbGuardConfig,
) -> Result<UsbGuardConfig, String> {
    let ug = state
        .engine
        .usb_guard
        .lock()
        .map_err(|_| "USB guard lock poisoned".to_string())?;
    ug.set_config(config).map_err(|e| e.to_string())
}

#[tauri::command]
fn unhide_usb_drive_files(root: String) -> Result<usize, String> {
    usb_guard::unhide_usb_worm_files(&root).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_windows_repair_status(state: State<'_, AppState>) -> WindowsRepairStatus {
    state.engine.windows_repair_status()
}

#[tauri::command]
fn set_auto_repair_config(
    state: State<'_, AppState>,
    config: AutoRepairConfig,
) -> Result<AutoRepairConfig, String> {
    config.save().map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.engine.repair_config.write() {
        *guard = config.clone();
    }
    Ok(config)
}

#[tauri::command]
async fn run_windows_health_check(
    state: State<'_, AppState>,
) -> Result<WindowsHealthReport, String> {
    let engine = Arc::clone(&state.engine);
    tokio::task::spawn_blocking(move || engine.run_windows_repair_pass(false, DeepRepairMode::None))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_windows_auto_repair(
    app: AppHandle,
    state: State<'_, AppState>,
    deep_os_repair: bool,
) -> Result<WindowsHealthReport, String> {
    let engine = Arc::clone(&state.engine);
    let deep = if deep_os_repair {
        DeepRepairMode::FullRestore
    } else {
        DeepRepairMode::None
    };
    let rep = tokio::task::spawn_blocking(move || engine.run_windows_repair_pass(true, deep))
        .await
        .map_err(|e| e.to_string())?;
    if rep.issues_repaired > 0 {
        let _ = app.emit("windows-repaired", &rep);
    }
    Ok(rep)
}

#[tauri::command]
fn get_logical_drives() -> Vec<LogicalDriveInfo> {
    hardening::list_all_logical_drives()
}

#[tauri::command]
async fn pick_folder(initial_dir: Option<String>) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || hardening::pick_folder_dialog(initial_dir.as_deref()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pick_file(initial_dir: Option<String>) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || hardening::pick_file_dialog(initial_dir.as_deref()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_self_defense_status(state: State<'_, AppState>) -> SelfDefenseStatus {
    let excl_tampered = state
        .engine
        .exclusions
        .read()
        .map(|e| e.tamper_detected)
        .unwrap_or(false);
    state.engine.self_defense.status(excl_tampered)
}

#[tauri::command]
fn run_asm_benchmark() -> serde_json::Value {
    let caps = engine_asm::detect_cpu_capabilities();
    let buf: Vec<u8> = (0..(16 * 1024 * 1024usize))
        .map(|i| ((i * 73 + 17) & 0xFF) as u8)
        .collect();
    let t0 = std::time::Instant::now();
    let entropy = engine_asm::fast_shannon_entropy(&buf);
    let dt_ent = t0.elapsed().as_secs_f64().max(0.0001);

    let t1 = std::time::Instant::now();
    let _ = engine_asm::scan_single_byte_xor(&buf, b"This program cannot be run");
    let dt_xor = t1.elapsed().as_secs_f64().max(0.0001);

    serde_json::json!({
        "cpu_brand": caps.cpu_brand,
        "avx2": caps.avx2,
        "sse42": caps.sse42,
        "asm_active": caps.asm_kernels_active,
        "entropy_sample": entropy,
        "entropy_mb_s": 16.0 / dt_ent,
        "xor_simd_mb_s": 16.0 / dt_xor,
    })
}

pub fn run() {
    let engine = Arc::new(AntivirusEngine::new());
    let update_cfg = Arc::new(RwLock::new(AutoUpdateConfig::load()));
    let app_state = AppState {
        engine: Arc::clone(&engine),
        cloud_keys: Arc::new(RwLock::new(CloudApiKeys::default())),
        update_config: Arc::clone(&update_cfg),
    };

    let bg_engine = Arc::clone(&engine);
    let bg_rt_engine = Arc::clone(&engine);
    let bg_heal_engine = Arc::clone(&engine);
    let bg_cfg_db = Arc::clone(&update_cfg);
    let bg_cfg_app = Arc::clone(&update_cfg);

    tauri::Builder::default()
        .manage(app_state)
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            // Check for any startup tampering with protected exclusions
            let excl_tampered = bg_rt_engine
                .exclusions
                .read()
                .map(|e| e.tamper_detected)
                .unwrap_or(false);
            if excl_tampered {
                let sd = bg_rt_engine.self_defense.status(true);
                let _ = app.emit("tamper-alert", &sd);
            }

            // Clean up stale artifacts left over from previous self-updates
            cleanup_stale_update_artifacts();

            // Auto-create/refresh Desktop shortcut so the user can reopen Unfit Venuzdonoa easily
            std::thread::spawn(|| {
                let _ = hardening::ensure_desktop_shortcut();
            });

            // Auto-start Real-Time File Shield, Ransomware Canary & USB Auto-Scanner in background so protection runs even when closed to tray
            start_realtime_shield_with(app.handle(), &bg_rt_engine);
            start_ransomware_shield_with(app.handle(), &bg_rt_engine);
            start_usb_guard_with(app.handle(), &bg_rt_engine);

            // Background Lossless Windows Self-Healing Watchdog
            let app_heal = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                loop {
                    let cfg = bg_heal_engine
                        .repair_config
                        .read()
                        .map(|c| c.clone())
                        .unwrap_or_default();
                    if cfg.enabled && cfg.auto_fix_registry_and_shell {
                        let eng = Arc::clone(&bg_heal_engine);
                        if let Ok(rep) = tokio::task::spawn_blocking(move || {
                            eng.run_windows_repair_pass(true, DeepRepairMode::None)
                        })
                        .await
                        {
                            if rep.issues_repaired > 0 {
                                let _ = app_heal.emit("windows-repaired", &rep);
                            }
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                }
            });

            // If launched at Windows logon via `--tray` / `--minimized`, start quietly in tray
            if std::env::args().any(|a| a == "--tray" || a == "--minimized") {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }

            // Background Threat DB Auto-Updater
            let app_db = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                loop {
                    let cfg = bg_cfg_db.read().map(|c| c.clone()).unwrap_or_default();
                    if cfg.auto_db_update {
                        let needs_sync = {
                            bg_engine
                                .db
                                .read()
                                .ok()
                                .map(|d| match d.last_updated.as_deref() {
                                    None => true,
                                    Some(ts) => chrono::DateTime::parse_from_rfc3339(ts)
                                        .map(|dt| {
                                            let age_hrs = (chrono::Utc::now()
                                                - dt.with_timezone(&chrono::Utc))
                                            .num_hours();
                                            age_hrs >= (cfg.db_interval_hours.max(1) as i64)
                                        })
                                        .unwrap_or(true),
                                })
                                .unwrap_or(false)
                        };
                        if needs_sync
                            && bg_engine
                                .db_updating
                                .compare_exchange(
                                    false,
                                    true,
                                    std::sync::atomic::Ordering::SeqCst,
                                    std::sync::atomic::Ordering::SeqCst,
                                )
                                .is_ok()
                        {
                            struct BgReset(Arc<std::sync::atomic::AtomicBool>);
                            impl Drop for BgReset {
                                fn drop(&mut self) {
                                    self.0.store(false, std::sync::atomic::Ordering::SeqCst);
                                }
                            }
                            let _bg_reset = BgReset(Arc::clone(&bg_engine.db_updating));
                            let maybe_clone = bg_engine.db.read().ok().map(|d| (**d).clone());
                            if let Some(mut db_clone) = maybe_clone {
                                if let Ok(report) = db_clone.update_from_feeds().await {
                                    if network_shield::web_shield_status().enabled {
                                        let _ = network_shield::set_web_shield(true, &db_clone);
                                    }
                                    if let Ok(mut w) = bg_engine.db.write() {
                                        *w = Arc::new(db_clone);
                                    }
                                    bg_engine.reload_yara();
                                    let _ = app_db.emit("db-auto-updated", &report);
                                }
                            }
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1800)).await;
                }
            });

            // Background App Update Checker
            let app_upd = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(8)).await;
                loop {
                    let cfg = bg_cfg_app.read().map(|c| c.clone()).unwrap_or_default();
                    if cfg.auto_app_check {
                        if let Ok(res) =
                            check_app_update(APP_VERSION, cfg.custom_server_url.as_deref()).await
                        {
                            if res.update_available {
                                let _ = app_upd.emit("app-update-available", &res);
                            }
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(43200)).await;
                }
            });

            let open_i = MenuItem::with_id(app, "open", "Открыть Unfit Venuzdonoa", true, None::<&str>)?;
            let rt_i = MenuItem::with_id(
                app,
                "toggle_rt",
                "Вкл / Выкл Real-Time защиту",
                true,
                None::<&str>,
            )?;
            let quit_i = MenuItem::with_id(app, "quit", "Выйти полностью", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_i, &rt_i, &quit_i])?;

            if let Some(icon) = app.default_window_icon().cloned() {
                let _tray = TrayIconBuilder::with_id("unfit-venuzdonoa-tray")
                    .icon(icon)
                    .menu(&menu)
                    .tooltip("Unfit Venuzdonoa — Защита активна в фоне")
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "open" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.unminimize();
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "toggle_rt" => {
                            let state = app.state::<AppState>();
                            let was_running = state
                                .engine
                                .realtime
                                .lock()
                                .map(|rt| rt.is_running())
                                .unwrap_or(false);
                            if was_running {
                                if let Ok(mut rt) = state.engine.realtime.lock() {
                                    rt.stop();
                                }
                            } else {
                                start_realtime_shield_with(app, &state.engine);
                            }
                            let now_running = state
                                .engine
                                .realtime
                                .lock()
                                .map(|rt| rt.is_running())
                                .unwrap_or(false);
                            let _ = app.emit("tray-state-changed", now_running);
                        }
                        "quit" => {
                            let state = app.state::<AppState>();
                            if let Ok(mut rt) = state.engine.realtime.lock() {
                                rt.stop();
                            }
                            if let Ok(mut rw) = state.engine.ransomware.lock() {
                                rw.disable();
                            }
                            if let Ok(mut ug) = state.engine.usb_guard.lock() {
                                ug.stop();
                            }
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        let show_main = matches!(
                            event,
                            TrayIconEvent::Click {
                                button: MouseButton::Left,
                                button_state: MouseButtonState::Up,
                                ..
                            } | TrayIconEvent::DoubleClick {
                                button: MouseButton::Left,
                                ..
                            }
                        );
                        if show_main {
                            let app = tray.app_handle();
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.unminimize();
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                    })
                    .build(app)?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_overview,
            start_scan,
            cancel_scan,
            run_eicar_self_test,
            set_realtime_shield,
            get_realtime_events,
            set_ransomware_shield,
            get_ransomware_status,
            list_processes,
            terminate_process,
            list_connections,
            block_ip,
            toggle_web_shield,
            check_url_reputation,
            list_quarantine_items,
            quarantine_target,
            restore_quarantine_item,
            delete_quarantine_item,
            purge_quarantine,
            get_autoruns,
            disable_autorun,
            get_usb_drives,
            shred_target_file,
            run_privacy_cleaner,
            set_eco_config,
            get_feeds_catalog,
            update_threat_db,
            set_cloud_keys,
            get_cloud_keys_status,
            cloud_hash_lookup,
            check_updates,
            dismiss_recent_threat,
            get_windows_security,
            configure_defender_exclusions,
            toggle_elevated_autostart,
            create_desktop_shortcut,
            open_windows_security,
            open_external_url,
            get_auto_update_config,
            set_auto_update_config,
            download_and_install_update,
            list_exclusions,
            add_exclusion,
            remove_exclusion,
            get_usb_guard_status,
            set_usb_guard_config,
            cancel_usb_scan,
            unhide_usb_drive_files,
            get_windows_repair_status,
            set_auto_repair_config,
            run_windows_health_check,
            run_windows_auto_repair,
            get_logical_drives,
            pick_folder,
            pick_file,
            get_self_defense_status,
            run_asm_benchmark,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Unfit Venuzdonoa Tauri application");
}
