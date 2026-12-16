//! Premium Hardening & Optimization Toolkit:
//! - Startup / Autoruns Inspector & Disabler
//! - USB / Removable Drive Monitor & Scanner
//! - DoD 5220.22-M Secure File Shredder
//! - Privacy & Temp Cleaner
//! - System Health & Eco-Core Telemetry

use anyhow::{anyhow, Result};
use engine_asm::{detect_cpu_capabilities, CpuCapabilities};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessesToUpdate, System};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutorunEntry {
    pub id: String,
    pub hive: String,
    pub name: String,
    pub command: String,
    pub suspicious: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbDriveInfo {
    pub root: String,
    pub label: String,
    pub has_autorun_inf: bool,
    pub suspicious_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogicalDriveInfo {
    pub root: String,
    pub label: String,
    pub drive_type: String,
    pub total_gb: f64,
    pub free_gb: f64,
    pub is_removable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShredReport {
    pub path: String,
    pub bytes_shredded: u64,
    pub passes: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanerReport {
    pub scanned_files: usize,
    pub deleted_files: usize,
    pub reclaimed_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemHealth {
    pub cpu_caps: CpuCapabilities,
    pub total_ram_mb: u64,
    pub used_ram_mb: u64,
    pub app_ram_mb: f64,
    pub process_count: usize,
    pub is_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsSecurityStatus {
    pub is_admin: bool,
    pub registered_antiviruses: Vec<String>,
    pub defender_realtime_enabled: Option<bool>,
    pub elevated_autostart_enabled: bool,
    pub defender_exclusions_configured: bool,
    pub desktop_shortcut_exists: bool,
    pub note: String,
}

pub fn list_autoruns() -> Vec<AutorunEntry> {
    let mut entries = Vec::new();
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;

        for (hive_name, root_key) in [
            ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
            ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
        ] {
            if let Ok(sub) = root_key.open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_READ,
            ) {
                for item in sub.enum_values().flatten() {
                    let (name, val) = item;
                    let cmd = val.to_string();
                    let (suspicious, reason) = evaluate_autorun(&cmd);
                    entries.push(AutorunEntry {
                        id: format!("{hive_name}::{name}"),
                        hive: hive_name.into(),
                        name,
                        command: cmd,
                        suspicious,
                        reason,
                    });
                }
            }
        }
    }
    entries.sort_by(|a, b| b.suspicious.cmp(&a.suspicious));
    entries
}

fn evaluate_autorun(cmd: &str) -> (bool, Option<String>) {
    let low = cmd.to_ascii_lowercase();
    if low.contains("\\temp\\") || low.contains("\\users\\public\\") {
        return (true, Some("Auto-starts from Temp/Public folder".into()));
    }
    if low.contains("powershell") || low.contains("mshta") || low.contains("wscript") {
        return (true, Some("Script interpreter in Windows Startup".into()));
    }
    if low.contains("rundll32") && low.contains("\\appdata\\") {
        return (true, Some("rundll32 persistence in AppData".into()));
    }
    (false, None)
}

pub fn disable_hkcu_autorun(name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_ALL_ACCESS};
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let run = hkcu
            .open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_ALL_ACCESS,
            )
            .map_err(|e| anyhow!("Cannot open HKCU Run key: {e}"))?;
        let val: String = run
            .get_value(name)
            .map_err(|_| anyhow!("Startup entry '{name}' not found in HKCU"))?;
        if let Ok((bak, _)) = hkcu.create_subkey(r"Software\UnfitVenuzdonoa\DisabledAutoruns") {
            let _ = bak.set_value(name, &val);
        }
        run.delete_value(name)?;
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Err(anyhow!("Autorun management only supported on Windows"))
    }
}

pub fn list_removable_usb_drives() -> Vec<UsbDriveInfo> {
    let mut drives = Vec::new();
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
        const DRIVE_REMOVABLE: u32 = 2;

        for letter in b'D'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            let wide: Vec<u16> = Path::new(&root)
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if dtype == DRIVE_REMOVABLE {
                let has_autorun_inf = Path::new(&root).join("autorun.inf").exists();
                let mut suspicious_files = Vec::new();
                if let Ok(rd) = fs::read_dir(&root) {
                    for entry in rd.flatten() {
                        let fname = entry.file_name().to_string_lossy().to_string();
                        let low = fname.to_ascii_lowercase();
                        if low == "autorun.inf"
                            || low.ends_with(".vbs")
                            || low.ends_with(".hta")
                            || low.ends_with(".scr")
                        {
                            suspicious_files.push(fname);
                        }
                    }
                }
                drives.push(UsbDriveInfo {
                    label: crate::usb_guard::get_volume_label(&root),
                    root,
                    has_autorun_inf,
                    suspicious_files,
                });
            }
        }
    }
    drives
}

pub fn list_all_logical_drives() -> Vec<LogicalDriveInfo> {
    let mut drives = Vec::new();
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
        };

        const DRIVE_REMOVABLE: u32 = 2;
        const DRIVE_FIXED: u32 = 3;
        const DRIVE_REMOTE: u32 = 4;
        const DRIVE_CDROM: u32 = 5;

        let mask = unsafe { GetLogicalDrives() };
        for idx in 2u32..=25u32 {
            if (mask & (1u32 << idx)) == 0 {
                continue;
            }
            let letter = (b'A' + idx as u8) as char;
            let root = format!("{letter}:\\");
            if !Path::new(&root).exists() {
                continue;
            }
            let wide: Vec<u16> = Path::new(&root)
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
            let (drive_type, is_removable) = match dtype {
                DRIVE_REMOVABLE => ("USB / Съемный".to_string(), true),
                DRIVE_FIXED => ("Локальный диск".to_string(), false),
                DRIVE_CDROM => ("CD/DVD".to_string(), true),
                DRIVE_REMOTE => ("Сетевой диск".to_string(), false),
                _ => ("Другой том".to_string(), false),
            };

            let mut free_avail = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            let ok = unsafe {
                GetDiskFreeSpaceExW(
                    wide.as_ptr(),
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                )
            };
            let (total_gb, free_gb) = if ok != 0 {
                let div = 1024.0 * 1024.0 * 1024.0;
                (total_bytes as f64 / div, free_avail as f64 / div)
            } else {
                (0.0, 0.0)
            };

            drives.push(LogicalDriveInfo {
                label: crate::usb_guard::get_volume_label(&root),
                root,
                drive_type,
                total_gb,
                free_gb,
                is_removable,
            });
        }
    }
    drives
}

/// Securely overwrite file contents using DoD 5220.22-M (3 or 7 passes) before deleting.
pub fn shred_file(path: &Path, passes: u8) -> Result<ShredReport> {
    if !path.exists() || !path.is_file() {
        return Err(anyhow!("Target file not found: {}", path.display()));
    }
    let meta = fs::metadata(path)?;
    let size = meta.len();
    let total_passes = passes.clamp(1, 7);

    if size > 0 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        let chunk_size = 65_536usize;
        let mut buf = vec![0u8; chunk_size];

        for pass in 0..total_passes {
            use std::io::Seek;
            file.seek(std::io::SeekFrom::Start(0))?;
            let mut remaining = size;
            while remaining > 0 {
                let n = (remaining as usize).min(chunk_size);
                match pass % 3 {
                    0 => buf[..n].fill(0x00),
                    1 => buf[..n].fill(0xFF),
                    _ => rand::thread_rng().fill_bytes(&mut buf[..n]),
                }
                file.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            file.sync_all()?;
        }
    }

    fs::remove_file(path)?;
    Ok(ShredReport {
        path: path.to_string_lossy().to_string(),
        bytes_shredded: size,
        passes: total_passes,
    })
}

/// Audit or clean `%TEMP%` and Windows Error Reporting caches safely.
pub fn clean_temp_and_privacy(dry_run: bool) -> CleanerReport {
    let mut dirs: Vec<PathBuf> = Vec::new();
    dirs.push(std::env::temp_dir());
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local);
        for sub in [r"CrashDumps", r"Microsoft\Windows\WER\ReportArchive"] {
            let p = base.join(sub);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }

    let mut scanned = 0usize;
    let mut deleted = 0usize;
    let mut bytes = 0u64;

    for dir in dirs {
        for entry in WalkDir::new(dir).max_depth(3).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let norm = p.to_string_lossy().to_ascii_lowercase();
            if norm.contains("unfitvenuzdonoa") {
                continue;
            }
            scanned += 1;
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if dry_run {
                bytes += len;
            } else if fs::remove_file(p).is_ok() {
                deleted += 1;
                bytes += len;
            }
        }
    }

    CleanerReport {
        scanned_files: scanned,
        deleted_files: deleted,
        reclaimed_mb: (bytes as f64) / (1024.0 * 1024.0),
    }
}

pub fn get_system_health() -> SystemHealth {
    let mut sys = System::new_all();
    sys.refresh_memory();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let pid = sysinfo::get_current_pid().ok();
    let app_ram_mb = pid
        .and_then(|p| sys.process(p))
        .map(|pr| (pr.memory() as f64) / (1024.0 * 1024.0))
        .unwrap_or(0.0);

    SystemHealth {
        cpu_caps: detect_cpu_capabilities(),
        total_ram_mb: sys.total_memory() / (1024 * 1024),
        used_ram_mb: sys.used_memory() / (1024 * 1024),
        app_ram_mb,
        process_count: sys.processes().len(),
        is_admin: check_is_admin(),
    }
}

fn check_is_admin() -> bool {
    crate::trust::is_process_elevated()
}

#[cfg(windows)]
fn run_powershell_hidden(script: &str) -> Result<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(anyhow!(if err.is_empty() {
            "PowerShell command returned non-zero status".to_string()
        } else {
            err
        }))
    }
}

pub fn get_windows_security_status() -> WindowsSecurityStatus {
    let is_admin = check_is_admin();
    #[cfg(windows)]
    {
        let av_raw = run_powershell_hidden(
            "(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object -ExpandProperty displayName) -join '|'",
        )
        .unwrap_or_default();
        let registered_antiviruses: Vec<String> = av_raw
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();

        let mp_raw = run_powershell_hidden(
            "(Get-MpComputerStatus -ErrorAction SilentlyContinue).RealTimeProtectionEnabled",
        )
        .ok();
        let defender_realtime_enabled = match mp_raw.as_deref() {
            Some(s) if s.eq_ignore_ascii_case("True") => Some(true),
            Some(s) if s.eq_ignore_ascii_case("False") => Some(false),
            _ => None,
        };

        let elevated_autostart_enabled = {
            use std::os::windows::process::CommandExt;
            std::process::Command::new("schtasks")
                .args(["/Query", "/TN", "UnfitVenuzdonoaGuard"])
                .creation_flags(0x0800_0000)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };

        let candidate_paths = defender_candidate_paths();
        let paths_ps = format_ps_path_array(&candidate_paths);
        let check_script = build_defender_exclusions_check_script(&paths_ps);
        let defender_exclusions_configured = run_powershell_hidden(&check_script)
            .map(|s| s.trim().eq_ignore_ascii_case("TRUE"))
            .unwrap_or(false);

        let desktop_shortcut_exists = desktop_shortcut_exists();

        WindowsSecurityStatus {
            is_admin,
            registered_antiviruses,
            defender_realtime_enabled,
            elevated_autostart_enabled,
            defender_exclusions_configured,
            desktop_shortcut_exists,
            note: "Официальная регистрация в Центре безопасности Windows (WSC) требует драйвера с подписью Microsoft MVI/ELAM. Вы можете добавить исключения Defender, включить автозапуск с правами Администратора или открыть настройки Безопасности Windows.".into(),
        }
    }
    #[cfg(not(windows))]
    {
        WindowsSecurityStatus {
            is_admin,
            registered_antiviruses: vec![],
            defender_realtime_enabled: None,
            elevated_autostart_enabled: false,
            defender_exclusions_configured: false,
            desktop_shortcut_exists: false,
            note: "Windows Security Center integration is Windows-only.".into(),
        }
    }
}

fn defender_candidate_paths() -> Vec<String> {
    let data_dir = threat_db::app_data_dir();
    let _ = fs::create_dir_all(&data_dir);

    let mut candidate_paths = vec![data_dir.to_string_lossy().to_string()];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidate_paths.push(dir.to_string_lossy().to_string());
        }
    }
    for z in [r"C:\UnfitZapret", r"C:\Program Files\UnfitZapret"] {
        if Path::new(z).exists() {
            candidate_paths.push(z.to_string());
        }
    }
    candidate_paths.sort();
    candidate_paths.dedup();
    candidate_paths
}

fn format_ps_path_array(paths: &[String]) -> String {
    paths
        .iter()
        .map(|p| format!("'{}'", p.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn add_defender_exclusions() -> Result<String> {
    #[cfg(windows)]
    {
        if !check_is_admin() {
            return Err(anyhow!(
                "Требуются права Администратора! Перезапустите Unfit Venuzdonoa от имени Администратора."
            ));
        }

        let candidate_paths = defender_candidate_paths();
        let paths_ps = format_ps_path_array(&candidate_paths);

        let script = build_defender_exclusions_script(&paths_ps);

        let out = run_powershell_hidden(&script)?;
        if out.trim() == "DEFENDER_INACTIVE" {
            return Ok(
                "Служба Windows Defender неактивна (управляется сторонним АВ). Исключения Unfit-Zapret активны внутри Unfit Venuzdonoa."
                    .into(),
            );
        }
        Ok(format!(
            "Исключения Windows Defender применены для Unfit Venuzdonoa и Unfit-Zapret ({}).",
            candidate_paths.join(", ")
        ))
    }
    #[cfg(not(windows))]
    {
        Err(anyhow!("Windows Defender exclusions only supported on Windows"))
    }
}

pub const DESKTOP_SHORTCUT_NAME: &str = "Unfit Venuzdonoa.lnk";

fn resolve_desktop_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(raw) = run_powershell_hidden("[Environment]::GetFolderPath('Desktop')") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_dir() {
                    return Some(p);
                }
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(profile).join("Desktop");
            if p.is_dir() {
                return Some(p);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn desktop_shortcut_path() -> Option<PathBuf> {
    resolve_desktop_dir().map(|d| d.join(DESKTOP_SHORTCUT_NAME))
}

pub fn desktop_shortcut_exists() -> bool {
    desktop_shortcut_path()
        .map(|p| p.is_file())
        .unwrap_or(false)
}

fn build_desktop_shortcut_script(lnk_path: &str, exe_path: &str, work_dir: &str) -> String {
    let lnk = lnk_path.replace('\'', "''");
    let exe = exe_path.replace('\'', "''");
    let dir = work_dir.replace('\'', "''");
    format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $s = $ws.CreateShortcut('{lnk}'); \
         $s.TargetPath = '{exe}'; \
         $s.WorkingDirectory = '{dir}'; \
         $s.IconLocation = '{exe},0'; \
         $s.Description = 'Unfit Venuzdonoa — Антивирус и EDR'; \
         $s.Save(); \
         Write-Output 'SHORTCUT_OK'"
    )
}

pub fn create_shortcut_at(lnk_path: &Path, exe_path: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        if let Some(parent) = lnk_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let work_dir = exe_path
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| r"C:\".to_string());
        let script = build_desktop_shortcut_script(
            &lnk_path.to_string_lossy(),
            &exe_path.to_string_lossy(),
            &work_dir,
        );
        run_powershell_hidden(&script)?;
        if !lnk_path.is_file() {
            return Err(anyhow!(
                "Файл ярлыка не найден после создания: {}",
                lnk_path.display()
            ));
        }
        Ok(lnk_path.to_string_lossy().to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = (lnk_path, exe_path);
        Err(anyhow!("Desktop shortcuts are Windows-only"))
    }
}

pub fn create_desktop_shortcut() -> Result<String> {
    let lnk = desktop_shortcut_path()
        .ok_or_else(|| anyhow!("Не удалось определить папку Рабочего стола"))?;
    let exe = std::env::current_exe()?;
    create_shortcut_at(&lnk, &exe)?;
    Ok(format!("Ярлык создан на рабочем столе: {}", lnk.display()))
}

pub fn ensure_desktop_shortcut() -> Result<bool> {
    let Some(desktop) = resolve_desktop_dir() else {
        return Ok(false);
    };
    let exe = std::env::current_exe()?;
    if let Some(exe_dir) = exe.parent() {
        let same_dir = exe_dir
            .to_string_lossy()
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(desktop.to_string_lossy().trim_end_matches('\\'));
        if same_dir {
            return Ok(false);
        }
    }
    let lnk = desktop.join(DESKTOP_SHORTCUT_NAME);
    create_shortcut_at(&lnk, &exe)?;
    Ok(true)
}

pub fn set_elevated_autostart(enabled: bool) -> Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if enabled {
            let exe = std::env::current_exe()?
                .to_string_lossy()
                .to_string();
            let tr = format!("\"{exe}\" --tray");
            let out = std::process::Command::new("schtasks")
                .args([
                    "/Create",
                    "/TN",
                    "UnfitVenuzdonoaGuard",
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "HIGHEST",
                    "/F",
                    "/TR",
                    &tr,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(anyhow!("Не удалось создать задачу автозапуска: {err}"));
            }
            Ok(true)
        } else {
            let _ = std::process::Command::new("schtasks")
                .args(["/Delete", "/TN", "UnfitVenuzdonoaGuard", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            Ok(false)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err(anyhow!("Task Scheduler integration only supported on Windows"))
    }
}

#[cfg(windows)]
fn run_powershell_sta_hidden(script: &str) -> Result<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(anyhow!(if err.is_empty() {
            "PowerShell STA dialog returned non-zero status".to_string()
        } else {
            err
        }))
    }
}

fn resolve_initial_dir_hint(initial_dir: Option<&str>) -> Option<String> {
    let raw = initial_dir?.trim();
    if raw.is_empty() {
        return None;
    }
    let p = Path::new(raw);
    if p.is_dir() {
        Some(p.to_string_lossy().to_string())
    } else if p.is_file() {
        p.parent().map(|d| d.to_string_lossy().to_string())
    } else {
        None
    }
}

pub fn pick_folder_dialog(initial_dir: Option<&str>) -> Result<Option<String>> {
    #[cfg(windows)]
    {
        let init_line = resolve_initial_dir_hint(initial_dir)
            .map(|d| format!("$dlg.InitialDirectory = '{}'", d.replace('\'', "''")))
            .unwrap_or_default();
        let script = format!(
            r#"Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.ValidateNames = $false
$dlg.CheckFileExists = $false
$dlg.CheckPathExists = $true
$dlg.FileName = 'Выбрать эту папку'
$dlg.Title = 'Выберите папку или диск для проверки'
{init_line}
if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {{
    if (Test-Path -LiteralPath $dlg.FileName -PathType Container) {{
        Write-Output $dlg.FileName
    }} else {{
        Write-Output (Split-Path -Parent $dlg.FileName)
    }}
}}
$owner.Dispose()"#
        );
        let out = run_powershell_sta_hidden(&script)?;
        if out.is_empty() {
            Ok(None)
        } else {
            Ok(Some(out))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = initial_dir;
        Ok(None)
    }
}

pub fn pick_file_dialog(initial_dir: Option<&str>) -> Result<Option<String>> {
    #[cfg(windows)]
    {
        let init_line = resolve_initial_dir_hint(initial_dir)
            .map(|d| format!("$dlg.InitialDirectory = '{}'", d.replace('\'', "''")))
            .unwrap_or_default();
        let script = format!(
            r#"Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Filter = 'Все файлы (*.*)|*.*'
$dlg.Title = 'Выберите файл для проверки'
{init_line}
if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {{
    Write-Output $dlg.FileName
}}
$owner.Dispose()"#
        );
        let out = run_powershell_sta_hidden(&script)?;
        if out.is_empty() {
            Ok(None)
        } else {
            Ok(Some(out))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = initial_dir;
        Ok(None)
    }
}

#[cfg(windows)]
fn shell_open_uri(uri: &str) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    let op: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
    let target: Vec<u16> = std::ffi::OsStr::new(uri)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let res = unsafe {
        ShellExecuteW(
            core::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    if res <= 32 {
        return Err(anyhow!("ShellExecuteW failed with code {res}"));
    }
    Ok(())
}

pub fn open_windows_security_settings() -> Result<()> {
    #[cfg(windows)]
    {
        shell_open_uri("windowsdefender://threatsettings")
    }
    #[cfg(not(windows))]
    {
        Err(anyhow!("Windows Security settings only supported on Windows"))
    }
}

pub fn open_external_url(url: &str) -> Result<()> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(anyhow!("Only http/https URLs are permitted"));
    }
    #[cfg(windows)]
    {
        shell_open_uri(trimmed)
    }
    #[cfg(not(windows))]
    {
        Err(anyhow!("URL launch only implemented on Windows"))
    }
}

pub fn build_defender_exclusions_script(paths_ps: &str) -> String {
    format!(
        r#"$svc = Get-Service WinDefend -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') {{
    Write-Output "DEFENDER_INACTIVE"
    exit 0
}}
$paths = @({paths_ps})
$procs = @('Unfit-Venuzdonoa.exe','Unfit-Venuzdonoa-College.exe','unfit-cli.exe','Unfit-Zapret.exe','winws.exe','winws2.exe')
$added = 0
$errs = @()
foreach ($p in $paths) {{
    if (Test-Path -LiteralPath $p) {{
        try {{ Add-MpPreference -ExclusionPath $p -ErrorAction Stop; $added++ }}
        catch {{ $errs += $_.Exception.Message }}
    }}
}}
foreach ($pr in $procs) {{
    try {{ Add-MpPreference -ExclusionProcess $pr -ErrorAction Stop }}
    catch {{}}
}}
$cur = (Get-MpPreference -ErrorAction SilentlyContinue).ExclusionPath
$verified = 0
if ($cur) {{
    foreach ($p in $paths) {{
        if ($cur -contains $p) {{ $verified++ }}
    }}
}}
if ($verified -gt 0 -or $added -gt 0) {{
    Write-Output "OK|$added|$verified"
}} else {{
    $msg = ($errs | Select-Object -Unique) -join '; '
    Write-Error "Не удалось добавить исключения Defender ($msg)"
    exit 1
}}"#
    )
}

pub fn build_defender_exclusions_check_script(paths_ps: &str) -> String {
    format!(
        r#"$paths = @({paths_ps})
$pref = Get-MpPreference -ErrorAction SilentlyContinue
if (-not $pref) {{
    Write-Output "FALSE"
    exit 0
}}
$curPaths = @($pref.ExclusionPath | Where-Object {{ $_ }} | ForEach-Object {{ $_.ToString().TrimEnd('\').ToLowerInvariant() }})
$curProcs = @($pref.ExclusionProcess | Where-Object {{ $_ }} | ForEach-Object {{ $_.ToString().ToLowerInvariant() }})
$found = $false
foreach ($p in $paths) {{
    $norm = $p.TrimEnd('\').ToLowerInvariant()
    if ($curPaths -contains $norm) {{
        $found = $true
        break
    }}
}}
if (-not $found) {{
    foreach ($pr in @('unfit-venuzdonoa.exe','unfit-venuzdonoa-college.exe')) {{
        if ($curProcs -contains $pr) {{
            $found = $true
            break
        }}
    }}
}}
if ($found) {{ Write-Output "TRUE" }} else {{ Write-Output "FALSE" }}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_defender_script_has_no_colon_var_bug() {
        let s = build_defender_exclusions_script(r"'C:\UnfitZapret'");
        assert!(!s.contains("$added:"));
        assert!(!s.contains("$verified:"));
        assert!(s.contains("OK|$added|$verified"));
    }

    #[test]
    fn test_defender_check_script_syntax_markers() {
        let s = build_defender_exclusions_check_script(r"'C:\UnfitZapret'");
        assert!(s.contains("Get-MpPreference"));
        assert!(s.contains(r#"Write-Output "TRUE""#));
        assert!(s.contains(r#"Write-Output "FALSE""#));
        assert!(!s.contains("$found:"));
    }

    #[test]
    fn test_shred_file_deletes_and_reports() {
        let tmp = std::env::temp_dir().join("uv_shred_test.bin");
        fs::write(&tmp, vec![0xAAu8; 4096]).unwrap();
        let rep = shred_file(&tmp, 3).unwrap();
        assert_eq!(rep.bytes_shredded, 4096);
        assert_eq!(rep.passes, 3);
        assert!(!tmp.exists());
    }

    #[cfg(windows)]
    #[test]
    fn test_list_all_logical_drives_includes_c() {
        let drives = list_all_logical_drives();
        assert!(
            drives.iter().any(|d| d.root.eq_ignore_ascii_case(r"C:\") && d.total_gb > 0.0),
            "Expected C:\\ logical drive with positive capacity"
        );
    }

    #[test]
    fn test_desktop_shortcut_script_escaping_and_fields() {
        let script = build_desktop_shortcut_script(
            r"C:\Users\O'Brien\Desktop\Unfit Venuzdonoa.lnk",
            r"C:\Program Files\Unfit'App\Unfit-Venuzdonoa.exe",
            r"C:\Program Files\Unfit'App",
        );
        assert!(script.contains("New-Object -ComObject WScript.Shell"));
        assert!(script.contains("CreateShortcut('C:\\Users\\O''Brien\\Desktop\\Unfit Venuzdonoa.lnk')"));
        assert!(script.contains("$s.TargetPath = 'C:\\Program Files\\Unfit''App\\Unfit-Venuzdonoa.exe'"));
        assert!(script.contains("$s.WorkingDirectory = 'C:\\Program Files\\Unfit''App'"));
        assert!(script.contains("$s.IconLocation = 'C:\\Program Files\\Unfit''App\\Unfit-Venuzdonoa.exe,0'"));
        assert!(script.contains("$s.Save()"));
    }

    #[cfg(windows)]
    #[test]
    fn test_create_shortcut_in_temp_dir() {
        let lnk = std::env::temp_dir().join(format!(
            "uv_shortcut_test_{}.lnk",
            std::process::id()
        ));
        let _ = fs::remove_file(&lnk);
        let exe = std::env::current_exe().unwrap();
        let created = create_shortcut_at(&lnk, &exe).unwrap();
        assert_eq!(PathBuf::from(&created), lnk);
        assert!(lnk.is_file());
        assert!(fs::metadata(&lnk).unwrap().len() > 0);
        let _ = fs::remove_file(&lnk);
    }
}
