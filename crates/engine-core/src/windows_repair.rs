//! Lossless Automatic Windows Self-Healing & System Integrity Repair:
//! Repairs malware-inflicted OS sabotage WITHOUT touching user documents, photos, profiles, or installed apps:
//! 1. Malware Policy Lockouts (`DisableTaskMgr`, `DisableRegistryTools`, `DisableCMD`, `NoControlPanel`, `NoFolderOptions`, `DisableSR`, etc.)
//! 2. Winlogon `Shell` & `Userinit` hijacks
//! 3. IFEO (`Image File Execution Options`) `Debugger` hijacks for critical Windows utilities
//! 4. `.exe` / `exefile` shell open command association hijacks
//! 5. Windows `hosts` file security/OS domain hijacks (while preserving Unfit Venuzdonoa Web Shield & custom entries)
//! 6. Missing `explorer.exe` shell recovery
//! 7. Optional non-destructive OS component store & system file repair (`DISM /RestoreHealth` + `sfc /scannow`)

use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use threat_db::app_data_dir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeepRepairMode {
    /// Registry, Shell, IFEO, .exe association, hosts, and Explorer shell check only (~<100ms).
    None,
    /// Runs fast `DISM /CheckHealth`; ONLY runs `RestoreHealth` + `sfc /scannow` if corruption is detected.
    CheckAndRepairIfCorrupt,
    /// Full manual non-destructive OS file repair (`DISM /RestoreHealth` + `sfc /scannow` + DNS flush).
    FullRestore,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoRepairConfig {
    pub enabled: bool,
    pub auto_fix_registry_and_shell: bool,
    pub auto_fix_system_files: bool,
    pub auto_restart_explorer: bool,
}

impl Default for AutoRepairConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_fix_registry_and_shell: true,
            auto_fix_system_files: true,
            auto_restart_explorer: true,
        }
    }
}

fn config_path() -> PathBuf {
    app_data_dir().join("auto_repair_config.json")
}

impl AutoRepairConfig {
    pub fn load() -> Self {
        let p = config_path();
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(cfg) = serde_json::from_str::<AutoRepairConfig>(&raw) {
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
pub struct RepairIssue {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub details: String,
    pub fixed: bool,
    pub fix_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsHealthReport {
    pub checked_at: String,
    pub healthy: bool,
    pub issues_found: usize,
    pub issues_repaired: usize,
    pub user_files_preserved: bool,
    pub deep_integrity_checked: bool,
    pub dism_status: Option<String>,
    pub sfc_status: Option<String>,
    pub items: Vec<RepairIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsRepairStatus {
    pub config: AutoRepairConfig,
    pub repair_in_progress: bool,
    pub last_report: Option<WindowsHealthReport>,
    pub total_repairs_performed: usize,
}

const PROTECTED_SECURITY_DOMAINS: &[&str] = &[
    "microsoft.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "kaspersky.com",
    "virustotal.com",
    "github.com",
    "malwarebytes.com",
    "drweb.com",
];

pub fn is_winlogon_shell_valid(shell: &str) -> bool {
    let trimmed = shell.trim().trim_matches('"').to_ascii_lowercase();
    trimmed == "explorer.exe" || trimmed.ends_with("\\explorer.exe")
}

pub fn is_userinit_valid(userinit: &str) -> bool {
    let tokens: Vec<String> = userinit
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.len() != 1 {
        return false;
    }
    tokens[0] == "userinit.exe" || tokens[0].ends_with("\\userinit.exe")
}

pub fn is_legitimate_ifeo_debugger(debugger: &str) -> bool {
    let low = debugger.trim().to_ascii_lowercase();
    let in_program_files =
        low.contains("\\program files\\") || low.contains("\\program files (x86)\\");
    let known_tool = low.contains("procexp")
        || low.contains("processhacker")
        || low.contains("systeminformer");
    in_program_files && known_tool
}

/// Strip ONLY malicious hosts redirections blocking Windows Update / AV / GitHub domains,
/// preserving Unfit Venuzdonoa Web Shield sections and normal user entries untouched.
pub fn sanitize_hijacked_hosts_content(content: &str) -> (String, Vec<String>) {
    let mut kept_lines = Vec::new();
    let mut removed_entries = Vec::new();
    let mut in_web_shield_block = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "# BEGIN UNFIT-VENUZDONOA WEB SHIELD"
            || trimmed == "# BEGIN UNFIT VENUZDONOA SHIELD"
        {
            in_web_shield_block = true;
            kept_lines.push(raw_line.to_string());
            continue;
        }
        if trimmed == "# END UNFIT-VENUZDONOA WEB SHIELD"
            || trimmed == "# END UNFIT VENUZDONOA SHIELD"
        {
            in_web_shield_block = false;
            kept_lines.push(raw_line.to_string());
            continue;
        }

        if in_web_shield_block || trimmed.is_empty() || trimmed.starts_with('#') {
            kept_lines.push(raw_line.to_string());
            continue;
        }

        let clean = trimmed.split('#').next().unwrap_or("").trim();
        let mut parts = clean.split_whitespace();
        let ip = parts.next().unwrap_or("");
        let is_loopback = ip == "127.0.0.1" || ip == "0.0.0.0" || ip == "::1";

        let hijacked_host = if is_loopback {
            parts.find(|host| {
                let h = host.to_ascii_lowercase();
                PROTECTED_SECURITY_DOMAINS
                    .iter()
                    .any(|dom| h == *dom || h.ends_with(&format!(".{dom}")))
            })
        } else {
            None
        };

        if let Some(bad_domain) = hijacked_host {
            removed_entries.push(format!("{ip} -> {bad_domain}"));
        } else {
            kept_lines.push(raw_line.to_string());
        }
    }

    let mut rebuilt = kept_lines.join("\r\n");
    if content.ends_with('\n') && !rebuilt.is_empty() {
        rebuilt.push_str("\r\n");
    }
    (rebuilt, removed_entries)
}

#[cfg(windows)]
fn is_admin_process() -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("net")
        .arg("session")
        .creation_flags(0x0800_0000)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn run_cmd_hidden_text(prog: &str, args: &[&str]) -> std::io::Result<(bool, String)> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(prog)
        .args(args)
        .creation_flags(0x0800_0000)
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    Ok((out.status.success(), format!("{stdout}\n{stderr}")))
}

#[cfg(windows)]
fn check_and_fix_policies(auto_fix: bool, items: &mut Vec<RepairIssue>) {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const POLICY_TARGETS: &[(&str, &str, &str)] = &[
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableTaskMgr",
            "Диспетчер задач заблокирован вирусом",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            "Редактор реестра (regedit) заблокирован",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableCMD",
            "Командная строка (CMD) заблокирована",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableLockWorkstation",
            "Блокировка экрана заблокирована",
        ),
        (
            r"Software\Policies\Microsoft\Windows\System",
            "DisableCMD",
            "Командная строка отключена политикой Windows",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoControlPanel",
            "Панель управления / Параметры скрыты вирусом",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoFolderOptions",
            "Параметры папок отключены",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoRun",
            "Окно «Выполнить» (Win+R) заблокировано",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoFind",
            "Поиск Windows отключен политикой",
        ),
        (
            r"Software\Policies\Microsoft\Windows NT\SystemRestore",
            "DisableSR",
            "Восстановление системы отключено вирусом",
        ),
        (
            r"Software\Policies\Microsoft\Windows NT\SystemRestore",
            "DisableConfig",
            "Настройка точек восстановления заблокирована",
        ),
    ];

    for (hive_name, root_key) in [
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
        ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
    ] {
        for &(subpath, val_name, title) in POLICY_TARGETS {
            if let Ok(sub) = root_key.open_subkey_with_flags(subpath, KEY_READ) {
                let locked = sub
                    .get_value::<u32, _>(val_name)
                    .map(|v| v != 0)
                    .unwrap_or(false);
                if locked {
                    let mut fixed = false;
                    let mut fix_action = "Обнаружена блокировка политик безопасности".to_string();
                    if auto_fix {
                        if let Ok(wsub) = root_key.open_subkey_with_flags(subpath, KEY_WRITE) {
                            if wsub.delete_value(val_name).is_ok() {
                                fixed = true;
                                fix_action =
                                    format!("Удален параметр блокировки {hive_name}\\{subpath}\\{val_name}");
                            } else {
                                fix_action =
                                    "Недостаточно прав (нужен Администратор)".to_string();
                            }
                        }
                    }
                    items.push(RepairIssue {
                        id: format!("policy_{hive_name}_{val_name}"),
                        category: "Политики доступа Windows".into(),
                        severity: "high".into(),
                        title: title.to_string(),
                        details: format!("{hive_name}\\{subpath}\\{val_name} != 0"),
                        fixed,
                        fix_action,
                    });
                }
            }
        }
    }
}

#[cfg(windows)]
fn check_and_fix_winlogon(auto_fix: bool, items: &mut Vec<RepairIssue>) {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let wl_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    if let Ok(sub) = hklm.open_subkey_with_flags(wl_path, KEY_READ | 0x0100) {
        if let Ok(shell) = sub.get_value::<String, _>("Shell") {
            if !is_winlogon_shell_valid(&shell) {
                let mut fixed = false;
                let mut fix_action = "Обнаружена подмена оболочки Windows (Shell)".to_string();
                if auto_fix {
                    if let Ok(wsub) = hklm.open_subkey_with_flags(wl_path, KEY_WRITE | 0x0100) {
                        if wsub.set_value("Shell", &"explorer.exe").is_ok() {
                            fixed = true;
                            fix_action = "Shell восстановлен на стандартный explorer.exe".into();
                        }
                    }
                }
                items.push(RepairIssue {
                    id: "winlogon_shell".into(),
                    category: "Оболочка Winlogon".into(),
                    severity: "critical".into(),
                    title: "Подмена системной оболочки Windows (Shell)".into(),
                    details: format!("Текущее значение Shell: {shell}"),
                    fixed,
                    fix_action,
                });
            }
        }

        if let Ok(userinit) = sub.get_value::<String, _>("Userinit") {
            if !is_userinit_valid(&userinit) {
                let win_dir =
                    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
                let expected = format!(r"{win_dir}\system32\userinit.exe,");
                let mut fixed = false;
                let mut fix_action = "Обнаружена инъекция в Userinit автозапуск".to_string();
                if auto_fix {
                    if let Ok(wsub) = hklm.open_subkey_with_flags(wl_path, KEY_WRITE | 0x0100) {
                        if wsub.set_value("Userinit", &expected).is_ok() {
                            fixed = true;
                            fix_action = format!("Userinit восстановлен: {expected}");
                        }
                    }
                }
                items.push(RepairIssue {
                    id: "winlogon_userinit".into(),
                    category: "Оболочка Winlogon".into(),
                    severity: "critical".into(),
                    title: "Подмена Winlogon Userinit (вход в Windows)".into(),
                    details: format!("Текущее значение Userinit: {userinit}"),
                    fixed,
                    fix_action,
                });
            }
        }
    }
}

#[cfg(windows)]
fn check_and_fix_ifeo(auto_fix: bool, items: &mut Vec<RepairIssue>) {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const CRITICAL_BINARIES: &[&str] = &[
        "taskmgr.exe",
        "regedit.exe",
        "cmd.exe",
        "powershell.exe",
        "msconfig.exe",
        "rstrui.exe",
        "sfc.exe",
        "dism.exe",
        "explorer.exe",
        "mmc.exe",
        "taskkill.exe",
        "netsh.exe",
    ];

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    for exe in CRITICAL_BINARIES {
        let sub_path = format!(r"{base}\{exe}");
        if let Ok(sub) = hklm.open_subkey_with_flags(&sub_path, KEY_READ | 0x0100) {
            if let Ok(dbg) = sub.get_value::<String, _>("Debugger") {
                if !dbg.trim().is_empty() && !is_legitimate_ifeo_debugger(&dbg) {
                    let mut fixed = false;
                    let mut fix_action = "Обнаружен перехват запуска системной утилиты (IFEO)".into();
                    if auto_fix {
                        if let Ok(wsub) =
                            hklm.open_subkey_with_flags(&sub_path, KEY_WRITE | 0x0100)
                        {
                            if wsub.delete_value("Debugger").is_ok() {
                                fixed = true;
                                fix_action = format!("Удален вредоносный IFEO Debugger для {exe}");
                            }
                        }
                    }
                    items.push(RepairIssue {
                        id: format!("ifeo_{exe}"),
                        category: "IFEO Перехватчики".into(),
                        severity: "critical".into(),
                        title: format!("Перехват запуска {exe} через IFEO Debugger"),
                        details: format!("Debugger = {dbg}"),
                        fixed,
                        fix_action,
                    });
                }
            }
        }
    }
}

#[cfg(windows)]
fn check_and_fix_exe_assoc(auto_fix: bool, items: &mut Vec<RepairIssue>) {
    use winreg::enums::{HKEY_CLASSES_ROOT, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    if let Ok(dot_exe) = hkcr.open_subkey_with_flags(".exe", KEY_READ) {
        if let Ok(val) = dot_exe.get_value::<String, _>("") {
            if !val.trim().eq_ignore_ascii_case("exefile") {
                let mut fixed = false;
                let mut fix_action = "Повреждена ассоциация .exe".into();
                if auto_fix {
                    if let Ok(w) = hkcr.open_subkey_with_flags(".exe", KEY_WRITE) {
                        if w.set_value("", &"exefile").is_ok() {
                            fixed = true;
                            fix_action = "Ассоциация .exe восстановлена на exefile".into();
                        }
                    }
                }
                items.push(RepairIssue {
                    id: "assoc_dot_exe".into(),
                    category: "Ассоциации файлов".into(),
                    severity: "critical".into(),
                    title: "Вирус сломал запуск .exe программ".into(),
                    details: format!("HKCR\\.exe = {val}"),
                    fixed,
                    fix_action,
                });
            }
        }
    }

    let cmd_path = r"exefile\shell\open\command";
    if let Ok(cmd_key) = hkcr.open_subkey_with_flags(cmd_path, KEY_READ) {
        if let Ok(val) = cmd_key.get_value::<String, _>("") {
            let norm = val.trim().replace("  ", " ");
            if !norm.eq_ignore_ascii_case("\"%1\" %*") && !norm.eq_ignore_ascii_case("\"%1\"") {
                let mut fixed = false;
                let mut fix_action = "Повреждена команда запуска exefile".into();
                if auto_fix {
                    if let Ok(w) = hkcr.open_subkey_with_flags(cmd_path, KEY_WRITE) {
                        if w.set_value("", &"\"%1\" %*").is_ok() {
                            fixed = true;
                            fix_action =
                                "Команда запуска .exe восстановлена на \"%1\" %*".into();
                        }
                    }
                }
                items.push(RepairIssue {
                    id: "assoc_exefile_open".into(),
                    category: "Ассоциации файлов".into(),
                    severity: "critical".into(),
                    title: "Подмена команды запуска .exe (exefile\\shell\\open)".into(),
                    details: format!("Текущее значение: {val}"),
                    fixed,
                    fix_action,
                });
            }
        }
    }
}

#[cfg(windows)]
fn check_and_fix_hosts(auto_fix: bool, items: &mut Vec<RepairIssue>) {
    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let hosts_path = PathBuf::from(win_dir)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts");
    let Ok(raw_bytes) = fs::read(&hosts_path) else {
        return;
    };
    let content = String::from_utf8_lossy(&raw_bytes);
    let (cleaned, removed) = sanitize_hijacked_hosts_content(&content);
    if removed.is_empty() {
        return;
    }

    let mut fixed = false;
    let mut fix_action = "Обнаружена блокировка сайтов безопасности в hosts".to_string();
    if auto_fix {
        if let Ok(meta) = fs::metadata(&hosts_path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(&hosts_path, perms);
            }
        }
        if fs::write(&hosts_path, cleaned).is_ok() {
            fixed = true;
            fix_action = format!(
                "Очищено вредоносных записей в hosts: {} (Web Shield сохранен)",
                removed.len()
            );
        }
    }
    items.push(RepairIssue {
        id: "hosts_security_hijack".into(),
        category: "Файл hosts".into(),
        severity: "high".into(),
        title: "Вирус заблокировал доступ к Windows Update / сайтам защиты в hosts".into(),
        details: removed.join(", "),
        fixed,
        fix_action,
    });
}

#[cfg(windows)]
fn check_and_restart_explorer(auto_fix: bool, items: &mut Vec<RepairIssue>) {
    use sysinfo::{ProcessesToUpdate, System};

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let running = sys
        .processes()
        .values()
        .any(|p| p.name().to_string_lossy().eq_ignore_ascii_case("explorer.exe"));

    if running {
        return;
    }

    let mut fixed = false;
    let mut fix_action = "Процесс рабочего стола explorer.exe не запущен".to_string();
    if auto_fix {
        let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let exp = PathBuf::from(win_dir).join("explorer.exe");
        if exp.exists() && std::process::Command::new(exp).spawn().is_ok() {
            fixed = true;
            fix_action = "Рабочий стол Windows (explorer.exe) автоматически перезапущен".into();
        }
    }
    items.push(RepairIssue {
        id: "missing_explorer".into(),
        category: "Рабочий стол".into(),
        severity: "high".into(),
        title: "Оболочка Windows (explorer.exe) была завершена".into(),
        details: "Панель задач и проводник отсутствуют в активных процессах".into(),
        fixed,
        fix_action,
    });
}

#[cfg(windows)]
fn run_deep_os_integrity(
    mode: DeepRepairMode,
    items: &mut Vec<RepairIssue>,
) -> (bool, Option<String>, Option<String>) {
    match mode {
        DeepRepairMode::None => (false, None, None),
        DeepRepairMode::CheckAndRepairIfCorrupt => {
            if !is_admin_process() {
                return (
                    false,
                    Some("Требуются права Администратора для DISM/SFC".into()),
                    None,
                );
            }
            let check = run_cmd_hidden_text(
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/CheckHealth", "/English"],
            );
            let (need_restore, dism_msg) = match check {
                Ok((ok, txt)) => {
                    let low = txt.to_ascii_lowercase();
                    let corrupt = !ok
                        || low.contains("repairable")
                        || low.contains("corrupted")
                        || low.contains("повреждено");
                    (
                        corrupt,
                        if corrupt {
                            "Обнаружены повреждения компонентов Windows — запущено восстановление..."
                                .to_string()
                        } else {
                            "Хранилище компонентов Windows здорово (No component store corruption)".into()
                        },
                    )
                }
                Err(e) => (false, format!("DISM недоступен: {e}")),
            };

            if !need_restore {
                return (true, Some(dism_msg), Some("SFC не требовался".into()));
            }

            let restore_ok = run_cmd_hidden_text(
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/RestoreHealth", "/English"],
            )
            .map(|(ok, _)| ok)
            .unwrap_or(false);
            let sfc_ok = run_cmd_hidden_text("sfc.exe", &["/scannow"])
                .map(|(ok, _)| ok)
                .unwrap_or(false);

            items.push(RepairIssue {
                id: "os_component_corruption".into(),
                category: "Системные файлы Windows".into(),
                severity: "high".into(),
                title: "Восстановление системных файлов и хранилища компонентов Windows".into(),
                details: dism_msg,
                fixed: restore_ok || sfc_ok,
                fix_action: format!(
                    "DISM RestoreHealth: {}, SFC /scannow: {} (личные файлы не затронуты)",
                    if restore_ok { "OK" } else { "Check" },
                    if sfc_ok { "OK" } else { "Check" }
                ),
            });

            (
                true,
                Some(if restore_ok {
                    "DISM /RestoreHealth выполнен успешно".into()
                } else {
                    "DISM /RestoreHealth завершился с предупреждением".into()
                }),
                Some(if sfc_ok {
                    "SFC /scannow выполнен успешно".into()
                } else {
                    "SFC /scannow завершен".into()
                }),
            )
        }
        DeepRepairMode::FullRestore => {
            if !is_admin_process() {
                return (
                    false,
                    Some("Требуются права Администратора для DISM /RestoreHealth".into()),
                    Some("Требуются права Администратора для sfc /scannow".into()),
                );
            }
            let dism_ok = run_cmd_hidden_text(
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/RestoreHealth", "/English"],
            )
            .map(|(ok, _)| ok)
            .unwrap_or(false);
            let sfc_ok = run_cmd_hidden_text("sfc.exe", &["/scannow"])
                .map(|(ok, _)| ok)
                .unwrap_or(false);
            let _ = run_cmd_hidden_text("ipconfig.exe", &["/flushdns"]);

            items.push(RepairIssue {
                id: "os_full_integrity_repair".into(),
                category: "Глубокое лечение Windows (DISM + SFC)".into(),
                severity: "medium".into(),
                title: "Проверка и восстановление защищенных файлов ОС и кэша DNS".into(),
                details: "Неразрушающее восстановление системных DLL/EXE и WinSxS".into(),
                fixed: dism_ok && sfc_ok,
                fix_action: format!(
                    "DISM: {}, SFC: {}, DNS сброшен (личные файлы сохранены)",
                    if dism_ok { "Восстановлено" } else { "Завершено" },
                    if sfc_ok { "Целостность OK" } else { "Завершено" }
                ),
            });

            (
                true,
                Some(if dism_ok {
                    "DISM /RestoreHealth: Успешно".into()
                } else {
                    "DISM /RestoreHealth: Завершено с кодом".into()
                }),
                Some(if sfc_ok {
                    "SFC /scannow: Успешно".into()
                } else {
                    "SFC /scannow: Завершено с кодом".into()
                }),
            )
        }
    }
}

/// Perform lossless Windows audit & auto-repair without deleting or modifying any user files.
pub fn audit_and_repair_windows(
    auto_fix: bool,
    deep_os_mode: DeepRepairMode,
    auto_restart_explorer: bool,
) -> WindowsHealthReport {
    let mut items = Vec::new();
    #[cfg(windows)]
    let (deep_integrity_checked, dism_status, sfc_status) = {
        check_and_fix_policies(auto_fix, &mut items);
        check_and_fix_winlogon(auto_fix, &mut items);
        check_and_fix_ifeo(auto_fix, &mut items);
        check_and_fix_exe_assoc(auto_fix, &mut items);
        check_and_fix_hosts(auto_fix, &mut items);
        if auto_restart_explorer {
            check_and_restart_explorer(auto_fix, &mut items);
        }
        run_deep_os_integrity(deep_os_mode, &mut items)
    };
    #[cfg(not(windows))]
    let (deep_integrity_checked, dism_status, sfc_status) = {
        let _ = (auto_fix, deep_os_mode, auto_restart_explorer);
        (false, None, None)
    };

    let issues_found = items.len();
    let issues_repaired = items.iter().filter(|i| i.fixed).count();
    let healthy = items.iter().all(|i| i.fixed);

    WindowsHealthReport {
        checked_at: Utc::now().to_rfc3339(),
        healthy,
        issues_found,
        issues_repaired,
        user_files_preserved: true,
        deep_integrity_checked,
        dism_status,
        sfc_status,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_repair_default_config_is_enabled() {
        let cfg = AutoRepairConfig::default();
        assert!(cfg.enabled);
        assert!(cfg.auto_fix_registry_and_shell);
        assert!(cfg.auto_fix_system_files);
        assert!(cfg.auto_restart_explorer);
    }

    #[test]
    fn test_winlogon_shell_and_userinit_validation() {
        assert!(is_winlogon_shell_valid("explorer.exe"));
        assert!(is_winlogon_shell_valid(r"C:\Windows\explorer.exe"));
        assert!(!is_winlogon_shell_valid("explorer.exe, C:\\Temp\\miner.exe"));

        assert!(is_userinit_valid(r"C:\Windows\system32\userinit.exe,"));
        assert!(is_userinit_valid("userinit.exe"));
        assert!(!is_userinit_valid(
            r"C:\Windows\system32\userinit.exe, C:\Users\Public\trojan.exe,"
        ));
    }

    #[test]
    fn test_ifeo_debugger_distinguishes_legit_tools() {
        assert!(is_legitimate_ifeo_debugger(
            r"C:\Program Files\Sysinternals\procexp64.exe"
        ));
        assert!(!is_legitimate_ifeo_debugger(r"C:\Users\Test\AppData\Local\evil.exe"));
    }

    #[test]
    fn test_hosts_sanitizer_preserves_web_shield_and_custom_entries() {
        let sample = "\
127.0.0.1 localhost
192.168.1.50 my-local-nas.local
127.0.0.1 windowsupdate.com
0.0.0.0 www.kaspersky.com
# BEGIN UNFIT-VENUZDONOA WEB SHIELD
0.0.0.0 evil-phishing-c2.example
# END UNFIT-VENUZDONOA WEB SHIELD
";
        let (cleaned, removed) = sanitize_hijacked_hosts_content(sample);
        assert_eq!(removed.len(), 2);
        assert!(cleaned.contains("192.168.1.50 my-local-nas.local"));
        assert!(cleaned.contains("0.0.0.0 evil-phishing-c2.example"));
        assert!(!cleaned.contains("windowsupdate.com"));
        assert!(!cleaned.contains("kaspersky.com"));
    }
}
