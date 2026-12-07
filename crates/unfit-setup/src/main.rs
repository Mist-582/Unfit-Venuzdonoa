#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use anyhow::{anyhow, Context, Result};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

pub const SFX_MAGIC: &[u8; 8] = b"UVNSFX01";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfxFileEntry {
    pub rel_path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfxManifest {
    pub app_name: String,
    pub display_name: String,
    pub version: String,
    pub main_exe: String,
    pub install_dir_name: String,
    pub files: Vec<SfxFileEntry>,
}

/// Locate trailing SFX footer: `[stub][gz_payload][u64 LE payload_len][UVNSFX01]`.
pub fn parse_sfx_footer(exe_bytes: &[u8]) -> Result<(usize, usize)> {
    const FOOTER_LEN: usize = 16; // 8-byte u64 payload_len + 8-byte SFX_MAGIC
    if exe_bytes.len() < FOOTER_LEN {
        return Err(anyhow!("Файл установщика поврежден (слишком малый размер)."));
    }
    let tail = &exe_bytes[exe_bytes.len() - 8..];
    if tail != SFX_MAGIC {
        return Err(anyhow!(
            "Внутри этого exe нет архива установки (отсутствует метка UVNSFX01)."
        ));
    }
    let len_bytes: [u8; 8] = exe_bytes[exe_bytes.len() - 16..exe_bytes.len() - 8]
        .try_into()
        .map_err(|_| anyhow!("Некорректный заголовок размера архива."))?;
    let payload_len = u64::from_le_bytes(len_bytes) as usize;
    if payload_len == 0 || payload_len + FOOTER_LEN > exe_bytes.len() {
        return Err(anyhow!(
            "Некорректная длина встроенного архива ({payload_len} байт)."
        ));
    }
    let stub_len = exe_bytes.len() - FOOTER_LEN - payload_len;
    Ok((stub_len, payload_len))
}

fn validate_rel_path(rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(anyhow!("Запрещен абсолютный путь в архиве: {rel}"));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            _ => {
                return Err(anyhow!("Недопустимый сегмент пути в архиве: {rel}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(anyhow!("Пустой путь файла в архиве."));
    }
    Ok(clean)
}

/// Decompress gzip payload stream (`[u32 LE json_len][manifest_json][raw file bytes...]`)
/// into `target_dir`.
pub fn extract_payload_to_dir(gz_bytes: &[u8], target_dir: &Path) -> Result<SfxManifest> {
    let mut decoder = GzDecoder::new(Cursor::new(gz_bytes));
    let mut raw = Vec::new();
    decoder
        .read_to_end(&mut raw)
        .context("Ошибка распаковки встроенного gzip-архива")?;

    if raw.len() < 4 {
        return Err(anyhow!("Поврежден заголовок манифеста архива."));
    }
    let manifest_len = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    if 4 + manifest_len > raw.len() {
        return Err(anyhow!("Длина манифеста превышает размер архива."));
    }
    let manifest: SfxManifest = serde_json::from_slice(&raw[4..4 + manifest_len])
        .context("Ошибка чтения JSON-манифеста установки")?;

    fs::create_dir_all(target_dir)
        .with_context(|| format!("Не удалось создать папку {}", target_dir.display()))?;

    let mut offset = 4 + manifest_len;
    for entry in &manifest.files {
        let rel = validate_rel_path(&entry.rel_path)?;
        let size = entry.size as usize;
        if offset + size > raw.len() {
            return Err(anyhow!(
                "Неожиданный конец архива при чтении {}",
                entry.rel_path
            ));
        }
        let dest = target_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, &raw[offset..offset + size])
            .with_context(|| format!("Не удалось записать файл {}", dest.display()))?;
        offset += size;
    }

    Ok(manifest)
}

#[cfg(test)]
pub fn pack_sfx_bytes(
    stub: &[u8],
    manifest: &SfxManifest,
    file_data: &[Vec<u8>],
) -> Result<Vec<u8>> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    let manifest_json = serde_json::to_vec(manifest)?;
    let mut plain = Vec::new();
    plain.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    plain.extend_from_slice(&manifest_json);
    for blob in file_data {
        plain.extend_from_slice(blob);
    }

    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&plain)?;
    let gz_bytes = gz.finish()?;

    let mut out = Vec::with_capacity(stub.len() + gz_bytes.len() + 16);
    out.extend_from_slice(stub);
    out.extend_from_slice(&gz_bytes);
    out.extend_from_slice(&(gz_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(SFX_MAGIC);
    Ok(out)
}

#[cfg(windows)]
fn msg_box(title: &str, body: &str, flags: u32) -> i32 {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW;
    let w_title: Vec<u16> = std::ffi::OsStr::new(title).encode_wide().chain(Some(0)).collect();
    let w_body: Vec<u16> = std::ffi::OsStr::new(body).encode_wide().chain(Some(0)).collect();
    unsafe { MessageBoxW(std::ptr::null_mut(), w_body.as_ptr(), w_title.as_ptr(), flags) }
}

#[cfg(not(windows))]
fn msg_box(_title: &str, _body: &str, _flags: u32) -> i32 {
    0
}

#[cfg(windows)]
fn run_powershell_hidden(script: &str) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(windows)]
fn stop_running_instances() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    for proc_name in ["Unfit-Venuzdonoa.exe", "Unfit-Venuzdonoa-College.exe"] {
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", proc_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    std::thread::sleep(std::time::Duration::from_millis(450));
}

#[cfg(windows)]
fn resolve_desktop_shortcut_path() -> Option<PathBuf> {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let onedrive_desk = PathBuf::from(&profile).join("OneDrive").join("Desktop");
        if onedrive_desk.is_dir() {
            return Some(onedrive_desk.join("Unfit Venuzdonoa.lnk"));
        }
        let desk = PathBuf::from(&profile).join("Desktop");
        if desk.is_dir() {
            return Some(desk.join("Unfit Venuzdonoa.lnk"));
        }
    }
    None
}

#[cfg(windows)]
fn create_shortcuts(install_dir: &Path, main_exe_path: &Path, uninstall_exe_path: &Path, app_name: &str) {
    let main_s = main_exe_path.to_string_lossy().replace('\'', "''");
    let uninst_s = uninstall_exe_path.to_string_lossy().replace('\'', "''");
    let dir_s = install_dir.to_string_lossy().replace('\'', "''");
    let desc = format!("{app_name} — Антивирус и EDR").replace('\'', "''");

    let start_menu_dir = std::env::var("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Unfit Venuzdonoa");
    let _ = fs::create_dir_all(&start_menu_dir);
    let sm_main_s = start_menu_dir
        .join("Unfit Venuzdonoa.lnk")
        .to_string_lossy()
        .replace('\'', "''");
    let sm_uninst_s = start_menu_dir
        .join("Удалить Unfit Venuzdonoa.lnk")
        .to_string_lossy()
        .replace('\'', "''");

    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $desk = [Environment]::GetFolderPath('Desktop'); \
         if ($desk) {{ \
           $s1 = $ws.CreateShortcut((Join-Path $desk 'Unfit Venuzdonoa.lnk')); \
           $s1.TargetPath = '{main_s}'; \
           $s1.WorkingDirectory = '{dir_s}'; \
           $s1.IconLocation = '{main_s},0'; \
           $s1.Description = '{desc}'; \
           $s1.Save(); \
         }}; \
         $s2 = $ws.CreateShortcut('{sm_main_s}'); \
         $s2.TargetPath = '{main_s}'; \
         $s2.WorkingDirectory = '{dir_s}'; \
         $s2.IconLocation = '{main_s},0'; \
         $s2.Description = '{desc}'; \
         $s2.Save(); \
         $s3 = $ws.CreateShortcut('{sm_uninst_s}'); \
         $s3.TargetPath = '{uninst_s}'; \
         $s3.Arguments = '--uninstall'; \
         $s3.WorkingDirectory = '{dir_s}'; \
         $s3.IconLocation = '{main_s},0'; \
         $s3.Save()"
    );
    run_powershell_hidden(&script);
}

#[cfg(windows)]
fn register_uninstall_entry(
    install_dir: &Path,
    main_exe_path: &Path,
    uninstall_exe_path: &Path,
    manifest: &SfxManifest,
    total_bytes: u64,
) {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok((sub, _)) = hklm.create_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UnfitVenuzdonoa") {
        let uninst_cmd = format!("\"{}\" --uninstall", uninstall_exe_path.display());
        let est_kb = ((total_bytes / 1024).max(1)) as u32;
        let _ = sub.set_value("DisplayName", &manifest.display_name);
        let _ = sub.set_value("DisplayVersion", &manifest.version);
        let _ = sub.set_value("Publisher", &"Mist-582");
        let _ = sub.set_value("DisplayIcon", &main_exe_path.to_string_lossy().to_string());
        let _ = sub.set_value("InstallLocation", &install_dir.to_string_lossy().to_string());
        let _ = sub.set_value("UninstallString", &uninst_cmd);
        let _ = sub.set_value("QuietUninstallString", &format!("{uninst_cmd} /S"));
        let _ = sub.set_value("EstimatedSize", &est_kb);
        let _ = sub.set_value("NoModify", &1u32);
        let _ = sub.set_value("NoRepair", &1u32);
    }
}

#[cfg(windows)]
fn add_defender_exclusion_for_dir(install_dir: &Path) {
    let dir_s = install_dir.to_string_lossy().replace('\'', "''");
    let data_s = std::env::var("LOCALAPPDATA")
        .map(|l| PathBuf::from(l).join("UnfitVenuzdonoa").to_string_lossy().to_string())
        .unwrap_or_default()
        .replace('\'', "''");
    let script = format!(
        "if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {{ \
           try {{ Add-MpPreference -ExclusionPath '{dir_s}' -ErrorAction SilentlyContinue }} catch {{}}; \
           if ('{data_s}') {{ try {{ Add-MpPreference -ExclusionPath '{data_s}' -ErrorAction SilentlyContinue }} catch {{}} }}; \
         }}"
    );
    run_powershell_hidden(&script);
}

#[cfg(windows)]
fn run_install(silent: bool, custom_dir: Option<PathBuf>) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONINFORMATION, MB_YESNO};

    let exe_path = std::env::current_exe()?;
    let exe_bytes = fs::read(&exe_path).context("Не удалось прочитать тело установщика")?;
    let (stub_len, payload_len) = parse_sfx_footer(&exe_bytes)?;

    let gz_slice = &exe_bytes[stub_len..stub_len + payload_len];
    let tmp_dir = std::env::temp_dir().join(format!("uv_sfx_stage_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let manifest = extract_payload_to_dir(gz_slice, &tmp_dir)?;

    let program_files = std::env::var("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Program Files"));
    let install_dir = custom_dir.unwrap_or_else(|| program_files.join(&manifest.install_dir_name));

    if !silent {
        let prompt = format!(
            "Установить {name} v{ver}?\n\n\
             Папка установки:\n{dir}\n\n\
             Что будет выполнено:\n\
             • Распаковка автономных модулей (без интернета)\n\
             • Создание ярлыка на Рабочем столе и в меню «Пуск»\n\
             • Регистрация деинсталлятора в системе\n\
             • Автоматический запуск программы после установки",
            name = manifest.display_name,
            ver = manifest.version,
            dir = install_dir.display()
        );
        if msg_box(&manifest.display_name, &prompt, MB_YESNO | MB_ICONINFORMATION) != IDYES {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Ok(());
        }
    }

    stop_running_instances();

    fs::create_dir_all(&install_dir)
        .with_context(|| format!("Нет доступа к {}", install_dir.display()))?;

    let mut total_bytes = 0u64;
    for entry in &manifest.files {
        let rel = validate_rel_path(&entry.rel_path)?;
        let src = tmp_dir.join(&rel);
        let dst = install_dir.join(&rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)
            .with_context(|| format!("Не удалось скопировать {}", dst.display()))?;
        total_bytes = total_bytes.saturating_add(entry.size);
    }
    let _ = fs::remove_dir_all(&tmp_dir);

    let uninstall_exe_path = install_dir.join("Uninstall.exe");
    fs::write(&uninstall_exe_path, &exe_bytes[..stub_len])
        .context("Не удалось сохранить Uninstall.exe")?;

    let main_exe_path = install_dir.join(&manifest.main_exe);
    create_shortcuts(&install_dir, &main_exe_path, &uninstall_exe_path, &manifest.app_name);
    register_uninstall_entry(
        &install_dir,
        &main_exe_path,
        &uninstall_exe_path,
        &manifest,
        total_bytes,
    );
    add_defender_exclusion_for_dir(&install_dir);

    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    let _ = std::process::Command::new(&main_exe_path)
        .current_dir(&install_dir)
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .spawn();

    if !silent {
        use windows_sys::Win32::UI::WindowsAndMessaging::MB_OK;
        let done_msg = format!(
            "{name} v{ver} успешно установлен!\n\n\
             Папка: {dir}\n\
             Ярлык создан на Рабочем столе.\n\n\
             Программа запускается автоматически.",
            name = manifest.display_name,
            ver = manifest.version,
            dir = install_dir.display()
        );
        msg_box("Установка завершена", &done_msg, MB_OK | MB_ICONINFORMATION);
    }

    Ok(())
}

#[cfg(windows)]
fn run_uninstall(silent: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_YESNO,
    };

    if !silent {
        let ans = msg_box(
            "Удаление Unfit Venuzdonoa",
            "Удалить Unfit Venuzdonoa с этого компьютера и вернуть управление Windows Defender?",
            MB_YESNO | MB_ICONQUESTION,
        );
        if ans != IDYES {
            return Ok(());
        }
    }

    stop_running_instances();

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut install_dir = std::env::current_exe()?
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Unfit Venuzdonoa"));

    if let Ok(sub) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UnfitVenuzdonoa") {
        if let Ok(loc) = sub.get_value::<String, _>("InstallLocation") {
            let p = PathBuf::from(loc);
            if p.is_dir() {
                install_dir = p;
            }
        }
    }
    let _ = hklm.delete_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UnfitVenuzdonoa");

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("schtasks")
        .args(["/Delete", "/TN", "UnfitVenuzdonoaGuard", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if let Some(desk_lnk) = resolve_desktop_shortcut_path() {
        let _ = fs::remove_file(desk_lnk);
    }
    run_powershell_hidden(
        "$d = [Environment]::GetFolderPath('Desktop'); \
         if ($d) { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $d 'Unfit Venuzdonoa.lnk') }; \
         $sm = Join-Path $env:ProgramData 'Microsoft\\Windows\\Start Menu\\Programs\\Unfit Venuzdonoa'; \
         Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $sm; \
         Start-Service -Name WinDefend -ErrorAction SilentlyContinue; \
         Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue"
    );

    let dir_s = install_dir.to_string_lossy().to_string();
    let _ = std::process::Command::new("cmd")
        .args([
            "/C",
            &format!("ping -n 3 127.0.0.1 >nul & rmdir /S /Q \"{dir_s}\""),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();

    if !silent {
        msg_box(
            "Удаление завершено",
            "Unfit Venuzdonoa удален, защита передана встроенному Windows Defender.",
            MB_OK | MB_ICONINFORMATION,
        );
    }

    Ok(())
}

fn main() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK};

        let args: Vec<String> = std::env::args().collect();
        let silent = args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("/S") || a.eq_ignore_ascii_case("--silent"));
        let is_uninstall_arg = args.iter().any(|a| a.eq_ignore_ascii_case("--uninstall"));
        let is_uninstall_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_stem().and_then(|s| s.to_str()).map(str::to_string))
            .map(|stem| stem.to_ascii_lowercase().starts_with("uninstall"))
            .unwrap_or(false);

        let mut custom_dir: Option<PathBuf> = None;
        let mut i = 1;
        while i < args.len() {
            if args[i].eq_ignore_ascii_case("--install-dir") && i + 1 < args.len() {
                custom_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            } else {
                i += 1;
            }
        }

        let res = if is_uninstall_arg || is_uninstall_name {
            run_uninstall(silent)
        } else {
            run_install(silent, custom_dir)
        };

        if let Err(err) = res {
            if silent {
                eprintln!("Setup error: {err:#}");
                std::process::exit(1);
            } else {
                msg_box(
                    "Ошибка установки Unfit Venuzdonoa",
                    &format!("Не удалось завершить операцию:\n\n{err:#}"),
                    MB_OK | MB_ICONERROR,
                );
                std::process::exit(1);
            }
        }
    }

    #[cfg(not(windows))]
    {
        eprintln!("unfit-setup is Windows-only");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sfx_pack_and_extract_roundtrip() {
        let stub = b"MZ_FAKE_STUB_HEADER_BYTES";
        let f1 = b"binary_gui_content".to_vec();
        let f2 = b"rule eicar { condition: false }\n".to_vec();
        let manifest = SfxManifest {
            app_name: "Unfit Venuzdonoa".into(),
            display_name: "Unfit Venuzdonoa".into(),
            version: "1.4.3".into(),
            main_exe: "Unfit-Venuzdonoa.exe".into(),
            install_dir_name: "Unfit Venuzdonoa".into(),
            files: vec![
                SfxFileEntry {
                    rel_path: "Unfit-Venuzdonoa.exe".into(),
                    size: f1.len() as u64,
                },
                SfxFileEntry {
                    rel_path: "rules/test.yar".into(),
                    size: f2.len() as u64,
                },
            ],
        };

        let packed = pack_sfx_bytes(stub, &manifest, &[f1.clone(), f2.clone()]).unwrap();
        let (stub_len, payload_len) = parse_sfx_footer(&packed).unwrap();
        assert_eq!(stub_len, stub.len());

        let out_dir =
            std::env::temp_dir().join(format!("uv_sfx_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&out_dir);
        let parsed =
            extract_payload_to_dir(&packed[stub_len..stub_len + payload_len], &out_dir).unwrap();
        assert_eq!(parsed.version, "1.4.3");
        assert_eq!(fs::read(out_dir.join("Unfit-Venuzdonoa.exe")).unwrap(), f1);
        assert_eq!(fs::read(out_dir.join("rules").join("test.yar")).unwrap(), f2);

        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn test_sfx_rejects_path_traversal() {
        let stub = b"MZ";
        let f1 = b"evil".to_vec();
        let manifest = SfxManifest {
            app_name: "Test".into(),
            display_name: "Test".into(),
            version: "1.0".into(),
            main_exe: "a.exe".into(),
            install_dir_name: "Test".into(),
            files: vec![SfxFileEntry {
                rel_path: "../evil.txt".into(),
                size: f1.len() as u64,
            }],
        };
        let packed = pack_sfx_bytes(stub, &manifest, &[f1]).unwrap();
        let (stub_len, payload_len) = parse_sfx_footer(&packed).unwrap();
        let out_dir =
            std::env::temp_dir().join(format!("uv_sfx_bad_{}", std::process::id()));
        let err = extract_payload_to_dir(&packed[stub_len..stub_len + payload_len], &out_dir)
            .unwrap_err();
        assert!(err.to_string().contains("Недопустимый сегмент пути"));
        let _ = fs::remove_dir_all(&out_dir);
    }
}
