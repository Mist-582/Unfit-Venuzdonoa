use crate::app_data_dir;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/Mist-582/Unfit-Venuzdonoa/releases/latest";

const SFX_MAGIC: &[u8; 8] = b"UVNSFX01";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoUpdateConfig {
    pub auto_db_update: bool,
    pub db_interval_hours: u64,
    pub auto_app_check: bool,
    pub custom_server_url: Option<String>,
}

impl Default for AutoUpdateConfig {
    fn default() -> Self {
        Self {
            auto_db_update: true,
            db_interval_hours: 6,
            auto_app_check: true,
            custom_server_url: None,
        }
    }
}

fn updater_config_path() -> PathBuf {
    app_data_dir().join("updater_config.json")
}

pub fn updates_dir() -> PathBuf {
    app_data_dir().join("updates")
}

pub fn updater_log_path() -> PathBuf {
    app_data_dir().join("updater.log")
}

/// Best-effort cleanup of leftover update artifacts from previous runs.
pub fn cleanup_stale_update_artifacts() {
    if let Ok(cur) = std::env::current_exe() {
        let old = PathBuf::from(format!("{}.old", cur.display()));
        if old.exists() {
            let _ = fs::remove_file(&old);
        }
    }
    let dir = updates_dir();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let _ = fs::remove_file(&path);
            }
        }
    }
    let temp = std::env::temp_dir();
    for legacy in [
        "UnfitVenuzdonoa_update.exe",
        "unfit_venuzdonoa_apply_update.bat",
    ] {
        let p = temp.join(legacy);
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }
}

impl AutoUpdateConfig {
    pub fn load() -> Self {
        let p = updater_config_path();
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(cfg) = serde_json::from_str::<AutoUpdateConfig>(&raw) {
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<()> {
        let p = updater_config_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_notes: String,
    pub download_url: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    pub is_direct_exe: bool,
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct CustomManifest {
    version: String,
    #[serde(default)]
    release_notes: String,
    #[serde(default)]
    download_url: String,
    #[serde(default)]
    sha256: Option<String>,
}

fn parse_semver_tuple(v: &str) -> (u64, u64, u64) {
    let clean = v.trim().trim_start_matches('v');
    let mut parts = clean.split('.').map(|s| {
        s.split('-')
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
    });
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn select_github_exe_asset(json: &serde_json::Value) -> Option<String> {
    json.get("assets")
        .and_then(|a| a.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|a| {
                    a.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| {
                            let low = n.to_ascii_lowercase();
                            low.ends_with(".exe")
                                && low.contains("venuzdonoa")
                                && !low.contains("cli")
                                && !low.contains("setup")
                        })
                        .unwrap_or(false)
                })
                .or_else(|| {
                    arr.iter().find(|a| {
                        a.get("name")
                            .and_then(|n| n.as_str())
                            .map(|n| {
                                let low = n.to_ascii_lowercase();
                                low.ends_with(".exe")
                                    && !low.contains("cli")
                                    && !low.contains("setup")
                            })
                            .unwrap_or(false)
                    })
                })
                .or_else(|| {
                    arr.iter().find(|a| {
                        a.get("name")
                            .and_then(|n| n.as_str())
                            .map(|n| n.to_ascii_lowercase().ends_with(".exe"))
                            .unwrap_or(false)
                    })
                })
                .or_else(|| arr.first())
        })
        .and_then(|a| a.get("browser_download_url"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Check for application updates via custom server manifest OR GitHub Releases.
pub async fn check_app_update(
    current_version: &str,
    custom_server_url: Option<&str>,
) -> Result<UpdateCheckResult> {
    let client = reqwest::Client::builder()
        .user_agent("UnfitVenuzdonoa-Updater/1.0")
        .timeout(std::time::Duration::from_secs(10))
        .build()?;

    if let Some(url) = custom_server_url.map(str::trim).filter(|s| !s.is_empty()) {
        let endpoint = if url.ends_with(".json") {
            url.to_string()
        } else {
            format!("{}/api/v1/manifest.json", url.trim_end_matches('/'))
        };
        let manifest: CustomManifest = client.get(&endpoint).send().await?.json().await?;
        let update_available =
            parse_semver_tuple(&manifest.version) > parse_semver_tuple(current_version);
        let is_direct_exe = manifest
            .download_url
            .to_ascii_lowercase()
            .ends_with(".exe");
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: manifest.version,
            update_available,
            release_notes: manifest.release_notes,
            download_url: manifest.download_url,
            expected_sha256: manifest.sha256.filter(|s| !s.trim().is_empty()),
            is_direct_exe,
            source: endpoint,
        });
    }

    let resp = client.get(GITHUB_RELEASES_API).send().await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: current_version.to_string(),
            update_available: false,
            release_notes: "Актуальная сборка (релизы на GitHub еще не публиковались).".into(),
            download_url: "https://github.com/Mist-582/Unfit-Venuzdonoa/releases".into(),
            expected_sha256: None,
            is_direct_exe: false,
            source: GITHUB_RELEASES_API.into(),
        });
    }

    let json: serde_json::Value = resp.error_for_status()?.json().await?;
    let tag = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or(current_version)
        .to_string();
    let notes = json
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let html_url = json
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/Mist-582/Unfit-Venuzdonoa/releases")
        .to_string();

    let download_url = select_github_exe_asset(&json).unwrap_or(html_url);
    let is_direct_exe = download_url.to_ascii_lowercase().ends_with(".exe");
    let update_available = parse_semver_tuple(&tag) > parse_semver_tuple(current_version);
    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: tag,
        update_available,
        release_notes: notes,
        download_url,
        expected_sha256: None,
        is_direct_exe,
        source: GITHUB_RELEASES_API.into(),
    })
}

fn escape_ps_single_quoted(s: &str) -> String {
    s.replace('\'', "''")
}

/// Build a UTF-8 (with BOM) PowerShell swap script that safely waits for the old PID,
/// replaces the target executable with retries and SHA-256 verification, rolls back on error,
/// logs progress to `log_path`, and optionally relaunches the updated binary.
pub(crate) fn build_apply_update_ps1(
    old_pid: u32,
    staged_exe: &Path,
    target_exe: &Path,
    expected_sha256: &str,
    log_path: &Path,
    relaunch_tray: bool,
    relaunch_after: bool,
) -> String {
    let staged_esc = escape_ps_single_quoted(&staged_exe.to_string_lossy());
    let target_esc = escape_ps_single_quoted(&target_exe.to_string_lossy());
    let backup_esc = escape_ps_single_quoted(&format!("{}.old", target_exe.to_string_lossy()));
    let log_esc = escape_ps_single_quoted(&log_path.to_string_lossy());
    let sha_esc = escape_ps_single_quoted(&expected_sha256.to_ascii_lowercase());
    let tray_bool = if relaunch_tray { "$true" } else { "$false" };
    let relaunch_bool = if relaunch_after { "$true" } else { "$false" };

    format!(
        "\u{FEFF}$ErrorActionPreference = 'Stop'\r\n\
$OldPid = {old_pid}\r\n\
$StagedExe = '{staged_esc}'\r\n\
$TargetExe = '{target_esc}'\r\n\
$BackupExe = '{backup_esc}'\r\n\
$LogPath = '{log_esc}'\r\n\
$ExpectedSha = '{sha_esc}'\r\n\
$RelaunchTray = {tray_bool}\r\n\
$RelaunchAfter = {relaunch_bool}\r\n\
\r\n\
function Write-Log([string]$msg) {{\r\n\
    try {{\r\n\
        $dir = Split-Path -Parent $LogPath\r\n\
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {{\r\n\
            New-Item -ItemType Directory -Path $dir -Force | Out-Null\r\n\
        }}\r\n\
        $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')\r\n\
        Add-Content -LiteralPath $LogPath -Value \"[$ts] $msg\" -Encoding UTF8\r\n\
    }} catch {{}}\r\n\
}}\r\n\
\r\n\
Write-Log \"START pid=$OldPid target=$TargetExe\"\r\n\
for ($w = 0; $w -lt 60; $w++) {{\r\n\
    if (-not (Get-Process -Id $OldPid -ErrorAction SilentlyContinue)) {{\r\n\
        break\r\n\
    }}\r\n\
    Start-Sleep -Milliseconds 500\r\n\
}}\r\n\
Start-Sleep -Milliseconds 400\r\n\
\r\n\
$applied = $false\r\n\
for ($attempt = 1; $attempt -le 40; $attempt++) {{\r\n\
    try {{\r\n\
        if (Test-Path -LiteralPath $BackupExe) {{\r\n\
            Remove-Item -LiteralPath $BackupExe -Force -ErrorAction SilentlyContinue\r\n\
        }}\r\n\
        if (Test-Path -LiteralPath $TargetExe) {{\r\n\
            try {{\r\n\
                [System.IO.File]::Move($TargetExe, $BackupExe)\r\n\
            }} catch {{\r\n\
                Write-Log \"MOVE_OLD_WARN attempt=$attempt err=$($_.Exception.Message)\"\r\n\
            }}\r\n\
        }}\r\n\
        [System.IO.File]::Copy($StagedExe, $TargetExe, $true)\r\n\
        $actual = (Get-FileHash -LiteralPath $TargetExe -Algorithm SHA256).Hash.ToLowerInvariant()\r\n\
        if ($actual -eq $ExpectedSha) {{\r\n\
            Write-Log \"UPDATE_APPLIED sha256=$actual attempt=$attempt\"\r\n\
            Remove-Item -LiteralPath $StagedExe -Force -ErrorAction SilentlyContinue\r\n\
            Remove-Item -LiteralPath $BackupExe -Force -ErrorAction SilentlyContinue\r\n\
            $applied = $true\r\n\
            break\r\n\
        }} else {{\r\n\
            throw \"SHA-256 mismatch after copy: $actual\"\r\n\
        }}\r\n\
    }} catch {{\r\n\
        Write-Log \"ATTEMPT_FAILED attempt=$attempt err=$($_.Exception.Message)\"\r\n\
        if ((-not (Test-Path -LiteralPath $TargetExe)) -and (Test-Path -LiteralPath $BackupExe)) {{\r\n\
            try {{\r\n\
                [System.IO.File]::Move($BackupExe, $TargetExe)\r\n\
            }} catch {{}}\r\n\
        }}\r\n\
        Start-Sleep -Milliseconds 500\r\n\
    }}\r\n\
}}\r\n\
\r\n\
if (-not $applied) {{\r\n\
    Write-Log 'UPDATE_FAILED_FALLBACK_RELAUNCH'\r\n\
    if ((-not (Test-Path -LiteralPath $TargetExe)) -and (Test-Path -LiteralPath $BackupExe)) {{\r\n\
        try {{\r\n\
            [System.IO.File]::Move($BackupExe, $TargetExe)\r\n\
        }} catch {{}}\r\n\
    }}\r\n\
}}\r\n\
\r\n\
if ($RelaunchAfter -and (Test-Path -LiteralPath $TargetExe)) {{\r\n\
    try {{\r\n\
        $workDir = Split-Path -Parent $TargetExe\r\n\
        if ($RelaunchTray) {{\r\n\
            Start-Process -FilePath $TargetExe -ArgumentList '--tray' -WorkingDirectory $workDir | Out-Null\r\n\
        }} else {{\r\n\
            Start-Process -FilePath $TargetExe -WorkingDirectory $workDir | Out-Null\r\n\
        }}\r\n\
        Write-Log \"RELAUNCHED $TargetExe\"\r\n\
    }} catch {{\r\n\
        Write-Log \"RELAUNCH_FAILED err=$($_.Exception.Message)\"\r\n\
    }}\r\n\
}}\r\n\
\r\n\
Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue\r\n"
    )
}

#[cfg(windows)]
pub(crate) fn spawn_powershell_updater(ps1_path: &Path) -> Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let sys_ps = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    let exe = if sys_ps.exists() {
        sys_ps
    } else {
        PathBuf::from("powershell.exe")
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let child = Command::new(exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            &ps1_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()?;
    Ok(child)
}

/// Download a `.exe` update, verify MZ PE header & SHA-256, and launch a detached swap script
/// (or run directly if the downloaded binary is a self-extracting `UVNSFX01` installer).
pub async fn download_and_apply_windows_update(
    download_url: &str,
    expected_sha256: Option<&str>,
) -> Result<String> {
    let trimmed = download_url.trim();
    if !trimmed.starts_with("https://") {
        return Err(anyhow!("Только HTTPS разрешен для загрузки обновлений"));
    }
    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return Err(anyhow!(
            "Прямое автообновление поддерживает только .exe файлы"
        ));
    }

    let client = reqwest::Client::builder()
        .user_agent("UnfitVenuzdonoa-Updater/1.0")
        .timeout(std::time::Duration::from_secs(120))
        .build()?;

    let bytes = client
        .get(trimmed)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    if bytes.len() < 500_000 || &bytes[0..2] != b"MZ" {
        return Err(anyhow!(
            "Загруженный файл не является корректным Windows PE (.exe)"
        ));
    }

    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if !actual_sha.eq_ignore_ascii_case(expected) {
            return Err(anyhow!(
                "SHA-256 проверка обновления не пройдена (ожидался {expected}, получен {actual_sha})"
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::process::{Command, Stdio};

        let dir = updates_dir();
        fs::create_dir_all(&dir)?;
        let pid = std::process::id();

        // If the downloaded binary is a self-extracting Setup installer (`UVNSFX01`),
        // launch it instead of overwriting the application executable directly.
        if bytes.len() >= 16 && &bytes[bytes.len() - 8..] == SFX_MAGIC {
            let setup_path = dir.join(format!("UnfitVenuzdonoa_Setup_{pid}.exe"));
            fs::write(&setup_path, &bytes)?;
            Command::new(&setup_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            return Ok(
                "Установщик обновления загружен и запущен. Приложение закрывается...".into(),
            );
        }

        let staged_exe = dir.join(format!("UnfitVenuzdonoa_update_{pid}.exe"));
        fs::write(&staged_exe, &bytes)?;

        let current_exe = std::env::current_exe()?;
        let has_tray_arg = std::env::args().any(|a| a == "--tray" || a == "--minimized");
        let ps1_body = build_apply_update_ps1(
            pid,
            &staged_exe,
            &current_exe,
            &actual_sha,
            &updater_log_path(),
            has_tray_arg,
            true,
        );
        let ps1_path = dir.join(format!("apply_update_{pid}.ps1"));
        fs::write(&ps1_path, ps1_body.as_bytes())?;

        spawn_powershell_updater(&ps1_path)?;

        return Ok(
            "Обновление загружено и проверено (SHA-256). Перезапуск и установка новой версии..."
                .into(),
        );
    }

    #[cfg(not(windows))]
    {
        Err(anyhow!(
            "Self-update binary replacement only supported on Windows"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_github_exe_asset_skips_setup_and_cli() {
        let json = serde_json::json!({
            "assets": [
                {
                    "name": "unfit-cli.exe",
                    "browser_download_url": "https://example.com/unfit-cli.exe"
                },
                {
                    "name": "Unfit-Venuzdonoa-v1.5.2-Portable-Win64.zip",
                    "browser_download_url": "https://example.com/portable.zip"
                },
                {
                    "name": "Unfit-Venuzdonoa-v1.5.2-Setup.exe",
                    "browser_download_url": "https://example.com/setup.exe"
                },
                {
                    "name": "Unfit-Venuzdonoa.exe",
                    "browser_download_url": "https://example.com/Unfit-Venuzdonoa.exe"
                }
            ]
        });
        assert_eq!(
            select_github_exe_asset(&json).as_deref(),
            Some("https://example.com/Unfit-Venuzdonoa.exe")
        );
    }

    #[test]
    fn test_escape_ps_single_quoted_and_script_is_clean() {
        let ps1 = build_apply_update_ps1(
            12345,
            Path::new(r"C:\Bob's Dir\Тест\staged.exe"),
            Path::new(r"C:\Program Files\Unfit Venuzdonoa\Unfit-Venuzdonoa.exe"),
            "AABBCCDDEEFF",
            Path::new(r"C:\Bob's Dir\updater.log"),
            true,
            true,
        );
        assert!(ps1.starts_with('\u{FEFF}'), "script must include UTF-8 BOM");
        assert!(ps1.contains(r"'C:\Bob''s Dir\Тест\staged.exe'"));
        assert!(ps1.contains("$ExpectedSha = 'aabbccddeeff'"));
        let low = ps1.to_ascii_lowercase();
        for forbidden in [
            "-encodedcommand",
            "downloadstring",
            "invoke-expression",
            "frombase64string",
        ] {
            assert!(!low.contains(forbidden), "unexpected token: {forbidden}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn test_windows_powershell_updater_replaces_running_target_end_to_end() {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join(format!("uv_updater_e2e_{}", std::process::id()));
        let sub = root.join("Тест Обновления");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&sub).expect("create e2e dir");

        let target_exe = sub.join("Unfit-Venuzdonoa.exe");
        let staged_exe = sub.join("staged_update.exe");
        let log_path = sub.join("updater.log");
        let ps1_path = sub.join("apply_update.ps1");

        let old_bytes = b"OLD_BINARY_CONTENT_V151";
        let new_bytes = b"NEW_BINARY_CONTENT_V152_VERIFIED";
        let new_sha = hex::encode(Sha256::digest(new_bytes));
        fs::write(&target_exe, old_bytes).unwrap();
        fs::write(&staged_exe, new_bytes).unwrap();

        let mut child = Command::new("cmd")
            .args(["/C", "ping -n 2 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .expect("spawn dummy wait process");
        let child_pid = child.id();

        let ps1_body = build_apply_update_ps1(
            child_pid,
            &staged_exe,
            &target_exe,
            &new_sha,
            &log_path,
            false,
            false,
        );
        fs::write(&ps1_path, ps1_body.as_bytes()).unwrap();

        let mut updater = spawn_powershell_updater(&ps1_path).expect("spawn ps updater");

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            let _ = child.try_wait();
            if updater.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = updater.wait();

        let updated = fs::read(&target_exe).expect("read replaced target");
        let log = fs::read_to_string(&log_path).unwrap_or_default();

        let _ = fs::remove_dir_all(&root);

        assert_eq!(updated, new_bytes, "target was not replaced. log={log}");
        assert!(log.contains("UPDATE_APPLIED"), "missing UPDATE_APPLIED in log: {log}");
        assert!(!staged_exe.exists(), "staged file should be deleted");
        assert!(!ps1_path.exists(), "ps1 script should self-delete");
    }
}
