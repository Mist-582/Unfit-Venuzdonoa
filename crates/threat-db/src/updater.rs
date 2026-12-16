use crate::app_data_dir;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/Mist-582/Unfit-Venuzdonoa/releases/latest";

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

    let exe_asset = json
        .get("assets")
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
                            .map(|n| n.to_ascii_lowercase().ends_with(".exe"))
                            .unwrap_or(false)
                    })
                })
                .or_else(|| arr.first())
        })
        .and_then(|a| a.get("browser_download_url"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let download_url = exe_asset.unwrap_or(html_url);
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

/// Download a `.exe` update, verify MZ PE header & optional SHA-256, and launch a detached swap script.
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

    let bytes = client.get(trimmed).send().await?.error_for_status()?.bytes().await?;
    if bytes.len() < 500_000 || &bytes[0..2] != b"MZ" {
        return Err(anyhow!("Загруженный файл не является корректным Windows PE (.exe)"));
    }
    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        let actual = hex::encode(Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(anyhow!(
                "SHA-256 проверка обновления не пройдена (ожидался {expected}, получен {actual})"
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let temp_exe = std::env::temp_dir().join("UnfitVenuzdonoa_update.exe");
        fs::write(&temp_exe, &bytes)?;

        let current_exe = std::env::current_exe()?;
        let bat_path = std::env::temp_dir().join("unfit_venuzdonoa_apply_update.bat");
        let pid = std::process::id();
        let tray_arg = if std::env::args().any(|a| a == "--tray" || a == "--minimized") {
            " --tray"
        } else {
            ""
        };
        let bat_body = format!(
            "@echo off\r\n\
            :waitloop\r\n\
            tasklist /FI \"PID eq {pid}\" /FO CSV /NH 2>nul | find \"\\\"{pid}\\\"\" >nul\r\n\
            if not errorlevel 1 (\r\n\
                timeout /t 1 /nobreak >nul\r\n\
                goto waitloop\r\n\
            )\r\n\
            move /Y \"{}\" \"{}\" >nul\r\n\
            start \"\" \"{}\"{tray_arg}\r\n\
            del \"%~f0\"\r\n",
            temp_exe.display(),
            current_exe.display(),
            current_exe.display()
        );
        fs::write(&bat_path, bat_body)?;

        std::process::Command::new("cmd")
            .args(["/C", &bat_path.to_string_lossy()])
            .creation_flags(0x0800_0000)
            .spawn()?;

        return Ok("Обновление загружено. Перезапуск Unfit Venuzdonoa...".into());
    }

    #[cfg(not(windows))]
    {
        Err(anyhow!("Self-update binary replacement only supported on Windows"))
    }
}
