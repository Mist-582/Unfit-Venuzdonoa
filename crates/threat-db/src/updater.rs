use anyhow::Result;
use serde::{Deserialize, Serialize};

pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/Mist-582/Unfit-Venuzdonoa/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_notes: String,
    pub download_url: String,
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct CustomManifest {
    version: String,
    #[serde(default)]
    release_notes: String,
    #[serde(default)]
    download_url: String,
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
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: manifest.version,
            update_available,
            release_notes: manifest.release_notes,
            download_url: manifest.download_url,
            source: endpoint,
        });
    }

    let resp = client.get(GITHUB_RELEASES_API).send().await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: current_version.to_string(),
            update_available: false,
            release_notes: "No GitHub release published yet — running latest local build.".into(),
            download_url: "https://github.com/Mist-582/Unfit-Venuzdonoa/releases".into(),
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
    let asset_url = json
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|arr| arr.first())
        .and_then(|a| a.get("browser_download_url"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or(html_url);

    let update_available = parse_semver_tuple(&tag) > parse_semver_tuple(current_version);
    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: tag,
        update_available,
        release_notes: notes,
        download_url: asset_url,
        source: GITHUB_RELEASES_API.into(),
    })
}
