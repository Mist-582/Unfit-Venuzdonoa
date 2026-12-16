use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloudApiKeys {
    pub kaspersky_opentip: Option<String>,
    pub virustotal: Option<String>,
    pub malwarebazaar: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudLookupResult {
    pub provider: String,
    pub sha256: String,
    pub verdict: String,
    pub detection_name: Option<String>,
    pub raw_summary: String,
}

fn build_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent("UnfitVenuzdonoa/1.0")
        .timeout(std::time::Duration::from_secs(12))
        .build()?)
}

fn validate_sha256(raw: &str) -> Result<String> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow!(
            "Некорректный SHA-256 (ожидается 64 hex-символа)"
        ));
    }
    Ok(clean)
}

/// Official Kaspersky OpenTIP API v1 file hash lookup (requires user's OpenTIP API key).
pub async fn query_kaspersky_opentip(sha256: &str, api_key: &str) -> Result<CloudLookupResult> {
    let key = api_key.trim();
    if key.is_empty() {
        return Err(anyhow!("Kaspersky OpenTIP API key is empty"));
    }
    let clean_hash = validate_sha256(sha256)?;
    let client = build_client()?;
    let url = format!(
        "https://opentip.kaspersky.com/api/v1/search/hash?request={clean_hash}"
    );
    let resp = client.get(&url).header("x-api-key", key).send().await?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("Kaspersky OpenTIP HTTP {status}: {body}"));
    }

    let zone = body
        .get("Zone")
        .and_then(|v| v.as_str())
        .unwrap_or("Grey")
        .to_string();
    let detection = body
        .pointer("/FileGeneralInfo/FileStatus")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    Ok(CloudLookupResult {
        provider: "Kaspersky OpenTIP".into(),
        sha256: clean_hash,
        verdict: zone,
        detection_name: detection,
        raw_summary: serde_json::to_string_pretty(&body).unwrap_or_default(),
    })
}

/// VirusTotal API v3 file hash reputation lookup.
pub async fn query_virustotal(sha256: &str, api_key: &str) -> Result<CloudLookupResult> {
    let key = api_key.trim();
    if key.is_empty() {
        return Err(anyhow!("VirusTotal API key is empty"));
    }
    let clean_hash = validate_sha256(sha256)?;
    let client = build_client()?;
    let url = format!("https://www.virustotal.com/api/v3/files/{clean_hash}");
    let resp = client.get(&url).header("x-apikey", key).send().await?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("VirusTotal HTTP {status}: {body}"));
    }

    let malicious = body
        .pointer("/data/attributes/last_analysis_stats/malicious")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let suspicious = body
        .pointer("/data/attributes/last_analysis_stats/suspicious")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let label = body
        .pointer("/data/attributes/popular_threat_classification/suggested_threat_label")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let verdict = if malicious > 0 {
        format!("Malicious ({malicious} engines)")
    } else if suspicious > 0 {
        format!("Suspicious ({suspicious} engines)")
    } else {
        "Clean / Undetected".into()
    };

    Ok(CloudLookupResult {
        provider: "VirusTotal v3".into(),
        sha256: clean_hash,
        verdict,
        detection_name: label,
        raw_summary: format!("malicious={malicious}, suspicious={suspicious}"),
    })
}

/// abuse.ch MalwareBazaar API v1 hash lookup.
pub async fn query_malwarebazaar(sha256: &str, auth_key: &str) -> Result<CloudLookupResult> {
    let key = auth_key.trim();
    if key.is_empty() {
        return Err(anyhow!("MalwareBazaar Auth-Key is empty"));
    }
    let clean_hash = validate_sha256(sha256)?;
    let client = build_client()?;
    let resp = client
        .post("https://mb-api.abuse.ch/api/v1/")
        .header("Auth-Key", key)
        .form(&[("query", "get_info"), ("hash", clean_hash.as_str())])
        .send()
        .await?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("MalwareBazaar HTTP {status}: {body}"));
    }

    let query_status = body
        .get("query_status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let sig = body
        .pointer("/data/0/signature")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let verdict = if query_status == "ok" {
        "Malicious (MalwareBazaar Hit)".into()
    } else {
        query_status.to_string()
    };

    Ok(CloudLookupResult {
        provider: "abuse.ch MalwareBazaar".into(),
        sha256: clean_hash,
        verdict,
        detection_name: sig,
        raw_summary: serde_json::to_string(&body).unwrap_or_default(),
    })
}
