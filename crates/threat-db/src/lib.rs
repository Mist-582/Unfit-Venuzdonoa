pub mod cloud;
pub mod feeds;
pub mod updater;

use anyhow::Result;
use chrono::Utc;
use feeds::{default_verified_feeds, FeedDescriptor, FeedKind, FeedSyncStatus, FeedUpdateReport};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

pub fn app_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("UnfitVenuzdonoa");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".unfit-venuzdonoa");
    }
    PathBuf::from(".unfit-venuzdonoa")
}

const MAX_HASHES_PER_FEED: usize = 100_000;
const MAX_DOMAINS_PER_FEED: usize = 80_000;
const MAX_BLOCKLIST_EXPORT: usize = 5_000;

fn is_critical_safe_domain(d: &str) -> bool {
    matches!(
        d,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "github.com"
            | "raw.githubusercontent.com"
            | "api.github.com"
            | "microsoft.com"
            | "windowsupdate.com"
            | "update.microsoft.com"
            | "google.com"
            | "googleapis.com"
            | "apple.com"
            | "mozilla.org"
            | "ubuntu.com"
            | "cloudflare.com"
            | "kaspersky.com"
            | "opentip.kaspersky.com"
    )
}

fn is_non_routable_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlReputation {
    pub input: String,
    pub host: String,
    pub is_malicious: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStats {
    pub sha256_count: usize,
    pub md5_count: usize,
    pub domain_count: usize,
    pub ip_count: usize,
    pub last_updated: Option<String>,
    pub yara_rules_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedDb {
    last_updated: Option<String>,
    #[serde(default)]
    db_generation: u64,
    sha256_sigs: HashMap<String, String>,
    md5_sigs: HashMap<String, String>,
    #[serde(default)]
    imphash_sigs: HashMap<String, String>,
    domain_hashes: Vec<u64>,
    sample_bad_domains: Vec<String>,
    bad_ips: Vec<String>,
}

/// Low-RAM threat intelligence database using compact 64-bit domain hashes
/// and exact SHA-256/MD5 malware maps.
#[derive(Debug, Clone)]
pub struct ThreatDatabase {
    pub last_updated: Option<String>,
    pub db_generation: u64,
    pub sha256_sigs: HashMap<String, String>,
    pub md5_sigs: HashMap<String, String>,
    pub imphash_sigs: HashMap<String, String>,
    pub domain_hashes: HashSet<u64>,
    pub sample_bad_domains: Vec<String>,
    pub bad_ips: HashSet<String>,
}

impl Default for ThreatDatabase {
    fn default() -> Self {
        Self::load_or_init()
    }
}

pub fn db_file_path() -> PathBuf {
    app_data_dir().join("db").join("threat_db.json")
}

pub fn downloaded_yara_dir() -> PathBuf {
    app_data_dir().join("db").join("yara_feeds")
}

#[inline]
pub fn fnv1a_domain_hash(domain: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in domain.trim().to_ascii_lowercase().bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x00000100000001B3);
    }
    h
}

impl ThreatDatabase {
    pub fn with_builtin_signatures() -> Self {
        let mut sha256_sigs = HashMap::new();
        let mut md5_sigs = HashMap::new();
        let mut domain_hashes = HashSet::new();
        let mut sample_bad_domains = Vec::new();
        let mut bad_ips = HashSet::new();

        // Standard EICAR anti-malware test file hashes
        sha256_sigs.insert(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            "EICAR-Standard-AntiVirus-Test-File".into(),
        );
        md5_sigs.insert(
            "44d88612fea8a8f36de82e1278abb02f".into(),
            "EICAR-Standard-AntiVirus-Test-File".into(),
        );

        // Well-known WannaCry / NotPetya / LockBit reference hashes
        sha256_sigs.insert(
            "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa".into(),
            "Ransomware.WannaCry.Gen".into(),
        );
        sha256_sigs.insert(
            "027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745".into(),
            "Ransomware.NotPetya.Gen".into(),
        );
        sha256_sigs.insert(
            "7a96afab4d5fe08b1362fbf8a847655beeac16fe4496c965c8495f6bffaee98b".into(),
            "Trojan.PlugX.USB.EncryptedPayload.WL".into(),
        );

        for d in [
            "malware.wicar.org",
            "testsafebrowsing.appspot.com",
            "amtso.eicar.org",
        ] {
            domain_hashes.insert(fnv1a_domain_hash(d));
            sample_bad_domains.push(d.into());
        }

        // Known example test-net / placeholder C2 entries replaced on live sync
        bad_ips.insert("198.51.100.66".into());

        let imphash_sigs = HashMap::new();

        Self {
            last_updated: None,
            db_generation: 1,
            sha256_sigs,
            md5_sigs,
            imphash_sigs,
            domain_hashes,
            sample_bad_domains,
            bad_ips,
        }
    }

    pub fn load_or_init() -> Self {
        let mut db = Self::with_builtin_signatures();
        let path = db_file_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(persisted) = serde_json::from_str::<PersistedDb>(&raw) {
                db.last_updated = persisted.last_updated;
                db.db_generation = persisted.db_generation.max(1);
                db.sha256_sigs.extend(persisted.sha256_sigs);
                db.md5_sigs.extend(persisted.md5_sigs);
                db.imphash_sigs.extend(persisted.imphash_sigs);
                db.domain_hashes.extend(persisted.domain_hashes);
                for d in persisted.sample_bad_domains {
                    if db.sample_bad_domains.len() < MAX_BLOCKLIST_EXPORT
                        && !db.sample_bad_domains.contains(&d)
                    {
                        db.sample_bad_domains.push(d);
                    }
                }
                db.bad_ips.extend(persisted.bad_ips);
            }
        }
        db
    }

    pub fn save(&self) -> Result<()> {
        let path = db_file_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let persisted = PersistedDb {
            last_updated: self.last_updated.clone(),
            db_generation: self.db_generation,
            sha256_sigs: self.sha256_sigs.clone(),
            md5_sigs: self.md5_sigs.clone(),
            imphash_sigs: self.imphash_sigs.clone(),
            domain_hashes: self.domain_hashes.iter().copied().collect(),
            sample_bad_domains: self
                .sample_bad_domains
                .iter()
                .take(MAX_BLOCKLIST_EXPORT)
                .cloned()
                .collect(),
            bad_ips: self.bad_ips.iter().cloned().collect(),
        };
        let json = serde_json::to_string(&persisted)?;
        fs::write(path, json)?;
        Ok(())
    }

    pub fn stats(&self) -> DbStats {
        DbStats {
            sha256_count: self.sha256_sigs.len(),
            md5_count: self.md5_sigs.len(),
            domain_count: self.domain_hashes.len(),
            ip_count: self.bad_ips.len(),
            last_updated: self.last_updated.clone(),
            yara_rules_dir: downloaded_yara_dir().display().to_string(),
        }
    }

    pub fn check_hash(&self, sha256_lower: &str, md5_lower: Option<&str>) -> Option<String> {
        if let Some(name) = self.sha256_sigs.get(sha256_lower) {
            return Some(name.clone());
        }
        if let Some(md5) = md5_lower {
            if let Some(name) = self.md5_sigs.get(md5) {
                return Some(name.clone());
            }
        }
        None
    }

    pub fn check_imphash(&self, imphash_lower: &str) -> Option<String> {
        self.imphash_sigs.get(imphash_lower).cloned()
    }

    pub fn check_domain(&self, domain: &str) -> bool {
        let clean = domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        if self.domain_hashes.contains(&fnv1a_domain_hash(&clean)) {
            return true;
        }
        // Check parent domain suffixes (e.g. sub.evil.com -> evil.com)
        let mut rest = clean.as_str();
        while let Some(pos) = rest.find('.') {
            rest = &rest[pos + 1..];
            if rest.contains('.') && self.domain_hashes.contains(&fnv1a_domain_hash(rest)) {
                return true;
            }
        }
        false
    }

    pub fn check_ip(&self, ip: &str) -> bool {
        let trimmed = ip.trim();
        if let Ok(parsed) = trimmed.parse::<IpAddr>() {
            return self.bad_ips.contains(&parsed.to_string());
        }
        self.bad_ips.contains(trimmed)
    }

    pub fn check_url(&self, raw_url: &str) -> UrlReputation {
        let trimmed = raw_url.trim();
        let host = extract_host(trimmed);
        if host.is_empty() {
            return UrlReputation {
                input: trimmed.into(),
                host: "".into(),
                is_malicious: false,
                reason: "Could not parse host from input".into(),
            };
        }

        if self.check_ip(&host) {
            return UrlReputation {
                input: trimmed.into(),
                host,
                is_malicious: true,
                reason: "Matched verified C2/Botnet IP feed".into(),
            };
        }

        if self.check_domain(&host) {
            return UrlReputation {
                input: trimmed.into(),
                host,
                is_malicious: true,
                reason: "Matched verified Malware/Phishing domain blocklist".into(),
            };
        }

        UrlReputation {
            input: trimmed.into(),
            host,
            is_malicious: false,
            reason: "Not present in local threat feeds".into(),
        }
    }

    /// Synchronize all verified open-source threat intelligence feeds concurrently.
    pub async fn update_from_feeds(&mut self) -> Result<FeedUpdateReport> {
        let client = reqwest::Client::builder()
            .user_agent("UnfitVenuzdonoa/1.0")
            .timeout(std::time::Duration::from_secs(20))
            .build()?;

        let feeds = default_verified_feeds();
        let mut handles = Vec::with_capacity(feeds.len());
        for feed in feeds {
            let c = client.clone();
            handles.push(tokio::spawn(async move {
                let res = fetch_single_feed(&c, &feed).await;
                (feed, res)
            }));
        }

        let yara_dir = downloaded_yara_dir();
        fs::create_dir_all(&yara_dir)?;

        let mut feed_results = Vec::new();
        let mut yara_files_saved = 0usize;

        for handle in handles {
            let (feed, res) = match handle.await {
                Ok(pair) => pair,
                Err(e) => {
                    feed_results.push(FeedSyncStatus {
                        id: "task".into(),
                        name: "Background feed task".into(),
                        ok: false,
                        entries_added: 0,
                        error: Some(e.to_string()),
                    });
                    continue;
                }
            };

            match res {
                Ok(body) => match self.ingest_feed(&feed, &body, &yara_dir, &mut yara_files_saved) {
                    Ok(added) => feed_results.push(FeedSyncStatus {
                        id: feed.id,
                        name: feed.name,
                        ok: true,
                        entries_added: added,
                        error: None,
                    }),
                    Err(err) => feed_results.push(FeedSyncStatus {
                        id: feed.id,
                        name: feed.name,
                        ok: false,
                        entries_added: 0,
                        error: Some(err.to_string()),
                    }),
                },
                Err(err) => {
                    feed_results.push(FeedSyncStatus {
                        id: feed.id,
                        name: feed.name,
                        ok: false,
                        entries_added: 0,
                        error: Some(err.to_string()),
                    });
                }
            }
        }

        self.last_updated = Some(Utc::now().to_rfc3339());
        self.db_generation = self.db_generation.wrapping_add(1).max(1);
        self.save()?;

        Ok(FeedUpdateReport {
            updated_at: self.last_updated.clone().unwrap_or_default(),
            total_hashes: self.sha256_sigs.len() + self.md5_sigs.len(),
            total_domains: self.domain_hashes.len(),
            total_ips: self.bad_ips.len(),
            yara_files_saved,
            feed_results,
        })
    }

    fn ingest_feed(
        &mut self,
        feed: &FeedDescriptor,
        body: &str,
        yara_dir: &PathBuf,
        yara_files_saved: &mut usize,
    ) -> Result<usize> {
        match feed.kind {
            FeedKind::Hashes => {
                let mut count = 0usize;
                for line in body.lines() {
                    if count >= MAX_HASHES_PER_FEED {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                        continue;
                    }
                    let (raw_hash, label) = if let Some((h, lbl)) = trimmed.split_once(';') {
                        let clean_lbl = lbl.trim();
                        (
                            h.split_whitespace().next().unwrap_or(""),
                            if clean_lbl.is_empty() {
                                format!("ThreatIntel.{}", feed.id)
                            } else {
                                clean_lbl.to_string()
                            },
                        )
                    } else {
                        (
                            trimmed.split_whitespace().next().unwrap_or(""),
                            format!("ThreatIntel.{}", feed.id),
                        )
                    };
                    let hash = raw_hash.trim().to_ascii_lowercase();
                    if let Some(imp) = hash.strip_prefix("imphash:") {
                        if imp.len() == 32 && imp.bytes().all(|b| b.is_ascii_hexdigit()) {
                            self.imphash_sigs.entry(imp.to_string()).or_insert(label);
                            count += 1;
                        }
                    } else if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                        self.sha256_sigs.entry(hash).or_insert(label);
                        count += 1;
                    } else if hash.len() == 32 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                        self.md5_sigs.entry(hash).or_insert(label);
                        count += 1;
                    }
                }
                Ok(count)
            }
            FeedKind::Domains => {
                let mut count = 0usize;
                for line in body.lines() {
                    if count >= MAX_DOMAINS_PER_FEED {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty()
                        || trimmed.starts_with('#')
                        || trimmed.starts_with('!')
                        || trimmed.starts_with(';')
                    {
                        continue;
                    }
                    let line_no_comment = trimmed
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if line_no_comment.is_empty() {
                        continue;
                    }
                    let mut tokens = line_no_comment.split_whitespace();
                    let first = tokens
                        .next()
                        .unwrap_or("")
                        .trim_start_matches("||")
                        .trim_end_matches('^');
                    let candidate = if matches!(first, "0.0.0.0" | "127.0.0.1" | "::1" | "::") {
                        tokens
                            .next()
                            .unwrap_or("")
                            .trim_start_matches("||")
                            .trim_end_matches('^')
                    } else {
                        first
                    };
                    if candidate.is_empty() {
                        continue;
                    }
                    if let Ok(ip) = candidate.parse::<IpAddr>() {
                        if !is_non_routable_ip(&ip) {
                            self.bad_ips.insert(ip.to_string());
                            count += 1;
                        }
                    } else if candidate.contains('.')
                        && candidate.len() <= 253
                        && candidate
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                    {
                        let lower = candidate.trim_end_matches('.').to_ascii_lowercase();
                        if !lower.is_empty() && !is_critical_safe_domain(&lower) {
                            self.domain_hashes.insert(fnv1a_domain_hash(&lower));
                            if self.sample_bad_domains.len() < MAX_BLOCKLIST_EXPORT {
                                self.sample_bad_domains.push(lower);
                            }
                            count += 1;
                        }
                    }
                }
                Ok(count)
            }
            FeedKind::Urls => {
                let mut count = 0usize;
                for line in body.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                        continue;
                    }
                    let host = extract_host(trimmed);
                    if !host.is_empty() && !is_critical_safe_domain(&host) {
                        if let Ok(ip) = host.parse::<IpAddr>() {
                            if !is_non_routable_ip(&ip) {
                                self.bad_ips.insert(ip.to_string());
                                count += 1;
                            }
                        } else {
                            self.domain_hashes.insert(fnv1a_domain_hash(&host));
                            if self.sample_bad_domains.len() < MAX_BLOCKLIST_EXPORT {
                                self.sample_bad_domains.push(host);
                            }
                            count += 1;
                        }
                    }
                }
                Ok(count)
            }
            FeedKind::Ips => {
                let mut count = 0usize;
                for line in body.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                        continue;
                    }
                    let clean = trimmed
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim();
                    let ip_token = clean.split_whitespace().next().unwrap_or("");
                    if let Ok(ip) = ip_token.parse::<IpAddr>() {
                        if !is_non_routable_ip(&ip) {
                            self.bad_ips.insert(ip.to_string());
                            count += 1;
                        }
                    }
                }
                Ok(count)
            }
            FeedKind::Yara => {
                let file_name = format!("{}.yar", feed.id);
                let out_path = yara_dir.join(file_name);
                fs::write(&out_path, body)?;
                *yara_files_saved += 1;
                Ok(1)
            }
        }
    }
}

async fn fetch_single_feed(client: &reqwest::Client, feed: &FeedDescriptor) -> Result<String> {
    let resp = client.get(&feed.url).send().await?.error_for_status()?;
    Ok(resp.text().await?)
}

pub fn extract_host(raw: &str) -> String {
    let mut s = raw.trim();
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest;
            break;
        }
    }
    let authority = s.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(inner) = host_port.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_eicar_and_domain_check() {
        let db = ThreatDatabase::with_builtin_signatures();
        assert_eq!(
            db.check_hash(
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                None
            )
            .as_deref(),
            Some("EICAR-Standard-AntiVirus-Test-File")
        );
        assert!(db.check_domain("sub.malware.wicar.org"));
        assert!(!db.check_domain("github.com"));
        assert!(db.check_url("https://malware.wicar.org/drop.exe").is_malicious);
    }

    #[test]
    fn test_ingest_hostfile_comments_and_private_ips() {
        let mut db = ThreatDatabase::with_builtin_signatures();
        let tmp_yara = std::env::temp_dir().join("unfit_test_yara_unused");
        let mut yara_saved = 0usize;

        let dom_feed = FeedDescriptor {
            id: "test_dom".into(),
            name: "test".into(),
            kind: FeedKind::Domains,
            url: "https://example.invalid".into(),
            source_org: "test".into(),
        };
        let added = db.ingest_feed(
            &dom_feed,
            "; comment\n! adblock\n0.0.0.0 bad-c2.example\n127.0.0.1 github.com\n0.0.0.0 localhost\n127.0.0.1 evil-phish.org # note\n",
            &tmp_yara,
            &mut yara_saved,
        ).unwrap();
        assert_eq!(added, 2);
        assert!(db.check_domain("bad-c2.example"));
        assert!(db.check_domain("evil-phish.org"));
        assert!(!db.check_domain("github.com"));
        assert!(!db.check_domain("localhost"));

        let ip_feed = FeedDescriptor {
            id: "test_ip".into(),
            name: "test_ip".into(),
            kind: FeedKind::Ips,
            url: "https://example.invalid".into(),
            source_org: "test".into(),
        };
        let ip_added = db.ingest_feed(
            &ip_feed,
            "; header\n127.0.0.1\n192.168.1.10\n10.0.0.5\n45.155.205.99\t7 # C2\n",
            &tmp_yara,
            &mut yara_saved,
        ).unwrap();
        assert_eq!(ip_added, 1);
        assert!(db.check_ip("45.155.205.99"));
        assert!(!db.check_ip("192.168.1.10"));
    }

    #[test]
    fn test_extract_host_variants() {
        assert_eq!(extract_host("https://user:pass@evil.com:8443/a?b=1#c"), "evil.com");
        assert_eq!(extract_host("evil.org?foo=bar"), "evil.org");
        assert_eq!(extract_host("http://[2001:db8::1]:8080/payload"), "2001:db8::1");
    }
}
