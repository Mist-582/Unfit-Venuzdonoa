//! Built-in Trusted Exclusions (including Mist-582/Unfit-Zapret) & User Whitelist.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use threat_db::app_data_dir;

const BUILTIN_PATH_FRAGMENTS: &[&str] = &[
    "unfitzapret",
    "unfit-zapret",
    "unfit_zapret",
    "unfitvenuzdonoa",
    "unfit-venuzdonoa",
    "unfit venuzdonoa",
    "unfit_venuzdonoa",
];

const BUILTIN_FILENAMES: &[&str] = &[
    "unfit-zapret.exe",
    "unfit-zapret-setup.exe",
    "unfitzapret.exe",
    "unfit-venuzdonoa.exe",
    "unfit-venuzdonoa-college.exe",
    "unfit-venuzdonoa-college-setup.exe",
    "unfit-setup.exe",
    "unfit-cli.exe",
    "winws.exe",
    "winws2.exe",
    "windivert.dll",
    "windivert64.sys",
    "windivert32.sys",
    "cygwin1.dll",
];

fn current_exe_path_lower() -> Option<&'static str> {
    static PATH_LOW: OnceLock<Option<String>> = OnceLock::new();
    PATH_LOW
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().to_ascii_lowercase())
        })
        .as_deref()
}

fn current_exe_sha256_lower() -> Option<&'static str> {
    static HASH_LOW: OnceLock<Option<String>> = OnceLock::new();
    HASH_LOW
        .get_or_init(|| {
            if cfg!(test) {
                return None;
            }
            let h = crate::self_defense::compute_current_exe_sha256();
            if h.is_empty() {
                None
            } else {
                Some(h.to_ascii_lowercase())
            }
        })
        .as_deref()
}

const BUILTIN_TRUSTED_SHA256: &[(&str, &str)] = &[
    (
        "6506def269c1ceb85b29c66f792fda6df081b5bc5bf3059f35afa99555bd91aa",
        "Mist-582/Unfit-Zapret v2.4.4 Setup",
    ),
    (
        "78f87fc6e3f242aeb1740fedbdb41600483306a7f5c07025d57d906da9b25ab9",
        "Mist-582/Unfit-Zapret v2.4.4 Win64 Archive",
    ),
    (
        "358c717e14ee1ad216b13e4ce6724e02d0a9ac8a014cbaaf4e57fe7d5eaaa804",
        "Mist-582/Unfit-Zapret v2.4.4 Win-x86 Archive",
    ),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExclusionItem {
    pub value: String,
    pub kind: String,
    pub builtin: bool,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExclusionsConfig {
    pub user_entries: Vec<String>,
    #[serde(default)]
    pub hmac_sha256: Option<String>,
    #[serde(skip)]
    pub tamper_detected: bool,
}

fn exclusions_file_path() -> PathBuf {
    app_data_dir().join("exclusions.json")
}

fn compute_entries_hmac_with_key(entries: &[String], key: &[u8]) -> String {
    let mut normalized: Vec<String> = entries
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    normalized.sort();
    let canonical = format!("UV-EXCL-V1\n{}", normalized.join("\n"));
    crate::self_defense::hmac_sha256_hex(key, canonical.as_bytes())
}

fn verify_loaded_config_with_key(mut cfg: ExclusionsConfig, key: &[u8]) -> ExclusionsConfig {
    if cfg.user_entries.is_empty() {
        cfg.tamper_detected = false;
        return cfg;
    }
    let expected = compute_entries_hmac_with_key(&cfg.user_entries, key);
    let valid = cfg
        .hmac_sha256
        .as_deref()
        .map(|sig| crate::self_defense::constant_time_eq(sig.trim(), &expected))
        .unwrap_or(false);

    if valid {
        cfg.tamper_detected = false;
        cfg
    } else {
        // Tamper detected: reject all unsigned or forged user exclusions!
        ExclusionsConfig {
            user_entries: Vec::new(),
            hmac_sha256: None,
            tamper_detected: true,
        }
    }
}

impl ExclusionsConfig {
    pub fn load() -> Self {
        let p = exclusions_file_path();
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(mut cfg) = serde_json::from_str::<ExclusionsConfig>(&raw) {
                let key = crate::self_defense::load_or_create_tamper_key();
                if key.is_empty() && crate::self_defense::is_tamper_key_admin_locked() {
                    cfg.tamper_detected = false;
                    return cfg;
                }
                return verify_loaded_config_with_key(cfg, &key);
            }
        }
        Self::default()
    }

    pub fn save(&mut self) -> Result<()> {
        let p = exclusions_file_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let key = crate::self_defense::load_or_create_tamper_key();
        if key.is_empty() {
            return Err(anyhow::anyhow!(
                "Требуются права администратора для изменения защищённых исключений"
            ));
        }
        self.hmac_sha256 = Some(compute_entries_hmac_with_key(&self.user_entries, &key));
        self.tamper_detected = false;
        fs::write(&p, serde_json::to_string_pretty(self)?)?;
        let _ = crate::self_defense::harden_single_path_readonly_for_users(&p);
        Ok(())
    }

    pub fn is_path_excluded(&self, path: &Path) -> bool {
        let full = path.to_string_lossy().to_ascii_lowercase();
        if let Some(self_path) = current_exe_path_lower() {
            if full == self_path {
                return true;
            }
        }
        if BUILTIN_PATH_FRAGMENTS.iter().any(|frag| full.contains(frag)) {
            return true;
        }
        if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
            let low = fname.to_ascii_lowercase();
            if low.starts_with("unfit-venuzdonoa") || BUILTIN_FILENAMES.iter().any(|&f| f == low) {
                return true;
            }
        }
        for entry in &self.user_entries {
            let e = entry.trim().to_ascii_lowercase();
            if !e.is_empty() && full.contains(&e) {
                return true;
            }
        }
        false
    }

    pub fn is_hash_excluded(&self, sha256_lower: &str) -> bool {
        if let Some(self_hash) = current_exe_sha256_lower() {
            if self_hash.eq_ignore_ascii_case(sha256_lower) {
                return true;
            }
        }
        BUILTIN_TRUSTED_SHA256
            .iter()
            .any(|(h, _)| h.eq_ignore_ascii_case(sha256_lower))
    }

    pub fn is_process_excluded(&self, name: &str, exe_path: &str) -> bool {
        let low_name = name.to_ascii_lowercase();
        let low_path = exe_path.to_ascii_lowercase();
        if BUILTIN_FILENAMES.iter().any(|&f| f == low_name) {
            return true;
        }
        if BUILTIN_PATH_FRAGMENTS
            .iter()
            .any(|frag| low_path.contains(frag) || low_name.contains(frag))
        {
            return true;
        }
        for entry in &self.user_entries {
            let e = entry.trim().to_ascii_lowercase();
            if !e.is_empty() && (low_path.contains(&e) || low_name == e) {
                return true;
            }
        }
        false
    }

    pub fn list_all(&self) -> Vec<ExclusionItem> {
        let mut items = vec![
            ExclusionItem {
                value: "Mist-582/Unfit-Zapret (UnfitZapret, winws.exe, winws2.exe, WinDivert64.sys)"
                    .into(),
                kind: "Trusted Suite".into(),
                builtin: true,
                note: "Встроенное исключение автора (Mist-582)".into(),
            },
            ExclusionItem {
                value: "Unfit Venuzdonoa (Core + AES-256 Quarantine)".into(),
                kind: "Self-Protection".into(),
                builtin: true,
                note: "Системные файлы и карантин антивируса".into(),
            },
        ];

        for entry in &self.user_entries {
            items.push(ExclusionItem {
                value: entry.clone(),
                kind: "User Rule".into(),
                builtin: false,
                note: "Пользовательское исключение".into(),
            });
        }
        items
    }

    pub fn add_user_exclusion(&mut self, raw: &str) -> Result<Vec<ExclusionItem>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(self.list_all());
        }
        if !self
            .user_entries
            .iter()
            .any(|e| e.eq_ignore_ascii_case(trimmed))
        {
            self.user_entries.push(trimmed.to_string());
            self.save()?;
        }
        Ok(self.list_all())
    }

    pub fn remove_user_exclusion(&mut self, raw: &str) -> Result<Vec<ExclusionItem>> {
        let trimmed = raw.trim();
        self.user_entries
            .retain(|e| !e.eq_ignore_ascii_case(trimmed));
        self.save()?;
        Ok(self.list_all())
    }
}

/// Fast static check used by lower-level helpers without needing a lock.
#[inline]
pub fn is_builtin_trusted_path(path: &Path) -> bool {
    ExclusionsConfig::default().is_path_excluded(path)
}

#[inline]
pub fn is_builtin_trusted_hash(sha256_lower: &str) -> bool {
    ExclusionsConfig::default().is_hash_excluded(sha256_lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unfit_zapret_builtin_exclusions() {
        let cfg = ExclusionsConfig::default();
        assert!(cfg.is_path_excluded(Path::new(r"C:\UnfitZapret\Unfit-Zapret.exe")));
        assert!(cfg.is_path_excluded(Path::new(r"C:\UnfitZapret\bin\winws.exe")));
        assert!(cfg.is_path_excluded(Path::new(r"C:\UnfitZapret\bin\WinDivert64.sys")));
        assert!(cfg.is_process_excluded("winws2.exe", r"C:\Tools\winws2.exe"));
        assert!(cfg.is_hash_excluded(
            "6506def269c1ceb85b29c66f792fda6df081b5bc5bf3059f35afa99555bd91aa"
        ));
        assert!(!cfg.is_path_excluded(Path::new(r"C:\Users\test\Downloads\evil.exe")));
    }

    #[test]
    fn test_user_exclusion_matching() {
        let mut cfg = ExclusionsConfig::default();
        cfg.user_entries.push(r"D:\Dev\MyTool.exe".into());
        assert!(cfg.is_path_excluded(Path::new(r"D:\Dev\MyTool.exe")));
        assert!(cfg.is_process_excluded("MyTool.exe", r"D:\Dev\MyTool.exe"));
    }

    #[test]
    fn test_tampered_exclusions_json_is_rejected() {
        let key = b"unit-test-tamper-key-0123456789ab";
        let forged: ExclusionsConfig = serde_json::from_str(
            r#"{"user_entries":["C:\\malware\\trojan.exe"],"hmac_sha256":"deadbeef"}"#,
        )
        .unwrap();
        let checked = verify_loaded_config_with_key(forged, key);
        assert!(checked.tamper_detected);
        assert!(checked.user_entries.is_empty());

        let valid_entries = vec![r"D:\Games\SafeMod".to_string()];
        let sig = compute_entries_hmac_with_key(&valid_entries, key);
        let legit = ExclusionsConfig {
            user_entries: valid_entries,
            hmac_sha256: Some(sig),
            tamper_detected: false,
        };
        let verified = verify_loaded_config_with_key(legit, key);
        assert!(!verified.tamper_detected);
        assert_eq!(verified.user_entries.len(), 1);
    }

    #[test]
    fn test_self_binaries_and_install_dir_are_excluded() {
        let cfg = ExclusionsConfig::default();
        assert!(cfg.is_path_excluded(Path::new(r"C:\Downloads\Unfit-Venuzdonoa-College.exe")));
        assert!(cfg.is_path_excluded(Path::new(r"C:\Downloads\Unfit-Venuzdonoa-v1.4.4-Setup.exe")));
        assert!(cfg.is_path_excluded(Path::new(
            r"C:\Program Files\Unfit Venuzdonoa\Uninstall.exe"
        )));
        assert!(cfg.is_path_excluded(Path::new(
            r"C:\Program Files\Unfit Venuzdonoa\rules\eicar_and_tests.yar"
        )));
    }
}
