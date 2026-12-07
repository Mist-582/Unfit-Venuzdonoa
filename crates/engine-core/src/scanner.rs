//! Multi-Engine Malware Scanner combining:
//! 1) SHA-256 / MD5 exact signature lookup (`threat-db`)
//! 2) Pure-Rust YARA scanning (`boreal`)
//! 3) Hardware-accelerated ASM/SIMD entropy & XOR scan (`engine-asm`)
//! 4) Goblin PE/ELF structural heuristics + 28-feature AI model (`ai_engine`)

use crate::ai_engine::{analyze_with_ai, ThreatVerdict};
use crate::quarantine;
use anyhow::Result;
use boreal::{Compiler, Scanner as YaraScanner};
use chrono::Utc;
use md5::Md5;
use memmap2::Mmap;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use threat_db::{downloaded_yara_dir, ThreatDatabase};
use walkdir::WalkDir;

const MAX_SCAN_FILE_BYTES: u64 = 128 * 1024 * 1024; // 128 MB cap per file for weak-PC safety

const EMBEDDED_EICAR_YARA: &str = include_str!("../../../rules/eicar_and_tests.yar");
const EMBEDDED_RANSOM_YARA: &str = include_str!("../../../rules/ransomware_heuristics.yar");
const EMBEDDED_TROJAN_YARA: &str = include_str!("../../../rules/trojans_and_stealers.yar");
const EMBEDDED_SCRIPT_YARA: &str = include_str!("../../../rules/suspicious_scripts.yar");
const EMBEDDED_ADVANCED_YARA: &str = include_str!("../../../rules/usb_and_advanced_threats.yar");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Quick,
    Full,
    Custom,
    SingleFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcoConfig {
    pub eco_mode: bool,
    pub game_mode: bool,
    pub max_threads: usize,
    pub skip_files_over_mb: u64,
}

impl Default for EcoConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        Self {
            eco_mode: true,
            game_mode: false,
            max_threads: (cores / 2).max(1).min(6),
            skip_files_over_mb: 128,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFinding {
    pub file_path: String,
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub verdict: ThreatVerdict,
    pub detection_engine: String,
    pub threat_name: String,
    pub ai_score: f32,
    pub entropy: f64,
    pub yara_matches: Vec<String>,
    pub reasons: Vec<String>,
    pub auto_quarantined: bool,
    pub detected_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scanned_files: usize,
    pub total_files: usize,
    pub bytes_scanned: u64,
    pub threats_found: usize,
    pub current_file: String,
    pub speed_mb_s: f64,
    #[serde(default)]
    pub percent: f32,
    #[serde(default)]
    pub phase: String,
    pub finished: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub mode: ScanMode,
    pub scanned_files: usize,
    pub bytes_scanned: u64,
    pub duration_ms: u128,
    pub throughput_mb_s: f64,
    pub threats: Vec<ThreatFinding>,
    pub cancelled: bool,
}

pub struct CompiledYara {
    pub scanner: YaraScanner,
    pub loaded_rule_files: usize,
    pub skipped_rule_files: usize,
}

/// Compile embedded rules + any synced `.yar` rules from `%LOCALAPPDATA%\UnfitVenuzdonoa\rules\`.
pub fn compile_yara_scanner() -> CompiledYara {
    let mut compiler = Compiler::new();
    let mut loaded = 0usize;
    let mut skipped = 0usize;

    for (name, src) in [
        ("embedded_eicar", EMBEDDED_EICAR_YARA),
        ("embedded_ransom", EMBEDDED_RANSOM_YARA),
        ("embedded_trojan", EMBEDDED_TROJAN_YARA),
        ("embedded_script", EMBEDDED_SCRIPT_YARA),
        ("embedded_advanced", EMBEDDED_ADVANCED_YARA),
    ] {
        if compiler.add_rules_str(src).is_ok() {
            loaded += 1;
        } else {
            skipped += 1;
            let _ = name;
        }
    }

    // Load workspace rules/ if present in dev runs, plus downloaded feeds dir
    for dir in [PathBuf::from("rules"), downloaded_yara_dir()] {
        if dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let is_yar = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
                        .unwrap_or(false);
                    if !is_yar {
                        continue;
                    }
                    // Skip embedded ones when scanning local rules/ folder to avoid duplicate rule name errors
                    if dir == PathBuf::from("rules")
                        && matches!(
                            p.file_name().and_then(|n| n.to_str()),
                            Some(
                                "eicar_and_tests.yar"
                                    | "ransomware_heuristics.yar"
                                    | "trojans_and_stealers.yar"
                                    | "suspicious_scripts.yar"
                                    | "usb_and_advanced_threats.yar"
                            )
                        )
                    {
                        continue;
                    }
                    if let Ok(content) = fs::read_to_string(&p) {
                        if compiler.add_rules_str(&content).is_ok() {
                            loaded += 1;
                        } else {
                            skipped += 1;
                        }
                    }
                }
            }
        }
    }

    CompiledYara {
        scanner: compiler.finalize(),
        loaded_rule_files: loaded,
        skipped_rule_files: skipped,
    }
}

/// Offline Authenticode cryptographic verification via Windows WinVerifyTrust.
/// Returns `true` only if the PE has an intact signature chained to a Windows Trusted Root CA.
pub fn verify_authenticode_signature(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::WinTrust::{
            WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
            WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
            WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        };

        if !path.is_file() {
            return false;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();

        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide.as_ptr(),
            hFile: core::ptr::null_mut(),
            pgKnownSubject: core::ptr::null_mut(),
        };

        let mut guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let mut wt_data: WINTRUST_DATA = unsafe { core::mem::zeroed() };
        wt_data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        wt_data.dwUIChoice = WTD_UI_NONE;
        wt_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        wt_data.dwUnionChoice = WTD_CHOICE_FILE;
        wt_data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        wt_data.dwStateAction = WTD_STATEACTION_VERIFY;
        wt_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let status = unsafe {
            WinVerifyTrust(
                core::ptr::null_mut(),
                &mut guid,
                (&mut wt_data as *mut WINTRUST_DATA).cast(),
            )
        };
        wt_data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            WinVerifyTrust(
                core::ptr::null_mut(),
                &mut guid,
                (&mut wt_data as *mut WINTRUST_DATA).cast(),
            );
        }
        status == 0
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Scan a single file synchronously across Hash DB, YARA (`boreal`), ASM/SIMD, and AI engine.
pub fn scan_single_file(
    path: &Path,
    db: &ThreatDatabase,
    yara: &YaraScanner,
    max_file_bytes: u64,
    auto_quarantine: bool,
) -> Option<ThreatFinding> {
    let excl = crate::exclusions::ExclusionsConfig::load();
    scan_single_file_with_exclusions(path, db, yara, &excl, max_file_bytes, auto_quarantine)
}

pub fn scan_single_file_with_exclusions(
    path: &Path,
    db: &ThreatDatabase,
    yara: &YaraScanner,
    excl: &crate::exclusions::ExclusionsConfig,
    max_file_bytes: u64,
    auto_quarantine: bool,
) -> Option<ThreatFinding> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    if size == 0 || size > max_file_bytes {
        return None;
    }

    // Never scan our own quarantine vault or excluded paths (e.g. Unfit-Zapret)
    let norm = path.to_string_lossy().to_ascii_lowercase();
    if norm.contains("\\unfitvenuzdonoa\\quarantine")
        || norm.ends_with(".uvq")
        || excl.is_path_excluded(path)
    {
        return None;
    }

    // Zero-copy mmap for files >= 4KB, standard read for tiny files
    let file = File::open(path).ok()?;
    let owned_buf;
    let mmap_holder;
    let data: &[u8] = if size >= 4096 {
        if let Ok(m) = unsafe { Mmap::map(&file) } {
            mmap_holder = Some(m);
            mmap_holder.as_ref().unwrap()
        } else {
            drop(file);
            owned_buf = fs::read(path).ok()?;
            &owned_buf
        }
    } else {
        drop(file);
        owned_buf = fs::read(path).ok()?;
        &owned_buf
    };

    scan_bytes_with_exclusions(path, data, db, yara, excl, auto_quarantine)
}

/// Scan an in-memory byte slice across Hash DB, YARA (`boreal`), ASM/SIMD, and AI engine.
pub fn scan_bytes(
    path: &Path,
    data: &[u8],
    db: &ThreatDatabase,
    yara: &YaraScanner,
    auto_quarantine: bool,
) -> Option<ThreatFinding> {
    let excl = crate::exclusions::ExclusionsConfig::load();
    scan_bytes_with_exclusions(path, data, db, yara, &excl, auto_quarantine)
}

pub fn scan_bytes_with_exclusions(
    path: &Path,
    data: &[u8],
    db: &ThreatDatabase,
    yara: &YaraScanner,
    excl: &crate::exclusions::ExclusionsConfig,
    auto_quarantine: bool,
) -> Option<ThreatFinding> {
    if data.is_empty() {
        return None;
    }
    if excl.is_path_excluded(path) {
        return None;
    }
    let size = data.len() as u64;

    let sha256_hex = hex::encode(Sha256::digest(data));
    if excl.is_hash_excluded(&sha256_hex) {
        return None;
    }
    let md5_hex = hex::encode(Md5::digest(data));

    let hash_hit = db.check_hash(&sha256_hex, Some(&md5_hex));

    if let Some((lnk_name, lnk_reasons)) = crate::advanced_detectors::analyze_lnk_shortcut(path, data)
    {
        let mut quarantined = false;
        if auto_quarantine {
            if quarantine::quarantine_file(path, &lnk_name, 96.0).is_ok() {
                quarantined = true;
            }
        }
        return Some(ThreatFinding {
            file_path: path.to_string_lossy().to_string(),
            file_name: path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string(),
            sha256: sha256_hex,
            size_bytes: size,
            verdict: ThreatVerdict::Malicious,
            detection_engine: "USB / LNK Behavioral Engine".into(),
            threat_name: lnk_name,
            ai_score: 96.0,
            entropy: engine_asm::fast_shannon_entropy(data),
            yara_matches: Vec::new(),
            reasons: lnk_reasons,
            auto_quarantined: quarantined,
            detected_at: Utc::now().to_rfc3339(),
        });
    }

    if let Some((bundle_name, bundle_reasons)) =
        crate::advanced_detectors::detect_disk_sideloading_bundle(path, data)
    {
        let mut quarantined = false;
        if auto_quarantine {
            if quarantine::quarantine_file(path, &bundle_name, 97.5).is_ok() {
                quarantined = true;
            }
        }
        return Some(ThreatFinding {
            file_path: path.to_string_lossy().to_string(),
            file_name: path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string(),
            sha256: sha256_hex,
            size_bytes: size,
            verdict: ThreatVerdict::Malicious,
            detection_engine: "DLL Side-Loading Detector".into(),
            threat_name: bundle_name,
            ai_score: 97.5,
            entropy: engine_asm::fast_shannon_entropy(data),
            yara_matches: Vec::new(),
            reasons: bundle_reasons,
            auto_quarantined: quarantined,
            detected_at: Utc::now().to_rfc3339(),
        });
    }

    let is_zip_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("zip"))
        .unwrap_or(false);
    if is_zip_ext && data.len() <= crate::advanced_detectors::MAX_ZIP_BYTES && data.starts_with(b"PK\x03\x04") {
        let entries = crate::advanced_detectors::extract_zip_entries_in_memory(data);
        if let Some((entry_name, bundle_name, mut reasons)) =
            crate::advanced_detectors::detect_zip_bundle_threat(&entries)
        {
            reasons.insert(0, format!("Inside ZIP archive entry '{entry_name}'"));
            let mut quarantined = false;
            if auto_quarantine {
                if quarantine::quarantine_file(path, &bundle_name, 97.0).is_ok() {
                    quarantined = true;
                }
            }
            return Some(ThreatFinding {
                file_path: path.to_string_lossy().to_string(),
                file_name: path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown")
                    .to_string(),
                sha256: sha256_hex,
                size_bytes: size,
                verdict: ThreatVerdict::Malicious,
                detection_engine: "Archive Bundle Scanner (ZIP)".into(),
                threat_name: bundle_name,
                ai_score: 97.0,
                entropy: engine_asm::fast_shannon_entropy(data),
                yara_matches: Vec::new(),
                reasons,
                auto_quarantined: quarantined,
                detected_at: Utc::now().to_rfc3339(),
            });
        }
        for (entry_name, entry_bytes) in entries {
            let vpath = path.join(&entry_name);
            if let Some(inner) =
                scan_bytes_with_exclusions(&vpath, &entry_bytes, db, yara, excl, false)
            {
                if inner.verdict == ThreatVerdict::Malicious {
                    let mut reasons = inner.reasons;
                    reasons.insert(
                        0,
                        format!("Archive entry '{entry_name}' flagged by {}", inner.detection_engine),
                    );
                    let mut quarantined = false;
                    if auto_quarantine {
                        if quarantine::quarantine_file(path, &inner.threat_name, inner.ai_score).is_ok() {
                            quarantined = true;
                        }
                    }
                    return Some(ThreatFinding {
                        file_path: path.to_string_lossy().to_string(),
                        file_name: path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("unknown")
                            .to_string(),
                        sha256: sha256_hex,
                        size_bytes: size,
                        verdict: ThreatVerdict::Malicious,
                        detection_engine: format!("Archive Scanner (ZIP) · {}", inner.detection_engine),
                        threat_name: inner.threat_name,
                        ai_score: inner.ai_score,
                        entropy: inner.entropy,
                        yara_matches: inner.yara_matches,
                        reasons,
                        auto_quarantined: quarantined,
                        detected_at: Utc::now().to_rfc3339(),
                    });
                }
            }
        }
    }

    let mut yara_matches = Vec::new();
    if let Ok(res) = yara.scan_mem(data) {
        for r in res.rules {
            yara_matches.push(r.name.to_string());
        }
    }

    let ai = analyze_with_ai(path, data);

    // For digitally signed executables that were only flagged by heuristics (or generic Process_Injection_APIs),
    // verify the cryptographic signature offline via WinVerifyTrust before raising an alert.
    let only_generic_yara =
        yara_matches.len() == 1 && yara_matches[0] == "Process_Injection_APIs";
    if hash_hit.is_none()
        && ai.has_pe_signature
        && path.is_file()
        && ((yara_matches.is_empty() && ai.verdict != ThreatVerdict::Clean) || only_generic_yara)
        && verify_authenticode_signature(path)
    {
        return None;
    }

    let (verdict, engine, threat_name, mut reasons) = if let Some(sig_name) = hash_hit {
        let mut r = ai.reasons;
        r.insert(0, format!("Exact cryptographic hash match: {sig_name}"));
        (ThreatVerdict::Malicious, "Signature Hash DB", sig_name, r)
    } else if !yara_matches.is_empty() {
        let mut r = ai.reasons;
        r.insert(0, format!("YARA rule match: {}", yara_matches.join(", ")));
        (
            ThreatVerdict::Malicious,
            "YARA-Boreal Engine",
            yara_matches[0].clone(),
            r,
        )
    } else if ai.verdict != ThreatVerdict::Clean {
        let name = if ai.verdict == ThreatVerdict::Malicious {
            format!("AI.Heuristic.{}.High", ai.file_type)
        } else {
            format!("AI.Heuristic.{}.Suspicious", ai.file_type)
        };
        (ai.verdict, "AI Zero-Day + ASM/SIMD", name, ai.reasons)
    } else {
        return None;
    };

    if reasons.is_empty() {
        reasons.push("Flagged by static multi-engine pipeline".into());
    }

    let mut quarantined = false;
    if auto_quarantine && verdict == ThreatVerdict::Malicious {
        if quarantine::quarantine_file(path, &threat_name, ai.ai_score).is_ok() {
            quarantined = true;
        }
    }

    Some(ThreatFinding {
        file_path: path.to_string_lossy().to_string(),
        file_name: path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string(),
        sha256: sha256_hex,
        size_bytes: size,
        verdict,
        detection_engine: engine.to_string(),
        threat_name,
        ai_score: ai.ai_score.max(if verdict == ThreatVerdict::Malicious { 95.0 } else { 45.0 }),
        entropy: ai.entropy,
        yara_matches,
        reasons,
        auto_quarantined: quarantined,
        detected_at: Utc::now().to_rfc3339(),
    })
}

pub fn quick_scan_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for env_key in ["USERPROFILE", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA"] {
        if let Ok(val) = std::env::var(env_key) {
            let p = PathBuf::from(val);
            if env_key == "USERPROFILE" {
                for sub in ["Downloads", "Desktop", "Documents"] {
                    let sp = p.join(sub);
                    if sp.exists() {
                        paths.push(sp);
                    }
                }
            } else if p.exists() {
                paths.push(p);
            }
        }
    }
    if paths.is_empty() {
        paths.push(std::env::temp_dir());
    }
    paths
}

pub fn full_scan_paths() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        for letter in b'C'..=b'Z' {
            let root = PathBuf::from(format!("{}:\\", letter as char));
            if root.exists() {
                drives.push(root);
            }
        }
        if !drives.is_empty() {
            return drives;
        }
    }
    vec![PathBuf::from("/")]
}

fn should_skip_dir(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    s.contains("\\windows\\winsxs")
        || s.contains("\\$recycle.bin")
        || s.contains("\\system volume information")
        || s.contains("\\unfitvenuzdonoa\\quarantine")
        || s.contains("\\unfit venuzdonoa")
        || s.contains("\\unfit-venuzdonoa")
        || s.contains("unfitzapret")
        || s.contains("unfit-zapret")
        || s.ends_with("\\.git")
        || s.ends_with("\\node_modules")
        || s.ends_with("\\target")
}

/// Run a multi-threaded (Eco-Core capped) scan across target paths with live progress callback.
pub fn run_scan<F>(
    mode: ScanMode,
    targets: Vec<PathBuf>,
    db: &ThreatDatabase,
    yara: &YaraScanner,
    eco: &EcoConfig,
    auto_quarantine: bool,
    cancel_flag: Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<ScanSummary>
where
    F: FnMut(ScanProgress) + Send,
{
    let start = Instant::now();
    let max_bytes = eco
        .skip_files_over_mb
        .saturating_mul(1024 * 1024)
        .clamp(1024 * 1024, MAX_SCAN_FILE_BYTES);

    on_progress(ScanProgress {
        scanned_files: 0,
        total_files: 0,
        bytes_scanned: 0,
        threats_found: 0,
        current_file: "Поиск и индексация файлов...".into(),
        speed_mb_s: 0.0,
        percent: 0.0,
        phase: "Индексация файлов".into(),
        finished: false,
        cancelled: false,
    });

    let mut last_discovery_emit = Instant::now();
    let mut files: Vec<PathBuf> = Vec::new();
    for target in targets {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        if target.is_file() {
            files.push(target);
        } else if target.is_dir() {
            let max_depth = match mode {
                ScanMode::Quick => 4,
                _ => 64,
            };
            let walker = WalkDir::new(&target)
                .max_depth(max_depth)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| !e.file_type().is_dir() || !should_skip_dir(e.path()));

            for entry in walker.flatten() {
                if cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                if entry.file_type().is_file() {
                    let p = entry.into_path();
                    if last_discovery_emit.elapsed().as_millis() >= 100 {
                        on_progress(ScanProgress {
                            scanned_files: 0,
                            total_files: files.len() + 1,
                            bytes_scanned: 0,
                            threats_found: 0,
                            current_file: format!(
                                "Индексация: найдено {} файлов ({})...",
                                files.len() + 1,
                                p.display()
                            ),
                            speed_mb_s: 0.0,
                            percent: 0.0,
                            phase: "Индексация файлов".into(),
                            finished: false,
                            cancelled: false,
                        });
                        last_discovery_emit = Instant::now();
                    }
                    files.push(p);
                }
            }
        }
    }

    let total_files = files.len();
    on_progress(ScanProgress {
        scanned_files: 0,
        total_files,
        bytes_scanned: 0,
        threats_found: 0,
        current_file: "Начинаем анализ файлов...".into(),
        speed_mb_s: 0.0,
        percent: 0.0,
        phase: "Сканирование".into(),
        finished: false,
        cancelled: cancel_flag.load(Ordering::Relaxed),
    });
    let scanned_files = Arc::new(AtomicUsize::new(0));
    let bytes_scanned = Arc::new(AtomicU64::new(0));
    let threats_found = Arc::new(AtomicUsize::new(0));

    let num_threads = if eco.eco_mode {
        eco.max_threads.max(1)
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
    };

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .build()?;

    let (tx, rx) = std::sync::mpsc::channel::<(String, Option<ThreatFinding>, u64)>();

    let sf_clone = Arc::clone(&scanned_files);
    let bs_clone = Arc::clone(&bytes_scanned);
    let tf_clone = Arc::clone(&threats_found);
    let cancel_clone = Arc::clone(&cancel_flag);
    let excl = crate::exclusions::ExclusionsConfig::load();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            pool.install(|| {
                files.par_iter().for_each(|path| {
                    if cancel_clone.load(Ordering::Relaxed) {
                        return;
                    }
                    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    let finding = scan_single_file_with_exclusions(
                        path,
                        db,
                        yara,
                        &excl,
                        max_bytes,
                        auto_quarantine,
                    );
                    sf_clone.fetch_add(1, Ordering::Relaxed);
                    bs_clone.fetch_add(size.min(max_bytes), Ordering::Relaxed);
                    if finding.is_some() {
                        tf_clone.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = tx.send((path.to_string_lossy().to_string(), finding, size));
                });
            });
            drop(tx);
        });

        let mut threats = Vec::new();
        let mut last_emit = Instant::now();
        let mut first_emitted = false;

        for (cur_path, finding, _) in rx {
            if let Some(f) = finding {
                threats.push(f);
            }
            if !first_emitted || last_emit.elapsed().as_millis() >= 80 {
                first_emitted = true;
                let elapsed_s = start.elapsed().as_secs_f64().max(0.001);
                let b = bytes_scanned.load(Ordering::Relaxed);
                let sf = scanned_files.load(Ordering::Relaxed);
                let pct = if total_files > 0 {
                    ((sf as f32 / total_files as f32) * 100.0).min(100.0)
                } else {
                    100.0
                };
                on_progress(ScanProgress {
                    scanned_files: sf,
                    total_files,
                    bytes_scanned: b,
                    threats_found: threats_found.load(Ordering::Relaxed),
                    current_file: cur_path,
                    speed_mb_s: (b as f64 / (1024.0 * 1024.0)) / elapsed_s,
                    percent: pct,
                    phase: "Сканирование".into(),
                    finished: false,
                    cancelled: cancel_flag.load(Ordering::Relaxed),
                });
                last_emit = Instant::now();
            }
        }

        let elapsed_ms = start.elapsed().as_millis();
        let elapsed_s = start.elapsed().as_secs_f64().max(0.001);
        let final_bytes = bytes_scanned.load(Ordering::Relaxed);
        let final_scanned = scanned_files.load(Ordering::Relaxed);
        let cancelled = cancel_flag.load(Ordering::Relaxed);
        let throughput = (final_bytes as f64 / (1024.0 * 1024.0)) / elapsed_s;
        let final_pct = if cancelled && total_files > 0 {
            ((final_scanned as f32 / total_files as f32) * 100.0).min(100.0)
        } else {
            100.0
        };

        on_progress(ScanProgress {
            scanned_files: final_scanned,
            total_files,
            bytes_scanned: final_bytes,
            threats_found: threats.len(),
            current_file: if cancelled {
                "Сканирование остановлено пользователем".into()
            } else {
                "Проверка завершена".into()
            },
            speed_mb_s: throughput,
            percent: final_pct,
            phase: if cancelled {
                "Отменено".into()
            } else {
                "Завершено".into()
            },
            finished: true,
            cancelled,
        });

        Ok(ScanSummary {
            mode,
            scanned_files: final_scanned,
            bytes_scanned: final_bytes,
            duration_ms: elapsed_ms,
            throughput_mb_s: throughput,
            threats,
            cancelled,
        })
    })
}
