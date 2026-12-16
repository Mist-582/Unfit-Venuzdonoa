//! Multi-Engine Malware Scanner combining:
//! 1) SHA-256 / MD5 exact signature lookup (`threat-db`)
//! 2) Pure-Rust YARA scanning (`boreal`)
//! 3) Hardware-accelerated ASM/SIMD entropy & XOR scan (`engine-asm`)
//! 4) Goblin PE/ELF structural heuristics + 28-feature AI model (`ai_engine`)

use crate::ai_engine::{analyze_with_ai, ThreatVerdict};
use crate::pe_intel;
use crate::quarantine;
use crate::scan_cache::{file_mtime_secs, CleanScanCache};
use crate::trust;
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

include!(concat!(env!("OUT_DIR"), "/embedded_yara.rs"));

fn decode_xor_bytes(enc: &[u8]) -> Vec<u8> {
    enc.iter()
        .enumerate()
        .map(|(idx, &b)| b ^ YARA_XOR_KEY[idx & 15].wrapping_add((idx as u8).wrapping_mul(31)))
        .collect()
}

/// Return standard 68-byte EICAR test signature decoded at runtime so no plaintext EICAR literal sits in `.rdata`.
pub fn eicar_test_bytes() -> Vec<u8> {
    decode_xor_bytes(ENCODED_EICAR)
}

pub(crate) fn decode_xor_str(enc: &[u8]) -> String {
    String::from_utf8(decode_xor_bytes(enc)).unwrap_or_default()
}

pub(crate) fn decoded_script_patterns() -> &'static [(String, &'static str)] {
    static CACHE: std::sync::OnceLock<Vec<(String, &'static str)>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        ENCODED_SCRIPT_PATTERNS
            .iter()
            .map(|&(enc, desc)| (decode_xor_str(enc), desc))
            .collect()
    })
}

pub(crate) fn decoded_lolbin_patterns() -> &'static [(String, &'static str)] {
    static CACHE: std::sync::OnceLock<Vec<(String, &'static str)>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        ENCODED_LOLBIN_PATTERNS
            .iter()
            .map(|&(enc, desc)| (decode_xor_str(enc), desc))
            .collect()
    })
}

pub(crate) fn tok_frombase64string() -> &'static str {
    decoded_script_patterns()[1].0.as_str()
}

pub(crate) fn tok_invoke_expression() -> &'static str {
    decoded_script_patterns()[2].0.as_str()
}

pub(crate) fn tok_downloadstring() -> &'static str {
    decoded_script_patterns()[6].0.trim_end_matches('(')
}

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

/// Compile XOR-decoded embedded rules + validated synced `.yar` rules from `%LOCALAPPDATA%\UnfitVenuzdonoa\rules\`.
pub fn compile_yara_scanner() -> CompiledYara {
    let mut compiler = Compiler::new();
    let mut loaded = 0usize;
    let mut skipped = 0usize;

    for (name, encoded) in ENCODED_YARA_RULES {
        let decoded_bytes = decode_xor_bytes(encoded);
        if let Ok(src) = String::from_utf8(decoded_bytes) {
            if compiler.add_rules_str(&src).is_ok() {
                loaded += 1;
                continue;
            }
        }
        skipped += 1;
        let _ = name;
    }

    // Load only downloaded threat-feed YARA rules (with scratch pre-validation per file)
    let dir = downloaded_yara_dir();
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
                if let Ok(content) = fs::read_to_string(&p) {
                    let mut scratch = Compiler::new();
                    if scratch.add_rules_str(&content).is_ok() && compiler.add_rules_str(&content).is_ok() {
                        loaded += 1;
                    } else {
                        skipped += 1;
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

/// Offline Authenticode + Windows Catalog digital signature verification.
pub fn verify_authenticode_signature(path: &Path) -> bool {
    trust::verify_windows_signature(path)
}

/// Strict magic-bytes sniffer that skips scanning genuine inert media/font files unless polyglot markers appear.
fn is_verified_inert_media(path: &Path, data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    let ext = match path.extension().and_then(|e| e.to_str()) {
        Some(e) => e.to_ascii_lowercase(),
        None => return false,
    };
    let magic_ok = match ext.as_str() {
        "png" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => data.starts_with(b"\xFF\xD8\xFF"),
        "gif" => data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a"),
        "webp" => data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP",
        "bmp" => data.starts_with(b"BM"),
        "mp3" => data.starts_with(b"ID3") || (data[0] == 0xFF && (data[1] & 0xE0) == 0xE0),
        "mp4" | "mov" | "m4a" | "m4v" => data.len() >= 12 && &data[4..8] == b"ftyp",
        "mkv" | "webm" => data.starts_with(b"\x1A\x45\xDF\xA3"),
        "avi" => data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"AVI ",
        "wav" => data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE",
        "flac" => data.starts_with(b"fLaC"),
        "ogg" => data.starts_with(b"OggS"),
        "woff" => data.starts_with(b"wOFF"),
        "woff2" => data.starts_with(b"wOF2"),
        "ttf" => data.starts_with(b"\x00\x01\x00\x00"),
        "otf" => data.starts_with(b"OTTO"),
        _ => false,
    };
    if !magic_ok {
        return false;
    }

    let head = String::from_utf8_lossy(&data[..data.len().min(4096)]).to_ascii_lowercase();
    let tail = if data.len() > 4096 {
        String::from_utf8_lossy(&data[data.len() - 4096..]).to_ascii_lowercase()
    } else {
        String::new()
    };
    for snippet in [&head, &tail] {
        if snippet.contains("<?php") || snippet.contains("<script") || snippet.contains("powershell") {
            return false;
        }
    }
    true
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
    scan_single_file_cached(
        path,
        db,
        yara,
        excl,
        None,
        0,
        max_file_bytes,
        auto_quarantine,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn scan_single_file_cached(
    path: &Path,
    db: &ThreatDatabase,
    yara: &YaraScanner,
    excl: &crate::exclusions::ExclusionsConfig,
    scan_cache: Option<&CleanScanCache>,
    rules_count: usize,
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

    let mtime = file_mtime_secs(&meta);
    if let Some(cache) = scan_cache {
        if cache.is_clean(path, size, mtime, db.db_generation, rules_count) {
            return None;
        }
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

    let finding = scan_bytes_with_depth(path, data, db, yara, excl, auto_quarantine, 0);
    if finding.is_none() {
        if let Some(cache) = scan_cache {
            cache.mark_clean(path, size, mtime, db.db_generation, rules_count);
        }
    }
    finding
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
    scan_bytes_with_depth(path, data, db, yara, &excl, auto_quarantine, 0)
}

pub fn scan_bytes_with_exclusions(
    path: &Path,
    data: &[u8],
    db: &ThreatDatabase,
    yara: &YaraScanner,
    excl: &crate::exclusions::ExclusionsConfig,
    auto_quarantine: bool,
) -> Option<ThreatFinding> {
    scan_bytes_with_depth(path, data, db, yara, excl, auto_quarantine, 0)
}

fn scan_bytes_with_depth(
    path: &Path,
    data: &[u8],
    db: &ThreatDatabase,
    yara: &YaraScanner,
    excl: &crate::exclusions::ExclusionsConfig,
    auto_quarantine: bool,
    depth: u8,
) -> Option<ThreatFinding> {
    if data.is_empty() {
        return None;
    }
    if depth == 0 && excl.is_path_excluded(path) {
        return None;
    }
    if is_verified_inert_media(path, data) {
        return None;
    }
    let size = data.len() as u64;

    let mut sha256_hasher = Sha256::new();
    let mut md5_hasher = Md5::new();
    for chunk in data.chunks(262_144) {
        sha256_hasher.update(chunk);
        md5_hasher.update(chunk);
    }
    let sha256_hex = hex::encode(sha256_hasher.finalize());
    if excl.is_hash_excluded(&sha256_hex) {
        return None;
    }
    let md5_hex = hex::encode(md5_hasher.finalize());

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

    if depth == 0 {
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
    }

    if let Some((doc_name, doc_reasons)) = crate::advanced_detectors::analyze_pdf_threat(path, data)
        .or_else(|| crate::advanced_detectors::analyze_office_threat(path, data))
    {
        let mut quarantined = false;
        if auto_quarantine && depth == 0 {
            if quarantine::quarantine_file(path, &doc_name, 94.0).is_ok() {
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
            detection_engine: "Document / Macro / PDF Analyzer".into(),
            threat_name: doc_name,
            ai_score: 94.0,
            entropy: engine_asm::fast_shannon_entropy(data),
            yara_matches: Vec::new(),
            reasons: doc_reasons,
            auto_quarantined: quarantined,
            detected_at: Utc::now().to_rfc3339(),
        });
    }

    let is_zip_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("zip"))
        .unwrap_or(false);
    if is_zip_ext && depth < 2 && data.len() <= crate::advanced_detectors::MAX_ZIP_BYTES && data.starts_with(b"PK\x03\x04") {
        let entries = crate::advanced_detectors::extract_zip_entries_in_memory(data);
        if let Some((entry_name, bundle_name, mut reasons)) =
            crate::advanced_detectors::detect_zip_bundle_threat(&entries)
        {
            reasons.insert(0, format!("Inside ZIP archive entry '{entry_name}'"));
            let mut quarantined = false;
            if auto_quarantine && depth == 0 {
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
                scan_bytes_with_depth(&vpath, &entry_bytes, db, yara, excl, false, depth + 1)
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

    let pe_rep = pe_intel::inspect_pe_deep(data);
    let imphash_hit = pe_rep
        .as_ref()
        .and_then(|r| r.imphash.as_deref())
        .and_then(|imp| db.check_imphash(imp));

    let mut ai = analyze_with_ai(path, data);
    if let Some(ref rep) = pe_rep {
        if rep.risk_boost > 0.0 {
            ai.ai_score = (ai.ai_score + rep.risk_boost * 100.0).min(100.0);
            ai.reasons.extend(rep.indicators.iter().cloned());
            if rep.ep_in_writable_section && rep.ep_outside_code_section && ai.verdict == ThreatVerdict::Clean {
                ai.verdict = ThreatVerdict::Suspicious;
            }
        }
    }

    // For digitally signed executables (Authenticode OR Windows Catalog) flagged only by heuristics or generic Process_Injection_APIs,
    // verify the cryptographic signature before raising a false-positive alert.
    let only_generic_yara =
        yara_matches.len() == 1 && yara_matches[0] == "Process_Injection_APIs";
    if hash_hit.is_none()
        && imphash_hit.is_none()
        && depth == 0
        && path.is_file()
        && ((yara_matches.is_empty() && ai.verdict != ThreatVerdict::Clean) || only_generic_yara)
        && trust::verify_windows_signature(path)
    {
        return None;
    }

    // Legitimate unsigned POSIX runtime / Python C-extension DLLs (e.g. msys-2.0.dll, win32process.pyd)
    // legitimately import VirtualAllocEx/WriteProcessMemory/CreateRemoteThread; require corroboration
    // before flagging Process_Injection_APIs alone.
    let path_low = path.to_string_lossy().to_ascii_lowercase();
    let in_staging = path_low.contains("\\temp\\")
        || path_low.contains("\\downloads\\")
        || path_low.contains("\\users\\public\\")
        || path_low.contains("\\appdata\\roaming\\");
    let injection_corroborated = ai.verdict == ThreatVerdict::Malicious
        || ai.entropy > 7.0
        || ai.xor_obfuscation.is_some()
        || pe_rep
            .as_ref()
            .map(|r| r.ep_in_writable_section || r.ep_outside_code_section)
            .unwrap_or(false)
        || in_staging;

    if hash_hit.is_none() && imphash_hit.is_none() && only_generic_yara {
        if let Some(ref rep) = pe_rep {
            if rep.is_dll
                && (rep.has_pyinit_export || rep.export_count >= 100)
                && ai.entropy < 6.8
                && ai.xor_obfuscation.is_none()
                && !rep.ep_in_writable_section
                && !rep.ep_outside_code_section
                && !in_staging
            {
                return None;
            }
        }
    }

    let (verdict, engine, threat_name, mut reasons) = if let Some(sig_name) = hash_hit {
        let mut r = ai.reasons;
        r.insert(0, format!("Exact cryptographic hash match: {sig_name}"));
        (ThreatVerdict::Malicious, "Signature Hash DB", sig_name, r)
    } else if let Some(imp_name) = imphash_hit {
        if depth == 0 && path.is_file() && trust::verify_windows_signature(path) {
            return None;
        }
        let mut r = ai.reasons;
        r.insert(0, format!("PE Import Hash (imphash) match: {imp_name}"));
        (ThreatVerdict::Malicious, "PE Imphash DB", imp_name, r)
    } else if !yara_matches.is_empty() {
        let mut r = ai.reasons;
        r.insert(0, format!("YARA rule match: {}", yara_matches.join(", ")));
        let yara_verdict = if only_generic_yara && !injection_corroborated {
            ThreatVerdict::Suspicious
        } else {
            ThreatVerdict::Malicious
        };
        (
            yara_verdict,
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
    let s = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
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
    on_progress: F,
) -> Result<ScanSummary>
where
    F: FnMut(ScanProgress) + Send,
{
    run_scan_with_cache(
        mode,
        targets,
        db,
        yara,
        eco,
        None,
        0,
        auto_quarantine,
        cancel_flag,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_scan_with_cache<F>(
    mode: ScanMode,
    targets: Vec<PathBuf>,
    db: &ThreatDatabase,
    yara: &YaraScanner,
    eco: &EcoConfig,
    scan_cache: Option<&CleanScanCache>,
    rules_count: usize,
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
    if cancel_flag.load(Ordering::Relaxed) {
        on_progress(ScanProgress {
            scanned_files: 0,
            total_files,
            bytes_scanned: 0,
            threats_found: 0,
            current_file: "Сканирование остановлено пользователем".into(),
            speed_mb_s: 0.0,
            percent: 0.0,
            phase: "Отменено".into(),
            finished: true,
            cancelled: true,
        });
        return Ok(ScanSummary {
            mode,
            scanned_files: 0,
            bytes_scanned: 0,
            duration_ms: start.elapsed().as_millis(),
            throughput_mb_s: 0.0,
            threats: Vec::new(),
            cancelled: true,
        });
    }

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
        cancelled: false,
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
                    let finding = scan_single_file_cached(
                        path,
                        db,
                        yara,
                        &excl,
                        scan_cache,
                        rules_count,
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

        if let Some(cache) = scan_cache {
            let _ = cache.save_if_dirty();
        }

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
