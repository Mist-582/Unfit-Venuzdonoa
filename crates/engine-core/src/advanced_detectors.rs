//! Advanced Multi-Layer Threat Detectors:
//! - DLL Side-Loading & Companion Payload Bundle Detector (catches PlugX/Korplug USB worms like KWDJUpdate.exe + .wl + sideloaded DLL)
//! - Malicious Windows Shortcut (`.lnk`) USB Worm & LOLBin Command Analyzer
//! - Zip-bomb-capped In-Memory `.zip` Archive Extractor & Cross-Entry Bundle Scanner

use engine_asm::fast_shannon_entropy;
use flate2::read::DeflateDecoder;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;

pub const MAX_ZIP_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ZIP_ENTRIES: usize = 64;
pub const MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TOTAL_UNCOMPRESSED: usize = 32 * 1024 * 1024;

/// Known signed decoy executables abused for DLL Side-Loading (`(exe_lower, sideload_dll_lower, legit_dir_hint)`).
const KNOWN_SIDELOAD_DECOYS: &[(&str, &str, &str)] = &[
    ("kwdjupdate.exe", "kwhttprequestmgr.dll", "\\kuwo\\"),
    ("rastls.exe", "rastls.dll", "\\symantec\\"),
    ("mcuicnt.exe", "mcutil.dll", "\\mcafee\\"),
    ("nvsmartmaxapp.exe", "nvsmartmax.dll", "\\nvidia\\"),
];

const SIDELOAD_COMPANION_EXTS: &[&str] = &["wl", "dat", "bin", "enc", "cfg", "pak"];

fn extract_ascii_and_utf16_strings(data: &[u8], min_chars: usize) -> String {
    let mut out = String::new();
    let mut cur = Vec::new();
    for &b in data {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_chars {
                out.push_str(&String::from_utf8_lossy(&cur));
                out.push('\n');
            }
            cur.clear();
        }
    }
    if cur.len() >= min_chars {
        out.push_str(&String::from_utf8_lossy(&cur));
        out.push('\n');
    }

    // Extract UTF-16LE ASCII runs (even and odd alignment)
    for start_off in 0..2 {
        let mut chars = String::new();
        let mut i = start_off;
        while i + 1 < data.len() {
            let lo = data[i];
            let hi = data[i + 1];
            if hi == 0 && (0x20..=0x7E).contains(&lo) {
                chars.push(lo as char);
            } else {
                if chars.len() >= min_chars {
                    out.push_str(&chars);
                    out.push('\n');
                }
                chars.clear();
            }
            i += 2;
        }
        if chars.len() >= min_chars {
            out.push_str(&chars);
            out.push('\n');
        }
    }
    out
}

/// Analyze Windows `.lnk` shortcuts for USB worm staging or LOLBin script/dropper commands.
pub fn analyze_lnk_shortcut(path: &Path, data: &[u8]) -> Option<(String, Vec<String>)> {
    let is_lnk_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("lnk"))
        .unwrap_or(false);
    let has_lnk_magic = data.len() >= 20
        && data[0..8] == [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];

    if !is_lnk_ext && !has_lnk_magic {
        return None;
    }

    let text = extract_ascii_and_utf16_strings(data, 4).to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }

    let mut reasons = Vec::new();

    let hidden_worm_dir = text.contains("\\_\\")
        || text.contains("\\_/")
        || text.contains("\\recycler\\")
        || text.contains("\\$recycle.bin\\")
        || text.contains("\\system volume information\\")
        || data.windows(6).any(|w| w == [b'\\', 0xA0, b'\\', 0, 0, 0])
        || text.contains("\\\u{00a0}\\");

    let launches_exec = [".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".dll", "kwdjupdate"]
        .iter()
        .any(|ext| text.contains(ext));

    if hidden_worm_dir && launches_exec {
        reasons.push("LNK shortcut points into a hidden USB worm staging folder".into());
    }

    if (text.contains("cmd.exe") || text.contains("cmd "))
        && (text.contains("/c") || text.contains("/k"))
        && (text.contains("powershell")
            || text.contains("mshta")
            || text.contains("wscript")
            || text.contains("rundll32")
            || text.contains(".vbs")
            || text.contains(".bat")
            || text.contains("\\_\\"))
    {
        reasons.push("LNK shortcut executes obfuscated cmd.exe dropper chain".into());
    }

    if text.contains("powershell")
        && (text.contains("-enc")
            || text.contains("-w hidden")
            || text.contains("frombase64")
            || text.contains(crate::scanner::tok_downloadstring())
            || text.contains(crate::scanner::tok_invoke_expression())
            || text.contains("iex "))
    {
        reasons.push("LNK shortcut triggers hidden/encoded PowerShell payload".into());
    }

    if (text.contains("mshta") && text.contains("http"))
        || ((text.contains("wscript") || text.contains("cscript"))
            && (text.contains(".vbs") || text.contains(".js") || hidden_worm_dir))
        || (text.contains("certutil") && text.contains("-urlcache"))
        || (text.contains("rundll32")
            && (text.contains("http")
                || text.contains("javascript:")
                || text.contains("\\temp\\")
                || text.contains("\\appdata\\")
                || hidden_worm_dir))
    {
        reasons.push("LNK shortcut abuses Windows LOLBin/script interpreter".into());
    }

    if reasons.is_empty() {
        None
    } else {
        Some(("Worm.USB.MaliciousShortcut.LNK".into(), reasons))
    }
}

fn is_suspicious_sideload_dir(path: &Path) -> bool {
    let full_low = path.to_string_lossy().to_ascii_lowercase();
    if let Some(parent) = path.parent() {
        if let Some(pname) = parent.file_name().and_then(|s| s.to_str()) {
            let t = pname.trim();
            if t == "_" || pname == "\u{00a0}" || t.eq_ignore_ascii_case("recycler") || t.eq_ignore_ascii_case("$recycle.bin") {
                return true;
            }
        }
        // Root or 1-level folder of removable/secondary drive e.g. E:\ or E:\_
        let p_str = parent.to_string_lossy();
        if p_str.len() <= 5 && p_str.as_bytes().get(1) == Some(&b':') {
            return true;
        }
    }
    full_low.contains("\\_\\")
        || full_low.contains("\\temp\\")
        || full_low.contains("\\users\\public\\")
}

fn is_probably_utf8_text(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(4096)];
    if sample.is_empty() || sample.contains(&0) {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n') || b >= 0x80)
        .count();
    printable * 100 >= sample.len() * 92
}

/// Detect DLL Side-Loading & encrypted companion `.wl` bundles on disk.
pub fn detect_disk_sideloading_bundle(path: &Path, data: &[u8]) -> Option<(String, Vec<String>)> {
    let file_name_low = path.file_name()?.to_str()?.to_ascii_lowercase();
    let ext_low = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let stem_low = path.file_stem()?.to_str()?.to_ascii_lowercase();
    let parent = path.parent()?;
    let full_low = path.to_string_lossy().to_ascii_lowercase();

    // Case 1: Scanning a companion encrypted `.wl` file directly (e.g. KWDJUpdate.wl)
    if ext_low == "wl"
        && (256..=16 * 1024 * 1024).contains(&data.len())
        && !is_probably_utf8_text(data)
    {
        let ent = fast_shannon_entropy(data);
        if ent >= 7.0 {
            let sibling_exe = has_case_insensitive_sibling(parent, &format!("{stem_low}.exe"));
            if sibling_exe.is_some() || is_suspicious_sideload_dir(path) {
                return Some((
                    "Trojan.PlugX.EncryptedPayload.WL".into(),
                    vec![
                        format!("High-entropy ({ent:.2}/8.0) .wl companion payload paired with {stem_low}.exe (PlugX/Korplug pattern)"),
                    ],
                ));
            }
        }
    }

    // Case 2: Scanning a sideloaded companion DLL matching a known decoy name outside its legit folder
    if ext_low == "dll" {
        for &(decoy_exe, decoy_dll, legit_hint) in KNOWN_SIDELOAD_DECOYS {
            if file_name_low == decoy_dll
                && !full_low.contains(legit_hint)
                && has_case_insensitive_sibling(parent, decoy_exe).is_some()
            {
                return Some((
                    "Trojan.PlugX.USB.SideloadDLL".into(),
                    vec![format!(
                        "DLL {file_name_low} co-located with sideloading decoy {decoy_exe} outside legitimate path ({legit_hint})"
                    )],
                ));
            }
        }
    }

    // Case 3: Scanning a PE executable
    if ext_low == "exe" {
        // 3a: Known DLL Side-Loading decoy outside legitimate installation folder
        for &(decoy_exe, decoy_dll, legit_hint) in KNOWN_SIDELOAD_DECOYS {
            if file_name_low == decoy_exe && !full_low.contains(legit_hint) {
                let has_wl = has_case_insensitive_sibling(parent, &format!("{stem_low}.wl")).is_some();
                let has_dll = has_case_insensitive_sibling(parent, decoy_dll).is_some();
                if has_wl || has_dll || is_suspicious_sideload_dir(path) {
                    let mut reasons = vec![format!(
                        "Known DLL Side-Loading decoy ({decoy_exe} -> {decoy_dll}) outside {legit_hint}"
                    )];
                    if has_wl {
                        reasons.push(format!("Encrypted companion payload {stem_low}.wl present alongside decoy"));
                    }
                    if has_dll {
                        reasons.push(format!("Sideloaded target DLL {decoy_dll} present in same folder"));
                    }
                    return Some(("Trojan.PlugX.USB.DLLSideloading".into(), reasons));
                }
            }
        }

        // 3b: Generic `.exe` in suspicious USB/Temp staging folder paired with high-entropy `.wl`
        if is_suspicious_sideload_dir(path) {
            if let Some(wl_path) = has_case_insensitive_sibling(parent, &format!("{stem_low}.wl")) {
                if let Ok(wl_bytes) = fs::read(&wl_path) {
                    if (256..=16 * 1024 * 1024).contains(&wl_bytes.len()) {
                        let ent = fast_shannon_entropy(&wl_bytes);
                        if ent >= 7.0 {
                            return Some((
                                "Trojan.DLLSideloading.EncryptedBundle".into(),
                                vec![format!(
                                    "Executable in suspicious staging directory paired with encrypted {stem_low}.wl (entropy {ent:.2})"
                                )],
                            ));
                        }
                    }
                }
            }
        }
    }

    None
}

fn has_case_insensitive_sibling(dir: &Path, target_lower: &str) -> Option<std::path::PathBuf> {
    let rd = fs::read_dir(dir).ok()?;
    for entry in rd.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.to_ascii_lowercase() == target_lower {
                return Some(entry.path());
            }
        }
    }
    None
}

/// Detect DLL Side-Loading / companion payload bundles across files extracted inside a ZIP archive.
pub fn detect_zip_bundle_threat(entries: &[(String, Vec<u8>)]) -> Option<(String, String, Vec<String>)> {
    // Group entries by parent directory inside archive
    let mut by_dir: HashMap<String, Vec<(String, String, &[u8])>> = HashMap::new();
    for (raw_name, bytes) in entries {
        let norm = raw_name.replace('\\', "/");
        let (dir, fname) = match norm.rsplit_once('/') {
            Some((d, f)) => (d.to_ascii_lowercase(), f.to_ascii_lowercase()),
            None => (String::new(), norm.to_ascii_lowercase()),
        };
        if !fname.is_empty() {
            by_dir.entry(dir).or_default().push((raw_name.clone(), fname, bytes.as_slice()));
        }
    }

    for (_dir, group) in by_dir {
        for (orig_name, fname, _bytes) in &group {
            if let Some(stem) = fname.strip_suffix(".exe") {
                // Check known sideload decoys paired with .wl or their sideload DLL or any encrypted companion
                for &(decoy_exe, decoy_dll, legit_hint) in KNOWN_SIDELOAD_DECOYS {
                    if fname == decoy_exe {
                        let companion = group.iter().find(|(_, f, _)| {
                            *f == decoy_dll
                                || f.strip_suffix(".wl") == Some(stem)
                                || SIDELOAD_COMPANION_EXTS
                                    .iter()
                                    .any(|ext| *f == format!("{stem}.{ext}"))
                        });
                        if let Some((comp_name, _, _)) = companion {
                            return Some((
                                orig_name.clone(),
                                "Trojan.PlugX.USB.DLLSideloading".into(),
                                vec![format!(
                                    "Archive bundles sideloading decoy {orig_name} (outside {legit_hint}) with payload/DLL {comp_name}"
                                )],
                            ));
                        }
                    }
                }

                // Generic `<stem>.exe` + high-entropy `<stem>.wl` inside archive
                if let Some((wl_name, _, wl_bytes)) =
                    group.iter().find(|(_, f, _)| *f == format!("{stem}.wl"))
                {
                    if (256..=16 * 1024 * 1024).contains(&wl_bytes.len()) {
                        let ent = fast_shannon_entropy(wl_bytes);
                        if ent >= 7.0 {
                            return Some((
                                orig_name.clone(),
                                "Trojan.PlugX.EncryptedBundle.ZIP".into(),
                                vec![format!(
                                    "Archive bundles {orig_name} with encrypted companion payload {wl_name} (entropy {ent:.2})"
                                )],
                            ));
                        }
                    }
                }
            }
        }
    }

    None
}

/// Safely extract `.zip` entries completely in memory using ZIP Central Directory, enforcing
/// strict entry-count and uncompressed-byte caps to stop zip bombs.
pub fn extract_zip_entries_in_memory(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    if data.len() < 22 || data.len() > MAX_ZIP_BYTES || !data.starts_with(b"PK\x03\x04") {
        return Vec::new();
    }

    // Search backwards up to 64KB + 22 bytes for End of Central Directory signature `PK\x05\x06`
    let min_search = data.len().saturating_sub(65_557);
    let mut eocd_off = None;
    let mut i = data.len().saturating_sub(22);
    loop {
        if data[i..i + 4] == [b'P', b'K', 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + comment_len == data.len() {
                eocd_off = Some(i);
                break;
            }
        }
        if i <= min_search {
            break;
        }
        i -= 1;
    }

    let Some(eocd) = eocd_off else {
        return Vec::new();
    };
    let cd_entries = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes(data[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
    let cd_off = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().unwrap()) as usize;

    if cd_off.saturating_add(cd_size) > eocd {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut total_uncompressed = 0usize;
    let mut pos = cd_off;
    let count = cd_entries.min(MAX_ZIP_ENTRIES);

    for _ in 0..count {
        if pos + 46 > cd_off + cd_size || data[pos..pos + 4] != [b'P', b'K', 0x01, 0x02] {
            break;
        }
        let flags = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let comp_size = u32::from_le_bytes(data[pos + 20..pos + 24].try_into().unwrap()) as usize;
        let uncomp_size = u32::from_le_bytes(data[pos + 24..pos + 28].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let local_off = u32::from_le_bytes(data[pos + 42..pos + 46].try_into().unwrap()) as usize;

        if pos + 46 + name_len + extra_len + comment_len > cd_off + cd_size {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;

        // Skip directories, encrypted entries, or oversized entries
        if name.ends_with('/') || name.ends_with('\\') || (flags & 1) != 0 {
            continue;
        }
        if uncomp_size > MAX_ENTRY_BYTES || total_uncompressed + uncomp_size > MAX_TOTAL_UNCOMPRESSED {
            continue;
        }
        if local_off + 30 > data.len() || data[local_off..local_off + 4] != [b'P', b'K', 0x03, 0x04] {
            continue;
        }
        let l_name_len = u16::from_le_bytes([data[local_off + 26], data[local_off + 27]]) as usize;
        let l_extra_len = u16::from_le_bytes([data[local_off + 28], data[local_off + 29]]) as usize;
        let payload_start = local_off + 30 + l_name_len + l_extra_len;
        let Some(payload_end) = payload_start.checked_add(comp_size) else {
            continue;
        };
        if payload_end > data.len() {
            continue;
        }

        let comp_slice = &data[payload_start..payload_end];
        let decompressed: Option<Vec<u8>> = match method {
            0 => {
                if comp_slice.len() <= MAX_ENTRY_BYTES {
                    Some(comp_slice.to_vec())
                } else {
                    None
                }
            }
            8 => {
                let mut dec = DeflateDecoder::new(comp_slice).take((MAX_ENTRY_BYTES + 1) as u64);
                let mut buf = Vec::with_capacity(uncomp_size.min(MAX_ENTRY_BYTES));
                if dec.read_to_end(&mut buf).is_ok() && buf.len() <= MAX_ENTRY_BYTES {
                    Some(buf)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(bytes) = decompressed {
            if !bytes.is_empty() && total_uncompressed + bytes.len() <= MAX_TOTAL_UNCOMPRESSED {
                total_uncompressed += bytes.len();
                out.push((name, bytes));
            }
        }
    }

    out
}

/// Inspect PDF documents for auto-executing JavaScript, Launch actions, or embedded Flash/XFA exploits.
pub fn analyze_pdf_threat(path: &Path, data: &[u8]) -> Option<(String, Vec<String>)> {
    let is_pdf_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("pdf"))
        .unwrap_or(false);
    if !is_pdf_ext && !data.starts_with(b"%PDF-") {
        return None;
    }
    if data.len() > 32 * 1024 * 1024 {
        return None;
    }

    let sample_len = data.len().min(2 * 1024 * 1024);
    let text = String::from_utf8_lossy(&data[..sample_len]).to_ascii_lowercase();
    let has_js = text.contains("/javascript") || text.contains("/js ") || text.contains("/js(") || text.contains("/js<");
    let has_auto = text.contains("/openaction") || text.contains("/aa ") || text.contains("/aa<");
    let has_launch = text.contains("/launch");
    let has_shell = text.contains("cmd.exe") || text.contains("powershell") || text.contains("/win") && has_launch;

    if has_launch && (has_shell || has_auto || text.contains("/f ") || text.contains("/f(")) {
        return Some((
            "Exploit.PDF.LaunchAction".into(),
            vec![
                "PDF document declares dangerous /Launch action capable of executing external binaries".into(),
            ],
        ));
    }
    if has_js && has_auto {
        return Some((
            "Trojan.PDF.AutoExecJavaScript".into(),
            vec![
                "PDF document combines embedded /JavaScript with automatic /OpenAction or /AA trigger".into(),
            ],
        ));
    }
    None
}

/// Inspect OLE2 binary documents and OOXML packages for weaponized VBA macros or Follina external templates.
pub fn analyze_office_threat(path: &Path, data: &[u8]) -> Option<(String, Vec<String>)> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    // 1. Legacy OLE2 binary format (.doc, .xls, .ppt)
    if data.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        let sample_len = data.len().min(4 * 1024 * 1024);
        let text = String::from_utf8_lossy(&data[..sample_len]).to_ascii_lowercase();
        let has_vba = text.contains("_vba_project") || text.contains("vba_project");
        if has_vba {
            let has_auto = ["autoopen", "auto_open", "document_open", "workbook_open", "autoexec"]
                .iter()
                .any(|k| text.contains(k));
            let has_exec = [
                "wscript.shell",
                "createobject",
                "powershell",
                "urldownloadtofile",
                "msxml2.xmlhttp",
                "shell(",
            ]
            .iter()
            .any(|k| text.contains(k));
            if has_auto && has_exec {
                return Some((
                    "Trojan.Macro.OLE2.AutoExec".into(),
                    vec![
                        "OLE2 document contains VBA macro with AutoOpen trigger and shell/download execution APIs".into(),
                    ],
                ));
            }
        }
        return None;
    }

    // 2. OOXML ZIP container (.docx, .docm, .xlsx, .xlsm, .pptx, .pptm)
    let is_office_zip = matches!(
        ext.as_str(),
        "docx" | "docm" | "dotx" | "dotm" | "xlsx" | "xlsm" | "pptx" | "pptm"
    );
    if is_office_zip && data.starts_with(b"PK\x03\x04") && data.len() <= MAX_ZIP_BYTES {
        let entries = extract_zip_entries_in_memory(data);
        for (name, content) in &entries {
            let nlow = name.replace('\\', "/").to_ascii_lowercase();
            if nlow.ends_with(".rels") {
                let text = String::from_utf8_lossy(content).to_ascii_lowercase();
                if text.contains("targetmode=\"external\"") {
                    if text.contains("ms-msdt:") || text.contains("mhtml:") || text.contains("search-ms:") {
                        return Some((
                            "Exploit.Office.Follina_ExternalProtocol".into(),
                            vec![format!(
                                "Office relationship file '{name}' references dangerous external URI protocol (ms-msdt / mhtml)"
                            )],
                        ));
                    }
                    if text.contains("attachedtemplate")
                        && (text.contains("http://") || text.contains("https://") || text.contains(".dotm"))
                    {
                        return Some((
                            "Trojan.Office.RemoteTemplateInjection".into(),
                            vec![format!(
                                "Office relationship '{name}' loads remote external template (.dotm / HTTP)"
                            )],
                        ));
                    }
                }
            }
            if nlow.ends_with("vbaproject.bin") {
                let is_macro_disabled_ext = matches!(ext.as_str(), "docx" | "xlsx" | "pptx");
                let text = String::from_utf8_lossy(content).to_ascii_lowercase();
                let has_auto = ["autoopen", "document_open", "workbook_open"]
                    .iter()
                    .any(|k| text.contains(k));
                let has_exec = ["wscript.shell", "powershell", "createobject", "urldownloadtofile"]
                    .iter()
                    .any(|k| text.contains(k));
                if is_macro_disabled_ext || (has_auto && has_exec) {
                    return Some((
                        "Trojan.Macro.OOXML.Weaponized".into(),
                        vec![format!(
                            "OOXML package contains weaponized macro stream '{name}'"
                        )],
                    ));
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn build_synthetic_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, plain) in entries {
            let local_off = out.len() as u32;
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(plain).unwrap();
            let comp = enc.finish().unwrap();

            // Local header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&8u16.to_le_bytes()); // deflate
            out.extend_from_slice(&0u32.to_le_bytes()); // time/date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder (unused in scanner)
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);

            // Central directory entry
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&8u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(plain.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        let cd_len = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn test_detects_plugx_kwdjupdate_bundle_on_disk() {
        let worm_dir = std::env::temp_dir()
            .join(format!("uv_worm_{}", std::process::id()))
            .join("_");
        let _ = fs::remove_dir_all(worm_dir.parent().unwrap());
        fs::create_dir_all(&worm_dir).unwrap();

        let exe_p = worm_dir.join("KWDJUpdate.exe");
        let wl_p = worm_dir.join("KWDJUpdate.wl");
        let fake_exe = b"MZ_LEGIT_SIGNED_DECOY_PLACEHOLDER";
        // Deterministic pseudo-random high-entropy 1024-byte .wl payload
        let high_ent_wl: Vec<u8> = (0..1024).map(|i| ((i * 197 + 53) & 0xFF) as u8).collect();
        fs::write(&exe_p, fake_exe).unwrap();
        fs::write(&wl_p, &high_ent_wl).unwrap();

        let hit_exe = detect_disk_sideloading_bundle(&exe_p, fake_exe);
        assert!(hit_exe.is_some(), "expected KWDJUpdate.exe + .wl bundle to be flagged");
        assert_eq!(hit_exe.unwrap().0, "Trojan.PlugX.USB.DLLSideloading");

        let hit_wl = detect_disk_sideloading_bundle(&wl_p, &high_ent_wl);
        assert!(hit_wl.is_some(), "expected KWDJUpdate.wl next to exe to be flagged");
        assert_eq!(hit_wl.unwrap().0, "Trojan.PlugX.EncryptedPayload.WL");

        let _ = fs::remove_dir_all(worm_dir.parent().unwrap());
    }

    #[test]
    fn test_detects_malicious_usb_lnk_shortcut() {
        let mut lnk = vec![0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];
        lnk.resize(20, 0);
        lnk.extend_from_slice(b"C:\\Windows\\System32\\cmd.exe /c start E:\\_\\KWDJUpdate.exe");
        let hit = analyze_lnk_shortcut(Path::new("E:\\Documents.lnk"), &lnk);
        assert!(hit.is_some());
        assert_eq!(hit.unwrap().0, "Worm.USB.MaliciousShortcut.LNK");

        let mut clean_lnk = vec![0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00];
        clean_lnk.resize(20, 0);
        clean_lnk.extend_from_slice(b"C:\\Windows\\System32\\notepad.exe");
        assert!(analyze_lnk_shortcut(Path::new("C:\\Users\\Desktop\\Notes.lnk"), &clean_lnk).is_none());
    }

    #[test]
    fn test_zip_in_memory_scanner_detects_sideloading_bundle() {
        let fake_exe = b"MZ_KUWO_DECOY_BINARY";
        let high_ent_wl: Vec<u8> = (0..1024).map(|i| ((i * 197 + 53) & 0xFF) as u8).collect();
        let zip_bytes = build_synthetic_zip(&[
            ("KWDJUpdate.exe", fake_exe),
            ("KWDJUpdate.wl", &high_ent_wl),
        ]);

        let entries = extract_zip_entries_in_memory(&zip_bytes);
        assert_eq!(entries.len(), 2);
        let bundle = detect_zip_bundle_threat(&entries);
        assert!(bundle.is_some());
        assert_eq!(bundle.unwrap().1, "Trojan.PlugX.USB.DLLSideloading");

        let db = threat_db::ThreatDatabase::with_builtin_signatures();
        let compiled = crate::scanner::compile_yara_scanner();
        let finding = crate::scanner::scan_bytes(
            Path::new("E:\\KWDJUpdate-sample.zip"),
            &zip_bytes,
            &db,
            &compiled.scanner,
            false,
        );
        assert!(finding.is_some());
        let f = finding.unwrap();
        assert_eq!(f.verdict, crate::ai_engine::ThreatVerdict::Malicious);
    }

    #[test]
    fn test_yara_new_rules_catch_miner_rat_stealer_and_clean_text_passes() {
        let compiled = crate::scanner::compile_yara_scanner();
        let db = threat_db::ThreatDatabase::with_builtin_signatures();

        let miner = b"xmrig.exe --donate-level=1 --algo=randomx -o stratum+tcp://pool.minexmr.com:4444";
        let hit_miner = crate::scanner::scan_bytes(
            Path::new("C:\\Temp\\svchost_helper.cfg"),
            miner,
            &db,
            &compiled.scanner,
            false,
        )
        .unwrap();
        assert_eq!(hit_miner.threat_name, "CryptoMiner_XMRig_Stratum");

        let rat = b"AsyncClient | AsyncRAT config stub";
        let hit_rat = crate::scanner::scan_bytes(
            Path::new("C:\\Temp\\client.bin"),
            rat,
            &db,
            &compiled.scanner,
            false,
        )
        .unwrap();
        assert_eq!(hit_rat.threat_name, "RAT_AsyncRAT_Remcos_NjRAT_Quasar");

        let clean = b"Regular student coursework document about computer networks and OSI model.";
        assert!(crate::scanner::scan_bytes(
            Path::new("C:\\Users\\Student\\Documents\\report.txt"),
            clean,
            &db,
            &compiled.scanner,
            false,
        )
        .is_none());
    }

    #[test]
    fn test_pdf_office_and_benign_wl_detection() {
        let malicious_pdf = b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >>\n2 0 obj << /S /JavaScript /JS (app.alert('pwn')) >>";
        let pdf_hit = analyze_pdf_threat(Path::new("C:\\Temp\\invoice.pdf"), malicious_pdf);
        assert!(pdf_hit.is_some());

        let clean_pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >>";
        assert!(analyze_pdf_threat(Path::new("C:\\Docs\\lecture.pdf"), clean_pdf).is_none());

        let rels_xml = br#"<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="ms-msdt:/id PCWDiagnostic /skip force" TargetMode="External"/></Relationships>"#;
        let docx_bytes = build_synthetic_zip(&[("word/_rels/document.xml.rels", rels_xml)]);
        let docx_hit = analyze_office_threat(Path::new("C:\\Temp\\homework.docx"), &docx_bytes);
        assert!(docx_hit.is_some());
        assert_eq!(docx_hit.unwrap().0, "Exploit.Office.Follina_ExternalProtocol");

        let wolfram_src = b"BeginPackage[\"Calculus`\"]\nf[x_] := Integrate[Sin[x]^2, x]\nEndPackage[]\n".repeat(10);
        assert!(detect_disk_sideloading_bundle(Path::new("C:\\Temp\\math_script.wl"), &wolfram_src).is_none());
    }
}
