//! Deep PE Intelligence: Mandiant Imphash computation & structural anomaly heuristics.

use goblin::pe::PE;
use md5::{Digest, Md5};

#[derive(Debug, Clone)]
pub struct PeDeepReport {
    pub imphash: Option<String>,
    pub is_dll: bool,
    pub export_count: usize,
    pub has_pyinit_export: bool,
    pub has_tls_callbacks: bool,
    pub ep_in_writable_section: bool,
    pub ep_outside_code_section: bool,
    pub risk_boost: f32,
    pub indicators: Vec<String>,
}

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Compute Mandiant-compatible PE imphash + detect low-level PE anomalies (TLS callbacks, writable EP, non-code EP).
pub fn inspect_pe_deep(bytes: &[u8]) -> Option<PeDeepReport> {
    if bytes.len() < 128 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe = PE::parse(bytes).ok()?;

    // 1. Mandiant Imphash: lowercase "<dll_stem>.<fn_name>" joined with ',' -> MD5 hex
    let mut imp_tokens: Vec<String> = Vec::with_capacity(pe.imports.len());
    for imp in &pe.imports {
        let mut dll = imp.dll.trim().to_ascii_lowercase();
        for ext in [".dll", ".ocx", ".sys"] {
            if let Some(stem) = dll.strip_suffix(ext) {
                dll = stem.to_string();
                break;
            }
        }
        let func = imp.name.trim().to_ascii_lowercase();
        if !dll.is_empty() && !func.is_empty() {
            imp_tokens.push(format!("{dll}.{func}"));
        }
    }
    let imphash = if !imp_tokens.is_empty() {
        let joined = imp_tokens.join(",");
        let mut hasher = Md5::new();
        hasher.update(joined.as_bytes());
        Some(hex::encode(hasher.finalize()))
    } else {
        None
    };

    // 2. Entry-point section sanity
    let ep_rva = pe.entry as u32;
    let mut ep_in_writable_section = false;
    let mut ep_outside_code_section = false;
    let mut found_ep_section = false;

    for sec in &pe.sections {
        let start = sec.virtual_address;
        let span = sec.virtual_size.max(sec.size_of_raw_data);
        let end = start.saturating_add(span);
        if ep_rva >= start && ep_rva < end {
            found_ep_section = true;
            if sec.characteristics & IMAGE_SCN_MEM_WRITE != 0 {
                ep_in_writable_section = true;
            }
            if sec.characteristics & IMAGE_SCN_CNT_CODE == 0
                && sec.characteristics & IMAGE_SCN_MEM_EXECUTE == 0
            {
                ep_outside_code_section = true;
            }
            break;
        }
    }
    if ep_rva != 0 && !found_ep_section && !pe.sections.is_empty() {
        ep_outside_code_section = true;
    }

    // 3. TLS callbacks (commonly abused to execute anti-debug / unpackers before main EP)
    let has_tls_callbacks = pe
        .tls_data
        .as_ref()
        .map(|tls| !tls.callbacks.is_empty())
        .unwrap_or(false);

    let mut risk_boost = 0.0f32;
    let mut indicators = Vec::new();

    if ep_in_writable_section {
        risk_boost += 0.22;
        indicators.push("PE EntryPoint points into a WRITABLE section (packer / self-modifying stub)".into());
    }
    if ep_outside_code_section {
        risk_boost += 0.18;
        indicators.push("PE EntryPoint lies outside standard executable code sections".into());
    }
    if has_tls_callbacks && (ep_in_writable_section || ep_outside_code_section) {
        risk_boost += 0.12;
        indicators.push("PE declares TLS callbacks alongside anomalous EntryPoint".into());
    }

    Some(PeDeepReport {
        imphash,
        is_dll: pe.is_lib,
        export_count: pe.exports.len(),
        has_pyinit_export: pe
            .exports
            .iter()
            .any(|e| e.name.map(|n| n.starts_with("PyInit_")).unwrap_or(false)),
        has_tls_callbacks,
        ep_in_writable_section,
        ep_outside_code_section,
        risk_boost,
        indicators,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_non_pe_ignored() {
        assert!(inspect_pe_deep(b"hello world").is_none());
    }

    #[test]
    #[cfg(windows)]
    fn test_inspect_real_system_pe() {
        let cmd = std::path::Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd.exists() {
            let bytes = std::fs::read(cmd).unwrap();
            let rep = inspect_pe_deep(&bytes).expect("cmd.exe must parse as valid PE");
            assert!(rep.imphash.is_some());
            assert_eq!(rep.imphash.as_ref().unwrap().len(), 32);
        }
    }
}
