use std::env;
use std::fs;
use std::path::PathBuf;

const XOR_KEY: &[u8; 16] = b"UVN_VENUZ_150KEY";

const RULE_FILES: &[(&str, &str)] = &[
    ("eicar_and_tests", "eicar_and_tests.yar"),
    ("ransomware_heuristics", "ransomware_heuristics.yar"),
    ("trojans_and_stealers", "trojans_and_stealers.yar"),
    ("suspicious_scripts", "suspicious_scripts.yar"),
    ("usb_and_advanced_threats", "usb_and_advanced_threats.yar"),
];

const SCRIPT_PATTERNS: &[(&str, &str)] = &[
    ("-encodedcommand", "Encoded PowerShell command"),
    ("frombase64string", "Base64 payload decoding"),
    ("invoke-expression", "Dynamic Invoke-Expression execution"),
    ("amsiutils", "AMSI bypass attempt"),
    ("vssadmin delete shadows", "Shadow copy wipe command"),
    ("wscript.shell", "WScript.Shell command execution"),
    ("downloadstring(", "Remote script download cradle"),
    ("urldownloadtofile", "File download API in script"),
    ("add-mppreference -exclusionpath", "Defender exclusion tampering"),
    ("net user ", "Account manipulation command"),
];

const LOLBIN_PATTERNS: &[(&str, &str)] = &[
    ("certutil -urlcache", "Certutil LOLBin remote download"),
    ("bitsadmin /transfer", "Bitsadmin remote file transfer"),
    ("attrib +h +s", "Hidden+System attribute hiding (USB worm technique)"),
    ("rundll32 javascript:", "Rundll32 script execution"),
    ("regsvr32 /i:http", "Regsvr32 remote scriptlet execution"),
];

fn push_xor_bytes(code: &mut String, raw: &[u8]) {
    code.push_str("&[");
    for (idx, b) in raw.iter().enumerate() {
        if idx % 16 == 0 {
            code.push_str("\n        ");
        }
        let mask = XOR_KEY[idx & 15].wrapping_add((idx as u8).wrapping_mul(31));
        code.push_str(&format!("0x{:02x}, ", b ^ mask));
    }
    code.push_str("\n    ]");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let rules_dir = manifest_dir.join("..").join("..").join("rules");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    let mut code = String::from("pub const YARA_XOR_KEY: &[u8; 16] = b\"UVN_VENUZ_150KEY\";\n");
    code.push_str("pub const ENCODED_YARA_RULES: &[(&str, &[u8])] = &[\n");

    for (name, file) in RULE_FILES {
        let full_path = rules_dir.join(file);
        println!("cargo:rerun-if-changed={}", full_path.display());
        let raw = fs::read(&full_path)
            .unwrap_or_else(|e| panic!("Failed to read YARA rule {}: {e}", full_path.display()));
        code.push_str(&format!("    (\"{name}\", "));
        push_xor_bytes(&mut code, &raw);
        code.push_str("),\n");
    }
    code.push_str("];\n\n");

    // Standard 68-byte EICAR test string split at build time so plaintext never sits in .rdata
    let eicar: Vec<u8> = [
        b"X5O!P%@AP[4\\".as_slice(),
        b"PZX54(P^)7CC)7}".as_slice(),
        b"$EICAR-STANDARD-".as_slice(),
        b"ANTIVIRUS-TEST-FILE!$H+H*".as_slice(),
    ]
    .concat();
    code.push_str("pub const ENCODED_EICAR: &[u8] = ");
    push_xor_bytes(&mut code, &eicar);
    code.push_str(";\n\n");

    code.push_str("pub const ENCODED_SCRIPT_PATTERNS: &[(&[u8], &str)] = &[\n");
    for (pat, desc) in SCRIPT_PATTERNS {
        code.push_str("    (");
        push_xor_bytes(&mut code, pat.as_bytes());
        code.push_str(&format!(", \"{desc}\"),\n"));
    }
    code.push_str("];\n\n");

    code.push_str("pub const ENCODED_LOLBIN_PATTERNS: &[(&[u8], &str)] = &[\n");
    for (pat, desc) in LOLBIN_PATTERNS {
        code.push_str("    (");
        push_xor_bytes(&mut code, pat.as_bytes());
        code.push_str(&format!(", \"{desc}\"),\n"));
    }
    code.push_str("];\n");

    fs::write(out_dir.join("embedded_yara.rs"), code).unwrap();
}
