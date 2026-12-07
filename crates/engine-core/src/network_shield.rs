//! Network & Web Shield:
//! - Active TCP/UDP connection monitor mapped to PID & process name
//! - Real-time C2 IP matching against ThreatDatabase
//! - 1-click Windows Firewall IP block (`netsh advfirewall`)
//! - Hosts-based Web Shield with reversible marker section & backup

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use sysinfo::{ProcessesToUpdate, System};
use threat_db::ThreatDatabase;

const HOSTS_MARKER_START: &str = "# BEGIN UNFIT VENUZDONOA SHIELD";
const HOSTS_MARKER_END: &str = "# END UNFIT VENUZDONOA SHIELD";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnectionEntry {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub remote_ip: String,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
    pub is_malicious: bool,
    pub threat_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebShieldStatus {
    pub enabled: bool,
    pub blocked_domains_count: usize,
    pub hosts_path: String,
}

fn hosts_file_path() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

pub fn list_active_connections(db: &ThreatDatabase) -> Vec<NetworkConnectionEntry> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut pid_names: HashMap<u32, String> = HashMap::new();
    for (pid, p) in sys.processes() {
        pid_names.insert(pid.as_u32(), p.name().to_string_lossy().to_string());
    }

    let mut entries = Vec::new();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Ok(output) = Command::new("netstat")
            .args(["-ano"])
            .creation_flags(0x0800_0000)
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 {
                    continue;
                }
                let proto = parts[0].to_ascii_uppercase();
                if proto != "TCP" && proto != "UDP" {
                    continue;
                }
                let local_addr = parts[1].to_string();
                let remote_addr = parts[2].to_string();
                let (state, pid_str) = if proto == "TCP" && parts.len() >= 5 {
                    (parts[3].to_string(), parts[4])
                } else {
                    ("STATELESS".to_string(), parts[parts.len() - 1])
                };
                let pid: u32 = pid_str.parse().unwrap_or(0);
                let remote_ip = extract_ip_only(&remote_addr);
                let is_public = !remote_ip.is_empty()
                    && remote_ip != "0.0.0.0"
                    && remote_ip != "::"
                    && remote_ip != "*"
                    && remote_ip != "127.0.0.1";
                let is_malicious = is_public && db.check_ip(&remote_ip);
                let threat_note = if is_malicious {
                    Some("Matched verified C2/Botnet IP feed".into())
                } else {
                    None
                };
                let process_name = pid_names
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| if pid == 0 { "Idle/System".into() } else { format!("PID {pid}") });

                entries.push(NetworkConnectionEntry {
                    protocol: proto,
                    local_addr,
                    remote_addr,
                    remote_ip,
                    state,
                    pid,
                    process_name,
                    is_malicious,
                    threat_note,
                });
            }
        }
    }

    entries.sort_by(|a, b| {
        b.is_malicious
            .cmp(&a.is_malicious)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    entries.truncate(350);
    entries
}

fn extract_ip_only(addr: &str) -> String {
    if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        addr.rsplit_once(':')
            .map(|(ip, _)| ip.to_string())
            .unwrap_or_else(|| addr.to_string())
    }
}

pub fn block_ip_in_firewall(ip: &str) -> Result<String> {
    let parsed: IpAddr = ip.trim().parse().map_err(|_| anyhow!("Invalid IP address"))?;
    let rule_name = format!("UnfitVenuzdonoa_Block_{}", parsed.to_string().replace(':', "_"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                "dir=out",
                "action=block",
                &format!("remoteip={parsed}"),
            ])
            .creation_flags(0x0800_0000)
            .output()?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(anyhow!(
                "Firewall rule requires Administrator privileges ({msg})"
            ));
        }
        return Ok(format!("Blocked outbound traffic to {parsed}"));
    }
    #[cfg(not(windows))]
    {
        Err(anyhow!("Windows Firewall block only supported on Windows"))
    }
}

fn read_hosts_lossy(path: &Path) -> Result<String> {
    if !path.exists() {
        return Ok(String::new());
    }
    let bytes =
        fs::read(path).map_err(|e| anyhow!("Cannot read hosts file {}: {e}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(windows)]
fn clear_hosts_readonly(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    if !path.exists() {
        return;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(
            wide.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
        );
    }
}

#[cfg(not(windows))]
fn clear_hosts_readonly(_path: &Path) {}

#[cfg(windows)]
fn flush_windows_dns() {
    use std::os::windows::process::CommandExt;
    let _ = Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(0x0800_0000)
        .output();
}

#[cfg(not(windows))]
fn flush_windows_dns() {}

pub fn web_shield_status() -> WebShieldStatus {
    web_shield_status_at(&hosts_file_path())
}

pub fn web_shield_status_at(path: &Path) -> WebShieldStatus {
    let content = read_hosts_lossy(path).unwrap_or_default();
    if let (Some(start), Some(end)) = (
        content.find(HOSTS_MARKER_START),
        content.find(HOSTS_MARKER_END),
    ) {
        if end >= start {
            let section = &content[start..end];
            let count = section
                .lines()
                .filter(|l| l.trim_start().starts_with("0.0.0.0 "))
                .count();
            return WebShieldStatus {
                enabled: true,
                blocked_domains_count: count,
                hosts_path: path.to_string_lossy().to_string(),
            };
        }
    }
    WebShieldStatus {
        enabled: false,
        blocked_domains_count: 0,
        hosts_path: path.to_string_lossy().to_string(),
    }
}

pub fn set_web_shield(enabled: bool, db: &ThreatDatabase) -> Result<WebShieldStatus> {
    let status = set_web_shield_at(&hosts_file_path(), enabled, db)?;
    flush_windows_dns();
    Ok(status)
}

pub fn set_web_shield_at(
    path: &Path,
    enabled: bool,
    db: &ThreatDatabase,
) -> Result<WebShieldStatus> {
    let current = read_hosts_lossy(path)?;

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    // Backup original once
    let backup = path.with_extension("venuzdonoa.bak");
    if !backup.exists() && path.exists() {
        let _ = fs::write(&backup, current.as_bytes());
    }

    let cleaned = strip_shield_section(&current);
    let next_content = if enabled {
        let mut block = String::from("\n");
        block.push_str(HOSTS_MARKER_START);
        block.push('\n');
        for domain in db.sample_bad_domains.iter().take(2500) {
            if !domain.is_empty() && !domain.contains(' ') {
                block.push_str(&format!("0.0.0.0 {domain}\n"));
            }
        }
        block.push_str(HOSTS_MARKER_END);
        block.push('\n');
        format!("{cleaned}{block}")
    } else {
        cleaned
    };

    clear_hosts_readonly(path);
    fs::write(path, next_content).map_err(|e| {
        anyhow!(
            "Failed updating {} ({e}). Run Unfit Venuzdonoa as Administrator to toggle Hosts Web Shield.",
            path.display()
        )
    })?;

    Ok(web_shield_status_at(path))
}

fn strip_shield_section(content: &str) -> String {
    if let (Some(start), Some(end)) = (
        content.find(HOSTS_MARKER_START),
        content.find(HOSTS_MARKER_END),
    ) {
        if end >= start {
            let after_end = end + HOSTS_MARKER_END.len();
            let before = content[..start].trim_end_matches(['\r', '\n']);
            let after = content[after_end..].trim_start_matches(['\r', '\n']);
            return if after.is_empty() {
                format!("{before}\n")
            } else {
                format!("{before}\n{after}\n")
            };
        }
    }
    content.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_web_shield_handles_non_utf8_and_readonly_hosts() {
        let tmp_dir = std::env::temp_dir().join(format!("uv_hosts_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let hosts_p = tmp_dir.join("hosts");

        // Windows-1251 bytes comment + normal loopback line
        let mut raw = b"# ".to_vec();
        raw.extend_from_slice(&[0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2]);
        raw.extend_from_slice(b"\r\n127.0.0.1 localhost\r\n");
        fs::write(&hosts_p, raw).unwrap();

        let mut perms = fs::metadata(&hosts_p).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&hosts_p, perms).unwrap();

        let db = ThreatDatabase::with_builtin_signatures();
        let st_on = set_web_shield_at(&hosts_p, true, &db).unwrap();
        assert!(st_on.enabled);
        assert!(st_on.blocked_domains_count >= 3);

        let st_off = set_web_shield_at(&hosts_p, false, &db).unwrap();
        assert!(!st_off.enabled);
        assert_eq!(st_off.blocked_domains_count, 0);
        let restored = fs::read_to_string(&hosts_p).unwrap();
        assert!(restored.contains("127.0.0.1 localhost"));

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
