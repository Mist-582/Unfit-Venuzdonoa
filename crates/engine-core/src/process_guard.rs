//! Live Process & Behavioral Guard with AI risk scoring and Win32 control.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sysinfo::{ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub cmdline: String,
    pub cpu_percent: f32,
    pub memory_mb: f64,
    pub risk_score: f32,
    pub risk_reasons: Vec<String>,
}

pub fn list_processes_with_risk() -> Vec<ProcessEntry> {
    let mut sys = System::new_all();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    std::thread::sleep(std::time::Duration::from_millis(80));
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let excl = crate::exclusions::ExclusionsConfig::load();
    let mut out = Vec::new();
    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy().to_string();
        let exe_path = proc_
            .exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let cmdline = proc_
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");

        let (risk_score, risk_reasons) = if excl.is_process_excluded(&name, &exe_path) {
            (0.0, Vec::new())
        } else {
            score_process_behavior(&name, &exe_path, &cmdline)
        };
        out.push(ProcessEntry {
            pid: pid.as_u32(),
            name,
            exe_path,
            cmdline,
            cpu_percent: proc_.cpu_usage(),
            memory_mb: (proc_.memory() as f64) / (1024.0 * 1024.0),
            risk_score,
            risk_reasons,
        });
    }

    out.sort_by(|a, b| {
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.memory_mb
                    .partial_cmp(&a.memory_mb)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    out
}

pub fn score_process_behavior(name: &str, exe_path: &str, cmdline: &str) -> (f32, Vec<String>) {
    let mut score = 0.0f32;
    let mut reasons = Vec::new();
    let lower_name = name.to_ascii_lowercase();
    let lower_path = exe_path.to_ascii_lowercase();
    let lower_cmd = cmdline.to_ascii_lowercase();

    if lower_path.contains("\\temp\\")
        || lower_path.contains("\\appdata\\local\\temp")
        || lower_path.contains("\\users\\public\\")
    {
        score += 38.0;
        reasons.push("Running directly from Temp/Public staging path".into());
    }

    if (lower_name.contains("powershell") || lower_name.contains("pwsh"))
        && (lower_cmd.contains("-enc")
            || lower_cmd.contains(crate::scanner::tok_frombase64string())
            || lower_cmd.contains("iex")
            || lower_cmd.contains(crate::scanner::tok_downloadstring())
            || lower_cmd.contains("-w hidden"))
    {
        score += 58.0;
        reasons.push("Suspicious obfuscated/hidden PowerShell command line".into());
    }

    if (lower_name.contains("mshta")
        || lower_name.contains("certutil")
        || lower_name.contains("wscript")
        || lower_name.contains("cscript"))
        && (lower_cmd.contains("http://")
            || lower_cmd.contains("https://")
            || lower_cmd.contains("-urlcache"))
    {
        score += 52.0;
        reasons.push("LOLBin executing remote payload or download".into());
    }

    if lower_cmd.contains("vssadmin") && lower_cmd.contains("delete") {
        score += 85.0;
        reasons.push("Shadow copy deletion attempt (Ransomware indicator)".into());
    }

    if lower_name == "rundll32.exe" && lower_path.contains("\\appdata\\") {
        score += 45.0;
        reasons.push("rundll32 launched from AppData".into());
    }

    if lower_path.contains("\\_\\")
        || lower_path.contains("\\recycler\\")
        || lower_path.contains("\\\u{00a0}\\")
    {
        score += 65.0;
        reasons.push("Process running from hidden USB worm staging directory".into());
    }

    if lower_name == "kwdjupdate.exe" && !lower_path.contains("\\kuwo\\") {
        score += 75.0;
        reasons.push("Known PlugX/Korplug DLL side-loading decoy running outside KuWo path".into());
    }

    (score.min(99.0), reasons)
}

pub fn terminate_process_by_pid(pid: u32) -> Result<()> {
    if pid <= 4 {
        return Err(anyhow!("Refusing to terminate protected system PID {pid}"));
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return Err(anyhow!(
                    "Cannot open PID {pid} (may require Administrator privileges)"
                ));
            }
            let ok = TerminateProcess(handle, 1);
            CloseHandle(handle);
            if ok == 0 {
                return Err(anyhow!("TerminateProcess failed for PID {pid}"));
            }
            return Ok(());
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err(anyhow!("Process termination only implemented on Windows"))
    }
}
