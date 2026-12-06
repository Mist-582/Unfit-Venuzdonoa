use anyhow::Result;
use clap::{Parser, Subcommand};
use engine_asm::{
    detect_cpu_capabilities, fast_rolling_hash_asm, fast_shannon_entropy, scan_single_byte_xor,
};
use engine_core::scanner::{EcoConfig, ScanMode};
use engine_core::AntivirusEngine;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "unfit-cli",
    version,
    about = "Unfit Venuzdonoa — Headless Rust + ASM/SIMD Antivirus CLI (Author: Mist-582)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file or directory
    Scan {
        path: PathBuf,
        #[arg(long, default_value_t = true)]
        eco: bool,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long)]
        quarantine: bool,
        #[arg(long)]
        json: bool,
    },
    /// Synchronize verified live threat intelligence feeds
    UpdateDb,
    /// Benchmark x86_64 ASM & AVX2 SIMD kernels
    Benchmark,
    /// Run a safe EICAR standard anti-malware self-test
    EicarTest,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            eco,
            threads,
            quarantine,
            json,
        } => {
            let engine = AntivirusEngine::new();
            if let Ok(mut cfg) = engine.eco.write() {
                let mut next = EcoConfig::default();
                next.eco_mode = eco;
                if let Some(t) = threads {
                    next.max_threads = t.max(1);
                }
                *cfg = next;
            }
            let mode = if path.is_file() {
                ScanMode::SingleFile
            } else {
                ScanMode::Custom
            };
            let summary = engine.run_scan(mode, vec![path], quarantine, |_| {})?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Unfit Venuzdonoa Scan Complete | Files: {} | Time: {} ms | Speed: {:.1} MB/s | Threats: {}",
                    summary.scanned_files,
                    summary.duration_ms,
                    summary.throughput_mb_s,
                    summary.threats.len()
                );
                for t in &summary.threats {
                    println!(
                        "  [{}] {} ({}) - AI {:.1}% | {}",
                        t.detection_engine,
                        t.threat_name,
                        t.file_path,
                        t.ai_score,
                        if t.auto_quarantined {
                            "QUARANTINED"
                        } else {
                            "DETECTED"
                        }
                    );
                }
            }
        }
        Commands::UpdateDb => {
            let mut db = threat_db::ThreatDatabase::load_or_init();
            println!("Syncing verified open threat feeds...");
            let report = db.update_from_feeds().await?;
            println!(
                "Synced {} hashes | {} domains | {} C2 IPs | {} YARA files",
                report.total_hashes,
                report.total_domains,
                report.total_ips,
                report.yara_files_saved
            );
            for f in &report.feed_results {
                println!(
                    "  {} {}: {} ({} entries)",
                    if f.ok { "[OK]" } else { "[ERR]" },
                    f.name,
                    f.error.as_deref().unwrap_or("synced"),
                    f.entries_added
                );
            }
        }
        Commands::Benchmark => {
            let caps = detect_cpu_capabilities();
            println!("CPU: {} ({})", caps.cpu_brand, caps.arch);
            println!(
                "Features: ASM={} AVX2={} SSE4.2={} AES-NI={} SHA={} Cores={}",
                caps.asm_kernels_active,
                caps.avx2,
                caps.sse42,
                caps.aes_ni,
                caps.sha_ni,
                caps.logical_cores
            );

            let size = 64 * 1024 * 1024usize;
            let buf: Vec<u8> = (0..size).map(|i| ((i * 73 + 17) & 0xFF) as u8).collect();

            let t0 = Instant::now();
            let ent = fast_shannon_entropy(&buf);
            let dt = t0.elapsed().as_secs_f64();
            println!(
                "ASM Entropy (64 MiB): {:.4} bits/byte in {:.1} ms ({:.1} MB/s)",
                ent,
                dt * 1000.0,
                64.0 / dt
            );

            let t1 = Instant::now();
            let _ = scan_single_byte_xor(&buf, b"This program cannot be run");
            let dt1 = t1.elapsed().as_secs_f64();
            println!(
                "AVX2 Diff-XOR Scan (64 MiB): {:.1} ms ({:.1} MB/s)",
                dt1 * 1000.0,
                64.0 / dt1
            );

            let t2 = Instant::now();
            let rh = fast_rolling_hash_asm(&buf);
            let dt2 = t2.elapsed().as_secs_f64();
            println!(
                "ASM FNV-1a Hash (64 MiB): 0x{rh:016X} in {:.1} ms ({:.1} MB/s)",
                dt2 * 1000.0,
                64.0 / dt2
            );
        }
        Commands::EicarTest => {
            let engine = AntivirusEngine::new();
            let mut eicar = Vec::with_capacity(68);
            eicar.extend_from_slice(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}");
            eicar.extend_from_slice(b"$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
            let db = engine
                .db
                .read()
                .map_err(|_| anyhow::anyhow!("DB lock error"))?;
            let yara = engine
                .yara
                .read()
                .map_err(|_| anyhow::anyhow!("YARA lock error"))?;
            let finding = engine_core::scanner::scan_bytes(
                std::path::Path::new("eicar_self_test.com"),
                &eicar,
                &db,
                &yara,
                false,
            )
            .ok_or_else(|| anyhow::anyhow!("EICAR self-test FAILED: no threat detected"))?;
            println!(
                "EICAR Self-Test PASSED: [{}] {} | YARA={:?} | AI={:.1}%",
                finding.detection_engine,
                finding.threat_name,
                finding.yara_matches,
                finding.ai_score
            );
        }
    }

    Ok(())
}
