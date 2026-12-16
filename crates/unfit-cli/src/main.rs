use anyhow::Result;
use clap::{Parser, Subcommand};
use engine_asm::{
    detect_cpu_capabilities, fast_rolling_hash_asm, fast_shannon_entropy, scan_single_byte_xor,
};
use engine_core::ai_engine::ThreatVerdict;
use engine_core::hardening;
use engine_core::scanner::{EcoConfig, ScanMode};
use engine_core::windows_repair::{self, DeepRepairMode};
use engine_core::AntivirusEngine;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "unfit-cli",
    version,
    about = "Unfit Venuzdonoa — Standalone Offline Rust + ASM/SIMD Antivirus CLI (Mist-582)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file, folder, or drive
    Scan {
        path: PathBuf,
        #[arg(long, default_value_t = true)]
        eco: bool,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long, default_value_t = true)]
        quarantine: bool,
        #[arg(long)]
        json: bool,
    },
    /// Repair malware-inflicted Windows damage without touching personal files
    Repair {
        #[arg(long)]
        deep: bool,
    },
    /// Synchronize verified live threat intelligence feeds (requires internet)
    UpdateDb,
    /// Benchmark x86_64 ASM & AVX2 SIMD kernels
    Benchmark,
    /// Run a safe EICAR standard anti-malware self-test
    EicarTest,
}

#[cfg(windows)]
fn enable_utf8_console() {
    unsafe extern "system" {
        fn SetConsoleOutputCP(w_code_page_id: u32) -> i32;
        fn SetConsoleCP(w_code_page_id: u32) -> i32;
    }
    unsafe {
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
    }
}

#[cfg(not(windows))]
fn enable_utf8_console() {}

fn run_scan_and_print(
    engine: &AntivirusEngine,
    mode: ScanMode,
    paths: Vec<PathBuf>,
    auto_quarantine: bool,
) -> Result<()> {
    let summary = engine.run_scan(mode, paths, auto_quarantine, |prog| {
        if prog.finished || prog.phase == "Сканирование" {
            let mut out = io::stdout();
            let _ = write!(
                out,
                "\r  [{}] {:>5.1}% | {}/{} файлов | {:.1} MB/s | Угроз: {}   ",
                prog.phase,
                prog.percent,
                prog.scanned_files,
                prog.total_files,
                prog.speed_mb_s,
                prog.threats_found
            );
            let _ = out.flush();
        }
    })?;
    println!();
    println!(
        "Unfit Venuzdonoa Scan Complete | Files: {} | Time: {} ms | Speed: {:.1} MB/s | Threats: {}",
        summary.scanned_files,
        summary.duration_ms,
        summary.throughput_mb_s,
        summary.threats.len()
    );
    for t in &summary.threats {
        let tag = if t.auto_quarantined {
            "QUARANTINED (.uvq)"
        } else if t.verdict == ThreatVerdict::Malicious {
            "MALICIOUS"
        } else {
            "SUSPICIOUS (not deleted)"
        };
        println!(
            "  [{}] {} ({}) - AI {:.1}% | {}",
            t.detection_engine, t.threat_name, t.file_path, t.ai_score, tag
        );
    }
    Ok(())
}

fn run_eicar_test(engine: &AntivirusEngine) -> Result<()> {
    let eicar = engine_core::scanner::eicar_test_bytes();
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
        db.as_ref(),
        &yara,
        false,
    )
    .ok_or_else(|| anyhow::anyhow!("EICAR self-test FAILED: no threat detected"))?;
    println!(
        "EICAR Self-Test PASSED: [{}] {} | YARA={:?} | AI={:.1}%",
        finding.detection_engine, finding.threat_name, finding.yara_matches, finding.ai_score
    );
    Ok(())
}

fn run_benchmark() {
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

fn run_repair_cli(deep: bool) {
    let mode = if deep {
        println!("Запуск глубокого восстановления Windows (Реестр + Shell + IFEO + hosts + DISM/SFC)...");
        DeepRepairMode::FullRestore
    } else {
        println!("Запуск быстрого восстановления Windows (без потери личных файлов)...");
        DeepRepairMode::None
    };
    let rep = windows_repair::audit_and_repair_windows(true, mode, true);
    println!(
        "Готово: обнаружено сбоев: {}, исправлено: {} (личные файлы сохранены).",
        rep.issues_found, rep.issues_repaired
    );
    if let Some(d) = rep.dism_status {
        println!("  DISM: {d}");
    }
    if let Some(s) = rep.sfc_status {
        println!("  SFC : {s}");
    }
    for item in rep.items {
        println!(
            "  [{}] {} -> {} ({})",
            item.category,
            item.title,
            item.fix_action,
            if item.fixed { "FIXED" } else { "CHECK" }
        );
    }
}

async fn run_interactive_menu() -> Result<()> {
    enable_utf8_console();
    let engine = AntivirusEngine::new();
    let db_stats = engine.db.read().map(|d| d.stats()).ok();
    let excl_tampered = engine
        .exclusions
        .read()
        .map(|e| e.tamper_detected)
        .unwrap_or(false);
    let sd = engine.self_defense.status(excl_tampered);

    println!("====================================================================");
    println!(
        "  UNFIT VENUZDONOA CLI v{} — Автономный сканер (Rust + ASM + ИИ)",
        engine_core::APP_VERSION
    );
    println!("  Автор: Mist-582 | Офлайн-режим поддерживается на 100%");
    if let Some(st) = db_stats {
        println!(
            "  База угроз: {} хешей, {} доменов, {} C2 IP | Самозащита: {}",
            st.sha256_count + st.md5_count,
            st.domain_count,
            st.ip_count,
            if sd.tamper_detected {
                "ТРЕВОГА (подмена исключений отклонена!)"
            } else if sd.exe_locked {
                "Активна (HMAC + EXE Lock)"
            } else {
                "Активна (HMAC)"
            }
        );
    }
    println!("====================================================================");

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();

    loop {
        println!();
        println!("Выберите действие:");
        println!("  [1] Быстрая проверка системы (автообезвреживание опасных вирусов)");
        println!("  [2] Проверить конкретный диск или папку (C:, D:, G:, флешка и др.)");
        println!("  [3] Полная проверка всех дисков ПК");
        println!("  [4] Восстановление Windows без потери файлов (Реестр, Shell, hosts, IFEO)");
        println!("  [5] Безопасный EICAR-тест движка");
        println!("  [6] Бенчмарк ASM + AVX2 SIMD");
        println!("  [7] Обновить базы угроз из интернета");
        println!("  [0] Выход");
        print!("> ");
        let _ = io::stdout().flush();

        let Some(Ok(choice)) = lines.next() else {
            break;
        };

        match choice.trim() {
            "1" => {
                println!("Запуск быстрой проверки (Downloads / Desktop / Documents / Temp)...");
                if let Err(e) = run_scan_and_print(&engine, ScanMode::Quick, vec![], true) {
                    println!("Ошибка сканирования: {e}");
                }
            }
            "2" => {
                let drives = hardening::list_all_logical_drives();
                println!("Доступные диски:");
                for d in &drives {
                    println!(
                        "  {} ({}) — {}, свободно {:.1}/{:.1} ГБ",
                        d.root, d.label, d.drive_type, d.free_gb, d.total_gb
                    );
                }
                print!("Введите путь к диску или папке (например F:\\ или D:\\Games): ");
                let _ = io::stdout().flush();
                if let Some(Ok(p)) = lines.next() {
                    let trimmed = p.trim().trim_matches('"');
                    if !trimmed.is_empty() {
                        if let Err(e) = run_scan_and_print(
                            &engine,
                            ScanMode::Custom,
                            vec![PathBuf::from(trimmed)],
                            true,
                        ) {
                            println!("Ошибка сканирования: {e}");
                        }
                    }
                }
            }
            "3" => {
                println!("Запуск полной проверки всех дисков...");
                if let Err(e) = run_scan_and_print(&engine, ScanMode::Full, vec![], true) {
                    println!("Ошибка сканирования: {e}");
                }
            }
            "4" => {
                run_repair_cli(false);
            }
            "5" => {
                if let Err(e) = run_eicar_test(&engine) {
                    println!("Ошибка теста: {e}");
                }
            }
            "6" => {
                run_benchmark();
            }
            "7" => {
                let mut db_clone = engine
                    .db
                    .read()
                    .map(|d| (**d).clone())
                    .unwrap_or_else(|_| threat_db::ThreatDatabase::load_or_init());
                println!("Синхронизация баз угроз...");
                match db_clone.update_from_feeds().await {
                    Ok(report) => {
                        if let Ok(mut w) = engine.db.write() {
                            *w = std::sync::Arc::new(db_clone);
                        }
                        let loaded_yara = engine.reload_yara();
                        println!(
                            "Готово: {} хешей, {} доменов, {} C2 IP, {} YARA (активно модулей: {})",
                            report.total_hashes,
                            report.total_domains,
                            report.total_ips,
                            report.yara_files_saved,
                            loaded_yara
                        );
                    }
                    Err(e) => println!("Ошибка обновления (проверьте интернет): {e}"),
                }
            }
            "0" | "exit" | "quit" | "q" => {
                println!("Выход из Unfit Venuzdonoa CLI.");
                break;
            }
            _ => {
                println!("Неизвестный пункт меню. Введите цифру от 0 до 7.");
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    enable_utf8_console();
    let cli = Cli::parse();

    let Some(cmd) = cli.command else {
        return run_interactive_menu().await;
    };

    match cmd {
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
            if json {
                let summary = engine.run_scan(mode, vec![path], quarantine, |_| {})?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                run_scan_and_print(&engine, mode, vec![path], quarantine)?;
            }
        }
        Commands::Repair { deep } => {
            run_repair_cli(deep);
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
            run_benchmark();
        }
        Commands::EicarTest => {
            let engine = AntivirusEngine::new();
            run_eicar_test(&engine)?;
        }
    }

    Ok(())
}
