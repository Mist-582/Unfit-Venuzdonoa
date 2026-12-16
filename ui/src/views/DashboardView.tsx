import React, { useEffect, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Cpu,
  Database,
  ExternalLink,
  Flame,
  Globe,
  HardDrive,
  Loader2,
  Lock,
  Monitor,
  Play,
  ScanSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Usb,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import { api } from "../api";
import { AnimatedSwitch } from "../components/AnimatedSwitch";
import { InteractiveTile } from "../components/InteractiveTile";
import { VenuzdonoaCore3D } from "../components/VenuzdonoaCore3D";
import type {
  AppOverview,
  NavTab,
  ScanProgress,
  SelfDefenseStatus,
  ThemeId,
  ThreatFinding,
  UsbScanProgress,
  WindowsSecurityStatus,
} from "../types";

interface Props {
  overview: AppOverview;
  theme: ThemeId;
  scanning: boolean;
  scanLabel: string;
  scanProgress: ScanProgress | null;
  usbProgress: UsbScanProgress | null;
  onCancelScan: () => void;
  onCancelUsbScan: () => void;
  onQuickScan: () => void;
  onFullScan: () => void;
  onToggleRealtime: (next: boolean) => void;
  onToggleRansomware: (next: boolean) => void;
  onToggleWebShield: (next: boolean) => void;
  onToggleUsbAutoScan: (next: boolean) => void;
  onToggleWindowsAutoRepair: (next: boolean) => void;
  onToggleEco: (next: boolean) => void;
  onQuarantineThreat: (finding: ThreatFinding) => void;
  onWhitelistThreat: (finding: ThreatFinding) => void;
  onDismissThreat: (filePath: string) => void;
  onNavigate: (tab: NavTab) => void;
  onStatusMessage: (msg: string) => void;
}

export const DashboardView: React.FC<Props> = ({
  overview,
  theme,
  scanning,
  scanLabel,
  scanProgress,
  usbProgress,
  onCancelScan,
  onCancelUsbScan,
  onQuickScan,
  onFullScan,
  onToggleRealtime,
  onToggleRansomware,
  onToggleWebShield,
  onToggleUsbAutoScan,
  onToggleWindowsAutoRepair,
  onToggleEco,
  onQuarantineThreat,
  onWhitelistThreat,
  onDismissThreat,
  onNavigate,
  onStatusMessage,
}) => {
  const [winSec, setWinSec] = useState<WindowsSecurityStatus | null>(null);
  const [selfDefense, setSelfDefense] = useState<SelfDefenseStatus | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [defenderExcludedLocal, setDefenderExcludedLocal] = useState(false);
  const [shortcutCreatedLocal, setShortcutCreatedLocal] = useState(false);
  const isDefenderExcluded =
    defenderExcludedLocal || Boolean(winSec?.defender_exclusions_configured);
  const hasDesktopShortcut =
    shortcutCreatedLocal || Boolean(winSec?.desktop_shortcut_exists);

  const loadWinSec = async () => {
    try {
      setWinSec(await api.getWindowsSecurity());
      setSelfDefense(await api.getSelfDefenseStatus());
    } catch {
      // ignore on non-tauri preview
    }
  };

  useEffect(() => {
    loadWinSec();
  }, []);

  const handleAddExclusions = async () => {
    setBusyAction("defender");
    try {
      const msg = await api.configureDefenderExclusions();
      setDefenderExcludedLocal(true);
      onStatusMessage(msg);
      loadWinSec();
    } catch (e) {
      onStatusMessage(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleAutostart = async () => {
    if (!winSec) return;
    setBusyAction("autostart");
    try {
      const next = await api.toggleElevatedAutostart(!winSec.elevated_autostart_enabled);
      onStatusMessage(
        next
          ? "Автозапуск с правами Администратора включен (Task Scheduler)."
          : "Автозапуск удален из планировщика."
      );
      loadWinSec();
    } catch (e) {
      onStatusMessage(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateDesktopShortcut = async () => {
    setBusyAction("shortcut");
    try {
      const msg = await api.createDesktopShortcut();
      setShortcutCreatedLocal(true);
      onStatusMessage(msg);
      loadWinSec();
    } catch (e) {
      onStatusMessage(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleOpenWinSec = async () => {
    try {
      await api.openWindowsSecurity();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const threatsCount = overview.recent_threats.length;
  const totalSigs =
    overview.db_stats.sha256_count +
    overview.db_stats.md5_count +
    overview.db_stats.domain_count +
    overview.db_stats.ip_count;

  const manualPct =
    scanProgress && scanProgress.total_files > 0
      ? Math.min(100, scanProgress.percent ?? (scanProgress.scanned_files / scanProgress.total_files) * 100)
      : 0;
  const isAnyScanning = Boolean((scanning && scanProgress) || usbProgress);

  return (
    <div className="space-y-5">
      {/* 3D Hero Citadel Command */}
      <div className="card-panel p-6 relative overflow-hidden">
        <div className="flex flex-col xl:flex-row items-center justify-between gap-6">
          <div className="flex flex-col md:flex-row items-center gap-6">
            <VenuzdonoaCore3D
              active={overview.realtime_active || overview.ransomware_active}
              threatCount={threatsCount}
              theme={theme}
              size={208}
            />

            <div className="text-center md:text-left">
              <div
                className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-[11px] uppercase tracking-widest font-bold"
                style={{
                  background: "var(--surface-2)",
                  color: threatsCount > 0 ? "var(--danger)" : "var(--primary)",
                  border: "1px solid var(--border)",
                }}
              >
                <Flame className="w-3.5 h-3.5" />
                Unfit Venuzdonoa Citadel · v{overview.version}
              </div>

              <h1 className="font-display text-2xl sm:text-3xl font-extrabold mt-2.5">
                {threatsCount > 0
                  ? `Обнаружено угроз: ${threatsCount}`
                  : isAnyScanning
                  ? "Идет проверка системы и носителей..."
                  : overview.realtime_active
                  ? "Цитадель под абсолютной защитой"
                  : "Ядро готово к бою"}
              </h1>

              <p className="text-sm mt-2 max-w-xl leading-relaxed" style={{ color: "var(--muted)" }}>
                Движок на Rust + x86_64 Assembly + AVX2 SIMD.{" "}
                {overview.eco.eco_mode
                  ? `Eco-Core ограничивает поток нагрузки (${overview.eco.max_threads} потока) — бережет ресурсы ПК.`
                  : "Turbo-режим использует все логические ядра."}
              </p>

              <div className="flex flex-wrap items-center justify-center md:justify-start gap-3 mt-5">
                <button
                  disabled={scanning}
                  onClick={onQuickScan}
                  className="btn-cta px-5 py-2.5 rounded-xl font-bold text-sm flex items-center gap-2 disabled:opacity-50"
                  style={{
                    background: "var(--primary)",
                    color: "#ffffff",
                    boxShadow: `0 8px 26px -6px var(--glow)`,
                  }}
                >
                  <Play className="w-4 h-4 fill-current" />
                  Быстрая проверка
                </button>
                <button
                  disabled={scanning}
                  onClick={onFullScan}
                  className="btn-cta px-4 py-2.5 rounded-xl font-semibold text-sm flex items-center gap-2 card-sub disabled:opacity-50"
                >
                  <HardDrive className="w-4 h-4" />
                  Полная проверка
                </button>
                <button
                  onClick={() => onNavigate("scanner")}
                  className="btn-cta px-4 py-2.5 rounded-xl font-semibold text-sm flex items-center gap-2 card-sub"
                >
                  <Sparkles className="w-4 h-4" style={{ color: "var(--secondary)" }} />
                  ИИ / Выборочно
                </button>
              </div>
            </div>
          </div>

          {/* Hardware Telemetry Glass Card */}
          <div className="card-sub p-4 w-full xl:w-76 space-y-2.5 text-xs shrink-0">
            <div className="flex items-center justify-between">
              <span style={{ color: "var(--muted)" }}>Движок ASM/SIMD</span>
              <span className="font-mono font-bold" style={{ color: "var(--success)" }}>
                {overview.health.cpu_caps.avx2 ? "AVX2 + ASM" : "SSE / Scalar"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span style={{ color: "var(--muted)" }}>Потребление RAM</span>
              <span className="font-mono font-bold">
                {overview.health.app_ram_mb.toFixed(1)} MB
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span style={{ color: "var(--muted)" }}>База угроз</span>
              <span className="font-mono font-bold">
                {totalSigs.toLocaleString()} IOC
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span style={{ color: "var(--muted)" }}>YARA модулей</span>
              <span className="font-mono font-bold">{overview.yara_rule_files}</span>
            </div>
            <div className="flex items-center justify-between">
              <span style={{ color: "var(--muted)" }}>Самозащита</span>
              <span
                className="font-mono font-bold"
                style={{
                  color: selfDefense?.tamper_detected
                    ? "var(--danger)"
                    : "var(--success)",
                }}
              >
                {selfDefense?.tamper_detected
                  ? "ТРЕВОГА (HMAC)"
                  : selfDefense?.exe_locked
                  ? "HMAC + EXE Lock"
                  : "HMAC + ACL"}
              </span>
            </div>
            <div
              className="flex items-center justify-between pt-2 border-t"
              style={{ borderColor: "var(--border)" }}
            >
              <span style={{ color: "var(--muted)" }}>Привилегии</span>
              <span
                className="font-bold"
                style={{ color: overview.health.is_admin ? "var(--success)" : "var(--warning)" }}
              >
                {overview.health.is_admin ? "Администратор (UAC)" : "Обычный режим"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Live Active Scan Monitor in Main Menu */}
      {((scanning && scanProgress) || usbProgress) && (
        <div className="space-y-3">
          {scanning && scanProgress && (
            <div
              className="card-panel p-5 space-y-3"
              style={{ borderColor: "var(--primary)", boxShadow: "0 0 24px -10px var(--glow)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <Loader2 className="w-4 h-4 animate-spin" style={{ color: "var(--primary)" }} />
                  <div>
                    <div className="font-semibold text-sm flex items-center gap-2">
                      <span>{scanLabel}</span>
                      <span
                        className="text-[11px] px-2 py-0.5 rounded-full font-bold"
                        style={{ background: "var(--surface-2)", color: "var(--primary)" }}
                      >
                        {scanProgress.phase || "Сканирование"}
                      </span>
                    </div>
                    <div className="text-xs font-mono mt-0.5" style={{ color: "var(--muted)" }}>
                      {scanProgress.phase === "Индексация файлов"
                        ? `Найдено файлов: ${scanProgress.total_files.toLocaleString()}...`
                        : `Проверено: ${scanProgress.scanned_files.toLocaleString()} из ${scanProgress.total_files.toLocaleString()} файлов · ${scanProgress.speed_mb_s.toFixed(1)} MB/s · Угроз: ${scanProgress.threats_found}`}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className="font-display text-lg font-extrabold font-mono"
                    style={{ color: "var(--primary)" }}
                  >
                    {manualPct.toFixed(1)}%
                  </span>
                  <button
                    onClick={() => onNavigate("scanner")}
                    className="card-sub px-3 py-1.5 text-xs font-semibold flex items-center gap-1"
                  >
                    <ScanSearch className="w-3.5 h-3.5" />
                    Подробнее
                  </button>
                  <button
                    onClick={onCancelScan}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1"
                    style={{ background: "var(--danger)", color: "#fff" }}
                  >
                    <Square className="w-3 h-3 fill-current" />
                    Стоп
                  </button>
                </div>
              </div>
              <div className="w-full h-2.5 rounded-full overflow-hidden" style={{ background: "var(--surface-2)" }}>
                <div
                  className="h-full transition-all duration-150"
                  style={{ width: `${manualPct}%`, background: "var(--primary)" }}
                />
              </div>
              <div className="text-xs font-mono truncate" style={{ color: "var(--muted)" }}>
                {scanProgress.current_file}
              </div>
            </div>
          )}

          {usbProgress && (
            <div
              className="card-panel p-5 space-y-3"
              style={{ borderColor: "var(--secondary)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <Usb className="w-4 h-4 animate-pulse" style={{ color: "var(--secondary)" }} />
                  <div>
                    <div className="font-semibold text-sm flex items-center gap-2">
                      <span>
                        Автоскан носителя {usbProgress.root} ({usbProgress.label})
                      </span>
                      <span
                        className="text-[11px] px-2 py-0.5 rounded-full font-bold"
                        style={{ background: "var(--surface-2)", color: "var(--secondary)" }}
                      >
                        {usbProgress.phase || "Сканирование"}
                      </span>
                    </div>
                    <div className="text-xs font-mono mt-0.5" style={{ color: "var(--muted)" }}>
                      {usbProgress.phase === "Индексация файлов"
                        ? `Индексация носителя: найдено ${usbProgress.total_files.toLocaleString()} файлов...`
                        : `Проверено: ${usbProgress.scanned_files.toLocaleString()} из ${usbProgress.total_files.toLocaleString()} файлов · ${usbProgress.speed_mb_s.toFixed(1)} MB/s · Угроз: ${usbProgress.threats_found}`}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className="font-display text-lg font-extrabold font-mono"
                    style={{ color: "var(--secondary)" }}
                  >
                    {usbProgress.percent.toFixed(1)}%
                  </span>
                  <button
                    onClick={() => onNavigate("realtime")}
                    className="card-sub px-3 py-1.5 text-xs font-semibold"
                  >
                    Открыть USB-щит
                  </button>
                  <button
                    onClick={onCancelUsbScan}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1"
                    style={{ background: "var(--danger)", color: "#fff" }}
                  >
                    <Square className="w-3 h-3 fill-current" />
                    Стоп
                  </button>
                </div>
              </div>
              <div className="w-full h-2.5 rounded-full overflow-hidden" style={{ background: "var(--surface-2)" }}>
                <div
                  className="h-full transition-all duration-150"
                  style={{ width: `${usbProgress.percent}%`, background: "var(--secondary)" }}
                />
              </div>
              <div className="text-xs font-mono truncate" style={{ color: "var(--muted)" }}>
                {usbProgress.current_file}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Interactive Telemetry Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          icon={<Cpu className="w-5 h-5" />}
          label="Процессор"
          value={overview.health.cpu_caps.avx2 ? "AVX2 Активен" : "x86_64"}
          sub={`${overview.health.cpu_caps.logical_cores} потоков · ${
            overview.eco.eco_mode ? "Eco-Core" : "Turbo"
          }`}
          onClick={() => onNavigate("toolkit")}
        />
        <StatCard
          icon={<Database className="w-5 h-5" />}
          label="Сигнатуры и IOC"
          value={totalSigs.toLocaleString()}
          sub={`${overview.db_stats.sha256_count} хешей · ${overview.db_stats.ip_count} C2 IP`}
          onClick={() => onNavigate("settings")}
        />
        <StatCard
          icon={<Lock className="w-5 h-5" />}
          label="Карантин AES-256"
          value={String(overview.quarantine_count)}
          sub="Изолированных угроз (.uvq)"
          onClick={() => onNavigate("quarantine")}
        />
        <StatCard
          icon={<Activity className="w-5 h-5" />}
          label="Системная RAM"
          value={`${overview.health.used_ram_mb} / ${overview.health.total_ram_mb} MB`}
          sub={`${overview.health.process_count} процессов в системе`}
          onClick={() => onNavigate("guard")}
        />
      </div>

      {/* Interactive Protection Matrix */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        <ToggleModuleCard
          icon={<ShieldCheck className="w-5 h-5" />}
          title="Real-Time Щит"
          desc="Проверка создаваемых файлов на лету в Downloads / Desktop / Temp"
          active={overview.realtime_active}
          onToggle={() => onToggleRealtime(!overview.realtime_active)}
        />
        <ToggleModuleCard
          icon={<Usb className="w-5 h-5" />}
          title="Автоскан USB и носителей"
          desc="Автопроверка подключаемых флешек, карт памяти и восстановление скрытых файлов"
          active={overview.usb_auto_scan}
          onToggle={() => onToggleUsbAutoScan(!overview.usb_auto_scan)}
        />
        <ToggleModuleCard
          icon={<Wrench className="w-5 h-5" />}
          title="Автолечение Windows"
          desc="Автоматически чинит реестр, Shell, hosts, IFEO и системные файлы без потери данных"
          active={overview.windows_auto_repair}
          onToggle={() => onToggleWindowsAutoRepair(!overview.windows_auto_repair)}
        />
        <ToggleModuleCard
          icon={<ShieldAlert className="w-5 h-5" />}
          title="Ransomware Canary"
          desc="Скрытые приманки от шифровальщиков в пользовательских папках"
          active={overview.ransomware_active}
          onToggle={() => onToggleRansomware(!overview.ransomware_active)}
        />
        <ToggleModuleCard
          icon={<Globe className="w-5 h-5" />}
          title="Web Shield (Hosts)"
          desc={`Блокировка фишинга и C2 (${overview.web_shield.blocked_domains_count} доменов)`}
          active={overview.web_shield.enabled}
          onToggle={() => onToggleWebShield(!overview.web_shield.enabled)}
        />
        <ToggleModuleCard
          icon={<Zap className="w-5 h-5" />}
          title="Eco-Core (Слабый ПК)"
          desc="Снижает нагрузку на CPU и память при фоновом сканировании"
          active={overview.eco.eco_mode}
          onToggle={() => onToggleEco(!overview.eco.eco_mode)}
        />
      </div>

      {/* Windows Security & Privileges Integration */}
      <InteractiveTile className="p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 font-bold text-sm">
              <ShieldCheck className="w-4 h-4" style={{ color: "var(--primary)" }} />
              Интеграция с Windows и права защиты
            </div>
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              Активные АВ в системе:{" "}
              <span className="font-semibold" style={{ color: "var(--text)" }}>
                {winSec?.registered_antiviruses.length
                  ? winSec.registered_antiviruses.join(", ")
                  : "Определяется..."}
              </span>
              {winSec?.defender_realtime_enabled !== null &&
                winSec?.defender_realtime_enabled !== undefined && (
                  <>
                    {" "}
                    · Defender Real-Time:{" "}
                    <span
                      className="font-semibold"
                      style={{
                        color: winSec.defender_realtime_enabled
                          ? "var(--warning)"
                          : "var(--success)",
                      }}
                    >
                      {winSec.defender_realtime_enabled ? "Включен" : "Отключен"}
                    </span>
                  </>
                )}
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              disabled={busyAction === "defender"}
              onClick={handleAddExclusions}
              title={
                isDefenderExcluded
                  ? "Исключения Windows Defender для Unfit Venuzdonoa и Unfit-Zapret активны (нажмите, чтобы перепроверить)"
                  : "Добавить Unfit Venuzdonoa и Unfit-Zapret в исключения Windows Defender"
              }
              className="btn-cta card-sub px-3 py-2 text-xs font-semibold flex items-center gap-1.5 transition-all"
              style={
                isDefenderExcluded
                  ? {
                      background: "rgba(16, 185, 129, 0.16)",
                      borderColor: "var(--success)",
                      color: "var(--success)",
                      boxShadow: "0 0 18px -6px rgba(16, 185, 129, 0.55)",
                    }
                  : undefined
              }
            >
              {busyAction === "defender" ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  Добавляю в Defender...
                </>
              ) : isDefenderExcluded ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Исключения Defender: Добавлено
                </>
              ) : (
                <>
                  <Shield className="w-3.5 h-3.5" />
                  Исключения Defender
                </>
              )}
            </button>
            <button
              onClick={() => onNavigate("settings")}
              className="btn-cta card-sub px-3 py-2 text-xs font-semibold"
              style={{ borderColor: "var(--border-strong)" }}
            >
              Белый список (Unfit-Zapret)
            </button>
            <button
              disabled={busyAction === "autostart"}
              onClick={handleToggleAutostart}
              className="btn-cta card-sub px-3 py-2 text-xs font-semibold"
              style={{
                borderColor: winSec?.elevated_autostart_enabled
                  ? "var(--success)"
                  : undefined,
              }}
            >
              {busyAction === "autostart"
                ? "Настройка..."
                : winSec?.elevated_autostart_enabled
                ? "Автозапуск Admin: ON"
                : "Автозапуск Admin: OFF"}
            </button>
            <button
              disabled={busyAction === "shortcut"}
              onClick={handleCreateDesktopShortcut}
              title="Создать или обновить ярлык Unfit Venuzdonoa.lnk на Рабочем столе"
              className="btn-cta card-sub px-3 py-2 text-xs font-semibold flex items-center gap-1.5 transition-all"
              style={
                hasDesktopShortcut
                  ? {
                      background: "rgba(16, 185, 129, 0.16)",
                      borderColor: "var(--success)",
                      color: "var(--success)",
                      boxShadow: "0 0 18px -6px rgba(16, 185, 129, 0.55)",
                    }
                  : undefined
              }
            >
              {busyAction === "shortcut" ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  Создаю ярлык...
                </>
              ) : hasDesktopShortcut ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Ярлык на рабочем столе: Создан
                </>
              ) : (
                <>
                  <Monitor className="w-3.5 h-3.5" />
                  Ярлык на рабочий стол
                </>
              )}
            </button>
            <button
              onClick={handleOpenWinSec}
              className="btn-cta px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5"
              style={{ background: "var(--secondary)", color: "#fff" }}
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Безопасность Windows
            </button>
          </div>
        </div>
      </InteractiveTile>

      {/* Recent Threats */}
      <div className="card-panel p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="font-semibold text-base flex items-center gap-2">
            <Shield className="w-4 h-4" style={{ color: "var(--primary)" }} />
            Журнал последних инцидентов
          </h2>
          <button
            onClick={() => onNavigate("quarantine")}
            className="text-xs font-semibold hover:underline"
            style={{ color: "var(--primary)" }}
          >
            Открыть карантин →
          </button>
        </div>
        {overview.recent_threats.length === 0 ? (
          <p className="text-sm py-3" style={{ color: "var(--muted)" }}>
            Угроз не зафиксировано. Запустите быструю проверку или EICAR-тест во вкладке «Сканер».
          </p>
        ) : (
          <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
            {overview.recent_threats.slice(0, 10).map((t, i) => {
              const isMal = t.verdict === "malicious";
              return (
                <div
                  key={`${t.sha256}-${i}`}
                  className="card-sub px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className="text-[10px] px-1.5 py-0.5 rounded font-bold uppercase"
                        style={{
                          background: isMal ? "var(--danger)" : "var(--warning)",
                          color: isMal ? "#fff" : "#000",
                        }}
                      >
                        {isMal ? "ОПАСНЫЙ ВИРУС" : "ПОДОЗРИТЕЛЬНО"}
                      </span>
                      <span
                        className="font-bold"
                        style={{ color: isMal ? "var(--danger)" : "var(--warning)" }}
                      >
                        {t.threat_name}
                      </span>
                      <span className="font-mono" style={{ color: "var(--muted)" }}>
                        ({t.detection_engine} · AI {t.ai_score.toFixed(0)}%)
                      </span>
                    </div>
                    <div className="font-mono truncate max-w-2xl mt-0.5" style={{ color: "var(--muted)" }}>
                      {t.file_path}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {!t.auto_quarantined ? (
                      <>
                        <button
                          onClick={() => onQuarantineThreat(t)}
                          className="btn-cta px-2.5 py-1 rounded-lg font-semibold flex items-center gap-1"
                          style={{ background: "var(--primary)", color: "#fff" }}
                        >
                          <Lock className="w-3 h-3" />
                          В карантин
                        </button>
                        <button
                          onClick={() => onWhitelistThreat(t)}
                          title="Добавить путь в исключения"
                          className="btn-cta card-panel px-2 py-1 rounded-lg font-semibold flex items-center gap-1"
                        >
                          <ShieldCheck className="w-3 h-3" style={{ color: "var(--success)" }} />
                          В исключения
                        </button>
                      </>
                    ) : (
                      <span
                        className="px-2 py-0.5 rounded font-bold"
                        style={{ background: "var(--success)", color: "#000" }}
                      >
                        ОБЕЗВРЕЖЕН (.uvq)
                      </span>
                    )}
                    <button
                      onClick={() => onDismissThreat(t.file_path)}
                      title="Скрыть уведомление"
                      className="p-1 rounded-lg hover:bg-white/10"
                      style={{ color: "var(--muted)" }}
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

const StatCard: React.FC<{
  icon: React.ReactNode;
  label: string;
  value: string;
  sub: string;
  onClick?: () => void;
}> = ({ icon, label, value, sub, onClick }) => (
  <InteractiveTile onClick={onClick} className="p-4">
    <div className="flex items-start gap-3">
      <div
        className="p-2.5 rounded-xl shrink-0"
        style={{ background: "var(--surface-2)", color: "var(--primary)" }}
      >
        {icon}
      </div>
      <div className="min-w-0">
        <div className="text-xs font-medium" style={{ color: "var(--muted)" }}>
          {label}
        </div>
        <div className="font-display font-bold text-base truncate mt-0.5">{value}</div>
        <div className="text-xs truncate mt-0.5" style={{ color: "var(--muted)" }}>
          {sub}
        </div>
      </div>
    </div>
  </InteractiveTile>
);

const ToggleModuleCard: React.FC<{
  icon: React.ReactNode;
  title: string;
  desc: string;
  active: boolean;
  onToggle: () => void;
}> = ({ icon, title, desc, active, onToggle }) => (
  <InteractiveTile activeHighlight={active} onClick={onToggle} className="p-4">
    <div className="flex flex-col justify-between gap-3 h-full">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <span style={{ color: active ? "var(--primary)" : "var(--muted)" }}>{icon}</span>
          <h3 className="font-bold text-sm">{title}</h3>
        </div>
        <AnimatedSwitch checked={active} onChange={onToggle} label={title} />
      </div>
      <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
        {desc}
      </p>
    </div>
  </InteractiveTile>
);
