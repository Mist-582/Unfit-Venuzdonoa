import React, { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  HeartHandshake,
  LayoutDashboard,
  Lock,
  ScanSearch,
  Settings,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { api } from "./api";
import { TitleBar } from "./components/TitleBar";
import type {
  AppOverview,
  EcoConfig,
  NavTab,
  ScanProgress,
  ScanSummary,
  ThemeId,
  ThreatFinding,
  UsbScanProgress,
} from "./types";
import { AboutView } from "./views/AboutView";
import { DashboardView } from "./views/DashboardView";
import { GuardView } from "./views/GuardView";
import { QuarantineView } from "./views/QuarantineView";
import { ScannerView } from "./views/ScannerView";
import { SettingsView } from "./views/SettingsView";
import { ShieldsView } from "./views/ShieldsView";
import { ToolkitView } from "./views/ToolkitView";

const THEMES_ORDER: ThemeId[] = [
  "venuzdonoa",
  "delzogade",
  "cyber-sentinel",
  "arctic-minimal",
];

const NAV_ITEMS: { id: NavTab; label: string; icon: React.ReactNode }[] = [
  { id: "dashboard", label: "Цитадель", icon: <LayoutDashboard className="w-4 h-4" /> },
  { id: "scanner", label: "Сканер и ИИ", icon: <ScanSearch className="w-4 h-4" /> },
  { id: "realtime", label: "Щиты и USB", icon: <ShieldAlert className="w-4 h-4" /> },
  { id: "guard", label: "Процессы и Сеть", icon: <Activity className="w-4 h-4" /> },
  { id: "quarantine", label: "Карантин", icon: <Lock className="w-4 h-4" /> },
  { id: "toolkit", label: "Инструменты", icon: <Wrench className="w-4 h-4" /> },
  { id: "settings", label: "Настройки", icon: <Settings className="w-4 h-4" /> },
  { id: "about", label: "Об авторе", icon: <HeartHandshake className="w-4 h-4" /> },
];

export default function App() {
  const [theme, setTheme] = useState<ThemeId>(() => {
    const saved = localStorage.getItem("unfit-theme") as ThemeId | null;
    return saved || "venuzdonoa";
  });
  const [tab, setTab] = useState<NavTab>("dashboard");
  const [overview, setOverview] = useState<AppOverview | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const [scanning, setScanning] = useState(false);
  const [scanLabel, setScanLabel] = useState("Сканирование");
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [lastSummary, setLastSummary] = useState<ScanSummary | null>(null);
  const [usbProgress, setUsbProgress] = useState<UsbScanProgress | null>(null);
  const [ransomBusy, setRansomBusy] = useState(false);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 5000);
  };

  const refreshOverview = async () => {
    try {
      const ov = await api.getOverview();
      setOverview(ov);
    } catch (e) {
      showToast(String(e));
    }
  };

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("unfit-theme", theme);
  }, [theme]);

  useEffect(() => {
    refreshOverview();
    api
      .getUsbGuardStatus()
      .then((s) => setUsbProgress(s.active_progress ?? null))
      .catch(() => {});
    let unlistenProgress: (() => void) | undefined;
    let unlistenThreat: (() => void) | undefined;
    let unlistenRansom: (() => void) | undefined;
    let unlistenDbAuto: (() => void) | undefined;
    let unlistenAppUpd: (() => void) | undefined;
    let unlistenTrayRt: (() => void) | undefined;
    let unlistenUsbStart: (() => void) | undefined;
    let unlistenUsbProg: (() => void) | undefined;
    let unlistenUsbDone: (() => void) | undefined;
    let unlistenWinRepair: (() => void) | undefined;
    let unlistenTamper: (() => void) | undefined;

    api.onScanProgress((p) => setScanProgress(p)).then((u) => (unlistenProgress = u));
    api
      .onThreatDetected((t) => {
        showToast(`Обнаружена угроза: ${t.threat_name} (${t.file_name})`);
        refreshOverview();
      })
      .then((u) => (unlistenThreat = u));
    api
      .onRansomwareAlert((a) => {
        showToast(`КРИТИЧЕСКАЯ ТРЕВОГА: ${a.message}`);
        refreshOverview();
      })
      .then((u) => (unlistenRansom = u));
    api
      .onDbAutoUpdated((r) => {
        showToast(
          `База угроз автообновлена: ${r.total_hashes} хешей, ${r.total_domains} доменов`
        );
        refreshOverview();
      })
      .then((u) => (unlistenDbAuto = u));
    api
      .onAppUpdateAvailable((u) => {
        showToast(
          `Доступно обновление ${u.latest_version}! Откройте «Об авторе» для установки.`
        );
      })
      .then((u) => (unlistenAppUpd = u));
    api
      .onUsbScanStarted((u) => {
        showToast(`Подключен носитель ${u.root} (${u.label}) — запущено автосканирование...`);
      })
      .then((u) => (unlistenUsbStart = u));
    api
      .onUsbScanProgress((p) => setUsbProgress(p))
      .then((u) => (unlistenUsbProg = u));
    api
      .onUsbScanCompleted((r) => {
        setUsbProgress(null);
        showToast(
          r.status.includes("Остановлено")
            ? `Автоскан USB ${r.root} остановлен пользователем (проверено ${r.scanned_files} файлов).`
            : r.threats_found > 0
            ? `USB ${r.root}: найдено угроз ${r.threats_found}, изолировано ${r.auto_quarantined}, восстановлено скрытых файлов: ${r.unhidden_files}`
            : `USB ${r.root} (${r.label}) проверен (${r.scanned_files} файлов) — угроз не обнаружено.`
        );
        refreshOverview();
      })
      .then((u) => (unlistenUsbDone = u));
    api
      .onWindowsRepaired((r) => {
        showToast(
          `Автолечение Windows: устранено сбоев ${r.issues_repaired} без потери личных файлов.`
        );
      })
      .then((u) => (unlistenWinRepair = u));
    api
      .onTamperAlert((s) => {
        showToast(
          s.tamper_alerts[0] ||
            "САМОЗАЩИТА: Попытка подмены исключений заблокирована (HMAC)!"
        );
      })
      .then((u) => (unlistenTamper = u));
    import("@tauri-apps/api/event")
      .then(({ listen }) =>
        listen<boolean>("tray-state-changed", () => refreshOverview())
      )
      .then((u) => (unlistenTrayRt = u));

    return () => {
      unlistenProgress?.();
      unlistenThreat?.();
      unlistenRansom?.();
      unlistenDbAuto?.();
      unlistenAppUpd?.();
      unlistenTrayRt?.();
      unlistenUsbStart?.();
      unlistenUsbProg?.();
      unlistenUsbDone?.();
      unlistenWinRepair?.();
      unlistenTamper?.();
    };
  }, []);

  const cycleTheme = () => {
    const idx = THEMES_ORDER.indexOf(theme);
    setTheme(THEMES_ORDER[(idx + 1) % THEMES_ORDER.length]);
  };

  const handleStartScan = async (
    mode: "quick" | "full" | "custom" | "single_file",
    paths: string[],
    autoQuarantine: boolean
  ) => {
    if (scanning) {
      showToast("Сканирование уже выполняется — остановите текущую проверку перед запуском новой.");
      setTab("scanner");
      return;
    }
    const label =
      mode === "quick"
        ? "Быстрая проверка системы"
        : mode === "full"
        ? "Полная проверка всех дисков"
        : paths.length > 1
        ? `Выборочная проверка (${paths.length} дисков/путей)`
        : `Проверка: ${paths[0] || "выбранный путь"}`;
    setScanLabel(label);
    setTab("scanner");
    setScanning(true);
    setScanProgress(null);
    try {
      const sum = await api.startScan(mode, paths, autoQuarantine);
      setLastSummary(sum);
      showToast(
        sum.cancelled
          ? `Сканирование остановлено: проверено ${sum.scanned_files} файлов, найдено угроз: ${sum.threats.length}`
          : `Проверка завершена: ${sum.scanned_files} файлов, найдено угроз: ${sum.threats.length}`
      );
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    } finally {
      setScanning(false);
    }
  };

  const handleCancelUsbScan = async () => {
    try {
      await api.cancelUsbScan();
      showToast("Остановка автосканирования USB-носителя...");
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleRunEicar = async () => {
    try {
      const sum = await api.runEicarTest();
      setLastSummary(sum);
      showToast(`EICAR тест пройден: обнаружено ${sum.threats.length} угроз.`);
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleQuarantineFinding = async (f: ThreatFinding) => {
    try {
      await api.quarantineTarget(f.file_path, f.threat_name, f.ai_score);
      await api.dismissRecentThreat(f.file_path);
      setLastSummary((prev) =>
        prev
          ? {
              ...prev,
              threats: prev.threats.map((item) =>
                item.file_path === f.file_path
                  ? { ...item, auto_quarantined: true }
                  : item
              ),
            }
          : prev
      );
      showToast(`Файл ${f.file_name} зашифрован и помещен в карантин.`);
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleWhitelistFinding = async (f: ThreatFinding) => {
    try {
      await api.addExclusion(f.file_path);
      await api.dismissRecentThreat(f.file_path);
      setLastSummary((prev) =>
        prev
          ? {
              ...prev,
              threats: prev.threats.filter((item) => item.file_path !== f.file_path),
            }
          : prev
      );
      showToast(`Путь ${f.file_name} добавлен в белый список исключений.`);
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleDismissThreat = async (filePath: string) => {
    try {
      await api.dismissRecentThreat(filePath);
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleToggleRealtime = async (enabled: boolean, autoQ = false) => {
    try {
      await api.setRealtimeShield(enabled, autoQ);
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleToggleRansomware = async (enabled: boolean) => {
    if (ransomBusy) return;
    setRansomBusy(true);
    try {
      const st = await api.setRansomwareShield(enabled);
      setOverview((prev) =>
        prev ? { ...prev, ransomware_active: st.enabled } : prev
      );
      showToast(
        st.enabled
          ? `Ransomware Canary включен (приманок: ${st.canary_paths.length}).`
          : "Ransomware Canary отключен."
      );
      await refreshOverview();
    } catch (e) {
      showToast(`Ошибка Ransomware Canary: ${String(e)}`);
      await refreshOverview();
    } finally {
      setRansomBusy(false);
    }
  };

  const handleToggleWeb = async (enabled: boolean) => {
    try {
      await api.toggleWebShield(enabled);
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleSaveEco = async (eco: EcoConfig) => {
    try {
      await api.setEcoConfig(eco);
      showToast("Настройки Eco-Core применены.");
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleToggleUsbAutoScan = async (enabled: boolean) => {
    try {
      const st = await api.getUsbGuardStatus();
      await api.setUsbGuardConfig({
        enabled,
        auto_quarantine: st.auto_quarantine,
        auto_unhide_on_worm: st.auto_unhide_on_worm,
      });
      showToast(
        enabled
          ? "Автосканирование подключаемых USB-носителей включено."
          : "Автосканирование USB-носителей отключено."
      );
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleToggleWindowsAutoRepair = async (enabled: boolean) => {
    try {
      const st = await api.getWindowsRepairStatus();
      await api.setAutoRepairConfig({ ...st.config, enabled });
      showToast(
        enabled
          ? "Автовосстановление Windows (без потери файлов) включено."
          : "Автовосстановление Windows поставлено на паузу."
      );
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    }
  };

  if (!overview) {
    return (
      <div className="h-screen flex flex-col">
        <TitleBar isAdmin={false} theme={theme} onCycleTheme={cycleTheme} />
        <div className="flex-1 flex items-center justify-center">
          <div className="text-center space-y-3">
            <img
              src="/icons/logo-128.png"
              alt="Unfit Venuzdonoa"
              className="w-20 h-20 mx-auto rounded-2xl animate-pulse"
            />
            <div className="font-display text-lg font-bold">
              Пробуждение Unfit Venuzdonoa...
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="h-screen flex flex-col overflow-hidden">
      <TitleBar
        isAdmin={overview.health.is_admin}
        theme={theme}
        onCycleTheme={cycleTheme}
      />

      <div className="flex-1 min-h-0 flex flex-col md:flex-row">
        {/* Sidebar */}
        <aside
          className="w-full md:w-64 shrink-0 border-b md:border-b-0 md:border-r p-4 flex flex-col justify-between gap-4"
          style={{
            background: "var(--surface)",
            backdropFilter: "blur(16px)",
            borderColor: "var(--border)",
          }}
        >
          <div className="space-y-5">
            <div className="flex items-center gap-3 px-1.5">
              <img
                src="/icons/logo-128.png"
                alt="Unfit Venuzdonoa"
                className="w-11 h-11 rounded-xl shrink-0 shadow-lg"
              />
              <div className="min-w-0">
                <div className="font-display font-bold text-xs tracking-wide truncate">
                  UNFIT VENUZDONOA
                </div>
                <div className="text-[11px] truncate" style={{ color: "var(--muted)" }}>
                  by Mist-582 · v{overview.version}
                </div>
              </div>
            </div>

            <nav className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-1 gap-1.5">
              {NAV_ITEMS.map((item) => {
                const active = tab === item.id;
                return (
                  <motion.button
                    key={item.id}
                    whileHover={{ x: 2 }}
                    whileTap={{ scale: 0.97 }}
                    onClick={() => setTab(item.id)}
                    className="relative flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-xs font-semibold text-left transition-colors"
                    style={{
                      color: active ? "#ffffff" : "var(--text)",
                    }}
                  >
                    {active && (
                      <motion.div
                        layoutId="active-nav-pill"
                        transition={{ type: "spring", stiffness: 450, damping: 32 }}
                        className="absolute inset-0 rounded-xl"
                        style={{
                          background: "var(--primary)",
                          boxShadow: `0 6px 20px -6px var(--glow)`,
                        }}
                      />
                    )}
                    <span className="relative z-10">{item.icon}</span>
                    <span className="relative z-10">{item.label}</span>
                  </motion.button>
                );
              })}
            </nav>
          </div>

          <div className="card-sub p-3 text-[11px] space-y-1.5">
            <div className="flex justify-between">
              <span style={{ color: "var(--muted)" }}>Тема</span>
              <span className="font-mono font-semibold">{theme}</span>
            </div>
            <div className="flex justify-between">
              <span style={{ color: "var(--muted)" }}>RAM Ядра</span>
              <span className="font-mono font-semibold">
                {overview.health.app_ram_mb.toFixed(1)} MB
              </span>
            </div>
            <div className="flex justify-between">
              <span style={{ color: "var(--muted)" }}>Статус</span>
              <span className="font-semibold" style={{ color: "var(--success)" }}>
                Активен
              </span>
            </div>
            {scanning && scanProgress && (
              <button
                onClick={() => setTab("scanner")}
                className="w-full mt-1 pt-1.5 border-t flex justify-between text-left"
                style={{ borderColor: "var(--border)", color: "var(--primary)" }}
              >
                <span className="truncate font-semibold">Сканер</span>
                <span className="font-mono font-bold">
                  {Math.round(scanProgress.percent ?? 0)}%
                </span>
              </button>
            )}
            {usbProgress && (
              <button
                onClick={() => setTab("realtime")}
                className="w-full pt-1 flex justify-between text-left"
                style={{ color: "var(--secondary)" }}
              >
                <span className="truncate font-semibold">USB {usbProgress.root}</span>
                <span className="font-mono font-bold">
                  {Math.round(usbProgress.percent ?? 0)}%
                </span>
              </button>
            )}
          </div>
        </aside>

        {/* Main Content */}
        <main className="flex-1 min-h-0 p-5 sm:p-6 overflow-y-auto">
          <AnimatePresence>
            {toast && (
              <motion.div
                initial={{ opacity: 0, y: -10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -10 }}
                className="mb-4 px-4 py-3 rounded-xl text-xs font-semibold flex items-center justify-between"
                style={{
                  background: "var(--surface-2)",
                  border: "1px solid var(--primary)",
                  boxShadow: `0 10px 25px -10px var(--glow)`,
                }}
              >
                <span>{toast}</span>
                <button onClick={() => setToast(null)} className="ml-4 underline">
                  OK
                </button>
              </motion.div>
            )}
          </AnimatePresence>

          <AnimatePresence mode="wait">
            <motion.div
              key={tab}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              transition={{ duration: 0.18, ease: "easeOut" }}
            >
              {tab === "dashboard" && (
                <DashboardView
                  overview={overview}
                  theme={theme}
                  scanning={scanning}
                  scanLabel={scanLabel}
                  scanProgress={scanProgress}
                  usbProgress={usbProgress}
                  onCancelScan={() => api.cancelScan()}
                  onCancelUsbScan={handleCancelUsbScan}
                  onQuickScan={() => handleStartScan("quick", [], true)}
                  onFullScan={() => handleStartScan("full", [], true)}
                  onToggleRealtime={(next) =>
                    handleToggleRealtime(next, overview.auto_quarantine)
                  }
                  onToggleRansomware={handleToggleRansomware}
                  onToggleWebShield={handleToggleWeb}
                  onToggleUsbAutoScan={handleToggleUsbAutoScan}
                  onToggleWindowsAutoRepair={handleToggleWindowsAutoRepair}
                  onToggleEco={(next) =>
                    handleSaveEco({ ...overview.eco, eco_mode: next })
                  }
                  onQuarantineThreat={handleQuarantineFinding}
                  onWhitelistThreat={handleWhitelistFinding}
                  onDismissThreat={handleDismissThreat}
                  onNavigate={setTab}
                  onStatusMessage={showToast}
                />
              )}
              {tab === "scanner" && (
                <ScannerView
                  scanning={scanning}
                  progress={scanProgress}
                  lastSummary={lastSummary}
                  onStartScan={handleStartScan}
                  onCancelScan={() => api.cancelScan()}
                  onRunEicar={handleRunEicar}
                  onQuarantineFile={handleQuarantineFinding}
                  onWhitelistFile={handleWhitelistFinding}
                />
              )}
              {tab === "realtime" && (
                <ShieldsView
                  realtimeActive={overview.realtime_active}
                  ransomwareActive={overview.ransomware_active}
                  autoQuarantine={overview.auto_quarantine}
                  onToggleRealtime={handleToggleRealtime}
                  onToggleRansomware={handleToggleRansomware}
                  onScanUsb={(root) => handleStartScan("custom", [root], true)}
                  onCancelUsbScan={handleCancelUsbScan}
                  onStatusMessage={showToast}
                />
              )}
              {tab === "guard" && <GuardView onStatusMessage={showToast} />}
              {tab === "quarantine" && (
                <QuarantineView
                  onStatusMessage={showToast}
                  onRefreshOverview={refreshOverview}
                />
              )}
              {tab === "toolkit" && <ToolkitView onStatusMessage={showToast} />}
              {tab === "settings" && (
                <SettingsView
                  theme={theme}
                  onChangeTheme={setTheme}
                  overview={overview}
                  onSaveEco={handleSaveEco}
                  onRefreshOverview={refreshOverview}
                  onStatusMessage={showToast}
                />
              )}
              {tab === "about" && (
                <AboutView overview={overview} onStatusMessage={showToast} />
              )}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
    </div>
  );
}
