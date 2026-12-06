import React, { useEffect, useState } from "react";
import {
  Activity,
  LayoutDashboard,
  Lock,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { api } from "./api";
import type {
  AppOverview,
  EcoConfig,
  NavTab,
  ScanProgress,
  ScanSummary,
  ThemeId,
  ThreatFinding,
} from "./types";
import { DashboardView } from "./views/DashboardView";
import { GuardView } from "./views/GuardView";
import { QuarantineView } from "./views/QuarantineView";
import { ScannerView } from "./views/ScannerView";
import { SettingsView } from "./views/SettingsView";
import { ShieldsView } from "./views/ShieldsView";
import { ToolkitView } from "./views/ToolkitView";

const NAV_ITEMS: { id: NavTab; label: string; icon: React.ReactNode }[] = [
  { id: "dashboard", label: "Цитадель", icon: <LayoutDashboard className="w-4 h-4" /> },
  { id: "scanner", label: "Сканер и ИИ", icon: <ScanSearch className="w-4 h-4" /> },
  { id: "realtime", label: "Щиты и USB", icon: <ShieldAlert className="w-4 h-4" /> },
  { id: "guard", label: "Процессы и Сеть", icon: <Activity className="w-4 h-4" /> },
  { id: "quarantine", label: "Карантин", icon: <Lock className="w-4 h-4" /> },
  { id: "toolkit", label: "Инструменты", icon: <Wrench className="w-4 h-4" /> },
  { id: "settings", label: "Настройки", icon: <Settings className="w-4 h-4" /> },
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
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [lastSummary, setLastSummary] = useState<ScanSummary | null>(null);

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
    let unlistenProgress: (() => void) | undefined;
    let unlistenThreat: (() => void) | undefined;
    let unlistenRansom: (() => void) | undefined;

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

    return () => {
      unlistenProgress?.();
      unlistenThreat?.();
      unlistenRansom?.();
    };
  }, []);

  const handleStartScan = async (
    mode: "quick" | "full" | "custom" | "single_file",
    paths: string[],
    autoQuarantine: boolean
  ) => {
    setTab("scanner");
    setScanning(true);
    setScanProgress(null);
    try {
      const sum = await api.startScan(mode, paths, autoQuarantine);
      setLastSummary(sum);
      showToast(
        `Проверка завершена: ${sum.scanned_files} файлов, найдено угроз: ${sum.threats.length}`
      );
      refreshOverview();
    } catch (e) {
      showToast(String(e));
    } finally {
      setScanning(false);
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
      showToast(`Файл ${f.file_name} зашифрован и помещен в карантин.`);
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
    try {
      await api.setRansomwareShield(enabled);
      refreshOverview();
    } catch (e) {
      showToast(String(e));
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

  if (!overview) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="text-center space-y-2">
          <Shield className="w-10 h-10 mx-auto animate-pulse" style={{ color: "var(--primary)" }} />
          <div className="font-display text-lg">Пробуждение Unfit Venuzdonoa...</div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex flex-col md:flex-row">
      {/* Sidebar */}
      <aside
        className="w-full md:w-64 shrink-0 border-b md:border-b-0 md:border-r p-4 flex flex-col justify-between gap-4"
        style={{ background: "var(--surface)", borderColor: "var(--border)" }}
      >
        <div className="space-y-4">
          <div className="flex items-center gap-2.5 px-2">
            <div
              className="w-9 h-9 rounded-lg flex items-center justify-center"
              style={{ background: "var(--primary)", color: "#fff" }}
            >
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="font-display font-bold text-sm tracking-wide">
                UNFIT VENUZDONOA
              </div>
              <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                by Mist-582 · v{overview.version}
              </div>
            </div>
          </div>

          <nav className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-1 gap-1.5">
            {NAV_ITEMS.map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setTab(item.id)}
                  className="flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-semibold transition-colors text-left"
                  style={{
                    background: active ? "var(--primary)" : "transparent",
                    color: active ? "#ffffff" : "var(--text)",
                  }}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="card-sub p-3 text-[11px] space-y-1">
          <div className="flex justify-between">
            <span style={{ color: "var(--muted)" }}>Тема</span>
            <span className="font-mono">{theme}</span>
          </div>
          <div className="flex justify-between">
            <span style={{ color: "var(--muted)" }}>RAM Ядра</span>
            <span className="font-mono">{overview.health.app_ram_mb.toFixed(1)} MB</span>
          </div>
          <div className="flex justify-between">
            <span style={{ color: "var(--muted)" }}>Статус</span>
            <span style={{ color: "var(--success)" }}>Активен</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-5 sm:p-6 overflow-y-auto">
        {toast && (
          <div
            className="mb-4 px-4 py-3 rounded-lg text-xs font-semibold flex items-center justify-between"
            style={{
              background: "var(--surface-2)",
              border: "1px solid var(--primary)",
            }}
          >
            <span>{toast}</span>
            <button onClick={() => setToast(null)} className="ml-4 underline">
              OK
            </button>
          </div>
        )}

        {tab === "dashboard" && (
          <DashboardView
            overview={overview}
            onQuickScan={() => handleStartScan("quick", [], false)}
            onFullScan={() => handleStartScan("full", [], false)}
            onToggleRealtime={(next) => handleToggleRealtime(next, overview.auto_quarantine)}
            onToggleRansomware={handleToggleRansomware}
            onToggleWebShield={handleToggleWeb}
            onToggleEco={(next) => handleSaveEco({ ...overview.eco, eco_mode: next })}
            onNavigate={setTab}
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
          />
        )}
        {tab === "realtime" && (
          <ShieldsView
            realtimeActive={overview.realtime_active}
            autoQuarantine={overview.auto_quarantine}
            onToggleRealtime={handleToggleRealtime}
            onToggleRansomware={handleToggleRansomware}
            onScanUsb={(root) => handleStartScan("custom", [root], false)}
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
      </main>
    </div>
  );
}
