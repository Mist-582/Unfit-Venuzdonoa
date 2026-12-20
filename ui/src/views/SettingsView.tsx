import React, { useEffect, useState } from "react";
import { Check, Cloud, Download, Palette, Plus, RefreshCw, Server, ShieldCheck, Trash2 } from "lucide-react";
import { api } from "../api";
import type {
  AppOverview,
  AutoUpdateConfig,
  EcoConfig,
  ExclusionItem,
  FeedDescriptor,
  FeedUpdateReport,
  ThemeId,
  UpdateCheckResult,
} from "../types";

interface Props {
  theme: ThemeId;
  onChangeTheme: (t: ThemeId) => void;
  overview: AppOverview;
  onSaveEco: (eco: EcoConfig) => Promise<void>;
  onRefreshOverview: () => void;
  onStatusMessage: (msg: string) => void;
}

const THEMES: { id: ThemeId; name: string; desc: string; colors: [string, string, string] }[] = [
  {
    id: "venuzdonoa",
    name: "Venuzdonoa (Сокрушитель Законов)",
    desc: "Меч, сокрушающий законы: обсидиановая бездна, багровое пламя и фиолетовая магия Дельзогейда",
    colors: ["#07050a", "#e11d48", "#8b5cf6"],
  },
  {
    id: "delzogade",
    name: "Delzogade Royal (Королевский Замок)",
    desc: "Полуночный синий, императорское золото и серебро",
    colors: ["#070b14", "#f59e0b", "#38bdf8"],
  },
  {
    id: "cyber-sentinel",
    name: "Cyber Sentinel (Матрица)",
    desc: "Терминальный черный и неоновый изумруд киберзащиты",
    colors: ["#030604", "#00ff41", "#06b6d4"],
  },
  {
    id: "arctic-minimal",
    name: "Arctic Light (Светлая)",
    desc: "Чистая светлая тема с высоким контрастом для дневной работы",
    colors: ["#f4f7fb", "#4338ca", "#0284c7"],
  },
];

export const SettingsView: React.FC<Props> = ({
  theme,
  onChangeTheme,
  overview,
  onSaveEco,
  onRefreshOverview,
  onStatusMessage,
}) => {
  const [eco, setEco] = useState<EcoConfig>(overview.eco);
  const [feeds, setFeeds] = useState<FeedDescriptor[]>([]);
  const [syncing, setSyncing] = useState(false);
  const [syncReport, setSyncReport] = useState<FeedUpdateReport | null>(null);
  const [customServer, setCustomServer] = useState("");
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [kasperskyKey, setKasperskyKey] = useState("");
  const [vtKey, setVtKey] = useState("");
  const [mbKey, setMbKey] = useState("");
  const [keyStatus, setKeyStatus] = useState<{
    kaspersky_opentip?: string;
    virustotal?: string;
    malwarebazaar?: string;
  }>({});
  const [exclusions, setExclusions] = useState<ExclusionItem[]>([]);
  const [newExclusion, setNewExclusion] = useState("");
  const [justAddedExclusion, setJustAddedExclusion] = useState(false);
  const [autoCfg, setAutoCfg] = useState<AutoUpdateConfig>({
    auto_db_update: true,
    db_interval_hours: 6,
    auto_app_check: true,
    custom_server_url: null,
  });

  useEffect(() => {
    setEco(overview.eco);
  }, [overview.eco]);

  useEffect(() => {
    api.getFeedsCatalog().then(setFeeds).catch(() => {});
    api.listExclusions().then(setExclusions).catch(() => {});
    api.getCloudKeysStatus().then(setKeyStatus).catch(() => {});
    api
      .getAutoUpdateConfig()
      .then((cfg) => {
        setAutoCfg(cfg);
        if (cfg.custom_server_url) setCustomServer(cfg.custom_server_url);
      })
      .catch(() => {});
  }, []);

  const handleSaveAutoCfg = async (next: AutoUpdateConfig) => {
    setAutoCfg(next);
    try {
      await api.setAutoUpdateConfig(next);
      onStatusMessage("Настройки автообновления сохранены.");
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleAddExclusion = async () => {
    if (!newExclusion.trim()) return;
    try {
      const updated = await api.addExclusion(newExclusion.trim());
      setExclusions(updated);
      setNewExclusion("");
      setJustAddedExclusion(true);
      setTimeout(() => setJustAddedExclusion(false), 2200);
      onStatusMessage("Исключение добавлено в белый список.");
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleRemoveExclusion = async (val: string) => {
    try {
      const updated = await api.removeExclusion(val);
      setExclusions(updated);
      onStatusMessage("Пользовательское исключение удалено.");
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleSyncDb = async () => {
    setSyncing(true);
    try {
      const rep = await api.updateThreatDb();
      setSyncReport(rep);
      onStatusMessage(
        `База обновлена: ${rep.total_hashes} хешей, ${rep.total_domains} доменов, ${rep.total_ips} C2 IP.`
      );
      onRefreshOverview();
    } catch (e) {
      onStatusMessage(String(e));
    } finally {
      setSyncing(false);
    }
  };

  const handleCheckAppUpdate = async () => {
    try {
      const res = await api.checkUpdates(customServer.trim() || undefined);
      setUpdateInfo(res);
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleSaveCloudKeys = async () => {
    try {
      await api.setCloudKeys({
        kaspersky_opentip: kasperskyKey.trim() || undefined,
        virustotal: vtKey.trim() || undefined,
        malwarebazaar: mbKey.trim() || undefined,
      });
      setKeyStatus(await api.getCloudKeysStatus());
      onStatusMessage("API-ключи облачной разведки сохранены в сессии.");
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  return (
    <div className="space-y-5">
      {/* Theme Selector */}
      <div className="card-panel p-5 space-y-3">
        <h2 className="font-display text-lg font-bold flex items-center gap-2">
          <Palette className="w-5 h-5" style={{ color: "var(--primary)" }} />
          Оформление интерфейса (4 темы)
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {THEMES.map((t) => (
            <button
              key={t.id}
              onClick={() => onChangeTheme(t.id)}
              className="card-sub p-4 text-left flex items-center justify-between gap-3 transition-all"
              style={{
                borderColor: theme === t.id ? "var(--primary)" : "var(--border)",
                boxShadow: theme === t.id ? "0 0 0 1px var(--primary)" : "none",
              }}
            >
              <div>
                <div className="font-semibold text-sm">{t.name}</div>
                <div className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
                  {t.desc}
                </div>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                {t.colors.map((c) => (
                  <span
                    key={c}
                    className="w-4 h-4 rounded-full border"
                    style={{ background: c, borderColor: "var(--border)" }}
                  />
                ))}
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Eco-Core Weak PC Settings */}
      <div className="card-panel p-5 space-y-3">
        <h3 className="font-semibold text-base">Eco-Core: Оптимизация под слабые ПК</h3>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <label className="card-sub p-3 flex items-center gap-2">
            <input
              type="checkbox"
              checked={eco.eco_mode}
              onChange={(e) => setEco({ ...eco, eco_mode: e.target.checked })}
            />
            <span>Режим Eco-Core (щадящий CPU)</span>
          </label>
          <label className="card-sub p-3 flex items-center gap-2">
            <span>Макс. потоков:</span>
            <input
              type="number"
              min={1}
              max={32}
              value={eco.max_threads}
              onChange={(e) => setEco({ ...eco, max_threads: Number(e.target.value) || 1 })}
              className="w-16 px-2 py-1 rounded card-panel font-mono"
            />
          </label>
          <label className="card-sub p-3 flex items-center gap-2">
            <span>Пропуск файлов &gt; (MB):</span>
            <input
              type="number"
              min={8}
              max={512}
              value={eco.skip_files_over_mb}
              onChange={(e) =>
                setEco({ ...eco, skip_files_over_mb: Number(e.target.value) || 64 })
              }
              className="w-20 px-2 py-1 rounded card-panel font-mono"
            />
          </label>
        </div>
        <button
          onClick={() => onSaveEco(eco)}
          className="px-4 py-2 rounded-lg text-xs font-semibold"
          style={{ background: "var(--primary)", color: "#fff" }}
        >
          Сохранить параметры Eco-Core
        </button>
      </div>

      {/* Exclusions / Whitelist */}
      <div className="card-panel p-5 space-y-3">
        <div>
          <h3 className="font-semibold text-base flex items-center gap-2">
            <ShieldCheck className="w-4 h-4" style={{ color: "var(--success)" }} />
            Белый список и исключения (Unfit-Zapret защищен)
          </h3>
          <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
            Программы и папки из этого списка полностью пропускаются сканером, Real-Time щитом и Process Guard.
          </p>
        </div>

        <div className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            value={newExclusion}
            onChange={(e) => setNewExclusion(e.target.value)}
            placeholder="Путь к папке или имя файла (например D:\Tools\app.exe)"
            className="flex-1 px-3 py-2 rounded-lg text-xs font-mono card-sub focus:outline-none"
          />
          <button
            onClick={handleAddExclusion}
            className="btn-cta px-4 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-all"
            style={{
              background: justAddedExclusion ? "var(--success)" : "var(--primary)",
              color: "#fff",
            }}
          >
            {justAddedExclusion ? (
              <>
                <Check className="w-3.5 h-3.5" />
                Добавлено
              </>
            ) : (
              <>
                <Plus className="w-3.5 h-3.5" />
                Добавить
              </>
            )}
          </button>
        </div>

        <div className="space-y-1.5 max-h-48 overflow-y-auto text-xs">
          {exclusions.map((item) => (
            <div
              key={item.value}
              className="card-sub px-3 py-2 flex items-center justify-between gap-2"
            >
              <div className="min-w-0">
                <div className="font-mono font-semibold truncate">{item.value}</div>
                <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                  {item.kind} · {item.note}
                </div>
              </div>
              {item.builtin ? (
                <span
                  className="px-2 py-0.5 rounded font-bold shrink-0"
                  style={{ background: "rgba(16,185,129,0.18)", color: "var(--success)" }}
                >
                  Built-in
                </span>
              ) : (
                <button
                  onClick={() => handleRemoveExclusion(item.value)}
                  className="p-1.5 rounded hover:bg-white/10 shrink-0"
                  style={{ color: "var(--danger)" }}
                  title="Удалить исключение"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Threat DB Sync */}
      <div className="card-panel p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-base flex items-center gap-2">
              <RefreshCw className="w-4 h-4" style={{ color: "var(--primary)" }} />
              База угроз из проверенных открытых источников
            </h3>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Последнее обновление: {overview.db_stats.last_updated || "Встроенная стартовая база"}
            </p>
          </div>
          <button
            disabled={syncing}
            onClick={handleSyncDb}
            className="px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5"
            style={{ background: "var(--primary)", color: "#fff" }}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? "animate-spin" : ""}`} />
            {syncing ? "Синхронизация..." : "Обновить базу угроз"}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
          {feeds.map((f) => (
            <div key={f.id} className="card-sub px-3 py-2 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold truncate">{f.name}</div>
                <div className="text-[11px] truncate" style={{ color: "var(--muted)" }}>
                  {f.source_org}
                </div>
              </div>
              <span className="font-mono uppercase px-1.5 py-0.5 rounded" style={{ background: "var(--surface)" }}>
                {f.kind}
              </span>
            </div>
          ))}
        </div>

        {syncReport && (
          <div className="card-sub p-3 text-xs space-y-1.5">
            <div className="font-semibold" style={{ color: "var(--success)" }}>
              Синхронизация завершена ({syncReport.feed_results.filter((f) => f.ok).length}/
              {syncReport.feed_results.length} источников): {syncReport.total_hashes} хешей ·{" "}
              {syncReport.total_domains} доменов · {syncReport.total_ips} C2 IP ·{" "}
              {syncReport.yara_files_saved} YARA файлов
            </div>
            {syncReport.feed_results.some((f) => !f.ok) && (
              <div className="text-[11px] space-y-0.5" style={{ color: "var(--warning)" }}>
                {syncReport.feed_results
                  .filter((f) => !f.ok)
                  .map((f) => (
                    <div key={f.id}>
                      • {f.name}: {f.error || "ошибка загрузки"}
                    </div>
                  ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Cloud API Keys + Self Updater */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card-panel p-5 space-y-3">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Cloud className="w-4 h-4" style={{ color: "var(--secondary)" }} />
            API ключи облачной разведки (Опционально)
          </h3>
          <div className="space-y-1">
            {keyStatus.kaspersky_opentip && (
              <div className="text-[11px] font-semibold" style={{ color: "var(--success)" }}>
                ✓ Kaspersky OpenTIP: Настроен
              </div>
            )}
            <input
              type="password"
              value={kasperskyKey}
              onChange={(e) => setKasperskyKey(e.target.value)}
              placeholder="Kaspersky OpenTIP x-api-key"
              className="w-full px-3 py-2 rounded-lg text-xs font-mono card-sub focus:outline-none"
            />
          </div>
          <div className="space-y-1">
            {keyStatus.virustotal && (
              <div className="text-[11px] font-semibold" style={{ color: "var(--success)" }}>
                ✓ VirusTotal v3: Настроен
              </div>
            )}
            <input
              type="password"
              value={vtKey}
              onChange={(e) => setVtKey(e.target.value)}
              placeholder="VirusTotal v3 x-apikey"
              className="w-full px-3 py-2 rounded-lg text-xs font-mono card-sub focus:outline-none"
            />
          </div>
          <div className="space-y-1">
            {keyStatus.malwarebazaar && (
              <div className="text-[11px] font-semibold" style={{ color: "var(--success)" }}>
                ✓ MalwareBazaar: Настроен
              </div>
            )}
            <input
              type="password"
              value={mbKey}
              onChange={(e) => setMbKey(e.target.value)}
              placeholder="abuse.ch MalwareBazaar Auth-Key"
              className="w-full px-3 py-2 rounded-lg text-xs font-mono card-sub focus:outline-none"
            />
          </div>
          <button
            onClick={handleSaveCloudKeys}
            className="px-4 py-2 rounded-lg text-xs font-semibold"
            style={{ background: "var(--secondary)", color: "#fff" }}
          >
            Применить ключи
          </button>
        </div>

        <div className="card-panel p-5 space-y-3">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Server className="w-4 h-4" style={{ color: "var(--primary)" }} />
            Автообновление баз и программы
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            <label className="card-sub p-2.5 flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={autoCfg.auto_db_update}
                onChange={(e) =>
                  handleSaveAutoCfg({ ...autoCfg, auto_db_update: e.target.checked })
                }
              />
              <span>Автообновление баз угроз</span>
            </label>
            <label className="card-sub p-2.5 flex items-center justify-between gap-2">
              <span>Интервал (ч.):</span>
              <select
                value={autoCfg.db_interval_hours}
                onChange={(e) =>
                  handleSaveAutoCfg({
                    ...autoCfg,
                    db_interval_hours: Number(e.target.value) || 6,
                  })
                }
                className="px-2 py-1 rounded card-panel font-mono"
              >
                <option value={3}>3 ч.</option>
                <option value={6}>6 ч.</option>
                <option value={12}>12 ч.</option>
                <option value={24}>24 ч.</option>
              </select>
            </label>
          </div>
          <label className="card-sub p-2.5 flex items-center gap-2 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={autoCfg.auto_app_check}
              onChange={(e) =>
                handleSaveAutoCfg({ ...autoCfg, auto_app_check: e.target.checked })
              }
            />
            <span>Проверять обновления программы при запуске</span>
          </label>
          <input
            type="text"
            value={customServer}
            onChange={(e) => setCustomServer(e.target.value)}
            placeholder="Опционально: URL вашего сервера (пусто = GitHub Releases)"
            className="w-full px-3 py-2 rounded-lg text-xs font-mono card-sub focus:outline-none"
          />
          <div className="flex flex-wrap gap-2">
            <button
              onClick={handleCheckAppUpdate}
              className="btn-cta px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5"
              style={{ background: "var(--primary)", color: "#fff" }}
            >
              <Download className="w-3.5 h-3.5" />
              Проверить обновления
            </button>
            {updateInfo?.update_available && updateInfo.is_direct_exe && (
              <button
                disabled={installingUpdate}
                onClick={() => {
                  setInstallingUpdate(true);
                  api
                    .downloadAndInstallUpdate(updateInfo.download_url, updateInfo.expected_sha256)
                    .then(onStatusMessage)
                    .catch((e) => {
                      onStatusMessage(String(e));
                      setInstallingUpdate(false);
                    });
                }}
                className="btn-cta px-4 py-2 rounded-xl text-xs font-semibold"
                style={{ background: "var(--success)", color: "#000" }}
              >
                {installingUpdate ? "Загрузка и установка..." : "Скачать и установить"}
              </button>
            )}
          </div>
          {updateInfo && (
            <div className="card-sub p-3 text-xs space-y-1">
              <div className="font-semibold">
                Текущая: v{updateInfo.current_version} · Последняя: {updateInfo.latest_version}
              </div>
              <div style={{ color: "var(--muted)" }}>{updateInfo.release_notes}</div>
              <button
                onClick={() =>
                  api
                    .openExternalUrl(updateInfo.download_url)
                    .catch(() => window.open(updateInfo.download_url, "_blank"))
                }
                className="underline text-left"
                style={{ color: "var(--primary)" }}
              >
                {updateInfo.download_url}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* About Author */}
      <div className="card-panel p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <img
            src="/icons/logo-128.png"
            alt="Unfit Venuzdonoa"
            className="w-12 h-12 rounded-xl shadow-md"
          />
          <div>
            <div className="font-display font-bold text-base">
              Unfit Venuzdonoa · Автор: {overview.author_name}
            </div>
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              GitHub:{" "}
              <a
                href={overview.author_github}
                target="_blank"
                rel="noreferrer"
                className="underline"
                style={{ color: "var(--primary)" }}
              >
                {overview.author_github}
              </a>{" "}
              · Репозиторий:{" "}
              <a
                href={overview.repo_url}
                target="_blank"
                rel="noreferrer"
                className="underline"
                style={{ color: "var(--secondary)" }}
              >
                {overview.repo_url}
              </a>
            </div>
          </div>
        </div>
        <span className="text-xs font-mono" style={{ color: "var(--muted)" }}>
          MIT License · Rust + x86_64 ASM + Tauri v2
        </span>
      </div>
    </div>
  );
};
