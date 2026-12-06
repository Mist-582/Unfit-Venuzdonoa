import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Cloud,
  Cpu,
  Flame,
  ListChecks,
  Loader2,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
} from "lucide-react";
import { api } from "../api";
import type {
  AutoRepairConfig,
  AutorunEntry,
  CloudLookupResult,
  WindowsRepairStatus,
} from "../types";

interface Props {
  onStatusMessage: (msg: string) => void;
}

export const ToolkitView: React.FC<Props> = ({ onStatusMessage }) => {
  const [autoruns, setAutoruns] = useState<AutorunEntry[]>([]);
  const [shredPath, setShredPath] = useState("");
  const [shredPasses, setShredPasses] = useState(3);
  const [cleanerPreview, setCleanerPreview] = useState<string>("");
  const [cloudHash, setCloudHash] = useState(
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
  );
  const [cloudProvider, setCloudProvider] = useState<
    "kaspersky" | "virustotal" | "malwarebazaar"
  >("kaspersky");
  const [cloudResult, setCloudResult] = useState<CloudLookupResult | null>(null);
  const [benchResult, setBenchResult] = useState<string>("");
  const [repairStatus, setRepairStatus] = useState<WindowsRepairStatus | null>(null);
  const [repairBusy, setRepairBusy] = useState<"check" | "quick" | "deep" | null>(null);

  const loadAutoruns = async () => {
    try {
      setAutoruns(await api.getAutoruns());
    } catch {
      // ignore
    }
  };

  const loadRepairStatus = async () => {
    try {
      setRepairStatus(await api.getWindowsRepairStatus());
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadAutoruns();
    loadRepairStatus();
  }, []);

  const handleSaveRepairCfg = async (cfg: AutoRepairConfig) => {
    try {
      await api.setAutoRepairConfig(cfg);
      await loadRepairStatus();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleCheckWindows = async () => {
    setRepairBusy("check");
    try {
      const rep = await api.runWindowsHealthCheck();
      await loadRepairStatus();
      onStatusMessage(
        rep.issues_found === 0
          ? "Диагностика Windows: повреждений реестра, Shell, IFEO и hosts не обнаружено."
          : `Обнаружено повреждений Windows: ${rep.issues_found}. Нажмите «Быстрое лечение» для исправления без потерь.`
      );
    } catch (e) {
      onStatusMessage(String(e));
    } finally {
      setRepairBusy(null);
    }
  };

  const handleRepairWindows = async (deep: boolean) => {
    setRepairBusy(deep ? "deep" : "quick");
    try {
      const rep = await api.runWindowsAutoRepair(deep);
      await loadRepairStatus();
      onStatusMessage(
        `Восстановление завершено (исправлено проблем: ${rep.issues_repaired}, личные файлы сохранены).`
      );
    } catch (e) {
      onStatusMessage(String(e));
    } finally {
      setRepairBusy(null);
    }
  };

  const handleDisableAutorun = async (name: string) => {
    try {
      await api.disableAutorun(name);
      onStatusMessage(`Запись автозагрузки '${name}' отключена (резервная копия сохранена).`);
      loadAutoruns();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleShred = async () => {
    if (!shredPath.trim()) return;
    try {
      const rep = await api.shredFile(shredPath.trim(), shredPasses);
      onStatusMessage(
        `Файл уничтожен (${rep.passes} проходов DoD 5220.22-M, ${rep.bytes_shredded} байт).`
      );
      setShredPath("");
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleCleaner = async (dryRun: boolean) => {
    try {
      const rep = await api.runPrivacyCleaner(dryRun);
      setCleanerPreview(
        dryRun
          ? `Найдено временных файлов: ${rep.scanned_files} (~${rep.reclaimed_mb.toFixed(2)} MB)`
          : `Очищено файлов: ${rep.deleted_files}, освобождено ${rep.reclaimed_mb.toFixed(2)} MB`
      );
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleCloudLookup = async () => {
    try {
      const res = await api.cloudHashLookup(cloudProvider, cloudHash);
      setCloudResult(res);
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleBenchmark = async () => {
    try {
      const res = await api.runAsmBenchmark();
      setBenchResult(
        `${res.cpu_brand} | ASM=${res.asm_active} AVX2=${res.avx2} | Entropy: ${res.entropy_mb_s.toFixed(
          0
        )} MB/s | AVX2 XOR: ${res.xor_simd_mb_s.toFixed(0)} MB/s`
      );
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  return (
    <div className="space-y-5">
      {/* Lossless Automatic Windows Self-Healing */}
      <div className="card-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-lg font-bold flex items-center gap-2">
              <Wrench className="w-5 h-5" style={{ color: "var(--primary)" }} />
              Автовосстановление Windows (100% без потери файлов)
            </h2>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Автоматически лечит поломки от вирусов: разблокирует Диспетчер задач, Regedit, CMD, чинит Winlogon Shell/Userinit, IFEO, .exe, файл hosts и системные файлы (DISM + SFC).
            </p>
          </div>
          {repairStatus && (
            <button
              onClick={() =>
                handleSaveRepairCfg({
                  ...repairStatus.config,
                  enabled: !repairStatus.config.enabled,
                })
              }
              className="btn-cta px-3.5 py-2 rounded-lg text-xs font-bold"
              style={{
                background: repairStatus.config.enabled ? "var(--success)" : "var(--surface-2)",
                color: repairStatus.config.enabled ? "#000" : "var(--text)",
              }}
            >
              {repairStatus.config.enabled ? "Автолечение Windows: ВКЛ" : "Автолечение Windows: ВЫКЛ"}
            </button>
          )}
        </div>

        <div
          className="card-sub px-3.5 py-2.5 text-xs flex items-center gap-2 font-semibold"
          style={{ borderColor: "var(--success)", color: "var(--success)" }}
        >
          <ShieldCheck className="w-4 h-4 shrink-0" />
          Гарантия сохранности данных: личные файлы, документы, фото и установленные программы не затрагиваются.
        </div>

        {repairStatus && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <label className="card-sub p-3 flex items-center gap-2">
              <input
                type="checkbox"
                checked={repairStatus.config.auto_fix_registry_and_shell}
                onChange={(e) =>
                  handleSaveRepairCfg({
                    ...repairStatus.config,
                    auto_fix_registry_and_shell: e.target.checked,
                  })
                }
              />
              Реестр, Диспетчер задач, Shell и IFEO
            </label>
            <label className="card-sub p-3 flex items-center gap-2">
              <input
                type="checkbox"
                checked={repairStatus.config.auto_fix_system_files}
                onChange={(e) =>
                  handleSaveRepairCfg({
                    ...repairStatus.config,
                    auto_fix_system_files: e.target.checked,
                  })
                }
              />
              Проверка системных файлов (DISM + SFC)
            </label>
            <label className="card-sub p-3 flex items-center gap-2">
              <input
                type="checkbox"
                checked={repairStatus.config.auto_restart_explorer}
                onChange={(e) =>
                  handleSaveRepairCfg({
                    ...repairStatus.config,
                    auto_restart_explorer: e.target.checked,
                  })
                }
              />
              Автоперезапуск explorer.exe при падении
            </label>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <button
            disabled={repairBusy !== null}
            onClick={handleCheckWindows}
            className="btn-cta card-sub px-3.5 py-2 text-xs font-semibold flex items-center gap-1.5"
          >
            {repairBusy === "check" && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            Проверить систему
          </button>
          <button
            disabled={repairBusy !== null}
            onClick={() => handleRepairWindows(false)}
            className="btn-cta px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5"
            style={{ background: "var(--primary)", color: "#fff" }}
          >
            {repairBusy === "quick" && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            Быстрое лечение (Реестр/Shell/Hosts)
          </button>
          <button
            disabled={repairBusy !== null}
            onClick={() => handleRepairWindows(true)}
            className="btn-cta px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5"
            style={{ background: "var(--secondary)", color: "#fff" }}
          >
            {repairBusy === "deep" && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            Глубокое лечение Windows (DISM + SFC)
          </button>
        </div>

        {repairStatus?.last_report && (
          <div className="card-sub p-4 space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold flex items-center gap-1.5">
                <CheckCircle2
                  className="w-4 h-4"
                  style={{ color: repairStatus.last_report.healthy ? "var(--success)" : "var(--warning)" }}
                />
                {repairStatus.last_report.issues_found === 0
                  ? "Система Windows полностью исправна"
                  : `Найдено сбоев: ${repairStatus.last_report.issues_found} · Исправлено: ${repairStatus.last_report.issues_repaired}`}
              </span>
              <span style={{ color: "var(--muted)" }}>
                Всего автоисправлений за сессию: {repairStatus.total_repairs_performed}
              </span>
            </div>
            {(repairStatus.last_report.dism_status || repairStatus.last_report.sfc_status) && (
              <div className="font-mono text-[11px]" style={{ color: "var(--muted)" }}>
                {repairStatus.last_report.dism_status}
                {repairStatus.last_report.sfc_status ? ` · ${repairStatus.last_report.sfc_status}` : ""}
              </div>
            )}
            {repairStatus.last_report.items.length > 0 && (
              <div className="space-y-1.5 max-h-48 overflow-y-auto pt-1">
                {repairStatus.last_report.items.map((item) => (
                  <div
                    key={item.id}
                    className="card-panel px-3 py-2 flex flex-wrap items-center justify-between gap-2"
                  >
                    <div>
                      <div className="font-semibold">
                        [{item.category}] {item.title}
                      </div>
                      <div style={{ color: "var(--muted)" }}>{item.fix_action}</div>
                    </div>
                    <span
                      className="px-2 py-0.5 rounded font-bold uppercase"
                      style={{
                        background: item.fixed ? "var(--success)" : "var(--warning)",
                        color: "#000",
                      }}
                    >
                      {item.fixed ? "ИСПРАВЛЕНО" : "ТРЕБУЕТ ПРОВЕРКИ"}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* ASM/SIMD Benchmark + Cloud Reputation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card-panel p-5 space-y-3">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Cpu className="w-4 h-4" style={{ color: "var(--primary)" }} />
            Бенчмарк ядра ASM + AVX2 SIMD
          </h3>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Измерьте реальную скорость ассемблерного подсчета энтропии и векторного XOR-поиска на вашем ПК.
          </p>
          <button
            onClick={handleBenchmark}
            className="px-4 py-2 rounded-lg text-xs font-semibold"
            style={{ background: "var(--primary)", color: "#fff" }}
          >
            Запустить тест (16 MiB)
          </button>
          {benchResult && <div className="text-xs font-mono card-sub p-3">{benchResult}</div>}
        </div>

        <div className="card-panel p-5 space-y-3">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Cloud className="w-4 h-4" style={{ color: "var(--secondary)" }} />
            Облачная проверка SHA-256 (Kaspersky OpenTIP / VT / MB)
          </h3>
          <div className="flex gap-2">
            <select
              value={cloudProvider}
              onChange={(e) =>
                setCloudProvider(
                  e.target.value as "kaspersky" | "virustotal" | "malwarebazaar"
                )
              }
              className="px-2.5 py-2 rounded-lg text-xs card-sub"
            >
              <option value="kaspersky">Kaspersky OpenTIP</option>
              <option value="virustotal">VirusTotal v3</option>
              <option value="malwarebazaar">abuse.ch MalwareBazaar</option>
            </select>
            <input
              type="text"
              value={cloudHash}
              onChange={(e) => setCloudHash(e.target.value)}
              placeholder="SHA-256 хеш..."
              className="flex-1 px-3 py-2 rounded-lg text-xs font-mono card-sub focus:outline-none"
            />
            <button
              onClick={handleCloudLookup}
              className="px-3 py-2 rounded-lg text-xs font-semibold"
              style={{ background: "var(--secondary)", color: "#fff" }}
            >
              Запрос
            </button>
          </div>
          {cloudResult && (
            <div className="card-sub p-3 text-xs space-y-1">
              <div className="font-bold">
                {cloudResult.provider}: {cloudResult.verdict}
              </div>
              {cloudResult.detection_name && (
                <div className="font-mono">Сигнатура: {cloudResult.detection_name}</div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* File Shredder + Privacy Cleaner */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card-panel p-5 space-y-3">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Flame className="w-4 h-4" style={{ color: "var(--danger)" }} />
            Шреддер файлов (DoD 5220.22-M)
          </h3>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Безвозвратное затирание секретных файлов нулями, единицами и случайными байтами.
          </p>
          <div className="flex gap-2">
            <input
              type="text"
              value={shredPath}
              onChange={(e) => setShredPath(e.target.value)}
              placeholder="Полный путь к файлу для уничтожения..."
              className="flex-1 px-3 py-2 rounded-lg text-xs font-mono card-sub focus:outline-none"
            />
            <select
              value={shredPasses}
              onChange={(e) => setShredPasses(Number(e.target.value))}
              className="px-2.5 py-2 rounded-lg text-xs card-sub"
            >
              <option value={3}>3 прохода</option>
              <option value={7}>7 проходов</option>
            </select>
            <button
              onClick={handleShred}
              className="px-3.5 py-2 rounded-lg text-xs font-semibold flex items-center gap-1"
              style={{ background: "var(--danger)", color: "#fff" }}
            >
              <Trash2 className="w-3.5 h-3.5" />
              Уничтожить
            </button>
          </div>
        </div>

        <div className="card-panel p-5 space-y-3">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Sparkles className="w-4 h-4" style={{ color: "var(--success)" }} />
            Очистка мусора и приватности
          </h3>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Безопасная очистка %TEMP%, дампов сбоев и отчетов Windows Error Reporting.
          </p>
          <div className="flex gap-2">
            <button
              onClick={() => handleCleaner(true)}
              className="card-sub px-3.5 py-2 text-xs font-semibold"
            >
              Анализ места
            </button>
            <button
              onClick={() => handleCleaner(false)}
              className="px-3.5 py-2 rounded-lg text-xs font-semibold"
              style={{ background: "var(--primary)", color: "#fff" }}
            >
              Очистить сейчас
            </button>
          </div>
          {cleanerPreview && <div className="text-xs font-mono">{cleanerPreview}</div>}
        </div>
      </div>

      {/* Startup / Autoruns */}
      <div className="card-panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <ListChecks className="w-4 h-4" style={{ color: "var(--primary)" }} />
            Менеджер автозагрузки (Registry Run)
          </h3>
          <button onClick={loadAutoruns} className="card-sub px-3 py-1.5 text-xs">
            Обновить
          </button>
        </div>
        <div className="space-y-1.5 max-h-64 overflow-y-auto text-xs">
          {autoruns.map((a) => (
            <div
              key={a.id}
              className="card-sub px-3 py-2 flex flex-wrap items-center justify-between gap-2"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono px-1.5 py-0.5 rounded" style={{ background: "var(--surface)" }}>
                    {a.hive}
                  </span>
                  <span className="font-semibold">{a.name}</span>
                  {a.suspicious && (
                    <span
                      className="px-2 py-0.5 rounded font-bold"
                      style={{ background: "var(--warning)", color: "#000" }}
                    >
                      {a.reason}
                    </span>
                  )}
                </div>
                <div className="font-mono truncate mt-0.5" style={{ color: "var(--muted)" }}>
                  {a.command}
                </div>
              </div>
              {a.hive === "HKCU" && (
                <button
                  onClick={() => handleDisableAutorun(a.name)}
                  className="card-panel px-2.5 py-1 text-xs font-semibold"
                  style={{ color: "var(--danger)" }}
                >
                  Отключить
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
