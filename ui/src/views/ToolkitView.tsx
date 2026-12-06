import React, { useEffect, useState } from "react";
import { Cloud, Cpu, Flame, ListChecks, Sparkles, Trash2 } from "lucide-react";
import { api } from "../api";
import type { AutorunEntry, CloudLookupResult } from "../types";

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

  const loadAutoruns = async () => {
    try {
      setAutoruns(await api.getAutoruns());
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadAutoruns();
  }, []);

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
