import React, { useState } from "react";
import {
  AlertTriangle,
  FileSearch,
  FlaskConical,
  FolderSearch,
  HardDrive,
  Lock,
  Play,
  Square,
  Zap,
} from "lucide-react";
import type { ScanProgress, ScanSummary, ThreatFinding } from "../types";

interface Props {
  scanning: boolean;
  progress: ScanProgress | null;
  lastSummary: ScanSummary | null;
  onStartScan: (
    mode: "quick" | "full" | "custom" | "single_file",
    paths: string[],
    autoQuarantine: boolean
  ) => void;
  onCancelScan: () => void;
  onRunEicar: () => void;
  onQuarantineFile: (finding: ThreatFinding) => void;
}

export const ScannerView: React.FC<Props> = ({
  scanning,
  progress,
  lastSummary,
  onStartScan,
  onCancelScan,
  onRunEicar,
  onQuarantineFile,
}) => {
  const [customPath, setCustomPath] = useState("C:\\Users");
  const [autoQuarantine, setAutoQuarantine] = useState(false);

  const pct =
    progress && progress.total_files > 0
      ? Math.min(100, Math.round((progress.scanned_files / progress.total_files) * 100))
      : 0;

  return (
    <div className="space-y-5">
      <div className="card-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-xl font-bold">
              Многодвижковый сканер (Hash + YARA-Boreal + ASM/SIMD + ИИ)
            </h2>
            <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
              Zero-copy mmap чтение, AVX2 дифференциальный XOR-поиск и 28-признаковая нейроэвристика.
            </p>
          </div>
          <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
            <input
              type="checkbox"
              checked={autoQuarantine}
              onChange={(e) => setAutoQuarantine(e.target.checked)}
              className="accent-rose-600"
            />
            Автоматически отправлять угрозы в AES-256 карантин
          </label>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <button
            disabled={scanning}
            onClick={() => onStartScan("quick", [], autoQuarantine)}
            className="card-sub p-4 text-left hover:border-rose-500/60 transition-colors"
          >
            <Zap className="w-5 h-5 mb-2" style={{ color: "var(--primary)" }} />
            <div className="font-semibold text-sm">Быстрая проверка</div>
            <div className="text-xs mt-1" style={{ color: "var(--muted)" }}>
              Downloads, Desktop, Documents, Temp, AppData
            </div>
          </button>

          <button
            disabled={scanning}
            onClick={() => onStartScan("full", [], autoQuarantine)}
            className="card-sub p-4 text-left hover:border-rose-500/60 transition-colors"
          >
            <HardDrive className="w-5 h-5 mb-2" style={{ color: "var(--secondary)" }} />
            <div className="font-semibold text-sm">Полная проверка дисков</div>
            <div className="text-xs mt-1" style={{ color: "var(--muted)" }}>
              Все логические тома с умным пропуском системного кеша
            </div>
          </button>

          <button
            disabled={scanning}
            onClick={onRunEicar}
            className="card-sub p-4 text-left hover:border-rose-500/60 transition-colors"
          >
            <FlaskConical className="w-5 h-5 mb-2" style={{ color: "var(--warning)" }} />
            <div className="font-semibold text-sm">EICAR Self-Test</div>
            <div className="text-xs mt-1" style={{ color: "var(--muted)" }}>
              Безопасная проверка срабатывания Hash + YARA движка
            </div>
          </button>
        </div>

        {/* Custom path scan */}
        <div className="flex flex-col sm:flex-row gap-2 pt-2">
          <div className="relative flex-1">
            <FolderSearch
              className="w-4 h-4 absolute left-3 top-3"
              style={{ color: "var(--muted)" }}
            />
            <input
              type="text"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              placeholder="Путь к папке или файлу (например C:\Downloads\suspicious.exe)"
              className="w-full pl-9 pr-3 py-2 rounded-lg text-sm font-mono card-sub focus:outline-none"
            />
          </div>
          {!scanning ? (
            <button
              onClick={() =>
                onStartScan(
                  customPath.includes(".") && !customPath.endsWith("\\")
                    ? "custom"
                    : "custom",
                  [customPath],
                  autoQuarantine
                )
              }
              className="px-4 py-2 rounded-lg font-semibold text-sm flex items-center justify-center gap-2"
              style={{ background: "var(--primary)", color: "#fff" }}
            >
              <Play className="w-4 h-4" />
              Сканировать путь
            </button>
          ) : (
            <button
              onClick={onCancelScan}
              className="px-4 py-2 rounded-lg font-semibold text-sm flex items-center justify-center gap-2"
              style={{ background: "var(--danger)", color: "#fff" }}
            >
              <Square className="w-4 h-4" />
              Остановить
            </button>
          )}
        </div>
      </div>

      {/* Live Progress */}
      {(scanning || progress) && (
        <div className="card-panel p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold">
              {scanning ? "Идет сканирование..." : progress?.cancelled ? "Отменено" : "Завершено"}
            </span>
            <span className="font-mono" style={{ color: "var(--muted)" }}>
              {progress?.scanned_files ?? 0} / {progress?.total_files ?? 0} файлов ·{" "}
              {(progress?.speed_mb_s ?? 0).toFixed(1)} MB/s · Угроз: {progress?.threats_found ?? 0}
            </span>
          </div>
          <div className="w-full h-2.5 rounded-full overflow-hidden" style={{ background: "var(--surface-2)" }}>
            <div
              className="h-full transition-all duration-150"
              style={{ width: `${pct}%`, background: "var(--primary)" }}
            />
          </div>
          <div className="text-xs font-mono truncate" style={{ color: "var(--muted)" }}>
            {progress?.current_file || "..."}
          </div>
        </div>
      )}

      {/* Results */}
      {lastSummary && (
        <div className="card-panel p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold text-base flex items-center gap-2">
              <FileSearch className="w-4 h-4" style={{ color: "var(--primary)" }} />
              Результаты сканирования
            </h3>
            <span className="text-xs font-mono" style={{ color: "var(--muted)" }}>
              {lastSummary.scanned_files} файлов · {(lastSummary.bytes_scanned / (1024 * 1024)).toFixed(2)} MB ·{" "}
              {lastSummary.duration_ms} мс ({lastSummary.throughput_mb_s.toFixed(1)} MB/s)
            </span>
          </div>

          {lastSummary.threats.length === 0 ? (
            <div className="card-sub p-4 text-sm" style={{ color: "var(--success)" }}>
              Угроз не обнаружено — проверенные файлы чисты.
            </div>
          ) : (
            <div className="space-y-3">
              {lastSummary.threats.map((t, idx) => (
                <div key={`${t.sha256}-${idx}`} className="card-sub p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4" style={{ color: "var(--danger)" }} />
                      <span className="font-bold text-sm" style={{ color: "var(--danger)" }}>
                        {t.threat_name}
                      </span>
                      <span className="text-xs px-2 py-0.5 rounded font-mono" style={{ background: "var(--surface)" }}>
                        {t.detection_engine} · AI {t.ai_score.toFixed(1)}% · Ent {t.entropy.toFixed(2)}
                      </span>
                    </div>
                    {!t.auto_quarantined ? (
                      <button
                        onClick={() => onQuarantineFile(t)}
                        className="px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5"
                        style={{ background: "var(--primary)", color: "#fff" }}
                      >
                        <Lock className="w-3.5 h-3.5" />
                        В карантин
                      </button>
                    ) : (
                      <span className="text-xs font-semibold" style={{ color: "var(--success)" }}>
                        Изолирован в .uvq
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono break-all" style={{ color: "var(--muted)" }}>
                    {t.file_path}
                  </div>
                  <div className="text-xs space-y-0.5">
                    {t.reasons.map((r, i) => (
                      <div key={i} style={{ color: "var(--text)" }}>
                        • {r}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
