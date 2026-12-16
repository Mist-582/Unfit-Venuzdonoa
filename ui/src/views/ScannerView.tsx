import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  File,
  FileSearch,
  FlaskConical,
  FolderOpen,
  FolderSearch,
  HardDrive,
  Lock,
  Play,
  RefreshCw,
  ShieldCheck,
  Square,
  Usb,
  Zap,
} from "lucide-react";
import { api } from "../api";
import type { LogicalDriveInfo, ScanProgress, ScanSummary, ThreatFinding } from "../types";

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
  onWhitelistFile: (finding: ThreatFinding) => void;
}

export const ScannerView: React.FC<Props> = ({
  scanning,
  progress,
  lastSummary,
  onStartScan,
  onCancelScan,
  onRunEicar,
  onQuarantineFile,
  onWhitelistFile,
}) => {
  const [customPath, setCustomPath] = useState("C:\\Users");
  const [autoQuarantine, setAutoQuarantine] = useState(true);
  const [drives, setDrives] = useState<LogicalDriveInfo[]>([]);
  const [selectedDrives, setSelectedDrives] = useState<string[]>([]);
  const [pickingPath, setPickingPath] = useState(false);

  const loadDrives = async () => {
    try {
      setDrives(await api.getLogicalDrives());
    } catch {
      // ignore outside Tauri
    }
  };

  useEffect(() => {
    loadDrives();
  }, []);

  const toggleDriveSelection = (root: string) => {
    setSelectedDrives((prev) =>
      prev.includes(root) ? prev.filter((d) => d !== root) : [...prev, root]
    );
  };

  const handlePickFolder = async () => {
    setPickingPath(true);
    try {
      const chosen = await api.pickFolder(customPath);
      if (chosen) setCustomPath(chosen);
    } finally {
      setPickingPath(false);
    }
  };

  const handlePickFile = async () => {
    setPickingPath(true);
    try {
      const chosen = await api.pickFile(customPath);
      if (chosen) setCustomPath(chosen);
    } finally {
      setPickingPath(false);
    }
  };

  const pct =
    progress && progress.total_files > 0
      ? Math.min(
          100,
          progress.percent ?? (progress.scanned_files / progress.total_files) * 100
        )
      : progress?.finished && !progress.cancelled
      ? 100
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
            Автоматически обезвреживать опасные вирусы (Malicious) в AES-256 карантин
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

        {/* Custom path scan with native Windows folder/file pickers */}
        <div className="flex flex-col lg:flex-row gap-2 pt-2">
          <div className="relative flex-1">
            <button
              type="button"
              onClick={handlePickFolder}
              disabled={scanning || pickingPath}
              title="Нажмите, чтобы выбрать папку через Проводник"
              className="absolute left-2.5 top-2.5 p-0.5 rounded hover:opacity-80"
            >
              <FolderSearch className="w-4 h-4" style={{ color: "var(--primary)" }} />
            </button>
            <input
              type="text"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              placeholder="Путь к папке, диску или файлу (например D:\Games или C:\Downloads\app.exe)"
              className="w-full pl-9 pr-3 py-2 rounded-lg text-sm font-mono card-sub focus:outline-none"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={scanning || pickingPath}
              onClick={handlePickFolder}
              className="btn-cta card-sub px-3 py-2 text-xs font-semibold flex items-center gap-1.5"
            >
              <FolderOpen className="w-3.5 h-3.5" style={{ color: "var(--primary)" }} />
              Выбрать папку
            </button>
            <button
              type="button"
              disabled={scanning || pickingPath}
              onClick={handlePickFile}
              className="btn-cta card-sub px-3 py-2 text-xs font-semibold flex items-center gap-1.5"
            >
              <File className="w-3.5 h-3.5" style={{ color: "var(--secondary)" }} />
              Выбрать файл
            </button>
            {!scanning ? (
              <button
                disabled={!customPath.trim()}
                onClick={() => onStartScan("custom", [customPath.trim()], autoQuarantine)}
                className="btn-cta px-4 py-2 rounded-lg font-semibold text-sm flex items-center justify-center gap-2"
                style={{ background: "var(--primary)", color: "#fff" }}
              >
                <Play className="w-4 h-4" />
                Сканировать путь
              </button>
            ) : (
              <button
                onClick={onCancelScan}
                className="btn-cta px-4 py-2 rounded-lg font-semibold text-sm flex items-center justify-center gap-2"
                style={{ background: "var(--danger)", color: "#fff" }}
              >
                <Square className="w-4 h-4" />
                Остановить
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Logical Drives Selector (C:, D:, G:, USB, etc.) */}
      <div className="card-panel p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-base flex items-center gap-2">
              <HardDrive className="w-4 h-4" style={{ color: "var(--secondary)" }} />
              Проверка конкретных дисков (C:, D:, G:, USB и др.)
            </h3>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Выберите один или несколько локальных/внешних дисков для точечной проверки без сканирования остальной системы.
            </p>
          </div>
          <div className="flex items-center gap-2">
            {selectedDrives.length > 0 && !scanning && (
              <button
                onClick={() => onStartScan("custom", selectedDrives, autoQuarantine)}
                className="btn-cta px-3.5 py-1.5 rounded-lg text-xs font-bold flex items-center gap-1.5"
                style={{ background: "var(--primary)", color: "#fff" }}
              >
                <Play className="w-3.5 h-3.5" />
                Проверить выбранные ({selectedDrives.length})
              </button>
            )}
            <button
              onClick={loadDrives}
              className="card-sub px-3 py-1.5 text-xs flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Обновить диски
            </button>
          </div>
        </div>

        {drives.length === 0 ? (
          <div className="text-xs" style={{ color: "var(--muted)" }}>
            Определение подключенных дисков...
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
            {drives.map((d) => {
              const checked = selectedDrives.includes(d.root);
              return (
                <div
                  key={d.root}
                  className="card-sub p-3.5 flex items-center justify-between gap-2"
                  style={{
                    borderColor: checked ? "var(--primary)" : undefined,
                  }}
                >
                  <label className="flex items-center gap-2.5 min-w-0 cursor-pointer flex-1">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleDriveSelection(d.root)}
                      className="accent-rose-600 shrink-0"
                    />
                    {d.is_removable ? (
                      <Usb className="w-4 h-4 shrink-0" style={{ color: "var(--secondary)" }} />
                    ) : (
                      <HardDrive className="w-4 h-4 shrink-0" style={{ color: "var(--primary)" }} />
                    )}
                    <div className="min-w-0">
                      <div className="font-semibold text-sm truncate">
                        {d.root} ({d.label})
                      </div>
                      <div className="text-[11px] truncate" style={{ color: "var(--muted)" }}>
                        {d.drive_type} · Свободно {d.free_gb.toFixed(1)} / {d.total_gb.toFixed(1)} ГБ
                      </div>
                    </div>
                  </label>
                  <button
                    disabled={scanning}
                    onClick={() => onStartScan("custom", [d.root], autoQuarantine)}
                    className="btn-cta px-3 py-1.5 rounded-lg text-xs font-semibold shrink-0"
                    style={{ background: "var(--surface)", color: "var(--text)", border: "1px solid var(--border)" }}
                  >
                    Проверить
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Live Progress */}
      {(scanning || progress) && (
        <div className="card-panel p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-semibold">
                {scanning
                  ? progress?.phase || "Идет сканирование..."
                  : progress?.cancelled
                  ? "Отменено"
                  : "Завершено"}
              </span>
              <span
                className="font-mono font-extrabold px-2 py-0.5 rounded-full"
                style={{ background: "var(--surface-2)", color: "var(--primary)" }}
              >
                {pct.toFixed(1)}%
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="font-mono" style={{ color: "var(--muted)" }}>
                {progress?.phase === "Индексация файлов"
                  ? `Найдено: ${(progress?.total_files ?? 0).toLocaleString()} файлов...`
                  : `Проверено: ${(progress?.scanned_files ?? 0).toLocaleString()} из ${(
                      progress?.total_files ?? 0
                    ).toLocaleString()} файлов (${pct.toFixed(1)}%) · ${(
                      progress?.speed_mb_s ?? 0
                    ).toFixed(1)} MB/s · Угроз: ${progress?.threats_found ?? 0}`}
              </span>
              {scanning && (
                <button
                  onClick={onCancelScan}
                  className="btn-cta px-3 py-1 rounded-lg text-xs font-bold flex items-center gap-1.5"
                  style={{ background: "var(--danger)", color: "#fff" }}
                >
                  <Square className="w-3 h-3 fill-current" />
                  Остановить
                </button>
              )}
            </div>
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
              {lastSummary.threats.map((t, idx) => {
                const isMalicious = t.verdict === "malicious";
                return (
                  <div
                    key={`${t.sha256}-${idx}`}
                    className="card-sub p-4 space-y-2"
                    style={{
                      borderColor: isMalicious
                        ? "rgba(239, 68, 68, 0.45)"
                        : "rgba(245, 158, 11, 0.4)",
                    }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <AlertTriangle
                          className="w-4 h-4"
                          style={{ color: isMalicious ? "var(--danger)" : "var(--warning)" }}
                        />
                        <span
                          className="text-[10px] px-2 py-0.5 rounded font-bold uppercase"
                          style={{
                            background: isMalicious ? "var(--danger)" : "var(--warning)",
                            color: isMalicious ? "#fff" : "#000",
                          }}
                        >
                          {isMalicious ? "ОПАСНЫЙ ВИРУС" : "ПОДОЗРИТЕЛЬНО · не удален"}
                        </span>
                        <span
                          className="font-bold text-sm"
                          style={{ color: isMalicious ? "var(--danger)" : "var(--warning)" }}
                        >
                          {t.threat_name}
                        </span>
                        <span
                          className="text-xs px-2 py-0.5 rounded font-mono"
                          style={{ background: "var(--surface)" }}
                        >
                          {t.detection_engine} · AI {t.ai_score.toFixed(1)}% · Ent {t.entropy.toFixed(2)}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        {!t.auto_quarantined ? (
                          <button
                            onClick={() => onQuarantineFile(t)}
                            className="btn-cta px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5"
                            style={{ background: "var(--primary)", color: "#fff" }}
                          >
                            <Lock className="w-3.5 h-3.5" />
                            В карантин
                          </button>
                        ) : (
                          <span
                            className="text-xs px-2.5 py-1 rounded font-bold"
                            style={{ background: "var(--success)", color: "#000" }}
                          >
                            ОБЕЗВРЕЖЕН (.uvq)
                          </span>
                        )}
                        {!t.auto_quarantined && (
                          <button
                            onClick={() => onWhitelistFile(t)}
                            className="btn-cta card-panel px-2.5 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1"
                            title="Добавить файл в белый список и больше не проверять"
                          >
                            <ShieldCheck className="w-3.5 h-3.5" style={{ color: "var(--success)" }} />
                            В исключения
                          </button>
                        )}
                      </div>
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
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
