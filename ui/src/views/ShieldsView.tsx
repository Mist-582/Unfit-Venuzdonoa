import React, { useEffect, useState } from "react";
import { Eye, Loader2, RefreshCw, ShieldAlert, ShieldCheck, Square, Usb } from "lucide-react";
import { api } from "../api";
import type {
  RansomwareStatus,
  RealtimeEvent,
  UsbDriveInfo,
  UsbGuardConfig,
  UsbGuardStatus,
  UsbScanProgress,
} from "../types";

interface Props {
  realtimeActive: boolean;
  ransomwareActive: boolean;
  autoQuarantine: boolean;
  onToggleRealtime: (enabled: boolean, autoQ: boolean) => void;
  onToggleRansomware: (enabled: boolean) => void;
  onScanUsb: (root: string) => void;
  onCancelUsbScan: () => void;
  onStatusMessage: (msg: string) => void;
}

export const ShieldsView: React.FC<Props> = ({
  realtimeActive,
  ransomwareActive,
  autoQuarantine,
  onToggleRealtime,
  onToggleRansomware,
  onScanUsb,
  onCancelUsbScan,
  onStatusMessage,
}) => {
  const [watchedDirs, setWatchedDirs] = useState<string[]>([]);
  const [events, setEvents] = useState<RealtimeEvent[]>([]);
  const [ransom, setRansom] = useState<RansomwareStatus | null>(null);
  const [usbDrives, setUsbDrives] = useState<UsbDriveInfo[]>([]);
  const [usbGuard, setUsbGuard] = useState<UsbGuardStatus | null>(null);
  const [usbLiveProg, setUsbLiveProg] = useState<UsbScanProgress | null>(null);

  const refresh = async () => {
    try {
      const [dirs, evs] = await api.getRealtimeEvents();
      setWatchedDirs(dirs);
      setEvents(evs);
      setRansom(await api.getRansomwareStatus());
      setUsbDrives(await api.getUsbDrives());
      const ug = await api.getUsbGuardStatus();
      setUsbGuard(ug);
      if (!ug.scanning_drive) {
        setUsbLiveProg(null);
      } else if (ug.active_progress) {
        setUsbLiveProg(ug.active_progress);
      }
    } catch {
      // ignore initial errors
    }
  };

  const updateUsbCfg = async (next: UsbGuardConfig) => {
    try {
      await api.setUsbGuardConfig(next);
      await refresh();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleUnhideUsb = async (root: string) => {
    try {
      const cnt = await api.unhideUsbDriveFiles(root);
      onStatusMessage(
        cnt > 0
          ? `На носителе ${root} восстановлен показ скрытых файлов/папок: ${cnt}.`
          : `На ${root} не найдено скрытых вирусом пользовательских файлов.`
      );
      await refresh();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 3000);
    let unlistenProg: (() => void) | undefined;
    let unlistenDone: (() => void) | undefined;
    api.onUsbScanProgress((p) => setUsbLiveProg(p)).then((u) => (unlistenProg = u));
    api
      .onUsbScanCompleted(() => {
        setUsbLiveProg(null);
        refresh();
      })
      .then((u) => (unlistenDone = u));
    return () => {
      clearInterval(id);
      unlistenProg?.();
      unlistenDone?.();
    };
  }, [realtimeActive, ransomwareActive]);

  const rwActive = ransom?.enabled ?? ransomwareActive;

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Real-Time Shield */}
        <div className="card-panel p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-lg font-bold flex items-center gap-2">
              <ShieldCheck className="w-5 h-5" style={{ color: "var(--primary)" }} />
              Real-Time Файловый Щит
            </h2>
            <button
              onClick={() => onToggleRealtime(!realtimeActive, autoQuarantine)}
              className="px-3.5 py-1.5 rounded-lg text-xs font-bold"
              style={{
                background: realtimeActive ? "var(--primary)" : "var(--surface-2)",
                color: realtimeActive ? "#fff" : "var(--text)",
              }}
            >
              {realtimeActive ? "Активен (Выкл)" : "Включить щит"}
            </button>
          </div>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Мониторинг каталогов в реальном времени через Windows ReadDirectoryChangesW.
          </p>
          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={autoQuarantine}
              onChange={(e) => onToggleRealtime(realtimeActive, e.target.checked)}
            />
            Автоматический карантин угроз при обнаружении на лету
          </label>
          <div className="space-y-1 pt-1">
            <div className="text-xs font-semibold">Отслеживаемые каталоги:</div>
            {watchedDirs.map((d) => (
              <div key={d} className="text-xs font-mono truncate" style={{ color: "var(--muted)" }}>
                • {d}
              </div>
            ))}
          </div>
        </div>

        {/* Ransomware Canary Shield */}
        <div className="card-panel p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-lg font-bold flex items-center gap-2">
              <ShieldAlert className="w-5 h-5" style={{ color: "var(--warning)" }} />
              Ransomware Canary Shield
            </h2>
            <button
              onClick={() => onToggleRansomware(!rwActive)}
              className="px-3.5 py-1.5 rounded-lg text-xs font-bold"
              style={{
                background: rwActive ? "var(--primary)" : "var(--surface-2)",
                color: rwActive ? "#fff" : "var(--text)",
              }}
            >
              {rwActive ? "Активен (Снять)" : "Развернуть приманки"}
            </button>
          </div>
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Создает скрытые файлы-приманки в Documents/Desktop/Pictures и мгновенно поднимает тревогу при попытке шифрования.
          </p>
          {ransom && ransom.canary_paths.length > 0 && (
            <div className="text-xs font-mono space-y-0.5 max-h-24 overflow-y-auto" style={{ color: "var(--muted)" }}>
              {ransom.canary_paths.map((p) => (
                <div key={p} className="truncate">
                  ✓ {p}
                </div>
              ))}
            </div>
          )}
          {ransom && ransom.alerts.length > 0 && (
            <div className="space-y-1.5">
              {ransom.alerts.map((a, i) => (
                <div
                  key={i}
                  className="p-2.5 rounded-lg text-xs font-semibold"
                  style={{ background: "rgba(239,68,68,0.18)", color: "var(--danger)" }}
                >
                  [{a.severity}] {a.message}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* USB Shield */}
      <div className="card-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-base flex items-center gap-2">
              <Usb className="w-4 h-4" style={{ color: "var(--secondary)" }} />
              USB и съемные носители (Автосканер)
            </h3>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Автоматически проверяет подключаемые флешки, внешние диски и CD/DVD, изолирует червей и возвращает скрытые файлы.
            </p>
          </div>
          <div className="flex items-center gap-2">
            {usbGuard && (
              <button
                onClick={() =>
                  updateUsbCfg({
                    enabled: !usbGuard.enabled,
                    auto_quarantine: usbGuard.auto_quarantine,
                    auto_unhide_on_worm: usbGuard.auto_unhide_on_worm,
                  })
                }
                className="btn-cta px-3.5 py-1.5 rounded-lg text-xs font-bold"
                style={{
                  background: usbGuard.enabled ? "var(--success)" : "var(--surface-2)",
                  color: usbGuard.enabled ? "#000" : "var(--text)",
                }}
              >
                {usbGuard.enabled ? "Автосканирование USB: ВКЛ" : "Автосканирование USB: ВЫКЛ"}
              </button>
            )}
            <button onClick={refresh} className="card-sub px-3 py-1.5 text-xs flex items-center gap-1.5">
              <RefreshCw className="w-3.5 h-3.5" />
              Обновить
            </button>
          </div>
        </div>

        {usbGuard && (
          <div className="flex flex-wrap gap-4 text-xs">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={usbGuard.auto_quarantine}
                onChange={(e) =>
                  updateUsbCfg({
                    enabled: usbGuard.enabled,
                    auto_quarantine: e.target.checked,
                    auto_unhide_on_worm: usbGuard.auto_unhide_on_worm,
                  })
                }
              />
              Автокарантин угроз с носителей
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={usbGuard.auto_unhide_on_worm}
                onChange={(e) =>
                  updateUsbCfg({
                    enabled: usbGuard.enabled,
                    auto_quarantine: usbGuard.auto_quarantine,
                    auto_unhide_on_worm: e.target.checked,
                  })
                }
              />
              Авто-восстановление скрытых вирусом файлов на флешке (без потерь)
            </label>
          </div>
        )}

        {(usbLiveProg || usbGuard?.scanning_drive) && (
          <div
            className="card-sub p-4 space-y-2.5 text-xs"
            style={{ borderColor: "var(--primary)" }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--primary)" }}>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>
                  Автосканирование {usbLiveProg?.root ?? usbGuard?.scanning_drive}
                  {usbLiveProg?.label ? ` (${usbLiveProg.label})` : ""} ·{" "}
                  {usbLiveProg?.phase || "Сканирование"}
                </span>
              </div>
              <div className="flex items-center gap-3 font-mono">
                <span style={{ color: "var(--muted)" }}>
                  {usbLiveProg?.phase === "Индексация файлов"
                    ? `Найдено: ${usbLiveProg.total_files.toLocaleString()} файлов...`
                    : `Проверено: ${(usbLiveProg?.scanned_files ?? 0).toLocaleString()} из ${(
                        usbLiveProg?.total_files ?? 0
                      ).toLocaleString()} · ${(usbLiveProg?.speed_mb_s ?? 0).toFixed(1)} MB/s · Угроз: ${
                        usbLiveProg?.threats_found ?? 0
                      }`}
                </span>
                <span className="font-extrabold text-sm" style={{ color: "var(--primary)" }}>
                  {(usbLiveProg?.percent ?? 0).toFixed(1)}%
                </span>
                <button
                  onClick={onCancelUsbScan}
                  className="btn-cta px-3 py-1 rounded-lg text-xs font-bold flex items-center gap-1"
                  style={{ background: "var(--danger)", color: "#fff" }}
                >
                  <Square className="w-3 h-3 fill-current" />
                  Остановить
                </button>
              </div>
            </div>
            <div className="w-full h-2 rounded-full overflow-hidden" style={{ background: "var(--surface)" }}>
              <div
                className="h-full transition-all duration-150"
                style={{ width: `${usbLiveProg?.percent ?? 0}%`, background: "var(--primary)" }}
              />
            </div>
            {usbLiveProg?.current_file && (
              <div className="font-mono truncate" style={{ color: "var(--muted)" }}>
                {usbLiveProg.current_file}
              </div>
            )}
          </div>
        )}

        {usbDrives.length === 0 ? (
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Съемные USB-накопители сейчас не подключены. Как только вставите флешку — проверка начнется автоматически.
          </p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {usbDrives.map((u) => (
              <div key={u.root} className="card-sub p-3.5 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-sm">
                    {u.root} ({u.label})
                  </div>
                  <div className="text-xs" style={{ color: u.has_autorun_inf ? "var(--danger)" : "var(--muted)" }}>
                    {u.has_autorun_inf
                      ? "Внимание: найден autorun.inf!"
                      : `Подозрительных файлов в корне: ${u.suspicious_files.length}`}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleUnhideUsb(u.root)}
                    className="card-panel px-2.5 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1"
                    title="Снять атрибуты Скрытый/Системный с ваших папок и файлов после USB-вирусов"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    Показать скрытые файлы
                  </button>
                  <button
                    onClick={() => onScanUsb(u.root)}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold"
                    style={{ background: "var(--primary)", color: "#fff" }}
                  >
                    Проверить USB
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {usbGuard && usbGuard.history.length > 0 && (
          <div className="space-y-1.5 pt-2">
            <div className="text-xs font-semibold">История автосканирования USB:</div>
            <div className="space-y-1 max-h-40 overflow-y-auto text-xs font-mono">
              {usbGuard.history.map((rec, i) => (
                <div key={i} className="card-sub px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                  <span>
                    {rec.root} ({rec.label}) · {rec.scanned_files} файлов · {rec.duration_ms} мс
                  </span>
                  <span
                    className="font-semibold"
                    style={{ color: rec.threats_found > 0 ? "var(--danger)" : "var(--success)" }}
                  >
                    {rec.status}
                    {rec.unhidden_files > 0 ? ` · восстановлено файлов: ${rec.unhidden_files}` : ""}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Live Event Feed */}
      <div className="card-panel p-5 space-y-3">
        <h3 className="font-semibold text-base">Лента событий Real-Time</h3>
        {events.length === 0 ? (
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Пока нет событий. Включите Real-Time щит, чтобы видеть проверку файлов на лету.
          </p>
        ) : (
          <div className="space-y-1.5 max-h-64 overflow-y-auto text-xs font-mono">
            {events.map((ev, i) => (
              <div key={i} className="card-sub px-3 py-2 flex items-center justify-between gap-3">
                <span className="truncate">{ev.path}</span>
                <span
                  className="shrink-0 font-semibold"
                  style={{ color: ev.finding ? "var(--danger)" : "var(--success)" }}
                >
                  {ev.action}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
