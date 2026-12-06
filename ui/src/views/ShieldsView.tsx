import React, { useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, ShieldCheck, Usb } from "lucide-react";
import { api } from "../api";
import type { RansomwareStatus, RealtimeEvent, UsbDriveInfo } from "../types";

interface Props {
  realtimeActive: boolean;
  autoQuarantine: boolean;
  onToggleRealtime: (enabled: boolean, autoQ: boolean) => void;
  onToggleRansomware: (enabled: boolean) => void;
  onScanUsb: (root: string) => void;
}

export const ShieldsView: React.FC<Props> = ({
  realtimeActive,
  autoQuarantine,
  onToggleRealtime,
  onToggleRansomware,
  onScanUsb,
}) => {
  const [watchedDirs, setWatchedDirs] = useState<string[]>([]);
  const [events, setEvents] = useState<RealtimeEvent[]>([]);
  const [ransom, setRansom] = useState<RansomwareStatus | null>(null);
  const [usbDrives, setUsbDrives] = useState<UsbDriveInfo[]>([]);

  const refresh = async () => {
    try {
      const [dirs, evs] = await api.getRealtimeEvents();
      setWatchedDirs(dirs);
      setEvents(evs);
      setRansom(await api.getRansomwareStatus());
      setUsbDrives(await api.getUsbDrives());
    } catch {
      // ignore initial errors
    }
  };

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 3000);
    return () => clearInterval(id);
  }, [realtimeActive]);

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
              onClick={() => onToggleRansomware(!(ransom?.enabled ?? false))}
              className="px-3.5 py-1.5 rounded-lg text-xs font-bold"
              style={{
                background: ransom?.enabled ? "var(--primary)" : "var(--surface-2)",
                color: ransom?.enabled ? "#fff" : "var(--text)",
              }}
            >
              {ransom?.enabled ? "Активен (Снять)" : "Развернуть приманки"}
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
      <div className="card-panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Usb className="w-4 h-4" style={{ color: "var(--secondary)" }} />
            USB и съемные носители
          </h3>
          <button onClick={refresh} className="card-sub px-3 py-1.5 text-xs flex items-center gap-1.5">
            <RefreshCw className="w-3.5 h-3.5" />
            Обновить
          </button>
        </div>
        {usbDrives.length === 0 ? (
          <p className="text-xs" style={{ color: "var(--muted)" }}>
            Съемные USB-накопители не обнаружены.
          </p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {usbDrives.map((u) => (
              <div key={u.root} className="card-sub p-3.5 flex items-center justify-between gap-2">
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
                <button
                  onClick={() => onScanUsb(u.root)}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold"
                  style={{ background: "var(--primary)", color: "#fff" }}
                >
                  Проверить USB
                </button>
              </div>
            ))}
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
