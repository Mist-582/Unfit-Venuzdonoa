import React, { useEffect, useState } from "react";
import { Lock, RotateCcw, Trash2 } from "lucide-react";
import { api } from "../api";
import type { QuarantineEntry } from "../types";

interface Props {
  onStatusMessage: (msg: string) => void;
  onRefreshOverview: () => void;
}

export const QuarantineView: React.FC<Props> = ({
  onStatusMessage,
  onRefreshOverview,
}) => {
  const [items, setItems] = useState<QuarantineEntry[]>([]);

  const load = async () => {
    try {
      setItems(await api.listQuarantine());
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleRestore = async (id: string) => {
    try {
      const path = await api.restoreQuarantine(id);
      onStatusMessage(`Файл восстановлен: ${path}`);
      await load();
      onRefreshOverview();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.deleteQuarantine(id);
      onStatusMessage("Угроза навсегда уничтожена из карантина.");
      await load();
      onRefreshOverview();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handlePurge = async () => {
    try {
      const count = await api.purgeQuarantine();
      onStatusMessage(`Очищено записей карантина: ${count}`);
      await load();
      onRefreshOverview();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  return (
    <div className="card-panel p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-display text-xl font-bold flex items-center gap-2">
            <Lock className="w-5 h-5" style={{ color: "var(--primary)" }} />
            Хранилище карантина (AES-256-GCM .uvq)
          </h2>
          <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
            Все изолированные файлы зашифрованы алгоритмом AES-256-GCM с привязкой к устройству.
          </p>
        </div>
        {items.length > 0 && (
          <button
            onClick={handlePurge}
            className="px-3.5 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5"
            style={{ background: "var(--danger)", color: "#fff" }}
          >
            <Trash2 className="w-4 h-4" />
            Уничтожить всё
          </button>
        )}
      </div>

      {items.length === 0 ? (
        <div className="card-sub p-6 text-sm text-center" style={{ color: "var(--muted)" }}>
          Хранилище карантина пусто.
        </div>
      ) : (
        <div className="space-y-2.5">
          {items.map((item) => (
            <div
              key={item.id}
              className="card-sub p-4 flex flex-col md:flex-row md:items-center justify-between gap-3"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-bold text-sm" style={{ color: "var(--danger)" }}>
                    {item.threat_name}
                  </span>
                  <span className="text-xs font-mono" style={{ color: "var(--muted)" }}>
                    {item.file_name} · {(item.size_bytes / 1024).toFixed(1)} KB · AI{" "}
                    {item.ai_score.toFixed(0)}%
                  </span>
                </div>
                <div className="text-xs font-mono truncate" style={{ color: "var(--muted)" }}>
                  Исходный путь: {item.original_path}
                </div>
                <div className="text-xs font-mono truncate" style={{ color: "var(--muted)" }}>
                  SHA256: {item.sha256}
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={() => handleRestore(item.id)}
                  className="card-panel px-3 py-1.5 text-xs font-semibold flex items-center gap-1"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Восстановить
                </button>
                <button
                  onClick={() => handleDelete(item.id)}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1"
                  style={{ background: "var(--danger)", color: "#fff" }}
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Удалить
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
