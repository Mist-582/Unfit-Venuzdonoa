import React from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Minus, Palette, ShieldCheck, Square, X } from "lucide-react";
import type { ThemeId } from "../types";

interface Props {
  isAdmin: boolean;
  theme: ThemeId;
  onCycleTheme: () => void;
}

export const TitleBar: React.FC<Props> = ({ isAdmin, theme, onCycleTheme }) => {
  const win = getCurrentWindow();

  const handleMinimize = () => {
    win.minimize().catch(() => {});
  };

  const handleMaximize = () => {
    win.toggleMaximize().catch(() => {});
  };

  const handleClose = () => {
    win.close().catch(() => {});
  };

  return (
    <header
      data-tauri-drag-region
      className="h-10 shrink-0 px-3.5 flex items-center justify-between border-b select-none z-50"
      style={{
        background: "var(--surface)",
        backdropFilter: "blur(18px)",
        borderColor: "var(--border)",
      }}
    >
      <div data-tauri-drag-region className="flex items-center gap-2.5 min-w-0">
        <img
          src="/icons/logo-64.png"
          alt="Unfit Venuzdonoa"
          className="w-5 h-5 rounded-md pointer-events-none"
        />
        <span
          data-tauri-drag-region
          className="font-display text-xs font-bold tracking-wider truncate"
        >
          UNFIT VENUZDONOA
        </span>
        <span
          className="hidden sm:inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold"
          style={{
            background: isAdmin ? "rgba(16, 185, 129, 0.16)" : "rgba(245, 158, 11, 0.18)",
            color: isAdmin ? "var(--success)" : "var(--warning)",
            border: `1px solid ${isAdmin ? "rgba(16,185,129,0.35)" : "rgba(245,158,11,0.35)"}`,
          }}
        >
          <ShieldCheck className="w-3 h-3" />
          {isAdmin ? "ADMIN UAC" : "USER MODE"}
        </span>
      </div>

      <div className="flex items-center gap-1">
        <button
          onClick={onCycleTheme}
          title={`Сменить тему (текущая: ${theme})`}
          className="px-2.5 py-1 rounded-md text-[11px] font-medium flex items-center gap-1.5 hover:bg-white/10 transition-colors mr-1"
          style={{ color: "var(--muted)" }}
        >
          <Palette className="w-3.5 h-3.5" style={{ color: "var(--primary)" }} />
          <span className="hidden md:inline font-mono">{theme}</span>
        </button>

        <button
          onClick={handleMinimize}
          aria-label="Minimize"
          className="w-8 h-7 rounded-md flex items-center justify-center hover:bg-white/10 active:scale-90 transition-all"
          style={{ color: "var(--muted)" }}
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <button
          onClick={handleMaximize}
          aria-label="Maximize"
          className="w-8 h-7 rounded-md flex items-center justify-center hover:bg-white/10 active:scale-90 transition-all"
          style={{ color: "var(--muted)" }}
        >
          <Square className="w-3 h-3" />
        </button>
        <button
          onClick={handleClose}
          aria-label="Close to tray"
          title="Свернуть в трей (защита продолжит работу)"
          className="w-8 h-7 rounded-md flex items-center justify-center hover:bg-rose-600 hover:text-white active:scale-90 transition-all"
          style={{ color: "var(--muted)" }}
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
    </header>
  );
};
