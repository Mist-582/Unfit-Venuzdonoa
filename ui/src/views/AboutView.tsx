import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Database,
  Download,
  ExternalLink,
  Github,
  MessageCircle,
  Radio,
  RefreshCw,
  Send,
  Shield,
  Sparkles,
} from "lucide-react";
import { api } from "../api";
import { InteractiveTile } from "../components/InteractiveTile";
import type { AppOverview, AutoUpdateConfig, UpdateCheckResult } from "../types";

interface Props {
  overview: AppOverview;
  onStatusMessage: (msg: string) => void;
}

export const AboutView: React.FC<Props> = ({ overview, onStatusMessage }) => {
  const [avatarFailed, setAvatarFailed] = useState(false);
  const [checking, setChecking] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [autoCfg, setAutoCfg] = useState<AutoUpdateConfig | null>(null);

  useEffect(() => {
    api.getAutoUpdateConfig().then(setAutoCfg).catch(() => {});
  }, []);

  const openUrl = async (url: string) => {
    try {
      await api.openExternalUrl(url);
    } catch {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  };

  const handleCheckUpdates = async () => {
    setChecking(true);
    try {
      const res = await api.checkUpdates(autoCfg?.custom_server_url || undefined);
      setUpdateInfo(res);
      if (res.update_available) {
        onStatusMessage(`Доступна новая версия ${res.latest_version}!`);
      } else {
        onStatusMessage(`Установлена актуальная версия v${res.current_version}.`);
      }
    } catch (e) {
      onStatusMessage(String(e));
    } finally {
      setChecking(false);
    }
  };

  const handleInstallUpdate = async () => {
    if (!updateInfo) return;
    if (!updateInfo.is_direct_exe) {
      openUrl(updateInfo.download_url);
      return;
    }
    setInstalling(true);
    try {
      const msg = await api.downloadAndInstallUpdate(
        updateInfo.download_url,
        updateInfo.expected_sha256
      );
      onStatusMessage(msg);
    } catch (e) {
      onStatusMessage(String(e));
      setInstalling(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display text-2xl font-bold">Об авторе и проекте</h1>
        <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
          Полезные ссылки, обновления и экосистема проектов Mist-582
        </p>
      </div>

      {/* Author & Updater Card (Mist-582 style) */}
      <div className="card-panel p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <img
              src={avatarFailed ? "/icons/logo-128.png" : "https://github.com/Mist-582.png"}
              onError={() => setAvatarFailed(true)}
              alt="Mist-582"
              className="w-16 h-16 rounded-full object-cover border-2 shrink-0"
              style={{ borderColor: "var(--primary)" }}
            />
            <div>
              <h2 className="font-display text-lg sm:text-xl font-bold">
                Mist-582 • Unfit Venuzdonoa v{overview.version}
              </h2>
              <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
                Меч, сокрушающий законы — сверхбыстрый антивирус на Rust + x86_64 ASM/AVX2.
                Обновления, новости и поддержка — в наших каналах.
              </p>
            </div>
          </div>

          <div
            className="px-3 py-1.5 rounded-xl text-[11px] font-semibold flex items-center gap-1.5 self-start shrink-0"
            style={{
              background: "rgba(16,185,129,0.14)",
              color: "var(--success)",
              border: "1px solid rgba(16,185,129,0.3)",
            }}
          >
            <Database className="w-3.5 h-3.5" />
            {autoCfg?.auto_db_update
              ? `Автобаза: каждые ${autoCfg.db_interval_hours} ч.`
              : "Автобаза: вручную"}
          </div>
        </div>

        {/* Version + Auto-Update Check Row */}
        <div className="space-y-2.5">
          <div className="text-xs font-semibold flex items-center gap-2">
            {updateInfo?.update_available ? (
              <span style={{ color: "var(--warning)" }}>
                Доступно обновление: {updateInfo.latest_version} (текущая v
                {updateInfo.current_version})
              </span>
            ) : (
              <span className="flex items-center gap-1.5" style={{ color: "var(--success)" }}>
                <CheckCircle2 className="w-4 h-4" />
                Установлена актуальная версия: v{overview.version}
              </span>
            )}
          </div>

          <div className="flex flex-wrap gap-2.5">
            <button
              disabled={checking}
              onClick={handleCheckUpdates}
              className="btn-cta card-sub px-4 py-2 text-xs font-bold flex items-center gap-2"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checking ? "animate-spin" : ""}`} />
              {checking ? "Проверка..." : "Проверить обновления"}
            </button>

            {updateInfo?.update_available && (
              <button
                disabled={installing}
                onClick={handleInstallUpdate}
                className="btn-cta px-4 py-2 rounded-xl text-xs font-bold flex items-center gap-2"
                style={{ background: "var(--primary)", color: "#fff" }}
              >
                <Download className="w-3.5 h-3.5" />
                {installing
                  ? "Загрузка обновления..."
                  : updateInfo.is_direct_exe
                  ? "Скачать и установить"
                  : "Открыть страницу релиза"}
              </button>
            )}
          </div>
        </div>

        {/* 2x2 Social Link Grid from Unfit-Zapret */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
          <InteractiveTile
            onClick={() => openUrl("https://github.com/Mist-582")}
            className="p-3.5"
          >
            <div className="flex items-center justify-center gap-2 text-xs font-bold">
              <Github className="w-4 h-4" style={{ color: "var(--primary)" }} />
              <span>GitHub • Mist-582</span>
              <ExternalLink className="w-3 h-3 opacity-60" />
            </div>
          </InteractiveTile>

          <InteractiveTile
            onClick={() => openUrl("https://t.me/UnfitShop")}
            className="p-3.5"
          >
            <div className="flex items-center justify-center gap-2 text-xs font-bold">
              <Radio className="w-4 h-4" style={{ color: "var(--secondary)" }} />
              <span>Канал • @UnfitShop</span>
              <ExternalLink className="w-3 h-3 opacity-60" />
            </div>
          </InteractiveTile>

          <InteractiveTile
            onClick={() => openUrl("https://discord.gg/8RwY28XkY3")}
            className="p-3.5"
          >
            <div className="flex items-center justify-center gap-2 text-xs font-bold">
              <MessageCircle className="w-4 h-4" style={{ color: "#818cf8" }} />
              <span>Discord сервер</span>
              <ExternalLink className="w-3 h-3 opacity-60" />
            </div>
          </InteractiveTile>

          <InteractiveTile
            onClick={() => openUrl("https://t.me/mist_582")}
            className="p-3.5"
          >
            <div className="flex items-center justify-center gap-2 text-xs font-bold">
              <Send className="w-4 h-4" style={{ color: "#38bdf8" }} />
              <span>Telegram • @mist_582</span>
              <ExternalLink className="w-3 h-3 opacity-60" />
            </div>
          </InteractiveTile>
        </div>
      </div>

      {/* Unfit Ecosystem & Unfit VPN (VLESS) Card */}
      <div className="card-panel p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="font-display text-lg font-bold">
              Unfit VPN • Протокол VLESS
            </h3>
            <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
              Если провайдер включает жесткие белые списки или нужна защита на телефоне —
              попробуйте Unfit VPN на базе VLESS без падения скорости.
            </p>
          </div>
          <span
            className="px-3 py-1 rounded-lg text-[11px] font-bold"
            style={{
              background: "rgba(225,29,72,0.18)",
              color: "var(--primary)",
              border: "1px solid var(--border-strong)",
            }}
          >
            Резервный обход
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="card-sub p-4 space-y-1.5">
            <div className="font-bold text-sm" style={{ color: "var(--success)" }}>
              Бесплатно навсегда
            </div>
            <div style={{ color: "var(--muted)" }}>• Личный ключ VLESS</div>
            <div style={{ color: "var(--muted)" }}>• Безлимитный трафик</div>
            <div style={{ color: "var(--muted)" }}>• Стабильная скорость</div>
          </div>

          <div className="card-sub p-4 space-y-1.5">
            <div className="font-bold text-sm" style={{ color: "var(--warning)" }}>
              Premium — 100 ₽/мес • 800 ₽/год
            </div>
            <div style={{ color: "var(--muted)" }}>• Полный обход белых списков</div>
            <div style={{ color: "var(--muted)" }}>• 30+ серверов в разных странах</div>
            <div style={{ color: "var(--muted)" }}>• Турбо-скорость для 4K и игр</div>
          </div>
        </div>

        <div className="flex flex-wrap gap-3 pt-1">
          <button
            onClick={() => openUrl("https://t.me/UnfitShopVPN_BOT")}
            className="btn-cta flex-1 min-w-[220px] py-2.5 px-4 rounded-xl text-xs font-bold flex items-center justify-center gap-2"
            style={{
              background: "linear-gradient(90deg, var(--primary), var(--secondary))",
              color: "#fff",
              boxShadow: `0 8px 24px -8px var(--glow)`,
            }}
          >
            <Sparkles className="w-4 h-4" />
            Ключ в @UnfitShopVPN_BOT
          </button>
          <button
            onClick={() => openUrl("https://t.me/unfitvpn")}
            className="btn-cta card-sub px-4 py-2.5 text-xs font-bold flex items-center gap-1.5"
          >
            Канал VPN
            <ExternalLink className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={() => openUrl("https://github.com/Mist-582/Unfit-Zapret")}
            className="btn-cta card-sub px-4 py-2.5 text-xs font-bold flex items-center gap-1.5"
          >
            <Shield className="w-3.5 h-3.5" style={{ color: "var(--success)" }} />
            Unfit-Zapret (GitHub)
          </button>
        </div>
      </div>
    </div>
  );
};
