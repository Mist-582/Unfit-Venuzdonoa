import React from "react";
import {
  Activity,
  Cpu,
  Database,
  Flame,
  Globe,
  HardDrive,
  Lock,
  Play,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Zap,
} from "lucide-react";
import { VenuzdonoaCrest } from "../components/VenuzdonoaCrest";
import type { AppOverview, NavTab } from "../types";

interface Props {
  overview: AppOverview;
  onQuickScan: () => void;
  onFullScan: () => void;
  onToggleRealtime: (next: boolean) => void;
  onToggleRansomware: (next: boolean) => void;
  onToggleWebShield: (next: boolean) => void;
  onToggleEco: (next: boolean) => void;
  onNavigate: (tab: NavTab) => void;
}

export const DashboardView: React.FC<Props> = ({
  overview,
  onQuickScan,
  onFullScan,
  onToggleRealtime,
  onToggleRansomware,
  onToggleWebShield,
  onToggleEco,
  onNavigate,
}) => {
  const threatsCount = overview.recent_threats.length;
  const totalSigs =
    overview.db_stats.sha256_count +
    overview.db_stats.md5_count +
    overview.db_stats.domain_count +
    overview.db_stats.ip_count;

  return (
    <div className="space-y-5">
      {/* Hero Banner */}
      <div className="card-panel p-6 flex flex-col lg:flex-row items-center justify-between gap-6">
        <div className="flex flex-col sm:flex-row items-center gap-6">
          <VenuzdonoaCrest
            active={overview.realtime_active || overview.ransomware_active}
            threatCount={threatsCount}
            size={148}
          />
          <div>
            <div className="flex items-center gap-2 text-xs uppercase tracking-widest font-semibold" style={{ color: "var(--primary)" }}>
              <Flame className="w-4 h-4" />
              Unfit Venuzdonoa Citadel v{overview.version}
            </div>
            <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
              {threatsCount > 0
                ? `Обнаружено угроз: ${threatsCount}`
                : overview.realtime_active
                ? "Цитадель под абсолютной защитой"
                : "Ядро готово к бою"}
            </h1>
            <p className="text-sm mt-1.5 max-w-xl" style={{ color: "var(--muted)" }}>
              Сверхбыстрый движок на Rust + x86_64 Assembly + AVX2 SIMD.{" "}
              {overview.eco.eco_mode
                ? `Eco-Core активен (${overview.eco.max_threads} потока) — минимальная нагрузка на слабые ПК.`
                : "Максимальная производительность всех ядер."}
            </p>
            <div className="flex flex-wrap gap-3 mt-4">
              <button
                onClick={onQuickScan}
                className="px-4 py-2.5 rounded-lg font-semibold text-sm flex items-center gap-2 transition-colors"
                style={{
                  background: "var(--primary)",
                  color: "#ffffff",
                  boxShadow: `0 0 20px var(--glow)`,
                }}
              >
                <Play className="w-4 h-4" />
                Быстрая проверка
              </button>
              <button
                onClick={onFullScan}
                className="px-4 py-2.5 rounded-lg font-semibold text-sm flex items-center gap-2 card-sub hover:opacity-90"
              >
                <HardDrive className="w-4 h-4" />
                Полная проверка
              </button>
              <button
                onClick={() => onNavigate("scanner")}
                className="px-4 py-2.5 rounded-lg font-semibold text-sm flex items-center gap-2 card-sub hover:opacity-90"
              >
                <Sparkles className="w-4 h-4" />
                ИИ / Выборочно
              </button>
            </div>
          </div>
        </div>

        {/* Hardware / License Badge */}
        <div className="card-sub p-4 w-full lg:w-72 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span style={{ color: "var(--muted)" }}>Движок ASM/SIMD</span>
            <span className="font-mono font-semibold" style={{ color: "var(--success)" }}>
              {overview.health.cpu_caps.avx2 ? "AVX2 + ASM" : "SSE / Scalar"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span style={{ color: "var(--muted)" }}>Потребление RAM</span>
            <span className="font-mono font-semibold">
              {overview.health.app_ram_mb.toFixed(1)} MB
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span style={{ color: "var(--muted)" }}>База угроз</span>
            <span className="font-mono font-semibold">
              {totalSigs.toLocaleString()} IOC
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span style={{ color: "var(--muted)" }}>YARA модулей</span>
            <span className="font-mono font-semibold">
              {overview.yara_rule_files}
            </span>
          </div>
          <div className="flex items-center justify-between pt-1 border-t" style={{ borderColor: "var(--border)" }}>
            <span style={{ color: "var(--muted)" }}>Статус ядра</span>
            <span className="font-semibold" style={{ color: "var(--success)" }}>
              Активно (MIT)
            </span>
          </div>
        </div>
      </div>

      {/* Telemetry Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          icon={<Cpu className="w-5 h-5" />}
          label="Процессор"
          value={overview.health.cpu_caps.avx2 ? "AVX2 Активен" : "x86_64"}
          sub={`${overview.health.cpu_caps.logical_cores} потоков · ${overview.eco.eco_mode ? "Eco-Core" : "Turbo"}`}
        />
        <StatCard
          icon={<Database className="w-5 h-5" />}
          label="Сигнатуры и IOC"
          value={totalSigs.toLocaleString()}
          sub={`${overview.db_stats.sha256_count} хешей · ${overview.db_stats.ip_count} C2 IP`}
        />
        <StatCard
          icon={<Lock className="w-5 h-5" />}
          label="Карантин AES-256"
          value={String(overview.quarantine_count)}
          sub="Изолированных угроз (.uvq)"
        />
        <StatCard
          icon={<Activity className="w-5 h-5" />}
          label="Системная RAM"
          value={`${overview.health.used_ram_mb} / ${overview.health.total_ram_mb} MB`}
          sub={`${overview.health.process_count} процессов в сети`}
        />
      </div>

      {/* Protection Matrix */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <ToggleModuleCard
          icon={<ShieldCheck className="w-5 h-5" />}
          title="Real-Time Щит"
          desc="Мгновенная проверка создаваемых файлов в Downloads/Desktop/Temp"
          active={overview.realtime_active}
          onToggle={() => onToggleRealtime(!overview.realtime_active)}
        />
        <ToggleModuleCard
          icon={<ShieldAlert className="w-5 h-5" />}
          title="Ransomware Canary"
          desc="Приманки против шифровальщиков и защита от массовой перезаписи"
          active={overview.ransomware_active}
          onToggle={() => onToggleRansomware(!overview.ransomware_active)}
        />
        <ToggleModuleCard
          icon={<Globe className="w-5 h-5" />}
          title="Web Shield (Hosts)"
          desc={`Блокировка фишинга и C2 доменов (${overview.web_shield.blocked_domains_count} правил)`}
          active={overview.web_shield.enabled}
          onToggle={() => onToggleWebShield(!overview.web_shield.enabled)}
        />
        <ToggleModuleCard
          icon={<Zap className="w-5 h-5" />}
          title="Eco-Core (Слабый ПК)"
          desc="Ограничивает потоки и память, сохраняя отзывчивость системы"
          active={overview.eco.eco_mode}
          onToggle={() => onToggleEco(!overview.eco.eco_mode)}
        />
      </div>

      {/* Recent Threats */}
      <div className="card-panel p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="font-semibold text-base flex items-center gap-2">
            <Shield className="w-4 h-4" style={{ color: "var(--primary)" }} />
            Журнал последних инцидентов
          </h2>
          <button
            onClick={() => onNavigate("quarantine")}
            className="text-xs font-medium hover:underline"
            style={{ color: "var(--primary)" }}
          >
            Открыть карантин →
          </button>
        </div>
        {overview.recent_threats.length === 0 ? (
          <p className="text-sm py-4" style={{ color: "var(--muted)" }}>
            Угроз не зафиксировано. Запустите быструю проверку или EICAR-тест во вкладке «Сканер».
          </p>
        ) : (
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {overview.recent_threats.slice(0, 8).map((t, i) => (
              <div
                key={`${t.sha256}-${i}`}
                className="card-sub px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
              >
                <div>
                  <span className="font-semibold" style={{ color: "var(--danger)" }}>
                    {t.threat_name}
                  </span>{" "}
                  <span className="font-mono" style={{ color: "var(--muted)" }}>
                    ({t.detection_engine} · AI {t.ai_score.toFixed(0)}%)
                  </span>
                  <div className="font-mono truncate max-w-xl" style={{ color: "var(--muted)" }}>
                    {t.file_path}
                  </div>
                </div>
                <span
                  className="px-2 py-0.5 rounded font-semibold self-start sm:self-center"
                  style={{
                    background: t.auto_quarantined ? "var(--success)" : "var(--danger)",
                    color: "#000",
                  }}
                >
                  {t.auto_quarantined ? "QUARANTINED" : t.verdict.toUpperCase()}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

const StatCard: React.FC<{
  icon: React.ReactNode;
  label: string;
  value: string;
  sub: string;
}> = ({ icon, label, value, sub }) => (
  <div className="card-panel p-4 flex items-start gap-3">
    <div
      className="p-2.5 rounded-lg"
      style={{ background: "var(--surface-2)", color: "var(--primary)" }}
    >
      {icon}
    </div>
    <div className="min-w-0">
      <div className="text-xs" style={{ color: "var(--muted)" }}>
        {label}
      </div>
      <div className="font-bold text-base truncate mt-0.5">{value}</div>
      <div className="text-xs truncate mt-0.5" style={{ color: "var(--muted)" }}>
        {sub}
      </div>
    </div>
  </div>
);

const ToggleModuleCard: React.FC<{
  icon: React.ReactNode;
  title: string;
  desc: string;
  active: boolean;
  onToggle: () => void;
}> = ({ icon, title, desc, active, onToggle }) => (
  <div className="card-panel p-4 flex flex-col justify-between gap-3">
    <div className="flex items-start justify-between gap-2">
      <div className="flex items-center gap-2.5">
        <span style={{ color: active ? "var(--primary)" : "var(--muted)" }}>{icon}</span>
        <h3 className="font-semibold text-sm">{title}</h3>
      </div>
      <button
        onClick={onToggle}
        className="px-2.5 py-1 rounded-full text-xs font-bold transition-colors"
        style={{
          background: active ? "var(--primary)" : "var(--surface-2)",
          color: active ? "#ffffff" : "var(--muted)",
          border: `1px solid ${active ? "var(--primary)" : "var(--border)"}`,
        }}
      >
        {active ? "ON" : "OFF"}
      </button>
    </div>
    <p className="text-xs leading-relaxed" style={{ color: "var(--muted)" }}>
      {desc}
    </p>
  </div>
);
