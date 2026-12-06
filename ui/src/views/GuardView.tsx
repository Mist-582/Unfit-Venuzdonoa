import React, { useEffect, useState } from "react";
import { Cpu, Globe, Network, RefreshCw, Search, ShieldBan, Skull } from "lucide-react";
import { api } from "../api";
import type { NetworkConnectionEntry, ProcessEntry, WebShieldStatus } from "../types";

interface Props {
  onStatusMessage: (msg: string) => void;
}

export const GuardView: React.FC<Props> = ({ onStatusMessage }) => {
  const [processes, setProcesses] = useState<ProcessEntry[]>([]);
  const [connections, setConnections] = useState<NetworkConnectionEntry[]>([]);
  const [webShield, setWebShield] = useState<WebShieldStatus | null>(null);
  const [urlInput, setUrlInput] = useState("https://malware.wicar.org");
  const [urlResult, setUrlResult] = useState<string>("");
  const [onlyRisky, setOnlyRisky] = useState(false);

  const loadAll = async () => {
    try {
      const [procs, conns, ov] = await Promise.all([
        api.listProcesses(),
        api.listConnections(),
        api.getOverview(),
      ]);
      setProcesses(procs);
      setConnections(conns);
      setWebShield(ov.web_shield);
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleKill = async (pid: number, name: string) => {
    try {
      await api.terminateProcess(pid);
      onStatusMessage(`Процесс ${name} (PID ${pid}) завершен.`);
      loadAll();
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleBlockIp = async (ip: string) => {
    try {
      const msg = await api.blockIp(ip);
      onStatusMessage(msg);
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleToggleWeb = async () => {
    try {
      const next = !(webShield?.enabled ?? false);
      const st = await api.toggleWebShield(next);
      setWebShield(st);
      onStatusMessage(
        st.enabled
          ? `Web Shield включен (${st.blocked_domains_count} доменов в hosts)`
          : "Web Shield отключен."
      );
    } catch (e) {
      onStatusMessage(String(e));
    }
  };

  const handleCheckUrl = async () => {
    try {
      const r = await api.checkUrlReputation(urlInput);
      setUrlResult(
        `${r.host}: ${r.is_malicious ? "ОПАСНО" : "ЧИСТО"} — ${r.reason}`
      );
    } catch (e) {
      setUrlResult(String(e));
    }
  };

  const shownProcs = onlyRisky
    ? processes.filter((p) => p.risk_score > 0)
    : processes.slice(0, 60);

  return (
    <div className="space-y-5">
      {/* Web Shield + URL Checker */}
      <div className="card-panel p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-lg font-bold flex items-center gap-2">
              <Globe className="w-5 h-5" style={{ color: "var(--primary)" }} />
              Web Shield & Проверка URL
            </h2>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Блокировка фишинга и вредоносных доменов на уровне системного hosts + проверка репутации ссылок.
            </p>
          </div>
          <button
            onClick={handleToggleWeb}
            className="px-3.5 py-2 rounded-lg text-xs font-bold"
            style={{
              background: webShield?.enabled ? "var(--primary)" : "var(--surface-2)",
              color: webShield?.enabled ? "#fff" : "var(--text)",
            }}
          >
            {webShield?.enabled
              ? `Hosts Щит: ON (${webShield.blocked_domains_count})`
              : "Включить Hosts Щит"}
          </button>
        </div>

        <div className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="Введите URL или домен для проверки..."
            className="flex-1 px-3 py-2 rounded-lg text-sm font-mono card-sub focus:outline-none"
          />
          <button
            onClick={handleCheckUrl}
            className="px-4 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5"
            style={{ background: "var(--secondary)", color: "#fff" }}
          >
            <Search className="w-4 h-4" />
            Проверить URL
          </button>
        </div>
        {urlResult && <div className="text-xs font-mono">{urlResult}</div>}
      </div>

      {/* Network Connections */}
      <div className="card-panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Network className="w-4 h-4" style={{ color: "var(--secondary)" }} />
            Активные сетевые соединения (C2 Firewall Guard)
          </h3>
          <button onClick={loadAll} className="card-sub px-3 py-1.5 text-xs flex items-center gap-1.5">
            <RefreshCw className="w-3.5 h-3.5" />
            Обновить
          </button>
        </div>
        <div className="max-h-60 overflow-y-auto space-y-1.5 text-xs font-mono">
          {connections.slice(0, 60).map((c, idx) => (
            <div
              key={`${c.pid}-${c.remote_addr}-${idx}`}
              className="card-sub px-3 py-2 flex flex-wrap items-center justify-between gap-2"
            >
              <div className="flex items-center gap-2 min-w-0">
                <span className="font-bold">{c.protocol}</span>
                <span className="truncate">{c.process_name} (PID {c.pid})</span>
                <span style={{ color: "var(--muted)" }}>
                  {c.local_addr} → {c.remote_addr}
                </span>
              </div>
              <div className="flex items-center gap-2">
                {c.is_malicious ? (
                  <button
                    onClick={() => handleBlockIp(c.remote_ip)}
                    className="px-2.5 py-1 rounded text-xs font-semibold flex items-center gap-1"
                    style={{ background: "var(--danger)", color: "#fff" }}
                  >
                    <ShieldBan className="w-3 h-3" />
                    Блокировать C2
                  </button>
                ) : (
                  <span style={{ color: "var(--muted)" }}>{c.state}</span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Process Guard */}
      <div className="card-panel p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Cpu className="w-4 h-4" style={{ color: "var(--primary)" }} />
            Диспетчер процессов с ИИ-оценкой поведения
          </h3>
          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={onlyRisky}
              onChange={(e) => setOnlyRisky(e.target.checked)}
            />
            Только подозрительные
          </label>
        </div>
        <div className="max-h-72 overflow-y-auto space-y-1.5 text-xs">
          {shownProcs.map((p) => (
            <div
              key={p.pid}
              className="card-sub px-3 py-2 flex flex-wrap items-center justify-between gap-2"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-semibold">{p.name}</span>
                  <span className="font-mono" style={{ color: "var(--muted)" }}>
                    PID {p.pid} · {p.memory_mb.toFixed(1)} MB
                  </span>
                  {p.risk_score > 0 && (
                    <span
                      className="px-2 py-0.5 rounded font-bold"
                      style={{ background: "var(--danger)", color: "#fff" }}
                    >
                      Risk {p.risk_score.toFixed(0)}%
                    </span>
                  )}
                </div>
                {p.risk_reasons.length > 0 && (
                  <div style={{ color: "var(--warning)" }}>
                    {p.risk_reasons.join(" · ")}
                  </div>
                )}
              </div>
              <button
                onClick={() => handleKill(p.pid, p.name)}
                className="px-2.5 py-1 rounded card-panel text-xs font-semibold flex items-center gap-1 hover:opacity-85"
                style={{ color: "var(--danger)" }}
              >
                <Skull className="w-3.5 h-3.5" />
                Завершить
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
