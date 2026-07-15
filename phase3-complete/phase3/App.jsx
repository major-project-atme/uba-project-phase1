import { useEffect, useState, useCallback } from "react";
import StatStrip    from "./components/StatStrip";
import SourcesPanel from "./components/SourcesPanel";
import LogStream    from "./components/LogStream";
import AlertsPanel  from "./components/AlertsPanel";
import { fetchStats, fetchSources, fetchLogs } from "./services/api";

const POLL_MS        = 5000;
const ALERT_API_BASE = import.meta.env.VITE_ALERT_API_BASE_URL || "http://localhost:4001/api";

// ---- Alert API helpers ----
async function fetchAlerts() {
  const res = await fetch(`${ALERT_API_BASE}/alerts?limit=30&status=open`);
  if (!res.ok) throw new Error("Alert service unreachable");
  const data = await res.json();
  return data.alerts || [];
}

async function fetchAlertStats() {
  const res = await fetch(`${ALERT_API_BASE}/alerts/stats`);
  if (!res.ok) throw new Error("Alert stats unreachable");
  return res.json();
}

async function acknowledgeAlert(alertId) {
  await fetch(`${ALERT_API_BASE}/alerts/${alertId}/acknowledge`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ analystId: "analyst" }),
  });
}

async function resolveAlert(alertId, verdict) {
  await fetch(`${ALERT_API_BASE}/alerts/${alertId}/resolve`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ verdict, analystId: "analyst" }),
  });
}

export default function App() {
  const [stats,          setStats]          = useState(null);
  const [sources,        setSources]        = useState([]);
  const [logs,           setLogs]           = useState([]);
  const [alerts,         setAlerts]         = useState([]);
  const [alertStats,     setAlertStats]     = useState(null);
  const [eventTypeFilter,setEventTypeFilter]= useState("");
  const [logError,       setLogError]       = useState(null);
  const [alertError,     setAlertError]     = useState(null);
  const [clock,          setClock]          = useState(new Date());
  const [activeTab,      setActiveTab]      = useState("logs"); // "logs" | "alerts"

  // ---- Load logs + sources + stats ----
  const loadLogs = useCallback(async () => {
    try {
      const [s, src, l] = await Promise.all([
        fetchStats(),
        fetchSources(),
        fetchLogs({ eventType: eventTypeFilter || undefined, limit: 100 }),
      ]);
      setStats(s);
      setSources(src);
      setLogs(l);
      setLogError(null);
    } catch (err) {
      setLogError(
        err.code === "ERR_NETWORK"
          ? "Cannot reach log-ingestion-service at localhost:4000"
          : err.message
      );
    }
  }, [eventTypeFilter]);

  // ---- Load alerts ----
  const loadAlerts = useCallback(async () => {
    try {
      const [a, as] = await Promise.all([fetchAlerts(), fetchAlertStats()]);
      setAlerts(a);
      setAlertStats(as);
      setAlertError(null);
    } catch {
      setAlertError("Alert service not running yet (start alert-service)");
    }
  }, []);

  useEffect(() => {
    loadLogs();
    loadAlerts();
    const i1 = setInterval(loadLogs,   POLL_MS);
    const i2 = setInterval(loadAlerts, POLL_MS);
    return () => { clearInterval(i1); clearInterval(i2); };
  }, [loadLogs, loadAlerts]);

  useEffect(() => {
    const t = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  const handleAcknowledge = async (alertId) => {
    await acknowledgeAlert(alertId);
    loadAlerts();
  };

  const handleResolve = async (alertId, verdict) => {
    await resolveAlert(alertId, verdict);
    loadAlerts();
  };

  const openAlerts = alertStats?.open || 0;
  const criticalCount = alertStats?.CRITICAL || 0;

  return (
    <div className="console">
      <header className="console-header">
        <div className="brand">
          <span className="brand-mark">UBA</span>
          <div>
            <div className="brand-name">Insider Threat Detection</div>
            <div className="brand-sub">Phase 3 — Live ML Scoring + Alerts</div>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
          {openAlerts > 0 && (
            <span style={{
              background:   criticalCount > 0 ? "rgba(214,77,94,0.15)" : "rgba(214,168,77,0.15)",
              border:       `1px solid ${criticalCount > 0 ? "#d64d5e44" : "#d6a84d44"}`,
              color:        criticalCount > 0 ? "#d64d5e" : "#d6a84d",
              padding:      "4px 10px",
              borderRadius: "4px",
              fontSize:     12,
              fontFamily:   "var(--font-data)",
              fontWeight:   700,
            }}>
              {criticalCount > 0 ? "🔴" : "🟠"} {openAlerts} open alert{openAlerts !== 1 ? "s" : ""}
            </span>
          )}
          <div className="header-clock">{clock.toLocaleTimeString()}</div>
        </div>
      </header>

      <main className="console-body">
        {logError && <div className="conn-banner error">⚠ {logError}</div>}

        <StatStrip stats={stats} />

        {/* Tab switcher */}
        <div style={{ display: "flex", gap: 4, marginBottom: 16 }}>
          {["logs", "alerts"].map(tab => (
            <button
              key={tab}
              onClick={() => setActiveTab(tab)}
              style={{
                padding:      "7px 18px",
                borderRadius: "4px",
                border:       "1px solid",
                borderColor:  activeTab === tab ? "var(--accent-signal-dim)" : "var(--border-hairline)",
                background:   activeTab === tab ? "rgba(77,214,196,0.08)" : "transparent",
                color:        activeTab === tab ? "var(--accent-signal)" : "var(--text-secondary)",
                fontFamily:   "var(--font-data)",
                fontSize:     12,
                cursor:       "pointer",
                fontWeight:   activeTab === tab ? 600 : 400,
              }}>
              {tab === "logs" ? "Live Logs" : `Alerts${openAlerts > 0 ? ` (${openAlerts})` : ""}`}
            </button>
          ))}
        </div>

        {activeTab === "logs" && (
          <div className="panel-grid">
            <LogStream
              logs={logs}
              eventTypeFilter={eventTypeFilter}
              onFilterChange={setEventTypeFilter}
            />
            <SourcesPanel sources={sources} />
          </div>
        )}

        {activeTab === "alerts" && (
          <div>
            {alertError && (
              <div className="conn-banner error" style={{ marginBottom: 16 }}>
                ⚠ {alertError}
              </div>
            )}
            <AlertsPanel
              alerts={alerts}
              onAcknowledge={handleAcknowledge}
              onResolve={handleResolve}
            />
          </div>
        )}
      </main>
    </div>
  );
}
