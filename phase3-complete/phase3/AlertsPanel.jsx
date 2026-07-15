/**
 * AlertsPanel.jsx
 * ---------------
 * Shows live alerts from the alert-service.
 * Displays severity, risk score, user, reason, and analyst actions.
 * Add this component to your existing App.jsx.
 */

import { useState } from "react";

const SEVERITY_COLORS = {
  CRITICAL: { bg: "rgba(214,77,94,0.12)",  text: "#d64d5e", dot: "#d64d5e" },
  HIGH:     { bg: "rgba(214,122,77,0.12)", text: "#d67a4d", dot: "#d67a4d" },
  MEDIUM:   { bg: "rgba(214,168,77,0.12)", text: "#d6a84d", dot: "#d6a84d" },
  LOW:      { bg: "rgba(90,140,94,0.12)",  text: "#5a8c5e", dot: "#5a8c5e" },
};

function timeAgo(dateString) {
  const diff = Date.now() - new Date(dateString).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1)  return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24)  return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

function SeverityBadge({ severity }) {
  const colors = SEVERITY_COLORS[severity] || SEVERITY_COLORS.LOW;
  return (
    <span style={{
      background:    colors.bg,
      color:         colors.text,
      border:        `1px solid ${colors.dot}33`,
      padding:       "2px 8px",
      borderRadius:  "3px",
      fontSize:      "10.5px",
      fontWeight:    700,
      fontFamily:    "var(--font-data)",
      letterSpacing: "0.04em",
      textTransform: "uppercase",
    }}>
      {severity}
    </span>
  );
}

export default function AlertsPanel({ alerts, onAcknowledge, onResolve }) {
  const [expandedId, setExpandedId] = useState(null);

  if (!alerts || alerts.length === 0) {
    return (
      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">Security Alerts</div>
            <div className="panel-title-sub">ML anomaly detections</div>
          </div>
        </div>
        <div className="empty-state">
          <div className="empty-state-title">No alerts yet</div>
          <div className="empty-state-sub">
            The ML model is monitoring your activity.
            Alerts appear here when anomalies are detected.
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <div className="panel-title">Security Alerts</div>
          <div className="panel-title-sub">
            {alerts.filter(a => a.status === "open").length} open •{" "}
            {alerts.filter(a => a.severity === "CRITICAL" || a.severity === "HIGH").length} high priority
          </div>
        </div>
      </div>

      <div style={{ maxHeight: 520, overflowY: "auto" }}>
        {alerts.map(alert => {
          const isExpanded = expandedId === alert._id;
          const colors     = SEVERITY_COLORS[alert.severity] || SEVERITY_COLORS.LOW;

          return (
            <div
              key={alert._id}
              style={{
                borderBottom:    "1px solid var(--border-hairline)",
                borderLeft:      `3px solid ${colors.dot}`,
                padding:         "14px 18px",
                cursor:          "pointer",
                background:      isExpanded ? "var(--bg-panel-raised)" : "transparent",
                transition:      "background 0.15s",
              }}
              onClick={() => setExpandedId(isExpanded ? null : alert._id)}
            >
              {/* Top row */}
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <SeverityBadge severity={alert.severity} />
                  <span style={{ fontFamily: "var(--font-data)", fontSize: 13, fontWeight: 600 }}>
                    {alert.userId}
                  </span>
                  <span style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                    score: <b style={{ color: colors.text }}>{alert.riskScore}</b>/100
                  </span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{
                    fontSize: 10,
                    fontFamily: "var(--font-data)",
                    color: alert.status === "open" ? "#4dd68a" : "var(--text-tertiary)",
                    textTransform: "uppercase",
                    letterSpacing: "0.05em",
                  }}>
                    {alert.status}
                  </span>
                  <span style={{ fontSize: 11, color: "var(--text-tertiary)", fontFamily: "var(--font-data)" }}>
                    {timeAgo(alert.createdAt)}
                  </span>
                </div>
              </div>

              {/* Reason */}
              <div style={{ marginTop: 6, fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.4 }}>
                {alert.topReason || "Behavioural anomaly detected"}
              </div>

              {/* Expanded detail */}
              {isExpanded && (
                <div style={{ marginTop: 12 }}>
                  {/* Score breakdown */}
                  <div style={{
                    background: "var(--bg-void)",
                    border:     "1px solid var(--border-hairline)",
                    borderRadius: "4px",
                    padding:    "10px 14px",
                    marginBottom: 10,
                  }}>
                    <div style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: "0.06em",
                                  color: "var(--text-tertiary)", marginBottom: 8 }}>
                      Score Breakdown
                    </div>
                    <div style={{ display: "flex", gap: 20 }}>
                      {[
                        { label: "Anomaly",  val: alert.normalisedAnomalyScore },
                        { label: "Peer Dev", val: alert.peerDeviationScore },
                        { label: "Pattern",  val: alert.patternMatchScore },
                      ].map(({ label, val }) => (
                        <div key={label} style={{ textAlign: "center" }}>
                          <div style={{ fontFamily: "var(--font-data)", fontSize: 16, fontWeight: 700,
                                        color: "var(--text-primary)" }}>
                            {val != null ? (val * 100).toFixed(0) : "—"}
                          </div>
                          <div style={{ fontSize: 10, color: "var(--text-tertiary)", marginTop: 2 }}>
                            {label}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* SHAP values */}
                  {alert.shapValues && alert.shapValues.length > 0 && (
                    <div style={{
                      background:   "var(--bg-void)",
                      border:       "1px solid var(--border-hairline)",
                      borderRadius: "4px",
                      padding:      "10px 14px",
                      marginBottom: 10,
                    }}>
                      <div style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: "0.06em",
                                    color: "var(--text-tertiary)", marginBottom: 8 }}>
                        Top Contributing Factors (SHAP)
                      </div>
                      {alert.shapValues.slice(0, 5).map((s, i) => (
                        <div key={i} style={{ display: "flex", justifyContent: "space-between",
                                              marginBottom: 4, fontSize: 11.5 }}>
                          <span style={{ fontFamily: "var(--font-data)", color: "var(--text-secondary)" }}>
                            {s.feature}
                          </span>
                          <div style={{ display: "flex", gap: 12 }}>
                            <span style={{ color: "var(--text-tertiary)" }}>
                              val: {typeof s.value === "number" ? s.value.toFixed(2) : s.value}
                            </span>
                            <span style={{ color: colors.text, fontWeight: 600 }}>
                              +{(s.contribution * 100).toFixed(1)}%
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Analyst actions */}
                  {alert.status === "open" && (
                    <div style={{ display: "flex", gap: 8, marginTop: 4 }}>
                      <button
                        onClick={e => { e.stopPropagation(); onAcknowledge(alert._id); }}
                        style={{
                          background:   "rgba(77,214,196,0.1)",
                          border:       "1px solid rgba(77,214,196,0.3)",
                          color:        "var(--accent-signal)",
                          padding:      "5px 12px",
                          borderRadius: "3px",
                          fontSize:     11,
                          cursor:       "pointer",
                          fontFamily:   "var(--font-data)",
                        }}>
                        Acknowledge
                      </button>
                      <button
                        onClick={e => { e.stopPropagation(); onResolve(alert._id, "true_positive"); }}
                        style={{
                          background:   "rgba(214,77,94,0.1)",
                          border:       "1px solid rgba(214,77,94,0.3)",
                          color:        "#d64d5e",
                          padding:      "5px 12px",
                          borderRadius: "3px",
                          fontSize:     11,
                          cursor:       "pointer",
                          fontFamily:   "var(--font-data)",
                        }}>
                        True Positive
                      </button>
                      <button
                        onClick={e => { e.stopPropagation(); onResolve(alert._id, "false_positive"); }}
                        style={{
                          background:   "rgba(90,101,118,0.15)",
                          border:       "1px solid var(--border-hairline)",
                          color:        "var(--text-secondary)",
                          padding:      "5px 12px",
                          borderRadius: "3px",
                          fontSize:     11,
                          cursor:       "pointer",
                          fontFamily:   "var(--font-data)",
                        }}>
                        False Positive
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
