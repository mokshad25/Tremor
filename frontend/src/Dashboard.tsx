import { useState, useCallback } from "react";
import "./App.css";
import { useWebSocket } from "./useWebSocket";
import { 
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer 
} from 'recharts';
import { 
  Activity, AlertTriangle, ShieldCheck, Zap, Server, Database, Bell, X, CheckCircle2,
  FileText, Cpu, Search, BrainCircuit, Send, ArrowRight
} from "lucide-react";

type Severity = "INFO" | "WARNING" | "HIGH" | "CRITICAL";

type Alert = {
  id: string;
  incident_id: string;
  service: string;
  severity: Severity;
  signal_type: string;
  value: number | null;
  baseline: number | null;
  z_score: number | null;
  reason: string;
  status: "OPEN" | "ESCALATED" | "ACKED" | "SILENCED" | "RESOLVED";
  updated_at: number; // Unix seconds
};

type Point = {
  time: string;
  value: number;
  baseline: number;
};

type Tick = {
  service: string;
  ts: string; // UTC ISO 8601
  error_rate?: number | null;
  baseline?: number | null;
  z?: number | null;
  lines_per_s: number;
  severity?: Severity | null;
  is_anomaly: boolean;
};

// Envelopes sent by app/sinks/ws.py.
type WSMessage =
  | { type: "snapshot"; ts: number; data: { alerts?: Alert[] } }
  | { type: "alert"; ts: number; data: Alert }
  | { type: "metric"; ts: number; data: Tick }
  | { type: "heartbeat"; ts: number };

type CustomTooltipProps = {
  active?: boolean;
  payload?: Array<{ dataKey?: string | number; value?: number }>;
  label?: string | number;
};

const API_URL = "http://localhost:8000";
const WS_URL = "ws://localhost:8000/ws/alerts";
const MAX_POINTS = 60;
const MAX_INCIDENTS = 10;

const formatTime = (time: Date) => time.toLocaleTimeString([], { hour12: false });

// One row per incident, showing its latest state; the most recently updated comes first.
const upsertIncident = (alerts: Alert[], alert: Alert) =>
  [alert, ...alerts.filter((a) => a.incident_id !== alert.incident_id)].slice(0, MAX_INCIDENTS);

// The backend sends error rates as fractions (0.066 = 6.6%).
const toPercent = (fraction?: number | null) => (fraction ?? 0) * 100;

// An alert's value and baseline are in the unit of its signal.
const formatSignalValue = (signalType: string, value?: number | null) => {
  if (value == null) return "—";
  switch (signalType) {
    case "ERROR_RATE":
      return `${toPercent(value).toFixed(2)}%`;
    case "LATENCY":
      return `${value.toFixed(0)} ms`;
    case "SILENCE":
      return `${value.toFixed(0)} s`;
    case "NEW_PATTERN":
      return `${value.toFixed(0)} lines`;
    default:
      return String(value);
  }
};

const CustomTooltip = ({ active, payload, label }: CustomTooltipProps) => {
  if (active && payload && payload.length) {
    const percent = (key: string) => (payload.find((p) => p.dataKey === key)?.value ?? 0).toFixed(2);
    return (
      <div className="custom-tooltip">
        <p className="tooltip-label">{label}</p>
        <p className="tooltip-val current">Current: {percent("value")}%</p>
        <p className="tooltip-val baseline">Baseline: {percent("baseline")}%</p>
      </div>
    );
  }
  return null;
};

function Dashboard() {
  const [history, setHistory] = useState<Record<string, Point[]>>({});
  const [ticks, setTicks] = useState<Record<string, Tick>>({});
  const [pickedService, setPickedService] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<string | null>(null);
  const [actionPending, setActionPending] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const openDrawer = (incidentId: string | null) => {
    setSelectedIncident(incidentId);
    setActionError(null);
  };

  const handleWSMessage = useCallback((message: WSMessage) => {
    if (message.type === "snapshot") {
      // Oldest first, one entry per status change.
      setAlerts((message.data.alerts ?? []).reduce(upsertIncident, []));
    } else if (message.type === "alert") {
      const alert = message.data;
      setAlerts((previous) => upsertIncident(previous, alert));
      if (alert.status === "OPEN") {
        setSelectedIncident(alert.incident_id);
        setActionError(null);
      }
    } else if (message.type === "metric") {
      const tick = message.data;
      const point = {
        time: formatTime(new Date(tick.ts)),
        value: toPercent(tick.error_rate),
        baseline: toPercent(tick.baseline),
      };
      setTicks((prev) => ({ ...prev, [tick.service]: tick }));
      setHistory((prev) => ({
        ...prev,
        [tick.service]: [...(prev[tick.service] ?? []).slice(-(MAX_POINTS - 1)), point],
      }));
    }
  }, []);

  useWebSocket<WSMessage>(WS_URL, handleWSMessage, {
    onOpen: () => console.info("[TREMOR] WS connected"),
    onError: (e) => console.warn("[TREMOR] WS error", e),
  });

  const selectedAlert = alerts.find((a) => a.incident_id === selectedIncident) ?? null;

  // The backend broadcasts the new state, which updates the feed and the open drawer.
  const sendAction = async (action: "ack" | "silence") => {
    if (!selectedAlert) return;
    setActionPending(true);
    setActionError(null);
    try {
      const response = await fetch(`${API_URL}/api/alerts/${selectedAlert.incident_id}/${action}`, {
        method: "POST",
      });
      const body = await response.json();
      if (!response.ok || body.error) throw new Error(body.detail ?? `HTTP ${response.status}`);
    } catch (e) {
      setActionError(`Could not update the incident: ${e instanceof Error ? e.message : e}`);
    } finally {
      setActionPending(false);
    }
  };

  // Until the user picks a service, follow one with an open incident.
  const services = Object.keys(ticks).sort();
  const service = pickedService ?? services.find((s) => ticks[s].is_anomaly) ?? services[0] ?? null;
  const tick = service === null ? undefined : ticks[service];
  const isAnomaly = tick?.is_anomaly ?? false;
  const anyAnomaly = services.some((s) => ticks[s].is_anomaly);
  const totalLinesPerSecond = services.reduce((sum, s) => sum + ticks[s].lines_per_s, 0);
  const openIncident = alerts.find((a) => a.service === service && a.status !== "RESOLVED");

  return (
    <div className="app">
      <div className="glow-bg"></div>
      
      <main className="dashboard">
        
        {/* PIPELINE VISUALIZATION */}
        <section className="pipeline-section animate-fade-in">
          <div className="panel-header borderless">
            <h2>Data Pipeline</h2>
            <span>Real-time ingestion and detection flow</span>
          </div>
          
          <div className="pipeline-container">
            <div className="pipeline-node active">
              <div className="node-icon"><FileText size={20} /></div>
              <div className="node-info">
                <strong>Tailer</strong>
                <span>{totalLinesPerSecond.toFixed(0)} msgs/s</span>
              </div>
            </div>
            
            <div className="pipeline-edge">
              <div className="edge-line"><div className="moving-light"></div></div>
            </div>

            <div className="pipeline-node active">
              <div className="node-icon"><Cpu size={20} /></div>
              <div className="node-info">
                <strong>Parser</strong>
                <span>Regex</span>
              </div>
            </div>

            <div className="pipeline-edge">
              <div className="edge-line"><div className="moving-light"></div></div>
            </div>

            <div className="pipeline-node active">
              <div className="node-icon"><Search size={20} /></div>
              <div className="node-info">
                <strong>Miner</strong>
                <span>Drain3</span>
              </div>
            </div>

            <div className="pipeline-edge">
              <div className="edge-line"><div className="moving-light"></div></div>
            </div>

            <div className={`pipeline-node ${anyAnomaly ? 'anomaly-pulse' : 'active'}`}>
              <div className="node-icon"><BrainCircuit size={20} /></div>
              <div className="node-info">
                <strong>Engine</strong>
                <span className={anyAnomaly ? "text-critical" : "text-safe"}>
                  {anyAnomaly ? "ANOMALY" : "Normal"}
                </span>
              </div>
            </div>

            <div className="pipeline-edge">
              <div className="edge-line"><div className="moving-light"></div></div>
            </div>

            <div className="pipeline-node active">
              <div className="node-icon"><Send size={20} /></div>
              <div className="node-info">
                <strong>Sinks</strong>
                <span>WS/CloudWatch</span>
              </div>
            </div>
          </div>
        </section>

        {/* SERVICE PICKER */}
        {services.length > 0 && (
          <div className="service-tabs" role="group" aria-label="Service">
            {services.map((s) => (
              <button
                key={s}
                className={`service-tab ${ticks[s].is_anomaly ? "anomaly" : ""}`}
                aria-pressed={s === service}
                onClick={() => setPickedService(s)}
              >
                {s}
              </button>
            ))}
          </div>
        )}

        {/* METRICS */}
        <section className="overview animate-slide-up">
          <div className="metric-card">
            <div className="metric-header">
              <span className="metric-label">LIVE ERROR RATE</span>
              <Activity className="metric-icon" size={16} />
            </div>
            <strong className="metric-value">{toPercent(tick?.error_rate).toFixed(2)}<span className="unit">%</span></strong>
            <div className="metric-change">
              {isAnomaly ? (
                <span className="status-badge critical"><AlertTriangle size={12} /> INCIDENT OPEN</span>
              ) : (
                <span className="status-badge safe"><ShieldCheck size={12} /> Normal bounds</span>
              )}
            </div>
          </div>

          <div className="metric-card">
            <div className="metric-header">
              <span className="metric-label">DYNAMIC BASELINE</span>
              <Database className="metric-icon" size={16} />
            </div>
            <strong className="metric-value">{toPercent(tick?.baseline).toFixed(2)}<span className="unit">%</span></strong>
            <div className="metric-change">
              <span className="status-badge neutral">EWMA Learning</span>
            </div>
          </div>

          <div className="metric-card">
            <div className="metric-header">
              <span className="metric-label">INGESTION THROUGHPUT</span>
              <Server className="metric-icon" size={16} />
            </div>
            <strong className="metric-value">{(tick?.lines_per_s ?? 0).toFixed(1)}<span className="unit">/s</span></strong>
            <div className="metric-change">
              <span className="status-badge neutral">Average over 30 s</span>
            </div>
          </div>

          <div className="metric-card">
            <div className="metric-header">
              <span className="metric-label">INCIDENT STATE</span>
              <Zap className="metric-icon" size={16} />
            </div>
            <strong className={`metric-value text-${(tick?.severity ?? "info").toLowerCase()}`}>
              {isAnomaly ? tick?.severity : "HEALTHY"}
            </strong>
            <div className="metric-change">
              <span className="status-badge plain">{isAnomaly ? openIncident?.signal_type : "No active incidents"}</span>
            </div>
          </div>
        </section>

        <div className="grid-layout animate-slide-up-delayed">
          {/* CHART */}
          <section className="panel chart-panel">
            <div className="panel-header">
              <div>
                <h2>Anomaly Detection Chart</h2>
                <span>{service ? `${service} error rate vs baseline` : "Waiting for logs"}</span>
              </div>
            </div>
            <div className="chart-container">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={service === null ? [] : history[service]} margin={{ top: 10, right: 0, left: 0, bottom: 0 }}>
                  <defs>
                    <linearGradient id="colorValue" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#B05130" stopOpacity={0.25}/>
                      <stop offset="95%" stopColor="#B05130" stopOpacity={0}/>
                    </linearGradient>
                    <linearGradient id="colorValueAnomaly" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#9A3E25" stopOpacity={0.4}/>
                      <stop offset="95%" stopColor="#9A3E25" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,0,0,0.06)" vertical={false} />
                  <XAxis dataKey="time" stroke="rgba(0,0,0,0.38)" tick={{fontSize: 11, fill: 'rgba(0,0,0,0.54)'}} tickLine={false} axisLine={false} minTickGap={30} />
                  <YAxis stroke="rgba(0,0,0,0.38)" tick={{fontSize: 11, fill: 'rgba(0,0,0,0.54)'}} tickLine={false} axisLine={false} unit="%" />
                  <Tooltip content={<CustomTooltip />} cursor={{ stroke: 'rgba(0,0,0,0.2)', strokeWidth: 1, strokeDasharray: '4 4' }} />
                  <Area type="monotone" dataKey="baseline" stroke="rgba(0,0,0,0.38)" strokeDasharray="5 5" fill="none" strokeWidth={2} />
                  <Area 
                    type="monotone" 
                    dataKey="value" 
                    stroke={isAnomaly ? "#9A3E25" : "#B05130"} 
                    fillOpacity={1} 
                    fill={isAnomaly ? "url(#colorValueAnomaly)" : "url(#colorValue)"} 
                    strokeWidth={2} 
                    activeDot={{ r: 6, fill: isAnomaly ? "#9A3E25" : "#B05130", stroke: '#FFF', strokeWidth: 2 }} 
                    animationDuration={300}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* ALERTS LIST */}
          <section className="panel alerts-panel">
            <div className="panel-header">
              <div>
                <h2>Incident Feed</h2>
                <span>Recent anomalies</span>
              </div>
              {alerts.length > 0 && (
                <span className="alert-count pulse-soft">
                  {alerts.length} INCIDENT{alerts.length !== 1 ? "S" : ""}
                </span>
              )}
            </div>

            <div className="alert-list">
              {alerts.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-icon-wrapper">
                    <CheckCircle2 size={32} />
                  </div>
                  <strong>System is stable</strong>
                  <span>No anomalies detected.</span>
                </div>
              ) : (
                alerts.map((alert) => (
                  <button
                    className={`alert-row severity-${alert.severity.toLowerCase()}`}
                    key={alert.incident_id}
                    onClick={() => openDrawer(alert.incident_id)}
                  >
                    <div className="alert-indicator"></div>
                    <div className="alert-content">
                      <div className="alert-header">
                        <span className={`severity-tag severity-${alert.severity.toLowerCase()}`}>
                          {alert.severity}
                        </span>
                        <span className="alert-time">{alert.status} · {formatTime(new Date(alert.updated_at * 1000))}</span>
                      </div>
                      <strong>{alert.service} · {alert.signal_type}</strong>
                      <span className="alert-reason">{alert.reason}</span>
                    </div>
                    <ArrowRight className="alert-arrow" size={16} />
                  </button>
                ))
              )}
            </div>
          </section>
        </div>
      </main>

      {/* ALERT DRAWER */}
      {selectedAlert && (
        <div className="drawer-backdrop animate-fade-in" onClick={() => openDrawer(null)}>
          <aside className="alert-drawer animate-slide-left" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-header">
              <div>
                <span className="metric-label">INCIDENT</span>
                <h2>{selectedAlert.incident_id || "INC-UNKNOWN"}</h2>
              </div>
              <button className="close-button" onClick={() => openDrawer(null)}>
                <X size={20} />
              </button>
            </div>

            <div className={`drawer-severity bg-${selectedAlert.severity.toLowerCase()}`}>
              {selectedAlert.severity} SEVERITY
            </div>

            <div className="drawer-section">
              <span className="metric-label">SIGNAL SOURCE</span>
              <strong>{selectedAlert.service} · {selectedAlert.signal_type}</strong>
            </div>

            <div className="drawer-grid">
              <div className="grid-box">
                <span className="metric-label">CURRENT</span>
                <strong>{formatSignalValue(selectedAlert.signal_type, selectedAlert.value)}</strong>
              </div>
              <div className="grid-box">
                <span className="metric-label">BASELINE</span>
                <strong>{formatSignalValue(selectedAlert.signal_type, selectedAlert.baseline)}</strong>
              </div>
              <div className="grid-box">
                <span className="metric-label">Z-SCORE</span>
                <strong>{selectedAlert.z_score?.toFixed(2) ?? "—"}</strong>
              </div>
              <div className="grid-box">
                <span className="metric-label">STATUS</span>
                <strong className={`status-${selectedAlert.status.toLowerCase()}`}>{selectedAlert.status}</strong>
              </div>
            </div>

            <div className="drawer-section">
              <span className="metric-label">EXPLANATION</span>
              <div className="explanation-box">
                <p>{selectedAlert.reason}</p>
              </div>
            </div>

            <div className="drawer-actions">
              <button className="btn-primary" onClick={() => sendAction("ack")}
                disabled={actionPending || selectedAlert.status === "ACKED" || selectedAlert.status === "RESOLVED"}>
                <CheckCircle2 size={16} /> Acknowledge
              </button>
              <button className="btn-secondary" onClick={() => sendAction("silence")}
                disabled={actionPending || selectedAlert.status === "SILENCED" || selectedAlert.status === "RESOLVED"}>
                <Bell size={16} /> Silence 1 h
              </button>
            </div>
            {actionError && <p className="action-error" role="alert">{actionError}</p>}
          </aside>
        </div>
      )}
    </div>
  );
}

export default Dashboard;
