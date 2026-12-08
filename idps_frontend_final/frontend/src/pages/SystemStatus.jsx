import {
  Server,
  Cpu,
  Database,
  ShieldCheck,
  Wifi,
  HardDrive,
  Activity,
  Clock,
  CheckCircle,
  AlertTriangle,
  XCircle,
} from "lucide-react";

import { useIDPS } from "../context/IDPSContext";
import { formatTime, getThreatType } from "../utils/idpsHelpers";

export default function SystemStatus() {
  const { health, modelStatus, captureStatus, ipsStatus, alerts, loading, error } = useIDPS();

  const healthy = health?.status === "healthy";
  const models = health?.models || {};

  const services = [
    { name: "Preprocessor", active: models.preprocessor !== false && health !== null },
    { name: "Random Forest", active: models.random_forest !== false },
    { name: "Autoencoder", active: models.autoencoder !== false },
    { name: "Isolation Forest", active: models.isolation_forest !== false },
    { name: "LSTM", active: models.lstm !== false },
    { name: "SHAP Explainability", active: health?.shap !== false },
    { name: "MITRE Mapping", active: health?.mitre !== false },
    { name: "Flask API", active: health !== null },
    { name: "Packet Capture", active: captureStatus?.running === true },
    { name: "IPS Enforcement", active: ipsStatus?.enforcement_possible === true },
  ];

  const featureCount = modelStatus?.feature_count;
  const numericFeatures = modelStatus?.numeric_features;
  const categoricalFeatures = modelStatus?.categorical_features;
  const cfg = modelStatus?.config || {};

  const recentEvents = alerts.slice(0, 4);

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>System Status</h1>
          <p>Monitor the health of the ZeroDay Intrusion Detection & Prevention System.</p>
        </div>

        <div className={`status-pill ${healthy ? "green" : "red"}`}>
          {healthy ? <CheckCircle size={16} /> : <XCircle size={16} />}
          {loading ? "CHECKING..." : healthy ? "SYSTEM HEALTHY" : "SYSTEM DEGRADED"}
        </div>
      </div>

      {error && (
        <div className="dashboard-card" style={{ borderColor: "#f43f5e" }}>
          <div className="card-header">
            <div className="card-title">
              <AlertTriangle size={20} />
              <div>
                <h3>Backend Connection Issue</h3>
                <p>{error}</p>
              </div>
            </div>
          </div>
        </div>
      )}

      {health?.error && (
        <div className="dashboard-card" style={{ borderColor: "#f59e0b" }}>
          <div className="card-header">
            <div className="card-title">
              <AlertTriangle size={20} />
              <div>
                <h3>Model Load Error</h3>
                <p>{health.error}</p>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="stats-grid">
        <div className="stat-card">
          <Cpu size={26} />
          <span>Feature Columns</span>
          <h2>{featureCount ?? "--"}</h2>
        </div>

        <div className="stat-card">
          <HardDrive size={26} />
          <span>Numeric Features</span>
          <h2>{numericFeatures ?? "--"}</h2>
        </div>

        <div className="stat-card">
          <Database size={26} />
          <span>Categorical Features</span>
          <h2>{categoricalFeatures ?? "--"}</h2>
        </div>

        <div className="stat-card">
          <Wifi size={26} />
          <span>Packets Captured</span>
          <h2>{(captureStatus?.packets_captured ?? 0).toLocaleString()}</h2>
        </div>
      </div>

      <div className="two-column">
        <div className="dashboard-card">
          <div className="card-header">
            <div className="card-title">
              <Activity size={22} />
              <div>
                <h3>Detection Thresholds</h3>
                <p>Live configuration reported by /model-status</p>
              </div>
            </div>
          </div>

          <div className="metric-list">
            <div><span>RF Confidence Threshold</span><strong>{cfg.rf_confidence_threshold ?? "--"}</strong></div>
            <div><span>RF Decision Threshold</span><strong>{cfg.rf_decision_threshold ?? "--"}</strong></div>
            <div><span>LSTM Zero-Day Threshold</span><strong>{cfg.lstm_zero_day_threshold ?? "--"}</strong></div>
            <div><span>Autoencoder Threshold</span><strong>{cfg.autoencoder_threshold ?? "--"}</strong></div>
            <div><span>Isolation Forest Threshold</span><strong>{cfg.isolation_forest_threshold ?? "--"}</strong></div>
            <div><span>LSTM Sequence Length</span><strong>{cfg.sequence_length ?? "--"}</strong></div>
          </div>
        </div>

        <div className="dashboard-card">
          <div className="card-header">
            <div className="card-title">
              <ShieldCheck size={22} />
              <div>
                <h3>Security Engine</h3>
                <p>Detection performance</p>
              </div>
            </div>
          </div>

          <div className="metric-list">
            <div><span>Packet Capture</span><strong className={captureStatus?.running ? "green-text" : ""}>{captureStatus?.running ? "Running" : "Stopped"}</strong></div>
            <div><span>Detection Engine</span><strong className={healthy ? "green-text" : ""}>{healthy ? "Running" : "Degraded"}</strong></div>
            <div><span>IPS Enforcement</span><strong className={ipsStatus?.enforcement_possible ? "green-text" : ""}>{ipsStatus?.enforcement_possible ? "Enabled" : "Unavailable"}</strong></div>
            <div><span>Concept Drift Monitor</span><strong className={health?.concept_drift_fitted ? "green-text" : ""}>{health?.concept_drift_fitted ? "Fitted" : "Unfitted"}</strong></div>
            <div><span>Explainability (SHAP)</span><strong className={health?.shap ? "green-text" : ""}>{health?.shap ? "Online" : "Offline"}</strong></div>
          </div>
        </div>
      </div>

      <div className="dashboard-card">
        <div className="card-header">
          <div className="card-title">
            <Cpu size={22} />
            <div>
              <h3>Core Services</h3>
              <p>Backend components</p>
            </div>
          </div>
        </div>

        <div className="services-grid">
          {services.map((service) => (
            <div key={service.name} className="service-card">
              <div>
                <h4>{service.name}</h4>
                <span>{service.active ? "Active" : "Inactive"}</span>
              </div>

              <div className={`status-dot ${service.active ? "active" : ""}`}></div>
            </div>
          ))}
        </div>
      </div>

      <div className="two-column">
        <div className="dashboard-card">
          <div className="card-header">
            <div className="card-title">
              <Server size={22} />
              <div>
                <h3>System Information</h3>
                <p>Runtime and platform</p>
              </div>
            </div>
          </div>

          <div className="metric-list">
            <div><span>Backend</span><strong>Python + Flask</strong></div>
            <div><span>Frontend</span><strong>React + Vite</strong></div>
            <div><span>IPS Platform</span><strong>{ipsStatus?.platform || "Unknown"}</strong></div>
            <div><span>IPS Elevation</span><strong>{ipsStatus?.is_admin ? "Administrator" : "Not Elevated"}</strong></div>
          </div>
        </div>

        <div className="dashboard-card">
          <div className="card-header">
            <div className="card-title">
              <Clock size={22} />
              <div>
                <h3>Recent Events</h3>
                <p>Latest detected security events</p>
              </div>
            </div>
          </div>

          <div className="event-list">
            {recentEvents.length === 0 ? (
              <div><span>No recent events</span></div>
            ) : (
              recentEvents.map((event, index) => (
                <div key={index}>
                  <span>
                    {formatTime(event.timestamp)} &bull; {getThreatType(event)}
                  </span>
                  <strong className={event.is_confirmed_threat ? "" : "green-text"}>
                    {event.is_confirmed_threat ? "Threat" : event.is_suspicious ? "Suspicious" : "Normal"}
                  </strong>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="status-footer">
        <div><span className={`status-dot ${healthy ? "active" : ""}`}></span> Detection Engine</div>
        <div><span className={`status-dot ${models.lstm !== false ? "active" : ""}`}></span> Zero-Day Module</div>
        <div><span className={`status-dot ${health?.shap !== false ? "active" : ""}`}></span> Explainability</div>
        <div><span className={`status-dot ${ipsStatus?.enforcement_possible ? "active" : ""}`}></span> IPS Active</div>
      </div>
    </div>
  );
}
