import { Link } from "react-router-dom";

import {
  Bug,
  Activity,
  Brain,
  ShieldCheck,
  AlertTriangle,
  Target,
  Clock,
  Database,
  Zap,
  TrendingUp,
} from "lucide-react";

import RiskBadge from "../components/RiskBadge";

import { useIDPS } from "../context/IDPSContext";
import {
  formatTime,
  getSourceIp,
  getDestinationIp,
  getRiskLevel,
  getResponseAction,
  isZeroDayAlert,
  isSuspiciousAlert,
  toNumber,
} from "../utils/idpsHelpers";


function pct(value) {
  const n = toNumber(value, null);
  if (n === null) return null;
  return n <= 1 ? n * 100 : n;
}

function ZeroDay() {
  const { alerts, prediction, health, modelStatus, captureStatus } = useIDPS();

  const zeroDayAlerts = alerts.filter(isZeroDayAlert);
  const anomalyAlerts = alerts.filter(isSuspiciousAlert);

  // Prefer the most recent live prediction when it's a zero-day; otherwise
  // fall back to the most recent zero-day alert from the ring buffer.
  const focusedEvent =
    prediction && prediction.zero_day?.is_zero_day ? prediction : zeroDayAlerts[0] || null;

  const engineOnline = health?.status === "healthy";

  const zeroDayStats = [
    { title: "Zero-Day Events", value: zeroDayAlerts.length.toLocaleString(), icon: Bug },
    {
      title: "Confirmed Threats",
      value: alerts.filter((a) => a.is_confirmed_threat).length.toLocaleString(),
      icon: Target,
    },
    { title: "Anomalies Detected", value: anomalyAlerts.length.toLocaleString(), icon: Activity },
    {
      title: "Avg. Zero-Day Confidence",
      value:
        zeroDayAlerts.length === 0
          ? "--"
          : `${(
              zeroDayAlerts.reduce((sum, a) => sum + (toNumber(a.confidence, 0) <= 1
                ? toNumber(a.confidence, 0) * 100
                : toNumber(a.confidence, 0)), 0) / zeroDayAlerts.length
            ).toFixed(1)}%`,
      icon: ShieldCheck,
    },
  ];

  const pipeline = [
    {
      name: "Autoencoder",
      description: "Reconstruction error analysis",
      value: focusedEvent?.models?.autoencoder?.reconstruction_error ?? "--",
      status: focusedEvent?.models?.autoencoder?.flagged ? "ANOMALY" : "NORMAL",
      icon: Brain,
    },
    {
      name: "Isolation Forest",
      description: "Outlier behavior detection",
      value: focusedEvent?.models?.isolation_forest?.score ?? "--",
      status: focusedEvent?.models?.isolation_forest?.flagged ? "OUTLIER" : "NORMAL",
      icon: Target,
    },
    {
      name: "LSTM",
      description: "Temporal behavior verification",
      value:
        focusedEvent?.models?.lstm?.score !== undefined && focusedEvent?.models?.lstm?.score !== null
          ? `${(toNumber(focusedEvent.models.lstm.score) * 100).toFixed(1)}%`
          : "--",
      status: focusedEvent?.models?.lstm?.verified ? "ESCALATED" : "NORMAL",
      icon: Activity,
    },
    {
      name: "Adaptive Threshold",
      description: "Dynamic detection threshold",
      value: focusedEvent?.adaptive?.adaptive_threshold ?? "--",
      status: "ACTIVE",
      icon: TrendingUp,
    },
  ];

  const noveltyPct = pct(focusedEvent?.zero_day?.confidence ?? focusedEvent?.confidence);
  const riskScore = toNumber(focusedEvent?.risk?.score, null);

  const shapActive = health?.shap !== false;
  const lstmActive = health?.models?.lstm !== false && modelStatus?.components?.lstm !== false;
  const attackMemoryActive = focusedEvent?.adaptive?.attack_memory !== undefined;
  const captureActive = captureStatus?.running === true;

  return (
    <div className="zero-day-page">

      {/* ================================================= */}
      {/* HEADER */}
      {/* ================================================= */}

      <div className="page-header">

        <div>
          <h2>Zero-Day Detection</h2>

          <p>
            Detection and analysis of previously unseen
            network threats
          </p>
        </div>

        <div className="zero-day-live-status">
          <span></span>
          {engineOnline ? "ZERO-DAY ENGINE ACTIVE" : "ZERO-DAY ENGINE OFFLINE"}
        </div>

      </div>


      {/* ================================================= */}
      {/* OVERVIEW STATS */}
      {/* ================================================= */}

      <div className="zero-day-stats">

        {zeroDayStats.map((stat) => {

          const Icon = stat.icon;

          return (
            <div
              className="zero-day-stat"
              key={stat.title}
            >

              <div className="zero-day-stat-icon">
                <Icon size={19} />
              </div>

              <div className="zero-day-stat-info">

                <span>
                  {stat.title}
                </span>

                <strong>
                  {stat.value}
                </strong>

              </div>

            </div>
          );

        })}

      </div>


      {/* ================================================= */}
      {/* NOVEL THREAT ANALYSIS */}
      {/* ================================================= */}

      <div className="novel-analysis-card">

        <div className="section-heading">

          <div className="section-heading-icon zero">
            <Bug size={17} />
          </div>

          <div>
            <h3>Novel Threat Analysis</h3>

            <p>
              Current behavior compared against known
              attack patterns
            </p>
          </div>

        </div>


        {!focusedEvent ? (

          <p style={{ padding: "16px" }}>
            No zero-day event is currently selected. Run a detection on the{" "}
            <Link to="/threats">Threat Detection</Link> page, or wait for
            live capture to flag one, to see the analysis here.
          </p>

        ) : (

          <div className="novel-analysis-content">

            {/* Known vs Unknown */}

            <div className="novel-overview">

              <div className="novel-ring">

                <div>
                  <strong>{noveltyPct !== null ? `${noveltyPct.toFixed(1)}%` : "--"}</strong>
                  <span>Novelty</span>
                </div>

              </div>

              <div className="novel-description">

                <div className="novel-status">
                  <span></span>
                  {focusedEvent.zero_day?.is_zero_day ? "PREVIOUSLY UNSEEN" : "REVIEW"}
                </div>

                <h3>
                  {focusedEvent.attack_type || "Unknown Attack Pattern"}
                </h3>

                <p>
                  {focusedEvent.zero_day?.reason ||
                    focusedEvent.final_decision ||
                    "The observed network behavior did not sufficiently match known attack signatures."}
                </p>

              </div>

            </div>


            {/* Analysis metrics */}

            <div className="novel-metrics">

              <div className="novel-metric">

                <div className="metric-top">
                  <span>Anomaly Score</span>
                  <strong>{riskScore !== null ? riskScore.toFixed(2) : "--"}</strong>
                </div>

                <div className="metric-bar">
                  <span style={{ width: riskScore !== null ? `${riskScore * 100}%` : "0%" }}></span>
                </div>

              </div>


              <div className="novel-metric">

                <div className="metric-top">
                  <span>Novelty Score</span>
                  <strong>{noveltyPct !== null ? (noveltyPct / 100).toFixed(3) : "--"}</strong>
                </div>

                <div className="metric-bar purple">
                  <span style={{ width: noveltyPct !== null ? `${noveltyPct}%` : "0%" }}></span>
                </div>

              </div>


              <div className="novel-metric">

                <div className="metric-top">
                  <span>Temporal Escalation</span>
                  <strong className={focusedEvent.adaptive?.temporal_escalation ? "warning-text" : ""}>
                    {focusedEvent.adaptive?.temporal_escalation ? "TRIGGERED" : "NONE"}
                  </strong>
                </div>

                <div className="metric-bar warning">
                  <span style={{ width: focusedEvent.adaptive?.temporal_escalation ? "82%" : "0%" }}></span>
                </div>

              </div>

            </div>

          </div>

        )}

      </div>


      {/* ================================================= */}
      {/* ZERO-DAY PIPELINE */}
      {/* ================================================= */}

      <div className="zero-pipeline-card">

        <div className="section-heading">

          <div className="section-heading-icon">
            <Zap size={17} />
          </div>

          <div>
            <h3>Zero-Day Detection Pipeline</h3>

            <p>
              Multi-stage analysis used to identify
              previously unseen behavior
            </p>
          </div>

        </div>


        <div className="pipeline-grid">

          {pipeline.map((item, index) => {

            const Icon = item.icon;

            return (
              <div
                className="pipeline-item"
                key={item.name}
              >

                <div className="pipeline-number">
                  0{index + 1}
                </div>

                <div className="pipeline-icon">
                  <Icon size={18} />
                </div>

                <div className="pipeline-info">
                  <strong>{item.name}</strong>
                  <span>{item.description}</span>
                </div>

                <div className="pipeline-result">

                  <span>
                    {item.status}
                  </span>

                  <strong>
                    {item.value}
                  </strong>

                </div>

              </div>
            );

          })}

        </div>

      </div>


      {/* ================================================= */}
      {/* DETECTION EVIDENCE */}
      {/* ================================================= */}

      <div className="zero-evidence-grid">

        {/* Evidence */}

        <div className="evidence-card">

          <div className="section-heading">

            <div className="section-heading-icon">
              <Database size={17} />
            </div>

            <div>
              <h3>Zero-Day Evidence</h3>

              <p>
                Signals contributing to novelty classification
              </p>
            </div>

          </div>


          <div className="evidence-content">

            <div className="evidence-row">

              <div className="evidence-label">

                <ShieldCheck size={15} />

                <span>
                  Autoencoder Flag
                </span>

              </div>

              <strong className={focusedEvent?.models?.autoencoder?.flagged ? "evidence-positive" : "evidence-safe"}>
                {focusedEvent?.models?.autoencoder?.flagged ? "DETECTED" : "CLEAR"}
              </strong>

            </div>


            <div className="evidence-row">

              <div className="evidence-label">

                <ShieldCheck size={15} />

                <span>
                  Isolation Forest Outlier
                </span>

              </div>

              <strong className={focusedEvent?.models?.isolation_forest?.flagged ? "evidence-positive" : "evidence-safe"}>
                {focusedEvent?.models?.isolation_forest?.flagged ? "DETECTED" : "CLEAR"}
              </strong>

            </div>


            <div className="evidence-row">

              <div className="evidence-label">

                <Clock size={15} />

                <span>
                  Temporal Escalation
                </span>

              </div>

              <strong className={focusedEvent?.adaptive?.temporal_escalation ? "evidence-warning" : "evidence-safe"}>
                {focusedEvent?.adaptive?.temporal_escalation ? "TRIGGERED" : "NONE"}
              </strong>

            </div>


            <div className="evidence-row">

              <div className="evidence-label">

                <Target size={15} />

                <span>
                  Attack Memory Match
                </span>

              </div>

              <strong className={focusedEvent?.adaptive?.attack_memory ? "evidence-warning" : "evidence-safe"}>
                {focusedEvent?.adaptive?.attack_memory ? "MATCHED" : "LOW"}
              </strong>

            </div>

          </div>

        </div>


        {/* Detection health */}

        <div className="zero-health-card">

          <div className="section-heading">

            <div className="section-heading-icon">
              <ShieldCheck size={17} />
            </div>

            <div>
              <h3>Zero-Day Engine Status</h3>

              <p>
                Current detection subsystem health
              </p>
            </div>

          </div>


          <div className="engine-health-list">

            <div className="engine-health-item">

              <div>
                <span className="health-dot"></span>
                Anomaly Detection (AE / IF)
              </div>

              <strong>{engineOnline ? "ACTIVE" : "OFFLINE"}</strong>

            </div>


            <div className="engine-health-item">

              <div>
                <span className="health-dot"></span>
                Temporal Analysis (LSTM)
              </div>

              <strong>{lstmActive ? "ACTIVE" : "OFFLINE"}</strong>

            </div>


            <div className="engine-health-item">

              <div>
                <span className="health-dot"></span>
                Attack Memory
              </div>

              <strong>{attackMemoryActive ? "ACTIVE" : "NO DATA YET"}</strong>

            </div>


            <div className="engine-health-item">

              <div>
                <span className="health-dot"></span>
                Explainability (SHAP)
              </div>

              <strong>{shapActive ? "ACTIVE" : "OFFLINE"}</strong>

            </div>


            <div className="engine-health-item">

              <div>
                <span className="health-dot"></span>
                Live Packet Capture
              </div>

              <strong>{captureActive ? "ACTIVE" : "STOPPED"}</strong>

            </div>

          </div>

        </div>

      </div>


      {/* ================================================= */}
      {/* RECENT ZERO-DAY EVENTS */}
      {/* ================================================= */}

      <div className="recent-zero-events">

        <div className="section-heading">

          <div className="section-heading-icon zero">
            <AlertTriangle size={17} />
          </div>

          <div>
            <h3>Recent Zero-Day Events</h3>

            <p>
              Recently detected novel network behavior
            </p>
          </div>

        </div>


        <div className="zero-table-container">

          <table className="zero-table">

            <thead>

              <tr>
                <th>TIME</th>
                <th>SOURCE IP</th>
                <th>DESTINATION</th>
                <th>CONFIDENCE</th>
                <th>RISK</th>
                <th>ACTION</th>
              </tr>

            </thead>


            <tbody>

              {zeroDayAlerts.length === 0 ? (
                <tr>
                  <td colSpan="6" style={{ textAlign: "center", padding: "40px" }}>
                    No zero-day events recorded yet.
                  </td>
                </tr>
              ) : (
                zeroDayAlerts.slice(0, 10).map((event, index) => {
                  const confidence = pct(event.confidence);
                  return (
                    <tr key={index}>

                      <td className="zero-time">
                        {formatTime(event.timestamp)}
                      </td>

                      <td className="zero-ip">
                        {getSourceIp(event)}
                      </td>

                      <td className="zero-ip">
                        {getDestinationIp(event)}
                      </td>

                      <td>

                        <div className="novelty-value">

                          <span>
                            {confidence !== null ? `${confidence.toFixed(1)}%` : "--"}
                          </span>

                          <div>
                            <span
                              style={{
                                width: confidence !== null ? `${confidence}%` : "0%",
                              }}
                            ></span>
                          </div>

                        </div>

                      </td>

                      <td>
                        <RiskBadge level={getRiskLevel(event)} />
                      </td>

                      <td>

                        <span
                          className={`zero-action ${getResponseAction(event).toLowerCase()}`}
                        >
                          {getResponseAction(event)}
                        </span>

                      </td>

                    </tr>
                  );
                })
              )}

            </tbody>

          </table>

        </div>

      </div>


      {/* ================================================= */}
      {/* FOOTER STATUS */}
      {/* ================================================= */}

      <div className="zero-footer-status">

        <div>
          <span className="health-dot"></span>
          Zero-Day Engine
          <strong>{engineOnline ? "ACTIVE" : "OFFLINE"}</strong>
        </div>

        <div>
          <span className="health-dot"></span>
          Anomaly Detection
          <strong>{engineOnline ? "ACTIVE" : "OFFLINE"}</strong>
        </div>

        <div>
          <span className="health-dot"></span>
          Temporal Analysis
          <strong>{lstmActive ? "ACTIVE" : "OFFLINE"}</strong>
        </div>

        <div>
          <span className="health-dot"></span>
          IPS Enforcement
          <strong>{health?.ips?.enforcement_possible ? "ACTIVE" : "UNAVAILABLE"}</strong>
        </div>

      </div>

    </div>
  );
}

export default ZeroDay;
