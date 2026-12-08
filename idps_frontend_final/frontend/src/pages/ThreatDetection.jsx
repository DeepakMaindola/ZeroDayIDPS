import { useState } from "react";

import {
  ShieldAlert,
  Brain,
  Activity,
  Bug,
  Target,
  ShieldCheck,
  AlertTriangle,
  Network,
  Zap,
  Play,
  Loader2,
} from "lucide-react";

import RiskBadge from "../components/RiskBadge";
import ThreatBadge from "../components/ThreatBadge";

import { useIDPS } from "../context/IDPSContext";
import {
  formatDateTime,
  getAttackTypeBadgeLabel,
  getAttackTypeStat,
  toNumber,
} from "../utils/idpsHelpers";


// ======================================================
// SAMPLE FLOW PRESETS
// These only pre-fill the input form -- the actual
// classification always comes back from a real POST
// /predict call against the live models. Missing numeric
// columns are median-imputed by the backend's own
// Preprocessor, exactly as documented in feature_extractor.py.
// ======================================================

const PRESETS = {
  typical: {
    label: "Typical Web Traffic",
    values: {
      IPV4_SRC_ADDR: "192.168.1.42",
      IPV4_DST_ADDR: "93.184.216.34",
      L4_SRC_PORT: 51422,
      L4_DST_PORT: 443,
      PROTOCOL: 6,
      IN_BYTES: 4200,
      OUT_BYTES: 1800,
      IN_PKTS: 18,
      OUT_PKTS: 14,
      FLOW_DURATION_MILLISECONDS: 850,
      TCP_FLAGS: 24,
    },
  },
  scan: {
    label: "Rapid Port Scan",
    values: {
      IPV4_SRC_ADDR: "203.0.113.77",
      IPV4_DST_ADDR: "10.0.0.12",
      L4_SRC_PORT: 40501,
      L4_DST_PORT: 22,
      PROTOCOL: 6,
      IN_BYTES: 40,
      OUT_BYTES: 0,
      IN_PKTS: 1,
      OUT_PKTS: 0,
      FLOW_DURATION_MILLISECONDS: 2,
      TCP_FLAGS: 2,
    },
  },
  flood: {
    label: "High-Volume Flood",
    values: {
      IPV4_SRC_ADDR: "198.51.100.9",
      IPV4_DST_ADDR: "10.0.0.5",
      L4_SRC_PORT: 33021,
      L4_DST_PORT: 80,
      PROTOCOL: 6,
      IN_BYTES: 950000,
      OUT_BYTES: 512,
      IN_PKTS: 8200,
      OUT_PKTS: 6,
      FLOW_DURATION_MILLISECONDS: 500,
      TCP_FLAGS: 2,
    },
  },
  anomaly: {
    label: "Anomalous / Zero-Day Attempt",
    // Deliberately self-inconsistent, out-of-distribution values (not
    // just the visible fields -- most of the 39 required columns) so the
    // autoencoder/isolation-forest have an actual shot at flagging this
    // as anomalous, unlike the presets above where every field left
    // blank is median-imputed and therefore, by definition, statistically
    // "typical" rather than anomalous. This has not been verified against
    // a live model run -- try it and see what the models say.
    values: {
      IPV4_SRC_ADDR: "185.220.101.7",
      IPV4_DST_ADDR: "10.0.0.9",
      L4_SRC_PORT: 61337,
      L4_DST_PORT: 8443,
      PROTOCOL: 6,
      L7_PROTO: 999,
      IN_BYTES: 50000000,
      IN_PKTS: 3,
      OUT_BYTES: 2,
      OUT_PKTS: 1,
      TCP_FLAGS: 255,
      CLIENT_TCP_FLAGS: 255,
      SERVER_TCP_FLAGS: 0,
      FLOW_DURATION_MILLISECONDS: 1,
      DURATION_IN: 1,
      DURATION_OUT: 0,
      MIN_TTL: 1,
      MAX_TTL: 255,
      LONGEST_FLOW_PKT: 65535,
      SHORTEST_FLOW_PKT: 1,
      MIN_IP_PKT_LEN: 1,
      MAX_IP_PKT_LEN: 65535,
      SRC_TO_DST_SECOND_BYTES: 50000000,
      DST_TO_SRC_SECOND_BYTES: 0,
      RETRANSMITTED_IN_BYTES: 40000000,
      RETRANSMITTED_IN_PKTS: 3,
      RETRANSMITTED_OUT_BYTES: 0,
      RETRANSMITTED_OUT_PKTS: 0,
      SRC_TO_DST_AVG_THROUGHPUT: 400000000000,
      DST_TO_SRC_AVG_THROUGHPUT: 0,
      NUM_PKTS_UP_TO_128_BYTES: 0,
      NUM_PKTS_128_TO_256_BYTES: 0,
      NUM_PKTS_256_TO_512_BYTES: 0,
      NUM_PKTS_512_TO_1024_BYTES: 0,
      NUM_PKTS_1024_TO_1514_BYTES: 3,
      TCP_WIN_MAX_IN: 65535,
      TCP_WIN_MAX_OUT: 0,
    },
  },
};

const EMPTY_FORM = {
  IPV4_SRC_ADDR: "",
  IPV4_DST_ADDR: "",
  L4_SRC_PORT: "",
  L4_DST_PORT: "",
  PROTOCOL: 6,
  IN_BYTES: "",
  OUT_BYTES: "",
  IN_PKTS: "",
  OUT_PKTS: "",
  FLOW_DURATION_MILLISECONDS: "",
  TCP_FLAGS: "",
};

const PROTOCOL_OPTIONS = [
  { value: 6, label: "TCP" },
  { value: 17, label: "UDP" },
  { value: 1, label: "ICMP" },
];

// The backend's /predict route builds a raw pandas DataFrame straight
// from the JSON body (app.py: pd.DataFrame(rows)) and only fills in
// missing *values* -- it does not add missing *columns*. If a required
// column is absent entirely, pandas raises "<col> not in index" and the
// backend returns a 400. So every one of these 39 numeric columns
// (from deployment_export/feature_metadata.json -> required_input_columns)
// must be present in the payload, even when left at a neutral default --
// only the ones exposed in the form below are ever actually edited.
const REQUIRED_NUMERIC_COLUMNS = [
  "PROTOCOL", "L7_PROTO", "IN_BYTES", "IN_PKTS", "OUT_BYTES", "OUT_PKTS",
  "TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS",
  "FLOW_DURATION_MILLISECONDS", "DURATION_IN", "DURATION_OUT",
  "MIN_TTL", "MAX_TTL", "LONGEST_FLOW_PKT", "SHORTEST_FLOW_PKT",
  "MIN_IP_PKT_LEN", "MAX_IP_PKT_LEN",
  "SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES",
  "RETRANSMITTED_IN_BYTES", "RETRANSMITTED_IN_PKTS",
  "RETRANSMITTED_OUT_BYTES", "RETRANSMITTED_OUT_PKTS",
  "SRC_TO_DST_AVG_THROUGHPUT", "DST_TO_SRC_AVG_THROUGHPUT",
  "NUM_PKTS_UP_TO_128_BYTES", "NUM_PKTS_128_TO_256_BYTES",
  "NUM_PKTS_256_TO_512_BYTES", "NUM_PKTS_512_TO_1024_BYTES",
  "NUM_PKTS_1024_TO_1514_BYTES",
  "TCP_WIN_MAX_IN", "TCP_WIN_MAX_OUT",
  "ICMP_TYPE", "ICMP_IPV4_TYPE",
  "DNS_QUERY_ID", "DNS_QUERY_TYPE", "DNS_TTL_ANSWER",
  "FTP_COMMAND_RET_CODE",
];


// ======================================================
// MODEL CARD
// ======================================================

function ModelDecision({ name, description, prediction, confidence, status }) {
  return (
    <div className="model-decision">

      <div className="model-decision-left">

        <div className="model-check">
          {status ? (
            <ShieldCheck size={17} />
          ) : (
            <AlertTriangle size={17} />
          )}
        </div>

        <div>
          <strong>{name}</strong>
          <span>{description}</span>
        </div>

      </div>

      <div className="model-decision-right">

        {prediction && (
          <span
            className={`model-prediction ${String(prediction).toLowerCase()}`}
          >
            {prediction}
          </span>
        )}

        {confidence !== undefined && confidence !== null && (
          <strong className="model-confidence">
            {confidence}%
          </strong>
        )}

      </div>

    </div>
  );
}


// ======================================================
// THREAT DETECTION PAGE
// ======================================================

function ThreatDetection() {
  const { prediction, handlePrediction, health } = useIDPS();

  const [form, setForm] = useState(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState(null);

  const applyPreset = (key) => {
    setForm({ ...EMPTY_FORM, ...PRESETS[key].values });
  };

  const updateField = (field, value) => {
    setForm((prev) => ({ ...prev, [field]: value }));
  };

  const runDetection = async (e) => {
    e.preventDefault();
    setFormError(null);

    if (!form.IPV4_SRC_ADDR || !form.IPV4_DST_ADDR) {
      setFormError("Source IP and destination IP are required.");
      return;
    }

    // Start from a full template that has every column the backend's
    // DataFrame indexing requires, defaulted to null (a real missing
    // value the Preprocessor's own median-imputation will fill in --
    // this is different from leaving the column out of the JSON
    // entirely, which pandas rejects with a "not in index" error).
    const payload = {};
    REQUIRED_NUMERIC_COLUMNS.forEach((col) => {
      payload[col] = null;
    });

    // Overlay whatever the person actually filled in on top of the
    // template above.
    Object.entries(form).forEach(([key, value]) => {
      if (value === "" || value === null || value === undefined) return;
      const isIdField = key === "IPV4_SRC_ADDR" || key === "IPV4_DST_ADDR";
      payload[key] = isIdField ? value : Number(value);
    });

    // The two IP addresses and two ports are "id" columns, not part of
    // REQUIRED_NUMERIC_COLUMNS, but the backend still reads them
    // directly off each row (see app.py's predict_route) to report
    // source/destination IP -- always include them.
    payload.IPV4_SRC_ADDR = form.IPV4_SRC_ADDR;
    payload.IPV4_DST_ADDR = form.IPV4_DST_ADDR;
    if (form.L4_SRC_PORT !== "") payload.L4_SRC_PORT = Number(form.L4_SRC_PORT);
    if (form.L4_DST_PORT !== "") payload.L4_DST_PORT = Number(form.L4_DST_PORT);

    setSubmitting(true);
    try {
      await handlePrediction(payload);
    } catch (err) {
      setFormError(err.message || "Detection request failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const engineOnline = health?.status === "healthy";

  // ----------------------------------------------------
  // DERIVED VIEW STATE FROM THE REAL PREDICTION RESPONSE
  // ----------------------------------------------------

  const statusLabel = prediction?.status
    ? prediction.status.replace(/_/g, " ")
    : "AWAITING TEST";

  const riskScore = toNumber(prediction?.risk?.score, null);
  const modelAgreement = toNumber(prediction?.adaptive?.model_agreement, null);

  return (
    <div className="threat-detection-page">

      {/* ================================================= */}
      {/* HEADER */}
      {/* ================================================= */}

      <div className="page-header">

        <div>
          <h2>Threat Detection</h2>

          <p>
            Multi-model intrusion analysis and detection decision
          </p>
        </div>

        <div className="detection-live-status">
          <span></span>
          {engineOnline ? "DETECTION ENGINE ACTIVE" : "DETECTION ENGINE OFFLINE"}
        </div>

      </div>


      {/* ================================================= */}
      {/* RUN DETECTION TEST */}
      {/* ================================================= */}

      <form className="detection-summary" onSubmit={runDetection} style={{ flexDirection: "column", gap: "16px" }}>

        <div className="summary-main">

          <div className="summary-icon zero-day">
            <Play size={26} />
          </div>

          <div>

            <span className="summary-label">
              RUN DETECTION TEST
            </span>

            <div className="summary-status-row">
              <h3>Analyze a Network Flow</h3>
            </div>

            <p>
              Send a real flow to the live models via POST /predict.
              Fields left blank are median-imputed by the backend, the
              same way genuinely missing live-capture fields are handled.
            </p>

          </div>

        </div>

        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          {Object.entries(PRESETS).map(([key, preset]) => (
            <button
              type="button"
              key={key}
              className="clear-filters"
              onClick={() => applyPreset(key)}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <div className="traffic-details-grid">

          <div>
            <span>Source IP *</span>
            <input
              type="text"
              value={form.IPV4_SRC_ADDR}
              onChange={(e) => updateField("IPV4_SRC_ADDR", e.target.value)}
              placeholder="10.0.0.47"
            />
          </div>

          <div>
            <span>Destination IP *</span>
            <input
              type="text"
              value={form.IPV4_DST_ADDR}
              onChange={(e) => updateField("IPV4_DST_ADDR", e.target.value)}
              placeholder="172.16.0.5"
            />
          </div>

          <div>
            <span>Source Port</span>
            <input
              type="number"
              value={form.L4_SRC_PORT}
              onChange={(e) => updateField("L4_SRC_PORT", e.target.value)}
            />
          </div>

          <div>
            <span>Destination Port</span>
            <input
              type="number"
              value={form.L4_DST_PORT}
              onChange={(e) => updateField("L4_DST_PORT", e.target.value)}
            />
          </div>

          <div>
            <span>Protocol</span>
            <select
              value={form.PROTOCOL}
              onChange={(e) => updateField("PROTOCOL", e.target.value)}
            >
              {PROTOCOL_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>{opt.label}</option>
              ))}
            </select>
          </div>

          <div>
            <span>Flow Duration (ms)</span>
            <input
              type="number"
              value={form.FLOW_DURATION_MILLISECONDS}
              onChange={(e) => updateField("FLOW_DURATION_MILLISECONDS", e.target.value)}
            />
          </div>

          <div>
            <span>Inbound Bytes</span>
            <input
              type="number"
              value={form.IN_BYTES}
              onChange={(e) => updateField("IN_BYTES", e.target.value)}
            />
          </div>

          <div>
            <span>Outbound Bytes</span>
            <input
              type="number"
              value={form.OUT_BYTES}
              onChange={(e) => updateField("OUT_BYTES", e.target.value)}
            />
          </div>

          <div>
            <span>Inbound Packets</span>
            <input
              type="number"
              value={form.IN_PKTS}
              onChange={(e) => updateField("IN_PKTS", e.target.value)}
            />
          </div>

          <div>
            <span>Outbound Packets</span>
            <input
              type="number"
              value={form.OUT_PKTS}
              onChange={(e) => updateField("OUT_PKTS", e.target.value)}
            />
          </div>

          <div>
            <span>TCP Flags</span>
            <input
              type="number"
              value={form.TCP_FLAGS}
              onChange={(e) => updateField("TCP_FLAGS", e.target.value)}
            />
          </div>

        </div>

        {formError && (
          <p className="risk-description" style={{ color: "#f43f5e" }}>
            {formError}
          </p>
        )}

        <button
          type="submit"
          className="start-capture"
          disabled={submitting || !engineOnline}
          style={{ alignSelf: "flex-start" }}
        >
          {submitting ? <Loader2 size={14} className="spin" /> : <Play size={14} />}
          {submitting ? "Analyzing..." : "Run Detection"}
        </button>

      </form>


      {!prediction ? (

        <div className="detection-summary">
          <div className="summary-main">
            <div className="summary-icon zero-day">
              <Bug size={26} />
            </div>
            <div>
              <span className="summary-label">DETECTION STATUS</span>
              <h3>No Detection Run Yet</h3>
              <p>
                Fill in the form above (or use a preset) and run a
                detection to see the live multi-model result here.
              </p>
            </div>
          </div>
        </div>

      ) : (
        <>

          {/* ================================================= */}
          {/* DETECTION SUMMARY */}
          {/* ================================================= */}

          <div className="detection-summary">

            <div className="summary-main">

              <div className="summary-icon zero-day">
                <Bug size={26} />
              </div>

              <div>

                <span className="summary-label">
                  DETECTION STATUS
                </span>

                <div className="summary-status-row">

                  <h3>
                    {statusLabel}
                  </h3>

                  <ThreatBadge type={getAttackTypeBadgeLabel(prediction)} />

                </div>

                <p>
                  {prediction.final_decision || "No decision reason was returned."}
                </p>

              </div>

            </div>


            <div className="summary-metrics">

              <div className="summary-metric">

                <span>CONFIDENCE</span>

                <strong>
                  {prediction.confidence !== null && prediction.confidence !== undefined
                    ? `${(toNumber(prediction.confidence) <= 1
                        ? toNumber(prediction.confidence) * 100
                        : toNumber(prediction.confidence)
                      ).toFixed(1)}%`
                    : "--"}
                </strong>

              </div>

              <div className="summary-metric">

                <span>RISK</span>

                <RiskBadge level={prediction.risk?.level || "Unknown"} />

              </div>

              <div className="summary-metric">

                <span>ATTACK TYPE</span>

                <strong className="attack-type">
                  {getAttackTypeStat(prediction)}
                </strong>

              </div>

            </div>

          </div>


          {/* ================================================= */}
          {/* TRAFFIC INFORMATION */}
          {/* ================================================= */}

          <div className="detection-grid">

            <div className="traffic-details-card">

              <div className="section-heading">

                <div className="section-heading-icon">
                  <Network size={17} />
                </div>

                <div>
                  <h3>Traffic Information</h3>
                  <p>Network flow associated with detection</p>
                </div>

              </div>


              <div className="traffic-details-grid">

                <div>
                  <span>Source IP</span>
                  <strong>{prediction.traffic?.source_ip || "--"}</strong>
                </div>

                <div>
                  <span>Destination IP</span>
                  <strong>{prediction.traffic?.destination_ip || "--"}</strong>
                </div>

                <div>
                  <span>Source Port</span>
                  <strong>{prediction.traffic?.source_port ?? "--"}</strong>
                </div>

                <div>
                  <span>Destination Port</span>
                  <strong>{prediction.traffic?.destination_port ?? "--"}</strong>
                </div>

                <div>
                  <span>Protocol</span>
                  <strong>{prediction.traffic?.protocol ?? "--"}</strong>
                </div>

                <div>
                  <span>Timestamp</span>
                  <strong>{formatDateTime(prediction.traffic?.timestamp)}</strong>
                </div>

              </div>

            </div>


            {/* Risk Card */}

            <div className="risk-analysis-card">

              <div className="section-heading">

                <div className="section-heading-icon risk">
                  <ShieldAlert size={17} />
                </div>

                <div>
                  <h3>Risk Analysis</h3>
                  <p>Adaptive risk response score</p>
                </div>

              </div>


              <div className="risk-score-container">

                <div className="risk-score-circle">

                  <strong>
                    {riskScore !== null ? Math.round(riskScore * 100) : "--"}
                  </strong>

                  <span>/100</span>

                </div>

                <div>

                  <RiskBadge
                    level={prediction.risk?.level || "Unknown"}
                  />

                  <p className="risk-description">
                    {prediction.response?.reason || "No response reason returned."}
                  </p>

                </div>

              </div>

            </div>

          </div>


          {/* ================================================= */}
          {/* MODEL DECISIONS */}
          {/* ================================================= */}

          <div className="models-analysis-card">

            <div className="section-heading">

              <div className="section-heading-icon">
                <Brain size={17} />
              </div>

              <div>
                <h3>Multi-Model Detection Analysis</h3>

                <p>
                  Individual model outputs contributing to
                  the final decision
                </p>
              </div>

            </div>


            <div className="model-decisions-grid">

              <ModelDecision
                name="Random Forest"
                description="Supervised classification"
                prediction={prediction.models?.random_forest?.prediction}
                confidence={
                  prediction.models?.random_forest?.confidence !== null &&
                  prediction.models?.random_forest?.confidence !== undefined
                    ? Math.round(toNumber(prediction.models.random_forest.confidence) * 100) / 1
                    : undefined
                }
                status={prediction.models?.random_forest?.prediction === "ATTACK"}
              />

              <ModelDecision
                name="Autoencoder"
                description="Reconstruction anomaly detection"
                prediction={prediction.models?.autoencoder?.flagged ? "FLAGGED" : "NORMAL"}
                confidence={undefined}
                status={prediction.models?.autoencoder?.flagged}
              />

              <ModelDecision
                name="Isolation Forest"
                description="Outlier detection"
                prediction={prediction.models?.isolation_forest?.flagged ? "FLAGGED" : "NORMAL"}
                confidence={undefined}
                status={prediction.models?.isolation_forest?.flagged}
              />

              <ModelDecision
                name="LSTM"
                description="Temporal behavior analysis"
                prediction={prediction.models?.lstm?.verified ? "ZERO-DAY" : "NORMAL"}
                confidence={
                  prediction.models?.lstm?.score !== null &&
                  prediction.models?.lstm?.score !== undefined
                    ? (toNumber(prediction.models.lstm.score) * 100).toFixed(1)
                    : undefined
                }
                status={prediction.models?.lstm?.verified}
              />

            </div>


            {/* Model agreement */}

            <div className="model-agreement">

              <div className="agreement-info">

                <Activity size={16} />

                <span>
                  Model Agreement
                </span>

              </div>

              <div className="agreement-bar">

                <span
                  style={{
                    width: modelAgreement !== null ? `${(modelAgreement * 100).toFixed(1)}%` : "0%",
                  }}
                ></span>

              </div>

              <strong>
                {modelAgreement !== null ? `${Math.round(modelAgreement * 100)}%` : "--"}
              </strong>

            </div>

          </div>


          {/* ================================================= */}
          {/* ZERO DAY ANALYSIS */}
          {/* ================================================= */}

          <div className="zero-day-analysis">

            <div className="zero-day-header">

              <div className="zero-day-title">

                <div className="zero-day-icon">
                  <Zap size={19} />
                </div>

                <div>

                  <h3>Zero-Day Analysis</h3>

                  <p>
                    Evidence supporting previously unseen
                    threat classification
                  </p>

                </div>

              </div>

              <span className="verified-badge">
                {prediction.zero_day?.is_zero_day ? "VERIFIED ZERO-DAY" : "NOT ZERO-DAY"}
              </span>

            </div>


            <div className="zero-day-content">

              <div className="zero-day-reason">

                <span>DETECTION REASON</span>

                <p>
                  {prediction.zero_day?.reason || "No zero-day evidence returned."}
                </p>

              </div>


              <div className="evidence-section">

                <span>EVIDENCE</span>

                <div className="evidence-list">

                  {(prediction.zero_day?.evidence || []).length === 0 ? (
                    <div className="evidence-item">No supporting evidence flags.</div>
                  ) : (
                    prediction.zero_day.evidence.map((evidence) => (

                      <div
                        className="evidence-item"
                        key={evidence}
                      >

                        <ShieldCheck size={14} />

                        {evidence.replaceAll("_", " ")}

                      </div>

                    ))
                  )}

                </div>

              </div>


              <div className="zero-day-confidence">

                <span>ZERO-DAY CONFIDENCE</span>

                <strong>
                  {prediction.zero_day?.confidence !== null &&
                  prediction.zero_day?.confidence !== undefined
                    ? `${(toNumber(prediction.zero_day.confidence) * 100).toFixed(1)}%`
                    : "--"}
                </strong>

                <div className="zero-confidence-bar">

                  <span
                    style={{
                      width:
                        prediction.zero_day?.confidence !== null &&
                        prediction.zero_day?.confidence !== undefined
                          ? `${(toNumber(prediction.zero_day.confidence) * 100).toFixed(1)}%`
                          : "0%",
                    }}
                  ></span>

                </div>

              </div>

            </div>

          </div>


          {/* ================================================= */}
          {/* ADAPTIVE INTELLIGENCE */}
          {/* ================================================= */}

          <div className="adaptive-card">

            <div className="section-heading">

              <div className="section-heading-icon">
                <Target size={17} />
              </div>

              <div>
                <h3>Adaptive Detection Intelligence</h3>

                <p>
                  Dynamic mechanisms used during this detection
                </p>
              </div>

            </div>


            <div className="adaptive-grid">

              <div className="adaptive-item">

                <span>Adaptive Threshold</span>

                <strong>
                  {prediction.adaptive?.adaptive_threshold ?? "--"}
                </strong>

              </div>

              <div className="adaptive-item">

                <span>Model Agreement</span>

                <strong>
                  {modelAgreement !== null ? `${Math.round(modelAgreement * 100)}%` : "--"}
                </strong>

              </div>

              <div className="adaptive-item">

                <span>Concept Drift</span>

                <strong
                  className={
                    prediction.adaptive?.concept_drift
                      ? "warning-value"
                      : "safe-value"
                  }
                >
                  {prediction.adaptive?.concept_drift
                    ? `DETECTED (${prediction.adaptive?.concept_drift_level || "?"})`
                    : "STABLE"}
                </strong>

              </div>

              <div className="adaptive-item">

                <span>Temporal Escalation</span>

                <strong
                  className={
                    prediction.adaptive?.temporal_escalation
                      ? "warning-value"
                      : "safe-value"
                  }
                >
                  {prediction.adaptive?.temporal_escalation
                    ? `TRIGGERED (${prediction.adaptive?.temporal_escalation_level || "?"})`
                    : "NONE"}
                </strong>

              </div>

              <div className="adaptive-item">

                <span>Attack Memory</span>

                <strong
                  className={
                    prediction.adaptive?.attack_memory
                      ? "warning-value"
                      : "safe-value"
                  }
                >
                  {prediction.adaptive?.attack_memory
                    ? `MATCHED (${prediction.adaptive?.attack_memory_similar_cases ?? "?"} similar)`
                    : "NO MATCH"}
                </strong>

              </div>

            </div>

          </div>


          {/* ================================================= */}
          {/* RESPONSE */}
          {/* ================================================= */}

          <div className="response-grid">

            <div className="response-card">

              <div className="section-heading">

                <div className="section-heading-icon response">
                  <ShieldCheck size={17} />
                </div>

                <div>
                  <h3>Automated Response</h3>
                  <p>Risk engine response decision</p>
                </div>

              </div>


              <div className="response-main">

                <div className="response-action">
                  {prediction.response?.action || "N/A"}
                </div>

                <p>
                  {prediction.response?.reason || "No response reason returned."}
                </p>

              </div>

              <div className="response-details">

                <span>
                  Duration
                  <strong>
                    {prediction.response?.duration
                      ? `${prediction.response.duration}s`
                      : "N/A"}
                  </strong>
                </span>

                <span>
                  Action
                  <strong>
                    {prediction.response?.action || "N/A"}
                  </strong>
                </span>

              </div>

            </div>


            <div className="ips-result-card">

              <div className="section-heading">

                <div className="section-heading-icon block">
                  <ShieldAlert size={17} />
                </div>

                <div>
                  <h3>IPS Enforcement</h3>
                  <p>Prevention action status</p>
                </div>

              </div>


              <div className="ips-status">

                <div className="ips-status-icon">
                  <ShieldCheck size={20} />
                </div>

                <div>

                  <strong>
                    {prediction.ips?.enforced
                      ? "THREAT BLOCKED"
                      : "NOT ENFORCED"}
                  </strong>

                  <span>
                    Target: {prediction.ips?.target_ip || "--"}
                  </span>

                </div>

              </div>


              <div className="ips-rule">

                <span>Reason</span>

                <strong>
                  {prediction.ips?.reason || prediction.ips?.rule_name || "--"}
                </strong>

              </div>

            </div>

          </div>

        </>
      )}

    </div>
  );
}

export default ThreatDetection;
