import { Link } from "react-router-dom";

import {
  BrainCircuit,
  ShieldCheck,
  AlertTriangle,
  Activity,
  Target,
  Zap,
  Eye,
  Network,
  CheckCircle2,
} from "lucide-react";

import { useIDPS } from "../context/IDPSContext";
import { formatDateTime, toNumber } from "../utils/idpsHelpers";


function pct(value) {
  const n = toNumber(value, null);
  if (n === null) return null;
  return n <= 1 ? n * 100 : n;
}

function Explainability() {
  const { prediction, health } = useIDPS();

  const shapActive = health?.shap !== false;

  if (!prediction) {
    return (
      <div className="explainability-page">

        <div className="page-header">
          <div>
            <h2>Explainability</h2>
            <p>
              Understand why the detection engine classified
              network activity as a threat
            </p>
          </div>

          <div className="explainability-status">
            <span></span>
            {shapActive ? "EXPLAINABILITY ENGINE ACTIVE" : "EXPLAINABILITY ENGINE OFFLINE"}
          </div>
        </div>

        <div className="explain-selected-card">
          <div className="explain-selected-left">
            <div className="explain-threat-icon">
              <AlertTriangle size={26} />
            </div>
            <div>
              <span className="explain-label">SELECTED DETECTION</span>
              <h3>No Detection Selected</h3>
              <p>
                Run a detection on the{" "}
                <Link to="/threats">Threat Detection</Link> page to see a
                live SHAP breakdown of why the models made their decision.
              </p>
            </div>
          </div>
        </div>

      </div>
    );
  }

  const confidencePct = pct(prediction.confidence);
  const riskLevel = prediction.risk?.level || "Unknown";
  const statusLabel = prediction.status ? prediction.status.replace(/_/g, " ") : "N/A";

  const modelContributions = [
    {
      name: "Random Forest",
      type: "Supervised Classification",
      score: pct(prediction.models?.random_forest?.confidence),
      decision: prediction.models?.random_forest?.prediction || "N/A",
      description: "Classified the network flow using the supervised model.",
    },
    {
      name: "Autoencoder",
      type: "Reconstruction Anomaly Detection",
      score:
        prediction.models?.autoencoder?.reconstruction_error !== undefined &&
        prediction.models?.autoencoder?.threshold
          ? Math.min(
              100,
              (toNumber(prediction.models.autoencoder.reconstruction_error) /
                (toNumber(prediction.models.autoencoder.threshold) || 1)) * 100
            )
          : null,
      decision: prediction.models?.autoencoder?.flagged ? "ANOMALY" : "NORMAL",
      description: `Reconstruction error: ${
        prediction.models?.autoencoder?.reconstruction_error ?? "--"
      } (threshold ${prediction.models?.autoencoder?.threshold ?? "--"})`,
    },
    {
      name: "Isolation Forest",
      type: "Outlier Detection",
      score: null,
      decision: prediction.models?.isolation_forest?.flagged ? "OUTLIER" : "NORMAL",
      description: `Isolation score: ${prediction.models?.isolation_forest?.score ?? "--"} (threshold ${
        prediction.models?.isolation_forest?.threshold ?? "--"
      })`,
    },
    {
      name: "LSTM",
      type: "Temporal Behavior Analysis",
      score: pct(prediction.models?.lstm?.score),
      decision: prediction.models?.lstm?.verified ? "ZERO-DAY" : "NORMAL",
      description: "Temporal sequence behavior compared against known patterns.",
    },
  ];

  const featureImportance = prediction.explainability?.top_features || [];

  // SHAP values are typically small (a fraction of a probability/log-odds
  // contribution), not 0-1 "percent of total" numbers, so scaling bar width
  // directly off the raw value (|value| * 100) makes every bar look
  // near-empty. Scale relative to the largest magnitude in this list
  // instead, so the top-ranked feature fills the bar and the rest are
  // shown proportionally against it.
  const maxFeatureMagnitude = featureImportance.reduce((max, item) => {
    const v = Math.abs(toNumber(item.value ?? item.importance ?? item.shap_value, 0));
    return v > max ? v : max;
  }, 0);

  const evidence = [
    {
      title: "Autoencoder Anomaly",
      description: "Reconstruction error vs. threshold",
      status: prediction.models?.autoencoder?.flagged ? "DETECTED" : "CLEAR",
    },
    {
      title: "Isolation Forest Outlier",
      description: "Outlier score vs. threshold",
      status: prediction.models?.isolation_forest?.flagged ? "DETECTED" : "CLEAR",
    },
    {
      title: "Temporal Escalation",
      description: "Behavior change over the flow sequence",
      status: prediction.adaptive?.temporal_escalation ? "TRIGGERED" : "NONE",
    },
    {
      title: "Attack Memory Match",
      description: "Matched against previously seen attacker behavior",
      status: prediction.adaptive?.attack_memory ? "MATCHED" : "NO MATCH",
    },
  ];

  const agreementPct = pct(prediction.adaptive?.model_agreement);

  return (
    <div className="explainability-page">

      {/* ================================================= */}
      {/* PAGE HEADER */}
      {/* ================================================= */}

      <div className="page-header">

        <div>

          <h2>Explainability</h2>

          <p>
            Understand why the detection engine classified
            network activity as a threat
          </p>

        </div>

        <div className="explainability-status">

          <span></span>

          {shapActive ? "EXPLAINABILITY ENGINE ACTIVE" : "EXPLAINABILITY ENGINE OFFLINE"}

        </div>

      </div>


      {/* ================================================= */}
      {/* SELECTED DETECTION */}
      {/* ================================================= */}

      <div className="explain-selected-card">

        <div className="explain-selected-left">

          <div className="explain-threat-icon">
            <AlertTriangle size={26} />
          </div>

          <div>

            <span className="explain-label">
              SELECTED DETECTION
            </span>

            <h3>
              {statusLabel}
            </h3>

            <p>
              Traffic from <strong>{prediction.traffic?.source_ip || "--"}</strong> to{" "}
              <strong>{prediction.traffic?.destination_ip || "--"}</strong> was classified
              as <strong>{prediction.attack_type || "unclassified"}</strong>.
            </p>

          </div>

        </div>


        <div className="explain-selected-stats">

          <div>

            <span>CONFIDENCE</span>

            <strong>{confidencePct !== null ? `${confidencePct.toFixed(1)}%` : "--"}</strong>

          </div>

          <div>

            <span>RISK</span>

            <b className="critical-text">
              {String(riskLevel).toUpperCase()}
            </b>

          </div>

          <div>

            <span>DECISION</span>

            <b className="zero-day-text">
              {statusLabel}
            </b>

          </div>

        </div>

      </div>


      {/* ================================================= */}
      {/* DETECTION REASON */}
      {/* ================================================= */}

      <div className="reason-card">

        <div className="section-heading">

          <div className="section-heading-icon purple">
            <BrainCircuit size={17} />
          </div>

          <div>

            <h3>Why Was This Traffic Detected?</h3>

            <p>
              Explainable AI analysis of the detection decision
            </p>

          </div>

        </div>


        <div className="reason-content">

          <div className="reason-main">

            <div className="reason-decision">

              <div className="reason-check">
                <CheckCircle2 size={20} />
              </div>

              <div>

                <span>FINAL DECISION</span>

                <strong>
                  {prediction.final_decision || "No decision text returned."}
                </strong>

              </div>

            </div>


            <p className="reason-text">
              {prediction.final_decision ||
                "The backend did not return a natural-language explanation for this detection."}
            </p>


            <div className="reason-flow">

              <div className="flow-step">
                <span>01</span>
                <Activity size={16} />
                <strong>
                  {prediction.models?.autoencoder?.flagged || prediction.models?.isolation_forest?.flagged
                    ? "Anomaly Detected"
                    : "No Anomaly"}
                </strong>
              </div>

              <div className="flow-line"></div>

              <div className="flow-step">
                <span>02</span>
                <Target size={16} />
                <strong>
                  {agreementPct !== null ? `${Math.round(agreementPct)}% Agreement` : "Agreement N/A"}
                </strong>
              </div>

              <div className="flow-line"></div>

              <div className="flow-step">
                <span>03</span>
                <Zap size={16} />
                <strong>
                  {prediction.zero_day?.is_zero_day ? "Zero-Day Confirmed" : statusLabel}
                </strong>
              </div>

            </div>

          </div>


          <div className="reason-score">

            <span>OVERALL EXPLANATION SCORE</span>

            <strong>{agreementPct !== null ? `${Math.round(agreementPct)}%` : "--"}</strong>

            <div className="explain-progress">
              <div style={{ width: agreementPct !== null ? `${agreementPct}%` : "0%" }}></div>
            </div>

            <small>
              Based on the live model-agreement score returned by the
              adaptive response engine.
            </small>

          </div>

        </div>

      </div>


      {/* ================================================= */}
      {/* MODEL CONTRIBUTIONS */}
      {/* ================================================= */}

      <div className="model-explanation-card">

        <div className="section-heading">

          <div className="section-heading-icon">

            <BrainCircuit size={17} />

          </div>

          <div>

            <h3>Model Contributions</h3>

            <p>
              Individual model outputs contributing to
              the final detection decision
            </p>

          </div>

        </div>


        <div className="model-contribution-grid">

          {modelContributions.map((model) => (

            <div
              className="model-contribution"
              key={model.name}
            >

              <div className="model-top">

                <div className="model-icon">
                  <ShieldCheck size={17} />
                </div>

                <div className="model-title">

                  <strong>
                    {model.name}
                  </strong>

                  <span>
                    {model.type}
                  </span>

                </div>

                <span
                  className={`model-decision ${model.decision.toLowerCase()}`}
                >
                  {model.decision}
                </span>

              </div>


              <div className="model-score-row">

                <strong>
                  {model.score !== null ? `${model.score.toFixed(1)}%` : "--"}
                </strong>

                <span>
                  contribution
                </span>

              </div>


              <div className="model-progress">

                <div
                  style={{
                    width: model.score !== null ? `${Math.min(100, model.score)}%` : "0%",
                  }}
                ></div>

              </div>


              <p>
                {model.description}
              </p>

            </div>

          ))}

        </div>


        <div className="agreement-section">

          <div className="agreement-label">

            <Activity size={15} />

            <span>
              MODEL AGREEMENT
            </span>

          </div>

          <div className="agreement-bar">

            <div
              style={{
                width: agreementPct !== null ? `${agreementPct}%` : "0%",
              }}
            ></div>

          </div>

          <strong>
            {agreementPct !== null ? `${Math.round(agreementPct)}%` : "--"}
          </strong>

        </div>

      </div>


      {/* ================================================= */}
      {/* FEATURE IMPORTANCE + NETWORK CONTEXT */}
      {/* ================================================= */}

      <div className="explain-two-column">


        {/* FEATURE IMPORTANCE */}

        <div className="feature-card">

          <div className="section-heading">

            <div className="section-heading-icon">

              <Target size={17} />

            </div>

            <div>

              <h3>Feature Importance</h3>

              <p>
                SHAP-derived features that influenced the detection
              </p>

            </div>

          </div>


          <div className="feature-list">

            {featureImportance.length === 0 ? (
              <p style={{ padding: "12px" }}>
                No SHAP feature-importance values were returned for this
                detection{shapActive ? "." : " -- the SHAP explainer is offline."}
              </p>
            ) : (
              featureImportance.map((item, index) => {
                const name = item.feature || item.name || `Feature ${index + 1}`;
                const rawValue = item.value ?? item.importance ?? item.shap_value ?? 0;
                const absValue = Math.abs(toNumber(rawValue, 0));
                const magnitude = maxFeatureMagnitude > 0
                  ? Math.min(100, (absValue / maxFeatureMagnitude) * 100)
                  : 0;

                return (
                  <div
                    className="feature-item"
                    key={name}
                  >

                    <div className="feature-number">
                      0{index + 1}
                    </div>

                    <div className="feature-info">

                      <div className="feature-name-row">

                        <strong>
                          {name}
                        </strong>

                        <span>
                          {Number(rawValue).toFixed(3)}
                        </span>

                      </div>

                      <div className="feature-bar">

                        <div
                          style={{
                            width: `${magnitude}%`,
                          }}
                        ></div>

                      </div>

                    </div>

                  </div>
                );
              })
            )}

          </div>

        </div>


        {/* NETWORK CONTEXT */}

        <div className="network-context-card">

          <div className="section-heading">

            <div className="section-heading-icon">

              <Network size={17} />

            </div>

            <div>

              <h3>Network Context</h3>

              <p>
                Traffic information used during analysis
              </p>

            </div>

          </div>


          <div className="network-context-grid">

            <div>
              <span>SOURCE IP</span>
              <strong>{prediction.traffic?.source_ip || "--"}</strong>
            </div>

            <div>
              <span>DESTINATION IP</span>
              <strong>{prediction.traffic?.destination_ip || "--"}</strong>
            </div>

            <div>
              <span>SOURCE PORT</span>
              <strong>{prediction.traffic?.source_port ?? "--"}</strong>
            </div>

            <div>
              <span>DESTINATION PORT</span>
              <strong>{prediction.traffic?.destination_port ?? "--"}</strong>
            </div>

            <div>
              <span>PROTOCOL</span>
              <strong>{prediction.traffic?.protocol ?? "--"}</strong>
            </div>

            <div>
              <span>TIMESTAMP</span>
              <strong>{formatDateTime(prediction.traffic?.timestamp)}</strong>
            </div>

          </div>


          <div className="network-warning">

            <AlertTriangle size={15} />

            <div>

              <strong>
                {prediction.mitre?.technique
                  ? `MITRE ATT&CK: ${prediction.mitre.technique}`
                  : "No MITRE technique mapped"}
              </strong>

              <span>
                {prediction.mitre?.tactic
                  ? `Tactic: ${prediction.mitre.tactic}${
                      prediction.mitre.technique_id ? ` (${prediction.mitre.technique_id})` : ""
                    }`
                  : prediction.mitre?.evidence ||
                    "This decision was not mapped to a MITRE ATT&CK technique."}
              </span>

            </div>

          </div>

        </div>

      </div>


      {/* ================================================= */}
      {/* DETECTION EVIDENCE */}
      {/* ================================================= */}

      <div className="evidence-card">

        <div className="section-heading">

          <div className="section-heading-icon purple">

            <Eye size={17} />

          </div>

          <div>

            <h3>Detection Evidence</h3>

            <p>
              Signals used to support the final classification
            </p>

          </div>

        </div>


        <div className="evidence-list">

          {evidence.map((item) => (

            <div
              className="evidence-item"
              key={item.title}
            >

              <div className="evidence-icon">

                <ShieldCheck size={14} />

              </div>

              <div className="evidence-info">

                <strong>
                  {item.title}
                </strong>

                <span>
                  {item.description}
                </span>

              </div>

              <span
                className={`evidence-status ${item.status.toLowerCase().replace(" ", "-")}`}
              >
                {item.status}
              </span>

            </div>

          ))}

        </div>

      </div>


      {/* ================================================= */}
      {/* EXPLANATION FOOTER */}
      {/* ================================================= */}

      <div className="explainability-footer">

        <div>
          <span></span>
          Explainability Engine
          <strong>{shapActive ? "ACTIVE" : "OFFLINE"}</strong>
        </div>

        <div>
          <span></span>
          SHAP Analysis
          <strong>{shapActive ? "ACTIVE" : "OFFLINE"}</strong>
        </div>

        <div>
          <span></span>
          MITRE Mapping
          <strong>{health?.mitre === false ? "OFFLINE" : "ACTIVE"}</strong>
        </div>

        <div>
          <span></span>
          Concept Drift Monitor
          <strong>{health?.concept_drift_fitted ? "FITTED" : "UNFITTED"}</strong>
        </div>

      </div>

    </div>
  );
}

export default Explainability;
