import os
import time
import uuid
import threading
from collections import deque
from datetime import datetime, timezone

from flask import Flask, request, jsonify
from flask_cors import CORS
import pandas as pd
import numpy as np

from full_inference_engine import FullInferenceEngine
import risk_response_engine as rre
import ips_enforcer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

EXPORT_DIR = os.environ.get(
    "IDPS_EXPORT_DIR",
    os.path.join(BASE_DIR, "..", "deployment_export")
)
CORS_ORIGINS = os.environ.get(
    "IDPS_CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173"
).split(",")

# In-memory recent-alerts ring buffer for GET /alerts (Section 21 of the
# master prompt: "do not create a database unless actually needed").
ALERTS = deque(maxlen=500)
ALERTS_LOCK = threading.Lock()

# Live-capture state, updated by live_capture.py if/when a capture session
# is running in this same process.
CAPTURE_STATE = {
    "running": False,
    "interface": None,
    "packets_captured": 0,
    "flows_generated": 0,
    "flows_analyzed": 0,
    "threats_detected": 0,
    "flows_skipped_missing_id": 0,
    "flows_with_degraded_features": 0,
    "ips_blocks_enforced": 0,
}


def _sanitize_for_json(value):
    """Recursively replaces NaN/Infinity floats with None.

    Python's json module (which Flask's jsonify uses) serializes
    float('nan'), float('inf'), and float('-inf') as the bare tokens
    NaN / Infinity / -Infinity by default. Those are NOT valid JSON per
    RFC 8259, so the browser's response.json() throws a parse error
    ("Unexpected token 'N', ...is not valid JSON") the moment a model
    computation produces a non-finite number (e.g. the autoencoder's
    reconstruction error, when almost every numeric feature on a flow
    was left unset and therefore median-imputed). This does not change
    what happened during inference -- it only makes the already-computed
    "not a number" result representable as valid JSON (as null), instead
    of corrupting the entire response.
    """
    if isinstance(value, float):
        if np.isnan(value) or np.isinf(value):
            return None
        return value
    if isinstance(value, dict):
        return {k: _sanitize_for_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_for_json(v) for v in value]
    if isinstance(value, np.floating):
        return _sanitize_for_json(float(value))
    if isinstance(value, np.integer):
        return int(value)
    return value


def safe_jsonify(obj, status=None):
    """jsonify() after recursively sanitizing NaN/Infinity -> None."""
    resp = jsonify(_sanitize_for_json(obj))
    if status is not None:
        return resp, status
    return resp


def build_flow_response(decision: dict, ips_result: dict, raw_row: dict, ips_enforcement: dict = None) -> dict:
    """Assembles the full JSON contract documented for the React frontend
    from (a) the hybrid_decide()-shaped `decision` + its attack_type/mitre/
    shap extras produced by FullInferenceEngine, and (b) the
    process_adaptive_closed_loop_ips() result. Every field is either a real
    value already produced upstream, or explicit null -- nothing here is
    invented."""
    status = decision.get("status")

    # Confirmed threats are only attacks verified by the hybrid decision
    # pipeline. AE-only anomalies remain visible as suspicious activity,
    # but they are not counted as confirmed threats.
    is_confirmed_threat = status in ("KNOWN_ATTACK", "ZERO_DAY")
    is_suspicious = status == "SUSPICIOUS_UNVERIFIED"
    is_attack = is_confirmed_threat

    traffic = {
        "source_ip": raw_row.get("IPV4_SRC_ADDR"),
        "destination_ip": raw_row.get("IPV4_DST_ADDR"),
        "source_port": raw_row.get("L4_SRC_PORT"),
        "destination_port": raw_row.get("L4_DST_PORT"),
        "protocol": raw_row.get("PROTOCOL"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    mitre = decision.get("mitre") or {}

    response = {
        "status": status,
        "is_attack": bool(is_attack),
        "is_confirmed_threat": bool(is_confirmed_threat),
        "is_suspicious": bool(is_suspicious),
        "attack_type": decision.get("attack_type"),
        "final_decision": decision.get("final_decision"),
        "confidence": decision.get("confidence"),
        "traffic": traffic,
        "models": {
            "random_forest": {
                "prediction": ("ATTACK" if decision.get("predicted_class_idx") == 1
                                else "NORMAL" if decision.get("predicted_class_idx") == 0 else None),
                "confidence": decision.get("rf_probability"),
            },
            "autoencoder": {
                "reconstruction_error": decision.get("reconstruction_error"),
                "threshold": decision.get("ae_threshold"),
                "flagged": decision.get("ae_flagged"),
            },
            "isolation_forest": {
                "score": decision.get("if_score"),
                "threshold": decision.get("if_threshold"),
                "flagged": decision.get("if_flagged"),
            },
            "lstm": {
                "score": decision.get("lstm_probability"),
                "threshold": None,  # LSTM_ZERO_DAY_THRESHOLD is a fixed config value, see /model-status
                "verified": status == "ZERO_DAY",
            },
        },
        "zero_day": {
            "is_zero_day": status == "ZERO_DAY",
            "confidence": decision.get("lstm_probability"),
            "reason": decision.get("final_decision"),
            "evidence": (["autoencoder_flagged"] if decision.get("ae_flagged") else [])
                        + (["isolation_forest_flagged"] if decision.get("if_flagged") else []),
        },
        "risk": {
            "score": ips_result.get("risk", {}).get("score"),
            "level": ips_result.get("risk", {}).get("level"),
            "severity": ips_result.get("risk", {}).get("level"),
        },
        "explainability": {
            "top_features": decision.get("shap_top_features") or [],
        },
        "mitre": {
            "tactic": mitre.get("tactic"),
            "technique": mitre.get("technique_name"),
            "technique_id": mitre.get("technique_id"),
            "confidence": None,
            "evidence": mitre.get("evidence"),
        },
        "adaptive": {
            "adaptive_threshold": ips_result.get("adaptive_threshold", {}).get("effective_threshold"),
            "model_agreement": (ips_result.get("model_agreement") or {}).get("agreement_ratio"),
            "model_agreement_count": (ips_result.get("model_agreement") or {}).get("agreement_count"),
            "concept_drift": (ips_result.get("concept_drift") or {}).get("drift_detected", False),
            "concept_drift_level": (ips_result.get("concept_drift") or {}).get("drift_level"),
            "temporal_escalation": (ips_result.get("temporal_escalation") or {}).get("temporal_escalation_level", "NONE") not in (None, "NONE"),
            "temporal_escalation_level": (ips_result.get("temporal_escalation") or {}).get("temporal_escalation_level"),
            "attack_memory": ((ips_result.get("attack_memory") or {}).get("similar_cases") or 0) > 0,
            "attack_memory_similar_cases": (ips_result.get("attack_memory") or {}).get("similar_cases"),
        },
        "response": {
            "action": ips_result.get("response", {}).get("action"),
            "duration": ips_result.get("response", {}).get("duration_seconds"),
            "reason": ips_result.get("response", {}).get("reason"),
        },
        "ips": ips_enforcement or {
            "enforced": False, "action": ips_result.get("response", {}).get("action"),
            "target_ip": raw_row.get("IPV4_SRC_ADDR"), "rule_name": None,
            "reason": "Response action does not require IPS enforcement.",
        },
        "request_id": ips_result.get("request_id"),
        "decision_path": ips_result.get("decision_path"),
        "confidence_stability": ips_result.get("confidence_stability"),
        "validation": ips_result.get("validation"),
    }
    return response


def create_app(export_dir=EXPORT_DIR):
    app = Flask(__name__)
    CORS(app, origins=CORS_ORIGINS)

    load_error = None
    engine = None
    try:
        engine = FullInferenceEngine(export_dir)
        # Concept drift needs an explicit baseline fit -- see
        # risk_response_engine.init_concept_drift_engine(). If a baseline
        # matrix was exported (Section 39), use it; otherwise start
        # unfitted (drift reports "insufficient data" until one is fit).
        baseline_path = os.path.join(export_dir, "drift_baseline_matrix.npy")
        X_baseline = np.load(baseline_path) if os.path.exists(baseline_path) else None
        rre.init_concept_drift_engine(engine.pre, X_baseline=X_baseline)
    except Exception as e:  # noqa: BLE001
        load_error = str(e)

    @app.route("/health", methods=["GET"])
    def health():
        components = {
            "preprocessor": engine is not None,
            "random_forest": engine is not None and engine.rf_model is not None,
            "autoencoder": engine is not None and engine.ae_model is not None,
            "isolation_forest": engine is not None and engine.if_model is not None,
            "lstm": engine is not None and engine.lstm_model is not None,
        }
        return jsonify({
            "status": "healthy" if engine is not None else "unhealthy",
            "error": load_error,
            "models": components,
            "shap": engine is not None and engine.shap_explainer is not None,
            "mitre": True,
            "concept_drift_fitted": rre.CONCEPT_DRIFT_ENGINE is not None
                                     and getattr(rre.CONCEPT_DRIFT_ENGINE, "baseline_fitted", None) is not False,
            "ips": ips_enforcer.platform_report(),
        })

    @app.route("/model-status", methods=["GET"])
    def model_status():
        if engine is None:
            return jsonify({"error": load_error}), 503
        return jsonify({
            "components": engine.components,
            "feature_count": len(engine.pre.numeric_columns) + len(engine.pre.categorical_columns),
            "numeric_features": len(engine.pre.numeric_columns),
            "categorical_features": len(engine.pre.categorical_columns),
            "config": {
                "rf_confidence_threshold": engine.cfg.get("RF_CONFIDENCE_THRESHOLD"),
                "rf_decision_threshold": engine.cfg.get("RF_DECISION_THRESHOLD"),
                "lstm_zero_day_threshold": engine.cfg.get("LSTM_ZERO_DAY_THRESHOLD"),
                "autoencoder_threshold": engine.ae_threshold,
                "isolation_forest_threshold": engine.if_threshold,
                "sequence_length": engine.cfg.get("LSTM_SEQUENCE_LENGTH"),
            },
        })

    @app.route("/predict", methods=["POST"])
    def predict_route():
        if engine is None:
            return jsonify({"error": f"models not loaded: {load_error}"}), 503
        payload = request.get_json(force=True, silent=True)
        if payload is None:
            return jsonify({"error": "invalid or missing JSON body"}), 400
        single_object = isinstance(payload, dict) and "rows" not in payload
        rows = payload["rows"] if isinstance(payload, dict) and "rows" in payload else payload
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list) or not rows:
            return jsonify({"error": "expected a JSON object, or {'rows': [...]}, or a list of flow objects"}), 400

        try:
            raw_df = pd.DataFrame(rows)
            decisions = engine.predict(raw_df)
        except KeyError as e:
            return jsonify({"error": f"missing required feature column: {e}"}), 400
        except Exception as e:  # noqa: BLE001
            return jsonify({"error": f"inference failed: {e}"}), 500

        results = []
        for decision, raw_row in zip(decisions, rows):
            source_id = raw_row.get("IPV4_SRC_ADDR", "unknown")
            target_id = raw_row.get("IPV4_DST_ADDR")
            mitre_tactic = (decision.get("mitre") or {}).get("tactic")
            ips_result = rre.process_adaptive_closed_loop_ips(
                decision, source_id=source_id, target_id=target_id,
                mitre_tactic=mitre_tactic,
                shap_top_features=decision.get("shap_top_features"),
                base_threshold=engine.cfg.get("RF_DECISION_THRESHOLD", 0.5),
            )

            # ---- IPS enforcement: the existing risk/adaptive response
            # engine's `response.action` remains the sole source of truth.
            # This call only translates a BLOCK-class action into a real
            # Windows Firewall rule (see ips_enforcer.py); it never
            # introduces a second decision path.
            ips_enforcement = ips_enforcer.maybe_enforce(
                ips_result.get("response"), source_id, request_id=ips_result.get("request_id"))
            if ips_enforcement.get("enforced"):
                CAPTURE_STATE["ips_blocks_enforced"] += 1

            flow_response = build_flow_response(decision, ips_result, raw_row, ips_enforcement)
            results.append(flow_response)

            with ALERTS_LOCK:
                # Store the FULL flow_response (models, explainability.top_features,
                # mitre, adaptive, zero_day, traffic, etc.) instead of a trimmed
                # subset. The frontend's Explainability page needs these nested
                # fields to render a SHAP/model breakdown for an alert selected
                # from Live Monitoring or the Alerts page -- previously this
                # data was computed here and then discarded before /alerts ever
                # saw it, so nothing but the Threat Detection page's own one-off
                # /predict call could ever populate Explainability.
                alert_entry = dict(flow_response)
                alert_entry["id"] = str(uuid.uuid4())
                # Flat convenience fields kept at top level for existing
                # frontend code (Dashboard, LiveMonitoring, Alerts) that reads
                # alert.source_ip / alert.timestamp / alert.is_zero_day etc.
                # directly rather than through the nested traffic/zero_day objects.
                alert_entry["timestamp"] = flow_response["traffic"]["timestamp"]
                alert_entry["source_ip"] = flow_response["traffic"]["source_ip"]
                alert_entry["destination_ip"] = flow_response["traffic"]["destination_ip"]
                alert_entry["source_port"] = flow_response["traffic"]["source_port"]
                alert_entry["destination_port"] = flow_response["traffic"]["destination_port"]
                alert_entry["protocol"] = flow_response["traffic"]["protocol"]
                alert_entry["is_zero_day"] = flow_response["zero_day"]["is_zero_day"]
                ALERTS.append(alert_entry)
            if flow_response["is_attack"]:
                CAPTURE_STATE["threats_detected"] += 1
            CAPTURE_STATE["flows_analyzed"] += 1

        return safe_jsonify(results[0] if single_object else results)

    @app.route("/alerts", methods=["GET"])
    def alerts_route():
        limit = request.args.get("limit", default=50, type=int)
        with ALERTS_LOCK:
            recent = list(ALERTS)[-limit:]
        return safe_jsonify(list(reversed(recent)))

    @app.route("/metrics", methods=["GET"])
    def metrics_route():
        # Only real, already-computed metrics. This backend does not
        # retrain or recompute metrics -- if the notebook's evaluation
        # section exported a metrics file, surface it; otherwise say so
        # explicitly rather than fabricating numbers.
        metrics_path = os.path.join(export_dir, "evaluation_metrics.json")
        if os.path.exists(metrics_path):
            import json
            return safe_jsonify(json.load(open(metrics_path)))
        return jsonify({
            "available": False,
            "reason": "No evaluation_metrics.json found in the export directory. "
                      "Re-run the notebook's evaluation section (Section 28/30) "
                      "and export master_evaluation_matrix to make this endpoint live.",
        }), 200

    @app.route("/capture/status", methods=["GET"])
    def capture_status():
        return jsonify(CAPTURE_STATE)

    @app.route("/capture/start", methods=["POST"])
    def capture_start():
        try:
            from live_capture import start_capture
        except ImportError as e:
            return jsonify({"error": f"live_capture unavailable: {e}. "
                                      f"Npcap-compatible capture requires Windows + Npcap + scapy."}), 501
        payload = request.get_json(force=True, silent=True) or {}
        interface = payload.get("interface")
        try:
            start_capture(interface, engine, rre, CAPTURE_STATE, ALERTS, ALERTS_LOCK)
        except Exception as e:  # noqa: BLE001
            return jsonify({"error": str(e)}), 500
        return jsonify(CAPTURE_STATE)

    @app.route("/capture/stop", methods=["POST"])
    def capture_stop():
        try:
            from live_capture import stop_capture
        except ImportError as e:
            return jsonify({"error": f"live_capture unavailable: {e}"}), 501
        stop_capture()
        return jsonify(CAPTURE_STATE)

    @app.route("/capture/interfaces", methods=["GET"])
    def capture_interfaces():
        try:
            from live_capture import list_interfaces
        except ImportError as e:
            return jsonify({"error": f"live_capture unavailable: {e}"}), 501
        return jsonify(list_interfaces())

    # ------------------------------------------------------------------
    # IPS enforcement endpoints (Sections 9-11 of the master prompt).
    # These call ips_enforcer.py directly; the existing risk/adaptive
    # engine (rre.process_adaptive_closed_loop_ips) remains the sole
    # automatic trigger -- these routes are for manual/administrative
    # block/unblock and for inspecting current state.
    # ------------------------------------------------------------------
    @app.route("/ips/block", methods=["POST"])
    def ips_block():
        payload = request.get_json(force=True, silent=True) or {}
        ip = payload.get("ip")
        if not ip:
            return jsonify({"error": "Missing required field: 'ip'"}), 400
        result = ips_enforcer.block_ip(
            ip, reason=payload.get("reason"), duration_seconds=payload.get("duration_seconds"),
            source="manual_api")
        reason = result.get("reason") or ""
        status_code = 200 if result.get("enforced") else 422
        if any(s in reason for s in ("not a valid", "must be a non-empty", "Refusing to block")):
            status_code = 400
        return jsonify(result), status_code

    @app.route("/ips/unblock", methods=["POST"])
    def ips_unblock():
        payload = request.get_json(force=True, silent=True) or {}
        ip = payload.get("ip")
        if not ip:
            return jsonify({"error": "Missing required field: 'ip'"}), 400
        result = ips_enforcer.unblock_ip(ip)
        return jsonify(result), 200

    @app.route("/ips/blocked", methods=["GET"])
    def ips_blocked():
        return jsonify(ips_enforcer.list_blocked())

    @app.route("/ips/status", methods=["GET"])
    def ips_status():
        return jsonify(ips_enforcer.status())

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=5000, debug=False)
