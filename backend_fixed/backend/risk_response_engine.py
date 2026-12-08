"""
risk_response_engine.py
=========================
Standalone module containing the EXISTING closed-loop risk / adaptive
response / concept-drift / temporal-escalation / attack-memory / decision-
path-reliability engine, extracted VERBATIM from the notebook (IDPS.ipynb,
the "Closed-Loop Calibrated IPS / Response Engine" through "FINAL UPGRADE:
Concept Drift, Adaptive Runtime Thresholding, Temporal Threat Escalation"
sections). No detection or risk logic has been altered, added, or removed --
this file only concatenates the existing cells into an importable module so
app.py can use them outside the notebook.

Public entry point used by app.py:
    process_adaptive_closed_loop_ips(decision, source_id, ...) -> dict
    (plus ids_evidence_adapter, map_to_mitre-consumers, and the module-level
    singleton engines instantiated below: DECISION_REGISTRY,
    PATH_FPR_CALIBRATOR, PATH_RELIABILITY_ENGINE, ATTACK_MEMORY_ENGINE,
    ACTION_EXECUTOR, CONCEPT_DRIFT_ENGINE, TEMPORAL_ESCALATION_ENGINE,
    ADAPTIVE_THRESHOLD_ENGINE, ADAPTIVE_RESPONSE_CONFIG, MONITORING_ENGINE).

Do not hand-edit; regenerate from the notebook if the risk/response cells
change.
"""
import numpy as np
import pandas as pd

# ----- from notebook cell 67 -----
# ============================================================
# NEW: CLOSED-LOOP CALIBRATED IPS MODULE
# ============================================================
# ADDITIVE ONLY. Does not alter hybrid_decide(), model training,
# thresholds, or any existing evaluation/metrics code above.
# ============================================================

import uuid
from enum import IntEnum
from datetime import datetime, timezone, timedelta  # FIX (numerical audit): `timedelta` was missing here even though TemporalThreatEscalationEngine._window_events() (Section 106) calls it -- this raised NameError the first time a time-windowed escalation check ran. See AUDIT_REPORT.md.


# NEW: IDS EVIDENCE ADAPTER
# ------------------------------------------------------------
# Wraps the EXISTING hybrid_decide() output (Cell "Hybrid Decision
# Engine") into the standardized evidence dictionary consumed by the
# new IPS layer. This performs NO detection logic of its own -- it
# only reads values hybrid_decide() already computed:
#   reconstruction_error / ae_flagged / if_score / if_flagged /
#   rf_probability / predicted_class_idx / lstm_probability /
#   status / confidence
# plus the MITRE tactic already produced by the existing map_to_mitre().
def ids_evidence_adapter(decision: dict, source_id, mitre_tactic=None,
                          decision_id=None) -> dict:
    """
    decision     : dict returned by the EXISTING hybrid_decide() -- unchanged.
    source_id    : caller-supplied identifier for the flow/session
                   (e.g. IPV4_SRC_ADDR, or a composite session key).
    mitre_tactic : optional, taken from the EXISTING map_to_mitre() output
                   for this flow (Cell "MITRE ATT&CK Mapping").
    decision_id  : optional external id; a UUID is generated if omitted.
    """
    ae_flag = bool(decision.get("ae_flagged", False))
    if_flag = bool(decision.get("if_flagged", False)) if decision.get("if_score") is not None else None

    # RF only actually runs on the non-anomalous branch of hybrid_decide().
    # On the anomalous branch, decision["rf_probability"] is None, meaning
    # "RF was not consulted for this flow" -- NOT "RF said benign".
    rf_flag = None
    if decision.get("rf_probability") is not None and decision.get("predicted_class_idx") is not None:
        rf_flag = bool(decision["predicted_class_idx"] == 1)

    # LSTM only runs on the anomalous branch. lstm_flag mirrors the exact
    # LSTM_ZERO_DAY_THRESHOLD comparison hybrid_decide() itself already
    # used to set status == "ZERO_DAY" -- no new threshold is introduced.
    lstm_flag = None
    if decision.get("lstm_probability") is not None:
        lstm_flag = bool(decision["status"] == "ZERO_DAY")

    evidence = {
        "decision_id": decision_id or str(uuid.uuid4()),
        "source_id": source_id,
        "status": decision.get("status"),
        "confidence": decision.get("confidence"),

        "rf_probability": decision.get("rf_probability"),
        "ae_score": decision.get("reconstruction_error"),
        "if_score": decision.get("if_score"),
        "lstm_probability": decision.get("lstm_probability"),

        "rf_flag": rf_flag,
        "ae_flag": ae_flag,
        "if_flag": if_flag,
        "lstm_flag": lstm_flag,

        "model_agreement_count": None,  # filled below
        "decision_path": None,          # filled below
        "mitre_tactic": mitre_tactic,
    }
    evidence["model_agreement_count"] = compute_model_agreement_count(evidence)
    evidence["decision_path"] = compute_decision_path(evidence)
    return evidence


# NEW: DECISION PATH IDENTIFIER  (+ MODEL AGREEMENT COUNT)
def compute_model_agreement_count(evidence: dict) -> int:
    flags = [evidence["rf_flag"], evidence["ae_flag"], evidence["if_flag"], evidence["lstm_flag"]]
    return sum(1 for f in flags if f is True)


def compute_decision_path(evidence: dict) -> str:
    """RF_ONLY / IF_ONLY / RF_AE / RF_AE_IF / RF_AE_IF_LSTM / ... -- which
    EXISTING detection mechanisms independently flagged this flow."""
    parts = []
    if evidence["rf_flag"]:
        parts.append("RF")
    if evidence["ae_flag"]:
        parts.append("AE")
    if evidence["if_flag"]:
        parts.append("IF")
    if evidence["lstm_flag"]:
        parts.append("LSTM")
    return "_".join(parts) if parts else "NONE_BENIGN"


# ----- from notebook cell 68 -----
# NEW: PATH-SPECIFIC FPR CALIBRATOR
# ------------------------------------------------------------
# A CLOSED-LOOP, production-time false-positive-rate estimate PER
# decision_path (e.g. "RF_AE_IF"). Entirely separate from -- and does
# NOT read or modify -- the existing static evaluation FPR
# (calculate_fpr() / compute_metrics() / bootstrap_ci() in Section 21 /
# "BOOTSTRAP CONFIDENCE INTERVALS"). Those remain untouched.
class PathFPRCalibrator:
    """
    method="beta_bernoulli" (default): Beta(alpha, beta) conjugate update.
        historical_fpr = alpha / (alpha + beta)
        on outcome: alpha += 1 if false_positive else beta += 1
    method="ewma": exponentially weighted moving average.
        fpr[t+1] = (1 - decay) * fpr[t] + decay * outcome
    """
    def __init__(self, method: str = "beta_bernoulli",
                 prior_alpha: float = 1.0, prior_beta: float = 1.0,
                 ewma_decay: float = 0.1, ewma_init: float = 0.05):
        assert method in ("beta_bernoulli", "ewma")
        self.method = method
        self.prior_alpha = prior_alpha
        self.prior_beta = prior_beta
        self.ewma_decay = ewma_decay
        self.ewma_init = ewma_init
        self._state = {}
        self._n_updates = {}

    def _init_path(self, path: str):
        if path not in self._state:
            if self.method == "beta_bernoulli":
                self._state[path] = {"alpha": self.prior_alpha, "beta": self.prior_beta}
            else:
                self._state[path] = {"fpr": self.ewma_init}
            self._n_updates[path] = 0

    def get_fpr(self, path: str) -> float:
        self._init_path(path)
        s = self._state[path]
        if self.method == "beta_bernoulli":
            return s["alpha"] / (s["alpha"] + s["beta"])
        return s["fpr"]

    def update(self, path: str, was_false_positive: bool) -> float:
        """historical_fpr_for_this_path[t+1] = update(historical_fpr_for_this_path[t], outcome)"""
        self._init_path(path)
        s = self._state[path]
        outcome = 1.0 if was_false_positive else 0.0
        if self.method == "beta_bernoulli":
            if was_false_positive:
                s["alpha"] += 1.0
            else:
                s["beta"] += 1.0
        else:
            s["fpr"] = (1 - self.ewma_decay) * s["fpr"] + self.ewma_decay * outcome
        self._n_updates[path] += 1
        return self.get_fpr(path)

    def n_updates(self, path: str) -> int:
        return self._n_updates.get(path, 0)

    def snapshot(self) -> dict:
        return {p: {"historical_fpr": self.get_fpr(p), "n_updates": self._n_updates.get(p, 0)}
                for p in self._state}


PATH_FPR_CALIBRATOR = PathFPRCalibrator(method="beta_bernoulli")


# ----- from notebook cell 69 -----
# NEW: RESPONSE ACTION LEVELS
class ResponseAction(IntEnum):
    LOG_ONLY = 0
    THROTTLE = 1
    QUARANTINE_TIMED = 2
    HARD_BLOCK = 3

ACTION_ORDER = [ResponseAction.LOG_ONLY, ResponseAction.THROTTLE,
                ResponseAction.QUARANTINE_TIMED, ResponseAction.HARD_BLOCK]


# NEW: COST-WEIGHTED RESPONSE SELECTOR
# cost_of_wrongly_applying(action)      : cost if `action` lands on a benign flow
# cost_of_insufficient_response(action) : cost if `action` is too weak for a real attack
# These are illustrative starting weights (LOG_ONLY: cheap-if-wrong / expensive-if-attack;
# HARD_BLOCK: opposite) -- tune to the deployment's actual operational costs.
COST_OF_WRONGLY_APPLYING = {
    ResponseAction.LOG_ONLY: 0.0,
    ResponseAction.THROTTLE: 2.0,
    ResponseAction.QUARANTINE_TIMED: 6.0,
    ResponseAction.HARD_BLOCK: 12.0,
}
COST_OF_INSUFFICIENT_RESPONSE = {
    ResponseAction.LOG_ONLY: 10.0,
    ResponseAction.THROTTLE: 6.0,
    ResponseAction.QUARANTINE_TIMED: 2.0,
    ResponseAction.HARD_BLOCK: 0.0,
}
W_FP = 1.0
W_FN = 1.0

# Mild severity nudge from the EXISTING MITRE tactic already attached to the
# flow (Cell "MITRE ATT&CK Mapping") -- read-only use of an existing output.
MITRE_TACTIC_SEVERITY_BOOST = {
    "Impact": 0.15, "Command and Control": 0.15, "Credential Access": 0.10,
    "Initial Access": 0.10, "Discovery": 0.0,
}


def estimate_state_probabilities(evidence: dict, historical_fpr: float) -> tuple:
    """
    Returns (p_false_positive, p_missed_attack) for the CURRENT evidence,
    derived only from values the existing IDS already produced
    (confidence, model_agreement_count, mitre_tactic) plus the
    path-specific historical_fpr from PathFPRCalibrator. Does not read or
    alter any existing static evaluation metric.
    """
    confidence = evidence.get("confidence")
    confidence = 0.5 if confidence is None else float(confidence)
    agreement = evidence.get("model_agreement_count") or 0

    agreement_damp = max(0.25, 1.0 - 0.2 * agreement)
    p_fp = min(0.95, max(0.01, 0.5 * historical_fpr + 0.5 * (1 - confidence) * agreement_damp))

    boost = MITRE_TACTIC_SEVERITY_BOOST.get(evidence.get("mitre_tactic"), 0.0)
    p_missed = min(0.95, max(0.01, (1 - confidence) * (1 - 0.15 * agreement) + boost))

    return p_fp, p_missed


# NEW: FORMAL RESPONSE SEVERITY SELECTOR (cost-weighted argmin)
def select_response_action(evidence: dict, fpr_calibrator: "PathFPRCalibrator") -> dict:
    """
    severity = f(status, confidence, model_agreement_count, mitre_tactic,
                 historical_fpr_for_this_path)

    Cost(action|state) = w_fp * P(false_positive|state) * cost_of_wrongly_applying(action)
                        + w_fn * P(missed_attack|state)  * cost_of_insufficient_response(action)

    action = argmin(expected_cost). Fully explainable -- every term is
    returned alongside the selection for logging.
    """
    path = evidence["decision_path"]
    historical_fpr = fpr_calibrator.get_fpr(path)
    p_fp, p_missed = estimate_state_probabilities(evidence, historical_fpr)

    costs = {}
    for action in ACTION_ORDER:
        costs[action] = (W_FP * p_fp * COST_OF_WRONGLY_APPLYING[action]
                          + W_FN * p_missed * COST_OF_INSUFFICIENT_RESPONSE[action])

    # A purely benign flow with zero model agreement is never escalated
    # above LOG_ONLY, regardless of cost-function noise.
    if evidence.get("status") == "NORMAL" and evidence.get("model_agreement_count", 0) == 0:
        best_action = ResponseAction.LOG_ONLY
    else:
        best_action = min(costs, key=costs.get)

    return {
        "selected_action": best_action,
        "expected_costs": {a.name: round(c, 4) for a, c in costs.items()},
        "p_false_positive": p_fp,
        "p_missed_attack": p_missed,
        "historical_fpr_used": historical_fpr,
        "decision_path": path,
    }


# ----- from notebook cell 70 -----
# NEW: DECISION REGISTRY  (clean state-machine design)
class DecisionState:
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    MONITORING = "MONITORING"
    CONFIRMED = "CONFIRMED"
    DOWNGRADED = "DOWNGRADED"
    REVERSED = "REVERSED"
    EXPIRED = "EXPIRED"


_ALLOWED_TRANSITIONS = {
    DecisionState.PENDING:     {DecisionState.ACTIVE, DecisionState.EXPIRED},
    DecisionState.ACTIVE:      {DecisionState.MONITORING, DecisionState.EXPIRED},
    DecisionState.MONITORING:  {DecisionState.CONFIRMED, DecisionState.DOWNGRADED,
                                 DecisionState.REVERSED, DecisionState.EXPIRED},
    DecisionState.CONFIRMED:   set(),
    DecisionState.DOWNGRADED:  {DecisionState.MONITORING, DecisionState.CONFIRMED,
                                 DecisionState.REVERSED, DecisionState.EXPIRED},
    DecisionState.REVERSED:    set(),
    DecisionState.EXPIRED:     set(),
}


class DecisionRegistry:
    """Every IPS action creates one unique decision record here."""
    def __init__(self):
        self._records = {}

    def create(self, evidence: dict, action_choice: dict) -> dict:
        decision_id = evidence["decision_id"]
        record = {
            "decision_id": decision_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_id": evidence["source_id"],
            "status": evidence["status"],
            "confidence": evidence["confidence"],
            "decision_path": evidence["decision_path"],
            "model_agreement_count": evidence["model_agreement_count"],
            "historical_fpr": action_choice["historical_fpr_used"],
            "original_action": action_choice["selected_action"],
            "current_action": action_choice["selected_action"],
            "selected_action": action_choice["selected_action"],
            "expected_costs": action_choice["expected_costs"],
            "state": DecisionState.PENDING,
            "monitoring": None,
            "verification": None,
            "history": [],
        }
        self._records[decision_id] = record
        return record

    def get(self, decision_id):
        return self._records[decision_id]

    def transition(self, decision_id, new_state, note=None):
        record = self._records[decision_id]
        old_state = record["state"]
        if new_state != old_state and new_state not in _ALLOWED_TRANSITIONS.get(old_state, set()):
            raise ValueError(f"Illegal transition {old_state} -> {new_state} for decision {decision_id}")
        record["state"] = new_state
        record["history"].append({
            "from": old_state, "to": new_state,
            "at": datetime.now(timezone.utc).isoformat(), "note": note,
        })
        return record


DECISION_REGISTRY = DecisionRegistry()


# ----- from notebook cell 71 -----
# NEW: ACTION EXECUTOR
# ------------------------------------------------------------
# Actions are SIMULATED / abstracted by default -- no real firewall, SDN
# controller, or network-blocking command is ever issued unless
# `live_enforcement=True` AND the corresponding `_enforce_*` integration
# is implemented (currently left as NotImplementedError, isolated behind
# this class so nothing dangerous can run by accident).
class ActionExecutor:
    def __init__(self, live_enforcement: bool = False):
        self.live_enforcement = live_enforcement
        self.execution_log = []

    def execute(self, decision_id, source_id, action: "ResponseAction"):
        handler = {
            ResponseAction.LOG_ONLY: self._log_only,
            ResponseAction.THROTTLE: self._throttle,
            ResponseAction.QUARANTINE_TIMED: self._quarantine_timed,
            ResponseAction.HARD_BLOCK: self._hard_block,
        }[action]
        result = handler(source_id)
        entry = {"decision_id": decision_id, "source_id": source_id,
                  "action": action.name, "result": result,
                  "at": datetime.now(timezone.utc).isoformat()}
        self.execution_log.append(entry)
        return entry

    def _log_only(self, source_id):
        return {"effect": "logged", "live": False}

    def _throttle(self, source_id):
        if self.live_enforcement:
            raise NotImplementedError("Connect to a real rate-limiter / SDN controller here.")
        return {"effect": f"simulated: rate-limit source {source_id}", "live": False}

    def _quarantine_timed(self, source_id, duration_seconds: int = 300):
        if self.live_enforcement:
            raise NotImplementedError("Connect to a real quarantine VLAN / ACL controller here.")
        return {"effect": f"simulated: quarantine source {source_id} for {duration_seconds}s", "live": False}

    def _hard_block(self, source_id):
        if self.live_enforcement:
            raise NotImplementedError("Connect to a real firewall / SDN drop-rule controller here.")
        return {"effect": f"simulated: hard-block source {source_id}", "live": False}


ACTION_EXECUTOR = ActionExecutor(live_enforcement=False)


# ----- from notebook cell 72 -----
# NEW: MONITORING ENGINE
# ------------------------------------------------------------
# After an action is executed, watch either N subsequent flows from the
# same source/session (mode="count", the default -- fits this notebook's
# batch/session-oriented data best) or a wall-clock window (mode="time").
class MonitoringEngine:
    def __init__(self, mode: str = "count", window_size: int = 5, window_seconds: int = 60):
        assert mode in ("count", "time")
        self.mode = mode
        self.window_size = window_size
        self.window_seconds = window_seconds
        self._windows = {}

    def start(self, decision_id, source_id):
        self._windows[decision_id] = {
            "source_id": source_id,
            "started_at": datetime.now(timezone.utc),
            "mode": self.mode,
            "window_size": self.window_size,
            "window_seconds": self.window_seconds,
            "collected_evidence": [],
            "repeat_flag_count": 0,
        }
        return self._windows[decision_id]

    def collect(self, decision_id, evidence: dict):
        """Feed the next flow's IDS evidence from the SAME source into the window."""
        w = self._windows[decision_id]
        w["collected_evidence"].append(evidence)
        if evidence.get("model_agreement_count", 0) > 0:
            w["repeat_flag_count"] += 1
        return w

    def is_closed(self, decision_id) -> bool:
        w = self._windows[decision_id]
        if self.mode == "count":
            return len(w["collected_evidence"]) >= w["window_size"]
        elapsed = (datetime.now(timezone.utc) - w["started_at"]).total_seconds()
        return elapsed >= w["window_seconds"]

    def get(self, decision_id):
        return self._windows[decision_id]


MONITORING_ENGINE = MonitoringEngine(mode="count", window_size=5)


# ----- from notebook cell 73 -----
# NEW: DELAYED LSTM VERIFIER
# ------------------------------------------------------------
# Reuses the EXISTING trained `lstm_model` / `build_sequences()` /
# `predict_lstm_probabilities()` (Cell "LSTM", also used in Section 28)
# completely unchanged. No new LSTM is created or trained. Only its ROLE
# is extended: it is invoked a SECOND time, after the monitoring window
# closes, on the subsequent flows collected for this decision_id.
def delayed_lstm_verify(monitored_df: pd.DataFrame, feature_matrix: np.ndarray,
                         lstm_model, config: "Config", order_col=None):
    """
    monitored_df / feature_matrix : the flows collected during the
        monitoring window, preprocessed the SAME way as the rest of the
        pipeline (e.g. via the existing Preprocessor.transform()).
    Returns secondary_confidence in [0, 1], or None if there isn't yet a
    full LSTM_SEQUENCE_LENGTH window of data to verify against.
    """
    if lstm_model is None or len(feature_matrix) < config.LSTM_SEQUENCE_LENGTH:
        return None
    X_seq, idx_seq = build_sequences(monitored_df, feature_matrix,
                                      config.LSTM_SESSION_KEY_COLUMNS, order_col,
                                      config.LSTM_SEQUENCE_LENGTH, stride=1)
    if len(X_seq) == 0:
        return None
    scores = predict_lstm_probabilities(lstm_model, X_seq, config.DEVICE, config.LSTM_BATCH_SIZE)
    return float(np.mean(scores))


# ----- from notebook cell 74 -----
# NEW: REVERSAL / ROLLBACK STATE MACHINE
_DOWNGRADE_MAP = {
    ResponseAction.HARD_BLOCK: ResponseAction.QUARANTINE_TIMED,
    ResponseAction.QUARANTINE_TIMED: ResponseAction.THROTTLE,
    ResponseAction.THROTTLE: ResponseAction.LOG_ONLY,
    ResponseAction.LOG_ONLY: ResponseAction.LOG_ONLY,
}


def reversal_decision(current_action: "ResponseAction", secondary_confidence,
                       repeat_flag_count: int, reversal_threshold: float = 0.4,
                       full_reverse_threshold: float = 0.15) -> dict:
    """
    if secondary_confidence < reversal_threshold AND no_repeat_flags_in_window:
        downgrade / reverse the previous action.

    Returns a dict with the corrected_action and a machine-readable reason;
    the caller (close_the_loop) logs decision_id / original_action /
    corrected_action / secondary_confidence / repeat_flags / reason.
    """
    if secondary_confidence is None:
        return {"corrected_action": current_action,
                "reason": "insufficient_sequence_data_no_reversal",
                "outcome": "CONFIRMED"}

    no_repeat_flags = repeat_flag_count == 0

    if secondary_confidence < full_reverse_threshold and no_repeat_flags:
        return {"corrected_action": ResponseAction.LOG_ONLY,
                "reason": "very_low_secondary_confidence_and_no_repeat_flags",
                "outcome": "REVERSED"}

    if secondary_confidence < reversal_threshold and no_repeat_flags:
        corrected = _DOWNGRADE_MAP[current_action]
        return {"corrected_action": corrected,
                "reason": "low_secondary_confidence_and_no_repeat_flags",
                "outcome": "DOWNGRADED" if corrected != current_action else "CONFIRMED"}

    return {"corrected_action": current_action,
            "reason": "secondary_evidence_supports_original_action",
            "outcome": "CONFIRMED"}


# ----- from notebook cell 75 -----
# NEW: CLOSED-LOOP FEEDBACK UPDATE
def close_the_loop(decision_id, registry: "DecisionRegistry", fpr_calibrator: "PathFPRCalibrator",
                    reversal_result: dict) -> dict:
    """
    On CONFIRMED / REVERSED / DOWNGRADED, feed the outcome back into the
    path-specific FPR calibrator so future severity selection for THIS
    decision_path is influenced by production outcomes. This is what
    closes the loop. The existing static evaluation FPR is never read or
    written by this function.
    """
    record = registry.get(decision_id)
    path = record["decision_path"]
    outcome = reversal_result["outcome"]
    was_false_positive = outcome in ("REVERSED", "DOWNGRADED")

    new_fpr = fpr_calibrator.update(path, was_false_positive=was_false_positive)

    record["current_action"] = reversal_result["corrected_action"]
    record["verification"] = {
        "outcome": outcome,
        "original_action": record["original_action"].name,
        "corrected_action": reversal_result["corrected_action"].name,
        "secondary_confidence": record.get("monitoring", {}).get("secondary_confidence")
                                  if record.get("monitoring") else None,
        "repeat_flags": record.get("monitoring", {}).get("repeat_flag_count")
                                  if record.get("monitoring") else None,
        "reason_for_reversal": reversal_result["reason"],
        "updated_historical_fpr": new_fpr,
    }
    registry.transition(decision_id, outcome, note=reversal_result["reason"])
    return record


# ----- from notebook cell 76 -----
# NEW: END-TO-END CLOSED-LOOP IPS ORCHESTRATOR (integration, Step 15)
def process_flow_ips(decision: dict, source_id, mitre_tactic=None,
                      registry: "DecisionRegistry" = None,
                      fpr_calibrator: "PathFPRCalibrator" = None,
                      executor: "ActionExecutor" = None):
    """
    Steps 1-9 for ONE flow: adapt existing IDS evidence -> select a
    cost-weighted response -> execute it (simulated) -> register it and
    start its monitoring window.

    `decision` is exactly the dict returned by the EXISTING hybrid_decide()
    -- nothing about that call changes.
    """
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR
    executor = executor or ACTION_EXECUTOR

    evidence = ids_evidence_adapter(decision, source_id, mitre_tactic=mitre_tactic)
    action_choice = select_response_action(evidence, fpr_calibrator)
    record = registry.create(evidence, action_choice)

    registry.transition(record["decision_id"], DecisionState.ACTIVE, note="action selected")
    executor.execute(record["decision_id"], source_id, action_choice["selected_action"])
    registry.transition(record["decision_id"], DecisionState.MONITORING,
                         note="response executed, monitoring window opened")
    MONITORING_ENGINE.start(record["decision_id"], source_id)

    return record, evidence, action_choice


def close_monitoring_and_verify(decision_id, monitored_df, monitored_feature_matrix,
                                 subsequent_evidence_list, lstm_model, config: "Config",
                                 order_col=None, registry: "DecisionRegistry" = None,
                                 fpr_calibrator: "PathFPRCalibrator" = None):
    """
    Steps 10-13 for ONE decision_id once its monitoring window has
    collected subsequent flows from the same source/session:
      - feed each subsequent flow's IDS evidence into the monitoring window
      - re-run the EXISTING lstm_model as a delayed verifier over the
        subsequent sequence data
      - apply the reversal/rollback state machine
      - feed the CONFIRMED/REVERSED/DOWNGRADED outcome back into the
        path-specific FPR calibrator (closing the loop)
    """
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR

    for ev in subsequent_evidence_list:
        MONITORING_ENGINE.collect(decision_id, ev)
    window = MONITORING_ENGINE.get(decision_id)

    secondary_confidence = delayed_lstm_verify(monitored_df, monitored_feature_matrix,
                                                lstm_model, config, order_col=order_col)

    record = registry.get(decision_id)
    record["monitoring"] = {
        "n_subsequent_flows_observed": len(window["collected_evidence"]),
        "repeat_flag_count": window["repeat_flag_count"],
        "secondary_confidence": secondary_confidence,
    }

    reversal_result = reversal_decision(record["current_action"], secondary_confidence,
                                         window["repeat_flag_count"])

    return close_the_loop(decision_id, registry, fpr_calibrator, reversal_result)


# ----- from notebook cell 81 -----
# ============================================================
# NEW: DYNAMIC DECISION-PATH RELIABILITY ENGINE
# ============================================================
# Tracks, per decision_path, a reliability score in [0, 1] combining:
#   - historical FPR (REUSED from the existing PathFPRCalibrator, not
#     recomputed independently)
#   - historical accuracy (confirmed attacks vs false alarms observed
#     through the existing closed-loop verification)
#   - model agreement (from the existing evidence["model_agreement_count"])
#   - confidence stability (variance of recent hybrid_decide() confidences)
#   - a sample-size shrinkage factor so that paths with few observations
#     are pulled toward a neutral prior instead of reporting a falsely
#     high (or low) reliability.
import math
from collections import deque


class DecisionPathReliabilityEngine:
    def __init__(self, fpr_calibrator: "PathFPRCalibrator",
                 min_samples_for_full_confidence: int = 30,
                 recent_window: int = 50,
                 weights=None, neutral_prior: float = 0.5):
        """
        fpr_calibrator : the EXISTING PathFPRCalibrator instance -- historical
                          FPR is read from it, never recomputed here.
        weights         : dict with keys
                          {"fpr", "accuracy", "agreement", "stability", "sample"}
                          summing to 1.0 (renormalized if not). Configurable.
        """
        self.fpr_calibrator = fpr_calibrator
        self.min_samples_for_full_confidence = min_samples_for_full_confidence
        self.recent_window = recent_window
        self.neutral_prior = neutral_prior
        self.weights = weights or {
            "fpr": 0.30, "accuracy": 0.25, "agreement": 0.20,
            "stability": 0.15, "sample": 0.10,
        }
        w_sum = sum(self.weights.values()) or 1.0
        self.weights = {k: v / w_sum for k, v in self.weights.items()}

        self._n_decisions = {}
        self._n_confirmed_attacks = {}
        self._n_false_alarms = {}
        self._recent_agreement = {}     # path -> deque of model_agreement_count/4
        self._recent_confidence = {}    # path -> deque of confidence values

    def _ensure(self, path):
        if path not in self._n_decisions:
            self._n_decisions[path] = 0
            self._n_confirmed_attacks[path] = 0
            self._n_false_alarms[path] = 0
            self._recent_agreement[path] = deque(maxlen=self.recent_window)
            self._recent_confidence[path] = deque(maxlen=self.recent_window)

    def observe_decision(self, path: str, model_agreement_count: int, confidence):
        """Call once per NEW decision on this path (independent of outcome)."""
        self._ensure(path)
        self._n_decisions[path] += 1
        self._recent_agreement[path].append(min(1.0, (model_agreement_count or 0) / 4.0))
        if confidence is not None:
            self._recent_confidence[path].append(float(confidence))

    def observe_outcome(self, path: str, confirmed_attack: bool, false_alarm: bool):
        """Call once a decision on this path has been VERIFIED (production
        monitoring outcome only -- see leakage warning in the Closed-Loop
        Feedback Engine v2 cell below)."""
        self._ensure(path)
        if confirmed_attack:
            self._n_confirmed_attacks[path] += 1
        if false_alarm:
            self._n_false_alarms[path] += 1

    def _historical_accuracy(self, path: str):
        self._ensure(path)
        total_verified = self._n_confirmed_attacks[path] + self._n_false_alarms[path]
        if total_verified == 0:
            return None
        return self._n_confirmed_attacks[path] / total_verified

    def _confidence_stability(self, path: str):
        self._ensure(path)
        vals = list(self._recent_confidence[path])
        if len(vals) < 2:
            return None
        mean = sum(vals) / len(vals)
        variance = sum((v - mean) ** 2 for v in vals) / len(vals)
        std = math.sqrt(variance)
        # stability in [0,1]: 0 std -> 1.0 (perfectly stable), std>=0.5 -> 0.0
        return max(0.0, 1.0 - min(1.0, std / 0.5))

    def _sample_reliability_factor(self, path: str):
        self._ensure(path)
        n = self._n_decisions[path]
        return min(1.0, n / max(1, self.min_samples_for_full_confidence))

    def reliability_score(self, path: str) -> dict:
        """
        reliability_score = weighted combination of:
            (1 - normalized_FPR) + historical_accuracy + model_agreement
            + confidence_stability + sufficient_sample_reliability
        Paths with insufficient history are shrunk toward `neutral_prior`
        via the sample_reliability_factor, so they never report a falsely
        high (or low) score from a handful of observations.
        """
        self._ensure(path)
        historical_fpr = self.fpr_calibrator.get_fpr(path)   # REUSED, not recomputed
        fpr_component = 1.0 - historical_fpr

        accuracy = self._historical_accuracy(path)
        accuracy_component = accuracy if accuracy is not None else self.neutral_prior

        agreement_vals = list(self._recent_agreement[path])
        agreement_component = (sum(agreement_vals) / len(agreement_vals)) if agreement_vals else self.neutral_prior

        stability = self._confidence_stability(path)
        stability_component = stability if stability is not None else self.neutral_prior

        sample_factor = self._sample_reliability_factor(path)

        raw_score = (self.weights["fpr"] * fpr_component
                     + self.weights["accuracy"] * accuracy_component
                     + self.weights["agreement"] * agreement_component
                     + self.weights["stability"] * stability_component)
        raw_score = min(1.0, max(0.0, raw_score))

        # Shrinkage toward neutral_prior when sample size is small --
        # prevents a path with 1-2 decisions from claiming near-1.0 or
        # near-0.0 reliability.
        shrunk_score = sample_factor * raw_score + (1 - sample_factor) * self.neutral_prior

        return {
            "reliability_score": shrunk_score,
            "raw_score": raw_score,
            "n_decisions": self._n_decisions[path],
            "n_confirmed_attacks": self._n_confirmed_attacks[path],
            "n_false_alarms": self._n_false_alarms[path],
            "historical_fpr": historical_fpr,
            "historical_accuracy": accuracy,
            "model_agreement_avg": agreement_component,
            "confidence_stability": stability_component,
            "sample_reliability_factor": sample_factor,
            "sufficient_sample": self._n_decisions[path] >= self.min_samples_for_full_confidence,
        }


PATH_RELIABILITY_ENGINE = DecisionPathReliabilityEngine(fpr_calibrator=PATH_FPR_CALIBRATOR)


# ----- from notebook cell 82 -----
# ============================================================
# NEW: MULTI-EVIDENCE DECISION ENGINE
# ============================================================
# Builds a single structured "evidence vector" out of everything the
# EXISTING pipeline already produces, plus the new reliability score.
# It performs NO new detection and does NOT retrain or re-score any model
# -- it only aggregates already-computed values for the downstream risk
# and response engines.
def build_evidence_vector(evidence: dict, reliability_engine: "DecisionPathReliabilityEngine",
                           shap_top_features=None, attack_severity: str = None,
                           asset_criticality: str = None, repeat_offense_count: int = 0) -> dict:
    """
    evidence            : output of the EXISTING ids_evidence_adapter()
    reliability_engine   : the NEW DecisionPathReliabilityEngine (reads, does not
                           mutate -- call reliability_engine.observe_decision()
                           separately, see the orchestrator cell below)
    shap_top_features    : optional, pass through the EXISTING SHAP output
                           (e.g. from explain_rf_local() in run_inference()) --
                           not recomputed here
    attack_severity       : optional override; if omitted, derived from
                           evidence["mitre_tactic"] by the Risk Engine below
    asset_criticality     : optional override; if omitted, defaults to "MEDIUM"
    repeat_offense_count  : optional, prior offense count for this source_id
    """
    path = evidence["decision_path"]
    reliability = reliability_engine.reliability_score(path)

    return {
        "decision_id": evidence["decision_id"],
        "source_id": evidence["source_id"],
        "status": evidence["status"],

        # Per-model evidence -- REUSED verbatim from the existing evidence dict
        "rf_probability": evidence.get("rf_probability"),
        "ae_score": evidence.get("ae_score"),
        "if_score": evidence.get("if_score"),
        "lstm_probability": evidence.get("lstm_probability"),

        "decision_path": path,
        "model_agreement_count": evidence.get("model_agreement_count"),
        "model_agreement_score": min(1.0, (evidence.get("model_agreement_count") or 0) / 4.0),

        "path_reliability_score": reliability["reliability_score"],
        "path_reliability_detail": reliability,
        "historical_fpr": reliability["historical_fpr"],

        "shap_top_features": shap_top_features,
        "mitre_tactic": evidence.get("mitre_tactic"),

        "attack_severity_override": attack_severity,
        "asset_criticality_override": asset_criticality,
        "repeat_offense_count": repeat_offense_count,

        "confidence": evidence.get("confidence"),
    }


# ----- from notebook cell 83 -----
# ============================================================
# NEW: ATTACK IMPACT AND RISK ENGINE
# ============================================================
class AttackSeverity:
    LOW, MEDIUM, HIGH, CRITICAL = "LOW", "MEDIUM", "HIGH", "CRITICAL"

class AssetCriticality:
    LOW, MEDIUM, HIGH, CRITICAL = "LOW", "MEDIUM", "HIGH", "CRITICAL"

_SEVERITY_WEIGHT = {AttackSeverity.LOW: 0.25, AttackSeverity.MEDIUM: 0.5,
                    AttackSeverity.HIGH: 0.75, AttackSeverity.CRITICAL: 1.0}
_CRITICALITY_WEIGHT = {AssetCriticality.LOW: 0.25, AssetCriticality.MEDIUM: 0.5,
                       AssetCriticality.HIGH: 0.75, AssetCriticality.CRITICAL: 1.0}

# Default severity-by-tactic map, derived from the EXISTING MITRE mapping's
# `tactic` field (Cell "MITRE ATT&CK Mapping") -- used only as a fallback
# when the caller does not supply an explicit attack_severity.
_MITRE_TACTIC_TO_SEVERITY = {
    "Impact": AttackSeverity.CRITICAL,
    "Command and Control": AttackSeverity.HIGH,
    "Credential Access": AttackSeverity.HIGH,
    "Initial Access": AttackSeverity.HIGH,
    "Discovery": AttackSeverity.MEDIUM,
}

# Optional, user-configurable: source_id / asset -> criticality. Left empty
# by default (falls back to MEDIUM); populate for a real deployment.
ASSET_CRITICALITY_MAP = {}

RISK_WEIGHTS = {
    "confidence": 0.30,
    "severity": 0.20,
    "criticality": 0.20,
    "reliability": 0.15,
    "agreement": 0.10,
    "repeat_behavior": 0.05,
}


def resolve_attack_severity(evidence_vector: dict) -> str:
    if evidence_vector.get("attack_severity_override"):
        return evidence_vector["attack_severity_override"]
    return _MITRE_TACTIC_TO_SEVERITY.get(evidence_vector.get("mitre_tactic"), AttackSeverity.MEDIUM)


def resolve_asset_criticality(evidence_vector: dict) -> str:
    if evidence_vector.get("asset_criticality_override"):
        return evidence_vector["asset_criticality_override"]
    return ASSET_CRITICALITY_MAP.get(evidence_vector.get("source_id"), AssetCriticality.MEDIUM)


def compute_risk_score(evidence_vector: dict) -> dict:
    """
    risk_score = f(detection_confidence, attack_severity, asset_criticality,
                    path_reliability, model_agreement, historical_behavior)

    Distinguishes e.g. a high-confidence attack on a low-value asset from a
    moderate-confidence attack on a critical asset via the criticality term.
    """
    confidence = evidence_vector.get("confidence")
    confidence = 0.5 if confidence is None else float(confidence)

    severity = resolve_attack_severity(evidence_vector)
    criticality = resolve_asset_criticality(evidence_vector)
    severity_w = _SEVERITY_WEIGHT[severity]
    criticality_w = _CRITICALITY_WEIGHT[criticality]

    reliability = evidence_vector.get("path_reliability_score", 0.5)
    agreement = evidence_vector.get("model_agreement_score", 0.0)

    repeat_count = evidence_vector.get("repeat_offense_count", 0) or 0
    repeat_behavior_w = min(1.0, repeat_count / 5.0)

    risk_score = (RISK_WEIGHTS["confidence"] * confidence
                  + RISK_WEIGHTS["severity"] * severity_w
                  + RISK_WEIGHTS["criticality"] * criticality_w
                  + RISK_WEIGHTS["reliability"] * reliability
                  + RISK_WEIGHTS["agreement"] * agreement
                  + RISK_WEIGHTS["repeat_behavior"] * repeat_behavior_w)
    risk_score = min(1.0, max(0.0, risk_score))

    return {
        "risk_score": risk_score,
        "attack_severity": severity,
        "asset_criticality": criticality,
        "components": {
            "confidence": confidence, "severity_weight": severity_w,
            "criticality_weight": criticality_w, "reliability": reliability,
            "agreement": agreement, "repeat_behavior_weight": repeat_behavior_w,
        },
    }


# ----- from notebook cell 84 -----
# ============================================================
# NEW: ADAPTIVE IPS RESPONSE ENGINE  (risk + reliability driven)
# ============================================================
# Uses the EXISTING ResponseAction enum (LOG_ONLY / THROTTLE /
# QUARANTINE_TIMED / HARD_BLOCK) -- no new action enum is introduced.
# This is an ADDITIONAL selection strategy alongside the existing
# cost-weighted `select_response_action()`; that function is left
# completely unmodified and remains usable on its own.
class AdaptiveResponseConfig:
    """All thresholds/weights are configurable fields on this object."""
    def __init__(self,
                 high_risk_threshold: float = 0.75,
                 medium_risk_threshold: float = 0.45,
                 low_risk_threshold: float = 0.20,
                 high_reliability_threshold: float = 0.70,
                 high_fp_probability_threshold: float = 0.35):
        self.high_risk_threshold = high_risk_threshold
        self.medium_risk_threshold = medium_risk_threshold
        self.low_risk_threshold = low_risk_threshold
        self.high_reliability_threshold = high_reliability_threshold
        self.high_fp_probability_threshold = high_fp_probability_threshold


ADAPTIVE_RESPONSE_CONFIG = AdaptiveResponseConfig()


def select_adaptive_response_action(risk_result: dict, evidence_vector: dict,
                                     config: "AdaptiveResponseConfig" = None) -> dict:
    """
    High risk + high reliability             -> BLOCK      (HARD_BLOCK)
    High risk + low reliability               -> temporary QUARANTINE + verification
    Medium risk                               -> THROTTLE
    Low risk                                  -> LOG and monitor
    A high estimated false-positive probability caps escalation one level
    below what risk alone would select, regardless of the branch above.
    """
    config = config or ADAPTIVE_RESPONSE_CONFIG
    risk_score = risk_result["risk_score"]
    reliability = evidence_vector.get("path_reliability_score", 0.5)
    p_fp = evidence_vector.get("historical_fpr", 0.0) or 0.0

    if risk_score >= config.high_risk_threshold:
        if reliability >= config.high_reliability_threshold:
            action = ResponseAction.HARD_BLOCK
            reason = "high_risk_and_high_path_reliability"
        else:
            action = ResponseAction.QUARANTINE_TIMED
            reason = "high_risk_but_low_path_reliability_temporary_quarantine_pending_verification"
    elif risk_score >= config.medium_risk_threshold:
        action = ResponseAction.THROTTLE
        reason = "medium_risk"
    elif risk_score >= config.low_risk_threshold:
        action = ResponseAction.LOG_ONLY
        reason = "low_risk_log_and_monitor"
    else:
        action = ResponseAction.LOG_ONLY
        reason = "minimal_risk"

    # ------------------------------------------------------------
    # FALSE-POSITIVE CAP
    # ------------------------------------------------------------
    # A newly created decision path starts with the neutral Beta(1, 1)
    # prior, which gives historical_fpr = 0.50. That is a prior, not an
    # observed production false-positive rate. Do not let that prior alone
    # downgrade the response for a path with no sufficient history.
    p_fp = evidence_vector.get("historical_fpr", 0.0)
    reliability_detail = evidence_vector.get("path_reliability_detail", {})
    sufficient_sample = bool(reliability_detail.get("sufficient_sample", False))

    if p_fp is None:
        p_fp = 0.0
    p_fp = float(max(0.0, min(1.0, p_fp)))

    capped = False
    if (
        sufficient_sample
        and p_fp >= config.high_fp_probability_threshold
        and action > ResponseAction.LOG_ONLY
    ):
        downgraded = ResponseAction(action - 1)
        reason += (
            f"; capped_from_{action.name}_due_to_high_false_positive_probability"
            f"({p_fp:.2f})"
        )
        action = downgraded
        capped = True

    return {
        "selected_action": action,
        "reason": reason,
        "risk_score": risk_score,
        "reliability_score": reliability,
        "p_false_positive": p_fp,
        "capped_for_fp_risk": capped,
    }


# NEW: ADAPTIVE RESPONSE DURATION
def compute_response_duration(action: "ResponseAction", risk_result: dict,
                               evidence_vector: dict, repeat_offenses: int = 0,
                               min_seconds: int = 60, max_seconds: int = 86400,
                               base_seconds: int = 300) -> dict:
    """
    quarantine_duration = f(risk_score, severity, repeat_offenses, reliability)
    Only meaningful for time-bound actions (THROTTLE / QUARANTINE_TIMED);
    LOG_ONLY has no duration and HARD_BLOCK is treated as indefinite
    (until explicit verification/rollback), consistent with the existing
    reversal/rollback state machine.
    """
    if action not in (ResponseAction.THROTTLE, ResponseAction.QUARANTINE_TIMED):
        return {"duration_seconds": None, "note": f"{action.name} is not time-bound"}

    risk_score = risk_result["risk_score"]
    severity_w = risk_result["components"]["severity_weight"]
    reliability = evidence_vector.get("path_reliability_score", 0.5)

    repeat_multiplier = 1.0 + min(2.0, repeat_offenses * 0.25)
    reliability_multiplier = 0.5 + reliability  # low reliability shortens duration -> re-verify sooner

    duration = base_seconds * (1.0 + 2.0 * risk_score) * (1.0 + severity_w) * repeat_multiplier * reliability_multiplier
    duration = int(min(max_seconds, max(min_seconds, duration)))

    return {
        "duration_seconds": duration,
        "risk_score": risk_score, "severity_weight": severity_w,
        "reliability": reliability, "repeat_offenses": repeat_offenses,
        "min_seconds": min_seconds, "max_seconds": max_seconds,
    }


# ----- from notebook cell 85 -----
# ============================================================
# NEW: SAFE ROLLBACK AND REVERSIBLE RESPONSE SYSTEM
# ============================================================
# Builds on top of the EXISTING DecisionRegistry record (decision_id,
# timestamp, original_action, current_action, history, state) -- the
# DecisionRegistry class itself is not modified. This module adds
# additional, richer audit fields onto the SAME record dict at runtime,
# and reuses the EXISTING `_DOWNGRADE_MAP` (from the reversal/rollback
# cell above) for the downgrade ordering instead of redefining it.
class SafeRollbackEngine:
    def __init__(self, registry: "DecisionRegistry"):
        self.registry = registry

    def record_action_change(self, decision_id: str, new_action, reason: str,
                              evidence_vector: dict = None, reliability_score: float = None,
                              risk_score: float = None, verification_status: str = None):
        """Appends a rich, auditable entry -- reason, evidence, reliability,
        risk, verification status -- alongside the registry's own state
        transition log (record['history'])."""
        record = self.registry.get(decision_id)
        record.setdefault("rollback_audit_log", [])
        record["rollback_audit_log"].append({
            "at": datetime.now(timezone.utc).isoformat(),
            "previous_action": record["current_action"].name,
            "new_action": new_action.name,
            "reason": reason,
            "reliability_score": reliability_score,
            "risk_score": risk_score,
            "verification_status": verification_status,
            "evidence_snapshot": {
                k: v for k, v in (evidence_vector or {}).items()
                if k in ("rf_probability", "ae_score", "if_score", "lstm_probability",
                         "decision_path", "model_agreement_count", "historical_fpr")
            },
        })
        record["current_action"] = new_action
        return record

    def safe_rollback(self, decision_id: str, reason: str, evidence_vector: dict = None,
                       reliability_score: float = None, risk_score: float = None,
                       full_release: bool = False):
        """
        Example: BLOCK -> QUARANTINE -> THROTTLE -> RELEASE (or straight to
        RELEASE when full_release=True). Uses the EXISTING _DOWNGRADE_MAP
        ordering; RELEASE is a new terminal marker distinct from LOG_ONLY
        (LOG_ONLY still actively logs; RELEASE means no action is applied
        at all).
        """
        record = self.registry.get(decision_id)
        current = record["current_action"]

        if full_release or current == ResponseAction.LOG_ONLY:
            record.setdefault("rollback_audit_log", []).append({
                "at": datetime.now(timezone.utc).isoformat(),
                "previous_action": current.name, "new_action": "RELEASED",
                "reason": reason, "reliability_score": reliability_score,
                "risk_score": risk_score, "verification_status": "FALSE_POSITIVE",
            })
            record["current_action_label"] = "RELEASED"
            self.registry.transition(decision_id, DecisionState.REVERSED, note=reason)
            return record

        next_action = _DOWNGRADE_MAP[current]
        self.record_action_change(decision_id, next_action, reason, evidence_vector,
                                   reliability_score, risk_score, verification_status="FALSE_POSITIVE")
        self.registry.transition(
            decision_id,
            DecisionState.DOWNGRADED if next_action != current else DecisionState.CONFIRMED,
            note=reason,
        )
        return record


SAFE_ROLLBACK_ENGINE = SafeRollbackEngine(registry=DECISION_REGISTRY)


# ----- from notebook cell 86 -----
# ============================================================
# NEW: POST-ACTION VERIFICATION ENGINE
# ============================================================
# Reuses the EXISTING MonitoringEngine (subsequent-flow collection) and
# the EXISTING delayed_lstm_verify() (same trained lstm_model, not
# retrained). This module only adds the three-way CONFIRMED / UNCERTAIN /
# FALSE_POSITIVE classification on top of what those already compute.
class VerificationLabel:
    CONFIRMED = "CONFIRMED"
    UNCERTAIN = "UNCERTAIN"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class PostActionVerificationConfig:
    def __init__(self, confirm_threshold: float = 0.70,
                 false_positive_threshold: float = 0.25):
        self.confirm_threshold = confirm_threshold
        self.false_positive_threshold = false_positive_threshold


POST_ACTION_VERIFICATION_CONFIG = PostActionVerificationConfig()


def classify_post_action_verification(secondary_confidence, repeat_flag_count: int,
                                       config: "PostActionVerificationConfig" = None) -> dict:
    """
    CONFIRMED       -> keep or strengthen the action
    UNCERTAIN       -> continue monitoring (do not change the action yet)
    FALSE_POSITIVE  -> downgrade or roll back the action
    Uses time-based/flow-based monitoring data (MonitoringEngine) and the
    delayed LSTM re-evaluation (delayed_lstm_verify) that were already
    computed for this decision; no new detection model runs here.
    """
    config = config or POST_ACTION_VERIFICATION_CONFIG

    if secondary_confidence is None:
        return {"label": VerificationLabel.UNCERTAIN, "reason": "insufficient_sequence_data"}

    if secondary_confidence >= config.confirm_threshold or repeat_flag_count > 0:
        return {"label": VerificationLabel.CONFIRMED,
                "reason": "secondary_confidence_high_or_repeat_flags_observed"}

    if secondary_confidence <= config.false_positive_threshold and repeat_flag_count == 0:
        return {"label": VerificationLabel.FALSE_POSITIVE,
                "reason": "low_secondary_confidence_and_no_repeat_flags"}

    return {"label": VerificationLabel.UNCERTAIN, "reason": "secondary_confidence_inconclusive"}


# ----- from notebook cell 87 -----
# ============================================================
# NEW: CLOSED-LOOP FEEDBACK ENGINE v2  (reliability + FPR, together)
# ============================================================
# IMPORTANT (leakage prevention): this function must ONLY ever be called
# with a PRODUCTION verification outcome (i.e. a label produced by
# `classify_post_action_verification()` after real post-action monitoring
# / delayed LSTM re-evaluation). It must NEVER be called with evaluation-
# or test-set ground-truth labels -- doing so would leak test information
# into the online calibration state (PathFPRCalibrator / Reliability
# Engine) and invalidate the existing offline evaluation metrics in
# Sections 21-30, which remain the authoritative offline numbers.
#
# Offline calibration (thresholds tuned in Sections 22-26 against
# validation data) and this ONLINE/production feedback loop are and must
# stay separate: this function only ever updates the NEW production-time
# objects (PATH_FPR_CALIBRATOR, PATH_RELIABILITY_ENGINE), never the
# locked, offline-tuned thresholds (AE_THRESHOLD_TUNED, IF_THRESHOLD_TUNED,
# LSTM_THRESHOLD_TUNED, RF_THRESHOLD_TUNED, ...).
def closed_loop_feedback_v2(decision_id, registry: "DecisionRegistry",
                             fpr_calibrator: "PathFPRCalibrator",
                             reliability_engine: "DecisionPathReliabilityEngine",
                             verification_result: dict) -> dict:
    """
    For every completed decision:
      1. original evidence / 2. selected action / 3. verification result /
      4. final outcome are all already stored on `record` by this point.
      5-6. update path-specific FPR + reliability statistics.
      7. those updated statistics are read by the NEXT call to
         select_adaptive_response_action() / select_response_action() on
         the same decision_path, automatically.
    Does NOT retrain any core ML model.
    """
    record = registry.get(decision_id)
    path = record["decision_path"]
    label = verification_result["label"]

    confirmed_attack = label == VerificationLabel.CONFIRMED
    false_alarm = label == VerificationLabel.FALSE_POSITIVE

    # REUSE the existing FPR calibrator's update() -- not duplicated.
    updated_fpr = fpr_calibrator.update(path, was_false_positive=false_alarm)

    # NEW reliability engine outcome update.
    if label != VerificationLabel.UNCERTAIN:
        reliability_engine.observe_outcome(path, confirmed_attack=confirmed_attack,
                                            false_alarm=false_alarm)
    updated_reliability = reliability_engine.reliability_score(path)

    record["final_outcome"] = {
        "verification_label": label,
        "reason": verification_result["reason"],
        "updated_historical_fpr": updated_fpr,
        "updated_reliability_score": updated_reliability["reliability_score"],
        "at": datetime.now(timezone.utc).isoformat(),
    }
    return record


# ----- from notebook cell 88 -----
# ============================================================
# NEW: EXPLAINABLE IPS DECISION OUTPUT
# ============================================================
def generate_decision_explanation(record: dict, evidence_vector: dict, risk_result: dict,
                                   response_result: dict, duration_result: dict = None) -> dict:
    """Structured, machine-readable explanation for a single IPS decision --
    safe to render directly on a dashboard."""
    return {
        "decision_id": record["decision_id"],
        "source_id": record["source_id"],
        "detection": {
            "rf_confidence": evidence_vector.get("rf_probability"),
            "ae_anomaly_score": evidence_vector.get("ae_score"),
            "if_anomaly_score": evidence_vector.get("if_score"),
            "lstm_verification": evidence_vector.get("lstm_probability"),
        },
        "decision_path": evidence_vector.get("decision_path"),
        "path_reliability": round(evidence_vector.get("path_reliability_score", 0.0), 4),
        "estimated_false_positive_risk": round(evidence_vector.get("historical_fpr", 0.0) or 0.0, 4),
        "attack_severity": risk_result.get("attack_severity"),
        "asset_criticality": risk_result.get("asset_criticality"),
        "risk_score": round(risk_result.get("risk_score", 0.0), 4),
        "selected_action": response_result["selected_action"].name,
        "response_duration_seconds": (duration_result or {}).get("duration_seconds"),
        "reason": response_result.get("reason"),
        "shap_top_features": evidence_vector.get("shap_top_features"),
        "mitre_tactic": evidence_vector.get("mitre_tactic"),
    }


def print_decision_explanation(explanation: dict):
    """Human-readable dashboard-style rendering of generate_decision_explanation()."""
    d = explanation
    print(f"Decision ID: {d['decision_id']}\n")
    print("Detection:")
    print(f"  RF Confidence: {d['detection']['rf_confidence']}")
    print(f"  AE Anomaly Score: {d['detection']['ae_anomaly_score']}")
    print(f"  IF Anomaly Score: {d['detection']['if_anomaly_score']}")
    print(f"  LSTM Verification: {d['detection']['lstm_verification']}\n")
    print(f"Decision Path:\n  {d['decision_path']}\n")
    print(f"Path Reliability:\n  {d['path_reliability']}\n")
    print(f"Estimated False Positive Risk:\n  {d['estimated_false_positive_risk']}\n")
    print(f"Attack Severity:\n  {d['attack_severity']}\n")
    print(f"Asset Criticality:\n  {d['asset_criticality']}\n")
    print(f"Risk Score:\n  {d['risk_score']}\n")
    print(f"Selected Action:\n  {d['selected_action']}"
          + (f"  (duration: {d['response_duration_seconds']}s)" if d['response_duration_seconds'] else ""))
    print(f"\nReason:\n  {d['reason']}")


# ----- from notebook cell 89 -----
# ============================================================
# NEW: END-TO-END ADAPTIVE ORCHESTRATOR (Step 10 -- full architecture)
# ============================================================
# A NEW, parallel entry point alongside the existing `process_flow_ips()`
# (cost-weighted selector). This one drives the reliability/risk/adaptive
# pipeline. Both orchestrators remain available; neither replaces the
# other, and both still call the SAME unmodified hybrid_decide() upstream.
def process_flow_ips_adaptive(decision: dict, source_id, mitre_tactic=None,
                               shap_top_features=None, attack_severity=None,
                               asset_criticality=None, repeat_offense_count=0,
                               registry: "DecisionRegistry" = None,
                               fpr_calibrator: "PathFPRCalibrator" = None,
                               reliability_engine: "DecisionPathReliabilityEngine" = None,
                               executor: "ActionExecutor" = None,
                               response_config: "AdaptiveResponseConfig" = None):
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR
    reliability_engine = reliability_engine or PATH_RELIABILITY_ENGINE
    executor = executor or ACTION_EXECUTOR

    # 1) EXISTING evidence adapter
    evidence = ids_evidence_adapter(decision, source_id, mitre_tactic=mitre_tactic)
    reliability_engine.observe_decision(evidence["decision_path"],
                                         evidence["model_agreement_count"], evidence["confidence"])

    # 2) NEW multi-evidence vector
    evidence_vector = build_evidence_vector(evidence, reliability_engine, shap_top_features,
                                             attack_severity, asset_criticality, repeat_offense_count)

    # 3) NEW risk engine
    risk_result = compute_risk_score(evidence_vector)

    # 4) NEW adaptive response engine (+ duration)
    response_result = select_adaptive_response_action(risk_result, evidence_vector, response_config)
    duration_result = compute_response_duration(response_result["selected_action"], risk_result,
                                                 evidence_vector, repeat_offense_count)

    # EXISTING registry / executor / monitoring (reused, unmodified)
    cost_style_action_choice = {
        "selected_action": response_result["selected_action"],
        "historical_fpr_used": evidence_vector["historical_fpr"],
        "expected_costs": {},
    }
    record = registry.create(evidence, cost_style_action_choice)
    record["risk_score"] = risk_result["risk_score"]
    record["reliability_score"] = evidence_vector["path_reliability_score"]
    record["response_duration_seconds"] = duration_result.get("duration_seconds")

    registry.transition(record["decision_id"], DecisionState.ACTIVE, note=response_result["reason"])
    executor.execute(record["decision_id"], source_id, response_result["selected_action"])
    registry.transition(record["decision_id"], DecisionState.MONITORING,
                         note="adaptive response executed, monitoring window opened")
    MONITORING_ENGINE.start(record["decision_id"], source_id)

    explanation = generate_decision_explanation(record, evidence_vector, risk_result,
                                                 response_result, duration_result)
    return record, evidence_vector, risk_result, response_result, explanation


def close_adaptive_monitoring_and_verify(decision_id, monitored_df, monitored_feature_matrix,
                                          subsequent_evidence_list, lstm_model, config: "Config",
                                          order_col=None, registry: "DecisionRegistry" = None,
                                          fpr_calibrator: "PathFPRCalibrator" = None,
                                          reliability_engine: "DecisionPathReliabilityEngine" = None,
                                          rollback_engine: "SafeRollbackEngine" = None):
    """Post-Action Verification -> KEEP / ESCALATE / DOWNGRADE / ROLLBACK
    -> Closed-Loop Feedback Engine v2, for the adaptive orchestrator."""
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR
    reliability_engine = reliability_engine or PATH_RELIABILITY_ENGINE
    rollback_engine = rollback_engine or SAFE_ROLLBACK_ENGINE

    for ev in subsequent_evidence_list:
        MONITORING_ENGINE.collect(decision_id, ev)
    window = MONITORING_ENGINE.get(decision_id)

    # EXISTING delayed verifier -- reused unchanged
    secondary_confidence = delayed_lstm_verify(monitored_df, monitored_feature_matrix,
                                                lstm_model, config, order_col=order_col)

    verification_result = classify_post_action_verification(secondary_confidence,
                                                              window["repeat_flag_count"])

    record = registry.get(decision_id)
    record["monitoring"] = {
        "n_subsequent_flows_observed": len(window["collected_evidence"]),
        "repeat_flag_count": window["repeat_flag_count"],
        "secondary_confidence": secondary_confidence,
    }

    label = verification_result["label"]
    if label == VerificationLabel.CONFIRMED:
        registry.transition(decision_id, DecisionState.CONFIRMED, note=verification_result["reason"])
    elif label == VerificationLabel.FALSE_POSITIVE:
        rollback_engine.safe_rollback(decision_id, verification_result["reason"],
                                       reliability_score=record.get("reliability_score"),
                                       risk_score=record.get("risk_score"))
    else:  # UNCERTAIN -> continue monitoring, no state change
        pass

    return closed_loop_feedback_v2(decision_id, registry, fpr_calibrator, reliability_engine,
                                    verification_result)


# ----- from notebook cell 96 -----
# ============================================================
# NEW: DECISION-PATH FINGERPRINT ENGINE  (Phase 1, additive)
# ============================================================
# Extends the EXISTING decision_path string (compute_decision_path(), which
# only encodes WHICH models fired) into a richer, hashable fingerprint that
# also captures confidence buckets, model status, agreement, and confidence
# stability. Reuses ids_evidence_adapter()'s output verbatim -- no detection
# logic is duplicated or altered.
import hashlib
import json as _json
from collections import Counter


def _confidence_bucket(value, low=0.4, high=0.7):
    """Explainable 3-bucket discretisation so that near-identical decisions
    hash to the SAME fingerprint instead of a fresh one per float value."""
    if value is None:
        return "na"
    value = float(value)
    if value < low:
        return "low"
    if value < high:
        return "medium"
    return "high"


def compute_decision_path_fingerprint(evidence: dict, confidence_stability_level: str = "unknown",
                                       traffic_pattern: str = "unspecified") -> dict:
    """
    Builds the structured fingerprint dict described in the design spec:
      rf_prediction / rf_confidence_bucket / ae_status / if_status /
      lstm_status / agreement / confidence_stability / traffic_pattern
    Every field is REUSED from the existing evidence dict (ids_evidence_adapter
    output) or from the new Confidence Stability Engine -- nothing here re-runs
    a model or invents a value.
    """
    rf_prediction = ("attack" if evidence.get("rf_flag") is True
                      else "benign" if evidence.get("rf_flag") is False
                      else "not_consulted")
    ae_status = "anomaly" if evidence.get("ae_flag") else "normal"
    if_status = ("anomaly" if evidence.get("if_flag") is True
                 else "normal" if evidence.get("if_flag") is False
                 else "not_consulted")
    lstm_status = ("confirmed" if evidence.get("lstm_flag") is True
                    else "cleared" if evidence.get("lstm_flag") is False
                    else "not_consulted")
    agreement_count = evidence.get("model_agreement_count") or 0

    return {
        "rf_prediction": rf_prediction,
        "rf_confidence_bucket": _confidence_bucket(evidence.get("rf_probability")),
        "ae_status": ae_status,
        "if_status": if_status,
        "lstm_status": lstm_status,
        "agreement": f"{agreement_count}/4",
        "confidence_stability": confidence_stability_level,
        "traffic_pattern": traffic_pattern,
    }


def fingerprint_id(fingerprint: dict) -> str:
    """Stable DPF-<hash> ID: same logical pattern (same bucketed field values)
    always maps to the same ID, regardless of dict key order."""
    canonical = _json.dumps(fingerprint, sort_keys=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10]
    return f"DPF-{digest}"


class DecisionPathFingerprintStore:
    """Maintains historical statistics PER fingerprint (not per raw decision
    path), as specified: total_occurrences, confirmed_attacks, false_positives,
    uncertain_cases, historical_accuracy, false_positive_rate, average_confidence,
    average_confidence_stability, previous_actions, action_success_rate,
    average_attack_severity."""

    def __init__(self):
        self._stats = {}
        self._fingerprint_defs = {}

    def _ensure(self, fid, fingerprint):
        if fid not in self._stats:
            self._fingerprint_defs[fid] = fingerprint
            self._stats[fid] = {
                "total_occurrences": 0,
                "confirmed_attacks": 0,
                "false_positives": 0,
                "uncertain_cases": 0,
                "_confidence_sum": 0.0, "_confidence_n": 0,
                "_stability_sum": 0.0, "_stability_n": 0,
                "previous_actions": Counter(),
                "_action_outcomes": {},   # action_name -> [n_confirmed, n_total]
                "_severity_sum": 0.0, "_severity_n": 0,
            }

    def observe(self, fingerprint: dict, confidence=None, confidence_stability=None,
                action: str = None) -> str:
        """Call once per NEW decision (independent of outcome). Returns the
        fingerprint_id so the caller can use it for attack-memory lookups too."""
        fid = fingerprint_id(fingerprint)
        self._ensure(fid, fingerprint)
        s = self._stats[fid]
        s["total_occurrences"] += 1
        if confidence is not None:
            s["_confidence_sum"] += float(confidence)
            s["_confidence_n"] += 1
        if confidence_stability is not None:
            s["_stability_sum"] += float(confidence_stability)
            s["_stability_n"] += 1
        if action is not None:
            s["previous_actions"][action] += 1
        return fid

    def observe_outcome(self, fid: str, label: str, action: str = None,
                         attack_severity_weight: float = None):
        """Call only from VERIFIED production outcomes (CONFIRMED /
        FALSE_POSITIVE / UNCERTAIN) -- same leakage-prevention rule as
        closed_loop_feedback_v2()."""
        s = self._stats.get(fid)
        if s is None:
            return
        if label == "CONFIRMED":
            s["confirmed_attacks"] += 1
        elif label == "FALSE_POSITIVE":
            s["false_positives"] += 1
        elif label == "UNCERTAIN":
            s["uncertain_cases"] += 1
        if action is not None:
            outc = s["_action_outcomes"].setdefault(action, [0, 0])
            outc[1] += 1
            if label == "CONFIRMED":
                outc[0] += 1
        if attack_severity_weight is not None:
            s["_severity_sum"] += float(attack_severity_weight)
            s["_severity_n"] += 1

    def stats(self, fid: str) -> dict:
        s = self._stats.get(fid)
        if s is None:
            return None
        total_verified = s["confirmed_attacks"] + s["false_positives"]
        historical_accuracy = (s["confirmed_attacks"] / total_verified) if total_verified else None
        fpr = (s["false_positives"] / total_verified) if total_verified else None
        avg_confidence = (s["_confidence_sum"] / s["_confidence_n"]) if s["_confidence_n"] else None
        avg_stability = (s["_stability_sum"] / s["_stability_n"]) if s["_stability_n"] else None
        avg_severity = (s["_severity_sum"] / s["_severity_n"]) if s["_severity_n"] else None
        action_success_rate = {a: (c / t if t else None) for a, (c, t) in s["_action_outcomes"].items()}
        return {
            "fingerprint_id": fid,
            "fingerprint": self._fingerprint_defs.get(fid),
            "total_occurrences": s["total_occurrences"],
            "confirmed_attacks": s["confirmed_attacks"],
            "false_positives": s["false_positives"],
            "uncertain_cases": s["uncertain_cases"],
            "historical_accuracy": historical_accuracy,
            "false_positive_rate": fpr,
            "average_confidence": avg_confidence,
            "average_confidence_stability": avg_stability,
            "previous_actions": dict(s["previous_actions"]),
            "action_success_rate": action_success_rate,
            "average_attack_severity": avg_severity,
        }

    def all_fingerprint_ids(self):
        return list(self._stats.keys())


DECISION_PATH_FINGERPRINT_STORE = DecisionPathFingerprintStore()


# ----- from notebook cell 98 -----
# ============================================================
# NEW: STANDALONE CONFIDENCE STABILITY ENGINE  (Phase 1, additive)
# ============================================================
# The EXISTING DecisionPathReliabilityEngine already computes a
# path-scoped confidence-variance term internally (_confidence_stability()),
# but it is private and only usable as one input to the reliability score.
# This module exposes the SAME explainable method (rolling standard
# deviation over a configurable recent window) as a standalone, reusable
# component that can be keyed by ANYTHING the caller chooses -- decision
# path, source_id, or both -- and consumed directly (fingerprinting,
# thresholding, response decisions) without going through the reliability
# engine.
import math
from collections import deque, defaultdict


class ConfidenceStabilityTracker:
    """
    Method: rolling standard deviation of the last `window` confidence
    values for a given key.
        stability = clip(1 - std / std_ceiling, 0, 1)
    Chosen over EWMA/variance-ratio methods for explainability: a single
    std value in [0, std_ceiling] maps linearly and transparently to a
    [0, 1] stability score. `stable_std` / `moderate_std` thresholds turn
    that continuous score into the three-level label used elsewhere in the
    system (fingerprint, adaptive thresholding, response decisions).
    """

    def __init__(self, window: int = 10, std_ceiling: float = 0.5,
                 stable_std: float = 0.05, moderate_std: float = 0.15):
        self.window = window
        self.std_ceiling = std_ceiling
        self.stable_std = stable_std
        self.moderate_std = moderate_std
        self._history = defaultdict(lambda: deque(maxlen=window))

    def update(self, key, confidence) -> dict:
        """Call once per new decision for this key; also returns the
        freshly updated assessment."""
        if confidence is not None:
            self._history[key].append(float(confidence))
        return self.assess(key, current_confidence=confidence)

    def assess(self, key, current_confidence=None) -> dict:
        vals = list(self._history.get(key, []))
        if len(vals) < 2:
            return {
                "current_confidence": current_confidence,
                "confidence_stability": None,
                "std": None,
                "stability_level": "insufficient_data",
                "n_samples": len(vals),
            }
        mean = sum(vals) / len(vals)
        variance = sum((v - mean) ** 2 for v in vals) / len(vals)
        std = math.sqrt(variance)
        stability = max(0.0, 1.0 - min(1.0, std / self.std_ceiling))

        if std <= self.stable_std:
            level = "stable"
        elif std <= self.moderate_std:
            level = "moderate"
        else:
            level = "unstable"

        return {
            "current_confidence": current_confidence,
            "confidence_stability": stability,
            "std": std,
            "stability_level": level,
            "n_samples": len(vals),
        }

    def recent_window(self, key):
        return list(self._history.get(key, []))


CONFIDENCE_STABILITY_TRACKER = ConfidenceStabilityTracker(window=10)


# ----- from notebook cell 100 -----
# ============================================================
# NEW: ATTACK MEMORY AND SIMILARITY ENGINE  (Phase 1, additive)
# ============================================================
# Stores a bounded history of past decisions (timestamp, source/target,
# fingerprint, model outputs, risk score, action, verification outcome)
# and retrieves similar past cases for a NEW decision. Similarity is
# resolved in two stages, appropriate to the feature types actually
# available:
#   1) EXACT fingerprint match (same DPF-<hash>) -- the strongest, most
#      interpretable form of similarity, since the fingerprint already
#      encodes model agreement / status / confidence buckets.
#   2) Nearest-neighbour fallback over a small numeric evidence vector
#      (rf_probability, ae_score, if_score, lstm_probability, agreement),
#      used only when too few exact matches exist yet.
# Attack memory NEVER overrides the current detection -- it only feeds a
# capped, explicitly weighted adjustment into compute_risk_score_with_memory()
# below, which is a separate function from the EXISTING compute_risk_score()
# (left completely unmodified).
import math
from collections import deque
from datetime import datetime, timezone


class AttackMemoryEngine:
    def __init__(self, max_records: int = 5000):
        self.records = deque(maxlen=max_records)

    @staticmethod
    def _numeric_vector(evidence_vector: dict):
        def _safe(v, default=0.0):
            try:
                return float(v)
            except (TypeError, ValueError):
                return default
        return [
            _safe(evidence_vector.get("rf_probability")),
            _safe(evidence_vector.get("ae_score")),
            _safe(evidence_vector.get("if_score")),
            _safe(evidence_vector.get("lstm_probability")),
            _safe(evidence_vector.get("model_agreement_score")),
        ]

    def store(self, decision_id, source_id, target_id, fingerprint_id_,
              evidence_vector: dict, risk_score, action, duration_seconds,
              verification_result=None, final_outcome=None) -> dict:
        rec = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "decision_id": decision_id,
            "source_id": source_id,
            "target_id": target_id,
            "fingerprint_id": fingerprint_id_,
            "model_outputs": {
                "rf_probability": evidence_vector.get("rf_probability"),
                "ae_score": evidence_vector.get("ae_score"),
                "if_score": evidence_vector.get("if_score"),
                "lstm_probability": evidence_vector.get("lstm_probability"),
            },
            "numeric_vector": self._numeric_vector(evidence_vector),
            "risk_score": risk_score,
            "action": action,
            "duration_seconds": duration_seconds,
            "verification_result": verification_result,   # filled in later via update_outcome()
            "final_outcome": final_outcome,
        }
        self.records.append(rec)
        return rec

    def update_outcome(self, decision_id, verification_result, final_outcome=None):
        for rec in reversed(self.records):
            if rec["decision_id"] == decision_id:
                rec["verification_result"] = verification_result
                if final_outcome is not None:
                    rec["final_outcome"] = final_outcome
                return rec
        return None

    def find_similar(self, fingerprint_id_, evidence_vector: dict, top_k: int = 5,
                      max_distance: float = 2.5):
        exact = [r for r in reversed(self.records) if r["fingerprint_id"] == fingerprint_id_]
        if len(exact) >= top_k:
            return exact[:top_k], "exact_fingerprint_match"

        target = self._numeric_vector(evidence_vector)
        scored = []
        for r in self.records:
            if r["fingerprint_id"] == fingerprint_id_:
                continue
            dist = math.sqrt(sum((a - b) ** 2 for a, b in zip(r["numeric_vector"], target)))
            if dist <= max_distance:
                scored.append((dist, r))
        scored.sort(key=lambda x: x[0])
        fallback = [r for _, r in scored[: max(0, top_k - len(exact))]]

        combined = exact + fallback
        if fallback and exact:
            method = "exact_plus_nearest_neighbour"
        elif fallback:
            method = "nearest_neighbour_fallback"
        else:
            method = "exact_fingerprint_match"
        return combined[:top_k], method

    def historical_evidence_summary(self, fingerprint_id_, evidence_vector: dict, top_k: int = 5) -> dict:
        """The single number downstream engines are allowed to use:
        historical_evidence_score = fraction of similar, VERIFIED past cases
        that were CONFIRMED attacks. None when there isn't enough verified
        history yet (memory must not fabricate influence from thin air)."""
        similar, method = self.find_similar(fingerprint_id_, evidence_vector, top_k=top_k)
        verified = [r for r in similar if r.get("verification_result") in ("CONFIRMED", "FALSE_POSITIVE")]
        if not verified:
            return {
                "n_similar": len(similar), "n_verified": 0, "match_method": method,
                "historical_evidence_score": None, "note": "no_verified_similar_cases_yet",
            }
        n_confirmed = sum(1 for r in verified if r["verification_result"] == "CONFIRMED")
        score = n_confirmed / len(verified)
        return {
            "n_similar": len(similar), "n_verified": len(verified), "match_method": method,
            "historical_evidence_score": score,
        }


ATTACK_MEMORY_ENGINE = AttackMemoryEngine()


def compute_risk_score_with_memory(evidence_vector: dict, fingerprint_id_: str,
                                    memory: "AttackMemoryEngine" = None,
                                    base_risk_result: dict = None,
                                    memory_weight: float = 0.15) -> dict:
    """
    OPTIONAL wrapper around the EXISTING compute_risk_score() (Section
    "Attack Impact and Risk Engine", unmodified). Does not replace it --
    callers who don't want attack-memory influence keep calling
    compute_risk_score() directly.

    Adjustment is intentionally small and bounded: attack memory nudges the
    risk score toward the historical outcome rate of similar verified cases,
    scaled by `memory_weight` (default 0.15), so a handful of past cases can
    influence but never override a fresh multi-model detection.
    """
    memory = memory or ATTACK_MEMORY_ENGINE
    base = base_risk_result or compute_risk_score(evidence_vector)
    summary = memory.historical_evidence_summary(fingerprint_id_, evidence_vector)
    evidence_score = summary.get("historical_evidence_score")

    if evidence_score is None:
        adjustment = 0.0
        adjusted = base["risk_score"]
    else:
        adjustment = memory_weight * (evidence_score - base["risk_score"])
        adjusted = min(1.0, max(0.0, base["risk_score"] + adjustment))

    result = dict(base)
    result["risk_score_pre_memory"] = base["risk_score"]
    result["risk_score"] = adjusted
    result["attack_memory"] = {**summary, "memory_weight": memory_weight, "adjustment": adjustment}
    return result


# ----- from notebook cell 102 -----
# ============================================================
# NEW: FINGERPRINT-AWARE ADAPTIVE ORCHESTRATOR  (Phase 1, additive)
# ============================================================
# A third, parallel entry point alongside the EXISTING process_flow_ips()
# and process_flow_ips_adaptive(). Neither of those is modified. This one
# layers the Decision-Path Fingerprint Engine, standalone Confidence
# Stability Engine, and Attack Memory Engine on top of the same reliability
# / risk / adaptive-response / execution machinery already built.
def process_flow_ips_fingerprinted(decision: dict, source_id, target_id=None,
                                    mitre_tactic=None, shap_top_features=None,
                                    attack_severity=None, asset_criticality=None,
                                    repeat_offense_count=0, traffic_pattern="unspecified",
                                    registry: "DecisionRegistry" = None,
                                    fpr_calibrator: "PathFPRCalibrator" = None,
                                    reliability_engine: "DecisionPathReliabilityEngine" = None,
                                    fingerprint_store: "DecisionPathFingerprintStore" = None,
                                    stability_tracker: "ConfidenceStabilityTracker" = None,
                                    memory: "AttackMemoryEngine" = None,
                                    executor: "ActionExecutor" = None,
                                    response_config: "AdaptiveResponseConfig" = None,
                                    use_attack_memory: bool = True,
                                    memory_weight: float = 0.15):
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR
    reliability_engine = reliability_engine or PATH_RELIABILITY_ENGINE
    fingerprint_store = fingerprint_store or DECISION_PATH_FINGERPRINT_STORE
    stability_tracker = stability_tracker or CONFIDENCE_STABILITY_TRACKER
    memory = memory or ATTACK_MEMORY_ENGINE
    executor = executor or ACTION_EXECUTOR

    # 1) EXISTING evidence adapter (unchanged)
    evidence = ids_evidence_adapter(decision, source_id, mitre_tactic=mitre_tactic)
    path = evidence["decision_path"]

    # 2) NEW: standalone confidence stability, keyed by decision_path
    stability_result = stability_tracker.update(path, evidence.get("confidence"))

    # 3) NEW: decision-path fingerprint (richer than the raw decision_path string)
    fingerprint = compute_decision_path_fingerprint(
        evidence, confidence_stability_level=stability_result["stability_level"],
        traffic_pattern=traffic_pattern,
    )
    fid = fingerprint_store.observe(fingerprint, confidence=evidence.get("confidence"),
                                     confidence_stability=stability_result["confidence_stability"])

    # EXISTING reliability engine observation (unchanged call)
    reliability_engine.observe_decision(path, evidence["model_agreement_count"], evidence["confidence"])

    # EXISTING multi-evidence vector (unchanged)
    evidence_vector = build_evidence_vector(evidence, reliability_engine, shap_top_features,
                                             attack_severity, asset_criticality, repeat_offense_count)
    evidence_vector["fingerprint_id"] = fid
    evidence_vector["confidence_stability"] = stability_result

    # 4) EXISTING risk engine, optionally blended with NEW attack memory
    base_risk_result = compute_risk_score(evidence_vector)
    if use_attack_memory:
        risk_result = compute_risk_score_with_memory(evidence_vector, fid, memory=memory,
                                                       base_risk_result=base_risk_result,
                                                       memory_weight=memory_weight)
    else:
        risk_result = base_risk_result

    # EXISTING adaptive response engine + duration (unchanged)
    response_result = select_adaptive_response_action(risk_result, evidence_vector, response_config)
    duration_result = compute_response_duration(response_result["selected_action"], risk_result,
                                                 evidence_vector, repeat_offense_count)

    fingerprint_store._stats[fid]["previous_actions"][response_result["selected_action"].name] += 1

    # EXISTING registry / executor / monitoring (unchanged)
    cost_style_action_choice = {
        "selected_action": response_result["selected_action"],
        "historical_fpr_used": evidence_vector["historical_fpr"],
        "expected_costs": {},
    }
    record = registry.create(evidence, cost_style_action_choice)
    record["risk_score"] = risk_result["risk_score"]
    record["reliability_score"] = evidence_vector["path_reliability_score"]
    record["response_duration_seconds"] = duration_result.get("duration_seconds")
    record["fingerprint_id"] = fid

    # NEW: attack memory record for this decision (verification filled in later)
    memory.store(record["decision_id"], source_id, target_id, fid, evidence_vector,
                 risk_result["risk_score"], response_result["selected_action"].name,
                 duration_result.get("duration_seconds"))

    registry.transition(record["decision_id"], DecisionState.ACTIVE, note=response_result["reason"])
    executor.execute(record["decision_id"], source_id, response_result["selected_action"])
    registry.transition(record["decision_id"], DecisionState.MONITORING,
                         note="fingerprinted adaptive response executed, monitoring window opened")
    MONITORING_ENGINE.start(record["decision_id"], source_id)

    explanation = generate_decision_explanation(record, evidence_vector, risk_result,
                                                 response_result, duration_result)
    explanation["fingerprint"] = {"fingerprint_id": fid, **fingerprint}
    explanation["confidence_stability"] = stability_result
    explanation["attack_memory"] = risk_result.get("attack_memory")

    return record, evidence_vector, risk_result, response_result, explanation


def close_fingerprinted_monitoring_and_verify(decision_id, monitored_df, monitored_feature_matrix,
                                               subsequent_evidence_list, lstm_model, config: "Config",
                                               order_col=None, registry: "DecisionRegistry" = None,
                                               fpr_calibrator: "PathFPRCalibrator" = None,
                                               reliability_engine: "DecisionPathReliabilityEngine" = None,
                                               fingerprint_store: "DecisionPathFingerprintStore" = None,
                                               memory: "AttackMemoryEngine" = None,
                                               rollback_engine: "SafeRollbackEngine" = None):
    """Same CONFIRMED / UNCERTAIN / FALSE_POSITIVE verification and
    closed_loop_feedback_v2() flow as close_adaptive_monitoring_and_verify(),
    PLUS: updates the fingerprint's historical stats and marks the attack
    memory record's verification outcome, so both are available to the
    NEXT decision on a similar fingerprint."""
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR
    reliability_engine = reliability_engine or PATH_RELIABILITY_ENGINE
    fingerprint_store = fingerprint_store or DECISION_PATH_FINGERPRINT_STORE
    memory = memory or ATTACK_MEMORY_ENGINE
    rollback_engine = rollback_engine or SAFE_ROLLBACK_ENGINE

    for ev in subsequent_evidence_list:
        MONITORING_ENGINE.collect(decision_id, ev)
    window = MONITORING_ENGINE.get(decision_id)

    secondary_confidence = delayed_lstm_verify(monitored_df, monitored_feature_matrix,
                                                lstm_model, config, order_col=order_col)
    verification_result = classify_post_action_verification(secondary_confidence,
                                                              window["repeat_flag_count"])
    label = verification_result["label"]

    record = registry.get(decision_id)
    record["monitoring"] = {
        "n_subsequent_flows_observed": len(window["collected_evidence"]),
        "repeat_flag_count": window["repeat_flag_count"],
        "secondary_confidence": secondary_confidence,
    }

    if label == VerificationLabel.CONFIRMED:
        registry.transition(decision_id, DecisionState.CONFIRMED, note=verification_result["reason"])
    elif label == VerificationLabel.FALSE_POSITIVE:
        rollback_engine.safe_rollback(decision_id, verification_result["reason"],
                                       reliability_score=record.get("reliability_score"),
                                       risk_score=record.get("risk_score"))
    # UNCERTAIN -> no state change, continue monitoring

    # NEW: fingerprint + attack memory updates, VERIFIED outcomes only (same
    # leakage-prevention rule as closed_loop_feedback_v2()).
    fid = record.get("fingerprint_id")
    if fid:
        fingerprint_store.observe_outcome(fid, label, action=record["current_action"].name)
    memory.update_outcome(decision_id, verification_result=label)

    return closed_loop_feedback_v2(decision_id, registry, fpr_calibrator, reliability_engine,
                                    verification_result)


# ----- from notebook cell 107 -----
# ============================================================
# PHASE 7 (subset needed here): UNIVERSAL NUMERICAL SANITIZATION
# ============================================================
# Recursive validation/sanitization layer used by every NEW engine below
# (Concept Drift, Adaptive Threshold, Temporal Escalation, and the final
# master pipeline). Does NOT touch the EXISTING offline metric functions
# (compute_metrics, safe_divide, calculate_fpr/fnr/specificity in Section
# 21A) -- those remain the authoritative offline-evaluation implementations
# and are reused, not duplicated, wherever this module needs a ratio.

_SANITIZE_STATS_TEMPLATE = {"nan_replacements": 0, "inf_replacements": 0,
                             "null_replacements": 0, "validation_status": "VALID"}


def sanitize_numeric(value, fallback=0.0, stats: dict = None, path: str = "value"):
    """Coerces a single scalar to a finite float (or leaves a non-numeric
    value untouched). Never returns None/NaN/Infinity for a value declared
    numeric. `fallback` must itself be finite -- this is asserted once at
    call time so a bad fallback can never silently propagate a NaN."""
    if stats is None:
        stats = dict(_SANITIZE_STATS_TEMPLATE)

    if value is None:
        stats["null_replacements"] += 1
        return fallback, stats

    if isinstance(value, (bool, str)):
        # Not a numeric field -- pass through unchanged (e.g. status strings).
        return value, stats

    try:
        f = float(value)
    except (TypeError, ValueError):
        return value, stats

    if math.isnan(f):
        stats["nan_replacements"] += 1
        return fallback, stats
    if math.isinf(f):
        stats["inf_replacements"] += 1
        return fallback, stats
    return f, stats


def sanitize_array(arr, fallback=0.0):
    """Sanitizes a numpy array / pandas Series in place-safe fashion.
    Returns (clean_array, replacement_count)."""
    a = np.asarray(arr, dtype=np.float64)
    bad_mask = ~np.isfinite(a)
    n_bad = int(bad_mask.sum())
    if n_bad:
        a = np.where(bad_mask, fallback, a)
    return a, n_bad


def sanitize_metrics(obj, fallback=0.0, stats: dict = None):
    """Recursively walks dict / list / tuple / numpy array / pandas
    Series-or-DataFrame / scalar structures and replaces None, NaN, +inf,
    -inf with mathematically-appropriate fallbacks. Returns
    (sanitized_obj, stats) where stats tracks every replacement made --
    nothing is silently dropped. `fallback` may be a plain number (used
    everywhere) or a dict keyed by field name for field-specific fallbacks
    (e.g. {"drift_score": 0.0, "effective_threshold": 0.5})."""
    if stats is None:
        stats = dict(_SANITIZE_STATS_TEMPLATE)

    def _fallback_for(key):
        if isinstance(fallback, dict):
            return fallback.get(key, 0.0)
        return fallback

    if isinstance(obj, dict):
        return {k: sanitize_metrics(v, _fallback_for(k), stats)[0] for k, v in obj.items()}, stats
    if isinstance(obj, (list, tuple)):
        cleaned = [sanitize_metrics(v, fallback, stats)[0] for v in obj]
        return (type(obj)(cleaned) if isinstance(obj, tuple) else cleaned), stats
    if isinstance(obj, pd.DataFrame):
        clean_df = obj.copy()
        for c in clean_df.columns:
            if pd.api.types.is_numeric_dtype(clean_df[c]):
                clean_arr, n_bad = sanitize_array(clean_df[c].values, _fallback_for(c))
                stats["nan_replacements"] += int(np.isnan(clean_df[c].values.astype(np.float64)).sum()) if n_bad else 0
                clean_df[c] = clean_arr
        return clean_df, stats
    if isinstance(obj, pd.Series):
        clean_arr, n_bad = sanitize_array(obj.values, fallback)
        return pd.Series(clean_arr, index=obj.index, name=obj.name), stats
    if isinstance(obj, np.ndarray):
        clean_arr, n_bad = sanitize_array(obj, fallback)
        if n_bad:
            stats["nan_replacements"] += n_bad
        return clean_arr, stats
    if isinstance(obj, (int, np.integer)) and not isinstance(obj, bool):
        return int(obj), stats
    if isinstance(obj, (float, np.floating)):
        v, _ = sanitize_numeric(float(obj), fallback, stats)
        return v, stats
    if obj is None:
        stats["null_replacements"] += 1
        return _fallback_for(None), stats
    return obj, stats  # non-numeric scalar (str, bool, enum, etc.) -- passed through, tuple shape preserved


def validate_result(obj) -> dict:
    """Read-only recursive scan (no mutation): reports whether `obj`
    currently contains any None / NaN / +Inf / -Inf, without sanitizing it.
    Used as the final PHASE 17 validation gate on API responses / matrices."""
    problems = []

    def _walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                _walk(v, f"{path}.{k}")
        elif isinstance(o, (list, tuple)):
            for i, v in enumerate(o):
                _walk(v, f"{path}[{i}]")
        elif isinstance(o, pd.DataFrame):
            for c in o.columns:
                if pd.api.types.is_numeric_dtype(o[c]):
                    col = o[c].values.astype(np.float64)
                    if np.isnan(col).any() or np.isinf(col).any():
                        problems.append(f"{path}.{c}: contains NaN/Inf")
        elif isinstance(o, (pd.Series, np.ndarray)):
            arr = np.asarray(o)
            if arr.dtype.kind == "f" and (np.isnan(arr).any() or np.isinf(arr).any()):
                problems.append(f"{path}: contains NaN/Inf")
        elif isinstance(o, float):
            if math.isnan(o):
                problems.append(f"{path}: NaN")
            elif math.isinf(o):
                problems.append(f"{path}: Infinity")
        elif o is None:
            problems.append(f"{path}: None")

    _walk(obj, "root")
    return {
        "contains_nan": any("NaN" in p or "NaN/Inf" in p for p in problems),
        "contains_null": any(p.endswith(": None") for p in problems),
        "contains_infinity": any("Infinity" in p or "NaN/Inf" in p for p in problems),
        "status": "VALID" if not problems else "INVALID",
        "problems": problems,
    }


print("PHASE 7 (core subset) ready: sanitize_numeric, sanitize_array, "
      "sanitize_metrics, validate_result")

# ----- from notebook cell 109 -----
# ============================================================
# PHASE 2: CONCEPT DRIFT DETECTION
# ============================================================
# Method: Population Stability Index (PSI) per feature, computed on the
# SAME processed/scaled feature representation the trained models already
# consume (Preprocessor.transform() output) -- never raw incompatible
# columns. PSI is chosen over KS-distance / KL-divergence because it is
# the standard, explainable, bounded-behaviour metric used for production
# drift monitoring, decomposes cleanly per-feature (-> affected_features),
# and is cheap to compute online over a rolling buffer.
#
#   PSI_feature = sum_over_bins( (actual_pct - expected_pct)
#                                 * ln(actual_pct / expected_pct) )
#
# Conventional interpretation (kept as the engine's default thresholds):
#   PSI < 0.10                -> NONE / stable
#   0.10 <= PSI < 0.25         -> LOW-to-MODERATE
#   PSI >= 0.25                -> HIGH, material distribution shift
#
# The engine never compares raw feature values across baseline/runtime --
# both are expressed in the same quantile-bin index space fitted once on
# the baseline, so units/scale are always compatible by construction.

DRIFT_LEVEL_NONE = "NONE"
DRIFT_LEVEL_LOW = "LOW"
DRIFT_LEVEL_MODERATE = "MODERATE"
DRIFT_LEVEL_HIGH = "HIGH"
DRIFT_LEVEL_INSUFFICIENT = "INSUFFICIENT_DATA"

_INSUFFICIENT_DATA_RESULT = {
    "drift_detected": False,
    "drift_score": 0.0,
    "drift_level": DRIFT_LEVEL_INSUFFICIENT,
    "affected_features": [],
    "model_trust_modifier": 1.0,
    "recommended_action": "NORMAL",
    "status": "INSUFFICIENT_DATA",
}


class ConceptDriftEngine:
    """
    fit_baseline(X_reference)  : call ONCE, on a held-out slice of the
        SAME processed training/validation feature matrix already used to
        train ae_model / rf_aug / lstm_model (e.g. X_val). Fits per-feature
        quantile bin edges (n_bins, default 10 = deciles) and the baseline
        (expected) bin proportions. This is the "baseline/training
        distribution" the PROMPT specifies.

    update(x_processed)        : call once per inference-time flow (a single
        processed feature row, same column order as fit_baseline). Appends
        to a bounded rolling buffer; does not compute PSI itself (cheap).

    assess()                   : computes PSI per feature between the
        current rolling buffer and the frozen baseline bins, aggregates into
        a single finite drift_score, and returns the structured result the
        PROMPT specifies. Safe against NaN/Inf inputs (sanitized on the way
        in) and against too little runtime data (explicit INSUFFICIENT_DATA
        branch, never a fabricated NaN score).
    """

    def __init__(self, feature_names, n_bins: int = 10, window_size: int = 500,
                 min_samples: int = 50, low_threshold: float = 0.10,
                 moderate_threshold: float = 0.25, high_threshold: float = 0.40,
                 trust_modifier_floor: float = 0.40, epsilon: float = 1e-4):
        self.feature_names = list(feature_names)
        self.n_features = len(self.feature_names)
        self.n_bins = n_bins
        self.window_size = window_size
        self.min_samples = min_samples
        self.low_threshold = low_threshold
        self.moderate_threshold = moderate_threshold
        self.high_threshold = high_threshold
        self.trust_modifier_floor = trust_modifier_floor
        self.epsilon = epsilon

        self._bin_edges = None            # list[np.ndarray], one per feature
        self._baseline_proportions = None  # list[np.ndarray], one per feature
        self._fitted = False

        self._buffer = deque(maxlen=window_size)
        self._history = deque(maxlen=200)  # rolling drift_score history for PHASE 10 trend reporting

    # ---- baseline -------------------------------------------------
    def fit_baseline(self, X_reference: np.ndarray):
        X_reference = np.asarray(X_reference, dtype=np.float64)
        X_reference = np.where(np.isfinite(X_reference), X_reference, np.nan)
        if X_reference.shape[1] != self.n_features:
            raise ValueError(
                f"ConceptDriftEngine.fit_baseline: reference has "
                f"{X_reference.shape[1]} columns, expected {self.n_features} "
                f"(feature_names length) -- feature representation mismatch."
            )
        edges, props = [], []
        quantiles = np.linspace(0.0, 1.0, self.n_bins + 1)
        for j in range(self.n_features):
            col = X_reference[:, j]
            col = col[~np.isnan(col)]
            if len(col) == 0:
                col = np.array([0.0, 0.0])
            e = np.unique(np.nanquantile(col, quantiles))
            if len(e) < 2:
                e = np.array([col.min() - 1e-6, col.min() + 1e-6])
            e[0], e[-1] = -np.inf, np.inf
            counts, _ = np.histogram(col, bins=e)
            p = counts / max(1, counts.sum())
            edges.append(e)
            props.append(p)
        self._bin_edges = edges
        self._baseline_proportions = props
        self._fitted = True
        return self

    # ---- runtime buffer --------------------------------------------
    def update(self, x_processed):
        x_processed = np.asarray(x_processed, dtype=np.float64).reshape(-1)
        x_processed = np.where(np.isfinite(x_processed), x_processed, np.nan)
        self._buffer.append(x_processed)

    # ---- assessment --------------------------------------------------
    def assess(self) -> dict:
        if not self._fitted:
            result = dict(_INSUFFICIENT_DATA_RESULT)
            result["recommended_action"] = "NORMAL"
            return result
        if len(self._buffer) < self.min_samples:
            return dict(_INSUFFICIENT_DATA_RESULT)

        recent = np.vstack(self._buffer)
        per_feature_psi = {}
        for j, name in enumerate(self.feature_names):
            col = recent[:, j]
            col = col[~np.isnan(col)]
            expected = self._baseline_proportions[j]
            if len(col) == 0:
                per_feature_psi[name] = 0.0
                continue
            counts, _ = np.histogram(col, bins=self._bin_edges[j])
            actual = counts / max(1, counts.sum())
            actual = np.clip(actual, self.epsilon, None)
            expected_c = np.clip(expected, self.epsilon, None)
            psi = float(np.sum((actual - expected_c) * np.log(actual / expected_c)))
            if not math.isfinite(psi):
                psi = 0.0
            per_feature_psi[name] = max(0.0, psi)

        drift_score = float(np.mean(list(per_feature_psi.values()))) if per_feature_psi else 0.0
        drift_score = drift_score if math.isfinite(drift_score) else 0.0
        drift_score = float(min(drift_score, 5.0))  # bounded ceiling, always finite

        affected_features = sorted(
            [f for f, v in per_feature_psi.items() if v >= self.low_threshold],
            key=lambda f: per_feature_psi[f], reverse=True,
        )

        if drift_score >= self.high_threshold:
            level, action = DRIFT_LEVEL_HIGH, "CONSERVATIVE"
        elif drift_score >= self.moderate_threshold:
            level, action = DRIFT_LEVEL_MODERATE, "CONSERVATIVE"
        elif drift_score >= self.low_threshold:
            level, action = DRIFT_LEVEL_LOW, "CAUTION"
        else:
            level, action = DRIFT_LEVEL_NONE, "NORMAL"

        # model_trust_modifier: linearly decays from 1.0 (no drift) toward
        # trust_modifier_floor (default 0.40, never 0 -- drift dampens trust,
        # it never zeroes it out) as drift_score crosses the HIGH threshold.
        trust_modifier = 1.0 - (1.0 - self.trust_modifier_floor) * min(1.0, drift_score / max(self.high_threshold, self.epsilon))
        trust_modifier = float(min(1.0, max(self.trust_modifier_floor, trust_modifier)))

        result = {
            "drift_detected": level != DRIFT_LEVEL_NONE,
            "drift_score": round(drift_score, 6),
            "drift_level": level,
            "affected_features": affected_features[:10],
            "per_feature_psi": {k: round(v, 6) for k, v in per_feature_psi.items()},
            "model_trust_modifier": round(trust_modifier, 4),
            "recommended_action": action,
            "n_baseline_samples_per_feature_bins": self.n_bins,
            "n_runtime_samples": len(recent),
            "status": "VALID",
        }
        self._history.append(result["drift_score"])
        return result

    def score_history(self):
        return list(self._history)

# ----- from notebook cell 111 -----
# ============================================================
# NEW: INSTANTIATE + FIT THE CONCEPT DRIFT ENGINE ON THE EXISTING FEATURE PIPELINE
# ============================================================
# Uses the SAME processed feature representation the trained models consume
# (Preprocessor.numeric_columns + categorical_columns, in that exact order --
# the same order Preprocessor.transform() returns). Baseline is fit on the
# EXISTING X_val (already-processed validation matrix from the main driver)
# -- never on raw/unscaled columns, and this never refits the Preprocessor
# itself.
#
# DEPLOYMENT PATCH (app.py context has no notebook `pre` / `X_val` globals):
# the original notebook cell raised RuntimeError here if run outside a
# kernel session that already had `pre` and `X_val`. Outside the notebook
# that is *always* true, so instead of raising, this module now starts the
# engine unfitted (CONCEPT_DRIFT_ENGINE = None) and exposes
# init_concept_drift_engine() for app.py to call explicitly once it has
# loaded the exported Preprocessor (and, optionally, a saved baseline
# feature matrix). No logic inside ConceptDriftEngine itself was changed.
CONCEPT_DRIFT_ENGINE = None
_drift_feature_names = None


def init_concept_drift_engine(pre_obj, X_baseline=None, n_bins=10, window_size=500, min_samples=50):
    """Call once at app startup: pre_obj = the loaded (deployment) Preprocessor,
    X_baseline = an already-processed reference matrix (e.g. exported
    drift_baseline_matrix.npy from Section 38/39) to fit the baseline
    distribution on. If X_baseline is None, the engine still monitors live
    traffic but reports drift as unavailable ("insufficient data") until
    fit_baseline() is called some other way -- this mirrors the existing
    engine's own min_samples guard rather than inventing new behavior."""
    global CONCEPT_DRIFT_ENGINE, _drift_feature_names
    _drift_feature_names = pre_obj.numeric_columns + pre_obj.categorical_columns
    CONCEPT_DRIFT_ENGINE = ConceptDriftEngine(_drift_feature_names, n_bins=n_bins,
                                               window_size=window_size, min_samples=min_samples)
    if X_baseline is not None:
        CONCEPT_DRIFT_ENGINE.fit_baseline(np.asarray(X_baseline, dtype=np.float64))
    return CONCEPT_DRIFT_ENGINE

# ----- from notebook cell 113 -----
# ============================================================
# PHASE 3: ADAPTIVE RUNTIME THRESHOLDING
# ============================================================
# Does NOT replace any existing offline threshold-tuning experiment
# (Sections 22-25: select_threshold_percentile / select_threshold_roc /
# select_threshold_adaptive / find_best_f1_threshold, etc.) -- those remain
# the authoritative OFFLINE calibration and their outputs (e.g. the tuned
# AE/IF/LSTM/RF thresholds already stored in `threshold` / CONFIG) are used
# here ONLY as the `base_threshold` input. This engine computes an
# additional, ONLINE, explainable adjustment on top of that fixed base for
# a single runtime decision -- it never mutates the offline-tuned values.
#
# effective_threshold = clip(
#     base_threshold
#     + reliability_adjustment
#     + fpr_adjustment
#     + stability_adjustment
#     + drift_adjustment
#     + escalation_adjustment,
#     minimum_threshold, maximum_threshold
# )
#
# Every adjustment term is an explicit, bounded, independently-configurable
# function of one input signal, so the total displacement from
# base_threshold is provably bounded even if every signal is simultaneously
# at its worst value.


class AdaptiveThresholdConfig:
    """All weights/bounds are explicit fields on this object (PROMPT
    requirement: 'explicit, configurable, documented, bounded')."""

    def __init__(self,
                 minimum_threshold: float = 0.20,
                 maximum_threshold: float = 0.95,
                 neutral_reliability: float = 0.50,
                 reliability_weight: float = 0.10,   # low reliability -> higher threshold (more evidence required)
                 fpr_weight: float = 0.10,            # high historical FPR -> higher threshold
                 stability_weight: float = 0.08,      # unstable confidence -> higher threshold
                 drift_weight: float = 0.12,          # high concept drift -> higher threshold (be conservative)
                 escalation_weight: float = 0.10,      # high temporal escalation -> LOWER threshold (act sooner)
                 max_single_adjustment: float = 0.15):  # per-term cap, prevents any one signal from dominating
        self.minimum_threshold = minimum_threshold
        self.maximum_threshold = maximum_threshold
        self.neutral_reliability = neutral_reliability
        self.reliability_weight = reliability_weight
        self.fpr_weight = fpr_weight
        self.stability_weight = stability_weight
        self.drift_weight = drift_weight
        self.escalation_weight = escalation_weight
        self.max_single_adjustment = max_single_adjustment


ADAPTIVE_THRESHOLD_CONFIG = AdaptiveThresholdConfig()


class AdaptiveThresholdEngine:
    def __init__(self, config: "AdaptiveThresholdConfig" = None):
        self.config = config or ADAPTIVE_THRESHOLD_CONFIG

    def _cap(self, value):
        c = self.config.max_single_adjustment
        v, _ = sanitize_numeric(value, fallback=0.0)
        return float(min(c, max(-c, v)))

    def compute(self, base_threshold: float,
                reliability_score=None, historical_fpr=None,
                confidence_stability=None, drift_score=None,
                drift_level: str = None, temporal_escalation_score=None,
                config: "AdaptiveThresholdConfig" = None) -> dict:
        cfg = config or self.config

        base_threshold, _ = sanitize_numeric(base_threshold, fallback=0.5)

        # --- reliability adjustment: shrink toward neutral prior when unknown
        reliability_score, _ = sanitize_numeric(reliability_score, fallback=cfg.neutral_reliability)
        reliability_adjustment = self._cap(cfg.reliability_weight * (cfg.neutral_reliability - reliability_score))

        # --- historical FPR adjustment: no history -> no adjustment (0.0), not a penalty
        if historical_fpr is None:
            fpr_adjustment = 0.0
        else:
            historical_fpr, _ = sanitize_numeric(historical_fpr, fallback=0.0)
            fpr_adjustment = self._cap(cfg.fpr_weight * historical_fpr)

        # --- confidence stability adjustment: unknown stability treated as neutral (0.5), not unstable
        if confidence_stability is None:
            stability_adjustment = self._cap(cfg.stability_weight * 0.5)
        else:
            confidence_stability, _ = sanitize_numeric(confidence_stability, fallback=0.5)
            stability_adjustment = self._cap(cfg.stability_weight * (1.0 - confidence_stability))

        # --- concept drift adjustment: prefer the engine's own drift_score;
        #     if unavailable, fall back to a coarse level->score map so the
        #     term is never silently skipped just because the score is missing.
        if drift_score is None:
            _level_fallback = {"NONE": 0.0, "LOW": 0.15, "MODERATE": 0.30,
                                "HIGH": 0.50, "INSUFFICIENT_DATA": 0.0, None: 0.0}
            drift_component = _level_fallback.get(drift_level, 0.0)
        else:
            drift_component, _ = sanitize_numeric(drift_score, fallback=0.0)
            drift_component = min(1.0, drift_component)  # PSI can exceed 1; cap the *input* to this term
        drift_adjustment = self._cap(cfg.drift_weight * drift_component)

        # --- temporal escalation adjustment: LOWERS the threshold (more
        #     aggressive) as escalation rises -- the only negative-signed term.
        if temporal_escalation_score is None:
            escalation_adjustment = 0.0
        else:
            temporal_escalation_score, _ = sanitize_numeric(temporal_escalation_score, fallback=0.0)
            escalation_adjustment = self._cap(-cfg.escalation_weight * temporal_escalation_score)

        effective_threshold = (base_threshold + reliability_adjustment + fpr_adjustment
                                + stability_adjustment + drift_adjustment + escalation_adjustment)
        effective_threshold, _ = sanitize_numeric(effective_threshold, fallback=base_threshold)
        effective_threshold = float(min(cfg.maximum_threshold, max(cfg.minimum_threshold, effective_threshold)))

        delta = effective_threshold - base_threshold
        if delta >= 0.05:
            policy = "CONSERVATIVE"
        elif delta <= -0.05:
            policy = "AGGRESSIVE"
        else:
            policy = "NORMAL"

        return {
            "base_threshold": round(base_threshold, 6),
            "effective_threshold": round(effective_threshold, 6),
            "adjustments": {
                "reliability": round(reliability_adjustment, 6),
                "historical_fpr": round(fpr_adjustment, 6),
                "confidence_stability": round(stability_adjustment, 6),
                "concept_drift": round(drift_adjustment, 6),
                "temporal_escalation": round(escalation_adjustment, 6),
            },
            "minimum_threshold": cfg.minimum_threshold,
            "maximum_threshold": cfg.maximum_threshold,
            "decision_policy": policy,
            "status": "VALID",
        }


ADAPTIVE_THRESHOLD_ENGINE = AdaptiveThresholdEngine()

# ----- from notebook cell 115 -----
# ============================================================
# PHASE 4: TEMPORAL THREAT ESCALATION
# ============================================================
# Tracks a bounded, per-source_id event history (risk_score, confidence,
# fingerprint_id, target_id, verified_malicious) inside a configurable
# time window. Does NOT invent attack-stage labels (kill-chain stages,
# etc.) that aren't supported by ground truth in this dataset -- it uses
# only a generic, explainable escalation mechanism built from signals the
# rest of the pipeline already produces (risk score, confidence, repeated
# Decision-Path Fingerprints, target diversity, and verified outcomes from
# AttackMemoryEngine / DecisionRegistry).


ESCALATION_LEVEL_NONE = "NONE"
ESCALATION_LEVEL_LOW = "LOW"
ESCALATION_LEVEL_MODERATE = "MODERATE"
ESCALATION_LEVEL_HIGH = "HIGH"


class TemporalThreatEscalationEngine:
    def __init__(self, time_window_seconds: int = 600, max_events_per_source: int = 200,
                 low_threshold: float = 0.25, moderate_threshold: float = 0.50,
                 high_threshold: float = 0.75,
                 weights=None):
        self.time_window_seconds = time_window_seconds
        self.max_events_per_source = max_events_per_source
        self.low_threshold = low_threshold
        self.moderate_threshold = moderate_threshold
        self.high_threshold = high_threshold
        self.weights = weights or {
            "frequency": 0.25, "severity_trend": 0.25,
            "repeated_behavior": 0.30, "verified_history": 0.20,
        }
        w_sum = sum(self.weights.values()) or 1.0
        self.weights = {k: v / w_sum for k, v in self.weights.items()}
        self._events = defaultdict(lambda: deque(maxlen=max_events_per_source))

    def track_event(self, source_id, target_id=None, risk_score=None, confidence=None,
                     fingerprint_id_=None, verified_malicious=None, timestamp=None) -> dict:
        """Call once per NEW decision for this source_id (independent of
        outcome; `verified_malicious` may be filled in later via
        update_verification())."""
        risk_score, _ = sanitize_numeric(risk_score, fallback=0.0)
        confidence, _ = sanitize_numeric(confidence, fallback=0.0)
        event = {
            "timestamp": timestamp or datetime.now(timezone.utc),
            "target_id": target_id,
            "risk_score": risk_score,
            "confidence": confidence,
            "fingerprint_id": fingerprint_id_,
            "verified_malicious": verified_malicious,
        }
        self._events[source_id].append(event)
        return event

    def update_verification(self, source_id, fingerprint_id_, verified_malicious: bool):
        """Backfills the most recent matching event's verified_malicious flag
        once post-action verification completes (VERIFIED outcomes only,
        same leakage-prevention rule used by closed_loop_feedback_v2)."""
        for ev in reversed(self._events.get(source_id, [])):
            if ev["fingerprint_id"] == fingerprint_id_ and ev["verified_malicious"] is None:
                ev["verified_malicious"] = verified_malicious
                return True
        return False

    def _window_events(self, source_id, time_window_seconds, now):
        cutoff = now - timedelta(seconds=time_window_seconds)
        return [e for e in self._events.get(source_id, []) if e["timestamp"] >= cutoff]

    def assess(self, source_id, time_window_seconds: int = None, now=None) -> dict:
        window_seconds = time_window_seconds or self.time_window_seconds
        now = now or datetime.now(timezone.utc)
        events = self._window_events(source_id, window_seconds, now)
        event_count = len(events)

        if event_count == 0:
            return {
                "event_count": 0, "time_window_seconds": window_seconds,
                "severity_trend": "STABLE", "repeated_behavior_score": 0.0,
                "target_diversity_score": 0.0, "temporal_escalation_score": 0.0,
                "temporal_escalation_level": ESCALATION_LEVEL_NONE,
                "status": "INSUFFICIENT_DATA",
            }

        # --- frequency component: normalized event count, saturating at 10 events/window
        frequency_component = min(1.0, event_count / 10.0)

        # --- severity trend: mean risk of the second half of the window vs
        #     the first half (generic, ordering-only escalation signal --
        #     no invented attack "stages").
        if event_count >= 4:
            mid = event_count // 2
            first_half = [e["risk_score"] for e in events[:mid]]
            second_half = [e["risk_score"] for e in events[mid:]]
            first_mean = sum(first_half) / max(1, len(first_half))
            second_mean = sum(second_half) / max(1, len(second_half))
            diff = second_mean - first_mean
            if diff > 0.05:
                severity_trend = "INCREASING"
            elif diff < -0.05:
                severity_trend = "DECREASING"
            else:
                severity_trend = "STABLE"
            severity_trend_component = max(0.0, min(1.0, 0.5 + diff))
        else:
            severity_trend = "STABLE"
            severity_trend_component = 0.5

        # --- repeated behavior: how concentrated events are on the single
        #     most-common fingerprint (repeated decision-path pattern).
        fps = [e["fingerprint_id"] for e in events if e["fingerprint_id"]]
        if fps:
            most_common_count = Counter(fps).most_common(1)[0][1]
            repeated_behavior_score = most_common_count / event_count
        else:
            repeated_behavior_score = 0.0

        # --- target diversity: unique targets touched by this source
        #     (multiple targets from one source is itself a signal, tracked
        #     for reporting; it is NOT weighted into the score by default
        #     since a single high-value target can be equally serious --
        #     left available for deployments that want to weight it).
        targets = [e["target_id"] for e in events if e["target_id"] is not None]
        target_diversity_score = (len(set(targets)) / event_count) if targets else 0.0

        # --- verified history: fraction of already-VERIFIED events in this
        #     window that were confirmed malicious (None = not yet verified,
        #     excluded, never treated as benign).
        verified = [e["verified_malicious"] for e in events if e["verified_malicious"] is not None]
        verified_component = (sum(1 for v in verified if v) / len(verified)) if verified else 0.0

        temporal_escalation_score = (
            self.weights["frequency"] * frequency_component
            + self.weights["severity_trend"] * severity_trend_component
            + self.weights["repeated_behavior"] * repeated_behavior_score
            + self.weights["verified_history"] * verified_component
        )
        temporal_escalation_score, _ = sanitize_numeric(temporal_escalation_score, fallback=0.0)
        temporal_escalation_score = float(min(1.0, max(0.0, temporal_escalation_score)))

        if temporal_escalation_score >= self.high_threshold:
            level = ESCALATION_LEVEL_HIGH
        elif temporal_escalation_score >= self.moderate_threshold:
            level = ESCALATION_LEVEL_MODERATE
        elif temporal_escalation_score >= self.low_threshold:
            level = ESCALATION_LEVEL_LOW
        else:
            level = ESCALATION_LEVEL_NONE

        return {
            "event_count": event_count,
            "time_window_seconds": window_seconds,
            "severity_trend": severity_trend,
            "repeated_behavior_score": round(repeated_behavior_score, 6),
            "target_diversity_score": round(target_diversity_score, 6),
            "temporal_escalation_score": round(temporal_escalation_score, 6),
            "temporal_escalation_level": level,
            "n_verified_in_window": len(verified),
            "status": "VALID",
        }


TEMPORAL_ESCALATION_ENGINE = TemporalThreatEscalationEngine()

# ----- from notebook cell 117 -----
# ============================================================
# PHASE 5: FINAL MASTER PIPELINE
# ============================================================
# process_adaptive_closed_loop_ips() is a FOURTH, parallel entry point.
# process_flow_ips() / process_flow_ips_adaptive() / process_flow_ips_fingerprinted()
# are all left completely unmodified and remain independently usable -- this
# orchestrator is built ON TOP of process_flow_ips_fingerprinted()'s exact
# building blocks (same evidence adapter, fingerprint store, reliability
# engine, attack memory), inserting the THREE NEW mechanisms into the
# pipeline the PROMPT specifies:
#
#   ... ATTACK MEMORY -> CONCEPT DRIFT -> TEMPORAL ESCALATION
#       -> ADAPTIVE RUNTIME THRESHOLD -> FINAL RISK SCORE -> RESPONSE ...
#
# How each new mechanism actually changes the outcome (not just reported):
#   1) CONCEPT DRIFT   -> model_trust_modifier dampens the risk score toward
#                          a cautious mid-point (never toward false calm)
#                          whenever drift is elevated, and feeds the
#                          adaptive threshold's concept_drift adjustment.
#   2) TEMPORAL ESCALATION -> blended into the risk score (bounded, capped
#                          adjustment, same pattern as the EXISTING
#                          attack-memory blend in compute_risk_score_with_memory)
#                          AND lowers the adaptive effective_threshold, making
#                          escalating sources easier to act on sooner.
#   3) ADAPTIVE THRESHOLD -> the resulting effective_threshold rescales
#                          AdaptiveResponseConfig's three risk cut-points
#                          (high/medium/low) proportionally, so the SAME
#                          risk score can select a different response action
#                          depending on reliability / drift / escalation.


def blend_risk_with_temporal_escalation(risk_result: dict, escalation_result: dict,
                                         escalation_weight: float = 0.20) -> dict:
    """Bounded, capped blend -- same pattern as the EXISTING
    compute_risk_score_with_memory(): temporal escalation nudges the risk
    score toward the escalation score, scaled by escalation_weight, and can
    never single-handedly flip a low-risk decision into a high-risk one."""
    base_score = risk_result["risk_score"]
    esc_score, _ = sanitize_numeric(escalation_result.get("temporal_escalation_score"), fallback=0.0)
    if escalation_result.get("status") != "VALID":
        adjustment = 0.0
        adjusted = base_score
    else:
        adjustment = escalation_weight * (esc_score - base_score)
        adjusted = min(1.0, max(0.0, base_score + adjustment))
    result = dict(risk_result)
    result["risk_score_pre_temporal_escalation"] = base_score
    result["risk_score"] = adjusted
    result["temporal_escalation_adjustment"] = round(adjustment, 6)
    return result


def apply_drift_trust_to_risk(risk_result: dict, drift_result: dict, neutral_point: float = 0.55) -> dict:
    """Dampens the risk score toward a mildly cautious neutral point
    (0.55, not 0.0 or 0.5) as model_trust_modifier falls under drift -- i.e.
    when the detectors themselves are less trustworthy, the system biases
    toward continued caution rather than confidently declaring 'benign'.
    trust_modifier == 1.0 (no drift) leaves the risk score untouched."""
    trust_modifier, _ = sanitize_numeric(drift_result.get("model_trust_modifier"), fallback=1.0)
    trust_modifier = min(1.0, max(0.0, trust_modifier))
    base_score = risk_result["risk_score"]
    adjusted = trust_modifier * base_score + (1.0 - trust_modifier) * neutral_point
    result = dict(risk_result)
    result["risk_score_pre_drift_adjustment"] = base_score
    result["risk_score"] = float(min(1.0, max(0.0, adjusted)))
    result["drift_trust_modifier_applied"] = trust_modifier
    return result


def scale_response_config_by_threshold(base_config: "AdaptiveResponseConfig",
                                        threshold_result: dict) -> "AdaptiveResponseConfig":
    """Rescales the three risk cut-points of AdaptiveResponseConfig by the
    ratio effective_threshold / base_threshold (clipped to a sane [0.5, 2.0]
    multiplier so a pathological ratio can never invert or degenerate the
    cut-points). This is how the effective_threshold produced in PHASE 3
    actually changes the response DECISION, not just an advisory number."""
    base_t, _ = sanitize_numeric(threshold_result.get("base_threshold"), fallback=0.5)
    eff_t, _ = sanitize_numeric(threshold_result.get("effective_threshold"), fallback=base_t)
    ratio = eff_t / base_t if base_t > 1e-6 else 1.0
    ratio = float(min(2.0, max(0.5, ratio)))
    return AdaptiveResponseConfig(
        high_risk_threshold=min(0.98, base_config.high_risk_threshold * ratio),
        medium_risk_threshold=min(0.90, base_config.medium_risk_threshold * ratio),
        low_risk_threshold=min(0.80, base_config.low_risk_threshold * ratio),
        high_reliability_threshold=base_config.high_reliability_threshold,
        high_fp_probability_threshold=base_config.high_fp_probability_threshold,
    )


def process_adaptive_closed_loop_ips(decision: dict, source_id, target_id=None,
                                      x_processed=None, mitre_tactic=None,
                                      shap_top_features=None, attack_severity=None,
                                      asset_criticality=None, repeat_offense_count=0,
                                      traffic_pattern="unspecified",
                                      base_threshold: float = 0.5,
                                      registry: "DecisionRegistry" = None,
                                      fpr_calibrator: "PathFPRCalibrator" = None,
                                      reliability_engine: "DecisionPathReliabilityEngine" = None,
                                      fingerprint_store: "DecisionPathFingerprintStore" = None,
                                      stability_tracker: "ConfidenceStabilityTracker" = None,
                                      memory: "AttackMemoryEngine" = None,
                                      executor: "ActionExecutor" = None,
                                      response_config: "AdaptiveResponseConfig" = None,
                                      drift_engine: "ConceptDriftEngine" = None,
                                      temporal_engine: "TemporalThreatEscalationEngine" = None,
                                      threshold_engine: "AdaptiveThresholdEngine" = None,
                                      use_attack_memory: bool = True, memory_weight: float = 0.15,
                                      escalation_weight: float = 0.20) -> dict:
    """
    NETWORK FLOW -> PREPROCESSING (caller-supplied `decision` + `x_processed`)
      -> HYBRID DETECTION (already baked into `decision`, from hybrid_decide())
      -> EVIDENCE VECTOR -> MODEL AGREEMENT -> CONFIDENCE STABILITY
      -> DECISION-PATH FINGERPRINT -> FINGERPRINT HISTORY -> RELIABILITY
      -> ATTACK MEMORY -> CONCEPT DRIFT -> TEMPORAL ESCALATION
      -> ADAPTIVE RUNTIME THRESHOLD -> FINAL RISK SCORE
      -> RESPONSE / ADAPTIVE RESPONSE -> POST-ACTION MONITORING (started here;
         verification/rollback/feedback happen in
         close_adaptive_closed_loop_monitoring_and_verify(), same 2-call
         pattern as every other orchestrator in this notebook).

    Returns ONE structured, PHASE 6-shaped, fully-sanitized result dict.
    Raises nothing on bad numeric inputs -- every stage sanitizes its own
    inputs/outputs; the final `validation` block reports what happened.
    """
    request_id = str(uuid.uuid4())
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR
    reliability_engine = reliability_engine or PATH_RELIABILITY_ENGINE
    fingerprint_store = fingerprint_store or DECISION_PATH_FINGERPRINT_STORE
    stability_tracker = stability_tracker or CONFIDENCE_STABILITY_TRACKER
    memory = memory or ATTACK_MEMORY_ENGINE
    executor = executor or ACTION_EXECUTOR
    drift_engine = drift_engine or CONCEPT_DRIFT_ENGINE
    temporal_engine = temporal_engine or TEMPORAL_ESCALATION_ENGINE
    threshold_engine = threshold_engine or ADAPTIVE_THRESHOLD_ENGINE
    response_config = response_config or ADAPTIVE_RESPONSE_CONFIG

    sanitize_stats = dict(_SANITIZE_STATS_TEMPLATE)

    # ---- EVIDENCE / AGREEMENT / DECISION PATH (existing, unmodified) ----
    evidence = ids_evidence_adapter(decision, source_id, mitre_tactic=mitre_tactic, decision_id=request_id)
    path = evidence["decision_path"]

    # ---- CONFIDENCE STABILITY (existing, unmodified) ----
    stability_result = stability_tracker.update(path, evidence.get("confidence"))

    # ---- DECISION-PATH FINGERPRINT + HISTORY (existing, unmodified) ----
    fingerprint = compute_decision_path_fingerprint(
        evidence, confidence_stability_level=stability_result["stability_level"],
        traffic_pattern=traffic_pattern,
    )
    fid = fingerprint_store.observe(fingerprint, confidence=evidence.get("confidence"),
                                     confidence_stability=stability_result["confidence_stability"])

    # ---- RELIABILITY (existing, unmodified) ----
    reliability_engine.observe_decision(path, evidence["model_agreement_count"], evidence["confidence"])
    evidence_vector = build_evidence_vector(evidence, reliability_engine, shap_top_features,
                                             attack_severity, asset_criticality, repeat_offense_count)
    evidence_vector["fingerprint_id"] = fid
    evidence_vector["confidence_stability"] = stability_result

    # ---- ATTACK MEMORY + BASE RISK (existing, unmodified) ----
    base_risk_result = compute_risk_score(evidence_vector)
    if use_attack_memory:
        risk_result = compute_risk_score_with_memory(evidence_vector, fid, memory=memory,
                                                       base_risk_result=base_risk_result,
                                                       memory_weight=memory_weight)
    else:
        risk_result = base_risk_result

    # ---- NEW: CONCEPT DRIFT ----
    if x_processed is not None:
        drift_engine.update(x_processed)
    drift_result = drift_engine.assess()
    risk_result = apply_drift_trust_to_risk(risk_result, drift_result)

    # ---- NEW: TEMPORAL THREAT ESCALATION ----
    temporal_engine.track_event(source_id, target_id=target_id, risk_score=risk_result["risk_score"],
                                 confidence=evidence.get("confidence"), fingerprint_id_=fid)
    escalation_result = temporal_engine.assess(source_id)
    risk_result = blend_risk_with_temporal_escalation(risk_result, escalation_result,
                                                        escalation_weight=escalation_weight)

    # ---- NEW: ADAPTIVE RUNTIME THRESHOLD ----
    threshold_result = threshold_engine.compute(
        base_threshold=base_threshold,
        reliability_score=evidence_vector.get("path_reliability_score"),
        historical_fpr=evidence_vector.get("historical_fpr"),
        confidence_stability=stability_result.get("confidence_stability"),
        drift_score=drift_result.get("drift_score") if drift_result.get("status") == "VALID" else None,
        drift_level=drift_result.get("drift_level"),
        temporal_escalation_score=escalation_result.get("temporal_escalation_score")
        if escalation_result.get("status") == "VALID" else None,
    )
    scaled_response_config = scale_response_config_by_threshold(response_config, threshold_result)

    # ---- RESPONSE (existing selector, but fed the THRESHOLD-SCALED config
    #      -- this is how PHASE 3's effective_threshold actually changes the
    #      response decision, not just an advisory readout) ----
    response_result = select_adaptive_response_action(risk_result, evidence_vector, scaled_response_config)
    duration_result = compute_response_duration(response_result["selected_action"], risk_result,
                                                 evidence_vector, repeat_offense_count)

    fingerprint_store._stats[fid]["previous_actions"][response_result["selected_action"].name] += 1

    # ---- REGISTRY / EXECUTOR / MONITORING (existing, unmodified) ----
    cost_style_action_choice = {
        "selected_action": response_result["selected_action"],
        "historical_fpr_used": evidence_vector["historical_fpr"],
        "expected_costs": {},
    }
    record = registry.create(evidence, cost_style_action_choice)
    record["risk_score"] = risk_result["risk_score"]
    record["reliability_score"] = evidence_vector["path_reliability_score"]
    record["response_duration_seconds"] = duration_result.get("duration_seconds")
    record["fingerprint_id"] = fid
    record["drift_level_at_decision"] = drift_result.get("drift_level")
    record["temporal_escalation_level_at_decision"] = escalation_result.get("temporal_escalation_level")

    memory.store(record["decision_id"], source_id, target_id, fid, evidence_vector,
                 risk_result["risk_score"], response_result["selected_action"].name,
                 duration_result.get("duration_seconds"))

    registry.transition(record["decision_id"], DecisionState.ACTIVE, note=response_result["reason"])
    executor.execute(record["decision_id"], source_id, response_result["selected_action"])
    registry.transition(record["decision_id"], DecisionState.MONITORING,
                         note="adaptive closed-loop response executed, monitoring window opened")
    MONITORING_ENGINE.start(record["decision_id"], source_id)

    explanation = generate_decision_explanation(record, evidence_vector, risk_result,
                                                 response_result, duration_result)
    top_factors = _rank_decision_factors(evidence_vector, risk_result, drift_result, escalation_result,
                                          threshold_result)

    result = {
        "request_id": request_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "system_status": "VALID",
        "detection": {
            "prediction": evidence.get("status"),
            "attack_type": None,
            "final_confidence": evidence.get("confidence"),
        },
        "model_outputs": {
            "random_forest": {"probability": evidence.get("rf_probability"), "flag": evidence.get("rf_flag")},
            "autoencoder": {"score": evidence.get("ae_score"), "flag": evidence.get("ae_flag")},
            "isolation_forest": {"score": evidence.get("if_score"), "flag": evidence.get("if_flag")},
            "lstm": {"probability": evidence.get("lstm_probability"), "flag": evidence.get("lstm_flag")},
        },
        "model_agreement": {
            "agreement_count": evidence.get("model_agreement_count"),
            "agreement_ratio": evidence_vector.get("model_agreement_score"),
        },
        "confidence_stability": {
            "score": stability_result.get("confidence_stability"),
            "level": stability_result.get("stability_level"),
        },
        "decision_path": {
            "fingerprint_id": fid,
            "reliability_score": evidence_vector.get("path_reliability_score"),
            "historical_samples": evidence_vector.get("path_reliability_detail", {}).get("n_decisions"),
        },
        "attack_memory": risk_result.get("attack_memory") or {"similar_cases": 0, "historical_risk": None},
        "concept_drift": drift_result,
        "temporal_escalation": escalation_result,
        "adaptive_threshold": threshold_result,
        "risk": {"score": risk_result["risk_score"], "level": _risk_level(risk_result["risk_score"])},
        "response": {
            "action": response_result["selected_action"].name,
            "duration_seconds": duration_result.get("duration_seconds"),
            "reason": response_result.get("reason"),
        },
        "decision_provenance": {"top_factors": top_factors},
        "_internal": {  # kept for close_adaptive_closed_loop_monitoring_and_verify(); not part of the public contract
            "decision_id": record["decision_id"], "fingerprint_id": fid,
            "evidence_vector": evidence_vector, "risk_result": risk_result,
        },
    }

    # ---- PHASE 7: FINAL RECURSIVE SANITIZATION + VALIDATION ----
    public_result = {k: v for k, v in result.items() if k != "_internal"}
    sanitized_public, sanitize_stats = sanitize_metrics(public_result, fallback=0.0)
    validation = validate_result(sanitized_public)
    sanitized_public["validation"] = {
        "contains_nan": validation["contains_nan"], "contains_null": validation["contains_null"],
        "contains_infinity": validation["contains_infinity"], "status": validation["status"],
        "sanitization_replacements": sanitize_stats,
    }
    sanitized_public["_internal"] = result["_internal"]
    return sanitized_public


def _risk_level(score):
    score, _ = sanitize_numeric(score, fallback=0.0)
    if score >= 0.75:
        return "HIGH"
    if score >= 0.45:
        return "MEDIUM"
    if score >= 0.20:
        return "LOW"
    return "MINIMAL"


def _rank_decision_factors(evidence_vector, risk_result, drift_result, escalation_result, threshold_result):
    factors = [
        ("model_agreement", evidence_vector.get("model_agreement_score") or 0.0),
        ("path_reliability", 1.0 - (evidence_vector.get("path_reliability_score") or 0.5)),
        ("concept_drift", drift_result.get("drift_score") or 0.0),
        ("temporal_escalation", escalation_result.get("temporal_escalation_score") or 0.0),
        ("threshold_shift", abs((threshold_result.get("effective_threshold") or 0.5)
                                 - (threshold_result.get("base_threshold") or 0.5))),
    ]
    factors.sort(key=lambda kv: kv[1], reverse=True)
    return [{"factor": k, "weight": round(float(v), 6)} for k, v in factors[:5]]


def close_adaptive_closed_loop_monitoring_and_verify(decision_id, monitored_df, monitored_feature_matrix,
                                                       subsequent_evidence_list, lstm_model, config: "Config",
                                                       order_col=None,
                                                       registry: "DecisionRegistry" = None,
                                                       fpr_calibrator: "PathFPRCalibrator" = None,
                                                       reliability_engine: "DecisionPathReliabilityEngine" = None,
                                                       fingerprint_store: "DecisionPathFingerprintStore" = None,
                                                       memory: "AttackMemoryEngine" = None,
                                                       temporal_engine: "TemporalThreatEscalationEngine" = None,
                                                       rollback_engine: "SafeRollbackEngine" = None):
    """Same CONFIRMED / UNCERTAIN / FALSE_POSITIVE flow as
    close_fingerprinted_monitoring_and_verify(), PLUS: backfills the
    Temporal Threat Escalation Engine's verified_malicious flag for this
    source/fingerprint, so the NEXT assess() call on this source reflects
    real verified outcomes (verified_history component)."""
    registry = registry or DECISION_REGISTRY
    fpr_calibrator = fpr_calibrator or PATH_FPR_CALIBRATOR
    reliability_engine = reliability_engine or PATH_RELIABILITY_ENGINE
    fingerprint_store = fingerprint_store or DECISION_PATH_FINGERPRINT_STORE
    memory = memory or ATTACK_MEMORY_ENGINE
    temporal_engine = temporal_engine or TEMPORAL_ESCALATION_ENGINE
    rollback_engine = rollback_engine or SAFE_ROLLBACK_ENGINE

    for ev in subsequent_evidence_list:
        MONITORING_ENGINE.collect(decision_id, ev)
    window = MONITORING_ENGINE.get(decision_id)

    secondary_confidence = delayed_lstm_verify(monitored_df, monitored_feature_matrix,
                                                lstm_model, config, order_col=order_col)
    verification_result = classify_post_action_verification(secondary_confidence, window["repeat_flag_count"])
    label = verification_result["label"]

    record = registry.get(decision_id)
    record["monitoring"] = {
        "n_subsequent_flows_observed": len(window["collected_evidence"]),
        "repeat_flag_count": window["repeat_flag_count"],
        "secondary_confidence": secondary_confidence,
    }

    if label == VerificationLabel.CONFIRMED:
        registry.transition(decision_id, DecisionState.CONFIRMED, note=verification_result["reason"])
    elif label == VerificationLabel.FALSE_POSITIVE:
        rollback_engine.safe_rollback(decision_id, verification_result["reason"],
                                       reliability_score=record.get("reliability_score"),
                                       risk_score=record.get("risk_score"))

    fid = record.get("fingerprint_id")
    if fid:
        fingerprint_store.observe_outcome(fid, label, action=record["current_action"].name)
    memory.update_outcome(decision_id, verification_result=label)

    verified_malicious = (label == VerificationLabel.CONFIRMED) if label != VerificationLabel.UNCERTAIN else None
    if verified_malicious is not None and fid:
        temporal_engine.update_verification(record["source_id"], fid, verified_malicious)

    return closed_loop_feedback_v2(decision_id, registry, fpr_calibrator, reliability_engine, verification_result)
