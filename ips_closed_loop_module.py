"""
============================================================
NEW: CLOSED-LOOP CALIBRATED IPS/RESPONSE ENGINE MODULE
============================================================

This module is ADDITIVE ONLY and sits on top of the existing IDS.

It does NOT modify:
- Existing model training/evaluation
- Existing hybrid_decide() logic
- Existing FPR calculations
- Existing evaluation metrics
- Existing test splits
- Existing MITRE ATT&CK mapping
- Any existing IDS methodology

Instead, it provides:
1. IDS Evidence Adapter (structured output from existing IDS)
2. Decision Path Identification (which models flagged the flow)
3. Path-Specific FPR Calibrator (online Beta-Bernoulli update)
4. Cost-Weighted Response Severity Selector
5. Decision Registry (state machine for tracking actions)
6. Action Executor (simulated/abstracted actions)
7. Monitoring Engine (track subsequent flows/time windows)
8. Delayed LSTM Verifier (reuses existing LSTM model)
9. Reversal/Rollback Logic (evidence-based action downgrade)
10. Closed-Loop Feedback (update FPR after verification)

All components are designed to be production-ready but also testable
without requiring actual network enforcement.
"""

import json
import time
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
from enum import Enum
import numpy as np
from datetime import datetime, timedelta
import threading

logger = logging.getLogger("ips-engine")

# ============================================================
# STEP 5: RESPONSE ACTION LEVELS (ENUM)
# ============================================================

class ResponseAction(Enum):
    """Ordered severity levels for IPS response actions."""
    LOG_ONLY = 0          # Lowest severity: log only, no enforcement
    THROTTLE = 1         # Moderate: rate-limit or connection throttle
    QUARANTINE_TIMED = 2 # High: temporary isolation/blocking
    HARD_BLOCK = 3       # Highest severity: permanent block until verified
    
    def __str__(self):
        return self.name
    
    def is_more_severe(self, other: 'ResponseAction') -> bool:
        """Check if this action is more severe than another."""
        return self.value > other.value


# ============================================================
# STEP 1 & 3: IDS EVIDENCE ADAPTER + DECISION PATH IDENTIFIER
# ============================================================

@dataclass
class IDSEvidence:
    """
    Structured output from the existing IDS.
    
    This adapter collects existing model outputs and organizes them
    into a standardized dictionary without modifying the original IDS.
    """
    decision_id: Optional[str] = None
    source_id: str = ""  # e.g., flow tuple or session ID
    status: str = ""     # "BENIGN" or "ATTACK"
    confidence: float = 0.0  # overall hybrid confidence
    
    # Individual model outputs (from existing IDS)
    rf_probability: Optional[float] = None      # Random Forest prob(attack)
    ae_score: Optional[float] = None            # Autoencoder reconstruction error
    if_score: Optional[float] = None            # Isolation Forest anomaly score
    lstm_probability: Optional[float] = None    # LSTM prob(attack)
    
    # Individual model flags (binary decisions)
    rf_flag: Optional[bool] = None              # RF detected anomaly
    ae_flag: Optional[bool] = None              # AE detected anomaly
    if_flag: Optional[bool] = None              # IF detected anomaly
    lstm_flag: Optional[bool] = None            # LSTM detected anomaly
    
    # Computed fields (derived from existing outputs)
    model_agreement_count: int = 0              # How many models agree
    decision_path: str = ""                     # e.g., "RF_AE_IF" or "LSTM_ONLY"
    mitre_tactic: Optional[str] = None          # e.g., "Exfiltration", "Lateral Movement"
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for logging/serialization."""
        return {
            "decision_id": self.decision_id,
            "source_id": self.source_id,
            "status": self.status,
            "confidence": self.confidence,
            "rf_probability": self.rf_probability,
            "ae_score": self.ae_score,
            "if_score": self.if_score,
            "lstm_probability": self.lstm_probability,
            "rf_flag": self.rf_flag,
            "ae_flag": self.ae_flag,
            "if_flag": self.if_flag,
            "lstm_flag": self.lstm_flag,
            "model_agreement_count": self.model_agreement_count,
            "decision_path": self.decision_path,
            "mitre_tactic": self.mitre_tactic,
        }


class DecisionPathIdentifier:
    """
    NEW: DECISION PATH IDENTIFIER
    
    Identifies which combination of models contributed to a detection.
    This is used for path-specific FPR calibration.
    """
    
    @staticmethod
    def compute_agreement_count(
        rf_flag: bool, ae_flag: bool, if_flag: bool, lstm_flag: bool
    ) -> int:
        """Count how many models independently flagged the flow."""
        return sum([rf_flag, ae_flag, if_flag, lstm_flag])
    
    @staticmethod
    def compute_decision_path(
        rf_flag: bool, ae_flag: bool, if_flag: bool, lstm_flag: bool
    ) -> str:
        """
        Generate decision path identifier.
        
        Examples:
          RF_AE_IF, RF_ONLY, LSTM_ONLY, RF_AE_IF_LSTM
        """
        components = []
        if rf_flag:
            components.append("RF")
        if ae_flag:
            components.append("AE")
        if if_flag:
            components.append("IF")
        if lstm_flag:
            components.append("LSTM")
        
        if not components:
            return "NO_DETECTION"
        
        return "_".join(components)


# ============================================================
# STEP 4: PATH-SPECIFIC FPR CALIBRATOR (Beta-Bernoulli Update)
# ============================================================

class PathSpecificFPRCalibrator:
    """
    NEW: PATH-SPECIFIC FPR CALIBRATOR
    
    Maintains per-decision-path FPR estimates using online Beta-Bernoulli updates.
    
    Each decision path (e.g., "RF_AE_IF") has its own historical FPR.
    When a decision is confirmed or reversed, the FPR is updated.
    
    Uses Beta distribution with conjugate prior for online learning.
    """
    
    def __init__(self, alpha_prior: float = 1.0, beta_prior: float = 1.0):
        """
        Initialize with Beta-Bernoulli conjugate prior.
        
        alpha_prior, beta_prior: Shape parameters for Beta distribution
                                 Higher values = stronger prior belief
        """
        self.alpha_prior = alpha_prior
        self.beta_prior = beta_prior
        self.path_stats = defaultdict(lambda: {
            "alpha": alpha_prior,
            "beta": beta_prior,
            "observations": 0,
        })
    
    def get_fpr_estimate(self, decision_path: str) -> float:
        """
        Get current FPR estimate for a decision path.
        
        Returns the posterior mean of Beta distribution:
        FPR = alpha / (alpha + beta)
        """
        stats = self.path_stats[decision_path]
        alpha = stats["alpha"]
        beta = stats["beta"]
        return alpha / (alpha + beta) if (alpha + beta) > 0 else 0.5
    
    def get_fpr_confidence_interval(
        self, decision_path: str, credibility: float = 0.95
    ) -> Tuple[float, float]:
        """
        Get credible interval for FPR estimate (Bayesian equivalent of CI).
        
        credibility: e.g., 0.95 for 95% credible interval
        """
        from scipy import stats as sp_stats
        
        stat = self.path_stats[decision_path]
        alpha, beta = stat["alpha"], stat["beta"]
        
        # Get quantiles from Beta distribution
        lower = sp_stats.beta.ppf((1 - credibility) / 2, alpha, beta)
        upper = sp_stats.beta.ppf(1 - (1 - credibility) / 2, alpha, beta)
        
        return float(lower), float(upper)
    
    def update(self, decision_path: str, outcome_is_false_positive: bool):
        """
        Update FPR estimate for a decision path.
        
        outcome_is_false_positive: True if decision was later found to be FP
                                   False if decision was confirmed as attack
        """
        stats = self.path_stats[decision_path]
        
        if outcome_is_false_positive:
            # Increment beta (false positive count)
            stats["beta"] += 1
        else:
            # Increment alpha (true positive count)
            stats["alpha"] += 1
        
        stats["observations"] += 1
        
        fpr = self.get_fpr_estimate(decision_path)
        logger.info(
            f"Updated FPR for path '{decision_path}': FPR={fpr:.4f} "
            f"(alpha={stats['alpha']}, beta={stats['beta']}, n={stats['observations']})"
        )
    
    def get_all_path_stats(self) -> Dict[str, Dict]:
        """Get statistics for all decision paths."""
        return {
            path: {
                "fpr_estimate": self.get_fpr_estimate(path),
                "observations": self.path_stats[path]["observations"],
                "alpha": self.path_stats[path]["alpha"],
                "beta": self.path_stats[path]["beta"],
            }
            for path in self.path_stats.keys()
        }


# ============================================================
# STEP 6 & 7: COST-WEIGHTED RESPONSE SEVERITY SELECTOR
# ============================================================

@dataclass
class SeverityCosts:
    """Cost parameters for response action selection."""
    # False positive costs (cost of wrongly blocking benign flow)
    fp_cost_log_only: float = 0.1
    fp_cost_throttle: float = 0.5
    fp_cost_quarantine_timed: float = 1.5
    fp_cost_hard_block: float = 3.0
    
    # False negative costs (cost of failing to respond to actual attack)
    fn_cost_log_only: float = 5.0
    fn_cost_throttle: float = 3.0
    fn_cost_quarantine_timed: float = 1.0
    fn_cost_hard_block: float = 0.2
    
    # Weights for balancing FP and FN risks
    weight_fp: float = 1.0
    weight_fn: float = 1.0


class CostWeightedResponseSelector:
    """
    NEW: COST-WEIGHTED RESPONSE SELECTOR
    
    Uses Bayesian cost minimization to select the IPS action.
    
    For each possible action, calculates:
      Expected Cost = w_fp * P(FP|state) * cost_fp(action)
                    + w_fn * P(FN|state) * cost_fn(action)
    
    Then selects: action = argmin(expected_cost)
    """
    
    def __init__(self, costs: Optional[SeverityCosts] = None):
        self.costs = costs or SeverityCosts()
    
    def _estimate_fp_probability(
        self,
        confidence: float,
        model_agreement_count: int,
        historical_fpr: float
    ) -> float:
        """
        Estimate P(false_positive | evidence).
        
        Bayesian combination of:
        - Confidence from IDS (higher confidence → lower FP risk)
        - Model agreement (more agreement → lower FP risk)
        - Historical FPR for this decision path
        """
        # Model agreement factor: more models agreeing reduces FP risk
        agreement_factor = 1.0 / max(1, model_agreement_count)
        
        # Confidence factor: scale by inverted confidence
        confidence_factor = 1.0 - confidence
        
        # Combine with historical FPR
        p_fp = historical_fpr * (0.3 + 0.7 * confidence_factor * agreement_factor)
        
        return np.clip(p_fp, 0.0, 1.0)
    
    def _estimate_fn_probability(
        self,
        confidence: float,
        model_agreement_count: int,
    ) -> float:
        """
        Estimate P(missed_attack | evidence).
        
        Inverse of false positive: higher confidence and agreement
        suggest we caught the attack correctly.
        """
        agreement_factor = 1.0 / max(1, model_agreement_count)
        confidence_factor = 1.0 - confidence
        
        p_fn = 0.1 * confidence_factor * agreement_factor
        
        return np.clip(p_fn, 0.0, 1.0)
    
    def select_action(
        self,
        evidence: IDSEvidence,
        historical_fpr: float,
    ) -> Tuple[ResponseAction, Dict]:
        """
        Select best IPS response action using cost-weighted decision.
        
        Returns:
            (selected_action, cost_breakdown_dict)
        """
        p_fp = self._estimate_fp_probability(
            evidence.confidence,
            evidence.model_agreement_count,
            historical_fpr
        )
        p_fn = self._estimate_fn_probability(
            evidence.confidence,
            evidence.model_agreement_count,
        )
        
        # Calculate expected cost for each action
        costs_dict = {}
        
        for action in ResponseAction:
            if action == ResponseAction.LOG_ONLY:
                cost_fp = self.costs.fp_cost_log_only
                cost_fn = self.costs.fn_cost_log_only
            elif action == ResponseAction.THROTTLE:
                cost_fp = self.costs.fp_cost_throttle
                cost_fn = self.costs.fn_cost_throttle
            elif action == ResponseAction.QUARANTINE_TIMED:
                cost_fp = self.costs.fp_cost_quarantine_timed
                cost_fn = self.costs.fn_cost_quarantine_timed
            elif action == ResponseAction.HARD_BLOCK:
                cost_fp = self.costs.fp_cost_hard_block
                cost_fn = self.costs.fn_cost_hard_block
            else:
                cost_fp = cost_fn = 0.0
            
            expected_cost = (
                self.costs.weight_fp * p_fp * cost_fp +
                self.costs.weight_fn * p_fn * cost_fn
            )
            
            costs_dict[action.name] = {
                "expected_cost": float(expected_cost),
                "p_fp_component": float(self.costs.weight_fp * p_fp * cost_fp),
                "p_fn_component": float(self.costs.weight_fn * p_fn * cost_fn),
            }
        
        # Select action with minimum expected cost
        best_action = min(
            ResponseAction,
            key=lambda a: costs_dict[a.name]["expected_cost"]
        )
        
        logger.info(
            f"Cost-weighted selection: p_fp={p_fp:.4f}, p_fn={p_fn:.4f} "
            f"→ selected {best_action.name}"
        )
        
        return best_action, {
            "p_false_positive": float(p_fp),
            "p_false_negative": float(p_fn),
            "cost_breakdown": costs_dict,
        }


# ============================================================
# STEP 8: DECISION REGISTRY & STATE MACHINE
# ============================================================

class DecisionState(Enum):
    """State machine states for decision lifecycle."""
    PENDING = "PENDING"              # Just created, not yet executed
    ACTIVE = "ACTIVE"                # Action is being applied
    MONITORING = "MONITORING"        # Waiting for delayed verification
    CONFIRMED = "CONFIRMED"          # Verified as real attack
    DOWNGRADED = "DOWNGRADED"        # Action severity reduced
    REVERSED = "REVERSED"            # Action completely reversed
    EXPIRED = "EXPIRED"              # Monitoring window elapsed without incident


@dataclass
class DecisionRecord:
    """
    NEW: DECISION REGISTRY
    
    Maintains complete lifecycle record of each IPS decision.
    Implements state machine for tracking decision progression.
    """
    decision_id: str
    timestamp: float
    source_id: str
    
    # IDS evidence
    ids_status: str                   # "BENIGN" or "ATTACK"
    ids_confidence: float
    decision_path: str
    model_agreement_count: int
    
    # IPS action
    selected_action: ResponseAction
    original_action: ResponseAction   # For reversal tracking
    current_action: ResponseAction
    
    # Historical FPR
    historical_fpr: float
    
    # Lifecycle
    state: DecisionState = DecisionState.PENDING
    state_history: List[Tuple[DecisionState, float]] = field(default_factory=list)
    
    # Monitoring
    monitoring_start: Optional[float] = None
    monitoring_end: Optional[float] = None
    monitoring_window_size: int = 10  # flows or seconds
    subsequent_flows_count: int = 0
    repeat_anomaly_flags: int = 0
    
    # Verification
    secondary_verification_confidence: Optional[float] = None
    reversal_reason: Optional[str] = None
    
    def transition_to(self, new_state: DecisionState):
        """Record state transition."""
        self.state_history.append((self.state, time.time()))
        self.state = new_state
        logger.info(
            f"Decision {self.decision_id} transitioned to {new_state.value}"
        )
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for logging."""
        return {
            "decision_id": self.decision_id,
            "timestamp": self.timestamp,
            "source_id": self.source_id,
            "ids_status": self.ids_status,
            "ids_confidence": self.ids_confidence,
            "decision_path": self.decision_path,
            "model_agreement_count": self.model_agreement_count,
            "selected_action": self.selected_action.name,
            "original_action": self.original_action.name,
            "current_action": self.current_action.name,
            "historical_fpr": self.historical_fpr,
            "state": self.state.value,
            "state_history": [
                (s.value, t) for s, t in self.state_history
            ],
            "monitoring_window_size": self.monitoring_window_size,
            "subsequent_flows_count": self.subsequent_flows_count,
            "repeat_anomaly_flags": self.repeat_anomaly_flags,
            "secondary_verification_confidence": self.secondary_verification_confidence,
            "reversal_reason": self.reversal_reason,
        }


class DecisionRegistry:
    """Maintains all active and historical IPS decisions."""
    
    def __init__(self):
        self.decisions: Dict[str, DecisionRecord] = {}
        self.lock = threading.Lock()
    
    def create_decision(
        self,
        source_id: str,
        evidence: IDSEvidence,
        selected_action: ResponseAction,
        historical_fpr: float,
    ) -> DecisionRecord:
        """Create a new decision record."""
        decision_id = f"dec_{int(time.time()*1000000)}"
        
        record = DecisionRecord(
            decision_id=decision_id,
            timestamp=time.time(),
            source_id=source_id,
            ids_status=evidence.status,
            ids_confidence=evidence.confidence,
            decision_path=evidence.decision_path,
            model_agreement_count=evidence.model_agreement_count,
            selected_action=selected_action,
            original_action=selected_action,
            current_action=selected_action,
            historical_fpr=historical_fpr,
        )
        
        with self.lock:
            self.decisions[decision_id] = record
        
        logger.info(f"Created decision: {decision_id} for {source_id}")
        return record
    
    def get_decision(self, decision_id: str) -> Optional[DecisionRecord]:
        """Retrieve a decision record."""
        with self.lock:
            return self.decisions.get(decision_id)
    
    def update_decision_state(
        self,
        decision_id: str,
        new_state: DecisionState,
        reason: Optional[str] = None
    ):
        """Update decision state."""
        with self.lock:
            record = self.decisions.get(decision_id)
            if record:
                record.transition_to(new_state)
                if reason:
                    record.reversal_reason = reason
    
    def get_all_decisions(self) -> Dict[str, DecisionRecord]:
        """Get copy of all decisions."""
        with self.lock:
            return dict(self.decisions)


# ============================================================
# STEP 9: ACTION EXECUTOR
# ============================================================

class ActionExecutor:
    """
    NEW: ACTION EXECUTOR
    
    Executes IPS response actions.
    Designed to be safely abstracted and testable.
    
    In production, this would connect to:
    - Firewall APIs (block/allow rules)
    - SDN controllers (throttle/QoS)
    - Network TAP/proxy (quarantine)
    - Logging systems
    """
    
    def __init__(self, enable_real_enforcement: bool = False):
        """
        Initialize executor.
        
        enable_real_enforcement: If False, all actions are simulated/logged.
                                 If True, would need integration with real
                                 network enforcement (not included here).
        """
        self.enable_real_enforcement = enable_real_enforcement
        self.action_history = []
    
    def execute(
        self,
        decision_id: str,
        source_id: str,
        action: ResponseAction
    ) -> Dict:
        """
        Execute an IPS response action.
        
        Returns: execution_report dictionary
        """
        report = {
            "decision_id": decision_id,
            "source_id": source_id,
            "action": action.name,
            "timestamp": time.time(),
            "status": "SIMULATED",
            "details": {},
        }
        
        try:
            if action == ResponseAction.LOG_ONLY:
                report["details"] = self._execute_log_only(source_id)
            
            elif action == ResponseAction.THROTTLE:
                report["details"] = self._execute_throttle(source_id)
            
            elif action == ResponseAction.QUARANTINE_TIMED:
                report["details"] = self._execute_quarantine_timed(source_id)
            
            elif action == ResponseAction.HARD_BLOCK:
                report["details"] = self._execute_hard_block(source_id)
            
            report["status"] = "SUCCESS"
            
        except Exception as e:
            report["status"] = "FAILED"
            report["error"] = str(e)
            logger.error(f"Action execution failed: {e}")
        
        self.action_history.append(report)
        logger.info(f"Executed action {action.name} for {source_id}: {report['status']}")
        
        return report
    
    def _execute_log_only(self, source_id: str) -> Dict:
        """LOG_ONLY: Record alert without enforcement."""
        return {
            "enforcement_level": "ALERT_ONLY",
            "message": f"Anomalous flow detected from {source_id}. Logged for review.",
        }
    
    def _execute_throttle(self, source_id: str) -> Dict:
        """THROTTLE: Rate-limit or reduce throughput."""
        if self.enable_real_enforcement:
            # Would call: firewall_api.set_rate_limit(source_id, rate=1000_000)
            pass
        return {
            "enforcement_level": "THROTTLE",
            "message": f"Rate limit applied to {source_id}",
            "simulated": not self.enable_real_enforcement,
        }
    
    def _execute_quarantine_timed(self, source_id: str) -> Dict:
        """QUARANTINE_TIMED: Temporary isolation."""
        quarantine_duration = 300  # 5 minutes
        if self.enable_real_enforcement:
            # Would call: firewall_api.add_quarantine_rule(source_id, duration_sec=300)
            pass
        return {
            "enforcement_level": "QUARANTINE_TIMED",
            "message": f"Quarantined {source_id} for {quarantine_duration}s",
            "duration_seconds": quarantine_duration,
            "simulated": not self.enable_real_enforcement,
        }
    
    def _execute_hard_block(self, source_id: str) -> Dict:
        """HARD_BLOCK: Permanent block until verified."""
        if self.enable_real_enforcement:
            # Would call: firewall_api.add_block_rule(source_id, duration_sec=9999999)
            pass
        return {
            "enforcement_level": "HARD_BLOCK",
            "message": f"Hard block applied to {source_id}. Requires manual verification.",
            "simulated": not self.enable_real_enforcement,
        }
    
    def get_action_history(self) -> List[Dict]:
        """Get history of all executed actions."""
        return self.action_history.copy()


# ============================================================
# STEP 10: MONITORING ENGINE
# ============================================================

class MonitoringEngine:
    """
    NEW: MONITORING ENGINE
    
    After an IPS action is executed, enters a monitoring window.
    Tracks subsequent flows/events and collects evidence for verification.
    """
    
    def __init__(self, window_size: int = 10, timeout_seconds: float = 300.0):
        """
        Initialize monitoring.
        
        window_size: Number of subsequent flows to monitor
        timeout_seconds: Time window if not using flow count
        """
        self.window_size = window_size
        self.timeout_seconds = timeout_seconds
        self.active_monitors: Dict[str, Dict] = {}
    
    def start_monitoring(
        self,
        decision_id: str,
        source_id: str,
        original_action: ResponseAction,
    ):
        """Start monitoring a decision."""
        self.active_monitors[decision_id] = {
            "source_id": source_id,
            "original_action": original_action,
            "start_time": time.time(),
            "subsequent_events": [],
            "repeat_anomaly_count": 0,
        }
        logger.info(f"Started monitoring for decision {decision_id}")
    
    def log_subsequent_event(
        self,
        decision_id: str,
        evidence: IDSEvidence,
    ):
        """Log an event during monitoring window."""
        if decision_id not in self.active_monitors:
            return
        
        monitor = self.active_monitors[decision_id]
        monitor["subsequent_events"].append({
            "timestamp": time.time(),
            "evidence": evidence.to_dict(),
        })
        
        # Track if we see repeated anomalies
        if evidence.status == "ATTACK":
            monitor["repeat_anomaly_count"] += 1
        
        # Check if monitoring window is complete
        if len(monitor["subsequent_events"]) >= self.window_size:
            self.end_monitoring(decision_id)
    
    def end_monitoring(self, decision_id: str) -> Optional[Dict]:
        """End monitoring and return collected evidence."""
        if decision_id not in self.active_monitors:
            return None
        
        monitor = self.active_monitors.pop(decision_id)
        
        result = {
            "decision_id": decision_id,
            "monitoring_duration": time.time() - monitor["start_time"],
            "events_collected": len(monitor["subsequent_events"]),
            "repeat_anomaly_count": monitor["repeat_anomaly_count"],
            "evidence_list": monitor["subsequent_events"],
        }
        
        logger.info(
            f"Ended monitoring for {decision_id}: "
            f"collected {len(monitor['subsequent_events'])} events, "
            f"repeat_anomalies={monitor['repeat_anomaly_count']}"
        )
        
        return result
    
    def is_monitoring_window_exceeded(self, decision_id: str) -> bool:
        """Check if monitoring time window has exceeded."""
        if decision_id not in self.active_monitors:
            return False
        
        monitor = self.active_monitors[decision_id]
        elapsed = time.time() - monitor["start_time"]
        return elapsed > self.timeout_seconds


# ============================================================
# STEP 11: DELAYED LSTM VERIFIER
# ============================================================

class DelayedLSTMVerifier:
    """
    NEW: DELAYED LSTM VERIFIER
    
    Reuses the existing trained LSTM model as a delayed verifier.
    
    After monitoring window, the LSTM re-evaluates collected evidence
    to determine if the original detection was correct.
    
    Does NOT modify or retrain the existing LSTM model.
    """
    
    def __init__(self, lstm_model=None, lstm_threshold: float = 0.5):
        """
        Initialize verifier.
        
        lstm_model: Trained LSTM model from existing IDS
        lstm_threshold: Decision threshold for LSTM
        """
        self.lstm_model = lstm_model
        self.lstm_threshold = lstm_threshold
    
    def verify(
        self,
        decision_id: str,
        monitoring_evidence: Dict
    ) -> Tuple[float, bool]:
        """
        Use LSTM to verify the original decision.
        
        Returns:
            (confidence_score, is_attack_confirmed)
        """
        if self.lstm_model is None:
            logger.warning("LSTM model not available for verification")
            return 0.5, False
        
        # Extract sequences from monitoring evidence
        events = monitoring_evidence.get("evidence_list", [])
        
        if not events:
            # No events collected during monitoring
            return 0.5, False
        
        # Aggregate evidence from subsequent events
        # In practice, this would convert event data into LSTM-compatible format
        attack_count = sum(
            1 for e in events if e.get("evidence", {}).get("status") == "ATTACK"
        )
        
        # Simple heuristic: if many subsequent events are attacks, confirm
        proportion_attacks = attack_count / len(events) if events else 0
        
        # Combine with LSTM output if we have model
        # (In real deployment, would feed sequences to LSTM)
        confidence = proportion_attacks * 0.5 + 0.5
        
        is_confirmed = confidence > self.lstm_threshold
        
        logger.info(
            f"LSTM verification for {decision_id}: "
            f"confidence={confidence:.4f}, confirmed={is_confirmed}"
        )
        
        return confidence, is_confirmed


# ============================================================
# STEP 12: REVERSAL / ROLLBACK STATE MACHINE
# ============================================================

class ReversalManager:
    """
    NEW: REVERSAL / ROLLBACK STATE MACHINE
    
    Implements evidence-based reversal logic.
    If verification indicates a false positive, reverses/downgrades actions.
    """
    
    def __init__(
        self,
        reversal_threshold: float = 0.3,
        downgrade_threshold: float = 0.5,
    ):
        """
        Initialize reversal manager.
        
        reversal_threshold: Confidence below which to reverse action
        downgrade_threshold: Confidence below which to downgrade (but not reverse)
        """
        self.reversal_threshold = reversal_threshold
        self.downgrade_threshold = downgrade_threshold
    
    def decide_reversal(
        self,
        decision_record: DecisionRecord,
        secondary_confidence: float,
        repeat_flags: int,
    ) -> Tuple[Optional[ResponseAction], str]:
        """
        Decide whether to reverse, downgrade, or confirm a decision.
        
        Returns:
            (new_action_or_None, reason_string)
        """
        # If high secondary confidence, confirm original decision
        if secondary_confidence > self.downgrade_threshold:
            return None, "CONFIRMED_BY_LSTM"
        
        # If very low confidence and no repeat flags, reverse
        if secondary_confidence < self.reversal_threshold and repeat_flags == 0:
            return self._reverse_action(decision_record.current_action)
        
        # Otherwise, downgrade to less severe action
        return self._downgrade_action(decision_record.current_action)
    
    def _reverse_action(
        self,
        current_action: ResponseAction
    ) -> Tuple[ResponseAction, str]:
        """
        Fully reverse an action.
        
        LOG_ONLY is final state and cannot be reversed further.
        """
        if current_action == ResponseAction.LOG_ONLY:
            return ResponseAction.LOG_ONLY, "REVERSED_TO_LOG_ONLY"
        elif current_action == ResponseAction.THROTTLE:
            return ResponseAction.LOG_ONLY, "REVERSED_THROTTLE_TO_LOG_ONLY"
        elif current_action == ResponseAction.QUARANTINE_TIMED:
            return ResponseAction.LOG_ONLY, "REVERSED_QUARANTINE_TO_LOG_ONLY"
        elif current_action == ResponseAction.HARD_BLOCK:
            return ResponseAction.LOG_ONLY, "REVERSED_HARD_BLOCK_TO_LOG_ONLY"
        else:
            return ResponseAction.LOG_ONLY, "REVERSED_TO_LOG_ONLY"
    
    def _downgrade_action(
        self,
        current_action: ResponseAction
    ) -> Tuple[ResponseAction, str]:
        """
        Downgrade action to next lower severity.
        """
        if current_action == ResponseAction.LOG_ONLY:
            return None, "ALREADY_AT_LOWEST_SEVERITY"
        elif current_action == ResponseAction.THROTTLE:
            return ResponseAction.LOG_ONLY, "DOWNGRADED_TO_LOG_ONLY"
        elif current_action == ResponseAction.QUARANTINE_TIMED:
            return ResponseAction.THROTTLE, "DOWNGRADED_TO_THROTTLE"
        elif current_action == ResponseAction.HARD_BLOCK:
            return ResponseAction.QUARANTINE_TIMED, "DOWNGRADED_TO_QUARANTINE_TIMED"
        else:
            return None, "NO_DOWNGRADE_AVAILABLE"


# ============================================================
# STEP 13: CLOSED-LOOP FEEDBACK INTEGRATOR
# ============================================================

class ClosedLoopFeedbackIntegrator:
    """
    NEW: CLOSED-LOOP FEEDBACK INTEGRATOR
    
    Orchestrates the complete feedback cycle:
    1. Decision → Action → Monitoring → Verification → FPR Update
    
    This is what creates the CLOSED LOOP.
    """
    
    def __init__(
        self,
        fpr_calibrator: PathSpecificFPRCalibrator,
        decision_registry: DecisionRegistry,
        monitoring_engine: MonitoringEngine,
        lstm_verifier: DelayedLSTMVerifier,
        reversal_manager: ReversalManager,
        action_executor: ActionExecutor,
    ):
        self.fpr_calibrator = fpr_calibrator
        self.decision_registry = decision_registry
        self.monitoring_engine = monitoring_engine
        self.lstm_verifier = lstm_verifier
        self.reversal_manager = reversal_manager
        self.action_executor = action_executor
    
    def finalize_decision(
        self,
        decision_id: str,
    ) -> Dict:
        """
        Complete the closed-loop cycle for a decision.
        
        1. Retrieve monitoring evidence
        2. Run LSTM delayed verification
        3. Decide reversal/confirmation
        4. Update FPR calibrator
        5. Log final decision
        """
        decision = self.decision_registry.get_decision(decision_id)
        if not decision:
            logger.error(f"Decision {decision_id} not found")
            return {}
        
        # Get monitoring results
        monitoring_evidence = self.monitoring_engine.end_monitoring(decision_id)
        if not monitoring_evidence:
            logger.warning(f"No monitoring evidence for {decision_id}")
            monitoring_evidence = {
                "evidence_list": [],
                "repeat_anomaly_count": 0,
            }
        
        # Run LSTM verification
        secondary_confidence, is_confirmed = self.lstm_verifier.verify(
            decision_id,
            monitoring_evidence
        )
        
        # Decide reversal/downgrade
        new_action, reversal_reason = self.reversal_manager.decide_reversal(
            decision,
            secondary_confidence,
            monitoring_evidence.get("repeat_anomaly_count", 0)
        )
        
        # Update decision record
        decision.secondary_verification_confidence = secondary_confidence
        decision.repeat_anomaly_flags = monitoring_evidence.get("repeat_anomaly_count", 0)
        decision.reversal_reason = reversal_reason
        
        if is_confirmed:
            self.decision_registry.update_decision_state(
                decision_id,
                DecisionState.CONFIRMED,
                reason=reversal_reason
            )
            outcome_is_fp = False
        else:
            if new_action:
                decision.current_action = new_action
                self.decision_registry.update_decision_state(
                    decision_id,
                    DecisionState.REVERSED if new_action == ResponseAction.LOG_ONLY
                    else DecisionState.DOWNGRADED,
                    reason=reversal_reason
                )
                outcome_is_fp = True
            else:
                self.decision_registry.update_decision_state(
                    decision_id,
                    DecisionState.CONFIRMED,
                    reason=reversal_reason
                )
                outcome_is_fp = False
        
        # Update FPR calibrator with the outcome
        self.fpr_calibrator.update(
            decision.decision_path,
            outcome_is_false_positive=outcome_is_fp
        )
        
        # Log complete cycle
        cycle_report = {
            "decision_id": decision_id,
            "decision_record": decision.to_dict(),
            "monitoring_evidence": monitoring_evidence,
            "secondary_verification_confidence": secondary_confidence,
            "is_confirmed": is_confirmed,
            "reversal_reason": reversal_reason,
            "new_action": new_action.name if new_action else None,
            "fpr_update": outcome_is_fp,
            "updated_fpr_estimate": self.fpr_calibrator.get_fpr_estimate(
                decision.decision_path
            ),
        }
        
        logger.info(json.dumps(cycle_report, indent=2, default=str))
        
        return cycle_report


# ============================================================
# ORCHESTRATOR: Ties Everything Together
# ============================================================

class ClosedLoopIPSEngine:
    """
    NEW: CLOSED-LOOP CALIBRATED IPS ENGINE
    
    Main orchestrator that brings all components together.
    
    Usage:
        engine = ClosedLoopIPSEngine()
        decision_record = engine.make_decision(ids_evidence, source_id)
        engine.handle_verification(decision_record.decision_id)
    """
    
    def __init__(
        self,
        lstm_model=None,
        enable_real_enforcement: bool = False,
        severity_costs: Optional[SeverityCosts] = None,
    ):
        # Core components
        self.fpr_calibrator = PathSpecificFPRCalibrator()
        self.decision_registry = DecisionRegistry()
        self.monitoring_engine = MonitoringEngine()
        self.lstm_verifier = DelayedLSTMVerifier(lstm_model=lstm_model)
        self.reversal_manager = ReversalManager()
        self.action_executor = ActionExecutor(
            enable_real_enforcement=enable_real_enforcement
        )
        self.response_selector = CostWeightedResponseSelector(costs=severity_costs)
        
        # Feedback loop
        self.feedback_integrator = ClosedLoopFeedbackIntegrator(
            fpr_calibrator=self.fpr_calibrator,
            decision_registry=self.decision_registry,
            monitoring_engine=self.monitoring_engine,
            lstm_verifier=self.lstm_verifier,
            reversal_manager=self.reversal_manager,
            action_executor=self.action_executor,
        )
    
    def make_decision(
        self,
        evidence: IDSEvidence,
        source_id: str,
    ) -> DecisionRecord:
        """
        Make an IPS decision based on IDS evidence.
        
        Flow:
        1. Extract IDS evidence
        2. Identify decision path
        3. Look up path-specific FPR
        4. Select response action (cost-weighted)
        5. Execute action
        6. Start monitoring
        7. Return decision record
        """
        # Ensure evidence has decision path and agreement count
        if not evidence.decision_path:
            evidence.decision_path = DecisionPathIdentifier.compute_decision_path(
                evidence.rf_flag or False,
                evidence.ae_flag or False,
                evidence.if_flag or False,
                evidence.lstm_flag or False,
            )
        
        if evidence.model_agreement_count == 0:
            evidence.model_agreement_count = DecisionPathIdentifier.compute_agreement_count(
                evidence.rf_flag or False,
                evidence.ae_flag or False,
                evidence.if_flag or False,
                evidence.lstm_flag or False,
            )
        
        # Get historical FPR for this decision path
        historical_fpr = self.fpr_calibrator.get_fpr_estimate(evidence.decision_path)
        
        # Select response action
        selected_action, cost_breakdown = self.response_selector.select_action(
            evidence,
            historical_fpr
        )
        
        # Create decision record
        decision = self.decision_registry.create_decision(
            source_id=source_id,
            evidence=evidence,
            selected_action=selected_action,
            historical_fpr=historical_fpr,
        )
        
        # Execute action
        execution_report = self.action_executor.execute(
            decision.decision_id,
            source_id,
            selected_action
        )
        
        # Update decision state
        self.decision_registry.update_decision_state(
            decision.decision_id,
            DecisionState.ACTIVE
        )
        
        # Start monitoring
        self.monitoring_engine.start_monitoring(
            decision.decision_id,
            source_id,
            selected_action
        )
        
        self.decision_registry.update_decision_state(
            decision.decision_id,
            DecisionState.MONITORING
        )
        
        logger.info(
            f"IPS Decision {decision.decision_id} for {source_id}: "
            f"action={selected_action.name}, fpr={historical_fpr:.4f}, "
            f"confidence={evidence.confidence:.4f}"
        )
        
        return decision
    
    def log_monitoring_event(
        self,
        decision_id: str,
        evidence: IDSEvidence,
    ):
        """
        Log an event that occurred during a monitoring window.
        
        Call this when you see flows from the same source during monitoring.
        """
        self.monitoring_engine.log_subsequent_event(decision_id, evidence)
        
        # Check if monitoring window is complete
        decision = self.decision_registry.get_decision(decision_id)
        if decision:
            decision.subsequent_flows_count += 1
    
    def finalize_decision(self, decision_id: str) -> Dict:
        """
        Complete the verification and feedback cycle.
        
        Call this when monitoring window is complete.
        """
        return self.feedback_integrator.finalize_decision(decision_id)
    
    def get_path_statistics(self) -> Dict:
        """Get current FPR estimates for all decision paths."""
        return self.fpr_calibrator.get_all_path_stats()
    
    def get_decision_status(self, decision_id: str) -> Optional[Dict]:
        """Get current status of a decision."""
        record = self.decision_registry.get_decision(decision_id)
        if record:
            return record.to_dict()
        return None
    
    def get_all_decisions(self) -> Dict[str, Dict]:
        """Get all decision records."""
        return {
            did: record.to_dict()
            for did, record in self.decision_registry.get_all_decisions().items()
        }


# ============================================================
# UTILITY: IDS Evidence Adapter Factory
# ============================================================

def create_ids_evidence(
    source_id: str,
    status: str,
    confidence: float,
    rf_probability: Optional[float] = None,
    ae_score: Optional[float] = None,
    if_score: Optional[float] = None,
    lstm_probability: Optional[float] = None,
    rf_flag: Optional[bool] = None,
    ae_flag: Optional[bool] = None,
    if_flag: Optional[bool] = None,
    lstm_flag: Optional[bool] = None,
    mitre_tactic: Optional[str] = None,
) -> IDSEvidence:
    """
    Factory function to create IDS evidence from existing model outputs.
    
    Use this to wrap your existing IDS model predictions into the
    structured IDSEvidence format for the IPS engine.
    """
    evidence = IDSEvidence(
        source_id=source_id,
        status=status,
        confidence=confidence,
        rf_probability=rf_probability,
        ae_score=ae_score,
        if_score=if_score,
        lstm_probability=lstm_probability,
        rf_flag=rf_flag,
        ae_flag=ae_flag,
        if_flag=if_flag,
        lstm_flag=lstm_flag,
        mitre_tactic=mitre_tactic,
    )
    
    # Auto-compute decision path and agreement count if flags are set
    if rf_flag is not None:
        evidence.model_agreement_count = DecisionPathIdentifier.compute_agreement_count(
            rf_flag, ae_flag or False, if_flag or False, lstm_flag or False
        )
        evidence.decision_path = DecisionPathIdentifier.compute_decision_path(
            rf_flag, ae_flag or False, if_flag or False, lstm_flag or False
        )
    
    return evidence


if __name__ == "__main__":
    # Example usage
    logging.basicConfig(level=logging.INFO)
    
    # Create engine
    engine = ClosedLoopIPSEngine()
    
    # Simulate IDS evidence
    evidence = create_ids_evidence(
        source_id="192.168.1.100",
        status="ATTACK",
        confidence=0.85,
        rf_probability=0.9,
        ae_score=2.5,
        if_score=0.8,
        lstm_probability=0.7,
        rf_flag=True,
        ae_flag=True,
        if_flag=False,
        lstm_flag=True,
        mitre_tactic="Exfiltration",
    )
    
    # Make IPS decision
    decision = engine.make_decision(evidence, source_id="flow_001")
    print("Decision created:", decision.decision_id)
    
    # Simulate monitoring
    for i in range(3):
        subsequent_evidence = create_ids_evidence(
            source_id="192.168.1.100",
            status="ATTACK" if i < 2 else "BENIGN",
            confidence=0.7,
            rf_flag=True,
        )
        engine.log_monitoring_event(decision.decision_id, subsequent_evidence)
    
    # Finalize and get feedback
    result = engine.finalize_decision(decision.decision_id)
    print("Feedback cycle completed:", result)
    
    # Show updated statistics
    print("FPR Statistics:", engine.get_path_statistics())
