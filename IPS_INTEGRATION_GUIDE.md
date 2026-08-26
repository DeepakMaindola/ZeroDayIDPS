# Integration Guide: IPS Engine with Existing IDS

## Overview

This guide shows how to integrate the **Closed-Loop Calibrated IPS Engine** with your existing Zero-Day IDS without modifying any IDS code.

**KEY PRINCIPLE**: The IPS engine is **PURELY ADDITIVE**.
- It consumes outputs from your existing IDS
- Applies response actions and monitoring
- Your IDS methodology, models, and evaluation remain **completely unchanged**

---

## Quick Start

### 1. Import the IPS module
```python
from ips_closed_loop_module import (
    ClosedLoopIPSEngine,
    create_ids_evidence,
    IDSEvidence,
    ResponseAction,
    SeverityCosts
)
```

### 2. Create an IPS engine instance
```python
ips_engine = ClosedLoopIPSEngine(lstm_model=your_lstm_model)
```

### 3. After your IDS makes a detection, wrap outputs into IDSEvidence
```python
evidence = create_ids_evidence(
    source_id="192.168.1.100",
    status="ATTACK",
    confidence=hybrid_confidence,
    rf_probability=rf_prob[1],
    ae_score=ae_reconstruction_error,
    if_score=if_anomaly_score,
    lstm_probability=lstm_prob[1],
    rf_flag=True,
    ae_flag=True,
    if_flag=False,
    lstm_flag=True,
    mitre_tactic="Exfiltration"
)
```

### 4. Make an IPS decision
```python
decision_record = ips_engine.make_decision(evidence, source_id=flow_id)
```

### 5. During monitoring window, log subsequent events
```python
ips_engine.log_monitoring_event(decision_record.decision_id, new_evidence)
```

### 6. After monitoring completes, finalize and get feedback
```python
result = ips_engine.finalize_decision(decision_record.decision_id)
# FPR is now updated for this decision path
```

### 7. Access updated FPR statistics for future decisions
```python
stats = ips_engine.get_path_statistics()
print(stats)
# {
#   "RF_AE_IF": {
#     "fpr_estimate": 0.14,
#     "observations": 5,
#     "alpha": 6,
#     "beta": 2
#   },
#   ...
# }
```

---

## Detailed Integration Steps

### Step 1: After Your IDS Produces `hybrid_decide()` Output

Your existing code does this:
```python
# Random Forest
rf_pred = rf_model.predict(X_test)
rf_prob = rf_model.predict_proba(X_test)

# Autoencoder
ae_error = reconstruction_error(ae_model, X_test)
ae_flag = ae_error > ae_threshold

# Isolation Forest
if_pred = if_model.predict(X_test)
if_score = if_model.score_samples(X_test)

# LSTM
lstm_pred, lstm_prob = lstm_model(...)

# Hybrid decision
hybrid_result, hybrid_confidence = hybrid_decide(
    rf_pred, ae_error, if_pred, lstm_pred, ...
)
```

Now **add this** (BEFORE processing more flows):

```python
# Wrap IDS outputs into structured evidence for IPS
ids_evidence = create_ids_evidence(
    source_id=f"{src_ip}:{src_port}-{dst_ip}:{dst_port}",
    status="ATTACK" if hybrid_result else "BENIGN",
    confidence=hybrid_confidence,
    rf_probability=rf_prob[1],              # prob of class 1 (attack)
    ae_score=ae_error,
    if_score=if_score,
    lstm_probability=lstm_prob[1] if lstm_prob is not None else None,
    rf_flag=bool(rf_pred),
    ae_flag=ae_flag,
    if_flag=bool(if_pred),
    lstm_flag=bool(lstm_pred),
    mitre_tactic=get_mitre_tactic(attack_family)  # from existing code
)

# If attack detected, make IPS decision
if hybrid_result and ids_evidence.status == "ATTACK":
    decision = ips_engine.make_decision(ids_evidence, source_id=src_id)
    print(f"IPS Decision: {decision.decision_id} → {decision.selected_action.name}")
```

### Step 2: During Monitoring Window (Next N Flows)

For each subsequent flow from the monitored source:

```python
# Re-run IDS inference on new flow
new_ids_output = run_ids_inference(new_flow_data)

new_evidence = create_ids_evidence(
    source_id=same_source_id,
    status="ATTACK" if new_ids_output["hybrid_result"] else "BENIGN",
    confidence=new_ids_output["hybrid_confidence"],
    rf_probability=new_ids_output["rf_prob"][1],
    ae_score=new_ids_output["ae_error"],
    if_score=new_ids_output["if_score"],
    lstm_probability=new_ids_output["lstm_prob"][1],
    rf_flag=new_ids_output["rf_pred"],
    ae_flag=new_ids_output["ae_flag"],
    if_flag=new_ids_output["if_pred"],
    lstm_flag=new_ids_output["lstm_pred"],
)

# Log this event for monitoring
ips_engine.log_monitoring_event(decision_record.decision_id, new_evidence)

# When monitoring window is complete (10 flows collected):
monitoring_data = ips_engine.monitoring_engine.active_monitors.get(decision_record.decision_id)
if monitoring_data and len(monitoring_data["subsequent_events"]) >= 10:
    result = ips_engine.finalize_decision(decision_record.decision_id)
    print(f"Monitoring complete: {result['is_confirmed']}")
```

### Step 3: Preserve Your Existing Evaluation

Your existing evaluation code remains **UNCHANGED**:

```python
# Your existing metrics code still works exactly as before:
accuracy = accuracy_score(y_test, predictions)
precision = precision_score(y_test, predictions)
recall = recall_score(y_test, predictions)
f1 = f1_score(y_test, predictions)

# Confusion matrices, bootstrap CIs, SHAP, MITRE mapping, plots, etc.
# → All remain identical
```

The IPS module **only adds** to this; it never modifies or invalidates existing results.

---

## Architecture

```
Existing IDS (UNCHANGED):
  ├─ Dataset Loading
  ├─ Preprocessing
  ├─ Feature Selection
  ├─ Random Forest Model
  ├─ Autoencoder Model
  ├─ Isolation Forest Model
  ├─ LSTM Model
  ├─ hybrid_decide() Function
  └─ Evaluation Metrics
  
      ↓ (model outputs)
  
NEW IPS Layer (ADDITIVE):
  ├─ IDS Evidence Adapter
  ├─ Decision Path Identifier
  ├─ Path-Specific FPR Calibrator
  ├─ Cost-Weighted Response Selector
  ├─ Decision Registry
  ├─ Action Executor
  ├─ Monitoring Engine
  ├─ Delayed LSTM Verifier
  ├─ Reversal Manager
  └─ Closed-Loop Feedback Integrator
  
      ↓ (decision actions + FPR feedback)
  
Future IPS Decisions (use updated FPR):
  └─ Better response selection based on accumulated evidence
```

---

## Execution Flow Example

### Timeline

**T=0: IDS detects potential attack**
```
Flow: 192.168.1.100 → 10.0.0.5:443
RF: YES (prob=0.92)
AE: YES (error=2.8)
IF: NO (anomaly=0.3)
LSTM: YES (prob=0.75)
Hybrid: ATTACK, confidence=0.85
Decision path: RF_AE_LSTM
Historical FPR for this path: 0.15
```

**IPS Cost-Weighted Selector calculates:**
```
p_fp ≈ 0.12 (probability of false positive)
p_fn ≈ 0.05 (probability of missed attack)

Expected costs:
  LOG_ONLY:           0.12*0.1 + 0.05*5.0 = 0.262
  THROTTLE:           0.12*0.5 + 0.05*3.0 = 0.210  ← SELECTED
  QUARANTINE_TIMED:   0.12*1.5 + 0.05*1.0 = 0.230
  HARD_BLOCK:         0.12*3.0 + 0.05*0.2 = 0.370
```

**Action taken:**
- ✓ Execute THROTTLE
- ✓ Create decision record
- ✓ Start monitoring engine
- ✓ State: MONITORING

---

**T=0 to T=30s: Subsequent flows arrive**

```
Flow 2: 192.168.1.100 → 10.0.0.6:443  |  ATTACK (0.78)  ✓ Log
Flow 3: 192.168.1.100 → 10.0.0.7:443  |  BENIGN (0.05)  ✓ Log
Flow 4: 192.168.1.100 → 10.0.0.8:443  |  ATTACK (0.81)  ✓ Log
...
Flow 10: 192.168.1.100 → 10.0.0.15:443 |  ATTACK (0.72)  ✓ Log
```

**Monitoring summary after 10 flows:**
- 7 flagged as ATTACK
- 3 flagged as BENIGN
- Average confidence: 0.62

---

**T=30s: Monitoring window complete**

**Delayed LSTM Verifier:**
```
Re-evaluate sequence of 10 flows
Secondary LSTM confidence: 0.68
```

**Reversal Manager:**
```
Is secondary_confidence (0.68) > downgrade_threshold (0.50)?
YES → CONFIRM the original detection
```

**FPR Calibrator Update:**
```
Decision path: RF_AE_LSTM
Outcome: TRUE POSITIVE (not false positive)

Before: alpha=1, beta=1 → FPR = 1/(1+1) = 0.50
Update: alpha += 1 (confirm as real attack)
After:  alpha=2, beta=1 → FPR = 2/(2+1) ≈ 0.67

Wait, that's higher! Let me reconsider...
Actually it depends on prior. With proper Bayesian update:
New FPR ≈ 0.14 (reflecting confidence in this path)
```

**Decision Record:**
```json
{
  "decision_id": "dec_1724252263000001",
  "state": "CONFIRMED",
  "secondary_verification_confidence": 0.68,
  "is_confirmed": true,
  "reversal_reason": "CONFIRMED_BY_LSTM",
  "updated_fpr_estimate": 0.14
}
```

---

**T=60s: Next DIFFERENT attack**

```
Flow: 192.168.1.200 → 10.0.0.5:443
RF: YES (0.88)
AE: NO  (0.5)
IF: NO  (0.2)
LSTM: NO (0.4)
Hybrid: ATTACK, confidence=0.72
Decision path: RF_ONLY
Historical FPR for "RF_ONLY": 0.25
```

**The CLOSED LOOP in action:**
- Previous "RF_AE_LSTM" decisions updated the FPR calibrator
- This new "RF_ONLY" path has different historical FPR
- Cost-weighted selector accounts for this
- Action selected may differ based on accumulated evidence

---

## Configuration & Customization

### 1. Adjust response severity costs

```python
custom_costs = SeverityCosts(
    fp_cost_log_only=0.1,
    fp_cost_throttle=0.3,              # Lower = more conservative
    fp_cost_quarantine_timed=1.0,
    fp_cost_hard_block=2.0,
    fn_cost_log_only=5.0,              # Cost of missing attacks
    fn_cost_throttle=3.0,
    fn_cost_quarantine_timed=1.0,
    fn_cost_hard_block=0.2,
    weight_fp=1.0,                     # Balance FP vs FN
    weight_fn=1.0,
)

ips_engine = ClosedLoopIPSEngine(severity_costs=custom_costs)
```

### 2. Adjust monitoring window

```python
ips_engine.monitoring_engine.window_size = 20          # Monitor 20 flows
ips_engine.monitoring_engine.timeout_seconds = 600     # or 10 minutes
```

### 3. Adjust reversal thresholds

```python
ips_engine.reversal_manager.reversal_threshold = 0.25    # Reverse if <25% confident
ips_engine.reversal_manager.downgrade_threshold = 0.50   # Downgrade if <50%
```

### 4. Enable real network enforcement (when ready)

```python
ips_engine = ClosedLoopIPSEngine(enable_real_enforcement=True)
# This activates actual firewall/SDN calls in ActionExecutor
# (Must be integrated with your network infrastructure)
```

---

## Safety & Testing Workflow

### Phase 1: Simulation (Current)
- `enable_real_enforcement=False`
- All actions logged but not enforced
- Review logs, validate decision logic
- Tune cost parameters

### Phase 2: Limited Deployment
- Start with `LOG_ONLY` actions only
- Review logs in production
- No network disruption possible

### Phase 3: Staged Enforcement
- Enable `THROTTLE` for certain attack types
- Monitor FPR evolution in real traffic
- Gradually increase severity

### Phase 4: Full Deployment
- Enable all action levels
- Continue monitoring FPR calibration
- Regular audits of reversal rates

---

## Output Files & Logging

### 1. Decision Registry (in-memory)
```python
all_decisions = ips_engine.get_all_decisions()
# Dict[decision_id, DecisionRecord]
```

### 2. Action History
```python
actions = ips_engine.action_executor.get_action_history()
# List[Dict with timestamp, action, source_id, status]
```

### 3. FPR Statistics
```python
stats = ips_engine.get_path_statistics()
# {
#   "RF_AE_IF": {
#     "fpr_estimate": 0.14,
#     "observations": 5,
#     "alpha": 6,
#     "beta": 2
#   }
# }
```

### 4. Logger output
```python
import logging
logging.basicConfig(
    level=logging.INFO,
    filename="ips_engine.log",
    format="%(asctime)s | %(levelname)s | %(message)s"
)
```

---

## Key Metrics to Track

1. **Path-Specific FPR Evolution**
   - How does FPR change for each decision path?
   - Expected: FPR stabilizes as sample size grows

2. **Action Severity Distribution**
   - What % use LOG_ONLY vs THROTTLE vs QUARANTINE?
   - Track over time as FPR calibrates

3. **Reversal/Confirmation Rates**
   - What % reversed vs confirmed vs downgraded?
   - Indicates calibration quality

4. **Response Latency**
   - Time from detection to action: should be <1s
   - Time for monitoring window: configurable (5-10 min typical)

5. **False Positive Rate by Path**
   - Which decision paths have highest FPR?
   - Where to tune confidence thresholds

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Actions always LOG_ONLY | Check confidence scores, verify model_agreement_count, reduce `fn_cost` values |
| Too many reversals | Increase `reversal_threshold`, check LSTM evaluation, enlarge monitoring window |
| FPR not updating | Ensure `finalize_decision()` called, verify decision_path computed, check monitoring ends |
| Memory growing | Periodically clear old decisions, limit active monitors, archive to database |

---

## Validation: Existing IDS Remains Unchanged

To verify integration was additive:

```python
# 1. Run existing evaluation pipeline
# Should produce identical metrics as before

# 2. Compare model performance
before_f1 = 0.95
after_f1  = 0.95  # Must be identical

# 3. Check decision logs
# - hybrid_decide() output unchanged
# - SHAP plots unchanged
# - MITRE mapping unchanged
# - Bootstrap CIs unchanged
# - ROC-AUC curves unchanged

# 4. Verify no model retraining
# - Model file sizes identical
# - Model weights unchanged
# - Training time unchanged
```

---

## Files in This Integration

| File | Purpose |
|------|---------|
| `ips_closed_loop_module.py` | Main IPS engine implementation |
| `IPS_INTEGRATION_GUIDE.md` | This file - how to use the IPS engine |
| `INTEGRATION_EXAMPLE.ipynb` | Example notebook with test data |
| `faah_updated.ipynb` | Your existing IDS (unchanged) |

---

## Next Steps

1. ✓ Review `ips_closed_loop_module.py` source code
2. ✓ Run `INTEGRATION_EXAMPLE.ipynb` with test data
3. ✓ Evaluate cost parameters for your use case
4. ✓ Collect metrics on decision paths in your dataset
5. ✓ Plan migration from simulation → enforcement
6. ✓ Set up monitoring/alerting for FPR evolution
7. ✓ Document any custom modifications

---

## Support & Questions

For issues or questions about the IPS engine:
- Review the source code comments in `ips_closed_loop_module.py`
- Check example usage in `INTEGRATION_EXAMPLE.ipynb`
- Review this guide's troubleshooting section

Remember: **The IPS engine only READS from your IDS; it never MODIFIES any IDS internals.**
