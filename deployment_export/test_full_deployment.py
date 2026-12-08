
"""
Fresh-process test for the Section 39 full backend export. Run:
    python test_full_deployment.py deployment_export
Exits 0 on success, 1 on failure.
"""
import sys
import json
import numpy as np
import pandas as pd


def main(export_dir="deployment_export"):
    sys.path.insert(0, export_dir)
    from full_inference_engine import FullInferenceEngine
    import risk_response_engine as rre

    print(f"Fresh-loading FullInferenceEngine from '{export_dir}' ...")
    engine = FullInferenceEngine(export_dir)
    print("Load OK. Components:", engine.components)

    baseline_path = f"{export_dir}/drift_baseline_matrix.npy"
    import os
    X_baseline = np.load(baseline_path) if os.path.exists(baseline_path) else None
    rre.init_concept_drift_engine(engine.pre, X_baseline=X_baseline)

    row = {}
    for col in engine.pre.numeric_columns:
        row[col] = float(engine.pre.train_medians.get(col, 0.0))
    for col in engine.pre.categorical_columns:
        le = engine.pre.label_encoders[col]
        row[col] = le.classes_[0] if len(le.classes_) else "unknown"
    row.setdefault("IPV4_SRC_ADDR", "10.0.0.1")
    row.setdefault("IPV4_DST_ADDR", "10.0.0.2")
    dummy_df = pd.DataFrame([row])

    decisions = engine.predict(dummy_df)
    assert len(decisions) == 1, f"expected 1 decision, got {len(decisions)}"
    decision = decisions[0]
    assert decision["status"] in ("NORMAL", "KNOWN_ATTACK", "UNCERTAIN_KNOWN",
                                   "SUSPICIOUS_UNVERIFIED", "ZERO_DAY"), decision["status"]
    print("hybrid_decide()-equivalent OK:", json.dumps(
        {k: v for k, v in decision.items() if k != "shap_top_features"}, indent=2, default=str))

    ips_result = rre.process_adaptive_closed_loop_ips(
        decision, source_id=row["IPV4_SRC_ADDR"], target_id=row["IPV4_DST_ADDR"],
        mitre_tactic=(decision.get("mitre") or {}).get("tactic"),
        shap_top_features=decision.get("shap_top_features"),
        base_threshold=engine.cfg.get("RF_DECISION_THRESHOLD", 0.5),
    )
    assert "risk" in ips_result and "response" in ips_result, "risk/response missing from IPS result"
    print("process_adaptive_closed_loop_ips() OK: risk=", ips_result["risk"],
          "response=", ips_result["response"])

    print("FRESH-PROCESS FULL BACKEND SMOKE TEST: PASS")
    return 0


if __name__ == "__main__":
    export_dir = sys.argv[1] if len(sys.argv) > 1 else "deployment_export"
    sys.exit(main(export_dir))
