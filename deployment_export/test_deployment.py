"""
Fresh model-loading test. Run this in a NEW process (not the training
kernel) to prove the exported artifacts actually load and predict, e.g.:
    python test_deployment.py deployment_export
Exits 0 on success, 1 on failure -- suitable for a CI/CD gate before a
deployment is promoted.
"""
import sys
import json
import numpy as np
import pandas as pd
from inference_engine import InferenceEngine


def main(export_dir="deployment_export"):
    print(f"Fresh-loading InferenceEngine from '{export_dir}' ...")
    engine = InferenceEngine(export_dir)
    print("Load OK. Components:", engine.manifest["components"])

    n_features = len(engine.pre.numeric_columns) + len(engine.pre.categorical_columns)
    all_cols = engine.pre.numeric_columns + engine.pre.categorical_columns
    rng = np.random.default_rng(0)

    row = {}
    for col in engine.pre.numeric_columns:
        row[col] = float(engine.pre.train_medians.get(col, 0.0))
    for col in engine.pre.categorical_columns:
        le = engine.pre.label_encoders[col]
        row[col] = le.classes_[0] if len(le.classes_) else "unknown"
    dummy_df = pd.DataFrame([row])

    results = engine.predict(dummy_df)
    assert len(results) == 1, f"expected 1 result, got {len(results)}"
    status = results[0]["status"]
    assert status in ("NORMAL", "KNOWN_ATTACK", "SUSPICIOUS_UNVERIFIED"), f"unexpected status {status!r}"
    for k, v in results[0].items():
        if isinstance(v, float):
            assert not (np.isnan(v) or np.isinf(v)), f"non-finite value in result field {k}: {v}"

    print("Prediction OK:", json.dumps(results[0], indent=2, default=str))
    print("FRESH-LOAD TEST: PASS")
    return 0


if __name__ == "__main__":
    export_dir = sys.argv[1] if len(sys.argv) > 1 else "deployment_export"
    sys.exit(main(export_dir))
