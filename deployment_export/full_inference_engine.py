"""
full_inference_engine.py
=========================
Standalone, Flask-ready, FULL-FIDELITY inference module for the IDPS.

Generated from the existing notebook (IDPS.ipynb) -- NOT a new detection
algorithm. This file re-declares, verbatim (only reorganized into an
importable module with zero notebook dependency), the following EXISTING
notebook components:

  - Preprocessor.transform / Preprocessor.load       (Cell: "Preprocessing
    Pipeline (Leakage-Safe)")            -- deployment-safe state-dict load
    (same pattern the notebook's own Section 38B already validated with a
    fresh-process test), extended with the EXISTING attack_family_name()
    method so attack-type lookups keep working after export.
  - AutoencoderNet, reconstruction_error, latent_features
                                          (Cell: "Autoencoder")
  - augment_with_ae_features              (Cell: "Random Forest Classifier")
  - LSTMVerifier                          (Cell: "LSTM")
  - hybrid_decide                         (Cell: "Hybrid Decision Engine")
  - MITRE_MAPPING, map_to_mitre           (Cell: "MITRE ATT&CK Mapping")
  - explain_rf_local                      (Cell: "Explainability (SHAP ...)")
  - The overall load/predict flow of run_inference()
                                          (Cell: "Single-Flow Inference")

None of the detection/risk logic below has been altered. Do not hand-edit;
regenerate by re-running the notebook's export section after re-training.

Usage:
    from full_inference_engine import FullInferenceEngine
    engine = FullInferenceEngine("deployment_export")
    decisions = engine.predict(raw_flow_df)  # list[dict], one per row
"""
import os
import json

import numpy as np
import pandas as pd
import joblib
import torch
import torch.nn as nn
from torch.utils.data import Dataset, DataLoader


# =============================================================================
# Preprocessor  (Cell: "Preprocessing Pipeline (Leakage-Safe)")
# =============================================================================
class Preprocessor:
    SIGNED_OVERFLOW_COLUMNS = {
        "L4_SRC_PORT": 16,
        "L4_DST_PORT": 16,
        "DNS_TTL_ANSWER": 32,
    }

    @classmethod
    def _fix_signed_overflow(cls, df):
        for col, bits in cls.SIGNED_OVERFLOW_COLUMNS.items():
            if col not in df.columns:
                continue
            values = pd.to_numeric(df[col], errors="coerce")
            neg_mask = values < 0
            if not neg_mask.any():
                continue
            modulus = float(2 ** bits)
            df.loc[neg_mask, col] = values.loc[neg_mask].astype(np.float64) + modulus
        return df

    def _clean_inf_nan(self, df):
        num_cols = df.select_dtypes(include=[np.number]).columns
        df[num_cols] = df[num_cols].replace([np.inf, -np.inf], np.nan)
        fill_values = {c: self.train_medians.get(c, 0.0) for c in num_cols}
        df[num_cols] = df[num_cols].fillna(pd.Series(fill_values))
        return df

    def transform(self, df):
        assert self.fitted, "Preprocessor was not fitted before saving -- invalid export."
        df = self._fix_signed_overflow(df.copy())
        df = self._clean_inf_nan(df)
        for col in self.categorical_columns:
            le = self.label_encoders[col]
            df[col] = df[col].astype(str).map(lambda v: v if v in le.classes_ else le.classes_[0])
            df[col] = le.transform(df[col])
        X = df[self.numeric_columns + self.categorical_columns].astype(np.float32).copy()
        X[self.numeric_columns] = self.scaler.transform(X[self.numeric_columns])
        return X.values.astype(np.float32)

    def attack_family_name(self, class_idx):
        """EXISTING logic (Cell: Preprocessor.attack_family_name). Maps a
        family-classifier class index back to its family-name string.
        Returns None if attack_class_encoder was never fit."""
        if self.attack_class_encoder is None:
            return None
        return str(self.attack_class_encoder.inverse_transform([int(class_idx)])[0])

    @classmethod
    def load(cls, path):
        # Reconstructs from the plain-dict STATE written by deploy_export()
        # -- the same deployment-safe approach validated by Section 38B's
        # fresh-load test (avoids pickling an object tied to the notebook's
        # own "__main__" module, which is not importable from this process).
        state = joblib.load(path)
        obj = cls.__new__(cls)
        obj.__dict__.update(state)
        return obj


# =============================================================================
# Autoencoder  (Cell: "Autoencoder")
# =============================================================================
class TabularDataset(Dataset):
    def __init__(self, X):
        self.X = torch.tensor(X, dtype=torch.float32)

    def __len__(self):
        return len(self.X)

    def __getitem__(self, idx):
        return self.X[idx]


class AutoencoderNet(nn.Module):
    def __init__(self, input_dim, hidden_dims, latent_dim):
        super().__init__()
        enc_layers = []
        dims = [input_dim] + hidden_dims
        for i in range(len(dims) - 1):
            enc_layers += [nn.Linear(dims[i], dims[i + 1]), nn.ReLU()]
        enc_layers.append(nn.Linear(dims[-1], latent_dim))
        self.encoder = nn.Sequential(*enc_layers)

        dec_dims = [latent_dim] + hidden_dims[::-1]
        dec_layers = []
        for i in range(len(dec_dims) - 1):
            dec_layers += [nn.Linear(dec_dims[i], dec_dims[i + 1]), nn.ReLU()]
        dec_layers.append(nn.Linear(dec_dims[-1], input_dim))
        self.decoder = nn.Sequential(*dec_layers)

    def forward(self, x):
        z = self.encoder(x)
        recon = self.decoder(z)
        return recon, z


def reconstruction_error(model, X, device, batch_size=4096, feature_weights=None):
    model.eval()
    errors = []
    loader = DataLoader(TabularDataset(X), batch_size=batch_size, shuffle=False)
    w = None
    if feature_weights is not None:
        w = torch.tensor(feature_weights, dtype=torch.float32, device=device)
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            recon, _ = model(batch)
            sq_err = (batch - recon) ** 2
            if w is not None:
                sq_err = sq_err * w
            err = torch.mean(sq_err, dim=1)
            errors.append(err.cpu().numpy())
    return np.concatenate(errors)


def latent_features(model, X, device, batch_size=4096):
    model.eval()
    zs = []
    loader = DataLoader(TabularDataset(X), batch_size=batch_size, shuffle=False)
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            _, z = model(batch)
            zs.append(z.cpu().numpy())
    return np.concatenate(zs)


def augment_with_ae_features(X, ae_model, device):
    """EXISTING logic (Cell: 'Random Forest Classifier')."""
    z = latent_features(ae_model, X, device)
    err = reconstruction_error(ae_model, X, device).reshape(-1, 1)
    return np.concatenate([X, z, err], axis=1)


# =============================================================================
# LSTM  (Cell: "LSTM")
# =============================================================================
class LSTMVerifier(nn.Module):
    def __init__(self, input_dim, hidden_size, num_layers, dropout):
        super().__init__()
        self.lstm = nn.LSTM(input_dim, hidden_size, num_layers=num_layers,
                             batch_first=True, dropout=dropout if num_layers > 1 else 0.0)
        self.classifier = nn.Sequential(nn.Linear(hidden_size, 32), nn.ReLU(), nn.Linear(32, 1), nn.Sigmoid())

    def forward(self, x):
        out, (h_n, _) = self.lstm(x)
        return self.classifier(h_n[-1]).squeeze(-1)


# =============================================================================
# Hybrid Decision Engine  (Cell: "Hybrid Decision Engine") -- UNCHANGED LOGIC
# =============================================================================
def hybrid_decide(x_processed, ae_model, rf_model, lstm_model, ae_threshold,
                   cfg, recent_sequence=None, if_model=None, if_threshold=None,
                   ae_feature_weights=None):
    device = cfg["DEVICE"]
    x_batch = x_processed.reshape(1, -1).astype(np.float32)
    recon_err = float(reconstruction_error(ae_model, x_batch, device,
                                            feature_weights=ae_feature_weights)[0])
    ae_flagged = recon_err > ae_threshold
    if_score = None
    if_flagged = False
    if if_model is not None and if_threshold is not None:
        if_score = float(-if_model.decision_function(x_batch)[0])
        if_flagged = if_score > if_threshold

    is_anomalous = ae_flagged or if_flagged

    result = {
        "reconstruction_error": recon_err,
        "ae_threshold": ae_threshold,
        "anomaly_score": recon_err / (ae_threshold + 1e-9),
        "ae_flagged": ae_flagged,
        "if_score": if_score,
        "if_threshold": if_threshold,
        "if_flagged": if_flagged,
    }

    if not is_anomalous:
        x_aug = augment_with_ae_features(x_batch, ae_model, device)
        rf_proba = rf_model.predict_proba(x_aug)[0]
        rf_class_idx = int(np.argmax(rf_proba))
        rf_confidence = float(rf_proba[rf_class_idx])
        rf_predicts_attack = rf_class_idx == 1
        confident = rf_confidence >= cfg["RF_CONFIDENCE_THRESHOLD"]
        if rf_predicts_attack:
            status = "KNOWN_ATTACK" if confident else "UNCERTAIN_KNOWN"
            final_decision = "known_attack_pattern" if confident else "uncertain_possible_attack"
        else:
            status = "NORMAL" if confident else "UNCERTAIN_KNOWN"
            final_decision = "benign_or_known_pattern" if confident else "uncertain_possible_attack"
        result.update({
            "status": status,
            "predicted_class_idx": rf_class_idx,
            "rf_probability": rf_confidence,
            "lstm_probability": None,
            "final_decision": final_decision,
        })
    else:
        lstm_proba = None
        if recent_sequence is not None and lstm_model is not None:
            seq_batch = recent_sequence.reshape(1, *recent_sequence.shape).astype(np.float32)
            with torch.no_grad():
                seq_t = torch.tensor(seq_batch, dtype=torch.float32).to(device)
                lstm_proba = float(lstm_model(seq_t).cpu().numpy()[0])
        status = "ZERO_DAY" if (lstm_proba is not None and lstm_proba >= cfg["LSTM_ZERO_DAY_THRESHOLD"]) else "SUSPICIOUS_UNVERIFIED"
        result.update({
            "status": status,
            "predicted_class_idx": None,
            "rf_probability": None,
            "lstm_probability": lstm_proba,
            "final_decision": "zero_day_suspected" if status == "ZERO_DAY" else "anomalous_needs_review",
        })

    result["confidence"] = result.get("rf_probability") or result.get("lstm_probability") or (1 - result["anomaly_score"])
    return result


# =============================================================================
# MITRE ATT&CK Mapping  (Cell: "MITRE ATT&CK Mapping") -- UNCHANGED
# =============================================================================
MITRE_MAPPING = {
    "DDoS": {"technique_id": "T1498", "technique_name": "Network Denial of Service",
              "tactic": "Impact", "evidence": "High packet/byte volume, many source IPs to one destination"},
    "DoS": {"technique_id": "T1499", "technique_name": "Endpoint Denial of Service",
             "tactic": "Impact", "evidence": "Sustained high-volume flow to a single service/port"},
    "Reconnaissance": {"technique_id": "T1046", "technique_name": "Network Service Scanning",
                         "tactic": "Discovery", "evidence": "Sequential port/host probing patterns"},
    "Scanning": {"technique_id": "T1046", "technique_name": "Network Service Scanning",
                  "tactic": "Discovery", "evidence": "Sequential port/host probing patterns"},
    "Brute Force": {"technique_id": "T1110", "technique_name": "Brute Force",
                      "tactic": "Credential Access", "evidence": "Repeated auth-service connections, short flow durations"},
    "Injection": {"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application",
                   "tactic": "Initial Access", "evidence": "Anomalous payload size/pattern to web service ports — "
                                                             "REQUIRES payload/host-level evidence to confirm"},
    "XSS": {"technique_id": "T1189", "technique_name": "Drive-by Compromise",
             "tactic": "Initial Access", "evidence": "Requires HTTP payload/host-level evidence not present in NetFlow features"},
    "Infiltration": {"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application",
                       "tactic": "Initial Access", "evidence": "Requires host/endpoint evidence to confirm exact vector"},
    "Ransomware": {"technique_id": "T1486", "technique_name": "Data Encrypted for Impact",
                     "tactic": "Impact", "evidence": "Requires host-level evidence (file system activity); "
                                                       "network flow alone gives only weak circumstantial signal"},
    "Backdoor": {"technique_id": "T1071", "technique_name": "Application Layer Protocol",
                  "tactic": "Command and Control", "evidence": "Periodic beacon-like outbound flows to a fixed destination"},
}


def map_to_mitre(attack_family):
    entry = MITRE_MAPPING.get(attack_family)
    if entry is None:
        return {"technique_id": None, "technique_name": None, "tactic": None,
                "evidence": "Requires behavioral/host-level evidence — no confident network-flow-only mapping available."}
    return entry


# =============================================================================
# Explainability  (Cell: "Explainability (SHAP ...)") -- UNCHANGED
# =============================================================================
def explain_rf_local(explainer, x_single, feature_names, shap_values_all_classes, predicted_class_idx, top_k=10):
    sv = shap_values_all_classes[predicted_class_idx][0] if isinstance(shap_values_all_classes, list) else shap_values_all_classes[0]
    order = np.argsort(-np.abs(sv))[:top_k]
    return [{"feature": feature_names[i], "shap_value": float(sv[i]),
              "contribution": "positive" if sv[i] > 0 else "negative"} for i in order]


# =============================================================================
# FullInferenceEngine -- loads once, predicts many. Mirrors run_inference()
# (Cell: "Single-Flow Inference") but refactored so models load once instead
# of once per call.
# =============================================================================
class FullInferenceEngine:
    def __init__(self, export_dir="deployment_export"):
        self.export_dir = export_dir
        with open(os.path.join(export_dir, "export_manifest.json")) as f:
            self.manifest = json.load(f)
        self.components = self.manifest["components"]

        self.pre = Preprocessor.load(os.path.join(export_dir, "preprocessor.joblib"))
        self.cfg = json.load(open(os.path.join(export_dir, "config.json")))
        self.device = self.cfg.get("DEVICE", "cpu")
        n_features = len(self.pre.numeric_columns) + len(self.pre.categorical_columns)

        # --- Autoencoder (required) ---
        self.ae_model = AutoencoderNet(n_features, self.cfg["AE_HIDDEN_DIMS"], self.cfg["AE_LATENT_DIM"])
        self.ae_model.load_state_dict(torch.load(os.path.join(export_dir, "autoencoder.pt"), map_location="cpu"))
        self.ae_model.eval()
        with open(os.path.join(export_dir, "ae_threshold.json")) as f:
            self.ae_threshold = json.load(f)["threshold"]
        self.ae_feature_weights = None
        w_path = os.path.join(export_dir, "ae_feature_weights.npy")
        if os.path.exists(w_path):
            self.ae_feature_weights = np.load(w_path)

        # --- Random Forest (required) ---
        self.rf_model = joblib.load(os.path.join(export_dir, "random_forest.joblib"))

        # --- LSTM (conditional) ---
        self.lstm_model = None
        lstm_path = os.path.join(export_dir, "lstm.pt")
        if self.components.get("lstm") and os.path.exists(lstm_path):
            self.lstm_model = LSTMVerifier(n_features, self.cfg["LSTM_HIDDEN_SIZE"],
                                            self.cfg["LSTM_LAYERS"], self.cfg["LSTM_DROPOUT"])
            self.lstm_model.load_state_dict(torch.load(lstm_path, map_location="cpu"))
            self.lstm_model.eval()

        # --- Isolation Forest (conditional) ---
        self.if_model, self.if_threshold = None, None
        if_path = os.path.join(export_dir, "isolation_forest.joblib")
        if_thresh_path = os.path.join(export_dir, "if_threshold.json")
        if self.components.get("isolation_forest") and os.path.exists(if_path):
            self.if_model = joblib.load(if_path)
            if os.path.exists(if_thresh_path):
                self.if_threshold = json.load(open(if_thresh_path))["threshold"]

        # --- Family classifier (optional -- resolves attack_type) ---
        self.family_clf = None
        family_path = os.path.join(export_dir, "family_classifier.joblib")
        if os.path.exists(family_path):
            self.family_clf = joblib.load(family_path)

        # --- SHAP explainer (optional) ---
        self.shap_explainer = None
        try:
            import shap
            self.shap_explainer = shap.TreeExplainer(self.rf_model)
        except Exception:
            self.shap_explainer = None
        self.aug_feature_names = (
            self.pre.numeric_columns + self.pre.categorical_columns
            + [f"ae_latent_{i}" for i in range(self.cfg["AE_LATENT_DIM"])]
            + ["ae_reconstruction_error"]
        )

    def predict(self, raw_flow_df, recent_sequence_df=None):
        """raw_flow_df: DataFrame with the SAME raw columns the Preprocessor
        was fit on. Returns a list of hybrid_decide()-shaped dicts (one per
        row), each additionally carrying attack_type / mitre / shap keys."""
        X = self.pre.transform(raw_flow_df)
        recent_seq = self.pre.transform(recent_sequence_df) if recent_sequence_df is not None else None

        cfg_small = {
            "DEVICE": self.device,
            "RF_CONFIDENCE_THRESHOLD": self.cfg["RF_CONFIDENCE_THRESHOLD"],
            "LSTM_ZERO_DAY_THRESHOLD": self.cfg["LSTM_ZERO_DAY_THRESHOLD"],
        }

        NAMEABLE_STATUSES = ("NORMAL", "UNCERTAIN_KNOWN", "KNOWN_ATTACK")
        out = []
        for i in range(len(X)):
            decision = hybrid_decide(
                X[i], self.ae_model, self.rf_model, self.lstm_model, self.ae_threshold, cfg_small,
                recent_sequence=recent_seq, if_model=self.if_model, if_threshold=self.if_threshold,
                ae_feature_weights=self.ae_feature_weights,
            )

            attack_family_guess = None
            if decision["status"] in NAMEABLE_STATUSES and self.family_clf is not None:
                family_idx = int(self.family_clf.predict(X[i].reshape(1, -1))[0])
                family_name = self.pre.attack_family_name(family_idx)
                benign_like = family_name is not None and family_name.strip().lower() in ("benign", "normal", "0")
                attack_family_guess = None if benign_like else family_name

            mitre = map_to_mitre(attack_family_guess) if attack_family_guess else {
                "technique_id": None, "technique_name": None, "tactic": None,
                "evidence": ("Predicted benign / not a recognized attack family."
                             if decision["status"] in NAMEABLE_STATUSES
                             else "Flagged anomalous by the AE/IF/LSTM — genuinely unknown pattern, "
                                  "requires host/payload-level evidence to attribute a technique."),
            }

            shap_top_features = None
            if self.shap_explainer is not None:
                x_aug = augment_with_ae_features(X[i].reshape(1, -1), self.ae_model, self.device)
                try:
                    sv = self.shap_explainer.shap_values(x_aug)
                    shap_top_features = explain_rf_local(
                        self.shap_explainer, x_aug[0], self.aug_feature_names, sv,
                        decision.get("predicted_class_idx") or 0,
                    )
                except Exception:
                    shap_top_features = None

            decision["attack_type"] = attack_family_guess
            decision["mitre"] = mitre
            decision["shap_top_features"] = shap_top_features
            out.append(decision)
        return out
