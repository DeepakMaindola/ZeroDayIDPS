# IDPS Backend (React-ready)

This backend wraps the **existing** Zero-Day IDPS from `IDPS.ipynb` in a
Flask REST API. It does not retrain, redesign, or replace any detection or
risk logic -- see `full_inference_engine.py` and `risk_response_engine.py`
for exactly which notebook cells each function/class comes from.

## 1. Produce the model artifacts (run this first, in the notebook)

The files in this folder need trained model artifacts that only exist
after you run the notebook end-to-end on your dataset. In `IDPS.ipynb`:

1. Run the driver in Section 17 on your dataset (produces `pre`, `ae_model`,
   `rf_aug`, `lstm_model`, `if_model_for_fusion`, etc. in the kernel).
2. Run **Section 38** (`select_final_architecture()` / `deploy_export()`) --
   already present in your notebook -- to export
   `preprocessor.joblib`, `random_forest.joblib`, `autoencoder.pt` +
   `ae_threshold.json`, `lstm.pt` (if selected), `isolation_forest.joblib` +
   `if_threshold.json` (if selected), `attack_memory.joblib`,
   `drift_baseline.json`, `config.json`, `export_manifest.json` into
   `deployment_export/`.
3. Run the **new Section 39** cells added at the bottom of the notebook.
   These additively export what Section 38 does not yet produce:
   `family_classifier.joblib` (so `attack_type` is populated instead of
   `None`), `feature_metadata.json` (the exact required raw-column schema,
   used by `feature_extractor.py`), `mitre_mapping.json`, an optional
   `drift_baseline_matrix.npy` (processed validation matrix, so Concept
   Drift has a real baseline instead of starting unfitted), and copies of
   this `backend/` folder's source files into `deployment_export/`.

Copy (or symlink) the resulting `deployment_export/` folder next to
`app.py`.

## 2. Run the API

```bash
pip install -r requirements.txt
export IDPS_EXPORT_DIR=deployment_export        # optional, this is the default
export IDPS_CORS_ORIGINS=http://localhost:3000  # your React dev server origin
python app.py
```

The API listens on `http://localhost:5000`.

## Endpoints

| Method | Path                 | Purpose                                         |
|--------|----------------------|--------------------------------------------------|
| GET    | `/health`            | Which model components are actually loaded       |
| GET    | `/model-status`      | Feature counts, thresholds, active config         |
| POST   | `/predict`           | Full detection + risk + response for one/many flows |
| GET    | `/alerts?limit=50`   | Recent in-memory detection results               |
| GET    | `/metrics`           | Real evaluation metrics, if exported (never fabricated) |
| GET    | `/capture/interfaces`| List Npcap-visible network interfaces (Windows)   |
| POST   | `/capture/start`     | Start live capture (`{"interface": "..."}`)       |
| POST   | `/capture/stop`      | Stop live capture                                 |
| GET    | `/capture/status`    | Running state + packet/flow/threat/IPS counters   |
| POST   | `/ips/block`         | Manually block an IP via Windows Firewall (`{"ip": "...", "reason"?: "...", "duration_seconds"?: 3600}`) |
| POST   | `/ips/unblock`       | Remove a block (`{"ip": "..."}`)                  |
| GET    | `/ips/blocked`       | Currently tracked/blocked IPs                     |
| GET    | `/ips/status`        | Platform/privilege state + whether enforcement is actually possible right now |

`POST /predict` accepts either a single flow object, `{"rows": [...]}`, or
a bare list of flow objects, using the SAME raw column names the notebook's
`Preprocessor` was fit on (see `deployment_export/feature_metadata.json`).

## IPS enforcement (`ips_enforcer.py`)

`/predict` and live capture both call `ips_enforcer.maybe_enforce()` right
after the **existing** `risk_response_engine.process_adaptive_closed_loop_ips()`
call. That function's `response.action` (one of `LOG_ONLY`, `THROTTLE`,
`QUARANTINE_TIMED`, `HARD_BLOCK` -- these names are the existing
`ResponseAction` enum, unchanged) is the *only* trigger for enforcement:
`HARD_BLOCK` blocks indefinitely, `QUARANTINE_TIMED` blocks for
`response.duration_seconds` and is auto-unblocked by a background thread
when it expires. `ips_enforcer.py` does not introduce a second
risk/response decision -- it only translates an action the existing engine
already chose into a real `netsh advfirewall` rule.

**This requires Windows + the Flask process running as Administrator.**
On any other OS, or without elevation, every `ips` field in the API
response reports `"enforced": false` with an honest `"reason"` -- it never
claims a block happened that didn't. `GET /ips/status` reports
`enforcement_possible` so the frontend can show this state clearly.

## Known limitations

- `/metrics` only returns data if you export `evaluation_metrics.json` from
  the notebook's own evaluation section -- it is never computed here.
- Live capture (`live_capture.py`) requires Windows + Npcap + `scapy`;
  `/capture/*` routes return HTTP 501 if scapy isn't installed, instead of
  crashing the rest of the API.
- Some NF-UQ-NIDS-v2 columns (DNS/FTP payload fields, exact retransmit
  counts) cannot be reliably derived from packet headers alone -- see the
  module docstring in `feature_extractor.py` for the full list. As of this
  update, a flow is only **skipped** if a flow-*identity* column (src/dst
  IP, ports, protocol) is missing, which in practice never happens from a
  live capture. A missing *feature* column no longer drops the flow: it is
  filled with a real `NaN`/`None` and handled by the Preprocessor's own
  existing median-imputation / unseen-category fallback -- the same
  mechanism genuinely-missing values already went through during
  training, not a new one. `GET /capture/status` reports
  `flows_skipped_missing_id` and `flows_with_degraded_features` so this is
  visible, not silent.
- IPS enforcement (`ips_enforcer.py`) requires Windows + Administrator
  privileges; see the section above. It has not been exercised against a
  real Windows Firewall in this environment (this project was completed
  on a non-Windows host) -- validated here: input validation, the
  self-lockout/loopback deny-list, honest non-Windows/non-admin failure
  reporting, and the Flask route wiring (`/ips/block`, `/ips/unblock`,
  `/ips/blocked`, `/ips/status`) via unit tests. The actual
  `netsh advfirewall firewall add/delete rule` calls should be verified on
  a real Windows host with `netsh advfirewall firewall show rule name=all
  | findstr IDPS_BLOCK` before relying on it in production.
- Concept drift starts **unfitted** unless `drift_baseline_matrix.npy` is
  exported (Section 39) -- until then `/predict`'s `adaptive.concept_drift`
  will report insufficient data, which is the existing engine's own
  documented behavior below `min_samples`, not a bug.
