## ZeroDayIDPS
AI-Powered Zero-Day Intrusion Detection and Prevention System
An intelligent, machine learning-driven Intrusion Detection and
Prevention System (IDPS) designed to identify known cyberattacks, detect
potential zero-day threats, analyze network traffic, and support
adaptive security responses through a real-time web dashboard.
## Overview
ZeroDayIDPS is an AI/ML-based cybersecurity platform that combines
supervised learning, unsupervised anomaly detection, and sequential deep
learning to identify malicious network traffic and potential zero-day
attacks.

The system integrates multiple machine learning models with an adaptive
risk assessment and response engine. It also provides a React-based
dashboard for threat monitoring, security analytics, explainability, and
intrusion prevention management.

The project uses the NF-UQ-NIDS-v2 network intrusion detection dataset
for model development and evaluation.
Key Features
- Hybrid Threat Detection: Combines Random Forest, Autoencoder,
  and LSTM models to identify known attacks, suspicious traffic, and
  potential zero-day threats.
- Zero-Day Detection: Uses anomaly detection and sequential
  learning to identify previously unseen or suspicious attack
  patterns.
- Adaptive Risk Assessment: Evaluates model agreement, confidence
  stability, concept drift, temporal threat escalation, and historical
  attack patterns.
- Automated Response Engine: Generates adaptive security actions
  such as logging, throttling, timed quarantine, and hard blocking.
- Intrusion Prevention System: Integrates Windows Firewall for IP
  blocking and unblocking based on security decisions.
- Live Network Monitoring: Captures network traffic using Scapy
  and converts packets into network flows for analysis.
- Explainable AI: Provides feature-level explanations using SHAP
  and displays relevant threat information.
- MITRE ATT&CK Mapping: Maps detected attack categories to
  relevant MITRE ATT&CK techniques where mapping information is
  available.
- Interactive Dashboard: Provides security monitoring, threat
  detection, alerts, system status, and IPS management through a React
  frontend.
## System Architecture
The project consists of three major components.
1. Machine Learning Detection Engine
The detection pipeline uses multiple models:
  Model                               Purpose
  Random Forest                       Supervised network attack
classification

  Autoencoder                         Unsupervised anomaly detection

  LSTM                                Sequential traffic analysis and
zero-day verification
Isolation Forest                    Additional anomaly detection and
optional model fusion
The exported deployment configuration selects Random Forest,
Autoencoder, and LSTM as active components. Isolation Forest is
available in the implementation but is not enabled in the current export
manifest.
2. Adaptive Risk and Response Engine
The adaptive response layer evaluates detection evidence and security
context through:
- Model agreement analysis
- Confidence stability assessment
- Decision-path reliability
- Attack memory and historical pattern analysis
- Concept drift monitoring
- Temporal threat escalation
- Adaptive threshold adjustment
- Risk scoring and response selection
The system supports the following response actions:
- LOG_ONLY
- THROTTLE
- QUARANTINE_TIMED
- HARD_BLOCK
3. Web-Based Monitoring Dashboard
The frontend is developed using React and provides:
- Security Dashboard
- Live Network Monitoring
- Threat Detection
- Zero-Day Detection
- Security Alerts
- Explainability
- IPS Control
- System Status
Technology Stack
Machine Learning & Data Science - Python - Pandas - NumPy -
Scikit-learn - PyTorch - SHAP - Joblib - Jupyter Notebook

Backend - Flask - Flask-CORS - REST API - Scapy

Frontend - React.js - JavaScript - HTML5 - CSS3 - Vite - React
Router - Recharts - Lucide React

Security & Network Monitoring - Network Packet Analysis - Windows
Firewall - Npcap - MITRE ATT&CK Mapping
## Project Structure


## Project Structure

```text
ZeroDayIDPS/
├── IDPS.ipynb
├── backend_fixed/
│   ├── app.py
│   └── backend/
│       ├── app.py
│       ├── feature_extractor.py
│       ├── full_inference_engine.py
│       ├── ips_enforcer.py
│       ├── live_capture.py
│       ├── risk_response_engine.py
│       └── requirements.txt
├── deployment_export/
│   ├── app.py
│   ├── config.json
│   ├── feature_extractor.py
│   ├── full_inference_engine.py
│   ├── inference_engine.py
│   ├── ips_enforcer.py
│   ├── live_capture.py
│   ├── risk_response_engine.py
│   ├── feature_metadata.json
│   ├── mitre_mapping.json
│   ├── evaluation_metrics.json
│   └── requirements.txt
├── idps_frontend_final/
│   └── frontend/
│       ├── public/
│       ├── src/
│       │   ├── components/
│       │   ├── context/
│       │   ├── pages/
│       │   ├── services/
│       │   └── utils/
│       ├── package.json
│       └── vite.config.js
├── models/
├── outputs/
│   ├── metrics/
│   ├── plots/
│   ├── mitre/
│   └── research_evaluation/
├── .gitignore
└── README.md
```


## Dataset
NF-UQ-NIDS-v2
The project uses the NF-UQ-NIDS-v2 dataset for network intrusion
detection research, model training, and evaluation.

The dataset contains network traffic information used to extract
network-flow features and identify benign and malicious activities.

Dataset information and preprocessing configuration are maintained in
the Jupyter notebook.

Note: The original dataset is not included in this repository. Users
must obtain the dataset separately and configure the appropriate data
path before training.

## Installation and Setup

Prerequisites
- Python 3.10 or a compatible Python environment
- Node.js and npm
- Git
- VS Code (recommended)
- Windows and Npcap for live packet capture and Windows Firewall
  enforcement
1. Clone the Repository
git clone https://github.com/DeepakMaindola/ZeroDayIDPS.git
cd ZeroDayIDPS
2. Set Up the Backend
Navigate to the deployment backend directory:
cd deployment_export
Create a virtual environment:
python -m venv venv
Activate it on Windows:
venv\Scripts\activate
Install dependencies:
pip install -r requirements.txt
Model Artifacts
The trained model artifacts are required before running the backend.

The notebook IDPS.ipynb contains the training and deployment-export
workflow:
1. Run Section 17 to execute the model training pipeline.
2. Run Section 38 to select and export the final model architecture.
3. Run Section 39 to export additional deployment artifacts, including
   feature metadata, attack-family classification, and MITRE mapping.
Ensure the generated artifacts are available in the deployment_export/
directory before starting the API.

Some trained .joblib files are excluded from GitHub because of their
large file sizes. They must be generated or obtained separately.

Start the Flask server:
python app.py
Backend API:
http://localhost:5000
3. Set Up the Frontend
Open another terminal and navigate to:
cd idps_frontend_final/frontend
Install dependencies:
npm install
Start the React development server:
npm run dev
Open the frontend in your browser:
http://localhost:5173
Ensure the Flask backend is running because the frontend communicates
with the backend through REST APIs.

## Backend API Endpoints

## Backend API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Backend and model health |
| GET | `/model-status` | Loaded model information |
| POST | `/predict` | Network traffic prediction |
| GET | `/alerts` | Recent security alerts |
| GET | `/metrics` | Evaluation metrics |
| GET | `/capture/interfaces` | Available network interfaces |
| POST | `/capture/start` | Start network capture |
| POST | `/capture/stop` | Stop network capture |
| GET | `/capture/status` | Capture status and counters |
| POST | `/ips/block` | Block an IP address |
| POST | `/ips/unblock` | Unblock an IP address |
| GET | `/ips/blocked` | View tracked blocked IPs |
| GET | `/ips/status` | Check IPS enforcement status |


## IPS Enforcement
The system integrates with Windows Firewall through the
netsh advfirewall command.

Depending on the adaptive response engine's decision, the system can:
- Apply timed IP quarantine.
- Perform hard IP blocking.
- Remove existing firewall blocks.
- Track enforcement status.
  
Requirements: - Windows operating system. - Flask backend running
with Administrator privileges. - Appropriate firewall permissions.

The backend reports whether enforcement actually succeeded. Detection
and response decisions do not automatically mean that a firewall rule
was successfully applied.
## Evaluation and Results
The repository includes evaluation outputs and research analysis files,
including:
- Model comparison tables
- Zero-day detection evaluation
- Threshold calibration
- Ablation study results
- Feature importance analysis
- SHAP visualizations
- Confusion matrices
- ROC and Precision-Recall curves
- Research evaluation summaries
These results are stored under the outputs/ directory and represent
the experiments documented in the repository.
## Important Limitations
- The original dataset is not bundled with the repository.
- Large trained model artifacts must be generated or obtained
  separately.
- Live packet capture requires Scapy and Npcap on Windows.
- Windows Firewall enforcement requires Administrator privileges.
- Some network-flow features cannot be reconstructed directly from
  packet headers. Missing features are handled through the existing
  preprocessing pipeline.
- Actual firewall enforcement should be tested in a controlled Windows
  environment before production use.
## Future Scope
- Improve zero-day detection and reduce false positives.
- Expand support for additional network protocols.
- Improve real-time network traffic analysis.
- Extend adaptive response capabilities.
- Integrate additional threat intelligence sources.
- Explore cloud-based deployment and scalable monitoring.

## Author
Deepak Maindola
B.Tech | AI/ML & Full Stack Development

Disclaimer: This project is developed for educational, research, and
cybersecurity experimentation purposes. Test intrusion prevention and
firewall functionality only in authorized environments.
