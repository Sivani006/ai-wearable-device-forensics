# AI-Powered Wearable Device Forensics and Anomaly Detection System

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-ML%20Ensemble-F7931E.svg)](https://scikit-learn.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind-3.4-38BDF8.svg)](https://tailwindcss.com/)

**WearForensics AI** is a full-stack Digital Forensics and Incident Response (DFIR) web platform engineered to investigate wearable device activity logs and authorized live wearable streams using a **5-model Scikit-learn Machine Learning ensemble**, **cryptographic SHA-256 chain-of-custody**, and a **dark-mode cybersecurity command dashboard**.

> **Forensic Integrity & Honesty Principle:**
> - **No Hardware Required:** Works fully offline using `.csv`, `.log`, `.txt`, and `.json` wearable exports.
> - **Zero Simulated Live Data:** Option 2 (Live Device Analysis) connects **only** through real, user-authorized interfaces (Web Bluetooth GATT, USB ADB, Official Web APIs, Companion Stream) and never fakes live telemetry.
> - **Explainable Caution:** Flagged anomalies are presented as *suspicious events requiring investigation* with feature-level explanations—never as unverified definitive proof of a cyberattack.

---

## System Architecture

```mermaid
flowchart LR
    A[Offline Files .csv/.log/.txt/.json] --> B[Parser & Column Mapper]
    A --> C[SHA-256 Immutable Evidence Vault]
    D[Authorized Live Adapters: WebBLE / USB ADB / Official API] --> E[Live Stream Ingest]
    B --> F[Feature Extractor 15 Telemetry Signals]
    E --> F
    F --> G[ML Ensemble: IF + LOF + RF + Stat + Autoencoder]
    G --> H[(SQLite / PostgreSQL DB)]
    H --> I[React Cybersecurity Dashboard & Triage UI]
    H --> J[HTML / JSON / CSV Forensic Reports]
```

---

## Core Modules

1. **Option 1 — Offline Forensic File Analysis**
   - Upload `.csv`, `.log`, `.txt`, or `.json` datasets.
   - Automatic schema detection + **configurable column mapping** for custom vendor exports.
   - Preprocessing, timestamp normalization, deduplication, and missing-field handling.
   - Original files preserved byte-for-byte with **SHA-256 digest verification**.
2. **Option 2 — Real Device Live Analysis (Modular Adapters)**
   - **Web Bluetooth Low Energy (`web_ble`):** Official browser `navigator.bluetooth` GATT pairing.
   - **Wear OS / Android USB Bridge (`usb_adb`):** Queries real authorized `adb` USB devices.
   - **Fitbit Official Web API (`fitbit_api`):** User-authorized OAuth2 Bearer endpoint integration.
   - **Companion App Stream (`companion_stream`):** Authenticated `POST /api/live/ingest` & WebSocket channel.
   - Displays exact environment/authorization limitations with a one-click jump to Offline Analysis.
3. **AI & Machine Learning Engine (`backend/app/ml/`)**
   - **Isolation Forest** (unsupervised global anomaly detection)
   - **Local Outlier Factor** (local neighborhood density deviation)
   - **Random Forest Classifier** (supervised classification + feature importance explainability)
   - **Statistical Anomaly Detector** (Z-score transfer volume, auth/connection failure streaks, off-peak hour detection)
   - **Neural Bottleneck Autoencoder (`MLPRegressor`)** (reconstruction-error anomaly detection when ≥ 40 samples exist)
   - Built-in **Precision, Recall, F1-score, Accuracy, ROC-AUC, and False Positive Rate** evaluation.
4. **Forensic Evidence Vault & Audit Logs**
   - Immutable storage, one-click SHA-256 integrity re-verification, original evidence download, and full audit log.
5. **Suspicious Activity Triage & Downloadable Reports**
   - Filter by date, device, severity (`Low`, `Medium`, `High`, `Critical`), event type, and status.
   - Inspect raw source record + XAI factor breakdown + mark `Confirmed Suspicious` or `False Positive`.
   - Export court-ready **HTML Dossier**, **JSON Evidence Package**, or **CSV Event Sheet**.

---

## Quick Start (Local Installation)

### Prerequisites
- Python 3.11+
- Node.js 18+ and npm

### Option B — Standalone Offline Windows Desktop Software (`.exe`, No Browser Needed)
A self-contained Windows desktop executable (using **PyWebView + Edge WebView2 + Embedded FastAPI & Scikit-Learn**) can be launched directly with **zero Python/Node installation** and **no external browser**:
- Run directly: `release\WearForensicsAI.exe`
- Install to `%LOCALAPPDATA%\Programs\WearForensicsAI` with Desktop shortcut (like VLC): `release\Install_WearForensicsAI.bat`
- Rebuild `.exe` from source: `backend\build_exe.ps1`

### 1. Start the Backend (FastAPI + ML Engine)
```powershell
cd D:\PSGR\shivani\backend
.\.venv\Scripts\activate      # or create venv & pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
*(Or simply run `.\start_backend.ps1` from `D:\PSGR\shivani`.)*

API Docs (Swagger): `http://127.0.0.1:8000/docs`

### 2. Start the Frontend (React + Tailwind + Recharts)
```powershell
cd D:\PSGR\shivani\frontend
npm install
npm run dev
```
*(Or run `.\start_frontend.ps1` from `D:\PSGR\shivani`.)*

Open the application in Chrome/Edge at: **`http://localhost:5179`**

### PostgreSQL Migration (Optional Production Mode)
The backend uses portable SQLAlchemy models. To switch from SQLite to PostgreSQL:
```powershell
$env:DATABASE_URL="postgresql+psycopg2://user:password@localhost:5432/wearforensics"
```

---

## Demo RBAC Accounts

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `Admin@123` | Full access, user listing, ML settings, uploads, triage |
| **Investigator** | `investigator` | `Forensics@123` | Upload evidence, run ML, live adapters, triage, reports |
| **Viewer** | `viewer` | `Viewer@123` | Read-only dashboard, evidence verification, report exports |

---

## Sample Datasets Included (`sample_datasets/`)

| File | Format | Purpose |
| :--- | :--- | :--- |
| `wearable_mixed_forensic.csv` | CSV | 50 mixed normal & suspicious events (auth bursts, exfil spikes, rogue BLE, night activity) |
| `wearable_labelled_eval.csv` | CSV | 50 labelled ground-truth events (`label` 0/1) for Precision/Recall/F1/FPR benchmarking |
| `custom_columns_fitband.csv` | CSV | Non-standard column names to demonstrate Configurable Column Mapping |
| `smartwatch_system.log` | LOG | Key-value wearable daemon logs |
| `ble_activity.json` | JSON | Structured JSON wearable activity export |
| `wearable_raw_events.txt` | TXT | Semi-structured raw wearable telemetry lines |

---

## Running Automated Tests

```powershell
cd D:\PSGR\shivani\backend
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Screenshots Gallery (For GitHub Showcase)

Capture screenshots into `docs/screenshots/` following the guide in [docs/PROJECT_DOCUMENTATION.md](docs/PROJECT_DOCUMENTATION.md):
- `01_login.png` — RBAC Cybersecurity Sign-In Console
- `02_dashboard.png` — Live KPIs & 5 Recharts Forensic Visualizations
- `03_offline_analysis.png` — Multi-Format Upload, Column Mapping & SHA-256 Output
- `04_live_analysis.png` — Modular Real-Device Adapter Matrix & Honest Limitation Banner
- `05_ml_detection.png` — 5-Algorithm Ensemble, Feature Importances & F1/Precision/Recall Metrics
- `06_suspicious_triage.png` — Forensic Event Inspector Modal with Explainable AI Factors
- `07_evidence_vault.png` — SHA-256 Evidence Verification & Audit Trail
- `08_reports_export.png` — HTML / JSON / CSV Investigation Dossier Exports
