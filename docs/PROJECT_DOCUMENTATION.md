# Comprehensive Project & Client Handover Documentation
## AI-Powered Wearable Device Forensics and Anomaly Detection System (WearForensics AI)

---

## 1. Why We Developed This System (Problem Statement & Motivation)

Wearable devices—such as smartwatches, fitness bands, smart rings, and health trackers—continuously collect high-value personal, biometric, location, authentication, and Bluetooth Low Energy (BLE) telemetry. Yet in modern cybersecurity and digital forensics:

1. **Telemetry Blind Spot:** Traditional endpoint security tools monitor laptops and servers, leaving companion wearable ecosystems unmonitored.
2. **Heterogeneous Log Formats:** Wearable vendors export data in inconsistent `.csv`, `.json`, `.log`, and raw `.txt` formats with different column headers.
3. **Rule-Based Limitations:** Static threshold rules miss subtle multi-dimensional anomalies (such as an unusual combination of late-night timing, rare device ID, and elevated transfer volume) and generate excessive false positives.
4. **Evidence Integrity Risks:** Opening or editing exported logs manually compromises forensic chain-of-custody.
5. **Hardware Barrier:** Forensic analysts and academic/enterprise teams often need to inspect exported logs without buying specialized IoT hardware rigs—while still needing an honest, authorized interface when real wearables *are* connected.

**WearForensics AI** solves all five gaps in a single, court-aware, production-ready web platform.

---

## 2. Who Can Use This System & Target Use Cases

| Target User / Client | How They Use WearForensics AI | Key Benefit |
| :--- | :--- | :--- |
| **Digital Forensics (DFIR) Investigators** | Upload seized or exported wearable logs (`.csv`, `.log`, `.json`, `.txt`), preserve original files with SHA-256, and generate court-ready HTML/JSON/CSV reports. | Maintains strict chain-of-custody and raw record traceability. |
| **SOC & Blue-Team Analysts** | Triage suspicious authentication bursts, unknown Bluetooth pairings, and abnormal data exfiltration spikes from employee wearables. | Reduces alert fatigue using XAI explanations & false-positive feedback. |
| **Enterprise Mobility / IoT Security Teams** | Audit BYOD wearable Bluetooth pairing hygiene and unauthorized companion syncs. | Detects rogue/unregistered wearable IDs and off-peak sync spikes. |
| **Healthcare & Compliance Auditors** | Verify integrity of medical/wellness wearable telemetry exports and maintain immutable audit trails. | Role-based access control (RBAC) + tamper-evident SHA-256 vault. |
| **Cybersecurity Researchers & Academic Labs** | Benchmark Isolation Forest, LOF, Random Forest, Statistical Z-score, and Autoencoder models on labelled datasets. | Built-in Precision, Recall, F1-score, ROC-AUC, and FPR evaluation. |

---

## 3. Why Choose / Why Use WearForensics AI?

1. **Zero Hardware Dependency + Real Live Extensibility:** Works 100% offline with exported files immediately, while providing a modular adapter registry (`Web BLE`, `USB ADB`, `Fitbit OAuth2`, `Companion Stream`) for genuine authorized devices.
2. **Real Scikit-Learn ML Ensemble (Not Fake Rules):** Combines 5 complementary detection approaches:
   - *Isolation Forest* catches global unknown outliers.
   - *Local Outlier Factor (LOF)* catches local behavioral density anomalies.
   - *Random Forest Classifier* learns supervised patterns from labelled data and analyst feedback.
   - *Statistical Baseline Detector* monitors Z-score volume spikes, failure streaks, and unusual hours (`01:00–04:59 UTC`).
   - *Neural Bottleneck Autoencoder (`MLPRegressor`)* captures nonlinear drift via reconstruction error.
3. **Explainable & Forensically Responsible AI:** Every flagged event lists *why* it was flagged (e.g., `"Repeated authentication failures detected (streak=4); Unusual data transfer volume (18.00 MB)"`) alongside per-algorithm scores—and explicitly frames detections as *suspicious events requiring investigation*, never claiming unverified cyberattack certainty.
4. **True Cryptographic Chain-of-Custody:** Uploaded files are written byte-for-byte into `evidence_vault/` with SHA-256 hashing. Re-verification immediately detects even a 1-byte modification (`TAMPERED` status).
5. **Strict Integrity on Dashboard & Live Mode:** Zero hardcoded dashboard numbers, zero fake simulated live sensors. Every KPI and chart reflects actual database records.

---

## 4. How We Developed This System (Architecture & Implementation Details)

### 4.1 Technology Stack
- **Frontend:** React 18, React Router v6, Tailwind CSS (custom dark cybersecurity palette), Recharts (5 interactive visualizations), Lucide React icons, Vite bundler.
- **Backend:** Python 3.14, FastAPI, Pydantic v2, Uvicorn ASGI server, PyJWT + PBKDF2-HMAC-SHA256 authentication.
- **AI / ML:** Scikit-learn (`IsolationForest`, `LocalOutlierFactor`, `RandomForestClassifier`, `MLPRegressor`, `RobustScaler`), Pandas, NumPy, SciPy, Joblib model persistence.
- **Database:** SQLAlchemy 2.x ORM configured for SQLite (zero-config local start with WAL mode) and drop-in PostgreSQL compatibility via `DATABASE_URL`.

### 4.2 End-to-End Data & ML Pipeline
1. **Ingestion & Validation (`app/security.py`):** Validates allowed extensions (`.csv`, `.log`, `.txt`, `.json`), enforces 25 MB limit, sanitizes filenames against path traversal, and rejects binary null-byte payloads.
2. **Immutable Vaulting (`app/services/evidence_service.py`):** Computes SHA-256 digest and stores unmodified raw bytes under `data/evidence_vault/`.
3. **Multi-Format Parsing & Column Mapping (`app/services/parser_service.py`):**
   - CSV via `csv.DictReader`; JSON via array/object/NDJSON parser; `.log`/`.txt` via regex + key-value extractors.
   - Auto-suggests mappings via synonym dictionaries (`recorded_at -> timestamp`, `watch_serial -> device_id`, `tx_bytes -> data_volume_bytes`, etc.) and accepts custom UI mappings.
   - Cleans missing timestamps/devices and removes exact duplicate records while tracking preprocessing statistics.
4. **Feature Engineering (`app/ml/feature_extractor.py`):** Extracts **15 forensic telemetry features**: cyclical hour (`sin`/`cos`), unusual-hour flag, log transfer volume, volume Z-score, auth/connection failure flags and per-device streaks, unexpected Bluetooth flag, MAC presence, unknown-device indicator, device rarity ratio, log inter-arrival time, and event risk encoding.
5. **Ensemble Scoring & Explainability (`app/ml/anomaly_engine.py`):** Scales features with `RobustScaler`, runs all active models, normalizes scores to `[0, 1]`, assigns severity (`Low`, `Medium`, `High`, `Critical`), estimates confidence from cross-model agreement, and produces human-readable XAI factor bars.
6. **Database & Reporting (`app/models.py`, `app/services/report_service.py`):** Stores `EvidenceFile`, `Investigation`, `ForensicEvent`, `LiveDeviceSession`, `MLModelRun`, `AuditLog`, and `SystemSetting`. Exports reports in printable HTML, JSON, and CSV.

---

## 5. Sidebar Modules & Feature Breakdown

1. **Dashboard:** 7 real-time KPIs, Live Device Status, ML Engine Status, Recent Investigations table, and 5 interactive charts (*Normal vs Suspicious*, *Anomaly Distribution*, *Threat Severity*, *Suspicious Over Time*, *Device Activity Patterns*).
2. **Offline File Analysis:** Drag-and-drop upload, live column preview & custom mapper, preprocessing summary, SHA-256 receipt, flagged anomalies table, and instant HTML/JSON/CSV download.
3. **Live Device Analysis:** Modular adapter cards (`Web BLE`, `USB ADB`, `Fitbit API`, `Companion Stream`), explicit consent checkbox, honest limitation notices when hardware/tokens are absent, real-time ingestion & disconnect controls.
4. **AI/ML Detection:** Status of all 5 ML models, Random Forest feature-importance chart, one-click model retraining with analyst feedback, and labelled evaluation uploader (Precision, Recall, F1, Accuracy, ROC-AUC, FPR, Confusion Matrix).
5. **Suspicious Activities:** Multi-facet filtering (Device, Severity, Event Type, Status, Date) + Forensic Inspector Modal showing raw source record, per-algorithm scores, XAI factors, and status triage (`Confirmed Suspicious`, `False Positive`, etc.).
6. **Forensic Evidence:** Vault registry with SHA-256 verification button, original unmodified file download, and immutable audit log table.
7. **Investigation Reports:** Central archive to download HTML Dossiers, JSON Evidence Packages, and CSV Exports for every investigation.
8. **Settings:** False-positive sensitivity threshold slider, contamination prior slider, Autoencoder toggle, evidence retention policy, PostgreSQL status, and Admin RBAC user list.

---

## 6. Guide for Client Demo & GitHub Screenshots

Follow these steps to populate real forensic data and capture clean screenshots for your GitHub repository or client presentation:

1. **Start Backend & Frontend** (using `start_backend.ps1` and `start_frontend.ps1`).
2. **Capture `01_login.png`:** Open `http://localhost:5179` and screenshot the Login console showing RBAC role quick-fill cards.
3. **Log in as `investigator` (`Forensics@123`).**
4. **Upload Sample Dataset (`03_offline_analysis.png`):** Go to **Offline File Analysis**, select `sample_datasets/wearable_mixed_forensic.csv`, inspect the Column Mapper, click **Run AI/ML Forensic Analysis**, and screenshot the results + SHA-256 hash.
5. **Capture `02_dashboard.png`:** Return to **Dashboard**—all 7 KPIs and all 5 Recharts visualizations will now be populated with real ML results!
6. **Evaluate ML Benchmark (`05_ml_detection.png`):** Open **AI/ML Detection**, click **Evaluate Labelled Dataset**, upload `sample_datasets/wearable_labelled_eval.csv`, and screenshot the Precision/Recall/F1/Confusion Matrix & Feature Importance chart.
7. **Inspect & Triage Anomaly (`06_suspicious_triage.png`):** Open **Suspicious Activities**, click **Details** on a `Critical` alert, and screenshot the Inspector Modal showing the raw record & XAI bars.
8. **Verify Chain-of-Custody (`07_evidence_vault.png`):** Open **Forensic Evidence**, click **Verify SHA-256**, and screenshot the green `VERIFIED` banner + Audit Log.
9. **Live Mode Transparency (`04_live_analysis.png`) & Reports (`08_reports_export.png`):** Screenshot the **Live Device Analysis** adapter cards and **Investigation Reports** export view.

---

## 7. Security & Verification Checklist

- [x] PBKDF2-HMAC-SHA256 password hashing + JWT Bearer authentication
- [x] Role-Based Access Control (`admin`, `investigator`, `viewer`)
- [x] File extension whitelist, size cap, path traversal sanitization, binary payload rejection
- [x] Immutable SHA-256 vault preservation & tamper detection
- [x] Full audit trail for logins, uploads, integrity checks, triage decisions, live attempts, and report exports
- [x] Automated `pytest` suite covering parsers, ML accuracy, API workflows, RBAC, and live adapter honesty
