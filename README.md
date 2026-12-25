<div align="center">

# APKGuard AI

### Android APK Security Analysis & Risk Assessment Platform

**A cybersecurity research prototype for inspecting Android application packages through static analysis, heuristic indicators, ML-assisted scoring, and AI-generated analyst context.**

<p>
  <img src="https://img.shields.io/badge/Python-Backend-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python backend" />
  <img src="https://img.shields.io/badge/React-Frontend-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="React frontend" />
  <img src="https://img.shields.io/badge/FastAPI-API-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Androguard-APK%20Analysis-243B53?style=for-the-badge" alt="Androguard" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT License" />
</p>

**PSB CyberShield Hackathon 2026** · Bank of India × IIT Hyderabad  
**Problem Statement 1:** Fraudulent APK Analysis & Risk Scoring  
**Team:** null Pointers

</div>

---

## Project Overview

APKGuard AI is a locally operated web application that helps analysts inspect Android APK files and consolidate multiple security signals into a structured assessment.

The platform combines Androguard-based APK inspection, permission and code-indicator analysis, risk scoring, optional Frida instrumentation, a heuristic simulation fallback, VirusTotal lookups, threat-intelligence feeds, and Groq-hosted LLM assistance. It also includes a separate URL scanner and report/export features.

The project is intended for **authorized malware analysis, security education, and research prototyping**. It is not a certified malware-detection product or a production-ready sandbox.

## Application Preview

<img src="https://github.com/user-attachments/assets/04377b3d-5204-4274-a970-eefb8a7c7cd9" alt="APKGuard AI security analysis dashboard" width="100%" />

## Screenshots and Demonstrations

These captures show the application interface and representative analysis outputs.

### Analysis dashboard

![APKGuard AI analysis dashboard](screenshots/analysis-dashboard.webp)

### Static findings and MITRE ATT&CK Mobile mapping

![Permissions and MITRE ATT&CK Mobile mapping](screenshots/permissions-mitre.webp)

### LLM-assisted Smali interpretation

![Smali analysis and pseudocode view](screenshots/smali-analysis.webp)

### Behavioural and dynamic-analysis view

![Behavioural and dynamic analysis](screenshots/behavioral-analysis.webp)

### ML-assisted evaluation

![Synthetic feature-vector evaluation](screenshots/ml-evaluation.webp)

The displayed metrics are from the repository's synthetic feature-vector test harness, not an independent real-APK benchmark. See [Evaluation Snapshot and Limitations](#evaluation-snapshot-and-limitations).

### Generated PDF report

The application generates a two-page PDF threat-intelligence report containing:

- APK identification details and SHA-256 hash.
- Overall, static, and dynamic risk scores, with simulation status identified.
- AI-generated threat summary and score breakdown.
- Android permission inventory, including flagged permissions.
- Smali interpretation and selected code-analysis findings.
- Behavioural-analysis indicators and the synthetic ML evaluation summary.

The report preview images are being re-uploaded from the verified source captures. Until that is complete, this section documents the report contents without embedding the corrupted preview assets.

### YARA rule export

![YARA rule export](screenshots/yara-rule-export.webp)

## Core Capabilities

| Capability | Implementation |
|---|---|
| APK static inspection | Androguard-based parsing of application metadata, manifest permissions, suspicious API references, embedded URLs/IPs, obfuscation indicators, and native libraries |
| Behavioural indicators | Rule-based inference from permissions, API references, and strings found in the APK |
| Risk assessment | Weighted static indicators, severity bands, score breakdown, and optional static/dynamic score combination |
| Dynamic-analysis path | Attempts a limited Frida capture when a suitable connected environment is available; otherwise returns a heuristic simulation derived from static indicators |
| ML-assisted classification | K-Means clustering over a five-feature vector using embedded reference profiles |
| AI threat analysis | Groq LLaMA 3.3 70B generates a structured threat summary, findings, analyst note, and recommendations |
| Smali analysis | Extracts selected crypto/network-related Smali methods and requests an LLM-generated pseudocode interpretation |
| Threat intelligence | Integrates hash and URL checks with available feeds such as MalwareBazaar, AlienVault OTX, and OpenPhish |
| URL scanner | Checks submitted messages/URLs for OpenPhish matches, suspicious URL patterns, and suspicious top-level domains |
| Analyst outputs | PDF report generation, client-side YARA rule export, MITRE ATT&CK Mobile mappings, and optional webhook alerts |

> **Important distinction:** The behavioural-indicator module is primarily static, and the fallback in the dynamic-analysis module is a simulation. A simulation result must not be described as proof that the APK executed those actions on a device.

## Analysis Workflow

~~~mermaid
flowchart TD
    A[APK uploaded in React interface] --> B[FastAPI analysis endpoint]
    B --> C[SHA-256 calculation and cache lookup]
    C -->|Cached result| R[Return existing assessment]
    C -->|New sample| D[Androguard static inspection]
    D --> E[Permission, API, URL/IP, obfuscation and library indicators]
    E --> F[Rule-based behavioural indicators]
    E --> G[Dynamic analysis module]
    G --> H{Frida environment available?}
    H -->|Yes| I[Limited Frida capture attempt]
    H -->|No| J[Heuristic simulation fallback]
    E --> K[VirusTotal and threat-intelligence lookups]
    F --> L[Risk scoring and MITRE mapping]
    I --> L
    J --> L
    K --> L
    E --> M[ML-assisted feature classification]
    E --> N[Groq LLM analysis and optional Smali interpretation]
    L --> O[Consolidated assessment]
    M --> O
    N --> O
    O --> P[Dashboard, history, PDF and optional webhook]
~~~

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, Vite, JavaScript, Lucide React |
| Backend | Python, FastAPI, Uvicorn |
| APK inspection | Androguard |
| Machine learning | scikit-learn, K-Means, NumPy |
| LLM integration | Groq API, LLaMA 3.3 70B |
| Dynamic instrumentation | Frida integration path, Android Debug Bridge (ADB) |
| Threat intelligence | VirusTotal, MalwareBazaar, AlienVault OTX, OpenPhish |
| Reporting | ReportLab, PDF |
| Detection output | MITRE ATT&CK Mobile references, YARA rule export |

## Repository Structure

~~~text
APKGuard-Ai/
├── backend/
│   ├── main.py                 # FastAPI application and orchestration
│   ├── analyzer.py             # APK parsing and static indicators
│   ├── behavioral.py           # Rule-based behavioural indicators
│   ├── scorer.py               # Risk scoring and score combination
│   ├── dynamic_analyzer.py     # Frida attempt and simulation fallback
│   ├── ml_classifier.py        # K-Means feature classification
│   ├── ai_engine.py            # Groq LLM threat analysis
│   ├── smali_deobfuscator.py   # Smali extraction and interpretation
│   ├── threat_feeds.py         # External threat-intelligence feeds
│   ├── url_scanner.py          # URL/message scanning
│   ├── report_generator.py     # PDF report generation
│   ├── siem_webhook.py         # Optional webhook alert delivery
│   ├── batch_tester.py         # Synthetic feature-vector evaluation
│   ├── requirements.txt        # Backend dependencies
│   └── .env.example            # Environment variable template
├── frontend/
│   ├── src/
│   │   ├── App.jsx             # Main interface and result panels
│   │   └── index.css           # Application styling
│   ├── package.json
│   └── package-lock.json
├── yara_rules/
├── App_patch.py
└── README.md
~~~

## Local Installation

### Prerequisites

- Python 3.10 or newer
- Node.js and npm
- Git
- Optional: VirusTotal and Groq API keys
- Optional for the live instrumentation path: ADB, a configured Android test environment, and Frida

### 1. Clone the repository

~~~bash
git clone https://github.com/POTHAMM/APKGuard-Ai.git
cd APKGuard-Ai
~~~

### 2. Configure the backend

Create and activate a virtual environment:

**Linux / macOS**
~~~bash
python3 -m venv .venv
source .venv/bin/activate
~~~

**Windows PowerShell**
~~~powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
~~~

Install the backend dependencies:

~~~bash
pip install -r backend/requirements.txt
~~~

Create the local environment file:

**Linux / macOS**
~~~bash
cp backend/.env.example backend/.env
~~~

**Windows PowerShell**
~~~powershell
Copy-Item backend/.env.example backend/.env
~~~

Edit <code>backend/.env</code> and add the API keys or webhook details you intend to use. Keep this file private and never commit real credentials.

Start the API from the backend directory:

~~~bash
cd backend
uvicorn main:app --reload --port 8000
~~~

The API health endpoint is available at:

<code>http://localhost:8000/health</code>

### 3. Start the frontend

Open a second terminal:

~~~bash
cd APKGuard-Ai/frontend
npm ci
npm run dev
~~~

Open the local Vite URL printed in the terminal, usually:

<code>http://localhost:5173</code>

The current frontend uses <code>http://localhost:8000</code> as its backend API base URL. Both services therefore need to be running locally with those ports, unless the frontend configuration is changed.

## Environment Variables

The backend reads these optional settings from <code>backend/.env</code>:

| Variable | Purpose |
|---|---|
| <code>GROQ_API_KEY</code> | Enables LLM-generated threat analysis and Smali interpretation |
| <code>VT_API_KEY</code> | Enables VirusTotal hash lookup and possible sample submission |
| <code>BOI_SIEM_WEBHOOK</code> | Optional destination for SIEM-style webhook alerts |
| <code>BOI_SIEM_THRESHOLD</code> | Minimum risk score for webhook delivery; defaults to <code>60</code> |

Some features return fallback or unavailable results when their external service is not configured.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | <code>/health</code> | API status and dynamic-module availability |
| GET | <code>/history</code> | Recent scan history |
| POST | <code>/analyze</code> | Upload and analyze an APK |
| POST | <code>/report</code> | Generate a PDF report from assessment data |
| GET | <code>/threat-feeds</code> | Retrieve threat-feed status and sample indicators |
| POST | <code>/siem-test</code> | Send a test webhook alert when configured |
| POST | <code>/scan-url</code> | Analyze a URL or message |
| GET | <code>/batch-results</code> | Retrieve the stored synthetic batch-test output |

## Evaluation Snapshot and Limitations

The repository includes a **50-row synthetic feature-vector batch test**. The checked-in confusion-matrix summary reports 48 correct classifications out of 50 (96% accuracy), with precision, recall, and F1 recorded as 0.964.

These figures describe the repository's synthetic feature-level test harness. They are **not** results from an independent test set of 50 real APK binaries, and they should not be presented as a real-world malware-detection rate. The K-Means implementation builds its clusters from a small set of embedded, hand-authored malware-like and benign feature profiles.

Other limitations to keep in mind:

- Permission and code-string indicators are heuristic signals. They do not establish that an application performed the corresponding action at runtime.
- The dynamic fallback is generated from static indicators and must be labelled as simulated. It is not an APK execution sandbox.
- The Frida path is an integration attempt and depends on a separately configured Android/Frida environment.
- A VirusTotal result of zero detections combined with a high internal score is labelled as a *possible zero-day* heuristic. It does not prove that the sample is a zero-day.
- LLM-generated explanations and Smali pseudocode are analyst aids and require human verification.
- The ML output is experimental and should not be used as the sole basis for a security decision.
- Threat-feed availability, API quotas, network connectivity, and third-party service behaviour can affect results.

## Privacy, Data Handling and Safe Use

Read this section before submitting APK files.

- The backend creates a temporary APK file for analysis and attempts to remove it after the scan.
- Results are cached locally under the backend's <code>cache/</code> directory, keyed by SHA-256.
- Recent scan history is written to <code>~/apkguard/scan_history.json</code>.
- When <code>VT_API_KEY</code> is configured, the current VirusTotal integration first checks the file hash. If the hash is not found, the code may upload the APK binary to VirusTotal for analysis.
- The Groq integration sends extracted APK information and indicators for threat summarization. The Smali feature can send selected Smali method content for LLM interpretation.
- Threat-intelligence lookups require outbound network requests to the configured external services.
- Optional SIEM webhook configuration sends an alert payload to the configured destination.

**Do not upload proprietary, confidential, personal, or otherwise restricted APKs unless you have authorization and have reviewed the applicable third-party data-sharing terms.** Use known test samples and an isolated analysis environment.

The current API configuration permits all CORS origins and does not implement user authentication. Run it as a local research application only. Do not expose the backend directly to the public internet without appropriate authentication, access controls, upload limits, isolation, logging, and security review.

## Responsible Use

APKGuard AI is intended for authorized security testing, malware-analysis education, and defensive research. Analyze only files you are legally permitted to inspect. Do not install suspicious APKs on personal or production devices.

## Team

**Team null Pointers**

- **Prathamkumar Kalidas Solanki** — Computer Science & Engineering, Karnavati University
- **Vatsa Jamar** — Vellore Institute of Technology
- **Anusha Lodha** — Parul Institute of Engineering and Technology

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE) for details.

---

<div align="center">
  <sub>Built for defensive security research, transparent evaluation, and responsible analysis.</sub>
</div>
