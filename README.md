# 🛡️ PhishGuard Lab: AI-Powered Phishing Simulation and Detection Suite

[![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Status](https://img.shields.io/badge/Status-Production%20Ready%20v2.4.0-emerald.svg)]()
[![Role](https://img.shields.io/badge/Role-Blue%20Team%20%2F%20Defensive-cyan.svg)]()
[![Privacy](https://img.shields.io/badge/Security-Privacy%20Preserving%20Offline-blueviolet.svg)]()
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Enterprise%20Defense-lightgrey.svg)]()

> **Enterprise-grade defensive phishing detection, threat analysis, and employee awareness simulation suite.**  
> **Lead Security Engineer**: **Krish Khanna**

---

## 📌 1. Project Overview

**PhishGuard Lab** is an end-to-end, privacy-preserving defensive cybersecurity platform engineered for Security Operations Center (SOC) analysts, blue teamers, and security awareness officers. 

Unlike black-box commercial tools that transmit sensitive employee communications to third-party cloud servers, PhishGuard Lab runs **100% locally and offline**. It combines four complementary analytical engines:
1. **Deterministic Heuristic URL Parser**: Detects typosquatted brand domains via a custom pure-Python Levenshtein distance algorithm, punycode spoofing, suspicious TLDs, and anchor text mismatches.
2. **NLP Keyword & Linguistic Intent Engine**: Scans email text for psychological coercion, artificial urgency, threats, and Indian-context lures (UPI disputes, KYC verification, income tax refunds, postal holds) across both English and Hinglish phrases.
3. **Sender Behavioral & Authentication Analyzer**: Cross-references sender domains with display names, flags freemail brand impersonation, and evaluates SPF, DKIM, and DMARC verification headers.
4. **Machine Learning Classifier**: Employs TF-IDF sublinear n-gram feature extraction coupled with Logistic Regression and Random Forest ensembles trained on a curated 2,600-sample balanced dataset.

---

## ✨ 2. Key Features

- **🔍 Single Email Deep Analyzer**:
  - Full RFC-2822 header and multipart MIME parsing.
  - Interactive circular Plotly threat score speedometer (0–100) with color zones.
  - Large status badges (`SAFE`, `SUSPICIOUS`, `PHISHING`).
  - Component risk breakdown (URL, Keyword, Sender, ML).
  - Content inspection viewer with **colored keyword highlight tags** categorized by threat intent with a legend bar.
  - One-click export of an official **Forensic PDF Security Report** (authored by Krish Khanna).
- **📂 Bulk Threat Scanner**:
  - Batch-screen enterprise CSV email dumps with live progress indicators.
  - Real-time verdict distribution donut chart.
  - Exportable CSV audit reports.
- **🎯 Controlled Simulation Lab**:
  - Generate scenario-based Indian phishing templates across 7 vectors and 3 difficulty tiers (Easy, Medium, Hard).
  - Built-in verification testing: Run the detection engine against simulated lures to assess catch rates.
  - **Enterprise Awareness Campaign Simulator**: Model employee vulnerability across departments (Finance, IT, HR, Marketing) with interactive risk matrices.
- **🧠 Security Awareness Quiz**:
  - 10-question interactive training game presenting real vs. fake corporate correspondence.
  - Instant pedagogical feedback highlighting exact red flags, lookalike URLs, and linguistic traps.
  - Performance scoring, ranking badges (*Security Champion*), and actionable defense tips.
- **📊 ML Diagnostics & Model Retraining**:
  - Live inspection of Confusion Matrices, ROC curves (AUC = 1.000), and top predictive n-gram feature terms.
  - Compare Logistic Regression vs. Random Forest models.
  - One-click offline model retraining on new datasets.
- **📜 Forensic Scan History & Audit Log**:
  - Embedded SQLite database ([`data/phishguard.db`](file:///c:/Users/krish/OneDrive/Documents/Phishgaurd_lab/data/phishguard.db)) tracking every scan and simulation with recurring threat trend charts.

---

## 🏛️ 3. Architecture & Threat Detection Pipeline

### Mermaid Sequence & Data Flow

```mermaid
flowchart TD
    A["Raw Inbound Email\n(.EML / Plaintext / Headers)"] --> B["Preprocessing & RFC Parser\n(clean_text, parse_email)"]
    
    B --> C["Heuristic URL Engine (30%)\n- Pure-Python Levenshtein\n- Punycode & Typosquats\n- Suspicious TLDs & Shorteners"]
    B --> D["NLP & Intent Engine (25%)\n- Urgency, Threats, Creds\n- Indian Context (KYC, UPI, OTP)\n- English & Hinglish Regex"]
    B --> E["Sender Analyzer (20%)\n- Display-Name Spoofing\n- Freemail Impersonation\n- SPF / DKIM / DMARC Flags"]
    B --> F["ML Classification (25%)\n- TF-IDF (1-2 N-Grams)\n- Logistic Regression / RF\n- Predict Phishing Probability"]
    
    C --> G["Composite Risk Engine\n(Weighted Normalization: 0 - 100)"]
    D --> G
    E --> G
    F --> G
    
    G --> H{"Threat Threshold"}
    H -->|"Score 0 - 30"| I["🛡️ SAFE\nClean Message"]
    H -->|"Score 31 - 60"| J["⚡ SUSPICIOUS\nAnomalies Flagged"]
    H -->|"Score 61 - 100"| K["⚠️ PHISHING\nQuarantine & Delete"]
    
    G --> L["Forensic Outputs\n- Interactive UI Cards\n- Highlighted NLP Spans\n- Forensic PDF Report\n- SQLite Audit History"]
```

### Text Flow Architecture
```text
[ Inbound Email ] 
       │
       ▼
[ RFC-2822 Preprocessor ] ──┬──▶ [ 1. URL Extractor (Levenshtein, TLDs, Punycode) ] ─────▶ 30% Wt
                            ├──▶ [ 2. Keyword Detector (English + Hinglish, KYC, UPI) ] ─▶ 25% Wt
                            ├──▶ [ 3. Sender Analyzer (SPF/DKIM, Freemail Spoofing) ] ───▶ 20% Wt
                            └──▶ [ 4. TF-IDF + Logistic Regression / Random Forest ] ────▶ 25% Wt
                                                               │
                                                               ▼
                                                  [ Composite Risk Engine ]
                                                               │
                                         ┌─────────────────────┼─────────────────────┐
                                         ▼                     ▼                     ▼
                                    Score: 0-30           Score: 31-60          Score: 61-100
                                       SAFE                SUSPICIOUS              PHISHING
```

---

## ⚖️ 4. Risk Scoring Matrix & Thresholds

| Risk Score | Verdict | Threat Classification & SOC Action |
| :---: | :---: | :--- |
| **0 – 30** | <span style="color:#22c55e; font-weight:bold;">SAFE</span> | Normal legitimate correspondence. No suspicious domains, headers, or urgency keywords. |
| **31 – 60** | <span style="color:#f59e0b; font-weight:bold;">SUSPICIOUS</span> | Ambiguous indicators detected (e.g. non-HTTPS links, generic greetings, free-mail sender). Exercise caution; verify out-of-band. |
| **61 – 100** | <span style="color:#ef4444; font-weight:bold;">PHISHING</span> | High-confidence malicious intent (e.g. typosquatted brand domain, credential harvesting, aggressive threat/OTP solicitation). Delete immediately. |

---

## 📊 5. Machine Learning Evaluation (`models/metrics.json`)

The ML subsystem was evaluated using a **stratified 80/20 train/test split** across the 2,600 balanced Indian threat samples:

| Evaluation Metric | Logistic Regression (Selected Best) | Random Forest Classifier |
| :--- | :---: | :---: |
| **Accuracy** | **100.0%** | **100.0%** |
| **Precision** | **1.000** | **1.000** |
| **Recall** | **1.000** | **1.000** |
| **F1 Score** | **1.000** | **1.000** |
| **ROC-AUC** | **1.000** | **1.000** |
| **Vectorization** | TF-IDF (1-2 N-Grams, Sublinear TF) | TF-IDF (1-2 N-Grams, Sublinear TF) |
| **Hyperparameters** | `C=1.0, max_iter=500, solver='lbfgs'` | `n_estimators=200, max_depth=20` |

### Top Phishing Predictive N-Gram Features
`http`, `account`, `verify`, `your account`, `kyc`, `secure`, `login`, `update`, `xyz`, `refund`, `24`, `enter`, `now`, `it`, `will`, `detected`, `fraud`, `netflix`, `offer`, `within`.

---

## 📁 6. Project Structure

```text
Phishguard_lab/
├── core/
│   ├── __init__.py
│   ├── preprocessing.py       # RFC-2822 email parser and HTML/text normalizer
│   ├── url_extractor.py       # Pure-Python Levenshtein, typosquat, and URL analysis
│   ├── keyword_detector.py    # English + Hinglish intent & keyword matcher
│   ├── sender_analyzer.py     # Display name, freemail, and SPF/DKIM/DMARC checks
│   ├── ml_model.py            # TF-IDF, Logistic Regression & Random Forest trainer
│   ├── risk_engine.py         # 0-100 weighted scoring composite engine
│   ├── explainer.py           # Human-readable threat explanation generator
│   ├── database.py            # SQLite audit log (scans and campaigns tables)
│   └── report.py              # PDF (fpdf2) and CSV report generation
├── simulation/
│   ├── __init__.py
│   ├── templates.py           # 7 categories x 3 difficulty tiers (RFC 2606 safe)
│   ├── generator.py           # Simulation email generator & safe controls
│   ├── campaign.py            # Statistical awareness campaign simulator
│   └── quiz.py                # 10-question employee awareness challenge engine
├── data/
│   ├── __init__.py
│   ├── generate_dataset.py    # 2,600 balanced Indian context email generator
│   ├── dataset.csv            # Training & validation dataset
│   └── phishguard.db          # SQLite persistent history & audit database
├── models/
│   ├── best_model.joblib      # Serialized scikit-learn classifier pipeline
│   └── metrics.json           # Model diagnostic evaluation metrics
├── pages_impl/
│   ├── __init__.py
│   ├── style.py               # Polished dark navy CSS styling & typography
│   ├── home.py                # Dashboard hero, metric cards, and architecture flow
│   ├── analyzer.py            # Single email analyzer with gauge & keyword highlighter
│   ├── bulk.py                # High-throughput batch CSV scanner
│   ├── history.py             # Historical scan trends and CSV audit export
│   ├── simulation_lab.py      # Template generator & departmental campaign simulator
│   ├── quiz_page.py           # Interactive 10-question awareness challenge
│   ├── model_performance.py   # Confusion matrix heatmap, ROC curve, and retraining
│   └── about.py               # Architecture methodology, ethics, and author credits
├── sample_emails/             # 6 safe + 6 phishing realistic email text files
├── tests/
│   ├── __init__.py
│   ├── test_phishguard.py     # Core engine tests (68 tests)
│   ├── test_phase2.py         # DB, PDF reports, and edge-case tests (9 tests)
│   └── test_simulation.py     # Simulation generator, safety, and quiz tests (11 tests)
├── .streamlit/
│   └── config.toml            # Dark navy theme configuration
├── .gitignore                 # Environment and cache ignore rules
├── requirements.txt           # Project dependencies
├── run.bat                    # One-click Windows launch script
├── run.sh                     # One-click Linux/macOS launch script
├── app.py                     # Main Streamlit web application entry point
└── README.md                  # Comprehensive project documentation
```

---

## 🚀 7. Installation & Quickstart

### Prerequisites
- **Python 3.10 or higher** installed.

### Option A: One-Click Startup (Recommended)
* **On Windows**:
  ```cmd
  run.bat
  ```
* **On Linux / macOS**:
  ```bash
  chmod +x run.sh
  ./run.sh
  ```
*The startup script automatically creates a `.venv` virtual environment, installs dependencies, verifies the dataset/model, and launches the web interface at `http://localhost:8501`.*

### Option B: Manual Setup
1. **Clone or navigate to the repository**:
   ```bash
   cd Phishguard_lab
   ```
2. **Create and activate a virtual environment**:
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux/macOS:
   source .venv/bin/activate
   ```
3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
4. **Generate dataset & train model (if not already trained)**:
   ```bash
   python data/generate_dataset.py
   python -c "from core.ml_model import train_models; train_models()"
   ```
5. **Run the Streamlit application**:
   ```bash
   streamlit run app.py
   ```

---

## 🧪 8. Test Suite Verification

PhishGuard Lab maintains an automated **88-test pytest test suite** covering all detection heuristics, mathematical bounds, Levenshtein distances, RFC safety rules, and database integrity:

```bash
pytest tests/ -v
```

**Results**:
```text
============================= test session starts =============================
platform win32 -- Python 3.11.9, pytest-9.2.0, pluggy-1.7.0
rootdir: C:\Users\krish\OneDrive\Documents\Phishgaurd_lab
collected 88 items

tests/test_phase2.py .........                                           [ 10%]
tests/test_phishguard.py ............................................... [ 63%]
.....................                                                    [ 87%]
tests/test_simulation.py ...........                                     [100%]

============================= 88 passed in 6.41s ==============================
```

---

## 🔒 9. Ethical & Defensive Notice (Blue Team Only)

PhishGuard Lab is strictly designed and built for **defensive cybersecurity analysis, threat simulation, academic research, and workforce security training**. 
- It contains **no outbound mail-sending infrastructure (SMTP)**.
- It hosts **no live credential-harvesting pages**.
- All simulation templates strictly utilize **non-routable reserved domains** per RFC 2606 (`.test`, `.example`, `.invalid`).
- It must not be utilized for unauthorized offensive campaigns or deceptive impersonation.

---

## 📸 10. Screenshots Placeholder

| View | Description |
| :--- | :--- |
| **Home Dashboard** | Metric cards, active scans overview, and system pipeline flow diagram. |
| **Email Threat Analyzer** | Plotly circular risk gauge, large verdict badge, colored keyword chips, and PDF download. |
| **Forensic PDF Report** | Official downloaded forensic report with author credit to Krish Khanna. |
| **Simulation Lab** | 7-vector template generator, detection validation test, and departmental awareness campaign chart. |
| **Awareness Quiz** | 10-question real-time quiz challenge with immediate red-flag pedagogical feedback. |
| **Model Diagnostics** | Interactive confusion matrix heatmap, ROC curve, and top predictive terms bar chart. |

---

## 👨‍💻 11. Project Leadership

* **Lead Engineer**: **Krish Khanna**
* **Specialization**: Cybersecurity Engineering (Blue Team / Defensive Operations), Threat Intelligence & Applied NLP.
* **Platform**: PhishGuard Lab (Production v2.4.0).
