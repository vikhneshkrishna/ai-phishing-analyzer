# 🛡️ PhishGuard AI

### Privacy-Focused AI-Assisted Phishing Investigation Platform

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)
![Ollama](https://img.shields.io/badge/Ollama-000000?style=for-the-badge)
![Version](https://img.shields.io/badge/Version-1.0-blue?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-In%20Development-orange?style=for-the-badge)

## 📌 Project Overview

PhishGuard AI is a privacy-focused cybersecurity application designed to assist users and security analysts in identifying potentially malicious emails.

The application combines rule-based threat detection, email header analysis, suspicious URL identification, risk scoring and locally hosted artificial intelligence to generate structured phishing investigation reports.

Unlike cloud-dependent AI solutions, PhishGuard AI is designed to perform AI inference locally using Ollama, reducing reliance on external AI services and eliminating per-token API charges for local inference.

The long-term vision is to develop a browser-based cybersecurity assistant that provides real-time phishing and scam detection directly within email platforms such as Gmail.

---

## 🎯 Project Objectives

- Identify potential phishing indicators in emails.
- Detect suspicious senders and brand impersonation.
- Analyze email authentication headers.
- Identify potentially malicious URLs without visiting them.
- Generate explainable risk assessments.
- Integrate local artificial intelligence into cybersecurity investigations.
- Automate investigation report generation.
- Explore privacy-focused AI and security automation.

---

## 🚀 Features

### Email Analysis

- Manual email input
- EML file upload
- Email header parsing
- Phishing keyword detection
- Social engineering indicator identification

### Sender Analysis

- Suspicious sender detection
- Brand impersonation detection
- Lookalike domain identification
- Reply-To domain mismatch detection
- Return-Path domain mismatch detection

### URL Analysis

- Automatic URL extraction
- Unencrypted HTTP detection
- IP-based URL detection
- Suspicious login-related paths
- Potential brand impersonation
- Embedded user information detection
- URL defanging for safer investigation

### Email Authentication

- SPF result extraction
- DKIM result extraction
- DMARC result extraction

Authentication results are extracted from email headers and are not independently verified.

### Risk Assessment

- Weighted rule-based detection engine
- Risk scores ranging from 0 to 100
- Individual detection category scores
- Explainable security findings
- Recommended investigation actions

### Artificial Intelligence

- Local LLM integration using Ollama
- Qwen2.5 language model support
- AI-generated investigation summaries
- Supporting evidence explanations
- Potential social engineering technique identification
- Recommended investigation steps
- Human review requirements
- Original rule-based risk score preservation

### Investigation Dashboard

- Interactive Streamlit interface
- Risk score visualization
- Detection category breakdown
- Suspicious indicator display
- Email authentication results
- AI-assisted investigation tab
- Downloadable JSON and text reports

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Email Input] --> B[Email Parser]

    B --> C[Keyword Analyzer]
    B --> D[Sender Analyzer]
    B --> E[URL Analyzer]
    B --> F[Authentication Header Parser]

    C --> G[Risk Scoring Engine]
    D --> G
    E --> G

    G --> H[Investigation Report]
    F --> H

    H --> I[Streamlit Dashboard]
    H --> J[Evidence Preparation]

    J --> K[Local Ollama API]
    K --> L[Qwen2.5 LLM]
    L --> M[AI Investigation Analysis]

    M --> I

    I --> N[JSON Report]
    I --> O[Text Report]
    I --> P[Human Review]
```

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and detection engine |
| Streamlit | Interactive graphical interface |
| Ollama | Local AI inference |
| Qwen2.5 | Large language model |
| Requests | HTTP API communication |
| Regular Expressions | Pattern matching and URL extraction |
| JSON | Structured investigation data |
| Python Email Library | Email parsing |
| Git | Version control |
| GitHub | Source code management |

---

## 📂 Project Structure

```text
ai-phishing-analyzer/
│
├── app.py
├── main.py
├── config.py
├── analysis_engine.py
├── email_parser.py
├── keyword_analyzer.py
├── sender_analyzer.py
├── url_analyzer.py
├── risk_engine.py
├── ai_analyzer.py
├── report_generator.py
│
├── test_basic.py
├── test_reports.py
├── test_ai.py
│
├── sample_email.eml
├── normal_email.eml
│
├── requirements.txt
├── .gitignore
└── README.md
```

Generated investigation reports and virtual environments
are excluded from version control.

---

## ⚙️ Installation

### 1. Clone the Repository

```bash
git clone https://github.com/vikhneshkrishna/ai-phishing-analyzer.git
cd ai-phishing-analyzer
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

### 3. Activate the Virtual Environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
source .venv/bin/activate
```

### 4. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

---

## 🤖 Local AI Setup

### 1. Install Ollama

Download Ollama from:

https://ollama.com/download

### 2. Download the AI Model

```bash
ollama pull qwen2.5:3b
```

For computers with limited resources, use:

```bash
ollama pull qwen2.5:1.5b
```

### 3. Verify Installation

```bash
ollama list
```

### 4. Disable Cloud AI Features

For local-only operation on Windows:

```powershell
[Environment]::SetEnvironmentVariable("OLLAMA_NO_CLOUD", "1", "User")
```

Completely restart Ollama after applying this setting.

### 5. Verify Local AI Functionality

```bash
ollama run qwen2.5:3b
```

The application communicates with the local Ollama API:

```text
http://127.0.0.1:11434/api/chat
```

No paid AI API key is required when using downloaded local models.

---

## ▶️ Running the Application

```bash
python -m streamlit run app.py --server.address 127.0.0.1
```

Open the following address in your browser:

```text
http://localhost:8501
```

The command-line version can also be launched using:

```bash
python main.py
```

---

## 🔍 How It Works

1. The user manually enters an email or uploads an EML file.
2. The application extracts email content and available headers.
3. Independent detection modules analyze keywords, senders and URLs.
4. The risk engine calculates a weighted risk score.
5. Detected indicators are displayed in the dashboard.
6. Selected investigation evidence is provided to the local LLM.
7. The AI generates an advisory investigation summary.
8. The user reviews and exports the investigation results.

---

## 📊 Risk Classification

| Risk Score | Classification | Recommended Response |
|---|---|---|
| 0–29 | 🟢 Low | Review email context |
| 30–59 | 🟡 Medium | Perform additional analysis |
| 60–79 | 🟠 High | Investigate suspicious indicators |
| 80–100 | 🔴 Critical | Escalate for immediate security review |

Risk scores are heuristic assessments and do not represent
statistical probabilities of phishing.

A low risk score does not guarantee that an email is safe.

---

## 🧪 Testing

Run the functional tests:

```bash
python test_basic.py
```

Run the report generation tests:

```bash
python test_reports.py
```

Run the AI integration tests:

```bash
python test_ai.py
```

Live AI tests require Ollama and a compatible local model.

### Synthetic Test Scenarios

| Test Scenario | Expected Score | Expected Classification |
|---|---:|---|
| Credential phishing email | 100/100 | Critical |
| Normal lunch invitation | 0/100 | Low |
| Suspicious IP-based HTTP login URL | 40/100 | Medium |
| Brand impersonation URL with login path | 40/100 | Medium |
| Prize-related phishing email | 55/100 | Medium |

The last three scenarios assume no additional matching
sender or keyword indicators beyond the corresponding test inputs.

### Sample Phishing Investigation

The included synthetic phishing email produces the following
expected risk breakdown:

| Detection Category | Risk Points |
|---|---:|
| Keyword Analysis | 90 |
| Sender Analysis | 70 |
| URL Analysis | 50 |
| Raw Risk Score | 210 |
| Final Risk Score | 100 |
| Classification | CRITICAL |

The final risk score is capped at 100.

These examples demonstrate rule behaviour rather than
measured real-world detection accuracy.

---

## 🔐 Security and Privacy

PhishGuard AI incorporates the following security principles:

- Local AI inference
- Data minimization
- Modular application architecture
- Human-in-the-loop investigation
- Separation of rule-based detection and AI analysis
- URL defanging
- Sensitive file exclusions through Git
- Localhost-restricted application access
- Basic input validation
- AI request timeout handling
- Defensive system prompting

The AI does not automatically execute commands, visit
suspicious URLs or modify the original risk classification.

---

## ⚠️ Limitations

PhishGuard AI is currently an educational prototype.

- False positives and false negatives are possible.
- Detection rules are limited to predefined indicators.
- Email authentication results are not independently verified.
- Email attachments are not analyzed.
- Domain reputation is not independently verified.
- AI-generated explanations may contain inaccuracies.
- Prompt injection resistance requires further testing.
- Investigation reports may contain sensitive information.
- Detection accuracy has not yet been evaluated against
  a large, representative phishing dataset.

This application is not intended to replace professional
email security systems or human security analysts.

---

## 🗺️ Development Roadmap

### Phase 1 — Core Detection Engine

- [x] Python-based phishing analyzer
- [x] Keyword detection
- [x] Sender analysis
- [x] URL analysis
- [x] Email header parsing
- [x] Risk scoring engine
- [x] Modular architecture
- [x] Automated investigation reports

### Phase 2 — Dashboard and Artificial Intelligence

- [x] Streamlit graphical interface
- [x] Local Ollama integration
- [x] LLM-assisted investigation
- [x] AI-generated security explanations
- [x] Downloadable reports
- [ ] Comprehensive AI security testing
- [ ] Prompt injection defense evaluation
- [ ] Structured AI output validation

### Phase 3 — Machine Learning

- [ ] Phishing dataset collection
- [ ] Data preprocessing
- [ ] Natural Language Processing
- [ ] TF-IDF feature extraction
- [ ] Supervised machine learning
- [ ] Phishing classifier training
- [ ] Precision, recall and F1-score evaluation
- [ ] Confusion matrix analysis
- [ ] Hybrid ML and rule-based detection

### Phase 4 — Browser Integration

- [ ] FastAPI backend
- [ ] Chrome browser extension
- [ ] Microsoft Edge extension
- [ ] One-click Gmail analysis
- [ ] In-browser risk warnings
- [ ] Suspicious content highlighting

### Phase 5 — Automated Threat Monitoring

- [ ] Gmail API integration
- [ ] OAuth 2.0 authentication
- [ ] Background email monitoring
- [ ] Real-time phishing notifications
- [ ] Investigation history
- [ ] Personal security dashboard

### Phase 6 — Advanced Cybersecurity Features

- [ ] QR code phishing detection
- [ ] Image-based phishing analysis
- [ ] Threat intelligence integration
- [ ] MITRE ATT&CK mapping
- [ ] Retrieval-Augmented Generation (RAG)
- [ ] Job scam detection
- [ ] Rental scam detection
- [ ] Business email compromise detection
- [ ] Outlook integration

---

## 🎓 Skills Demonstrated

### Cybersecurity

- Phishing investigation
- Threat detection
- Email security
- Social engineering analysis
- Security automation
- Risk assessment
- Incident investigation
- Security reporting
- Privacy-focused application design

### Artificial Intelligence

- Large language model integration
- Local AI inference
- Prompt engineering
- Evidence preparation
- AI-assisted security investigations
- Human-in-the-loop AI design

### Software Development

- Python programming
- Modular programming
- REST API consumption
- JSON processing
- Regular expressions
- Graphical interface development
- Functional testing
- Git and version control

---

## 👨‍💻 Author

**Vikhnesh Krishna**

Cybersecurity Postgraduate Student  
George Brown College  
Toronto, Ontario, Canada

Interests:

- Cybersecurity Operations
- Threat Detection and Incident Response
- Artificial Intelligence
- AI Security
- Security Automation
- Enterprise Security

GitHub: https://github.com/vikhneshkrishna

---

## 📢 Disclaimer

This project is developed for educational, research and
cybersecurity portfolio purposes.

Use only synthetic emails or email evidence that you are
authorized to analyze.

AI-generated findings require human verification.

---

## 📌 Project Status

**Version 1.0 — Active Development**

The long-term goal is to evolve PhishGuard AI into a
privacy-focused personal cybersecurity assistant capable
of detecting and explaining suspicious digital communications
directly within the user's browser.