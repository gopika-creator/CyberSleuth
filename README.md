# CyberSleuth
### AI-Powered Digital Forensics and Cyber Incident Investigation System

CyberSleuth is a web-based digital forensics platform designed to analyze security logs, detect suspicious activities, manage investigations, and maintain digital evidence integrity.

## Features

- **AI-Based Anomaly Detection:** Identifies unusual security events using machine learning.
- **Security Log Analysis:** Uploads and analyzes CSV security logs.
- **Investigation Management:** Tracks incidents, severity, status, and investigation notes.
- **Digital Evidence Management:** Registers and manages digital evidence.
- **File Integrity Verification:** Uses SHA-256 hashing to verify evidence integrity.
- **Chain of Custody:** Maintains evidence handling and verification history.
- **Forensic Timeline:** Organizes security events chronologically.
- **Security Analytics:** Provides dashboards and investigation statistics.
- **Report Generation:** Generates forensic reports.

## Technologies Used

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| Database | SQLite |
| Data Analysis | Pandas |
| Machine Learning | Scikit-learn |
| Evidence Integrity | SHA-256 |
| Version Control | Git and GitHub |

## Project Structure

```text
CyberSleuth/
│
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── script.js
│
├── python-engine/
│   ├── app.py
│   ├── database.py
│   ├── anomaly_detector.py
│   ├── evidence_manager.py
│   ├── evidence_integrity.py
│   ├── evidence_analyzer.py
│   ├── custody_manager.py
│   ├── event_correlator.py
│   ├── feature_extractor.py
│   ├── forensic_timeline.py
│   ├── log_processor.py
│   ├── report_generator.py
│   ├── uploaded_log_analyzer.py
│   └── requirements.txt
│
├── sample-data/
│   └── security_logs.csv
│
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/gopika-creator/CyberSleuth.git
cd CyberSleuth
```

### 2. Create a virtual environment

```bash
cd python-engine
py -m venv .venv
```

### 3. Activate the environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Start the backend

```bash
python app.py
```

Backend URL: http://127.0.0.1:5000

### 6. Start the frontend

Open another terminal in the project root:

```bash
py -m http.server 5500
```

Frontend URL: http://127.0.0.1:5500/frontend/index.html

## Security and Evidence Integrity

CyberSleuth uses SHA-256 hashing to support digital evidence integrity verification and maintains custody records to track evidence-related activities.

## Project Purpose

This project demonstrates the application of cybersecurity, machine learning, digital forensics, and web development concepts in a unified investigation platform.

## Author

Developed as a Cybersecurity and Computer Science Engineering project.
