# AI-Powered Cybercrime Investigation Platform (Combined Application)

This directory brings together the **`main`** branch (Flask Web App, MySQL database schema, Threat Intelligence APIs, Sample Datasets) and the **`AI`** branch (Hugging Face BERT Phishing Detector, IsolationForest Threat Predictor, Ollama LLM Report Summarizer) into a unified end-to-end platform.

---

## 📁 Application Structure

```
CyberCrime-App/
├── backend/
│   ├── app.py                      # Unified Flask App serving Dashboard UI & AI APIs
│   ├── templates/
│   │   └── index.html              # Multi-tab Web Interface
│   └── threat_intelligence/        # Threat Intel Lookup modules
│       ├── virustotal.py
│       ├── abuseipdb.py
│       └── shodan.py
├── ai_module/                      # AI & Machine Learning Subsystem
│   ├── phishing_detector.py        # Hugging Face BERT Classifier
│   ├── threat_predictor.py         # IsolationForest Anomaly & Threat Risk Fusion
│   ├── report_summarizer.py        # Ollama LLM Case Summarizer
│   ├── run_predictions_from_db.py  # Batch prediction DB processor
│   ├── generate_case_reports.py    # Batch report summary generator
│   └── setup.py                    # Independent AI virtualenv setup script
├── datasets/                       # Sample CSV datasets
│   ├── chat_records.csv
│   ├── ip_logs.csv
│   ├── phishing_emails.csv
│   └── suspicious_urls.csv
├── cybercime_db.sql                # Complete MySQL Schema
├── insert_data.py                  # MySQL sample data seeder
├── requirements.txt                # Unified Python Dependencies
├── .env.example                    # Template environment variables
└── README.md
```

---

## 🚀 How to Run the Application

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Environment
Copy `.env.example` to `.env` and set your MySQL password:
```bash
cp .env.example .env
```

### 3. Initialize MySQL Database
Run `cybercime_db.sql` in MySQL, then seed sample data:
```bash
python insert_data.py
```

### 4. Run the Web Application
```bash
python backend/app.py
```
Open your browser at `http://localhost:5000` to access the platform.

---

## ✨ Features Available in the Dashboard

1. **🌐 IP Intelligence**: Look up IP address reputation across VirusTotal, AbuseIPDB, and Shodan.
2. **🎣 Phishing & Malicious Text Classification**: Real-time classification using fine-tuned BERT.
3. **📊 Threat Prediction & Anomaly Scoring**: Case anomaly detection using `IsolationForest` fused with URL risk weights.
4. **📝 Report Summarization**: Automated report generation using local Ollama (`qwen2.5:3b`).