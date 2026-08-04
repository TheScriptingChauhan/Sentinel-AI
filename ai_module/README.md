# AI & Machine Learning Module — Cybercrime Investigation Platform

Member 2 scope: phishing detection, URL classification, threat prediction, and
NLP-based investigation report summarization.

## Files

| File | Purpose |
|---|---|
| `phishing_detector.py` | Wraps a Hugging Face BERT model for phishing/URL/email classification |
| `threat_predictor.py` | IsolationForest-based anomaly detection + fused risk scoring from `ip_logs` + `suspicious_urls` |
| `report_summarizer.py` | Wraps a local Ollama model (`qwen2.5:3b`) for summarizing investigation reports |
| `run_predictions_from_db.py` | Pulls unscored URLs/emails/chats from MySQL, runs `PhishingDetector`, saves results |
| `generate_case_reports.py` | Assembles per-case data from MySQL into a report, runs `ReportSummarizer`, saves results |

## Setup

**One-command setup:**
```bash
python setup.py
```
This creates an isolated virtual environment, installs every dependency into it
(no version conflicts, no `--break-system-packages` needed), copies `.env.example`
to `.env` for you, and checks whether Ollama is installed.

Then activate the environment it created:
```bash
# Windows
venv\Scripts\activate

# Mac/Linux
source venv/bin/activate
```

**Manual steps after that:**

1. Open `.env` and fill in your real MySQL password.
   **Never commit `.env`** — it's already in `.gitignore`.

2. Install and pull the Ollama model (only needed for report summarization):
   ```bash
   ollama pull qwen2.5:3b
   ```
   Ollama must be running (`ollama serve`, or just `ollama run qwen2.5:3b` once)
   before running `generate_case_reports.py`.

3. Run the pipelines:
   ```bash
   python run_predictions_from_db.py     # scores URLs/emails/chats
   python generate_case_reports.py       # generates case summaries
   python threat_predictor.py            # runs the built-in demo/self-test
   ```

## Security note

Database credentials are loaded exclusively from a local `.env` file via
`python-dotenv`. There are no hardcoded fallback credentials anywhere in
this codebase — if `.env` is missing, the scripts fail with a clear error
instead of silently using a real password. This is intentional: it makes
it safe to push this repo publicly.
