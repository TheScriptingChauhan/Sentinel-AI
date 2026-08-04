import sys
import os
import hashlib
from pathlib import Path
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

load_dotenv()

# Add project root and ai_module to Python path
project_root = Path(__file__).resolve().parent.parent
sys.path.append(str(project_root))
sys.path.append(str(project_root / "ai_module"))

from threat_intelligence.virustotal import check_ip as vt_check
from threat_intelligence.abuseipdb import check_ip as abuse_check
from threat_intelligence.shodan import check_ip as shodan_check

app = Flask(__name__)

# File Upload Configuration
UPLOAD_FOLDER = os.path.join(project_root, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# In-memory storage fallback for local demo when MySQL is not connected
_demo_cases = [
    {
        "case_id": 1,
        "case_name": "Fake SBI Phishing",
        "crime_type": "Phishing & Banking Fraud",
        "status": "Open",
        "created_date": "2026-07-31"
    },
    {
        "case_id": 2,
        "case_name": "Ransomware Exfiltration Incident",
        "crime_type": "Malware & Ransomware",
        "status": "Under Investigation",
        "created_date": "2026-08-01"
    }
]

_demo_ip_logs = [
    {"log_id": 1, "case_id": 1, "ip_address": "192.168.1.15", "country": "India", "activity": "Failed Login", "log_time": "2026-07-25 10:30:00"},
    {"log_id": 2, "case_id": 1, "ip_address": "103.45.67.89", "country": "USA", "activity": "Phishing Attempt", "log_time": "2026-07-26 09:15:00"},
    {"log_id": 3, "case_id": 1, "ip_address": "185.45.22.100", "country": "Russia", "activity": "Failed Login", "log_time": "2026-07-27 23:40:00"}
]

_demo_urls = [
    {"url_id": 1, "case_id": 1, "url": "http://fake-sbi-login.com", "domain": "sbi-login.com", "risk_level": "High", "status": "Active"},
    {"url_id": 2, "case_id": 1, "url": "http://free-lottery.xyz", "domain": "lottery.xyz", "risk_level": "High", "status": "Blocked"}
]

_demo_emails = [
    {"email_id": 1, "case_id": 1, "sender_email": "fake@sbi-bank.com", "receiver_email": "hardik@gmail.com", "subject": "Account Blocked", "message": "Click here to verify your account", "received_date": "2026-07-25 00:00:00"}
]

_demo_chats = [
    {"chat_id": 1, "case_id": 1, "sender": "Scammer", "receiver": "Hardik", "message": "Send your OTP immediately", "chat_time": "2026-07-25 09:30:00"}
]

_demo_evidence_files = [
    {"evidence_id": 1, "case_id": 1, "evidence_type": "Log File", "file_name": "network_dump.pcap", "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "upload_date": "2026-07-31 14:20:00"}
]

_demo_summaries = {}

# Singletons for lazy loading AI models
_phishing_detector = None
_report_summarizer = None


def get_phishing_detector():
    global _phishing_detector
    if _phishing_detector is None:
        from phishing_detector import PhishingDetector
        _phishing_detector = PhishingDetector()
    return _phishing_detector


def get_report_summarizer():
    global _report_summarizer
    if _report_summarizer is None:
        from report_summarizer import ReportSummarizer
        _report_summarizer = ReportSummarizer()
    return _report_summarizer


def get_db_connection():
    """Returns a MySQL connection if configured and available, else None."""
    db_password = os.getenv("DB_PASSWORD")
    if not db_password:
        return None
    try:
        import mysql.connector
        conn = mysql.connector.connect(
            host=os.getenv("DB_HOST", "localhost"),
            user=os.getenv("DB_USER", "root"),
            password=db_password,
            database=os.getenv("DB_NAME", "cybercrime_db"),
            connect_timeout=3
        )
        return conn
    except Exception:
        return None


# -------------------------------------------------------------------
# WEB UI & SYSTEM STATUS
# -------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/db/status")
def db_status():
    conn = get_db_connection()
    if not conn:
        return jsonify({
            "connected": False,
            "message": "Running in standalone demo mode. Set DB_PASSWORD in .env for MySQL live connection.",
            "tables": {"cases": len(_demo_cases), "ip_logs": len(_demo_ip_logs), "suspicious_urls": len(_demo_urls)}
        })

    try:
        cursor = conn.cursor(dictionary=True)
        tables = ["cases", "ip_logs", "suspicious_urls", "phishing_emails", "chat_records", "evidence", "case_summaries"]
        counts = {}
        for t in tables:
            try:
                cursor.execute(f"SELECT COUNT(*) AS total FROM {t}")
                counts[t] = cursor.fetchone()["total"]
            except Exception:
                counts[t] = 0
        cursor.close()
        conn.close()

        return jsonify({"connected": True, "database": os.getenv("DB_NAME", "cybercrime_db"), "tables": counts})
    except Exception as e:
        return jsonify({"connected": False, "error": str(e)})


# -------------------------------------------------------------------
# CASE MANAGEMENT CRUD API ENDPOINTS
# -------------------------------------------------------------------
@app.route("/api/cases", methods=["GET"])
def get_all_cases():
    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM cases ORDER BY case_id DESC")
            cases = cursor.fetchall()
            cursor.close()
            conn.close()
            return jsonify({"success": True, "cases": cases, "source": "mysql"})
        except Exception:
            pass

    return jsonify({"success": True, "cases": _demo_cases, "source": "demo"})


@app.route("/api/cases", methods=["POST"])
def create_case():
    data = request.get_json(force=True) or {}
    case_name = data.get("case_name", "").strip()
    crime_type = data.get("crime_type", "General Fraud").strip()
    status = data.get("status", "Open").strip()
    created_date = data.get("created_date", datetime.now().strftime("%Y-%m-%d"))

    if not case_name:
        return jsonify({"error": "Case Name is required"}), 400

    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            sql = "INSERT INTO cases (case_name, crime_type, status, created_date) VALUES (%s, %s, %s, %s)"
            cursor.execute(sql, (case_name, crime_type, status, created_date))
            conn.commit()
            new_id = cursor.lastrowid
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": "Case created successfully in MySQL", "case_id": new_id})
        except Exception as e:
            return jsonify({"error": f"Failed to insert case: {e}"}), 500

    new_id = max([c["case_id"] for c in _demo_cases], default=0) + 1
    new_case = {"case_id": new_id, "case_name": case_name, "crime_type": crime_type, "status": status, "created_date": created_date}
    _demo_cases.insert(0, new_case)
    return jsonify({"success": True, "message": "Case created successfully", "case": new_case})


@app.route("/api/cases/<int:case_id>", methods=["GET"])
def get_case_details(case_id):
    """Fetch full case dossier including IP logs, URLs, emails, chats, uploaded files, and summary."""
    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM cases WHERE case_id = %s", (case_id,))
            case_info = cursor.fetchone()

            if not case_info:
                cursor.close()
                conn.close()
                return jsonify({"error": "Case not found"}), 404

            cursor.execute("SELECT * FROM ip_logs WHERE case_id = %s", (case_id,))
            ip_logs = cursor.fetchall()

            cursor.execute("SELECT * FROM suspicious_urls WHERE case_id = %s", (case_id,))
            urls = cursor.fetchall()

            cursor.execute("SELECT * FROM phishing_emails WHERE case_id = %s", (case_id,))
            emails = cursor.fetchall()

            cursor.execute("SELECT * FROM chat_records WHERE case_id = %s", (case_id,))
            chats = cursor.fetchall()

            cursor.execute("SELECT * FROM evidence WHERE case_id = %s", (case_id,))
            evidence_files = cursor.fetchall()

            cursor.execute("SELECT * FROM case_summaries WHERE case_id = %s ORDER BY summary_id DESC LIMIT 1", (case_id,))
            summary = cursor.fetchone()

            cursor.close()
            conn.close()

            return jsonify({
                "success": True,
                "case": case_info,
                "ip_logs": ip_logs,
                "suspicious_urls": urls,
                "phishing_emails": emails,
                "chat_records": chats,
                "evidence_files": evidence_files,
                "summary": summary
            })
        except Exception:
            pass

    case_info = next((c for c in _demo_cases if c["case_id"] == case_id), None)
    if not case_info:
        return jsonify({"error": "Case not found"}), 404

    ip_logs = [i for i in _demo_ip_logs if i["case_id"] == case_id]
    urls = [u for u in _demo_urls if u["case_id"] == case_id]
    emails = [e for e in _demo_emails if e["case_id"] == case_id]
    chats = [ch for ch in _demo_chats if ch["case_id"] == case_id]
    evidence_files = [f for f in _demo_evidence_files if f["case_id"] == case_id]
    summary = _demo_summaries.get(case_id)

    return jsonify({
        "success": True,
        "case": case_info,
        "ip_logs": ip_logs,
        "suspicious_urls": urls,
        "phishing_emails": emails,
        "chat_records": chats,
        "evidence_files": evidence_files,
        "summary": summary
    })


@app.route("/api/cases/<int:case_id>", methods=["PUT"])
def update_case(case_id):
    data = request.get_json(force=True) or {}
    case_name = data.get("case_name")
    crime_type = data.get("crime_type")
    status = data.get("status")

    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            sql = "UPDATE cases SET case_name = COALESCE(%s, case_name), crime_type = COALESCE(%s, crime_type), status = COALESCE(%s, status) WHERE case_id = %s"
            cursor.execute(sql, (case_name, crime_type, status, case_id))
            conn.commit()
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": "Case updated successfully"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    case_info = next((c for c in _demo_cases if c["case_id"] == case_id), None)
    if not case_info:
        return jsonify({"error": "Case not found"}), 404

    if case_name: case_info["case_name"] = case_name
    if crime_type: case_info["crime_type"] = crime_type
    if status: case_info["status"] = status
    return jsonify({"success": True, "message": "Case updated successfully", "case": case_info})


@app.route("/api/cases/<int:case_id>", methods=["DELETE"])
def delete_case(case_id):
    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            for tbl in ["ip_logs", "suspicious_urls", "phishing_emails", "chat_records", "evidence", "case_summaries"]:
                try: cursor.execute(f"DELETE FROM {tbl} WHERE case_id = %s", (case_id,))
                except Exception: pass
            cursor.execute("DELETE FROM cases WHERE case_id = %s", (case_id,))
            conn.commit()
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": f"Case #{case_id} deleted"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    global _demo_cases
    _demo_cases = [c for c in _demo_cases if c["case_id"] != case_id]
    return jsonify({"success": True, "message": f"Case #{case_id} deleted"})


# -------------------------------------------------------------------
# FILE ATTACHMENT & REMOVAL API ENDPOINTS
# -------------------------------------------------------------------
@app.route("/api/cases/<int:case_id>/files", methods=["POST"])
def upload_case_file(case_id):
    """Upload an evidence file to a specific case."""
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({"error": "No selected file"}), 400

    evidence_type = request.form.get("evidence_type", "Document / Log Dump")
    filename = secure_filename(file.filename)
    case_upload_dir = os.path.join(app.config["UPLOAD_FOLDER"], f"case_{case_id}")
    os.makedirs(case_upload_dir, exist_ok=True)

    filepath = os.path.join(case_upload_dir, filename)
    file.save(filepath)

    # SHA256 Hash for evidence verification
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    file_hash = sha256.hexdigest()
    upload_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            sql = "INSERT INTO evidence (case_id, evidence_type, file_name, sha256_hash, upload_date) VALUES (%s, %s, %s, %s, %s)"
            cursor.execute(sql, (case_id, evidence_type, filename, file_hash, upload_date))
            conn.commit()
            new_id = cursor.lastrowid
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": "File uploaded and registered as evidence", "evidence_id": new_id})
        except Exception as e:
            return jsonify({"error": f"Database record error: {e}"}), 500

    # Demo fallback
    new_ev = {
        "evidence_id": len(_demo_evidence_files) + 1,
        "case_id": case_id,
        "evidence_type": evidence_type,
        "file_name": filename,
        "sha256_hash": file_hash,
        "upload_date": upload_date
    }
    _demo_evidence_files.append(new_ev)
    return jsonify({"success": True, "message": "File uploaded successfully (Demo Storage)", "evidence": new_ev})


@app.route("/api/cases/<int:case_id>/files/<int:evidence_id>", methods=["DELETE"])
def remove_case_file(case_id, evidence_id):
    """Delete / Remove an evidence file from a case."""
    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT file_name FROM evidence WHERE evidence_id = %s AND case_id = %s", (evidence_id, case_id))
            file_rec = cursor.fetchone()
            if file_rec:
                file_path = os.path.join(app.config["UPLOAD_FOLDER"], f"case_{case_id}", file_rec["file_name"])
                if os.path.exists(file_path):
                    os.remove(file_path)
                cursor.execute("DELETE FROM evidence WHERE evidence_id = %s", (evidence_id,))
                conn.commit()
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": "Evidence file removed"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    global _demo_evidence_files
    _demo_evidence_files = [f for f in _demo_evidence_files if not (f["evidence_id"] == evidence_id and f["case_id"] == case_id)]
    return jsonify({"success": True, "message": "Evidence file removed (Demo Mode)"})


@app.route("/api/cases/<int:case_id>/evidence/item/<string:ev_type>/<int:item_id>", methods=["DELETE"])
def remove_evidence_item(case_id, ev_type, item_id):
    """Remove a specific IP log, URL, Email, or Chat item from a case."""
    table_map = {"ip_log": ("ip_logs", "log_id"), "url": ("suspicious_urls", "url_id"), "email": ("phishing_emails", "email_id"), "chat": ("chat_records", "chat_id")}
    if ev_type not in table_map:
        return jsonify({"error": "Invalid item type"}), 400

    table_name, col_name = table_map[ev_type]

    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            cursor.execute(f"DELETE FROM {table_name} WHERE {col_name} = %s AND case_id = %s", (item_id, case_id))
            conn.commit()
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": f"Item removed from {table_name}"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    # Demo mode deletion
    global _demo_ip_logs, _demo_urls, _demo_emails, _demo_chats
    if ev_type == "ip_log": _demo_ip_logs = [i for i in _demo_ip_logs if not (i["log_id"] == item_id and i["case_id"] == case_id)]
    elif ev_type == "url": _demo_urls = [u for u in _demo_urls if not (u["url_id"] == item_id and u["case_id"] == case_id)]
    elif ev_type == "email": _demo_emails = [e for e in _demo_emails if not (e["email_id"] == item_id and e["case_id"] == case_id)]
    elif ev_type == "chat": _demo_chats = [c for c in _demo_chats if not (c["chat_id"] == item_id and c["case_id"] == case_id)]

    return jsonify({"success": True, "message": f"Item removed from case"})


@app.route("/api/cases/<int:case_id>/evidence", methods=["POST"])
def add_evidence_record(case_id):
    data = request.get_json(force=True) or {}
    ev_type = data.get("evidence_type")

    conn = get_db_connection()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if ev_type == "ip_log":
        ip = data.get("ip_address", "").strip()
        country = data.get("country", "Unknown").strip()
        activity = data.get("activity", "Suspicious Activity").strip()

        if conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO ip_logs (case_id, ip_address, country, activity, log_time) VALUES (%s, %s, %s, %s, %s)",
                           (case_id, ip, country, activity, now_str))
            conn.commit()
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": "IP log added to case"})
        else:
            _demo_ip_logs.append({"log_id": len(_demo_ip_logs)+1, "case_id": case_id, "ip_address": ip, "country": country, "activity": activity, "log_time": now_str})
            return jsonify({"success": True, "message": "IP log added"})

    elif ev_type == "url":
        url_text = data.get("url", "").strip()
        domain = data.get("domain", "").strip()
        risk = data.get("risk_level", "High").strip()
        status = data.get("status", "Active").strip()

        if conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO suspicious_urls (case_id, url, domain, risk_level, status) VALUES (%s, %s, %s, %s, %s)",
                           (case_id, url_text, domain, risk, status))
            conn.commit()
            cursor.close()
            conn.close()
            return jsonify({"success": True, "message": "Suspicious URL added to case"})
        else:
            _demo_urls.append({"url_id": len(_demo_urls)+1, "case_id": case_id, "url": url_text, "domain": domain, "risk_level": risk, "status": status})
            return jsonify({"success": True, "message": "Suspicious URL added"})

    return jsonify({"error": "Unsupported type"}), 400


# -------------------------------------------------------------------
# IN-CONTEXT CASE SUMMARY & AI ASSISTANT ENDPOINTS
# -------------------------------------------------------------------
@app.route("/api/cases/<int:case_id>/summarize", methods=["POST"])
def summarize_case_file(case_id):
    """Compiles all evidence in a case file and generates an Ollama summary at the bottom of the case file."""
    conn = get_db_connection()
    report_lines = [f"CASE FILE REPORT #{case_id}", "=" * 50]

    if conn:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM cases WHERE case_id = %s", (case_id,))
        case_info = cursor.fetchone()
        if case_info:
            report_lines.append(f"Case Name: {case_info['case_name']} | Type: {case_info['crime_type']} | Status: {case_info['status']}")

        cursor.execute("SELECT * FROM ip_logs WHERE case_id = %s", (case_id,))
        for i in cursor.fetchall(): report_lines.append(f"IP Log: {i['ip_address']} ({i['country']}) - Activity: {i['activity']} [{i['log_time']}]")

        cursor.execute("SELECT * FROM suspicious_urls WHERE case_id = %s", (case_id,))
        for u in cursor.fetchall(): report_lines.append(f"Suspicious URL: {u['url']} (Domain: {u['domain']}) - Risk: {u['risk_level']}")

        cursor.execute("SELECT * FROM phishing_emails WHERE case_id = %s", (case_id,))
        for e in cursor.fetchall(): report_lines.append(f"Phishing Email: From {e['sender_email']} - Subject: '{e['subject']}' Body: '{e['message']}'")

        cursor.execute("SELECT * FROM chat_records WHERE case_id = %s", (case_id,))
        for c in cursor.fetchall(): report_lines.append(f"Chat Record: {c['sender']} to {c['receiver']}: '{c['message']}'")
        cursor.close()
    else:
        case_info = next((c for c in _demo_cases if c["case_id"] == case_id), None)
        if case_info:
            report_lines.append(f"Case Name: {case_info['case_name']} | Type: {case_info['crime_type']} | Status: {case_info['status']}")
        for i in [x for x in _demo_ip_logs if x["case_id"] == case_id]: report_lines.append(f"IP Log: {i['ip_address']} ({i['country']}) - Activity: {i['activity']}")
        for u in [x for x in _demo_urls if x["case_id"] == case_id]: report_lines.append(f"Suspicious URL: {u['url']} (Domain: {u['domain']}) - Risk: {u['risk_level']}")
        for e in [x for x in _demo_emails if x["case_id"] == case_id]: report_lines.append(f"Phishing Email: From {e['sender_email']} Subject: '{e['subject']}'")
        for ch in [x for x in _demo_chats if x["case_id"] == case_id]: report_lines.append(f"Chat: {ch['sender']} to {ch['receiver']}: '{ch['message']}'")

    full_report_text = "\n".join(report_lines)

    try:
        summarizer = get_report_summarizer()
        summary_result = summarizer.summarize(full_report_text, max_words=120)
        summary_text = summary_result["summary"]

        if conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO case_summaries (case_id, report_text, summary) VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE summary = VALUES(summary)",
                           (case_id, full_report_text, summary_text))
            conn.commit()
            cursor.close()
            conn.close()
        else:
            _demo_summaries[case_id] = {"summary": summary_text, "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

        return jsonify({"success": True, "summary": summary_text, "report_text": full_report_text})
    except Exception as e:
        return jsonify({"success": False, "error": f"Ollama Summarizer error: {e}"}), 500


@app.route("/ip/<ip>")
def ip_lookup(ip):
    vt_result = vt_check(ip)
    abuse_result = abuse_check(ip)
    shodan_result = shodan_check(ip)
    return jsonify({"VirusTotal": vt_result, "AbuseIPDB": abuse_result, "Shodan": shodan_result})


@app.route("/api/ai/predict", methods=["POST"])
def ai_predict_phishing():
    data = request.get_json(force=True) or {}
    text = data.get("text", "").strip()
    if not text:
        return jsonify({"error": "No input text provided"}), 400

    try:
        detector = get_phishing_detector()
        result = detector.predict(text)
        return jsonify({"success": True, "result": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/ai/threat-score", methods=["POST"])
def ai_threat_score():
    try:
        from threat_predictor import ThreatPredictor
        import pandas as pd

        data = request.get_json(force=True) or {}
        case_id = data.get("case_id")

        conn = get_db_connection()
        ip_logs = []
        urls = []

        if conn:
            cursor = conn.cursor(dictionary=True)
            if case_id:
                cursor.execute("SELECT * FROM ip_logs WHERE case_id = %s", (case_id,))
                ip_logs = cursor.fetchall()
                cursor.execute("SELECT * FROM suspicious_urls WHERE case_id = %s", (case_id,))
                urls = cursor.fetchall()
            else:
                cursor.execute("SELECT * FROM ip_logs")
                ip_logs = cursor.fetchall()
                cursor.execute("SELECT * FROM suspicious_urls")
                urls = cursor.fetchall()
            cursor.close()
            conn.close()

        if not ip_logs:
            ip_logs = _demo_ip_logs if not case_id else [i for i in _demo_ip_logs if i["case_id"] == case_id]
        if not urls:
            urls = _demo_urls if not case_id else [u for u in _demo_urls if u["case_id"] == case_id]

        if not ip_logs:
            return jsonify({"error": f"No IP log activity found for case #{case_id} to calculate threat score."}), 400

        ip_df = pd.DataFrame(ip_logs)
        url_df = pd.DataFrame(urls) if urls else pd.DataFrame(columns=["case_id", "url_id", "risk_level"])

        predictor = ThreatPredictor(contamination=0.3)
        features = predictor.extract_features(ip_df)
        if not url_df.empty and "risk_level" in url_df.columns:
            features = predictor.add_url_risk(features, url_df)
        else:
            features["url_risk_score"] = 0
            features["url_count"] = 0

        predictor.fit(features)
        predicted = predictor.predict(features)
        final = predictor.compute_threat_score(predicted)

        return jsonify({"success": True, "result": final.to_dict(orient="records"), "source": "mysql" if conn else "demo"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


if __name__ == "__main__":
    app.run(debug=True, port=5000)