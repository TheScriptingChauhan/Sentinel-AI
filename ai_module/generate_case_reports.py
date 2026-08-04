"""
generate_case_reports.py

Pulls all data for each case (chat records, IP logs, phishing emails,
suspicious URLs) from the live cybercrime_db MySQL database, assembles
it into a single report-style text block per case, and runs it through
ReportSummarizer.

Setup:
    1. pip install mysql-connector-python  (add to requirements.txt)
    2. Set DB credentials via environment variables (see below)
    3. Make sure Ollama is running and qwen2.5:3b is pulled
    4. Run: python generate_case_reports.py

This mirrors the structure of run_predictions_from_db.py — same DB
config pattern, same "create table if missing, only process new rows"
approach — so it should look and behave consistently with that script.
"""

import os
import sys
import logging
import mysql.connector
from mysql.connector import Error as MySQLError
from dotenv import load_dotenv

from report_summarizer import ReportSummarizer

load_dotenv()  # reads variables from a local .env file (never committed — see .gitignore)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Credentials are NEVER hardcoded. Copy .env.example to .env and fill in
# your real values there — .env is gitignored so it never reaches GitHub.
DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD"),
    "database": os.getenv("DB_NAME", "cybercrime_db"),
}


def _validate_config():
    if not DB_CONFIG["password"]:
        sys.exit(
            "ERROR: DB_PASSWORD is not set.\n"
            "Copy .env.example to .env and fill in your real database "
            "password there. Never hardcode it in this file."
        )


def get_connection():
    _validate_config()
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        logger.info(f"Connected to database '{DB_CONFIG['database']}' at {DB_CONFIG['host']}")
        return conn
    except MySQLError as e:
        raise RuntimeError(
            f"Could not connect to MySQL. Check DB_CONFIG values "
            f"(host/user/password/database). Original error: {e}"
        ) from e


def ensure_case_summaries_table(conn):
    """Creates a table to store generated summaries, if it doesn't already exist."""
    ddl = """
    CREATE TABLE IF NOT EXISTS case_summaries (
        summary_id INT NOT NULL AUTO_INCREMENT,
        case_id INT NOT NULL,
        report_text TEXT,
        summary TEXT,
        generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (summary_id),
        UNIQUE KEY unique_case (case_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """
    cursor = conn.cursor(buffered=True)
    cursor.execute(ddl)
    conn.commit()
    cursor.close()


def fetch_cases_needing_summary(conn):
    """Returns case_id/case_name/crime_type/status for cases without a summary yet."""
    query = """
        SELECT c.case_id, c.case_name, c.crime_type, c.status, c.created_date
        FROM cases c
        LEFT JOIN case_summaries s ON s.case_id = c.case_id
        WHERE s.summary_id IS NULL
    """
    cursor = conn.cursor(buffered=True)
    cursor.execute(query)
    rows = cursor.fetchall()
    cursor.close()
    return rows


def build_report_text(conn, case_id, case_name, crime_type, status, created_date):
    """
    Pulls all related records for a case and assembles them into a single
    plain-text report block, ready to hand to the summarizer.
    """
    cursor = conn.cursor(buffered=True)
    lines = [
        f"Case: {case_name} (ID {case_id})",
        f"Crime type: {crime_type} | Status: {status} | Opened: {created_date}",
        "",
    ]

    # Chat records
    cursor.execute(
        "SELECT sender, receiver, message, chat_time FROM chat_records "
        "WHERE case_id = %s ORDER BY chat_time", (case_id,)
    )
    chats = cursor.fetchall()
    if chats:
        lines.append("Chat records:")
        for sender, receiver, message, chat_time in chats:
            lines.append(f"  - [{chat_time}] {sender} to {receiver}: \"{message}\"")
        lines.append("")

    # Phishing emails
    cursor.execute(
        "SELECT sender_email, receiver_email, subject, message, received_date "
        "FROM phishing_emails WHERE case_id = %s ORDER BY received_date", (case_id,)
    )
    emails = cursor.fetchall()
    if emails:
        lines.append("Phishing emails:")
        for sender_email, receiver_email, subject, message, received_date in emails:
            lines.append(
                f"  - [{received_date}] From {sender_email} to {receiver_email}, "
                f"subject \"{subject}\": \"{message}\""
            )
        lines.append("")

    # IP logs
    cursor.execute(
        "SELECT ip_address, country, activity, log_time FROM ip_logs "
        "WHERE case_id = %s ORDER BY log_time", (case_id,)
    )
    ip_logs = cursor.fetchall()
    if ip_logs:
        lines.append("IP activity logs:")
        for ip_address, country, activity, log_time in ip_logs:
            lines.append(f"  - [{log_time}] {ip_address} ({country}): {activity}")
        lines.append("")

    # Suspicious URLs
    cursor.execute(
        "SELECT url, domain, risk_level, status FROM suspicious_urls "
        "WHERE case_id = %s", (case_id,)
    )
    urls = cursor.fetchall()
    if urls:
        lines.append("Suspicious URLs:")
        for url, domain, risk_level, url_status in urls:
            lines.append(f"  - {url} (domain: {domain}) — risk: {risk_level}, status: {url_status}")
        lines.append("")

    cursor.close()
    return "\n".join(lines)


def save_summary(conn, case_id, report_text, summary):
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO case_summaries (case_id, report_text, summary) VALUES (%s, %s, %s)",
        (case_id, report_text, summary),
    )
    conn.commit()
    cursor.close()


def main():
    conn = get_connection()
    ensure_case_summaries_table(conn)

    cases = fetch_cases_needing_summary(conn)
    if not cases:
        logger.info("No new cases to summarize. All cases already have a summary.")
        conn.close()
        return

    logger.info("Loading ReportSummarizer (connects to Ollama)...")
    summarizer = ReportSummarizer()

    for case_id, case_name, crime_type, status, created_date in cases:
        logger.info(f"Building report for case #{case_id}: {case_name}")
        report_text = build_report_text(conn, case_id, case_name, crime_type, status, created_date)

        logger.info(f"Summarizing case #{case_id}...")
        result = summarizer.summarize(report_text, max_words=100)

        save_summary(conn, case_id, report_text, result["summary"])

        print("=" * 90)
        print(f"CASE #{case_id}: {case_name}")
        print("-" * 90)
        print("FULL REPORT TEXT:")
        print(report_text)
        print("\nSUMMARY:")
        print(result["summary"])
        print()

    logger.info(f"Done. Summarized {len(cases)} case(s).")
    conn.close()


if __name__ == "__main__":
    main()
