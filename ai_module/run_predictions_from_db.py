"""
run_predictions_from_db.py

Connects to the live cybercrime_db MySQL database, pulls unscored
records from suspicious_urls / phishing_emails / chat_records, runs
them through PhishingDetector, and writes results into a new
`predictions` table.

Setup:
    1. pip install mysql-connector-python  (add to requirements.txt)
    2. Set your DB credentials below (or via environment variables —
       preferred, so credentials never get committed to git)
    3. Run: python run_predictions_from_db.py

This script is idempotent-ish: it only scores rows that don't already
have a prediction, so you can re-run it safely as new data comes in.
"""

import os
import sys
import logging
import mysql.connector
from mysql.connector import Error as MySQLError
from dotenv import load_dotenv

from phishing_detector import PhishingDetector

load_dotenv()  # reads variables from a local .env file (never committed — see .gitignore)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --- DB connection config ---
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


def ensure_predictions_table(conn):
    """Creates a table to store model outputs, if it doesn't already exist."""
    ddl = """
    CREATE TABLE IF NOT EXISTS predictions (
        prediction_id INT NOT NULL AUTO_INCREMENT,
        source_table VARCHAR(50) NOT NULL,
        source_id INT NOT NULL,
        input_text TEXT,
        label VARCHAR(50),
        confidence FLOAT,
        PRIMARY KEY (prediction_id),
        UNIQUE KEY unique_source (source_table, source_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """
    cursor = conn.cursor()
    cursor.execute(ddl)
    conn.commit()
    cursor.close()


def fetch_unscored(conn, table, id_col, text_expr):
    """
    Fetches rows from `table` that don't yet have a row in `predictions`.
    text_expr is the SQL expression for the text to classify (may combine
    columns, e.g. "CONCAT(subject, ' ', message)").
    """
    query = f"""
        SELECT t.{id_col}, {text_expr} AS text_to_score
        FROM {table} t
        LEFT JOIN predictions p
            ON p.source_table = %s AND p.source_id = t.{id_col}
        WHERE p.prediction_id IS NULL
          AND {text_expr} IS NOT NULL
          AND {text_expr} != ''
    """
    cursor = conn.cursor()
    cursor.execute(query, (table,))
    rows = cursor.fetchall()
    cursor.close()
    return rows


def save_predictions(conn, table, results):
    """results: list of (source_id, input_text, label, confidence) tuples."""
    if not results:
        return
    insert_query = """
        INSERT INTO predictions (source_table, source_id, input_text, label, confidence)
        VALUES (%s, %s, %s, %s, %s)
    """
    cursor = conn.cursor()
    cursor.executemany(
        insert_query,
        [(table, source_id, text, label, conf) for source_id, text, label, conf in results],
    )
    conn.commit()
    cursor.close()
    logger.info(f"Saved {len(results)} predictions for table '{table}'")


def score_table(conn, detector, table, id_col, text_expr, label=None):
    """Fetches unscored rows, runs the model, saves results. Returns count scored."""
    rows = fetch_unscored(conn, table, id_col, text_expr)
    if not rows:
        logger.info(f"No new rows to score in '{table}'")
        return 0

    texts = [r[1] for r in rows]
    predictions = detector.predict_batch(texts)

    results = [
        (rows[i][0], texts[i], predictions[i]["label"], predictions[i]["confidence"])
        for i in range(len(rows))
    ]
    save_predictions(conn, table, results)

    for source_id, text, pred_label, conf in results:
        preview = (text[:60] + "...") if len(text) > 60 else text
        logger.info(f"  [{table}#{source_id}] {pred_label} ({conf}) — {preview}")

    return len(results)


def main():
    conn = get_connection()
    ensure_predictions_table(conn)

    logger.info("Loading PhishingDetector model...")
    detector = PhishingDetector()

    total = 0
    total += score_table(conn, detector, "suspicious_urls", "url_id", "url")
    total += score_table(conn, detector, "phishing_emails", "email_id",
                          "CONCAT(COALESCE(subject, ''), ' ', COALESCE(message, ''))")
    total += score_table(conn, detector, "chat_records", "chat_id", "message")

    logger.info(f"Done. Scored {total} new records total.")
    conn.close()


if __name__ == "__main__":
    main()
