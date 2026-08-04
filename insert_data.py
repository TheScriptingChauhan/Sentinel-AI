import os
import mysql.connector
import pandas as pd
from dotenv import load_dotenv

load_dotenv()

db_host = os.getenv("DB_HOST", "localhost")
db_user = os.getenv("DB_USER", "root")
db_password = os.getenv("DB_PASSWORD")
db_name = os.getenv("DB_NAME", "cybercrime_db")

if not db_password:
    print("WARNING: DB_PASSWORD not found in environment or .env file. Please check .env!")

db = mysql.connector.connect(
    host=db_host,
    user=db_user,
    password=db_password or "",
    database=db_name
)

cursor = db.cursor()

# -----------------------------
# Insert Phishing Emails
# -----------------------------
emails = pd.read_csv("datasets/phishing_emails.csv")

for i, row in emails.iterrows():
    sql = """
    INSERT INTO phishing_emails
    (case_id,sender_email,receiver_email,subject,message,received_date)
    VALUES (%s,%s,%s,%s,%s,%s)
    """
    values = (
        1,
        row["sender_email"],
        row["receiver_email"],
        row["subject"],
        row["message"],
        row["received_date"]
    )
    cursor.execute(sql, values)

# -----------------------------
# Insert IP Logs
# -----------------------------
ips = pd.read_csv("datasets/ip_logs.csv")

for i, row in ips.iterrows():
    sql = """
    INSERT INTO ip_logs
    (case_id,ip_address,country,activity,log_time)
    VALUES (%s,%s,%s,%s,%s)
    """
    values = (
        1,
        row["ip_address"],
        row["country"],
        row["activity"],
        row["log_time"]
    )
    cursor.execute(sql, values)

# -----------------------------
# Insert Suspicious URLs
# -----------------------------
urls = pd.read_csv("datasets/suspicious_urls.csv")

for i, row in urls.iterrows():
    sql = """
    INSERT INTO suspicious_urls
    (case_id,url,domain,risk_level,status)
    VALUES (%s,%s,%s,%s,%s)
    """
    values = (
        1,
        row["url"],
        row["domain"],
        row["risk_level"],
        row["status"]
    )
    cursor.execute(sql, values)

# -----------------------------
# Insert Chat Records
# -----------------------------
chats = pd.read_csv("datasets/chat_records.csv")

for i, row in chats.iterrows():
    sql = """
    INSERT INTO chat_records
    (case_id,sender,receiver,message,chat_time)
    VALUES (%s,%s,%s,%s,%s)
    """
    values = (
        1,
        row["sender"],
        row["receiver"],
        row["message"],
        row["chat_time"]
    )
    cursor.execute(sql, values)

db.commit()
print("All sample dataset records inserted successfully into MySQL!")
db.close()
