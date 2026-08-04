"""
threat_predictor.py

Member 2 (AI & Machine Learning) - Threat Prediction module.
Built against the `cybercrime_db` schema (cases, ip_logs, suspicious_urls).

Approach:
  1. Aggregate raw ip_logs into per-case behavioral features
     (failed login count, distinct countries, odd-hour activity, activity diversity).
  2. Run IsolationForest (unsupervised anomaly detection) on those features -
     no labeled data needed, works even with very few cases.
  3. Fuse the anomaly score with suspicious_urls.risk_level to produce a single
     overall "threat score" per case.

No paid dependencies. Requires: pandas, numpy, scikit-learn, sqlalchemy, pymysql
    pip install pandas numpy scikit-learn sqlalchemy pymysql --break-system-packages
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


class ThreatPredictor:
    """
    Unsupervised threat/risk scoring for cybercrime cases, built on
    ip_logs + suspicious_urls data.
    """

    # activity strings from ip_logs considered "severe" for weighting
    SEVERE_ACTIVITIES = {"phishing attempt", "malware detected", "data exfiltration"}

    RISK_LEVEL_WEIGHT = {"low": 1, "medium": 2, "high": 3}

    def __init__(self, contamination: float = 0.2, random_state: int = 42):
        """
        contamination: expected proportion of anomalous cases in your data.
        Keep this fairly high (e.g. 0.2-0.3) while your dataset is small -
        with only a handful of cases, IsolationForest needs a higher
        contamination value to produce meaningful splits. Lower it as your
        case volume grows.
        """
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100,
        )
        self.scaler = StandardScaler()
        self.is_fitted = False
        self.feature_columns = [
            "failed_login_count",
            "distinct_countries",
            "odd_hour_events",
            "activity_diversity",
            "severe_activity_count",
            "total_events",
        ]

    # ------------------------------------------------------------------
    # Feature engineering
    # ------------------------------------------------------------------
    def extract_features(self, ip_logs_df: pd.DataFrame) -> pd.DataFrame:
        """
        Aggregate raw ip_logs rows into one feature row per case_id.

        Expected ip_logs_df columns: case_id, ip_address, country, activity, log_time
        """
        df = ip_logs_df.copy()
        df["log_time"] = pd.to_datetime(df["log_time"])
        df["activity_lower"] = df["activity"].str.lower()
        df["hour"] = df["log_time"].dt.hour
        # "odd hour" = outside 06:00-22:00, a simple heuristic for suspicious timing
        df["is_odd_hour"] = ((df["hour"] < 6) | (df["hour"] >= 22)).astype(int)
        df["is_failed_login"] = (df["activity_lower"] == "failed login").astype(int)
        df["is_severe"] = df["activity_lower"].isin(self.SEVERE_ACTIVITIES).astype(int)

        grouped = df.groupby("case_id").agg(
            failed_login_count=("is_failed_login", "sum"),
            distinct_countries=("country", "nunique"),
            odd_hour_events=("is_odd_hour", "sum"),
            activity_diversity=("activity", "nunique"),
            severe_activity_count=("is_severe", "sum"),
            total_events=("log_id", "count"),
        ).reset_index()

        return grouped

    def add_url_risk(self, features_df: pd.DataFrame, suspicious_urls_df: pd.DataFrame) -> pd.DataFrame:
        """
        Merge in a per-case URL risk signal derived from suspicious_urls.risk_level.
        """
        urls = suspicious_urls_df.copy()
        urls["risk_weight"] = urls["risk_level"].str.lower().map(self.RISK_LEVEL_WEIGHT).fillna(0)
        url_risk = urls.groupby("case_id").agg(
            url_risk_score=("risk_weight", "sum"),
            url_count=("url_id", "count"),
        ).reset_index()

        merged = features_df.merge(url_risk, on="case_id", how="left")
        merged[["url_risk_score", "url_count"]] = merged[["url_risk_score", "url_count"]].fillna(0)
        return merged

    # ------------------------------------------------------------------
    # Model
    # ------------------------------------------------------------------
    def fit(self, features_df: pd.DataFrame):
        X = features_df[self.feature_columns].values
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self.is_fitted = True
        return self

    def predict(self, features_df: pd.DataFrame) -> pd.DataFrame:
        """
        Returns the input df with two new columns:
          - anomaly_score: raw IsolationForest score (lower = more anomalous)
          - is_anomaly: 1 if flagged anomalous, else 0
        """
        if not self.is_fitted:
            raise RuntimeError("Call .fit() before .predict()")

        X = features_df[self.feature_columns].values
        X_scaled = self.scaler.transform(X)

        result = features_df.copy()
        result["anomaly_score"] = self.model.decision_function(X_scaled)
        result["is_anomaly"] = (self.model.predict(X_scaled) == -1).astype(int)
        return result

    # ------------------------------------------------------------------
    # Fusion: combine log-based anomaly score with URL risk into one score
    # ------------------------------------------------------------------
    def compute_threat_score(self, predicted_df: pd.DataFrame) -> pd.DataFrame:
        """
        Produces a final 0-100 'threat_score' per case, blending:
          - inverted+normalized anomaly_score (log/IP behavior)
          - normalized url_risk_score (suspicious_urls signal)

        This is the single number your dashboard (Member 4) can display per case.
        """
        df = predicted_df.copy()

        # Invert anomaly_score so higher = more suspicious, then normalize 0-1
        inv_anomaly = -df["anomaly_score"]
        norm_anomaly = (inv_anomaly - inv_anomaly.min()) / (inv_anomaly.max() - inv_anomaly.min() + 1e-9)

        max_url_risk = df["url_risk_score"].max() if df["url_risk_score"].max() > 0 else 1
        norm_url = df["url_risk_score"] / max_url_risk

        # weighted fusion: log/IP behavior 60%, URL risk 40%
        df["threat_score"] = ((0.6 * norm_anomaly + 0.4 * norm_url) * 100).round(1)
        df["threat_level"] = pd.cut(
            df["threat_score"],
            bins=[-1, 33, 66, 100],
            labels=["Low", "Medium", "High"],
        )
        return df[["case_id", "threat_score", "threat_level", "is_anomaly"] + self.feature_columns + ["url_risk_score"]]


# ----------------------------------------------------------------------
# Optional: load directly from MySQL (Member 1's cybercrime_db)
# ----------------------------------------------------------------------
def load_from_mysql(host, user, password, database, port=3306):
    """
    Requires: pip install sqlalchemy pymysql --break-system-packages
    Returns (ip_logs_df, suspicious_urls_df)
    """
    from sqlalchemy import create_engine

    engine = create_engine(f"mysql+pymysql://{user}:{password}@{host}:{port}/{database}")
    ip_logs_df = pd.read_sql("SELECT * FROM ip_logs", engine)
    suspicious_urls_df = pd.read_sql("SELECT * FROM suspicious_urls", engine)
    return ip_logs_df, suspicious_urls_df


# ----------------------------------------------------------------------
# Demo / self-test using the sample data from cybercime_db.sql
# Run this file directly to verify the pipeline works end-to-end
# without needing a live DB connection.
# ----------------------------------------------------------------------
if __name__ == "__main__":
    ip_logs_sample = pd.DataFrame([
        {"log_id": 7, "case_id": 1, "ip_address": "192.168.1.15", "country": "India",
         "activity": "Failed Login", "log_time": "2026-07-25 10:30:00"},
        {"log_id": 8, "case_id": 1, "ip_address": "103.45.67.89", "country": "USA",
         "activity": "Phishing Attempt", "log_time": "2026-07-26 09:15:00"},
        {"log_id": 9, "case_id": 1, "ip_address": "185.45.22.100", "country": "Russia",
         "activity": "Failed Login", "log_time": "2026-07-27 23:40:00"},
        # a second, quieter case for contrast
        {"log_id": 10, "case_id": 2, "ip_address": "10.0.0.5", "country": "India",
         "activity": "Login", "log_time": "2026-07-28 14:00:00"},
    ])

    suspicious_urls_sample = pd.DataFrame([
        {"url_id": 3, "case_id": 1, "url": "http://fake-sbi-login.com",
         "domain": "sbi-login.com", "risk_level": "High", "status": "Active"},
        {"url_id": 4, "case_id": 1, "url": "http://free-lottery.xyz",
         "domain": "lottery.xyz", "risk_level": "High", "status": "Blocked"},
        {"url_id": 5, "case_id": 1, "url": "http://secure-paytm-update.net",
         "domain": "paytm-update.net", "risk_level": "Medium", "status": "Blocked"},
    ])

    predictor = ThreatPredictor(contamination=0.3)

    features = predictor.extract_features(ip_logs_sample)
    features = predictor.add_url_risk(features, suspicious_urls_sample)

    predictor.fit(features)
    predicted = predictor.predict(features)
    final = predictor.compute_threat_score(predicted)

    print(final.to_string(index=False))
