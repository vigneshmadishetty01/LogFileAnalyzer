import re
import logging
import argparse
from pathlib import Path
import numpy as np
import pandas as pd

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.ensemble import IsolationForest


# --------------------------------------------------
# Setup
# --------------------------------------------------
Path("output").mkdir(exist_ok=True)

logging.basicConfig(
    filename="output/analyzer.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)


# --------------------------------------------------
# Log parsing
# --------------------------------------------------
def parse_log_line(line):
    pattern = r"(\S+\s+\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)"
    match = re.match(pattern, line)
    if not match:
        raise ValueError("Malformed log entry")

    return {
        "timestamp": pd.to_datetime(match.group(1)),
        "ip": match.group(2),
        "method": match.group(3),
        "resource": match.group(4),
        "status": int(match.group(5))
    }


def read_logs(path):
    records = []
    invalid = 0

    with open(path, "r") as f:
        for line in f:
            try:
                records.append(parse_log_line(line.strip()))
            except Exception:
                invalid += 1

    logging.info(f"Invalid log entries skipped: {invalid}")
    return pd.DataFrame(records)


# --------------------------------------------------
# Core analysis
# --------------------------------------------------
def analyze(df):
    error_df = df[df["status"] >= 400].copy()

    return {
        "total_requests": len(df),
        "total_errors": len(error_df),
        "error_freq": error_df["status"].value_counts(),
        "top_ips": error_df["ip"].value_counts().head(5),
        "error_df": error_df
    }


# --------------------------------------------------
# Summary & CSV
# --------------------------------------------------
def generate_summary(result):
    with open("output/summary_report.txt", "w", encoding="utf-8") as f:
        f.write("LOG ANALYSIS REPORT\n\n")
        f.write(f"Total Requests: {result['total_requests']}\n")
        f.write(f"Total Errors: {result['total_errors']}\n\n")
        f.write("Error Frequency:\n")
        for code, count in result["error_freq"].items():
            f.write(f"{code}: {count}\n")

    result["error_freq"].reset_index().to_csv(
        "output/error_summary.csv",
        index=False,
        header=["Error Code", "Count"]
    )


# --------------------------------------------------
# Visualization
# --------------------------------------------------
def visualize_errors(error_freq):
    plt.figure()
    error_freq.plot(kind="bar")
    plt.title("HTTP Error Distribution")
    plt.tight_layout()
    plt.savefig("output/error_distribution.png")
    plt.close()


# --------------------------------------------------
# ML Anomaly Detection
# --------------------------------------------------
def detect_anomalies(error_df):
    df = error_df.copy()

    df["hour"] = df["timestamp"].dt.hour
    df["ip_error_count"] = df["ip"].map(df["ip"].value_counts())

    model = IsolationForest(
        contamination=0.02,
        random_state=42
    )

    df["anomaly"] = model.fit_predict(
        df[["status", "hour", "ip_error_count"]]
    )

    anomalies = df[df["anomaly"] == -1]
    anomalies.to_csv("output/anomalies_detected.csv", index=False)
    return anomalies


# --------------------------------------------------
# DDoS Detection
# --------------------------------------------------
def detect_ddos(df):
    temp = df.copy()
    temp.set_index("timestamp", inplace=True)

    counts = (
        temp.groupby("ip")
        .resample("1min")
        .size()
        .reset_index(name="request_count")
    )

    attacks = counts[counts["request_count"] > 100]
    attacks.to_csv("output/ddos_attacks_detected.csv", index=False)
    return attacks


# --------------------------------------------------
# Attack Classification
# --------------------------------------------------
def classify_attacks(df):
    records = []

    for ip, group in df.groupby("ip"):
        if (group["status"] == 401).sum() > 20:
            records.append((ip, "Brute Force Attack"))
        elif (group["status"] == 404).sum() > 50:
            records.append((ip, "Scanning Attack"))
        elif len(group) > 300:
            records.append((ip, "DDoS Attack"))

    if records:
        pd.DataFrame(
            records,
            columns=["IP", "Attack Type"]
        ).to_csv("output/attack_classification.csv", index=False)


# --------------------------------------------------
# Root Cause Analysis
# --------------------------------------------------
def root_cause(error_df):
    if error_df.empty:
        return

    rc = {
        "Top IP": error_df["ip"].value_counts().idxmax(),
        "Top Endpoint": error_df["resource"].value_counts().idxmax(),
        "Most Common Error": error_df["status"].value_counts().idxmax(),
        "Peak Hour": error_df["timestamp"].dt.hour.value_counts().idxmax()
    }

    pd.DataFrame([rc]).to_csv(
        "output/root_cause_analysis.csv",
        index=False
    )


# --------------------------------------------------
# 🔮 Prediction (UPDATED – SAFE VERSION)
# --------------------------------------------------
def predict(error_df):
    if error_df.empty:
        msg = "No data available for prediction"
    else:
        trend = (
            error_df
            .set_index("timestamp")
            .resample("5min")
            .size()
            .values
        )

        if len(trend) < 3:
            msg = "Insufficient data for prediction"
        else:
            slope = np.polyfit(range(len(trend)), trend, 1)[0]
            if slope > 0:
                msg = (
                    "WARNING: Increasing error trend detected. "
                    "Possible incident in near future."
                )
            else:
                msg = "OK: Error trend stable."

    with open("output/prediction.txt", "w", encoding="utf-8") as f:
        f.write(msg)


# --------------------------------------------------
# Alerts
# --------------------------------------------------
def generate_alerts(result, anomalies, attacks):
    alerts = []

    error_rate = (
        result["total_errors"] / result["total_requests"]
    ) * 100

    if error_rate > 20:
        alerts.append("HIGH ERROR RATE ALERT")

    if len(anomalies) > 50:
        alerts.append("ML ANOMALY ALERT")

    if not attacks.empty:
        alerts.append("SECURITY ALERT: Possible DDoS detected")

    with open("output/alerts.txt", "w", encoding="utf-8") as f:
        for alert in alerts:
            f.write(alert + "\n")


# --------------------------------------------------
# Snapshot Export
# --------------------------------------------------
def export_snapshot():
    with open("output/dashboard_snapshot.txt", "w", encoding="utf-8") as f:
        f.write("DASHBOARD SNAPSHOT\n")
        f.write("==================\n\n")

        for name in [
            "summary_report.txt",
            "prediction.txt",
            "alerts.txt"
        ]:
            path = Path("output") / name
            if path.exists():
                f.write(f"\n--- {name} ---\n")
                f.write(path.read_text(encoding="utf-8"))


# --------------------------------------------------
# Main
# --------------------------------------------------
def main(logfile):
    df = read_logs(logfile)
    result = analyze(df)

    generate_summary(result)
    visualize_errors(result["error_freq"])

    anomalies = detect_anomalies(result["error_df"])
    attacks = detect_ddos(df)

    classify_attacks(df)
    root_cause(result["error_df"])
    predict(result["error_df"])
    generate_alerts(result, anomalies, attacks)
    export_snapshot()

    logging.info("Analyzer completed successfully")


# --------------------------------------------------
# Entry Point
# --------------------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--logfile", default="logs/server.log")
    args = parser.parse_args()

    main(args.logfile)
