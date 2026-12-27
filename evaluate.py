import time
import pandas as pd
from pathlib import Path
from dashboard.detector import detect_threats

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "datasets"

def run_evaluation():
    login_df = pd.read_csv(DATA_DIR / "login_activity.csv")
    incident_df = pd.read_csv(DATA_DIR / "security_incidents.csv")
    access_df = pd.read_csv(DATA_DIR / "access_control.csv")

    total_events = len(login_df) + len(incident_df) + len(access_df)

    # Measure detection latency
    start = time.perf_counter()
    alerts_df = detect_threats(login_df, incident_df, access_df)
    elapsed_ms = (time.perf_counter() - start) * 1000

    print("=== SENTINEL-X Performance Evaluation ===")
    print(f"Total Events Processed : {total_events}")
    print(f"Total Alerts Flagged   : {len(alerts_df)}")
    print(f"Detection Latency      : {elapsed_ms:.2f} ms")
    print(f"Throughput             : {(total_events / (elapsed_ms / 1000)):.0f} events/sec" if elapsed_ms > 0 else "N/A")

    if not alerts_df.empty and "Severity" in alerts_df.columns:
        print("\nAlerts by Severity:")
        print(alerts_df["Severity"].value_counts().to_string())

if __name__ == "__main__":
    run_evaluation()