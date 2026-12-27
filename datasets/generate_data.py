import csv
import random
from datetime import datetime, timedelta

INCIDENT_TYPES = [
    ("Brute Force", "High", "Multiple failed login attempts"),
    ("Suspicious Login", "Medium", "Login from unknown location"),
    ("Unauthorized Access", "Critical", "Repeated unauthorized access attempts"),
    ("Port Scanning", "High", "Unusual network scanning activity"),
    ("Malware Alert", "Critical", "Suspicious file execution"),
    ("Impossible Travel", "High", "Login from two distant locations within minutes"),
    ("Data Exfiltration", "Critical", "Abnormal outbound data transfer detected"),
]

SOURCE_IPS = [
    "103.45.67.89",
    "185.220.101.5",
    "45.155.205.10",
    "192.168.1.55",
    "192.168.1.90",
    "172.16.0.14",
    "91.199.212.52",
]

STATUSES = ["Open", "Investigating", "Resolved", "Blocked"]

def generate_incidents(filename="datasets/security_incidents.csv", count=50):
    base_time = datetime(2026, 12, 20, 8, 0, 0)
    rows = []

    for i in range(1, count + 1):
        inc_type, severity, desc = random.choice(INCIDENT_TYPES)
        timestamp = (base_time + timedelta(hours=random.randint(1, 140), minutes=random.randint(0, 59))).strftime("%Y-%m-%d %H:%M:%S")
        rows.append({
            "incident_id": f"I{i:03d}",
            "timestamp": timestamp,
            "incident_type": inc_type,
            "severity": severity,
            "source_ip": random.choice(SOURCE_IPS),
            "description": desc,
            "status": random.choice(STATUSES),
        })

    rows.sort(key=lambda x: x["timestamp"])

    with open(filename, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["incident_id", "timestamp", "incident_type", "severity", "source_ip", "description", "status"],
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Generated {count} incidents in {filename}")

if __name__ == "__main__":
    generate_incidents()