
import pandas as pd


def detect_threats(login_df, incident_df, access_df):

    alerts = []

    # 1. Brute Force Detection
    brute_force = login_df[
        login_df["failed_attempts"] >= 5
    ]

    for _, row in brute_force.iterrows():

        alerts.append({
            "Threat": "Brute Force Attack",
            "Username": row["username"],
            "Source": row["ip_address"],
            "Severity": "High",
            "Details": "Multiple failed login attempts"
        })

    # 2. Suspicious Login Detection
    suspicious = login_df[
        login_df["location"].str.lower() == "unknown"
    ]

    for _, row in suspicious.iterrows():

        alerts.append({
            "Threat": "Suspicious Login",
            "Username": row["username"],
            "Source": row["ip_address"],
            "Severity": "Medium",
            "Details": "Login activity from unknown location"
        })

    # 3. Unauthorized Access Detection
    denied = access_df[
        access_df["access_status"].str.lower() == "denied"
    ]

    for _, row in denied.iterrows():

        alerts.append({
            "Threat": "Unauthorized Access",
            "Username": row["username"],
            "Source": row["resource"],
            "Severity": "High",
            "Details": "Access request denied"
        })

    return pd.DataFrame(alerts)
