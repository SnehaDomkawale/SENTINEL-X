
import pandas as pd


def analyze_threats(threat_df):

    if threat_df.empty:
        return pd.DataFrame()

    analysis_results = []

    for _, row in threat_df.iterrows():

        threat = str(row.get("Threat", "")).lower()
        severity = str(row.get("Severity", "")).lower()
        username = row.get("Username", "Unknown")
        source = row.get("Source", "Unknown")

        # Risk scoring
        if severity == "critical":
            risk_score = 95
        elif severity == "high":
            risk_score = 80
        elif severity == "medium":
            risk_score = 50
        else:
            risk_score = 20

        # Threat analysis
        if "brute force" in threat:
            explanation = (
                "Multiple failed login attempts indicate "
                "a possible password guessing attack."
            )
            recommendation = (
                "Temporarily restrict login attempts "
                "and enable multi-factor authentication."
            )

        elif "suspicious login" in threat:
            explanation = (
                "Login activity appears unusual and may "
                "indicate unauthorized account usage."
            )
            recommendation = (
                "Verify the user's identity and review "
                "the login location."
            )

        elif "unauthorized access" in threat:
            explanation = (
                "A user attempted to access a restricted resource."
            )
            recommendation = (
                "Deny the unauthorized request and review "
                "the user's permissions."
            )

        else:
            explanation = (
                "Unusual security activity requires further investigation."
            )
            recommendation = (
                "Review the event and monitor related activity."
            )

        # Generate analysis report
        analysis_results.append({
            "Threat": row.get("Threat", "Unknown"),
            "Username": username,
            "Source": source,
            "Severity": row.get("Severity", "Unknown"),
            "Risk Score": risk_score,
            "AI Analysis": explanation,
            "Recommended Action": recommendation
        })

    return pd.DataFrame(analysis_results)
