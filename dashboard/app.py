
import streamlit as st
import pandas as pd
import plotly.express as px
from pathlib import Path
from detector import detect_threats
from ai_agent import analyze_threats

# ----------------------------------
# PAGE CONFIGURATION
# ----------------------------------

st.set_page_config(
    page_title="SENTINEL-X | Cyber Defence",
    page_icon="🛡️",
    layout="wide"
)

# ----------------------------------
# LOAD DATASETS
# ----------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "datasets"

@st.cache_data
def load_data():
    login = pd.read_csv(DATA_DIR / "login_activity.csv")
    incidents = pd.read_csv(DATA_DIR / "security_incidents.csv")
    access = pd.read_csv(DATA_DIR / "access_control.csv")

    return login, incidents, access

try:
    login_df, incident_df, access_df = load_data()
except Exception as e:
    st.error(f"Dataset loading failed: {e}")
    st.stop()

# ----------------------------------
# SIDEBAR
# ----------------------------------

st.sidebar.title("🛡️ SENTINEL-X")
st.sidebar.caption("AI-Driven Cyber Defence System")

page = st.sidebar.radio(
    "Navigation",
    [
        "Security Overview",
        "Login Activity",
        "Security Incidents",
        "Access Control",
        "Threat Intelligence & Alerts"
    ]
)

st.sidebar.divider()
st.sidebar.success("Monitoring System Active")
st.sidebar.caption("Development Version 1.0")

# ----------------------------------
# SECURITY OVERVIEW
# ----------------------------------

if page == "Security Overview":

    st.title("🛡️ SENTINEL-X")
    st.subheader("Cybersecurity Monitoring Dashboard")

    st.write(
        "Centralized monitoring of login activities, "
        "security incidents and access control."
    )

    # Calculate metrics from CSV files

    total_events = (
        len(login_df) +
        len(incident_df) +
        len(access_df)
    )

    threats = len(incident_df)

    high_risk = incident_df[
        incident_df["severity"].isin(["High", "Critical"])
    ].shape[0]

    blocked = access_df[
        access_df["access_status"].str.lower() == "denied"
    ].shape[0]

    suspicious_logins = login_df[
        (login_df["status"].str.lower() == "failed") |
        (login_df["failed_attempts"] >= 5)
    ].shape[0]

    # Dashboard metrics

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Events", total_events)
    col2.metric("Threats Detected", threats)
    col3.metric("High Risk", high_risk)
    col4.metric("Blocked Access", blocked)

    st.divider()

    # Charts

    left, right = st.columns(2)

    with left:
        st.subheader("Security Incident Severity")

        severity_data = incident_df["severity"].value_counts()

        fig1 = px.pie(
            values=severity_data.values,
            names=severity_data.index,
            hole=0.5,
            title="Incident Distribution"
        )

        st.plotly_chart(fig1, use_container_width=True)

    with right:
        st.subheader("Login Activity")

        login_data = login_df["status"].value_counts()

        fig2 = px.bar(
            x=login_data.index,
            y=login_data.values,
            labels={
                "x": "Login Status",
                "y": "Number of Attempts"
            },
            title="Successful vs Failed Logins"
        )

        st.plotly_chart(fig2, use_container_width=True)

    st.divider()

    # Security alerts

    st.subheader("🚨 Security Alerts")

    st.metric("Suspicious Login Records", suspicious_logins)

    if suspicious_logins > 0:
        st.warning(
            f"{suspicious_logins} suspicious login records "
            "found in the dataset."
        )

    if blocked > 0:
        st.warning(
            f"{blocked} access requests were denied."
        )

    st.subheader("Recent Security Incidents")

    st.dataframe(
        incident_df,
        use_container_width=True,
        hide_index=True
    )

# ----------------------------------
# LOGIN ACTIVITY
# ----------------------------------

elif page == "Login Activity":

    st.title("Login Activity Monitoring")

    st.metric("Total Login Records", len(login_df))

    st.subheader("Login Records")

    st.dataframe(
        login_df,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Suspicious Login Attempts")

    suspicious = login_df[
        (login_df["status"].str.lower() == "failed") |
        (login_df["failed_attempts"] >= 5)
    ]

    st.dataframe(
        suspicious,
        use_container_width=True,
        hide_index=True
    )

# ----------------------------------
# SECURITY INCIDENTS
# ----------------------------------

elif page == "Security Incidents":

    st.title("Security Incident Management")

    severity_filter = st.selectbox(
        "Filter by Severity",
        ["All", "Critical", "High", "Medium", "Low"]
    )

    if severity_filter == "All":
        filtered = incident_df
    else:
        filtered = incident_df[
            incident_df["severity"] == severity_filter
        ]

    st.metric("Total Incidents", len(filtered))

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )

# ----------------------------------
# ACCESS CONTROL
# ----------------------------------

elif page == "Access Control":

    st.title("Zero Trust Access Monitoring")

    granted = (
        access_df["access_status"].str.lower() == "granted"
    ).sum()

    denied = (
        access_df["access_status"].str.lower() == "denied"
    ).sum()

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Requests", len(access_df))
    col2.metric("Granted Access", int(granted))
    col3.metric("Denied Access", int(denied))

    st.subheader("Access Control Records")

    st.dataframe(
        access_df,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Denied Access Requests")

    denied_df = access_df[
        access_df["access_status"].str.lower() == "denied"
    ]

    st.dataframe(
        denied_df,
        use_container_width=True,
        hide_index=True
    )

# ----------------------------------
# THREAT INTELLIGENCE & ALERTS
# ----------------------------------

elif page == "Threat Intelligence & Alerts":

    st.title("🚨 Threat Intelligence & Alerts")

    st.write(
        "Automated detection of suspicious "
        "cybersecurity activities."
    )

    # Run detection engine
    alerts_df = detect_threats(
        login_df,
        incident_df,
        access_df
    )

    # Display total alerts
    st.metric("Total Threat Alerts", len(alerts_df))

    if not alerts_df.empty:

        st.subheader("Detected Security Threats")

        st.dataframe(
            alerts_df,
            width="stretch",
            hide_index=True
        )

        st.subheader("Threat Severity Distribution")

        severity_counts = alerts_df["Severity"].value_counts()

        fig = px.bar(
            x=severity_counts.index,
            y=severity_counts.values,
            labels={
                "x": "Severity",
                "y": "Number of Alerts"
            },
            title="Detected Threats by Severity"
        )

        st.plotly_chart(fig, width="stretch")
                # AI-POWERED THREAT ANALYSIS
        st.divider()

        st.subheader("🤖 AI-Powered Threat Analysis")

        with st.spinner("AI Agent is analyzing security threats..."):

            ai_analysis_df = analyze_threats(alerts_df)

        if not ai_analysis_df.empty:

            st.success("AI Threat Analysis Completed!")

            st.metric(
                "Threats Analyzed",
                len(ai_analysis_df)
            )

            st.dataframe(
                ai_analysis_df,
                width="stretch",
                hide_index=True
            )

        else:
            st.info("No threats require AI analysis.")

    else:

        st.success("No threats detected!")
