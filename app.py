import sqlite3
import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="Mini SIEM Dashboard", page_icon="#", layout="wide"
)

DB_PATH = "siem_events.db"


def load_data() -> pd.DataFrame:
    try:
        conn = sqlite3.connect(DB_PATH)
        query = """
            SELECT id, timestamp, ip_address, attempts, attack_type,
                   COALESCE(severity, 'MEDIUM') AS severity
            FROM alerts
            ORDER BY timestamp DESC
        """
        df = pd.read_sql_query(query, conn)
        conn.close()

        if not df.empty:
            df["timestamp"] = pd.to_datetime(df["timestamp"])
        return df
    except Exception as e:
        st.error(
            f"Error connecting to database: {e}. Make sure you run main.py first"
        )
        return pd.DataFrame()


col_title, col_refresh = st.columns([4, 1])
with col_title:
    st.title("Mini SIEM & Threat Detection Dashboard")
    st.caption("Real-time log analysis and anomaly monitoring dashboard")

with col_refresh:
    st.write("")
    if st.button("Update data", use_container_width=True):
        st.rerun()

df = load_data()

if df.empty:
    st.warning("There are no warnings in the database yet")
else:
    st.divider()

    total_alerts = len(df)
    unique_ips = df["ip_address"].nunique()
    total_attempts = int(df["attempts"].sum())
    top_attacker = df["ip_address"].mode()[0]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric(label="Total Alerts", total_alerts)
    m2.metric(label="Suspicious IPs", unique_ips)
    m3.metric(label="Total Failed Attempts", total_attempts)
    m4.metric(label="Top Attacker IP", top_attacker)

    st.divider()

    g1, g2 = st.columns(2)

    with g1:
        st.subheader("Top Attacker IP Addresses")
        ip_counts = (
            df.groupby("ip_address")["attempts"]
            .sum()
            .sort_values(ascending=False)
            .head(10)
        )
        st.bar_chart(ip_counts)

    with g2:
        st.subheader("Distribution by attack type")
        attack_type_counts = df["attack_type"].value_counts()
        st.bar_chart(attack_type_counts)

    st.divider()
    st.subheader("Alert History")

    f1, f2, f3 = st.columns([2, 1, 1])
    with f1:
        search_ip = st.text_input("Search by IP address:", "")
    with f2:
        severities = ["ALL"] + sorted(df["severity"].unique().tolist())
        selected_sev = st.selectbox("Severity:", severities)
    with f3:
        types = ["ALL"] + sorted(df["attack_type"].unique().tolist())
        selected_type = st.selectbox("Attack Type:", types)

    filtered_df = df.copy()
    if search_ip:
        filtered_df = filtered_df[
            filtered_df["ip_address"].str.contains(search_ip, case=False, na=False)
        ]

    st.dataframe(
        filtered_df,
        column_config={
            "id": "ID",
            "timestamp": st.column_config.DatetimeColumn(
                "Time", format="YYYY-MM-DD HH-mm:ss"
            ),
            "ip_address": "IP Address",
            "attempts": "Attempts",
            "attack_type": "Attack Type",
            "severity": "Severity"
        },
        use_container_width=True,
        hide_index=True,
    )

    csv_data = filtered_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download filtered alerts (CSV)",
        data=csv_data,
        file_name="siem_alerts.csv",
        mime="text/csv",
    )