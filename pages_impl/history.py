"""
pages_impl/history.py
Scan history and analytics page for PhishGuard Lab.
Author: Krish Khanna
"""

import pandas as pd
import plotly.express as px
import streamlit as st

from core.database import clear_history, get_history
from core.report import make_csv


def render():
    st.title("📜 Scan History & Security Log")
    st.markdown("Review historical scans, track verdict distributions, and analyze recurring threat patterns.")
    st.markdown("---")

    col_h1, col_h2 = st.columns([4, 1])
    with col_h2:
        if st.button("🗑️ Clear History", use_container_width=True):
            clear_history()
            st.success("Scan history cleared.")
            st.rerun()

    df = get_history(limit=500)

    if df.empty:
        st.info("No scans recorded in the database yet. Run scans using the Single Analyzer or Bulk Scanner!")
        return

    # Visual Analytics Row
    st.subheader("Historical Threat Trends")
    colA, colB = st.columns([1, 1])

    with colA:
        # Timeline of scans by verdict
        df_chart = df.copy()
        df_chart["Date"] = pd.to_datetime(df_chart["timestamp"]).dt.strftime("%Y-%m-%d %H:%M")
        color_map = {
            "SAFE": "#10b981",
            "SUSPICIOUS": "#f59e0b",
            "PHISHING": "#ef4444",
        }
        fig_time = px.histogram(
            df_chart,
            x="Date",
            color="verdict",
            color_discrete_map=color_map,
            barmode="group",
            title="Scan Activity Over Time",
        )
        fig_time.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#f8fafc")
        st.plotly_chart(fig_time, use_container_width=True)

    with colB:
        # Most common triggered reasons
        reasons_list = []
        for r_str in df["top_reasons"].dropna():
            for item in str(r_str).split(";"):
                clean = item.strip()
                if clean:
                    reasons_list.append(clean[:60])

        if reasons_list:
            reasons_df = pd.Series(reasons_list).value_counts().head(8).reset_index()
            reasons_df.columns = ["Threat Indicator", "Occurrences"]
            fig_reasons = px.bar(
                reasons_df,
                x="Occurrences",
                y="Threat Indicator",
                orientation="h",
                color_discrete_sequence=["#00adb5"],
                title="Top Recurring Threat Indicators",
            )
            fig_reasons.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#f8fafc")
            st.plotly_chart(fig_reasons, use_container_width=True)
        else:
            st.info("No reasons data available.")

    st.markdown("### Scan Log Records")
    display_cols = [
        "id", "timestamp", "source", "preview", "score", "verdict",
        "breakdown_url", "breakdown_keyword", "breakdown_sender", "breakdown_ml",
    ]
    st.dataframe(df[display_cols], use_container_width=True)

    # Export CSV Button
    csv_bytes = make_csv(df)
    st.download_button(
        label="📥 Export Full Audit Log to CSV",
        data=csv_bytes,
        file_name="phishguard_audit_log.csv",
        mime="text/csv",
    )
