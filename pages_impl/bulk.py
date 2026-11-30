"""
pages_impl/bulk.py
Bulk email scanner page for PhishGuard Lab.
Author: Krish Khanna
"""

import io
import pandas as pd
import plotly.express as px
import streamlit as st

from core.database import save_scan
from core.report import make_csv
from core.risk_engine import analyze_email


def render():
    st.title("📂 Bulk Email Threat Scanner")
    st.markdown("Upload large CSV datasets containing emails to execute high-throughput threat screening.")
    st.markdown("---")

    uploaded_csv = st.file_uploader("Upload CSV file for batch scanning:", type=["csv"])

    if uploaded_csv is not None:
        try:
            df = pd.read_csv(uploaded_csv)
        except Exception as e:
            st.error(f"Error reading CSV file: {e}")
            return

        st.write(f"Loaded **{len(df)} rows** with columns: `{list(df.columns)}`")

        # Identify candidate text column
        text_cols = [c for c in df.columns if "text" in c.lower() or "body" in c.lower() or "email" in c.lower()]
        default_col_idx = df.columns.get_loc(text_cols[0]) if text_cols else 0

        target_col = st.selectbox("Select the column containing email text:", df.columns, index=default_col_idx)

        # Batch limit option
        max_rows = st.number_input(
            "Max rows to process (0 = all):",
            min_value=0,
            max_value=len(df),
            value=min(100, len(df)),
            step=25,
        )

        if st.button("🚀 Run Batch Scan", type="primary"):
            df_slice = df.head(max_rows) if max_rows > 0 else df
            total_items = len(df_slice)

            if total_items == 0:
                st.warning("No rows selected to scan.")
                return

            progress_bar = st.progress(0)
            status_text = st.empty()

            results = []
            for i, (_, row) in enumerate(df_slice.iterrows()):
                raw_text = str(row[target_col])
                if not raw_text.strip():
                    continue

                res = analyze_email(raw_text)
                preview = raw_text.replace("\n", " ").strip()[:100]
                save_scan(res, source="bulk_scanner", preview=preview)

                results.append({
                    "Index": i + 1,
                    "Preview": preview,
                    "Score": res["score"],
                    "Verdict": res["verdict"],
                    "URL Risk": res["breakdown"]["url"],
                    "Keyword Risk": res["breakdown"]["keyword"],
                    "Sender Risk": res["breakdown"]["sender"],
                    "ML Risk": res["breakdown"]["ml"],
                    "ML Probability": f"{res['ml_probability']:.1%}",
                })

                progress = (i + 1) / total_items
                progress_bar.progress(progress)
                status_text.text(f"Processed {i + 1}/{total_items} emails...")

            status_text.text("Batch scan completed!")
            progress_bar.empty()

            if not results:
                st.warning("No valid text rows were found to process.")
                return

            res_df = pd.DataFrame(results)

            st.markdown("### Scan Results Distribution")
            col1, col2 = st.columns([1, 1])

            with col1:
                verdict_counts = res_df["Verdict"].value_counts().reset_index()
                verdict_counts.columns = ["Verdict", "Count"]
                color_map = {
                    "SAFE": "#10b981",
                    "SUSPICIOUS": "#f59e0b",
                    "PHISHING": "#ef4444",
                }
                fig = px.pie(
                    verdict_counts,
                    names="Verdict",
                    values="Count",
                    color="Verdict",
                    color_discrete_map=color_map,
                    hole=0.4,
                    title="Threat Distribution Ratio",
                )
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#f8fafc")
                st.plotly_chart(fig, use_container_width=True)

            with col2:
                st.metric("Total Scanned", total_items)
                phish_count = len(res_df[res_df["Verdict"] == "PHISHING"])
                st.metric("Phishing Detected", phish_count)
                susp_count = len(res_df[res_df["Verdict"] == "SUSPICIOUS"])
                st.metric("Suspicious Flagged", susp_count)

            st.markdown("### Detailed Batch Results Table")
            st.dataframe(res_df, use_container_width=True)

            # Download CSV
            csv_bytes = make_csv(res_df)
            st.download_button(
                label="📥 Export Batch Results to CSV",
                data=csv_bytes,
                file_name="phishguard_bulk_scan_results.csv",
                mime="text/csv",
            )
