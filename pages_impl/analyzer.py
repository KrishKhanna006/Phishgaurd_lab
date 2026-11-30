"""
pages_impl/analyzer.py
Email Analyzer page for PhishGuard Lab.
Author: Krish Khanna
"""

import html
import random
import re
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.database import save_scan
from core.report import make_pdf_report
from core.risk_engine import analyze_email

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_SAMPLE_DIR = _PROJECT_ROOT / "sample_emails"

# Category color mapping for highlighting
_CAT_COLORS = {
    "urgency": ("#7f1d1d", "#fecaca"),
    "threat": ("#831843", "#fbcfe8"),
    "credential_request": ("#581c87", "#e9d5ff"),
    "financial_lure": ("#713f12", "#fef08a"),
    "generic_greeting": ("#1e3a8a", "#bfdbfe"),
    "impersonation": ("#14532d", "#bbf7d0"),
    "otp_kyc_payment": ("#7c2d12", "#fed7aa"),
}


def _highlight_keywords(text: str, keywords: list) -> str:
    """Return HTML with keywords wrapped in colored spans."""
    if not text or not keywords:
        return f"<pre style='white-space: pre-wrap; font-family: monospace;'>{html.escape(text)}</pre>"

    # Sort matches by start position descending to avoid index shifting
    sorted_matches = sorted(keywords, key=lambda m: m.get("start", 0), reverse=True)
    
    # Use non-overlapping spans
    text_chars = list(text)
    for m in sorted_matches:
        start = m.get("start", 0)
        end = m.get("end", 0)
        cat = m.get("category", "")
        bg, fg = _CAT_COLORS.get(cat, ("#334155", "#f8fafc"))
        
        if 0 <= start < end <= len(text_chars):
            target = "".join(text_chars[start:end])
            span = f"<span style='background-color:{bg}; color:{fg}; padding:2px 5px; border-radius:4px; font-weight:600;' title='Category: {cat}'>{html.escape(target)}</span>"
            text_chars[start:end] = [span]

    html_content = "".join(text_chars)
    return f"<div style='white-space: pre-wrap; font-family: monospace; line-height: 1.6; background-color: #1e293b; padding: 15px; border-radius: 8px; border: 1px solid #334155;'>{html_content}</div>"


def _build_gauge_chart(score: int, verdict: str) -> go.Figure:
    """Build a circular gauge chart for the threat score."""
    if verdict == "PHISHING":
        bar_color = "#ef4444"
    elif verdict == "SUSPICIOUS":
        bar_color = "#f59e0b"
    else:
        bar_color = "#10b981"

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            domain={"x": [0, 1], "y": [0, 1]},
            title={"text": "Threat Risk Index", "font": {"size": 18, "color": "#f8fafc"}},
            number={"suffix": "/100", "font": {"size": 28, "color": bar_color}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#94a3b8"},
                "bar": {"color": bar_color, "thickness": 0.28},
                "bgcolor": "#1e293b",
                "borderwidth": 1,
                "bordercolor": "#334155",
                "steps": [
                    {"range": [0, 30], "color": "rgba(16, 185, 129, 0.15)"},
                    {"range": [30, 60], "color": "rgba(245, 158, 11, 0.15)"},
                    {"range": [60, 100], "color": "rgba(239, 68, 68, 0.15)"},
                ],
                "threshold": {
                    "line": {"color": "#f8fafc", "width": 3},
                    "thickness": 0.8,
                    "value": score,
                },
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=260,
        margin={"t": 35, "b": 10, "l": 25, "r": 25},
    )
    return fig


def _build_breakdown_chart(breakdown: dict) -> go.Figure:
    """Build a horizontal bar chart showing component scores."""
    categories = ["URL Analysis", "Keyword Match", "Sender Check", "ML Classifier"]
    scores = [
        breakdown.get("url", 0),
        breakdown.get("keyword", 0),
        breakdown.get("sender", 0),
        breakdown.get("ml", 0),
    ]
    max_scores = [40, 35, 30, 40]

    fig = go.Figure()
    fig.add_trace(
        go.Bar(
            y=categories,
            x=scores,
            orientation="h",
            marker=dict(color="#00adb5"),
            text=[f"{s}/{m}" for s, m in zip(scores, max_scores)],
            textposition="auto",
        )
    )
    fig.update_layout(
        title="Component Risk Breakdown",
        title_font=dict(color="#f8fafc", size=15),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=260,
        margin={"t": 40, "b": 10, "l": 20, "r": 20},
        xaxis=dict(
            range=[0, 45],
            gridcolor="#334155",
            tickfont=dict(color="#94a3b8"),
        ),
        yaxis=dict(tickfont=dict(color="#f8fafc")),
    )
    return fig


def render():
    st.title("🔍 Single Email Threat Analyzer")
    st.markdown("Inspect email headers, content vectors, URL redirects, and NLP patterns for phishing signatures.")
    st.markdown("---")

    # Initialize session state for input fields
    if "email_input" not in st.session_state:
        st.session_state["email_input"] = ""
    if "sender_input" not in st.session_state:
        st.session_state["sender_input"] = ""
    if "subject_input" not in st.session_state:
        st.session_state["subject_input"] = ""

    # Sample loader buttons
    col_btn1, col_btn2, col_clear = st.columns([1.5, 1.5, 3])
    with col_btn1:
        if st.button("🟢 Load Sample Safe Email", use_container_width=True):
            safe_files = list(_SAMPLE_DIR.glob("safe_*.txt"))
            if safe_files:
                sample_text = random.choice(safe_files).read_text(encoding="utf-8")
                st.session_state["email_input"] = sample_text
                st.rerun()

    with col_btn2:
        if st.button("🔴 Load Sample Phishing Email", use_container_width=True):
            phish_files = list(_SAMPLE_DIR.glob("phish_*.txt"))
            if phish_files:
                sample_text = random.choice(phish_files).read_text(encoding="utf-8")
                st.session_state["email_input"] = sample_text
                st.rerun()

    with col_clear:
        if st.button("Clear Inputs", use_container_width=False):
            st.session_state["email_input"] = ""
            st.session_state["sender_input"] = ""
            st.session_state["subject_input"] = ""
            st.rerun()

    # Optional file uploader (.txt, .eml)
    uploaded_file = st.file_uploader("Or upload an email file (.txt or .eml):", type=["txt", "eml"])
    if uploaded_file is not None:
        try:
            file_bytes = uploaded_file.read()
            # Handle max size limit gracefully
            if len(file_bytes) > 5 * 1024 * 1024:
                st.error("Uploaded file exceeds 5MB size limit.")
            else:
                file_text = file_bytes.decode("utf-8", errors="replace")
                st.session_state["email_input"] = file_text
        except Exception as e:
            st.error(f"Error reading file: {e}")

    # Optional header overrides
    col_s1, col_s2 = st.columns(2)
    with col_s1:
        sender_override = st.text_input(
            "Sender Email (Optional From: address override):",
            value=st.session_state["sender_input"],
            placeholder="e.g. security-update@sbi-bank.xyz",
        )
    with col_s2:
        subject_override = st.text_input(
            "Subject Line (Optional Subject override):",
            value=st.session_state["subject_input"],
            placeholder="e.g. URGENT: Complete KYC Verification Within 24 Hours",
        )

    # Main text area
    raw_email_text = st.text_area(
        "Raw Email Content (Full headers or body text):",
        value=st.session_state["email_input"],
        height=220,
        placeholder="Paste full raw email here (including headers or body only)...",
    )

    analyze_clicked = st.button("⚡ Analyze Threat Risk", type="primary", use_container_width=True)

    if analyze_clicked:
        # Handle empty input
        if not raw_email_text or not raw_email_text.strip():
            st.warning("Please enter email text or load a sample email before analyzing.")
            return

        # Handle huge input (>200k characters)
        if len(raw_email_text) > 200_000:
            st.warning(f"Large email detected ({len(raw_email_text):,} characters). Truncating to 200,000 characters for analysis.")
            raw_email_text = raw_email_text[:200_000]

        with st.spinner("Analyzing threat indicators across URL, NLP, Sender & ML models..."):
            result = analyze_email(
                raw_email_text,
                sender=sender_override.strip(),
                subject=subject_override.strip(),
            )
            # Save scan to database
            preview_snippet = raw_email_text.strip().replace("\n", " ")[:120]
            save_scan(result, source="Email Analyzer", preview=preview_snippet)

        st.markdown("---")

        # Top row: Verdict Badge & Key Metrics
        score = result["score"]
        verdict = result["verdict"]
        ml_prob = result["ml_probability"]

        if verdict == "PHISHING":
            badge_html = f'<div class="badge-phishing">⚠️ VERDICT: PHISHING (CRITICAL THREAT)</div>'
        elif verdict == "SUSPICIOUS":
            badge_html = f'<div class="badge-suspicious">⚡ VERDICT: SUSPICIOUS (ANOMALIES DETECTED)</div>'
        else:
            badge_html = f'<div class="badge-safe">🛡️ VERDICT: SAFE (NO ANOMALIES FOUND)</div>'

        st.markdown(badge_html, unsafe_allow_html=True)
        st.markdown("###")

        # Two columns: Gauge & Breakdown Bar Chart
        col_c1, col_c2 = st.columns([1, 1])
        with col_c1:
            st.plotly_chart(_build_gauge_chart(score, verdict), use_container_width=True)
        with col_c2:
            st.plotly_chart(_build_breakdown_chart(result["breakdown"]), use_container_width=True)

        # Recommended Action Box
        action_msg = result.get("action", "")
        if verdict == "PHISHING":
            st.error(f"**Recommended Action**: {action_msg}")
        elif verdict == "SUSPICIOUS":
            st.warning(f"**Recommended Action**: {action_msg}")
        else:
            st.success(f"**Recommended Action**: {action_msg}")

        # PDF Download Button
        pdf_bytes = make_pdf_report(result, email_text=raw_email_text)
        st.download_button(
            label="📄 Download Forensic PDF Security Report",
            data=pdf_bytes,
            file_name=f"phishguard_report_{verdict.lower()}_{score}.pdf",
            mime="application/pdf",
        )

        st.markdown("---")

        # Section: Triggered Reasons List
        st.subheader("🚩 Why Was This Flagged?")
        reasons = result.get("reasons", [])
        if reasons:
            for r in reasons:
                pts = r.get("points", 0)
                reason_text = r.get("reason", "")
                st.markdown(f"- **[+{pts} pts]** {reason_text}")
        else:
            st.info("No risk indicators triggered. Email adheres to safe patterns.")

        st.markdown("###")

        # Section: URL Table
        st.subheader("🔗 Extracted URLs & Threat Flags")
        urls = result.get("urls", [])
        if urls:
            url_rows = []
            for u in urls:
                url_rows.append({
                    "Destination URL": u.get("url", ""),
                    "Detected Flags": ", ".join(u.get("flags", [])) or "None (Clean)",
                    "Points": u.get("points", 0),
                })
            st.dataframe(pd.DataFrame(url_rows), use_container_width=True)
        else:
            st.info("No URLs found in email body.")

        st.markdown("###")

        # Section: Highlighted Email Text & Category Legend
        st.subheader("📝 Content Inspection & Keyword Highlighting")
        st.caption("Colored tags mark phrases identified by linguistic and intent heuristics:")

        # Render Legend Chips
        legend_html = "<div>"
        for cat, (bg, fg) in _CAT_COLORS.items():
            label = cat.replace("_", " ").title()
            legend_html += f"<span class='legend-chip' style='background-color:{bg}; color:{fg};'>{label}</span>"
        legend_html += "</div>"
        st.markdown(legend_html, unsafe_allow_html=True)
        st.markdown("##")

        # Render Highlighted Body
        keywords_matches = result.get("keywords", [])
        highlighted_view = _highlight_keywords(raw_email_text, keywords_matches)
        st.markdown(highlighted_view, unsafe_allow_html=True)
