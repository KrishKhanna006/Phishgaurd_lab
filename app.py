"""
app.py
PhishGuard Lab: AI-Powered Phishing Simulation and Detection Lab.
Main Streamlit application entry point.
Author: Krish Khanna
"""

import streamlit as st

from pages_impl.about import render as render_about
from pages_impl.analyzer import render as render_analyzer
from pages_impl.bulk import render as render_bulk
from pages_impl.history import render as render_history
from pages_impl.home import render as render_home
from pages_impl.model_performance import render as render_model_performance
from pages_impl.quiz_page import render as render_awareness_quiz
from pages_impl.simulation_lab import render as render_simulation_lab
from pages_impl.style import inject_css

# Configure wide layout and page metadata
st.set_page_config(
    page_title="PhishGuard Lab | AI Phishing Detection & Simulation",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inject custom dark CSS styles
inject_css()

# Sidebar Navigation
with st.sidebar:
    st.markdown(
        """
        <div style="padding: 0.5rem 0 1rem 0;">
            <div style="font-size: 1.6rem; font-weight: 800; font-family: 'Poppins', sans-serif; color: #f8fafc; letter-spacing: -0.02em;">
                🛡️ PhishGuard <span style="color: #22d3ee;">Lab</span>
            </div>
            <div style="font-size: 0.85rem; color: #94a3b8; margin-top: 0.25rem; font-weight: 500;">
                Enterprise Security & Threat Intelligence
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown("---")

    nav_selection = st.radio(
        "Navigation",
        [
            "🏠 Home",
            "🔍 Email Analyzer",
            "📂 Bulk Scanner",
            "📜 Scan History",
            "🎯 Simulation Lab",
            "🧠 Awareness Quiz",
            "📊 Model Performance",
            "ℹ️ About",
        ],
        index=0,
    )

    st.markdown("---")
    st.markdown(
        """
        <div style="background: #111a2e; border: 1px solid #1e293b; border-radius: 10px; padding: 0.9rem; margin-top: 1rem;">
            <div style="font-size: 0.88rem; font-weight: 700; color: #f8fafc; margin-bottom: 0.2rem;">
                Developed by <span style="color: #22d3ee;">Krish Khanna</span>
            </div>
            <div style="font-size: 0.78rem; color: #94a3b8; line-height: 1.4;">
                Cybersecurity & Threat Detection
            </div>
            <div style="font-size: 0.72rem; color: #22c55e; margin-top: 0.5rem; font-weight: 600; display: flex; align-items: center; gap: 5px;">
                <span style="display:inline-block; width:7px; height:7px; background:#22c55e; border-radius:50%;"></span> Engine Active | v2.4.0
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# Page Dispatcher
if "Home" in nav_selection:
    render_home()
elif "Email Analyzer" in nav_selection:
    render_analyzer()
elif "Bulk Scanner" in nav_selection:
    render_bulk()
elif "Scan History" in nav_selection:
    render_history()
elif "Simulation Lab" in nav_selection:
    render_simulation_lab()
elif "Awareness Quiz" in nav_selection:
    render_awareness_quiz()
elif "Model Performance" in nav_selection:
    render_model_performance()
elif "About" in nav_selection:
    render_about()
