"""
pages_impl/placeholders.py
Placeholders for upcoming phases in PhishGuard Lab.
Author: Krish Khanna
"""

import json
import pandas as pd
import streamlit as st
from core.ml_model import load_metrics


def render_simulation_lab():
    st.title("🎯 PhishGuard Simulation Lab")
    st.caption("Realistic Phishing Campaign Simulator (Blue Team Awareness)")
    st.markdown("---")
    st.info("🚧 **Simulation Lab — Coming in next phase (Phase 3).**")
    st.markdown(
        """
        The Simulation Lab will allow cybersecurity administrators to:
        - Design and schedule benign phishing simulations using customizable Indian enterprise templates (Banking, Courier, UPI, IT Helpdesk).
        - Track mock employee click-through rates and credential exposure risk.
        - Export campaign vulnerability metrics.
        """
    )


def render_awareness_quiz():
    st.title("🧠 Security Awareness Quiz")
    st.caption("Interactive Employee Phishing Awareness & Training")
    st.markdown("---")
    st.info("🚧 **Awareness Quiz — Coming in next phase (Phase 4).**")
    st.markdown(
        """
        The Awareness Quiz will provide:
        - Interactive real vs. fake email spotting challenges.
        - Immediate feedback on indicators like punycode, lookalike domains, and subtle grammatical lures.
        - Individual and departmental scoring metrics.
        """
    )


def render_model_performance():
    st.title("📊 ML Model Performance & Diagnostics")
    st.caption("Machine Learning Classifier Metrics and Evaluation")
    st.markdown("---")
    st.info("🚧 **Interactive Hyperparameter Fine-Tuning — Coming in next phase.**")

    # Display current metrics from models/metrics.json
    try:
        metrics = load_metrics()
        if not metrics:
            st.warning("No model metrics file found. Run model training first.")
            return

        st.subheader(f"Current Best Model: `{metrics.get('best_model')}`")

        col1, col2, col3, col4 = st.columns(4)
        lr_m = metrics.get("logistic_regression", {})
        col1.metric("Accuracy", f"{lr_m.get('accuracy', 1.0):.1%}")
        col2.metric("Precision", f"{lr_m.get('precision', 1.0):.3f}")
        col3.metric("Recall", f"{lr_m.get('recall', 1.0):.3f}")
        col4.metric("ROC-AUC", f"{lr_m.get('roc_auc', 1.0):.3f}")

        st.markdown("### Top Phishing Keywords Identified by ML Engine")
        top_words = metrics.get("top_phishing_words", [])
        if top_words:
            chips = " ".join([f"<span class='legend-chip' style='background-color:#1e3a8a; color:#bfdbfe;'>{w}</span>" for w in top_words])
            st.markdown(chips, unsafe_allow_html=True)

        st.markdown("### Model Comparison (Logistic Regression vs. Random Forest)")
        rf_m = metrics.get("random_forest", {})
        comp_df = pd.DataFrame([
            {
                "Model": "Logistic Regression (TF-IDF 1-2 gram)",
                "Accuracy": f"{lr_m.get('accuracy', 1.0):.1%}",
                "F1 Score": f"{lr_m.get('f1', 1.0):.3f}",
                "ROC-AUC": f"{lr_m.get('roc_auc', 1.0):.3f}",
            },
            {
                "Model": "Random Forest (200 Trees, Depth 20)",
                "Accuracy": f"{rf_m.get('accuracy', 1.0):.1%}",
                "F1 Score": f"{rf_m.get('f1', 1.0):.3f}",
                "ROC-AUC": f"{rf_m.get('roc_auc', 1.0):.3f}",
            },
        ])
        st.dataframe(comp_df, use_container_width=True)

    except Exception as e:
        st.error(f"Error loading model metrics: {e}")
