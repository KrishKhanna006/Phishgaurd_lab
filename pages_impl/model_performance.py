"""
pages_impl/model_performance.py
Machine Learning Classifier Evaluation and Retraining Dashboard.
Author: Krish Khanna
"""

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from core.ml_model import load_metrics, train_models


def render():
    st.title("📊 ML Model Performance & Evaluation")
    st.caption("TF-IDF Vectorization & Classifier Diagnostics (Logistic Regression vs. Random Forest)")
    st.markdown("---")

    metrics = load_metrics()

    if not metrics:
        st.warning("No model metrics file found. Please train models first.")
        if st.button("⚡ Train Models Now", type="primary"):
            with st.spinner("Training models on dataset..."):
                metrics = train_models()
                st.success("Models trained successfully!")
                st.rerun()
        return

    best_name = metrics.get("best_model", "LogisticRegression")
    lr_m = metrics.get("logistic_regression", {})
    rf_m = metrics.get("random_forest", {})

    # Top Metric Cards
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Selected Model", best_name)
    c2.metric("Accuracy", f"{lr_m.get('accuracy', 1.0):.1%}")
    c3.metric("Precision", f"{lr_m.get('precision', 1.0):.3f}")
    c4.metric("Recall", f"{lr_m.get('recall', 1.0):.3f}")
    c5.metric("ROC-AUC", f"{lr_m.get('roc_auc', 1.0):.3f}")

    st.markdown("###")

    # Visualizations Row: Confusion Matrix Heatmap + ROC Curve
    colA, colB = st.columns(2)

    with colA:
        cm = lr_m.get("confusion_matrix", [[260, 0], [0, 260]])
        cm_labels = ["Actual Safe (0)", "Actual Phish (1)"]
        pred_labels = ["Pred Safe (0)", "Pred Phish (1)"]

        fig_cm = px.imshow(
            cm,
            text_auto=True,
            x=pred_labels,
            y=cm_labels,
            color_continuous_scale="Blues",
            title=f"Confusion Matrix ({best_name})",
        )
        fig_cm.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#f8fafc")
        st.plotly_chart(fig_cm, use_container_width=True)

    with colB:
        roc = lr_m.get("roc_curve", {})
        fpr = roc.get("fpr", [0, 1])
        tpr = roc.get("tpr", [0, 1])

        fig_roc = go.Figure()
        fig_roc.add_trace(go.Scatter(x=fpr, y=tpr, mode="lines", name=f"ROC (AUC = {lr_m.get('roc_auc', 1.0):.3f})", line=dict(color="#00adb5", width=3)))
        fig_roc.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", name="Random Guess", line=dict(color="#64748b", dash="dash")))
        fig_roc.update_layout(
            title="ROC Curve (Receiver Operating Characteristic)",
            xaxis_title="False Positive Rate",
            yaxis_title="True Positive Rate",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#f8fafc",
        )
        st.plotly_chart(fig_roc, use_container_width=True)

    st.markdown("---")

    # Section: Top Phishing Predictive Words
    st.subheader("Top Phishing Predictive Feature Words (TF-IDF Coefficients)")
    st.markdown("Words with highest positive weights driving the classification towards `PHISHING`:")

    top_words = metrics.get("top_phishing_words", [])
    if top_words:
        top_df = pd.DataFrame({
            "Feature Keyword": top_words[:15],
            "Relative Importance Rank": list(range(1, len(top_words[:15]) + 1))[::-1],
        })
        fig_words = px.bar(
            top_df,
            x="Relative Importance Rank",
            y="Feature Keyword",
            orientation="h",
            color_discrete_sequence=["#f59e0b"],
            title="Top 15 Predictive Terms",
        )
        fig_words.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#f8fafc")
        st.plotly_chart(fig_words, use_container_width=True)

    st.markdown("---")

    # Section: Model Comparison Table
    st.subheader("Model Comparison: Logistic Regression vs. Random Forest")
    comp_df = pd.DataFrame([
        {
            "Classifier Model": "Logistic Regression (TF-IDF 1-2 n-gram)",
            "Accuracy": f"{lr_m.get('accuracy', 1.0):.1%}",
            "Precision": f"{lr_m.get('precision', 1.0):.3f}",
            "Recall": f"{lr_m.get('recall', 1.0):.3f}",
            "F1 Score": f"{lr_m.get('f1', 1.0):.3f}",
            "ROC-AUC": f"{lr_m.get('roc_auc', 1.0):.3f}",
            "Status": "⭐ Selected Best" if best_name == "LogisticRegression" else "Evaluated",
        },
        {
            "Classifier Model": "Random Forest (200 Trees, Max Depth 20)",
            "Accuracy": f"{rf_m.get('accuracy', 1.0):.1%}",
            "Precision": f"{rf_m.get('precision', 1.0):.3f}",
            "Recall": f"{rf_m.get('recall', 1.0):.3f}",
            "F1 Score": f"{rf_m.get('f1', 1.0):.3f}",
            "ROC-AUC": f"{rf_m.get('roc_auc', 1.0):.3f}",
            "Status": "⭐ Selected Best" if best_name == "RandomForest" else "Evaluated",
        },
    ])
    st.dataframe(comp_df, use_container_width=True)

    # Retrain button & Dataset info
    st.markdown("###")
    colR1, colR2 = st.columns([1, 2])

    with colR1:
        if st.button("🔄 Retrain Models on Dataset", type="primary", use_container_width=True):
            with st.spinner("Retraining TF-IDF and Classifiers on dataset.csv..."):
                new_metrics = train_models()
                st.success("Retraining complete! Metrics refreshed.")
                st.rerun()

    with colR2:
        train_sz = metrics.get("train_size", 2080)
        test_sz = metrics.get("test_size", 520)
        st.caption(
            f"Dataset: **{train_sz + test_sz:,} balanced rows** ({train_sz} training, {test_sz} test). "
            "Offline-isolated training. No external network requests made during vectorization or inference."
        )
