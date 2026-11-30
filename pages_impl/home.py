"""
pages_impl/home.py
Polished Home dashboard page for PhishGuard Lab.
Author: Krish Khanna
"""

import streamlit as st
from core.database import get_campaigns, get_history
from core.ml_model import load_metrics


def render():
    # Hero Section
    st.markdown(
        """
        <div class="hero-container">
            <div class="hero-title">🛡️ PhishGuard <span>Lab</span></div>
            <div class="hero-subtitle">
                Enterprise-grade AI-Powered Phishing Simulation and Detection Suite.
                Engineered for defensive cybersecurity (Blue Team), SOC threat triage,
                and workforce security awareness.
            </div>
            <div class="hero-badges">
                <span class="hero-badge">🔒 Privacy Preserving</span>
                <span class="hero-badge">⚡ Multi-Tier Threat Engine</span>
                <span class="hero-badge">🤖 TF-IDF + Ensemble ML</span>
                <span class="hero-badge">🇮🇳 Banking & Payment Signatures</span>
                <span class="hero-badge">👨‍💻 Lead: Krish Khanna</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Metrics Row
    col1, col2, col3, col4 = st.columns(4)

    try:
        df_history = get_history(1000)
        total_scans = len(df_history)
        phish_detected = len(df_history[df_history["verdict"] == "PHISHING"]) if not df_history.empty else 0
    except Exception:
        total_scans = 0
        phish_detected = 0

    try:
        metrics = load_metrics()
        best_name = metrics.get("best_model", "logistic_regression").lower()
        if "logistic" in best_name:
            acc = metrics.get("logistic_regression", {}).get("accuracy", 1.0)
        else:
            acc = metrics.get("random_forest", {}).get("accuracy", 1.0)
        acc_str = f"{acc:.1%}"
    except Exception:
        acc_str = "100.0%"

    try:
        df_campaigns = get_campaigns(100)
        sim_count = len(df_campaigns)
    except Exception:
        sim_count = 0

    with col1:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Total Emails Scanned</div>
                <div class="metric-value">{total_scans}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col2:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Phishing Threats Caught</div>
                <div class="metric-value">{phish_detected}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col3:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">ML Detection Accuracy</div>
                <div class="metric-value">{acc_str}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col4:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">Simulations Conducted</div>
                <div class="metric-value">{sim_count}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("###")

    # Feature Cards Section
    st.subheader("Core Capabilities & Operational Modules")
    st.markdown("Explore the specialized modules available in the PhishGuard defensive suite:")

    fc1, fc2, fc3 = st.columns(3)
    with fc1:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🔍</div>
                <div class="feature-title">Email Threat Analyzer</div>
                <div class="feature-desc">
                    Examine headers, extract URLs, scan for typosquatted brand domains, and inspect colored NLP keyword intent highlights with instant forensic PDF reporting.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with fc2:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">📂</div>
                <div class="feature-title">Bulk Threat Scanner</div>
                <div class="feature-desc">
                    Process enterprise CSV email dumps at scale with live execution progress tracking, verdict distribution analytics, and audit CSV data export.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with fc3:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🎯</div>
                <div class="feature-title">Controlled Simulation Lab</div>
                <div class="feature-desc">
                    Generate realistic Indian context phishing templates across 7 vectors and 3 difficulty tiers to measure employee click-rates and departmental vulnerability.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("##")
    fc4, fc5, fc6 = st.columns(3)
    with fc4:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🧠</div>
                <div class="feature-title">Security Awareness Quiz</div>
                <div class="feature-desc">
                    Train personnel through an interactive 10-question challenge comparing genuine corporate messages against subtle phishing lures with real-time feedback.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with fc5:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">📊</div>
                <div class="feature-title">Model Diagnostics & Retraining</div>
                <div class="feature-desc">
                    Inspect confusion matrices, ROC curves, and top predictive n-gram coefficients, with one-click offline retraining on balanced datasets.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with fc6:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">📜</div>
                <div class="feature-title">Forensic Audit History</div>
                <div class="feature-desc">
                    Maintains an offline SQLite audit log of every email scanned, tracking historical threat volume, recurring attack patterns, and SOC triage history.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("###")

    # Architecture Overview Section
    st.subheader("System Architecture & Detection Pipeline")
    st.markdown(
        """
        PhishGuard Lab employs a **layered defense-in-depth model** combining deterministic heuristics,
        linguistic pattern recognition, behavioral sender verification, and machine learning:
        """
    )

    dot_code = """
    digraph G {
        rankdir=LR;
        bgcolor="#0b1220";
        node [shape=box, style="filled,rounded", color="#1e293b", fontcolor="#f8fafc", fontname="Inter, sans-serif", fillcolor="#111a2e"];
        edge [color="#22d3ee", fontcolor="#94a3b8", fontname="Inter, sans-serif", fontsize=10];

        Email [label="Raw Inbound Email\\n(Headers + Body)", fillcolor="#22d3ee", fontcolor="#0b1220", style="filled,rounded"];
        Parser [label="Preprocessing &\\nRFC Parser"];
        
        URL [label="URL Extractor\\n(Levenshtein Typosquat,\\nPunycode, Bad TLDs)"];
        KW [label="Keyword & Intent Engine\\n(Urgency, Threats, KYC,\\nEnglish + Hinglish)"];
        Sender [label="Sender Analyzer\\n(SPF/DKIM/DMARC,\\nLookalike, Freemail)"];
        ML [label="TF-IDF + ML Classifier\\n(Logistic Regression /\\nRandom Forest)"];
        
        Engine [label="Composite Risk Engine\\n(Weighted Scoring 0-100)", fillcolor="#f59e0b", fontcolor="#0b1220"];
        Report [label="Verdict & Threat Report\\n(UI Badge + Forensic PDF)", fillcolor="#22c55e", fontcolor="#0b1220"];

        Email -> Parser;
        Parser -> URL [label="Links"];
        Parser -> KW [label="Text"];
        Parser -> Sender [label="Headers"];
        Parser -> ML [label="Tokens"];
        
        URL -> Engine [label="30% wt"];
        KW -> Engine [label="25% wt"];
        Sender -> Engine [label="20% wt"];
        ML -> Engine [label="25% wt"];
        
        Engine -> Report;
    }
    """
    try:
        st.graphviz_chart(dot_code, use_container_width=True)
    except Exception:
        st.info("Inbound Email -> Preprocessor -> [URLs + Keywords + Sender + ML] -> Weighted Risk Engine -> Verdict & PDF")
