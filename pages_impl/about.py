"""
pages_impl/about.py
About page for PhishGuard Lab.
Author: Krish Khanna
"""

import streamlit as st


def render():
    st.title("ℹ️ About PhishGuard Lab")
    st.caption("AI-Powered Phishing Simulation and Detection Suite | Blue Team Defensive Engineering")
    st.markdown("---")

    # Author Card
    st.subheader("Project Leadership & Authorship")
    st.markdown(
        """
        * **Lead Security Engineer**: **Krish Khanna**
        * **Project Focus**: Defensive Cybersecurity (Blue Team), SOC Analytics, Machine Learning applied to Threat Detection.
        * **Design Philosophy**: 100% Offline-capable, zero external runtime telemetries, privacy-preserving email analysis.
        """
    )
    st.markdown("###")

    # Methodology
    st.subheader("Detection Methodology & Evaluation Architecture")
    st.markdown(
        """
        PhishGuard Lab employs a **defense-in-depth, 4-tier hybrid evaluation engine**:

        1. **Heuristic URL & Domain Analysis (Weight: 30%)**:
           - Analyzes host structure, raw IP addresses, subdomains (>3 levels), URL length (>75 chars), and suspicious TLDs (`.xyz`, `.top`, `.tk`, etc.).
           - Detects URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`), punycode (`xn--`), and anchor text vs. actual href mismatches.
           - Employs a custom pure-Python Levenshtein distance & character substitution engine (`0->o`, `1->l`, `rn->m`, `@->a`) to detect brand typosquatting.
        2. **NLP Keyword & Linguistic Intent Engine (Weight: 25%)**:
           - Scans for urgency, intimidation, credential solicitations, lottery/financial lures, and UPI/KYC/OTP requests.
           - Supports both English and Hinglish vernacular phrases with per-category caps to prevent keyword stuffing false-positives.
        3. **Sender & Behavioral Header Analyzer (Weight: 20%)**:
           - Inspects display name vs. domain mismatch, Reply-To discrepancies, freemail impersonations (`@gmail.com` claiming to be a bank), and `Authentication-Results` (SPF, DKIM, DMARC failures).
        4. **Machine Learning Classifier (Weight: 25%)**:
           - TF-IDF (1-2 n-grams, sublinear TF) trained on a curated 2,600-sample balanced dataset with Logistic Regression and Random Forest ensembles.
        """
    )

    st.markdown("###")

    # Scoring Scale Table
    st.subheader("Risk Scoring & Verdict Thresholds")
    st.markdown(
        """
        | Risk Score | Verdict | Threat Classification & SOC Action |
        | :---: | :---: | :--- |
        | **0 – 30** | <span style="color:#34d399; font-weight:bold;">SAFE</span> | Clean message. Adheres to normal business communication patterns. |
        | **31 – 60** | <span style="color:#fbbf24; font-weight:bold;">SUSPICIOUS</span> | Anomalies identified. Exercise caution; verify sender via out-of-band channels. |
        | **61 – 100** | <span style="color:#f87171; font-weight:bold;">PHISHING</span> | High-confidence malicious intent. Delete, quarantine, and escalate to Blue Team. |
        """,
        unsafe_allow_html=True,
    )

    st.markdown("###")

    # Limitations & Future Scope
    colL, colF = st.columns(2)
    with colL:
        st.subheader("Current Scope & Limitations")
        st.markdown(
            """
            * **Offline-Only**: Does not make live DNS lookups, WHOIS queries, or threat intel API calls at runtime to safeguard privacy and ensure offline operability.
            * **Attachment Sandbox**: Does not execute or deobfuscate malicious macros, PDFs, or executables in a sandbox environment (targeted for future expansion).
            """
        )

    with colF:
        st.subheader("Future Engineering Roadmap")
        st.markdown(
            """
            * **SIEM & SOAR Integration**: Automated webhook feeds into Splunk and Microsoft Sentinel.
            * **Browser & Mail Extensions**: Real-time Chrome/Edge and Outlook add-ins for in-client warnings.
            * **Active Sandbox Triage**: Dynamic analysis and safe detonation of suspect email attachments.
            """
        )

    st.markdown("###")

    # Ethics Note
    st.subheader("Ethical & Defensive Use Notice")
    st.info(
        "PhishGuard Lab is strictly built for defensive Blue Team analysis, security auditing, and educational simulations. "
        "It contains no automated outbound phishing dispatchers or offensive exploitation tooling. Use responsibly in compliance with organizational policies."
    )
