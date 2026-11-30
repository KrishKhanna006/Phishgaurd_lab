"""
pages_impl/simulation_lab.py
Phishing Simulation Lab page for PhishGuard Lab.
Author: Krish Khanna

SAFETY NOTE:
Simulation is strictly for testing and employee awareness.
All templates use non-routable, reserved test domains (.invalid, .test, .example).
No live outbound network or SMTP traffic is permitted.
"""

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from core.risk_engine import analyze_email
from simulation.campaign import run_campaign
from simulation.generator import generate_emails


def render():
    st.title("🎯 PhishGuard Simulation Lab")
    st.caption("Controlled Phishing Attack Simulation & Employee Vulnerability Assessment (Blue Team)")

    # Strict Safety Banner
    st.warning(
        "⚠️ **SIMULATION ENVIRONMENT ONLY** — No real emails are sent or received. "
        "All domains strictly use non-routable reserved domains per RFC 2606 (`.test`, `.example`, `.invalid`). "
        "Designed exclusively for defensive training and SOC detection evaluation."
    )
    st.markdown("---")

    tab1, tab2 = st.tabs(["📧 Template Generator & Detection Testing", "📊 Enterprise Awareness Campaign"])

    # -----------------------------------------------------------------------
    # TAB 1: Template Generator & Detector Validation
    # -----------------------------------------------------------------------
    with tab1:
        st.subheader("1. Generate Scenario-Based Phishing Templates")
        st.markdown("Select an Indian threat vector template and difficulty tier to test the detection engine.")

        col1, col2, col3 = st.columns([2, 1.5, 1])

        template_options = {
            "bank_alert": "Bank Alert / Account Suspension",
            "courier_failure": "Courier / Package Delivery Issue",
            "password_reset": "Password / SSO Credential Expiration",
            "kyc_update": "Mandatory KYC / Aadhaar Verification",
            "lottery_reward": "Reward Points / Festive Lottery Lure",
            "it_helpdesk": "Corporate IT Helpdesk / VPN Notice",
            "upi_payment": "UPI / Payment Remittance Dispute",
        }

        with col1:
            selected_template = st.selectbox(
                "Threat Scenario Template:",
                options=list(template_options.keys()),
                format_func=lambda k: template_options[k],
            )

        with col2:
            selected_difficulty = st.select_slider(
                "Difficulty Tier:",
                options=["easy", "medium", "hard"],
                value="medium",
                help="Easy: Obvious typos and extreme urgency. Hard: Clean corporate language and subtle spoofing.",
            )

        with col3:
            num_emails = st.number_input("Number of Emails:", min_value=1, max_value=10, value=3)

        if st.button("✨ Generate Simulation Emails", type="primary"):
            st.session_state["sim_emails"] = generate_emails(
                template=selected_template,
                difficulty=selected_difficulty,
                n=num_emails,
            )
            st.session_state["sim_detection_results"] = None

        # Display generated emails
        sim_emails = st.session_state.get("sim_emails", [])
        if sim_emails:
            st.markdown("### Generated Training Emails")
            for idx, item in enumerate(sim_emails):
                with st.expander(f"✉️ Email #{idx + 1}: {item['subject']}", expanded=(idx == 0)):
                    st.markdown(f"**Sender**: `{item['sender']}`")
                    st.markdown(f"**Template**: `{item['template']}` | **Difficulty**: `{item['difficulty'].upper()}`")
                    st.text_area(f"Body Content #{idx + 1}", value=item["body"], height=160, key=f"sim_body_{idx}", disabled=True)

                    st.markdown("**Identified Red Flags:**")
                    for rf in item["red_flags"]:
                        st.markdown(f"- 🚩 {rf}")

            st.markdown("---")
            st.subheader("2. Validate Detection Engine on Simulated Lures")
            st.markdown("Run the PhishGuard heuristic & ML engine against these generated emails to measure catch rate:")

            if st.button("🛡️ Run Detector on Generated Emails", use_container_width=True):
                with st.spinner("Analyzing generated simulation emails..."):
                    eval_results = []
                    for e in sim_emails:
                        raw = f"From: {e['sender']}\nSubject: {e['subject']}\n\n{e['body']}"
                        res = analyze_email(raw)
                        is_caught = res["verdict"] in ("PHISHING", "SUSPICIOUS")
                        eval_results.append({
                            "Subject": e["subject"][:45] + "...",
                            "Sender Domain": e["sender"].split("@")[-1],
                            "Threat Score": res["score"],
                            "Engine Verdict": res["verdict"],
                            "Expected": "PHISHING",
                            "Detected?": "✅ Caught" if is_caught else "❌ Missed",
                        })
                    st.session_state["sim_detection_results"] = eval_results

            det_results = st.session_state.get("sim_detection_results", None)
            if det_results:
                df_eval = pd.DataFrame(det_results)
                caught_count = sum(1 for r in det_results if "Caught" in r["Detected?"])
                total_count = len(det_results)
                catch_rate = (caught_count / total_count) * 100 if total_count > 0 else 0

                c1, c2, c3 = st.columns(3)
                c1.metric("Emails Evaluated", total_count)
                c2.metric("Threats Flagged", caught_count)
                c3.metric("Detection Catch Rate", f"{catch_rate:.0f}%")

                st.dataframe(df_eval, use_container_width=True)

    # -----------------------------------------------------------------------
    # TAB 2: Enterprise Phishing Awareness Campaign
    # -----------------------------------------------------------------------
    with tab2:
        st.subheader("Simulate Enterprise Phishing Campaign")
        st.markdown(
            "Simulate employee vulnerability metrics across departments to prioritize cybersecurity training."
        )

        colA, colB = st.columns([1, 1])

        with colA:
            n_emp = st.slider("Simulated Employees:", min_value=20, max_value=500, value=150, step=10)
            camp_diff = st.selectbox("Campaign Difficulty Level:", ["easy", "medium", "hard"], index=1)
            selected_depts = st.multiselect(
                "Participating Departments:",
                ["Finance", "IT / Engineering", "Human Resources", "Sales & Marketing", "Operations", "Legal & Compliance"],
                default=["Finance", "IT / Engineering", "Human Resources", "Operations"],
            )

        with colB:
            base_click = st.slider("Baseline Click Probability (Lure Vulnerability):", 0.05, 0.60, 0.22, 0.01)
            base_report = st.slider("Baseline SOC Report Probability (Employee Vigilance):", 0.05, 0.70, 0.35, 0.01)

        if st.button("🚀 Execute Simulated Campaign", type="primary"):
            if not selected_depts:
                st.warning("Please select at least one participating department.")
            else:
                with st.spinner("Simulating organizational click and reporting behaviors..."):
                    camp_result = run_campaign(
                        n_employees=n_emp,
                        departments=selected_depts,
                        click_rate=base_click,
                        report_rate=base_report,
                        difficulty=camp_diff,
                    )
                    st.session_state["campaign_result"] = camp_result

        camp_res = st.session_state.get("campaign_result", None)
        if camp_res:
            st.markdown("---")
            st.markdown(f"### Campaign Outcomes Summary (Ref ID: #{camp_res.get('campaign_id', 0)})")

            stats = camp_res["overall_stats"]
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Employees Targeted", camp_res["total_employees"])
            m2.metric("Vulnerable Clicks", f"{stats['clicked']} ({stats['click_rate']}%)")
            m3.metric("Reported to SOC", f"{stats['reported']} ({stats['report_rate']}%)")
            m4.metric("Safely Ignored", f"{stats['ignored']} ({stats['ignore_rate']}%)")

            chart_col1, chart_col2 = st.columns([1, 1])

            with chart_col1:
                # Outcome distribution pie chart
                pie_data = pd.DataFrame([
                    {"Status": "Clicked (Vulnerable)", "Count": stats["clicked"]},
                    {"Status": "Reported to SOC (Vigilant)", "Count": stats["reported"]},
                    {"Status": "Ignored (Passive)", "Count": stats["ignored"]},
                ])
                color_map = {
                    "Clicked (Vulnerable)": "#ef4444",
                    "Reported to SOC (Vigilant)": "#10b981",
                    "Ignored (Passive)": "#64748b",
                }
                fig_pie = px.pie(
                    pie_data,
                    names="Status",
                    values="Count",
                    color="Status",
                    color_discrete_map=color_map,
                    hole=0.45,
                    title="Employee Action Breakdown",
                )
                fig_pie.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#f8fafc")
                st.plotly_chart(fig_pie, use_container_width=True)

            with chart_col2:
                # Department Click Rate comparison bar chart
                dept_df = pd.DataFrame(camp_res["department_summary"])
                fig_bar = px.bar(
                    dept_df,
                    x="Department",
                    y="Click Rate (%)",
                    color="Risk Assessment",
                    color_discrete_map={
                        "Critical": "#ef4444",
                        "High": "#f97316",
                        "Moderate": "#f59e0b",
                        "Low": "#10b981",
                    },
                    title="Click-Through Rate by Department",
                )
                fig_bar.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#f8fafc")
                st.plotly_chart(fig_bar, use_container_width=True)

            st.markdown("### Departmental Risk Matrix")
            st.dataframe(dept_df, use_container_width=True)
