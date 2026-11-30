"""
pages_impl/quiz_page.py
Interactive employee phishing awareness quiz page for PhishGuard Lab.
Author: Krish Khanna
"""

import streamlit as st
from simulation.quiz import build_quiz, score_quiz


def render():
    st.title("🧠 Security Awareness Quiz")
    st.caption("Interactive Real vs. Phishing Email Identification Challenge")
    st.markdown("---")

    # Initialize quiz state
    if "quiz_questions" not in st.session_state:
        st.session_state["quiz_questions"] = build_quiz(10)
        st.session_state["quiz_index"] = 0
        st.session_state["quiz_answers"] = []
        st.session_state["quiz_answered_current"] = False
        st.session_state["quiz_current_choice"] = None

    questions = st.session_state["quiz_questions"]
    current_idx = st.session_state["quiz_index"]
    answers = st.session_state["quiz_answers"]

    # If quiz is completed
    if current_idx >= len(questions):
        st.subheader("🎉 Quiz Completed!")
        summary = score_quiz(answers)

        score = summary["score"]
        total = summary["total"]
        pct = summary["percentage"]
        feedback = summary["feedback_level"]

        # Display Score Card
        st.markdown(
            f"""
            <div class="metric-card" style="margin-bottom: 1.5rem;">
                <div class="metric-label">Final Evaluation Score</div>
                <div class="metric-value">{score} / {total} ({pct}%)</div>
                <div style="font-size: 1.25rem; font-weight: 600; margin-top: 0.5rem; color: #f8fafc;">
                    Rank: {feedback}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.subheader("💡 Actionable Security Tips For You")
        for tip in summary["tips"]:
            st.markdown(f"- 🛡️ {tip}")

        st.markdown("---")
        if st.button("🔄 Retake Quiz with Fresh Questions", type="primary"):
            st.session_state["quiz_questions"] = build_quiz(10)
            st.session_state["quiz_index"] = 0
            st.session_state["quiz_answers"] = []
            st.session_state["quiz_answered_current"] = False
            st.session_state["quiz_current_choice"] = None
            st.rerun()
        return

    # Render Current Question
    q = questions[current_idx]
    progress_val = (current_idx + 1) / len(questions)
    st.progress(progress_val)
    st.markdown(f"**Question {current_idx + 1} of {len(questions)}**")

    # Email Display Card
    st.markdown(
        f"""
        <div style="background-color: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem;">
            <div style="color: #94a3b8; font-size: 0.85rem; margin-bottom: 0.25rem;"><b>From:</b> {q['sender']}</div>
            <div style="color: #f8fafc; font-size: 1.05rem; font-weight: 600; margin-bottom: 0.75rem;"><b>Subject:</b> {q['subject']}</div>
            <hr style="border-color: #334155; margin: 0.5rem 0 1rem 0;">
            <div style="font-family: monospace; font-size: 0.95rem; white-space: pre-wrap; color: #e2e8f0; line-height: 1.6;">{q['text'].split(chr(10) + chr(10), 1)[-1]}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### What is your security assessment of this email?")

    # Choice buttons
    col1, col2 = st.columns(2)

    answered = st.session_state["quiz_answered_current"]

    with col1:
        if st.button("🛡️ Legitimate (Safe Email)", use_container_width=True, disabled=answered):
            st.session_state["quiz_answered_current"] = True
            st.session_state["quiz_current_choice"] = "Safe"
            st.session_state["quiz_answers"].append({
                "user_choice": "Safe",
                "expected": q["label"],
            })
            st.rerun()

    with col2:
        if st.button("⚠️ Malicious (Phishing Lure)", use_container_width=True, disabled=answered):
            st.session_state["quiz_answered_current"] = True
            st.session_state["quiz_current_choice"] = "Phishing"
            st.session_state["quiz_answers"].append({
                "user_choice": "Phishing",
                "expected": q["label"],
            })
            st.rerun()

    # Show instant feedback if answered
    if answered:
        user_choice = st.session_state["quiz_current_choice"]
        is_correct = user_choice == q["label"]

        if is_correct:
            st.success(f"✅ **Correct!** This email is indeed **{q['label'].upper()}**.")
        else:
            st.error(f"❌ **Incorrect!** You chose **{user_choice}**, but this email is **{q['label'].upper()}**.")

        st.info(f"**Explanation**: {q['explanation']}")

        if q.get("red_flags"):
            st.markdown("**Red Flags Identified:**")
            for rf in q["red_flags"]:
                st.markdown(f"- 🚩 {rf}")

        st.markdown("###")
        if st.button("Next Question ➡️", type="primary"):
            st.session_state["quiz_index"] += 1
            st.session_state["quiz_answered_current"] = False
            st.session_state["quiz_current_choice"] = None
            st.rerun()
