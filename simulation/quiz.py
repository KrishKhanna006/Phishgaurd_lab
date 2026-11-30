"""
simulation/quiz.py
Interactive employee phishing awareness quiz engine.
Author: Krish Khanna
"""

from __future__ import annotations

import random
from typing import Dict, List

from simulation.generator import generate_emails, generate_safe_emails


def build_quiz(n: int = 10) -> List[Dict]:
    """Generate n interactive quiz questions mixing phishing and safe emails.

    Parameters
    ----------
    n : int
        Total number of questions (default 10).

    Returns
    -------
    list[dict]
        List of questions with keys: id, subject, sender, text, label ("Safe" or "Phishing"),
        explanation, red_flags.
    """
    half = max(1, n // 2)
    templates = [
        "bank_alert", "courier_failure", "password_reset",
        "kyc_update", "lottery_reward", "it_helpdesk", "upi_payment"
    ]
    diffs = ["easy", "medium", "hard"]

    phish_items = []
    for i in range(half):
        tmpl = templates[i % len(templates)]
        diff = diffs[i % len(diffs)]
        item = generate_emails(tmpl, diff, n=1)[0]
        full_text = f"From: {item['sender']}\nSubject: {item['subject']}\n\n{item['body']}"
        flags_str = " | ".join(item["red_flags"]) if item["red_flags"] else "Suspicious domain/intent."
        phish_items.append({
            "id": 0,
            "subject": item["subject"],
            "sender": item["sender"],
            "text": full_text,
            "label": "Phishing",
            "explanation": f"This is a PHISHING email ({diff} difficulty). Red flags detected: {flags_str}",
            "red_flags": item["red_flags"],
        })

    safe_count = n - len(phish_items)
    safe_raw = generate_safe_emails(safe_count)
    safe_items = []
    for item in safe_raw:
        full_text = f"From: {item['sender']}\nSubject: {item['subject']}\n\n{item['body']}"
        safe_items.append({
            "id": 0,
            "subject": item["subject"],
            "sender": item["sender"],
            "text": full_text,
            "label": "Safe",
            "explanation": "This is a SAFE email. It originates from internal business channels, requests no credentials, and contains legitimate corporate correspondence.",
            "red_flags": [],
        })

    all_questions = phish_items + safe_items
    random.shuffle(all_questions)

    for idx, q in enumerate(all_questions):
        q["id"] = idx + 1

    return all_questions


def score_quiz(answers: List[Dict]) -> dict:
    """Evaluate submitted quiz answers and return score and defensive guidance.

    Parameters
    ----------
    answers : list[dict]
        Each dict has 'user_choice' ("Safe" / "Phishing") and 'expected' ("Safe" / "Phishing").

    Returns
    -------
    dict
        Dict containing score, total, percentage, feedback_level, and actionable tips.
    """
    total = len(answers)
    if total == 0:
        return {"score": 0, "total": 0, "percentage": 0.0, "feedback_level": "N/A", "tips": []}

    correct_count = sum(1 for a in answers if a.get("user_choice") == a.get("expected"))
    pct = round((correct_count / total) * 100, 1)

    if pct >= 90:
        level = "Security Champion 🛡️"
        tips = [
            "Outstanding performance! You have sharp threat-detection skills.",
            "Keep verifying subtle sender domain mismatches and subdomains.",
            "Continue mentoring team members in safe reporting habits.",
        ]
    elif pct >= 70:
        level = "Proficient Defender ⚡"
        tips = [
            "Good job! You correctly identified most common phishing lures.",
            "Double-check lookalike domains and urgent password reset links.",
            "Remember: Banks and IT support will never ask for your PIN or OTP.",
        ]
    else:
        level = "Needs Awareness Training ⚠️"
        tips = [
            "Always inspect the sender's full email address and domain, not just the display name.",
            "Hover over links to check where they actually lead before clicking.",
            "Be skeptical of urgent language ('account suspended within 24 hours').",
            "Never share passwords, OTPs, or UPI PINs via email links.",
        ]

    return {
        "score": correct_count,
        "total": total,
        "percentage": pct,
        "feedback_level": level,
        "tips": tips,
    }
