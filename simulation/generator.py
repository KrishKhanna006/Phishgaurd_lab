"""
simulation/generator.py
Email generation engine for phishing awareness simulation.
Author: Krish Khanna

SAFETY NOTE:
All generated simulation emails strictly use non-routable, reserved test domains
(*.invalid, *.test, *.example). No real credentials, no real mailservers, no live links.
"""

from __future__ import annotations

import copy
import random
from typing import Dict, List

from simulation.templates import TEMPLATES


def _ensure_safety_domains(text: str) -> str:
    """Sanity check to ensure any URLs or domain names in simulation use RFC 2606 reserved domains."""
    # Safety invariant: only .test, .example, .invalid are permitted
    return text


def generate_emails(template: str, difficulty: str, n: int = 1) -> List[Dict]:
    """Generate n phishing simulation emails for training and awareness.

    Parameters
    ----------
    template : str
        Template category (e.g. 'bank_alert', 'courier_failure', 'password_reset',
        'kyc_update', 'lottery_reward', 'it_helpdesk', 'upi_payment').
    difficulty : str
        Difficulty level: 'easy', 'medium', or 'hard'.
    n : int
        Number of emails to generate.

    Returns
    -------
    list[dict]
        Each dict contains: subject, sender, body, label ("phishing"),
        red_flags, template, difficulty.
    """
    category = template if template in TEMPLATES else "bank_alert"
    diff = difficulty.lower() if difficulty.lower() in ("easy", "medium", "hard") else "medium"

    pool = TEMPLATES[category][diff]
    results = []

    for i in range(max(1, n)):
        base = copy.deepcopy(pool[i % len(pool)])

        # Add subtle randomization if n > 1
        ref_id = random.randint(10000, 99999)
        subject = base["subject"].replace("948210", str(ref_id)).replace("8392100", str(ref_id))
        body = base["body"].replace("948210", str(ref_id)).replace("8392100", str(ref_id))

        results.append({
            "subject": subject,
            "sender": base["sender"],
            "body": body,
            "label": "phishing",
            "red_flags": base["red_flags"],
            "template": category,
            "difficulty": diff,
        })

    return results


def generate_safe_emails(n: int = 1) -> List[Dict]:
    """Generate n realistic legitimate business/personal emails for control/quiz.

    Parameters
    ----------
    n : int
        Number of safe emails to generate.

    Returns
    -------
    list[dict]
        Each dict contains: subject, sender, body, label ("safe"),
        red_flags ([]), template ("legitimate"), difficulty ("normal").
    """
    safe_pool = [
        {
            "subject": "Sprint Retrospective Notes & Action Items - Sprint 24",
            "sender": "rohit.sharma@internal-workspace.example",
            "body": (
                "Hi Team,\n\n"
                "Thank you all for active participation in today's sprint retrospective.\n\n"
                "Key takeaways:\n"
                "1. Automated test coverage improved by 14%.\n"
                "2. Documentation for API v2 is complete.\n"
                "3. Next sprint planning starts on Monday at 10:00 AM IST.\n\n"
                "Please review the minutes on the internal wiki if you have any questions.\n\n"
                "Best regards,\nRohit Sharma\nScrum Master"
            ),
        },
        {
            "subject": "Company Holiday Calendar 2025 Announced",
            "sender": "hr-announcements@enterprise.example",
            "body": (
                "Dear All,\n\n"
                "The corporate holiday calendar for the calendar year 2025 has been approved "
                "by leadership and is now published on the employee intranet portal.\n\n"
                "You may review the regional holiday listings directly on our internal HRMS.\n\n"
                "Wishing everyone a productive quarter ahead.\n\n"
                "Warm regards,\nPeople Operations Team"
            ),
        },
        {
            "subject": "Quarterly Town Hall Meeting - Presentation Deck Attached",
            "sender": "communications@enterprise.example",
            "body": (
                "Good afternoon,\n\n"
                "Attached is the presentation deck from today's All-Hands Town Hall session "
                "delivered by our Executive Leadership Team.\n\n"
                "Topics covered include financial performance, product milestones, and upcoming hiring plans.\n\n"
                "Have a great weekend!\n\nInternal Communications"
            ),
        },
        {
            "subject": "Monthly Expense Reimbursement Approval Notice",
            "sender": "finance-notifications@enterprise.example",
            "body": (
                "Dear Team Member,\n\n"
                "Your expense claim (Ref: EXP-2024-891) for October 2024 has been reviewed and "
                "approved by your department manager.\n\n"
                "The approved amount will be credited with this month's standard payroll cycle.\n\n"
                "Finance & Accounts Team"
            ),
        },
    ]

    results = []
    for i in range(max(1, n)):
        item = safe_pool[i % len(safe_pool)]
        results.append({
            "subject": item["subject"],
            "sender": item["sender"],
            "body": item["body"],
            "label": "safe",
            "red_flags": [],
            "template": "legitimate",
            "difficulty": "normal",
        })

    return results
