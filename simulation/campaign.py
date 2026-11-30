"""
simulation/campaign.py
Statistical phishing simulation campaign orchestrator.
Author: Krish Khanna

SAFETY NOTE:
This is strictly a statistical simulation model for employee awareness measurement.
No actual outbound emails, network connections, or mail relays are used.
"""

from __future__ import annotations

import random
from typing import Dict, List, Optional

import pandas as pd

from core.database import save_campaign


def run_campaign(
    n_employees: int = 100,
    departments: Optional[List[str]] = None,
    click_rate: float = 0.20,
    report_rate: float = 0.35,
    difficulty: str = "medium",
    seed: Optional[int] = None,
) -> dict:
    """Execute a simulated phishing awareness campaign.

    Parameters
    ----------
    n_employees : int
        Total simulated employee count.
    departments : list[str], optional
        List of enterprise departments involved.
    click_rate : float
        Baseline probability of an employee clicking the simulated lure (0.0 - 1.0).
    report_rate : float
        Baseline probability of an employee recognizing and reporting to SOC (0.0 - 1.0).
    difficulty : str
        Simulation difficulty ('easy', 'medium', 'hard').
    seed : int, optional
        Random seed for reproducible simulations.

    Returns
    -------
    dict
        Comprehensive campaign simulation results including per-employee
        outcomes, department aggregates, risk assessments, and database ID.
    """
    if seed is not None:
        random.seed(seed)

    depts = departments or ["IT / Tech", "Finance", "Human Resources", "Marketing", "Operations"]
    diff = difficulty.lower() if difficulty.lower() in ("easy", "medium", "hard") else "medium"

    # Difficulty calibration factors
    if diff == "easy":
        eff_click = max(0.02, min(0.90, click_rate * 0.65))
        eff_report = max(0.05, min(0.95, report_rate * 1.35))
    elif diff == "hard":
        eff_click = max(0.05, min(0.95, click_rate * 1.40))
        eff_report = max(0.02, min(0.85, report_rate * 0.60))
    else:  # medium
        eff_click = max(0.03, min(0.90, click_rate))
        eff_report = max(0.03, min(0.90, report_rate))

    # Normalize so click + report <= 1.0 if needed
    if eff_click + eff_report > 0.95:
        total_p = eff_click + eff_report
        eff_click = (eff_click / total_p) * 0.90
        eff_report = (eff_report / total_p) * 0.90

    employees = []
    dept_stats: Dict[str, Dict[str, int]] = {
        d: {"total": 0, "clicked": 0, "reported": 0, "ignored": 0} for d in depts
    }

    clicked_total = 0
    reported_total = 0
    ignored_total = 0

    for i in range(n_employees):
        dept = random.choice(depts)
        r = random.random()

        if r < eff_click:
            outcome = "clicked"
            clicked_total += 1
            dept_stats[dept]["clicked"] += 1
        elif r < (eff_click + eff_report):
            outcome = "reported"
            reported_total += 1
            dept_stats[dept]["reported"] += 1
        else:
            outcome = "ignored"
            ignored_total += 1
            dept_stats[dept]["ignored"] += 1

        dept_stats[dept]["total"] += 1
        employees.append({
            "employee_id": f"EMP-{1000 + i}",
            "department": dept,
            "outcome": outcome,
        })

    # Department summaries
    dept_summary_list = []
    for d, s in dept_stats.items():
        tot = s["total"]
        if tot > 0:
            c_pct = (s["clicked"] / tot) * 100
            r_pct = (s["reported"] / tot) * 100
            # Risk Level formula
            if c_pct >= 30:
                risk_lvl = "Critical"
            elif c_pct >= 20:
                risk_lvl = "High"
            elif c_pct >= 10:
                risk_lvl = "Moderate"
            else:
                risk_lvl = "Low"
        else:
            c_pct, r_pct, risk_lvl = 0.0, 0.0, "N/A"

        dept_summary_list.append({
            "Department": d,
            "Employees": tot,
            "Clicked": s["clicked"],
            "Reported": s["reported"],
            "Ignored": s["ignored"],
            "Click Rate (%)": round(c_pct, 1),
            "Report Rate (%)": round(r_pct, 1),
            "Risk Assessment": risk_lvl,
        })

    overall_stats = {
        "clicked": clicked_total,
        "reported": reported_total,
        "ignored": ignored_total,
        "click_rate": round((clicked_total / n_employees) * 100, 1) if n_employees > 0 else 0.0,
        "report_rate": round((reported_total / n_employees) * 100, 1) if n_employees > 0 else 0.0,
        "ignore_rate": round((ignored_total / n_employees) * 100, 1) if n_employees > 0 else 0.0,
    }

    result = {
        "total_employees": n_employees,
        "difficulty": diff,
        "overall_stats": overall_stats,
        "department_summary": dept_summary_list,
        "employee_details": employees,
    }

    # Save to database
    try:
        camp_id = save_campaign(result)
        result["campaign_id"] = camp_id
    except Exception:
        result["campaign_id"] = 0

    return result
