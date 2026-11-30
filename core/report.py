"""
core/report.py
PDF and CSV report generation for PhishGuard Lab.
Author: Krish Khanna
"""

from __future__ import annotations

import io
from datetime import datetime
from typing import Dict, List, Optional

import pandas as pd
from fpdf import FPDF
from fpdf.enums import XPos, YPos


class PhishGuardPDF(FPDF):
    """Custom styled PDF document for PhishGuard Lab reports."""

    def header(self):
        self.set_fill_color(17, 24, 39)  # Dark slate
        self.rect(0, 0, 210, 24, "F")
        self.set_text_color(0, 173, 181)  # Cyan
        self.set_font("Helvetica", "B", 14)
        self.set_xy(10, 6)
        self.cell(0, 8, "PHISHGUARD LAB  |  SECURITY ANALYSIS REPORT")
        self.set_font("Helvetica", "", 9)
        self.set_text_color(200, 200, 200)
        self.set_xy(10, 14)
        self.cell(0, 5, "Developed by Krish Khanna | Threat Intelligence & Defensive Security")
        self.ln(18)

    def footer(self):
        self.set_y(-18)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(
            0,
            5,
            "DISCLAIMER: PhishGuard Lab is a defensive cybersecurity and educational research tool. "
            "Generated for Blue Team analysis.",
            align="C",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.cell(0, 4, f"Page {self.page_no()}/{{nb}}", align="C")


def make_pdf_report(result: dict, email_text: str = "") -> bytes:
    """Generate a structured, professional PDF report from a scan result.

    Parameters
    ----------
    result : dict
        Output from core.risk_engine.analyze_email().
    email_text : str
        Original email body text for reference snippet.

    Returns
    -------
    bytes
        PDF document as raw bytes ready for download.
    """
    pdf = PhishGuardPDF(orientation="P", unit="mm", format="A4")
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=22)
    pdf.add_page()

    score = int(result.get("score", 0))
    verdict = str(result.get("verdict", "UNKNOWN")).upper()
    ml_prob = float(result.get("ml_probability", 0.0))
    breakdown = result.get("breakdown", {})
    reasons = result.get("reasons", [])
    urls = result.get("urls", [])
    action = str(result.get("action", ""))

    # --- Title & Metadata ---
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(0, 10, "Email Threat Evaluation Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 5, f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    # --- Verdict Box ---
    if verdict == "PHISHING":
        box_r, box_g, box_b = 239, 68, 68     # Red
        text_r, text_g, text_b = 255, 255, 255
    elif verdict == "SUSPICIOUS":
        box_r, box_g, box_b = 245, 158, 11   # Amber
        text_r, text_g, text_b = 255, 255, 255
    else:
        box_r, box_g, box_b = 16, 185, 129   # Emerald
        text_r, text_g, text_b = 255, 255, 255

    pdf.set_fill_color(box_r, box_g, box_b)
    pdf.set_text_color(text_r, text_g, text_b)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(95, 14, f"  VERDICT: {verdict}", fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)

    pdf.set_fill_color(30, 41, 59)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(95, 14, f"  RISK SCORE: {score}/100  |  ML: {ml_prob:.1%}", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(6)

    # --- Score Breakdown ---
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(0, 7, "Risk Component Breakdown", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(240, 244, 248)
    pdf.set_text_color(50, 50, 50)
    col_w = 47.5
    pdf.cell(col_w, 7, "URL Risk", 1, align="C", fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(col_w, 7, "Keyword Risk", 1, align="C", fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(col_w, 7, "Sender Risk", 1, align="C", fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(col_w, 7, "ML Model Risk", 1, align="C", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 10)
    pdf.cell(col_w, 8, f"{breakdown.get('url', 0)} / 40", 1, align="C", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(col_w, 8, f"{breakdown.get('keyword', 0)} / 35", 1, align="C", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(col_w, 8, f"{breakdown.get('sender', 0)} / 30", 1, align="C", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(col_w, 8, f"{breakdown.get('ml', 0)} / 40", 1, align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(5)

    # --- Recommended Action ---
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(0, 6, "Recommended Blue Team Action:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(70, 70, 70)
    pdf.multi_cell(0, 5, action or "No specific action recorded.")
    pdf.ln(4)

    # --- Why Was This Flagged? (Top Reasons) ---
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(0, 7, "Triggered Risk Indicators (Reasons)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    if reasons:
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_fill_color(240, 244, 248)
        pdf.set_text_color(50, 50, 50)
        pdf.cell(20, 6, "Impact", 1, align="C", fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(170, 6, "Indicator Description", 1, align="L", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(40, 40, 40)
        for r in reasons[:8]:
            pts = r.get("points", 0)
            desc = r.get("reason", "")
            desc_clean = desc.encode("latin-1", "replace").decode("latin-1")
            pdf.cell(20, 6, f"+{pts}", 1, align="C", new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.cell(170, 6, f" {desc_clean[:100]}", 1, align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 6, "No anomalous risk indicators triggered.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(5)

    # --- URL Analysis Table ---
    if urls:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(30, 41, 59)
        pdf.cell(0, 7, f"Extracted URLs & Threat Flags ({len(urls)})", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        pdf.set_font("Helvetica", "B", 8)
        pdf.set_fill_color(240, 244, 248)
        pdf.cell(120, 6, "URL Destination", 1, align="L", fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(50, 6, "Detected Flags", 1, align="L", fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(20, 6, "Points", 1, align="C", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        pdf.set_font("Helvetica", "", 8)
        for u in urls[:6]:
            raw_url = str(u.get("url", ""))[:65].encode("latin-1", "replace").decode("latin-1")
            flags_str = ", ".join(u.get("flags", []))[:30] or "clean"
            u_pts = str(u.get("points", 0))
            pdf.cell(120, 6, f" {raw_url}", 1, align="L", new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.cell(50, 6, f" {flags_str}", 1, align="L", new_x=XPos.RIGHT, new_y=YPos.TOP)
            pdf.cell(20, 6, u_pts, 1, align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(5)

    # --- Email Text Reference Snippet ---
    if email_text:
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(30, 41, 59)
        pdf.cell(0, 6, "Analyzed Content Snippet (First 500 chars):", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Courier", "", 7)
        pdf.set_text_color(90, 90, 90)
        snippet = email_text[:500].encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 4, snippet, border=1)

    return bytes(pdf.output())


def make_csv(df: pd.DataFrame) -> bytes:
    """Convert a pandas DataFrame into UTF-8 CSV bytes.

    Parameters
    ----------
    df : pd.DataFrame
        DataFrame to serialize.

    Returns
    -------
    bytes
        UTF-8 encoded CSV.
    """
    buffer = io.StringIO()
    df.to_csv(buffer, index=False)
    return buffer.getvalue().encode("utf-8")
