"""
core/database.py
SQLite database layer for PhishGuard Lab scan history.
Author: Krish Khanna
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import pandas as pd

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DB_PATH = _PROJECT_ROOT / "data" / "phishguard.db"


def _get_connection() -> sqlite3.Connection:
    """Create and return a database connection, ensuring directory exists."""
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(str(_DB_PATH))


def init_db() -> None:
    """Initialize the scans and campaigns table schema if not already present."""
    with _get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                preview TEXT NOT NULL,
                score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                breakdown_url INTEGER NOT NULL,
                breakdown_keyword INTEGER NOT NULL,
                breakdown_sender INTEGER NOT NULL,
                breakdown_ml INTEGER NOT NULL,
                ml_probability REAL NOT NULL,
                top_reasons TEXT NOT NULL,
                full_result_json TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS campaigns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                difficulty TEXT NOT NULL,
                n_employees INTEGER NOT NULL,
                clicked_count INTEGER NOT NULL,
                reported_count INTEGER NOT NULL,
                ignored_count INTEGER NOT NULL,
                click_rate REAL NOT NULL,
                report_rate REAL NOT NULL,
                departments_json TEXT NOT NULL,
                summary_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_scan(result: dict, source: str = "analyzer", preview: str = "") -> int:
    """Save a scan result to the database.

    Parameters
    ----------
    result : dict
        Output from core.risk_engine.analyze_email().
    source : str
        Source of the scan (e.g. 'analyzer', 'bulk_upload', 'sample').
    preview : str
        Short text preview of the scanned email.

    Returns
    -------
    int
        Inserted row ID.
    """
    init_db()

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    score = int(result.get("score", 0))
    verdict = str(result.get("verdict", "UNKNOWN"))
    breakdown = result.get("breakdown", {})
    bd_url = int(breakdown.get("url", 0))
    bd_kw = int(breakdown.get("keyword", 0))
    bd_sender = int(breakdown.get("sender", 0))
    bd_ml = int(breakdown.get("ml", 0))
    ml_prob = float(result.get("ml_probability", 0.0))

    # Top reasons summary (first 3 reasons)
    reasons = result.get("reasons", [])
    top_reasons_str = "; ".join([r.get("reason", "") for r in reasons[:3]])

    # Truncate preview
    clean_preview = preview.replace("\n", " ").strip()
    if len(clean_preview) > 150:
        clean_preview = clean_preview[:147] + "..."

    full_json = json.dumps(result, ensure_ascii=False)

    with _get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO scans (
                timestamp, source, preview, score, verdict,
                breakdown_url, breakdown_keyword, breakdown_sender, breakdown_ml,
                ml_probability, top_reasons, full_result_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                source,
                clean_preview,
                score,
                verdict,
                bd_url,
                bd_kw,
                bd_sender,
                bd_ml,
                ml_prob,
                top_reasons_str,
                full_json,
            ),
        )
        conn.commit()
        return cursor.lastrowid or 0


def get_history(limit: int = 500) -> pd.DataFrame:
    """Retrieve recent scan history as a pandas DataFrame.

    Parameters
    ----------
    limit : int
        Maximum number of records to return (default 500).

    Returns
    -------
    pd.DataFrame
        DataFrame with columns corresponding to scan records.
    """
    init_db()
    with _get_connection() as conn:
        query = f"""
            SELECT id, timestamp, source, preview, score, verdict,
                   breakdown_url, breakdown_keyword, breakdown_sender, breakdown_ml,
                   ml_probability, top_reasons
            FROM scans
            ORDER BY id DESC
            LIMIT {int(limit)}
        """
        df = pd.read_sql_query(query, conn)
        return df


def clear_history() -> None:
    """Clear all records from the scan history."""
    init_db()
    with _get_connection() as conn:
        conn.execute("DELETE FROM scans")
        conn.commit()


def save_campaign(campaign_data: dict) -> int:
    """Save a simulated campaign summary to the database.

    Parameters
    ----------
    campaign_data : dict
        Campaign execution details and summary metrics.

    Returns
    -------
    int
        Inserted row ID.
    """
    init_db()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    difficulty = str(campaign_data.get("difficulty", "medium"))
    n_employees = int(campaign_data.get("total_employees", 0))
    overall = campaign_data.get("overall_stats", {})
    clicked = int(overall.get("clicked", 0))
    reported = int(overall.get("reported", 0))
    ignored = int(overall.get("ignored", 0))
    c_rate = float(overall.get("click_rate", 0.0))
    r_rate = float(overall.get("report_rate", 0.0))
    dept_json = json.dumps(campaign_data.get("department_summary", {}), ensure_ascii=False)
    summary_json = json.dumps(campaign_data, ensure_ascii=False)

    with _get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO campaigns (
                timestamp, difficulty, n_employees, clicked_count,
                reported_count, ignored_count, click_rate, report_rate,
                departments_json, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                difficulty,
                n_employees,
                clicked,
                reported,
                ignored,
                c_rate,
                r_rate,
                dept_json,
                summary_json,
            ),
        )
        conn.commit()
        return cursor.lastrowid or 0


def get_campaigns(limit: int = 50) -> pd.DataFrame:
    """Retrieve historical simulated campaign records.

    Parameters
    ----------
    limit : int
        Maximum number of records to return (default 50).

    Returns
    -------
    pd.DataFrame
        DataFrame of past campaign metrics.
    """
    init_db()
    with _get_connection() as conn:
        query = f"""
            SELECT id, timestamp, difficulty, n_employees, clicked_count,
                   reported_count, ignored_count, click_rate, report_rate,
                   departments_json
            FROM campaigns
            ORDER BY id DESC
            LIMIT {int(limit)}
        """
        return pd.read_sql_query(query, conn)

