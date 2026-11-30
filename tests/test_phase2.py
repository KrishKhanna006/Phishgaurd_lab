"""
tests/test_phase2.py
Tests for Phase 2 modules: database, report, and robust input handling.
Author: Krish Khanna
"""

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd
import pytest
from core.database import clear_history, get_history, init_db, save_scan
from core.report import make_csv, make_pdf_report
from core.risk_engine import analyze_email


class TestDatabase:
    def setup_method(self):
        init_db()
        clear_history()

    def test_save_and_get_history(self):
        fake_result = {
            "score": 85,
            "verdict": "PHISHING",
            "breakdown": {"url": 30, "keyword": 20, "sender": 15, "ml": 20},
            "ml_probability": 0.95,
            "reasons": [{"reason": "Suspicious TLD", "points": 15}],
        }
        row_id = save_scan(fake_result, source="test_suite", preview="Urgent: click link")
        assert row_id > 0

        df = get_history(limit=10)
        assert len(df) == 1
        assert df.iloc[0]["score"] == 85
        assert df.iloc[0]["verdict"] == "PHISHING"
        assert df.iloc[0]["source"] == "test_suite"

    def test_clear_history(self):
        fake_result = {"score": 10, "verdict": "SAFE", "breakdown": {}, "ml_probability": 0.1, "reasons": []}
        save_scan(fake_result, source="test", preview="Hello")
        assert len(get_history()) >= 1

        clear_history()
        assert len(get_history()) == 0

    def test_preview_truncation(self):
        long_preview = "A" * 300
        fake_result = {"score": 20, "verdict": "SAFE", "breakdown": {}, "ml_probability": 0.2, "reasons": []}
        save_scan(fake_result, source="test", preview=long_preview)
        df = get_history(limit=1)
        assert len(df.iloc[0]["preview"]) <= 150


class TestReport:
    def test_make_pdf_report_valid_bytes(self):
        scan_result = {
            "score": 75,
            "verdict": "PHISHING",
            "breakdown": {"url": 30, "keyword": 20, "sender": 10, "ml": 15},
            "ml_probability": 0.91,
            "reasons": [{"reason": "IP host used", "points": 20}],
            "urls": [{"url": "http://192.168.1.1/login", "flags": ["ip_host"], "points": 20}],
            "action": "Quarantine email immediately.",
        }
        pdf_bytes = make_pdf_report(scan_result, email_text="Dear user, click link http://192.168.1.1/login")
        assert isinstance(pdf_bytes, bytes)
        assert len(pdf_bytes) > 500
        # Check PDF header signature
        assert pdf_bytes.startswith(b"%PDF")

    def test_make_pdf_safe_verdict(self):
        safe_result = {
            "score": 12,
            "verdict": "SAFE",
            "breakdown": {"url": 0, "keyword": 5, "sender": 0, "ml": 7},
            "ml_probability": 0.05,
            "reasons": [],
            "urls": [],
            "action": "No action needed.",
        }
        pdf_bytes = make_pdf_report(safe_result, email_text="Meeting scheduled on Monday.")
        assert pdf_bytes.startswith(b"%PDF")

    def test_make_csv(self):
        df = pd.DataFrame([{"col1": "val1", "col2": 42}])
        csv_bytes = make_csv(df)
        assert isinstance(csv_bytes, bytes)
        assert b"col1,col2" in csv_bytes
        assert b"val1,42" in csv_bytes


class TestRobustInputs:
    def test_empty_string_input(self):
        result = analyze_email("")
        assert result["score"] <= 30
        assert result["verdict"] == "SAFE"

    def test_huge_input_processing(self):
        # 250k characters
        huge_text = "This is a normal paragraph repeating.\n" * 7000
        assert len(huge_text) > 200_000
        # analyze_email should not crash or run out of memory
        result = analyze_email(huge_text[:200_000])
        assert isinstance(result["score"], int)
        assert 0 <= result["score"] <= 100

    def test_malformed_email_headers(self):
        malformed = "From: ??????\nSubject: =?utf-8?B?random?=\n\nNo body"
        result = analyze_email(malformed)
        assert isinstance(result["score"], int)
