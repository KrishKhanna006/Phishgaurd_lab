"""
tests/test_simulation.py
Unit and safety tests for PhishGuard Lab Phase 3 simulation suite.
Author: Krish Khanna
"""

import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from core.database import get_campaigns, init_db, save_campaign
from simulation.campaign import run_campaign
from simulation.generator import generate_emails, generate_safe_emails
from simulation.quiz import build_quiz, score_quiz
from simulation.templates import TEMPLATES

RESERVED_TLDS = (".test", ".example", ".invalid")


class TestGenerator:
    def test_generator_output_keys(self):
        emails = generate_emails(template="bank_alert", difficulty="medium", n=3)
        assert len(emails) == 3
        required_keys = {"subject", "sender", "body", "label", "red_flags", "template", "difficulty"}
        for e in emails:
            assert required_keys.issubset(set(e.keys()))
            assert e["label"] == "phishing"
            assert isinstance(e["red_flags"], list)
            assert len(e["red_flags"]) > 0

    def test_all_templates_generate(self):
        for tmpl in TEMPLATES:
            for diff in ("easy", "medium", "hard"):
                emails = generate_emails(template=tmpl, difficulty=diff, n=1)
                assert len(emails) == 1
                assert emails[0]["template"] == tmpl
                assert emails[0]["difficulty"] == diff

    def test_safe_emails_generator(self):
        safe_emails = generate_safe_emails(n=4)
        assert len(safe_emails) == 4
        for se in safe_emails:
            assert se["label"] == "safe"
            assert se["red_flags"] == []

    def test_strict_safety_domains_only(self):
        """Verify safety invariant: ONLY .test, .example, .invalid domains are generated."""
        for tmpl in TEMPLATES:
            for diff in ("easy", "medium", "hard"):
                emails = generate_emails(template=tmpl, difficulty=diff, n=1)
                for e in emails:
                    # Sender domain check
                    sender_domain = e["sender"].split("@")[-1].lower()
                    assert sender_domain.endswith(RESERVED_TLDS), f"Unsafe sender domain: {sender_domain}"

                    # URL check in body
                    urls = re.findall(r"https?://([^\s/\"'>]+)", e["body"])
                    for u in urls:
                        host = u.split(":")[0].lower()
                        assert host.endswith(RESERVED_TLDS), f"Unsafe URL domain: {host}"


class TestCampaign:
    def test_campaign_totals_add_up(self):
        n = 150
        res = run_campaign(n_employees=n, difficulty="medium", seed=42)
        assert res["total_employees"] == n

        overall = res["overall_stats"]
        total_outcomes = overall["clicked"] + overall["reported"] + overall["ignored"]
        assert total_outcomes == n, f"Outcomes {total_outcomes} did not equal total employees {n}"

    def test_department_totals_add_up(self):
        n = 200
        depts = ["Finance", "IT", "HR"]
        res = run_campaign(n_employees=n, departments=depts, seed=123)

        dept_sum = sum(d["Employees"] for d in res["department_summary"])
        assert dept_sum == n

        for d in res["department_summary"]:
            dept_outcomes = d["Clicked"] + d["Reported"] + d["Ignored"]
            assert dept_outcomes == d["Employees"]

    def test_difficulty_affects_click_rates(self):
        # On fixed seed, hard should yield higher clicks than easy
        easy_res = run_campaign(n_employees=300, click_rate=0.25, difficulty="easy", seed=10)
        hard_res = run_campaign(n_employees=300, click_rate=0.25, difficulty="hard", seed=10)

        assert hard_res["overall_stats"]["clicked"] >= easy_res["overall_stats"]["clicked"]

    def test_campaign_saved_to_db(self):
        init_db()
        res = run_campaign(n_employees=50, difficulty="easy", seed=99)
        assert res.get("campaign_id", 0) > 0

        df = get_campaigns(limit=5)
        assert not df.empty
        assert df.iloc[0]["n_employees"] == 50


class TestQuiz:
    def test_build_quiz_keys_and_balance(self):
        quiz = build_quiz(n=10)
        assert len(quiz) == 10

        labels = [q["label"] for q in quiz]
        assert "Safe" in labels
        assert "Phishing" in labels

        for q in quiz:
            assert "id" in q
            assert "subject" in q
            assert "sender" in q
            assert "text" in q
            assert "explanation" in q

    def test_score_quiz_perfect(self):
        answers = [{"user_choice": "Safe", "expected": "Safe"}] * 10
        summary = score_quiz(answers)
        assert summary["score"] == 10
        assert summary["percentage"] == 100.0
        assert "Champion" in summary["feedback_level"]

    def test_score_quiz_partial(self):
        answers = [
            {"user_choice": "Safe", "expected": "Safe"},
            {"user_choice": "Phishing", "expected": "Safe"},  # wrong
        ]
        summary = score_quiz(answers)
        assert summary["score"] == 1
        assert summary["percentage"] == 50.0
