"""
tests/test_phishguard.py
Comprehensive pytest tests for PhishGuard Lab Phase 1.
Author: Krish Khanna
Run: pytest tests/test_phishguard.py -v
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure project root is on path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest

# ---------------------------------------------------------------------------
# Import all modules under test
# ---------------------------------------------------------------------------
from core.preprocessing import parse_email, clean_text
from core.url_extractor import (
    extract_urls, analyze_url, _levenshtein, _char_substitutions
)
from core.keyword_detector import detect_keywords
from core.sender_analyzer import analyze_sender
from core.risk_engine import analyze_email


# ===========================================================================
# 1. Levenshtein / char substitution tests
# ===========================================================================

class TestLevenshtein:
    def test_identical(self):
        assert _levenshtein("paypal", "paypal") == 0

    def test_one_insertion(self):
        assert _levenshtein("cat", "cats") == 1

    def test_one_deletion(self):
        assert _levenshtein("cats", "cat") == 1

    def test_one_substitution(self):
        assert _levenshtein("paypal", "paypa1") == 1

    def test_empty_strings(self):
        assert _levenshtein("", "") == 0
        assert _levenshtein("abc", "") == 3
        assert _levenshtein("", "abc") == 3

    def test_char_substitution_leet(self):
        result = _char_substitutions("0")
        assert result == "o"

    def test_char_substitution_rn_to_m(self):
        result = _char_substitutions("rnazon")
        assert result == "mazon"


# ===========================================================================
# 2. URL extraction tests
# ===========================================================================

class TestExtractURLs:
    def test_plain_text_url(self):
        urls = extract_urls("Visit http://example.com for more info.")
        assert any("example.com" in u["url"] for u in urls)

    def test_multiple_urls(self):
        text = "Go to http://foo.com or https://bar.org for details."
        urls = extract_urls(text)
        assert len(urls) >= 2

    def test_html_href_extraction(self):
        html = '<a href="http://evil.xyz/login">Click here</a>'
        urls = extract_urls("", html)
        assert any("evil.xyz" in u["url"] for u in urls)

    def test_html_link_text_captured(self):
        html = '<a href="http://paypal.com.evil.xyz/secure">PayPal Login</a>'
        urls = extract_urls("", html)
        assert any(u.get("link_text", "") != "" for u in urls)

    def test_no_urls(self):
        urls = extract_urls("This email has no links.")
        assert urls == []

    def test_mailto_excluded(self):
        html = '<a href="mailto:support@bank.com">Contact us</a>'
        urls = extract_urls("", html)
        assert not any("mailto" in u["url"] for u in urls)


# ===========================================================================
# 3. URL analysis flags
# ===========================================================================

class TestAnalyzeURL:
    def test_ip_host_flag(self):
        result = analyze_url("http://192.168.4.7/login")
        assert "ip_host" in result["flags"]
        assert result["points"] > 0

    def test_long_url_flag(self):
        long_url = "http://example.com/" + "a" * 80
        result = analyze_url(long_url)
        assert "long_url" in result["flags"]

    def test_suspicious_tld_xyz(self):
        result = analyze_url("http://sbi-kyc-update.xyz/login")
        assert "suspicious_tld" in result["flags"]

    def test_suspicious_tld_top(self):
        result = analyze_url("http://secure-bank.top/verify")
        assert "suspicious_tld" in result["flags"]

    def test_non_https_flag(self):
        result = analyze_url("http://example.com")
        assert "non_https" in result["flags"]

    def test_https_no_non_https_flag(self):
        result = analyze_url("https://www.sbi.co.in/personal-banking")
        assert "non_https" not in result["flags"]

    def test_at_in_url_flag(self):
        result = analyze_url("http://evil.com@trusted.com/login")
        assert "at_in_url" in result["flags"]

    def test_url_shortener_flag(self):
        result = analyze_url("http://bit.ly/abc123")
        assert "url_shortener" in result["flags"]

    def test_punycode_flag(self):
        result = analyze_url("http://xn--pypl-bsa.com/secure")
        assert "punycode" in result["flags"]

    def test_typosquat_paypal(self):
        result = analyze_url("http://paypa1.com/login")
        assert "typosquat" in result["flags"]
        assert result["details"].get("typosquat_brand") == "paypal"

    def test_typosquat_google(self):
        result = analyze_url("http://go0gle.com/account")
        assert "typosquat" in result["flags"]

    def test_suspicious_path_words(self):
        result = analyze_url("http://example.com/login/verify/account")
        assert "suspicious_path_words" in result["flags"]

    def test_link_text_mismatch(self):
        result = analyze_url("http://evil.xyz/login", link_text="www.paypal.com")
        assert "link_text_mismatch" in result["flags"]

    def test_points_bounded_100(self):
        result = analyze_url(
            "http://192.168.1.1@evil.xyz/login/verify/update/account/secure/password",
            link_text="www.paypal.com"
        )
        assert 0 <= result["points"] <= 100

    def test_safe_url_low_points(self):
        result = analyze_url("https://www.sbi.co.in/personal-banking")
        # Legitimate SBI URL should have few flags
        assert result["points"] < 30


# ===========================================================================
# 4. Keyword detection tests
# ===========================================================================

class TestKeywordDetector:
    def test_urgency_detected(self):
        result = detect_keywords("ACTION REQUIRED: Your account will be suspended immediately")
        assert result["points"] > 0
        cats = [m["category"] for m in result["matches"]]
        assert "urgency" in cats or "threat" in cats

    def test_otp_kyc_detected(self):
        result = detect_keywords("Please share your OTP to complete KYC verification")
        assert result["points"] > 0
        cats = [m["category"] for m in result["matches"]]
        assert "otp_kyc_payment" in cats or "credential_request" in cats

    def test_financial_lure_detected(self):
        result = detect_keywords("Congratulations! You have won a lottery prize of Rs. 500000!")
        assert result["points"] > 0
        cats = [m["category"] for m in result["matches"]]
        assert "financial_lure" in cats

    def test_generic_greeting_detected(self):
        result = detect_keywords("Dear Customer, please verify your account details.")
        cats = [m["category"] for m in result["matches"]]
        assert "generic_greeting" in cats

    def test_hinglish_phrase_detected(self):
        result = detect_keywords("Jaldi karo, aapka account band ho jayega!")
        assert result["points"] > 0

    def test_case_insensitive(self):
        r1 = detect_keywords("URGENT action required now")
        r2 = detect_keywords("urgent action required now")
        # Both should detect urgency
        assert r1["points"] > 0
        assert r2["points"] > 0

    def test_empty_text(self):
        result = detect_keywords("")
        assert result["points"] == 0
        assert result["matches"] == []

    def test_safe_text_low_points(self):
        safe = "Please find attached the monthly report for review. Best regards, Team."
        result = detect_keywords(safe)
        assert result["points"] < 10


# ===========================================================================
# 5. Sender analysis tests
# ===========================================================================

class TestSenderAnalyzer:
    def test_display_name_brand_mismatch(self):
        result = analyze_sender(
            from_addr="support@evil-domain.xyz",
            display_name="SBI Bank Support"
        )
        assert "display_name_brand_mismatch" in result["flags"]
        assert result["points"] > 0

    def test_reply_to_mismatch(self):
        result = analyze_sender(
            from_addr="support@sbi.co.in",
            reply_to="attacker@gmail.com"
        )
        assert "reply_to_domain_mismatch" in result["flags"]

    def test_freemail_impersonation(self):
        result = analyze_sender(
            from_addr="sbi.support@gmail.com",
            display_name="SBI Bank"
        )
        assert "freemail_impersonation" in result["flags"]

    def test_lookalike_domain(self):
        result = analyze_sender(from_addr="support@paypa1.com")
        assert "lookalike_sender_domain" in result["flags"]

    def test_spf_fail(self):
        headers = {"authentication-results": "mx.example.com; spf=fail (domain does not designate)"}
        result = analyze_sender(
            from_addr="support@sbi.co.in",
            headers=headers
        )
        assert "spf_fail" in result["flags"]

    def test_dmarc_fail(self):
        headers = {"authentication-results": "mx.example.com; dmarc=fail"}
        result = analyze_sender(from_addr="no-reply@amazon.com", headers=headers)
        assert "dmarc_fail" in result["flags"]

    def test_legit_sender_no_flags(self):
        result = analyze_sender(
            from_addr="alerts@sbibank.com",
            display_name="SBI Alerts",
            headers={}
        )
        # May have brand mismatch but should have low points
        assert result["points"] < 30

    def test_points_bounded(self):
        result = analyze_sender(
            from_addr="paypal-support@gmail.com",
            display_name="PayPal Security",
            reply_to="steal@evil.com",
            headers={"authentication-results": "spf=fail; dkim=fail; dmarc=fail"}
        )
        assert 0 <= result["points"] <= 50


# ===========================================================================
# 6. analyze_email structure and threshold tests
# ===========================================================================

class TestAnalyzeEmail:
    def test_output_structure(self):
        raw = "Dear Customer, click http://evil.xyz/login to verify your account now."
        result = analyze_email(raw)
        assert "score" in result
        assert "verdict" in result
        assert "breakdown" in result
        assert "urls" in result
        assert "keywords" in result
        assert "sender_flags" in result
        assert "ml_probability" in result
        assert "reasons" in result
        assert "action" in result

    def test_score_range(self):
        result = analyze_email("Hello, how are you? This is a test email.")
        assert 0 <= result["score"] <= 100

    def test_ml_probability_range(self):
        result = analyze_email("Dear customer, urgent action required. Click http://evil.top/login now!")
        assert 0.0 <= result["ml_probability"] <= 1.0

    def test_verdict_values(self):
        result = analyze_email("Please find the attached meeting notes.")
        assert result["verdict"] in ("SAFE", "SUSPICIOUS", "PHISHING")

    def test_reasons_sorted_descending(self):
        result = analyze_email(
            "URGENT: Your account will be suspended! "
            "Click http://evil.xyz/login/verify?user=x to update your credentials immediately."
        )
        points_list = [r["points"] for r in result["reasons"]]
        assert points_list == sorted(points_list, reverse=True)

    def test_breakdown_keys(self):
        result = analyze_email("Test email body")
        bd = result["breakdown"]
        assert set(bd.keys()) >= {"url", "keyword", "sender", "ml"}

    def test_body_only_no_headers(self):
        # Should not crash when given plain body without RFC headers
        result = analyze_email("Hello! No headers here, just plain text.")
        assert isinstance(result["score"], int)

    def test_sender_override(self):
        result = analyze_email(
            "Please pay us now.",
            sender="phish@evil-sbi-kyc.top"
        )
        assert isinstance(result, dict)


# ===========================================================================
# 7. Sample email file tests (safe < 31, phishing > 60)
# ===========================================================================

SAMPLE_DIR = PROJECT_ROOT / "sample_emails"

SAFE_FILES = [
    "safe_01_bank_alert.txt",
    "safe_02_hr_welcome.txt",
    "safe_03_meeting_invite.txt",
    "safe_04_irctc_booking.txt",
    "safe_05_bank_statement.txt",
    "safe_06_otp_legit.txt",
]

PHISH_FILES = [
    "phish_01_sbi_kyc.txt",
    "phish_02_google_lottery.txt",
    "phish_03_it_helpdesk.txt",
    "phish_04_paypal_fake.txt",
    "phish_05_phonepe_upi.txt",
    "phish_06_incometax_refund.txt",
]


@pytest.mark.parametrize("filename", SAFE_FILES)
def test_safe_emails_score_below_31(filename: str):
    """Safe sample emails should score below 31."""
    path = SAMPLE_DIR / filename
    raw = path.read_text(encoding="utf-8")
    result = analyze_email(raw)
    assert result["score"] < 31, (
        f"{filename}: score={result['score']}, verdict={result['verdict']}, "
        f"breakdown={result['breakdown']}, reasons={result['reasons'][:3]}"
    )


@pytest.mark.parametrize("filename", PHISH_FILES)
def test_phishing_emails_score_above_60(filename: str):
    """Phishing sample emails should score above 60."""
    path = SAMPLE_DIR / filename
    raw = path.read_text(encoding="utf-8")
    result = analyze_email(raw)
    assert result["score"] > 60, (
        f"{filename}: score={result['score']}, verdict={result['verdict']}, "
        f"breakdown={result['breakdown']}, reasons={result['reasons'][:3]}"
    )


# ===========================================================================
# 8. ML output range sanity
# ===========================================================================

class TestMLModel:
    def test_predict_proba_range(self):
        from core.ml_model import predict_proba
        prob = predict_proba("Your account is suspended, login immediately.")
        assert 0.0 <= prob <= 1.0

    def test_predict_proba_phishing_higher(self):
        from core.ml_model import predict_proba
        phish_prob = predict_proba(
            "URGENT: Account suspended. Click http://evil.xyz/login to verify credentials. OTP required."
        )
        safe_prob = predict_proba(
            "Hi Rahul, please review the attached meeting agenda for Monday. Best regards, Priya."
        )
        # Phishing should score higher than safe
        assert phish_prob > safe_prob

    def test_top_words_returns_list(self):
        from core.ml_model import top_words
        words = top_words("Your account has been suspended. Click here to verify.")
        assert isinstance(words, list)

    def test_load_metrics_returns_dict(self):
        from core.ml_model import load_metrics
        metrics = load_metrics()
        assert isinstance(metrics, dict)
