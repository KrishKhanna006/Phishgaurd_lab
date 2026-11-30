"""
core/keyword_detector.py
Keyword and phrase detection for phishing emails.
Author: Krish Khanna
"""

from __future__ import annotations

import re
from typing import List, Dict, Tuple

# ---------------------------------------------------------------------------
# Keyword database: (phrase, weight)
# ---------------------------------------------------------------------------

_KEYWORD_DB: Dict[str, List[Tuple[str, int]]] = {
    "urgency": [
        ("urgent", 2), ("immediately", 3), ("action required", 4),
        ("act now", 4), ("limited time", 2), ("expires today", 4),
        ("account will be suspended", 5), ("within 24 hours", 4),
        ("account has been locked", 5), ("last warning", 4),
        ("final notice", 4), ("respond immediately", 3),
        ("deadline", 2), ("time-sensitive", 3), ("do not delay", 3),
        ("jaldi karo", 3), ("turant", 3), ("abhi karo", 3),
        ("kal tak", 3), ("aaj hi", 3),
    ],
    "threat": [
        ("your account will be closed", 5), ("legal action", 5),
        ("report to authorities", 4), ("face consequences", 4),
        ("terminate your account", 5), ("banned", 3),
        ("suspended", 3), ("blocked", 3), ("restricted", 3),
        ("violation detected", 4), ("unauthorised access", 4),
        ("unauthorized access", 4), ("fraud detected", 4),
        ("you will be charged", 3), ("penalty", 3), ("fine", 2),
        ("band ho jayega", 4), ("bund ho jayega", 4),
    ],
    "credential_request": [
        ("enter your password", 5), ("confirm your password", 5),
        ("provide your credentials", 5), ("login details", 4),
        ("update your information", 3), ("verify your identity", 4),
        ("click here to login", 4), ("click here to verify", 4),
        ("sign in now", 3), ("username and password", 5),
        ("enter your pin", 5), ("atm pin", 5), ("debit card number", 5),
        ("credit card number", 5), ("card details", 4), ("cvv", 4),
        ("apna password batao", 5), ("pin enter karo", 5),
        ("net banking password", 5), ("internet banking", 3),
    ],
    "financial_lure": [
        ("you have won", 5), ("congratulations", 2), ("prize", 3),
        ("lottery", 5), ("cash reward", 5), ("free money", 5),
        ("gift card", 3), ("unclaimed refund", 4), ("tax refund", 4),
        ("cashback offer", 3), ("bonus", 2), ("reward points", 2),
        ("special offer", 2), ("exclusive deal", 2), ("claim your reward", 4),
        ("you are selected", 3), ("lucky winner", 5),
        ("inaam", 4), ("inam mila", 4), ("paisa milega", 4),
        ("free recharge", 4), ("free data", 3),
    ],
    "generic_greeting": [
        ("dear customer", 3), ("dear user", 3), ("dear account holder", 3),
        ("dear valued customer", 3), ("dear sir/madam", 2),
        ("dear beneficiary", 4), ("dear winner", 4),
        ("dear member", 2), ("to whom it may concern", 2),
        ("hello friend", 2), ("dear client", 2),
    ],
    "impersonation": [
        ("it helpdesk", 2), ("technical support", 2), ("customer support", 2),
        ("help desk", 2), ("system administrator", 2), ("it department", 2),
        ("security team", 2), ("fraud prevention team", 3),
        ("account security", 2), ("bank security", 3),
        ("rbi", 2), ("reserve bank", 2), ("income tax department", 3),
        ("uidai", 2), ("npci", 2), ("bhim upi", 2),
        ("neft", 1), ("rtgs", 1), ("imps", 1),
    ],
    "otp_kyc_payment": [
        ("otp", 4), ("one time password", 5), ("share your otp", 5),
        ("kyc update", 4), ("kyc verification", 4), ("complete your kyc", 4),
        ("kyc pending", 4), ("aadhaar", 3), ("pan card", 3),
        ("link your aadhaar", 4), ("upi pin", 5), ("upi id", 3),
        ("google pay", 2), ("phonepe", 2), ("paytm", 2),
        ("pay now", 3), ("make payment", 2), ("transfer funds", 3),
        ("otp share mat karo", 5), ("otp batao", 5), ("apna otp", 5),
        ("kyc poori karo", 4), ("upi se bhejo", 3),
    ],
}

# Points cap per category
_CAP: Dict[str, int] = {
    "urgency": 15,
    "threat": 20,
    "credential_request": 25,
    "financial_lure": 15,
    "generic_greeting": 8,
    "impersonation": 10,
    "otp_kyc_payment": 20,
}


def detect_keywords(text: str) -> dict:
    """Detect phishing keywords and phrases in the given text.

    Parameters
    ----------
    text : str
        Input text (cleaned or raw, case-insensitive matching applied).

    Returns
    -------
    dict
        {
          "matches": [{"phrase", "category", "start", "end", "weight"}],
          "points": int   (sum of weights, capped per category)
        }
    """
    if not text:
        return {"matches": [], "points": 0}

    text_lower = text.lower()
    matches: List[Dict] = []
    category_points: Dict[str, int] = {cat: 0 for cat in _KEYWORD_DB}

    for category, phrases in _KEYWORD_DB.items():
        for phrase, weight in phrases:
            # Whole-phrase matching (word boundaries)
            # We escape the phrase for regex and use a liberal boundary
            escaped = re.escape(phrase)
            # Use lookahead/lookbehind for word-boundary-like matching
            pattern = r"(?<![a-z0-9])" + escaped + r"(?![a-z0-9])"
            for m in re.finditer(pattern, text_lower):
                matches.append({
                    "phrase": phrase,
                    "category": category,
                    "start": m.start(),
                    "end": m.end(),
                    "weight": weight,
                })
                category_points[category] += weight

    # Apply per-category cap
    total = 0
    for cat, pts in category_points.items():
        total += min(pts, _CAP[cat])

    return {"matches": matches, "points": total}
