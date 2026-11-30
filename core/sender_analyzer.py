"""
core/sender_analyzer.py
Sender analysis for phishing detection.
Author: Krish Khanna
"""

from __future__ import annotations

import re
from typing import List, Dict, Optional

# Reuse levenshtein and constants from url_extractor
from core.url_extractor import (
    _levenshtein, _char_substitutions, BRAND_NAMES, _is_legit_brand_domain, SUSPICIOUS_TLDS
)

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "yahoo.co.in",
    "hotmail.com", "outlook.com", "rediffmail.com", "ymail.com",
    "protonmail.com", "icloud.com", "live.com", "aol.com",
    "mail.com", "zoho.com", "tutanota.com", "inbox.com",
}


def _extract_domain(email_addr: str) -> str:
    """Extract domain part from an email address."""
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower()
    return email_addr.strip().lower()


def analyze_sender(
    from_addr: str,
    display_name: str = "",
    reply_to: str = "",
    headers: Optional[Dict] = None,
) -> dict:
    """Analyse the sender fields of an email for phishing indicators.

    Parameters
    ----------
    from_addr : str
        The From: email address.
    display_name : str
        The display/friendly name from the From: header.
    reply_to : str
        The Reply-To: email address.
    headers : dict, optional
        Full headers dict (used to check Authentication-Results).

    Returns
    -------
    dict
        {"flags": list[str], "points": int}
    """
    flags: List[str] = []
    points = 0
    headers = headers or {}
    from_domain = _extract_domain(from_addr)

    # --- Display-name brand vs From-domain mismatch ---
    if display_name:
        dn_lower = display_name.lower()
        for brand in BRAND_NAMES:
            if brand in dn_lower:
                # Display name mentions brand — check if domain is legitimate
                if not _is_legit_brand_domain(from_domain, brand):
                    flags.append("display_name_brand_mismatch")
                    points += 20
                break

    # --- Reply-To != From domain ---
    if reply_to:
        reply_domain = _extract_domain(reply_to)
        if reply_domain and from_domain and reply_domain != from_domain:
            flags.append("reply_to_domain_mismatch")
            points += 15

    # --- Free-mail impersonating brand ---
    if from_domain in FREE_MAIL_DOMAINS:
        # Check if display name or local part suggests a brand
        local_part = from_addr.split("@")[0].lower() if "@" in from_addr else ""
        dn_lower = display_name.lower()
        for brand in BRAND_NAMES:
            if brand in local_part or brand in dn_lower:
                flags.append("freemail_impersonation")
                points += 20
                break

    # --- Lookalike sender domain (typosquat) ---
    if from_domain:
        # Extract the second-level domain for comparison
        parts = from_domain.split(".")
        sld = parts[-2] if len(parts) >= 2 else from_domain
        normalised_sld = _char_substitutions(sld)
        for brand in BRAND_NAMES:
            if sld != brand:
                if normalised_sld == brand or (_levenshtein(normalised_sld, brand) <= 2 and len(brand) >= 4):
                    flags.append("lookalike_sender_domain")
                    break
        # Also check for brand in domain when registered domain differs
        for brand in BRAND_NAMES:
            if brand in from_domain and not _is_legit_brand_domain(from_domain, brand):
                if "lookalike_sender_domain" not in flags:
                    flags.append("brand_in_sender_domain")
                    points += 15
                break

        # Suspicious TLD in sender domain
        tld_part = ("." + from_domain.split(".")[-1] if "." in from_domain else "").lower()
        if tld_part in SUSPICIOUS_TLDS:
            flags.append("suspicious_sender_tld")
            points += 15

    # Points for lookalike domain
    if "lookalike_sender_domain" in flags:
        points += 20

    # --- Authentication-Results: SPF/DKIM/DMARC fail ---
    auth_results = headers.get("authentication-results", "")
    if not auth_results:
        auth_results = headers.get("Authentication-Results", "")

    if auth_results:
        auth_lower = auth_results.lower()
        spf_fail = re.search(r"spf\s*=\s*(fail|softfail|none)", auth_lower)
        dkim_fail = re.search(r"dkim\s*=\s*(fail|none)", auth_lower)
        dmarc_fail = re.search(r"dmarc\s*=\s*(fail|none)", auth_lower)

        if spf_fail:
            flags.append("spf_fail")
            points += 10
        if dkim_fail:
            flags.append("dkim_fail")
            points += 10
        if dmarc_fail:
            flags.append("dmarc_fail")
            points += 15

    return {"flags": flags, "points": min(points, 50)}
