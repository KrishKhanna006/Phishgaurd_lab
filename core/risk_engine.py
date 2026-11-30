"""
core/risk_engine.py
Risk scoring engine for phishing email analysis.
Author: Krish Khanna
"""

from __future__ import annotations

from typing import Dict, List

from core.preprocessing import parse_email, clean_text
from core.url_extractor import extract_urls, analyze_url
from core.keyword_detector import detect_keywords
from core.sender_analyzer import analyze_sender
from core.ml_model import predict_proba, top_words

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

CONFIG: Dict = {
    "weights": {
        "url": 0.30,
        "keyword": 0.25,
        "sender": 0.20,
        "ml": 0.25,
    },
    "thresholds": {
        "safe": 30,
        "suspicious": 60,
    },
    "url_max_points": 40,
    "keyword_max_points": 35,
    "sender_max_points": 30,
    "ml_max_points": 40,
}

_VERDICTS = ["SAFE", "SUSPICIOUS", "PHISHING"]


def _verdict_from_score(score: int) -> str:
    if score <= CONFIG["thresholds"]["safe"]:
        return "SAFE"
    elif score <= CONFIG["thresholds"]["suspicious"]:
        return "SUSPICIOUS"
    else:
        return "PHISHING"


def _action_from_verdict(verdict: str) -> str:
    actions = {
        "SAFE": "No action required. Email appears legitimate.",
        "SUSPICIOUS": "Exercise caution. Do not click links or share credentials. Verify sender through official channels.",
        "PHISHING": "DELETE immediately. Do not click any links, open attachments, or reply. Report to your security team.",
    }
    return actions.get(verdict, "")


def analyze_email(raw_text: str, sender: str = "", subject: str = "") -> dict:
    """Analyse a raw email for phishing indicators and return a risk report.

    Parameters
    ----------
    raw_text : str
        Full raw email (with or without headers). If no headers detected,
        treated as body-only text.
    sender : str
        Optional override for sender address (used if headers absent).
    subject : str
        Optional override for subject (used if headers absent).

    Returns
    -------
    dict
        {
          "score": int,
          "verdict": str,
          "breakdown": {"url": int, "keyword": int, "sender": int, "ml": int},
          "urls": list[dict],
          "keywords": list[dict],
          "sender_flags": list[str],
          "ml_probability": float,
          "reasons": [{"reason": str, "points": int}],  # sorted descending
          "action": str
        }
    """
    # --- Parse email ---
    parsed = parse_email(raw_text)

    # Override with passed-in values when headers are absent
    effective_from = parsed["from_addr"] or sender
    effective_subject = parsed["subject"] or subject
    effective_display = parsed["display_name"] or ""
    effective_reply_to = parsed["reply_to"] or ""
    effective_headers = parsed["headers"] or {}

    body_text = parsed["body_text"] or ""
    body_html = parsed["body_html"] or ""

    # Combine text sources for keyword/ML analysis
    combined_text = " ".join(filter(None, [
        effective_subject, body_text, clean_text(body_html)
    ]))

    # --- URL analysis ---
    urls = extract_urls(body_text, body_html)
    url_analyses = [analyze_url(u["url"], u.get("link_text", "")) for u in urls]
    url_raw_points = sum(u["points"] for u in url_analyses)
    url_score = min(url_raw_points, CONFIG["url_max_points"])

    # --- Keyword analysis ---
    kw_result = detect_keywords(combined_text)
    kw_score = min(kw_result["points"], CONFIG["keyword_max_points"])

    # --- Sender analysis ---
    sender_result = analyze_sender(
        effective_from,
        display_name=effective_display,
        reply_to=effective_reply_to,
        headers=effective_headers,
    )
    sender_score = min(sender_result["points"], CONFIG["sender_max_points"])

    # --- ML analysis ---
    ml_text = combined_text if combined_text.strip() else raw_text
    try:
        ml_prob = predict_proba(ml_text)
    except Exception:
        ml_prob = 0.5  # neutral if model unavailable

    ml_score = min(int(ml_prob * CONFIG["ml_max_points"]), CONFIG["ml_max_points"])

    # --- Weighted total (0–100) ---
    w = CONFIG["weights"]
    max_points = (
        CONFIG["url_max_points"] * w["url"]
        + CONFIG["keyword_max_points"] * w["keyword"]
        + CONFIG["sender_max_points"] * w["sender"]
        + CONFIG["ml_max_points"] * w["ml"]
    )
    raw_weighted = (
        url_score * w["url"]
        + kw_score * w["keyword"]
        + sender_score * w["sender"]
        + ml_score * w["ml"]
    )
    # Scale to 0–100
    score = int(min(100, (raw_weighted / max_points) * 100)) if max_points > 0 else 0

    verdict = _verdict_from_score(score)

    # --- Build reasons list ---
    reasons: List[Dict] = []

    if url_score > 0:
        for ua in url_analyses:
            for flag in ua["flags"]:
                reasons.append({"reason": f"URL flag: {flag} ({ua['url'][:60]})", "points": ua["points"]})

    if kw_score > 0:
        seen_phrases: set = set()
        for m in kw_result["matches"]:
            phrase = m["phrase"]
            if phrase not in seen_phrases:
                reasons.append({"reason": f"Keyword [{m['category']}]: \"{phrase}\"", "points": m["weight"]})
                seen_phrases.add(phrase)

    if sender_score > 0:
        for flag in sender_result["flags"]:
            reasons.append({"reason": f"Sender flag: {flag}", "points": 10})

    if ml_prob > 0.3:
        ml_words = top_words(ml_text, n=5)
        words_str = ", ".join(ml_words) if ml_words else "N/A"
        reasons.append({
            "reason": f"ML model: {ml_prob:.0%} phishing probability (top words: {words_str})",
            "points": ml_score,
        })

    # Sort reasons descending by points
    reasons.sort(key=lambda r: r["points"], reverse=True)

    return {
        "score": score,
        "verdict": verdict,
        "breakdown": {
            "url": url_score,
            "keyword": kw_score,
            "sender": sender_score,
            "ml": ml_score,
        },
        "urls": url_analyses,
        "keywords": kw_result["matches"],
        "sender_flags": sender_result["flags"],
        "ml_probability": ml_prob,
        "reasons": reasons,
        "action": _action_from_verdict(verdict),
    }
