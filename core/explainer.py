"""
core/explainer.py
Human-readable explanation generation for phishing analysis results.
Author: Krish Khanna
"""

from __future__ import annotations

from typing import Dict


def explain(analysis: Dict) -> str:
    """Generate a human-readable explanation from an analyze_email result.

    Parameters
    ----------
    analysis : dict
        Output of core.risk_engine.analyze_email().

    Returns
    -------
    str
        Multi-line explanation string.
    """
    score = analysis.get("score", 0)
    verdict = analysis.get("verdict", "UNKNOWN")
    breakdown = analysis.get("breakdown", {})
    reasons = analysis.get("reasons", [])
    action = analysis.get("action", "")
    ml_prob = analysis.get("ml_probability", 0.0)

    lines = [
        "=" * 60,
        f"PHISHGUARD ANALYSIS REPORT",
        "=" * 60,
        f"  Verdict  : {verdict}",
        f"  Score    : {score}/100",
        f"  ML Prob  : {ml_prob:.1%}",
        "",
        "Score Breakdown:",
        f"  URL Risk      : {breakdown.get('url', 0)}",
        f"  Keyword Risk  : {breakdown.get('keyword', 0)}",
        f"  Sender Risk   : {breakdown.get('sender', 0)}",
        f"  ML Risk       : {breakdown.get('ml', 0)}",
        "",
    ]

    if reasons:
        lines.append("Top Risk Indicators:")
        for r in reasons[:10]:
            lines.append(f"  [{r['points']:+d}] {r['reason']}")
        lines.append("")

    urls = analysis.get("urls", [])
    if urls:
        lines.append(f"URLs Found ({len(urls)}):")
        for u in urls[:5]:
            flag_str = ", ".join(u.get("flags", [])) or "none"
            lines.append(f"  {u['url'][:70]}  flags=[{flag_str}]")
        lines.append("")

    sender_flags = analysis.get("sender_flags", [])
    if sender_flags:
        lines.append(f"Sender Issues: {', '.join(sender_flags)}")
        lines.append("")

    lines += [
        "Recommended Action:",
        f"  {action}",
        "=" * 60,
    ]

    return "\n".join(lines)
