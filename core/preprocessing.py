"""
core/preprocessing.py
Email parsing and text cleaning utilities.
Author: Krish Khanna
"""

from __future__ import annotations

import email
import html
import re
import unicodedata
from email import policy
from typing import Dict


def parse_email(raw: str) -> dict:
    """Parse a raw email string into structured components.

    Parameters
    ----------
    raw : str
        Raw RFC-2822 email string or plain body text.

    Returns
    -------
    dict
        Keys: headers (dict), from_addr (str), display_name (str),
        reply_to (str), subject (str), body_text (str), body_html (str).
    """
    result: Dict = {
        "headers": {},
        "from_addr": "",
        "display_name": "",
        "reply_to": "",
        "subject": "",
        "body_text": "",
        "body_html": "",
    }

    # Heuristic: if raw contains typical header lines, treat as full email
    has_headers = bool(re.match(r"^(From|To|Subject|Date|MIME-Version|Content-Type|Message-ID):", raw, re.IGNORECASE))

    if has_headers:
        try:
            msg = email.message_from_string(raw, policy=policy.default)
        except Exception:
            msg = email.message_from_string(raw)

        # Collect all headers
        for key in msg.keys():
            result["headers"][key.lower()] = str(msg[key])

        # From field
        from_header = msg.get("From", "")
        result["from_addr"], result["display_name"] = _parse_address(from_header)

        # Reply-To
        reply_to_header = msg.get("Reply-To", "")
        if reply_to_header:
            result["reply_to"], _ = _parse_address(reply_to_header)

        # Subject
        result["subject"] = str(msg.get("Subject", ""))

        # Body extraction
        body_text, body_html = _extract_body(msg)
        result["body_text"] = body_text
        result["body_html"] = body_html

    else:
        # Treat entire raw string as body text
        result["body_text"] = raw

    return result


def _parse_address(addr_str: str) -> tuple[str, str]:
    """Extract email address and display name from an address string.

    Returns
    -------
    tuple[str, str]
        (email_address, display_name)
    """
    addr_str = addr_str.strip()
    if not addr_str:
        return "", ""

    # Format: "Display Name <email@example.com>"
    match = re.match(r'^"?([^"<]*)"?\s*<([^>]+)>', addr_str)
    if match:
        display = match.group(1).strip().strip('"')
        email_addr = match.group(2).strip()
        return email_addr, display

    # Format: plain email
    if "@" in addr_str:
        return addr_str.strip(), ""

    return addr_str, ""


def _extract_body(msg) -> tuple[str, str]:
    """Extract plain-text and HTML body from a parsed email message."""
    body_text = ""
    body_html = ""

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))
            if "attachment" in disposition:
                continue
            if ctype == "text/plain":
                try:
                    body_text += part.get_content() or part.get_payload(decode=True).decode("utf-8", errors="replace")
                except Exception:
                    body_text += str(part.get_payload(decode=False) or "")
            elif ctype == "text/html":
                try:
                    body_html += part.get_content() or part.get_payload(decode=True).decode("utf-8", errors="replace")
                except Exception:
                    body_html += str(part.get_payload(decode=False) or "")
    else:
        ctype = msg.get_content_type()
        try:
            payload = msg.get_content() or msg.get_payload(decode=True)
            if isinstance(payload, bytes):
                payload = payload.decode("utf-8", errors="replace")
            payload = str(payload or "")
        except Exception:
            payload = str(msg.get_payload(decode=False) or "")

        if ctype == "text/html":
            body_html = payload
        else:
            body_text = payload

    return body_text, body_html


def clean_text(text: str) -> str:
    """Clean and normalise text for further processing.

    Steps:
    - Decode HTML entities
    - Normalise Unicode (NFKD)
    - Strip HTML tags
    - Collapse whitespace
    - Lowercase

    Parameters
    ----------
    text : str
        Input text (may contain HTML).

    Returns
    -------
    str
        Cleaned, lowercase string.
    """
    if not text:
        return ""

    # Decode HTML entities (&amp; &nbsp; etc.)
    text = html.unescape(text)

    # Normalise unicode
    text = unicodedata.normalize("NFKD", text)

    # Strip HTML tags
    text = re.sub(r"<[^>]+>", " ", text)

    # Collapse whitespace / newlines
    text = re.sub(r"\s+", " ", text).strip()

    return text.lower()
