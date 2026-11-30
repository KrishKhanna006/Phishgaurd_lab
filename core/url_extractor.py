"""
core/url_extractor.py
URL extraction and analysis for phishing detection.
Author: Krish Khanna
"""

from __future__ import annotations

import re
import unicodedata
from typing import List, Dict
from urllib.parse import urlparse, unquote

try:
    from bs4 import BeautifulSoup
    _BS4_AVAILABLE = True
except ImportError:
    _BS4_AVAILABLE = False

try:
    import tldextract
    # Force offline mode — no network calls
    _tld_extractor = tldextract.TLDExtract(suffix_list_urls=())
    def _extract_tld(url: str):
        return _tld_extractor(url)
    _TLD_AVAILABLE = True
except ImportError:
    _TLD_AVAILABLE = False
    def _extract_tld(url: str):  # type: ignore[misc]
        return None


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".click", ".zip"}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "tiny.cc", "shorturl.at", "cutt.ly",
}

BRAND_NAMES = [
    "paypal", "google", "amazon", "sbi", "hdfc", "icici",
    "paytm", "phonepe", "microsoft", "apple", "netflix",
]

PATH_KEYWORDS = {"login", "verify", "update", "secure", "account", "signin", "password",
                 "confirm", "banking", "auth", "validate", "recovery", "support"}

URL_REGEX = re.compile(
    r"https?://[^\s\"'<>()[\]{},|\\^`]+"
    r"|www\.[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}[^\s\"'<>()[\]{},|\\^`]*",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Own Levenshtein implementation (no external library)
# ---------------------------------------------------------------------------

def _levenshtein(s1: str, s2: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if s1 == s2:
        return 0
    len1, len2 = len(s1), len(s2)
    if len1 == 0:
        return len2
    if len2 == 0:
        return len1

    # Use two rows to save memory
    prev = list(range(len2 + 1))
    curr = [0] * (len2 + 1)

    for i in range(1, len1 + 1):
        curr[0] = i
        for j in range(1, len2 + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            curr[j] = min(
                prev[j] + 1,       # deletion
                curr[j - 1] + 1,   # insertion
                prev[j - 1] + cost # substitution
            )
        prev, curr = curr, prev

    return prev[len2]


def _char_substitutions(text: str) -> str:
    """Apply common leet/typosquat substitutions to normalise text."""
    subs = {
        "0": "o", "1": "l", "@": "a", "3": "e",
        "4": "a", "5": "s", "7": "t", "$": "s",
    }
    result = []
    i = 0
    text = text.lower()
    while i < len(text):
        # rn -> m
        if text[i:i+2] == "rn":
            result.append("m")
            i += 2
        elif text[i] in subs:
            result.append(subs[text[i]])
            i += 1
        else:
            result.append(text[i])
            i += 1
    return "".join(result)


def _is_typosquat(candidate: str) -> tuple[bool, str]:
    """Return (is_typosquat, matched_brand) for a domain candidate."""
    normalised = _char_substitutions(candidate.lower())
    for brand in BRAND_NAMES:
        # Exact match after substitution
        if normalised == brand:
            return True, brand
        # Edit distance ≤ 2 for brands of length ≥ 4
        if len(brand) >= 4 and _levenshtein(normalised, brand) <= 2:
            return True, brand
    return False, ""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_urls(body_text: str, body_html: str = "") -> List[Dict]:
    """Extract URLs from plain text and/or HTML body.

    Parameters
    ----------
    body_text : str
        Plain-text body of the email.
    body_html : str
        HTML body of the email (optional).

    Returns
    -------
    list[dict]
        Each item: {"url": str, "link_text": str}
    """
    seen: set = set()
    results: List[Dict] = []

    def _add(url: str, link_text: str = "") -> None:
        url = url.rstrip(".,;:!?)")
        if url and url not in seen:
            seen.add(url)
            results.append({"url": url, "link_text": link_text.strip()})

    # Extract from plain text via regex
    for m in URL_REGEX.finditer(body_text or ""):
        _add(m.group())

    # Extract from HTML via BeautifulSoup (href + visible text)
    if body_html and _BS4_AVAILABLE:
        try:
            soup = BeautifulSoup(body_html, "html.parser")
            for tag in soup.find_all("a", href=True):
                href = tag["href"].strip()
                if href.startswith("mailto:"):
                    continue
                visible = tag.get_text(separator=" ").strip()
                if href:
                    _add(href, visible)
        except Exception:
            pass
    elif body_html:
        # Fallback: regex on HTML
        for m in URL_REGEX.finditer(body_html):
            _add(m.group())

    return results


def analyze_url(url: str, link_text: str = "") -> dict:
    """Analyse a single URL for phishing indicators.

    Parameters
    ----------
    url : str
        URL to analyse.
    link_text : str
        Visible anchor text (from HTML).

    Returns
    -------
    dict
        {"url": str, "flags": list[str], "points": int, "details": dict}
    """
    flags: List[str] = []
    details: Dict = {}
    points = 0

    # Ensure scheme present for urlparse
    parse_url = url if re.match(r"https?://", url, re.IGNORECASE) else "http://" + url

    try:
        parsed = urlparse(parse_url)
    except Exception:
        return {"url": url, "flags": ["parse_error"], "points": 5, "details": {}}

    hostname = (parsed.hostname or "").lower()
    full_url = url

    # --- IP address host ---
    ip_pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$|"
        r"^\[?[0-9a-fA-F:]+\]?$"  # IPv6
    )
    if hostname and ip_pattern.match(hostname):
        flags.append("ip_host")
        details["ip_host"] = hostname
        points += 20

    # --- URL length > 75 ---
    if len(full_url) > 75:
        flags.append("long_url")
        details["url_length"] = len(full_url)
        points += 5

    # --- More than 3 subdomains ---
    if _TLD_AVAILABLE:
        ext = _extract_tld(full_url)
        registered = f"{ext.domain}.{ext.suffix}" if ext and ext.domain and ext.suffix else hostname
        subdomains = ext.subdomain if ext else ""
    else:
        # Fallback: count dots in hostname
        parts = hostname.split(".")
        registered = ".".join(parts[-2:]) if len(parts) >= 2 else hostname
        subdomains = ".".join(parts[:-2]) if len(parts) > 2 else ""

    sub_count = len(subdomains.split(".")) if subdomains else 0
    if sub_count > 3:
        flags.append("many_subdomains")
        details["subdomain_count"] = sub_count
        points += 10

    # --- '@' in URL ---
    if "@" in full_url:
        flags.append("at_in_url")
        points += 15

    # --- More than 3 hyphens in hostname ---
    hyphen_count = hostname.count("-")
    if hyphen_count > 3:
        flags.append("many_hyphens")
        details["hyphen_count"] = hyphen_count
        points += 10

    # --- Non-HTTPS ---
    if parsed.scheme.lower() == "http":
        flags.append("non_https")
        points += 8

    # --- Suspicious TLD ---
    tld_part = "." + hostname.split(".")[-1] if "." in hostname else ""
    if tld_part.lower() in SUSPICIOUS_TLDS:
        flags.append("suspicious_tld")
        details["tld"] = tld_part
        points += 15

    # --- URL shortener ---
    # Strip www. for comparison
    bare_host = hostname.lstrip("www.") if hostname.startswith("www.") else hostname
    if bare_host in SHORTENERS or hostname in SHORTENERS:
        flags.append("url_shortener")
        details["shortener"] = hostname
        points += 15

    # --- Punycode (xn--) ---
    if "xn--" in hostname.lower():
        flags.append("punycode")
        points += 20

    # --- Link text vs href domain mismatch ---
    if link_text:
        # Check if link_text looks like a URL/domain with a different domain
        text_urls = URL_REGEX.findall(link_text)
        if text_urls:
            try:
                text_parsed = urlparse(text_urls[0] if re.match(r"https?://", text_urls[0]) else "http://" + text_urls[0])
                text_host = (text_parsed.hostname or "").lower()
                if text_host and hostname and text_host != hostname:
                    # Extract registered domain for comparison
                    if _TLD_AVAILABLE:
                        ext_text = _extract_tld("http://" + text_host)
                        ext_href = _extract_tld("http://" + hostname)
                        reg_text = f"{ext_text.domain}.{ext_text.suffix}" if ext_text and ext_text.domain else text_host
                        reg_href = f"{ext_href.domain}.{ext_href.suffix}" if ext_href and ext_href.domain else hostname
                    else:
                        parts_t = text_host.split(".")
                        parts_h = hostname.split(".")
                        reg_text = ".".join(parts_t[-2:])
                        reg_href = ".".join(parts_h[-2:])
                    if reg_text != reg_href:
                        flags.append("link_text_mismatch")
                        details["link_text_domain"] = text_host
                        details["href_domain"] = hostname
                        points += 20
            except Exception:
                pass

    # --- Typosquatting of brands ---
    if _TLD_AVAILABLE:
        ext2 = _extract_tld(parse_url)
        domain_candidate = ext2.domain if ext2 else hostname
    else:
        parts = hostname.split(".")
        domain_candidate = parts[-2] if len(parts) >= 2 else hostname

    is_ts, matched_brand = _is_typosquat(domain_candidate)
    if is_ts and matched_brand not in domain_candidate:
        # Only flag if the actual domain is NOT exactly the brand
        flags.append("typosquat")
        details["typosquat_brand"] = matched_brand
        details["domain_candidate"] = domain_candidate
        points += 25
    elif is_ts and matched_brand in hostname and not _is_legit_brand_domain(hostname, matched_brand):
        # Brand name in a non-brand domain (e.g. paypal.secure-login.xyz)
        flags.append("brand_in_subdomain_or_path")
        details["brand_in_domain"] = matched_brand
        points += 20

    # --- Brand in subdomain/path of unrelated domain ---
    path_lower = (parsed.path or "").lower()
    full_lower = full_url.lower()
    for brand in BRAND_NAMES:
        if brand in full_lower and not _is_legit_brand_domain(hostname, brand):
            if brand in (subdomains or "").lower() or brand in path_lower:
                if "brand_in_subdomain_or_path" not in flags:
                    flags.append("brand_in_subdomain_or_path")
                    details["brand_in_path"] = brand
                    points += 15
                break

    # --- Suspicious path words ---
    path_words_found = [w for w in PATH_KEYWORDS if w in path_lower]
    if path_words_found:
        flags.append("suspicious_path_words")
        details["path_keywords"] = path_words_found
        points += min(10, 3 * len(path_words_found))

    return {
        "url": url,
        "flags": flags,
        "points": min(points, 100),
        "details": details,
    }


def _is_legit_brand_domain(hostname: str, brand: str) -> bool:
    """Return True if the hostname is likely a legitimate brand domain."""
    legit_map = {
        "paypal": ["paypal.com"],
        "google": ["google.com", "google.co.in", "googleapis.com", "googlemail.com"],
        "amazon": ["amazon.com", "amazon.in", "amazonaws.com"],
        "sbi": ["sbi.co.in", "onlinesbi.com", "sbionline.in", "sbibank.com", "sbi.co"],
        "hdfc": ["hdfcbank.com", "hdfc.com"],
        "icici": ["icicibank.com", "icici.com"],
        "paytm": ["paytm.com"],
        "phonepe": ["phonepe.com"],
        "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
        "apple": ["apple.com", "icloud.com"],
        "netflix": ["netflix.com"],
    }
    allowed = legit_map.get(brand, [])
    return any(hostname == d or hostname.endswith("." + d) for d in allowed)
