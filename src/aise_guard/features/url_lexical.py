"""Lexical URL feature extraction (feature Group E, framework layer L3).

These features are computed purely from the URL string (no network fetch -
deliberately, to avoid SSRF risk, per Chapter 12). They are the AI-resilient
backbone of the framework: an LLM can rewrite the body text of a phishing
message fluently, but the malicious landing URL still exhibits the same
lexical anomalies. Source references: Mohammad et al.; APWG; M3AAWG.

Defensive scope only: this module inspects URLs, it never fetches them.
"""
from __future__ import annotations

import re
from typing import Dict
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "t.ly",
}
SUSPICIOUS_KEYWORDS = (
    "login", "verify", "secure", "update", "account", "payment",
    "wallet", "confirm", "signin", "bank",
)
IP_LITERAL_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
REDIRECT_RE = re.compile(r"(=https?:|redirect=|url=)", re.IGNORECASE)


def _registered_domain(netloc: str) -> str:
    host = netloc.split("@")[-1].split(":")[0].lower()
    return host


def extract_url_features(url: str) -> Dict[str, float]:
    """Return a dictionary of lexical URL features.

    All values are numeric so the dict can feed directly into a model or the
    deterministic rule engine. Binary features use 0.0 / 1.0.
    """
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = _registered_domain(parsed.netloc)
    query = parsed.query or ""

    features: Dict[str, float] = {}
    features["url_length"] = float(len(url))
    features["host_length"] = float(len(host))
    features["num_dots"] = float(host.count("."))
    features["num_hyphens"] = float(host.count("-"))
    features["has_at_symbol"] = 1.0 if "@" in url else 0.0
    features["is_https"] = 1.0 if parsed.scheme == "https" else 0.0
    features["is_ip_literal"] = 1.0 if IP_LITERAL_RE.match(host) else 0.0
    features["is_url_shortener"] = 1.0 if host in SHORTENERS else 0.0
    features["query_param_count"] = float(len([q for q in query.split("&") if q]))
    features["suspicious_keyword_in_url"] = (
        1.0 if any(k in url.lower() for k in SUSPICIOUS_KEYWORDS) else 0.0
    )
    features["redirect_pattern_flag"] = 1.0 if REDIRECT_RE.search(url) else 0.0
    features["digit_ratio_host"] = (
        sum(c.isdigit() for c in host) / len(host) if host else 0.0
    )
    return features


def url_risk(url: str) -> float:
    """Collapse the lexical features into a single risk value in [0, 1].

    A transparent, high-precision heuristic used by the fusion layer for the
    `url_risk` component of the risk score. Tunable per tenant in Tier B.
    """
    f = extract_url_features(url)
    weighted = (
        0.30 * f["is_ip_literal"]
        + 0.20 * f["is_url_shortener"]
        + 0.20 * f["suspicious_keyword_in_url"]
        + 0.15 * f["has_at_symbol"]
        + 0.15 * f["redirect_pattern_flag"]
    )
    return round(min(1.0, weighted), 4)
