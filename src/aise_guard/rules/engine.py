"""Minimal deterministic rule engine (framework layer L4).

High-precision, auditable rules complement the ML classifiers. In the full
Tier-A package these rules are authored in YAML (ruleset_v1.yaml); here a small
built-in ruleset keeps the segment self-contained and unit-testable in CI.

Each rule maps a boolean condition over the feature dictionary to a RuleFiring
with a severity and an axis (intent / provenance / joint).
"""
from __future__ import annotations

from typing import Dict, List

from aise_guard.schemas import RuleFiring

# A rule = (rule_id, severity, axis, predicate, message)
_Rule = tuple


def _ip_literal(f: Dict[str, float]) -> bool:
    return f.get("is_ip_literal", 0.0) >= 1.0


def _at_symbol(f: Dict[str, float]) -> bool:
    return f.get("has_at_symbol", 0.0) >= 1.0


def _shortener_with_keyword(f: Dict[str, float]) -> bool:
    return f.get("is_url_shortener", 0.0) >= 1.0 and f.get(
        "suspicious_keyword_in_url", 0.0
    ) >= 1.0


def _redirect(f: Dict[str, float]) -> bool:
    return f.get("redirect_pattern_flag", 0.0) >= 1.0


RULESET: List[_Rule] = [
    ("R-URL-IP-LITERAL", "high", "intent", _ip_literal,
     "URL uses a raw IP address instead of a domain name."),
    ("R-URL-AT-SYMBOL", "medium", "intent", _at_symbol,
     "URL contains an '@' symbol, which can hide the true destination."),
    ("R-URL-SHORTENER-LURE", "medium", "intent", _shortener_with_keyword,
     "Shortened URL combined with credential-related keywords."),
    ("R-URL-OPEN-REDIRECT", "high", "intent", _redirect,
     "URL shows an open-redirect pattern."),
]


def evaluate_rules(features: Dict[str, float]) -> List[RuleFiring]:
    """Return the list of rules that fire for the given feature dictionary."""
    firings: List[RuleFiring] = []
    for rule_id, severity, axis, predicate, message in RULESET:
        try:
            if predicate(features):
                firings.append(
                    RuleFiring(rule_id=rule_id, severity=severity,
                               axis=axis, message=message)
                )
        except Exception:  # a faulty rule must never crash the pipeline
            continue
    return firings
