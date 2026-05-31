"""Sanity tests for the lexical URL feature extractor (L3) and url_risk."""
from aise_guard.features.url_lexical import extract_url_features, url_risk


def test_ip_literal_detected():
    f = extract_url_features("http://192.168.0.1/login")
    assert f["is_ip_literal"] == 1.0
    assert f["suspicious_keyword_in_url"] == 1.0


def test_clean_https_domain_is_low_risk():
    f = extract_url_features("https://www.example.com/about")
    assert f["is_https"] == 1.0
    assert f["is_ip_literal"] == 0.0
    assert url_risk("https://www.example.com/about") == 0.0


def test_shortener_detected():
    f = extract_url_features("https://bit.ly/verify-account")
    assert f["is_url_shortener"] == 1.0


def test_at_symbol_obfuscation():
    f = extract_url_features("http://example.com@evil.test/login")
    assert f["has_at_symbol"] == 1.0


def test_url_risk_is_bounded():
    r = url_risk("http://192.168.0.1@bit.ly/verify?redirect=http://x")
    assert 0.0 <= r <= 1.0
    assert r > 0.0


def test_query_param_count():
    f = extract_url_features("https://example.com/p?a=1&b=2&c=3")
    assert f["query_param_count"] == 3.0
