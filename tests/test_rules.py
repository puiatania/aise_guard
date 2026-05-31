"""Tests for the rule engine (L4) and an end-to-end L3->L4->L7/L8 slice."""
from aise_guard.features.url_lexical import extract_url_features, url_risk
from aise_guard.fusion import fuse
from aise_guard.rules.engine import evaluate_rules
from aise_guard.schemas import FusionInput, Quadrant, RiskBand


def test_ip_literal_rule_fires():
    f = extract_url_features("http://10.0.0.5/secure/login")
    firings = evaluate_rules(f)
    ids = {r.rule_id for r in firings}
    assert "R-URL-IP-LITERAL" in ids


def test_clean_url_fires_no_rules():
    f = extract_url_features("https://www.example.com/help")
    assert evaluate_rules(f) == []


def test_end_to_end_malicious_url_pipeline():
    """L3 features -> L4 rules -> L7/L8 fusion produces a high-risk verdict."""
    url = "http://192.168.0.1/verify-account"
    feats = extract_url_features(url)
    firings = evaluate_rules(feats)
    verdict, risk = fuse(
        FusionInput(
            intent_calib=0.30,            # ML alone is unsure
            provenance_calib=0.85,        # looks AI-generated
            rule_firings=firings,         # but a high-severity rule fires
            url_risk=url_risk(url),
        )
    )
    # The high-severity IP-literal rule imposes a HIGH-band floor and, with AI
    # provenance, lands the artefact in the malicious-AI quadrant D.
    assert verdict.quadrant == Quadrant.D
    assert risk.risk_score >= 50
    assert risk.risk_band in (RiskBand.HIGH, RiskBand.CRITICAL)
