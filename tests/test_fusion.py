"""Sanity tests for the dual-axis fusion layer (L7-L8).

These tests assert the framework's signature behaviour: the 2x2 quadrant
assignment, the emerging-threat uplift for quadrant D, the design rule that
provenance does not add direct risk, and rule-driven escalation of intent.
"""
from aise_guard.fusion import assign_quadrant, fuse, risk_band_for
from aise_guard.schemas import FusionInput, Quadrant, RiskBand, RuleFiring


def test_quadrant_assignment_all_four_corners():
    assert assign_quadrant(False, False) == Quadrant.A  # benign human
    assert assign_quadrant(False, True) == Quadrant.B   # benign AI
    assert assign_quadrant(True, False) == Quadrant.C   # malicious human
    assert assign_quadrant(True, True) == Quadrant.D    # malicious AI


def test_benign_human_is_low_risk():
    verdict, risk = fuse(FusionInput(intent_calib=0.05, provenance_calib=0.05))
    assert verdict.quadrant == Quadrant.A
    assert risk.risk_band == RiskBand.LOW


def test_provenance_does_not_add_direct_risk():
    """A benign AI newsletter (B) must not be penalised for being AI-made."""
    benign_human = fuse(FusionInput(intent_calib=0.10, provenance_calib=0.05))
    benign_ai = fuse(FusionInput(intent_calib=0.10, provenance_calib=0.95))
    # Same intent/url/metadata => same score; only the quadrant label differs.
    assert benign_human[1].risk_score == benign_ai[1].risk_score
    assert benign_ai[0].quadrant == Quadrant.B


def test_quadrant_d_gets_emerging_threat_uplift():
    no_uplift = fuse(FusionInput(intent_calib=0.80, provenance_calib=0.10))   # C
    with_uplift = fuse(FusionInput(intent_calib=0.80, provenance_calib=0.90))  # D
    assert with_uplift[0].quadrant == Quadrant.D
    assert with_uplift[1].risk_score == min(100, no_uplift[1].risk_score + 10)


def test_critical_rule_forces_malicious_and_critical_band():
    """A DMARC-fail style critical rule promotes the verdict to malicious AND,
    via the deterministic-evidence floor, guarantees at least the CRITICAL band -
    even when the ML intent probability alone is low."""
    firing = RuleFiring(rule_id="R-DMARC-FAIL", severity="critical",
                        axis="intent", message="Email failed DMARC.")
    verdict, risk = fuse(FusionInput(intent_calib=0.10, provenance_calib=0.10,
                                     rule_firings=[firing]))
    assert verdict.quadrant in (Quadrant.C, Quadrant.D)  # malicious verdict
    assert risk.risk_band == RiskBand.CRITICAL           # floor enforced
    assert risk.risk_score >= 75


def test_high_rule_imposes_high_band_floor():
    firing = RuleFiring(rule_id="R-URL-IP-LITERAL", severity="high",
                        axis="intent", message="URL uses a raw IP address.")
    _, risk = fuse(FusionInput(intent_calib=0.10, provenance_calib=0.10,
                               rule_firings=[firing]))
    assert risk.risk_score >= 50
    assert risk.risk_band in (RiskBand.HIGH, RiskBand.CRITICAL)


def test_low_severity_rule_does_not_floor():
    """Only high/critical rules impose a floor; a low-severity rule does not."""
    firing = RuleFiring(rule_id="R-URL-AT-SYMBOL", severity="low",
                        axis="intent", message="URL contains '@'.")
    _, risk = fuse(FusionInput(intent_calib=0.05, provenance_calib=0.05,
                               rule_firings=[firing]))
    assert risk.risk_band == RiskBand.LOW


def test_uncertainty_flag_in_grey_zone():
    verdict, _ = fuse(FusionInput(intent_calib=0.50, provenance_calib=0.50))
    assert verdict.uncertainty_flag is True


def test_risk_band_boundaries():
    assert risk_band_for(0) == RiskBand.LOW
    assert risk_band_for(24) == RiskBand.LOW
    assert risk_band_for(25) == RiskBand.MEDIUM
    assert risk_band_for(50) == RiskBand.HIGH
    assert risk_band_for(75) == RiskBand.CRITICAL
    assert risk_band_for(100) == RiskBand.CRITICAL
