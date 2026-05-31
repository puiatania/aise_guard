"""Dual-axis fusion and risk scoring (framework layers L7-L8).

This module is the runtime instantiation of the UML activity diagram
(diagrams/04_activity_fusion_logic.puml). It combines the calibrated
intent and provenance probabilities with deterministic rule firings into
the 2x2 verdict and a continuous risk score, exactly as specified in
Chapter 9 of the dissertation.

Design principle (the framework's signature): provenance does NOT add direct
risk; it only modulates the verdict label and the response playbook. A benign
AI-generated newsletter (quadrant B) must therefore not be penalised by the
score for being AI-generated.
"""
from __future__ import annotations

from typing import List

from aise_guard.schemas import (
    SEVERITY_WEIGHT,
    FusionInput,
    Quadrant,
    RiskBand,
    RiskBreakdown,
    RuleFiring,
    Verdict,
)

INTENT_THRESHOLD = 0.5
PROVENANCE_THRESHOLD = 0.5
HIGH_SEVERITIES = {"high", "critical"}

# A deterministic, high-precision rule is a reliable signal and must not be
# diluted by an uncertain model. When such a rule fires it imposes a floor on
# the risk score that matches its severity band, keeping the numeric risk band
# consistent with the malicious verdict it produced.
RULE_FLOOR = {"critical": 75.0, "high": 50.0}  # CRITICAL band / HIGH band


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def rule_score(rule_firings: List[RuleFiring]) -> float:
    """Sum severity weights, clamped to [0, 100]."""
    total = sum(SEVERITY_WEIGHT.get(r.severity, 0) for r in rule_firings)
    return _clamp(float(total))


def assign_quadrant(malicious_intent: bool, ai_provenance: bool) -> Quadrant:
    """Map the two binary axes to the 2x2 verdict primitive."""
    if malicious_intent and ai_provenance:
        return Quadrant.D
    if malicious_intent and not ai_provenance:
        return Quadrant.C
    if not malicious_intent and ai_provenance:
        return Quadrant.B
    return Quadrant.A


def risk_band_for(score: int) -> RiskBand:
    if score >= 75:
        return RiskBand.CRITICAL
    if score >= 50:
        return RiskBand.HIGH
    if score >= 25:
        return RiskBand.MEDIUM
    return RiskBand.LOW


def fuse(fi: FusionInput) -> tuple[Verdict, RiskBreakdown]:
    """Run the full fusion + risk-scoring decision flow.

    Returns the 2x2 Verdict and the RiskBreakdown.
    """
    rs = rule_score(fi.rule_firings)

    # --- axis 1: intent (malicious vs benign) -----------------------------
    high_rule = any(r.severity in HIGH_SEVERITIES for r in fi.rule_firings)
    malicious_intent = (fi.intent_calib >= INTENT_THRESHOLD) or high_rule

    # --- axis 2: provenance (human vs AI-generated) ------------------------
    ai_provenance = fi.provenance_calib >= PROVENANCE_THRESHOLD

    quadrant = assign_quadrant(malicious_intent, ai_provenance)

    # --- continuous risk score (provenance excluded by design) -------------
    intent_score = _clamp(100.0 * fi.intent_calib)
    url_score = _clamp(100.0 * fi.url_risk)
    metadata_score = _clamp(100.0 * fi.metadata_risk)
    persuasion_score = _clamp(100.0 * fi.persuasion_density)

    score = (
        0.40 * intent_score
        + 0.20 * rs
        + 0.15 * url_score
        + 0.15 * metadata_score
        + 0.10 * persuasion_score
    )

    # deterministic-evidence floor: a high/critical rule guarantees at least its
    # severity band, so a confident rule cannot be buried by a low ML intent.
    rule_floor = max((RULE_FLOOR.get(r.severity, 0.0) for r in fi.rule_firings),
                     default=0.0)
    score = max(score, rule_floor)

    # emerging-threat uplift for quadrant D
    if quadrant == Quadrant.D:
        score = _clamp(score + 10.0)

    risk_score_int = int(round(_clamp(score)))
    band = risk_band_for(risk_score_int)

    # --- confidence and uncertainty ---------------------------------------
    confidence = (max(fi.intent_calib, 1 - fi.intent_calib)
                  + max(fi.provenance_calib, 1 - fi.provenance_calib)) / 2.0
    uncertainty_flag = (0.40 <= fi.intent_calib <= 0.60) or (
        0.40 <= fi.provenance_calib <= 0.60
    )

    verdict = Verdict(
        quadrant=quadrant,
        label=quadrant.value,
        intent_prob=round(fi.intent_calib, 4),
        provenance_prob=round(fi.provenance_calib, 4),
        confidence=round(confidence, 4),
        uncertainty_flag=uncertainty_flag,
    )
    breakdown = RiskBreakdown(
        risk_score=risk_score_int,
        risk_band=band,
        breakdown={
            "intent": round(intent_score, 2),
            "rule": round(rs, 2),
            "rule_floor": round(rule_floor, 2),
            "url": round(url_score, 2),
            "metadata": round(metadata_score, 2),
            "persuasion": round(persuasion_score, 2),
        },
    )
    return verdict, breakdown
